from __future__ import annotations

import logging
import re
import traceback
from typing import Any, Iterable, Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

SENSITIVE_QUERY_KEYS = frozenset(
    {
        "token",
        "key",
        "apikey",
        "api_key",
        "pass",
        "password",
        "pwd",
        "auth",
        "secret",
        "sig",
        "sign",
        "access_token",
        "sub",
        "sub_token",
        "uuid",
        "mu",
    }
)

# Whitelisted public hosts whose /s/<name> path is a public preview, not a secret
_PUBLIC_S_PATH_HOSTS = frozenset({"t.me", "telegram.me"})

# Path prefixes whose immediately following segment is a subscription secret
_SECRET_PATH_PREFIXES = frozenset({"link", "sub", "subscribe", "s"})

# Structural path words that should not be masked even if placed after a prefix
_STRUCTURAL_SEGMENTS = frozenset(
    {
        "api",
        "v1",
        "v2",
        "v3",
        "client",
        "subscribe",
        "sub",
        "link",
        "clash",
        "surge",
        "shadowrocket",
        "quantumult",
        "v2ray",
        "singbox",
        "mihomo",
        "meta",
        "cart.php",
        "aff.php",
        "index.xml",
        "latest.rss",
        "feed",
        "offers",
        "status",
    }
)

_SAFE_PAGE_EXT_RE = re.compile(
    r"\.(?:html?|php|xml|rss|atom|json|js|css|png|jpe?g|gif|webp|svg|ico)$",
    re.IGNORECASE,
)
_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_HEX_TOKEN_RE = re.compile(r"^[0-9a-f]{16,}$", re.IGNORECASE)
_BASE64_TOKEN_RE = re.compile(r"^[A-Za-z0-9_=-]{16,}$")

_TG_BOT_TOKEN_RE = re.compile(r"(/bot)\d+:[^/\s\"'<>]+(/|$)", re.IGNORECASE)
_TG_BOT_FALLBACK_RE = re.compile(r"(/bot)[^/\s\"'<>]+(/)", re.IGNORECASE)
_BEARER_RE = re.compile(r"\b(Bearer)\s+[A-Za-z0-9._~+/=-]{6,}", re.IGNORECASE)
_URL_IN_TEXT_RE = re.compile(r"https?://[^\s<>'\"()]+", re.IGNORECASE)


def _is_sensitive_query_key(key: str) -> bool:
    kl = key.strip().lower()
    if kl in ("pid", "a", "gid", "page", "id", "q", "category", "limit", "offset"):
        return False
    if kl in SENSITIVE_QUERY_KEYS:
        return True
    return any(tok in kl for tok in ("token", "secret", "password", "passwd", "apikey", "api_key", "auth"))


def _is_high_entropy_segment(seg: str) -> bool:
    """Detect length >= 16 hex/UUID/base64/random secret path segments while sparing normal slugs."""
    if not seg or len(seg) < 16:
        return False
    low = seg.lower()
    if low in _STRUCTURAL_SEGMENTS:
        return False
    if _SAFE_PAGE_EXT_RE.search(seg):
        return False
    # Spare pure numeric IDs (e.g., X tweet IDs, forum thread IDs)
    if seg.isdigit():
        return False
    if _UUID_RE.match(seg):
        return True
    # Spare human-readable hyphenated article slugs (e.g. racknerd-black-friday-sale)
    if seg.count("-") >= 2 and re.fullmatch(r"[a-z0-9-]+", seg):
        return False
    if _HEX_TOKEN_RE.match(seg):
        has_digit = any(c.isdigit() for c in seg)
        has_hex_alpha = any(c in "abcdefABCDEF" for c in seg)
        return (has_digit and has_hex_alpha) or len(seg) >= 24
    if _BASE64_TOKEN_RE.match(seg):
        has_upper = any(c.isupper() for c in seg)
        has_lower = any(c.islower() for c in seg)
        has_digit = any(c.isdigit() for c in seg)
        has_sym = any(c in "_-=" for c in seg)
        classes = int(has_upper) + int(has_lower) + int(has_digit) + int(has_sym)
        if classes >= 3:
            return True
        if (has_digit and (has_upper or has_lower)) and len(seg) >= 20:
            return True
        if has_upper and has_lower and len(seg) >= 20:
            return True
    return False


def _mask_path(path: str, hostname: str) -> str:
    if not path or path == "/":
        return path
    host_l = (hostname or "").lower()
    is_public_tg = any(host_l == h or host_l.endswith("." + h) for h in _PUBLIC_S_PATH_HOSTS)

    raw_segments = path.split("/")
    out_segments: list[str] = []
    expect_secret_next = False

    for seg in raw_segments:
        if not seg:
            out_segments.append(seg)
            continue

        seg_l = seg.lower()

        if expect_secret_next:
            if seg_l in _STRUCTURAL_SEGMENTS:
                out_segments.append(seg)
                expect_secret_next = seg_l in _SECRET_PATH_PREFIXES
                continue
            out_segments.append("***")
            expect_secret_next = False
            continue

        if seg_l in _SECRET_PATH_PREFIXES:
            out_segments.append(seg)
            if not (seg_l == "s" and is_public_tg):
                expect_secret_next = True
            continue

        if not is_public_tg and _is_high_entropy_segment(seg):
            out_segments.append("***")
            continue

        out_segments.append(seg)

    return "/".join(out_segments)


def mask_url(url: str) -> str:
    """Mask query-based and path-based subscription/API secrets while keeping host, normal path, and pid."""
    raw = (url or "").strip()
    if not raw:
        return ""

    # Redact Telegram bot tokens in URLs before structural parsing
    raw = _TG_BOT_TOKEN_RE.sub(r"\1***\2", raw)

    try:
        parts = urlsplit(raw)
    except ValueError:
        return "***"

    if not parts.scheme or not parts.netloc:
        return _TG_BOT_FALLBACK_RE.sub(r"\1***\2", raw)

    netloc = parts.netloc
    if "@" in netloc:
        netloc = "***@" + netloc.rsplit("@", 1)[1]

    masked_path = _mask_path(parts.path, parts.hostname or "")

    masked_params: list[tuple[str, str]] = []
    for k, v in parse_qsl(parts.query, keep_blank_values=True):
        if _is_sensitive_query_key(k):
            masked_params.append((k, "***"))
        else:
            masked_params.append((k, v))

    masked_query = urlencode(masked_params, doseq=True)
    return urlunsplit((parts.scheme.lower(), netloc, masked_path, masked_query, ""))


def mask_text(text: Any, extra_secrets: Optional[Iterable[str]] = None) -> str:
    """Redact Telegram bot tokens, Bearer tokens, secret URLs, and optional extra literals from text."""
    val = str(text or "")
    if not val:
        return ""

    if extra_secrets:
        for secret in extra_secrets:
            s = str(secret or "").strip()
            if len(s) >= 4:
                val = val.replace(s, "***")

    val = _TG_BOT_TOKEN_RE.sub(r"\1***\2", val)
    val = _TG_BOT_FALLBACK_RE.sub(r"\1***\2", val)
    val = _BEARER_RE.sub(r"\1 ***", val)
    val = _URL_IN_TEXT_RE.sub(lambda m: mask_url(m.group(0)), val)
    return val


class SecretRedactFilter(logging.Filter):
    """Logging filter that automatically redacts tokens and secret URLs from all log records."""

    def __init__(self, extra_secrets: Optional[Iterable[str]] = None) -> None:
        super().__init__()
        self._secrets: set[str] = set()
        if extra_secrets:
            self.add_secrets(extra_secrets)

    def add_secret(self, secret: str) -> None:
        s = str(secret or "").strip()
        if len(s) >= 4:
            self._secrets.add(s)

    def add_secrets(self, secrets: Iterable[str]) -> None:
        for s in secrets:
            self.add_secret(s)

    def _redact_arg(self, arg: Any) -> Any:
        if arg is None or isinstance(arg, (int, float, bool)):
            return arg
        if isinstance(arg, str):
            return mask_text(arg, self._secrets)
        return mask_text(str(arg), self._secrets)

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = mask_text(record.msg, self._secrets)
        elif record.msg is not None:
            record.msg = mask_text(str(record.msg), self._secrets)

        if record.args:
            if isinstance(record.args, dict):
                record.args = {k: self._redact_arg(v) for k, v in record.args.items()}
            elif isinstance(record.args, tuple):
                record.args = tuple(self._redact_arg(a) for a in record.args)
            else:
                record.args = self._redact_arg(record.args)

        if record.exc_info and not record.exc_text:
            try:
                formatted = "".join(traceback.format_exception(*record.exc_info))
                record.exc_text = mask_text(formatted, self._secrets)
            except Exception:
                pass
        elif record.exc_text:
            record.exc_text = mask_text(record.exc_text, self._secrets)

        return True


def install_root_redaction_filter(extra_secrets: Optional[Iterable[str]] = None) -> SecretRedactFilter:
    """Attach (or update) a single SecretRedactFilter on the root logger and its handlers."""
    root = logging.getLogger()
    existing: Optional[SecretRedactFilter] = None
    for flt in root.filters:
        if isinstance(flt, SecretRedactFilter):
            existing = flt
            break

    if existing is None:
        existing = SecretRedactFilter(extra_secrets=extra_secrets)
        root.addFilter(existing)
    elif extra_secrets:
        existing.add_secrets(extra_secrets)

    for handler in root.handlers:
        if existing not in handler.filters:
            handler.addFilter(existing)
    return existing
