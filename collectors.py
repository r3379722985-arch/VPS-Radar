from __future__ import annotations

import html
import logging
import re
import threading
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
import zlib
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from typing import Any, Optional

import redact

logger = logging.getLogger(__name__)

DEFAULT_USER_AGENT = "VPSRadar/1.2 (+https://localhost; Python-stdlib)"
MAX_COMPRESSED_BYTES = 1024 * 1024        # 1 MB compressed wire cap
MAX_DECOMPRESSED_BYTES = 2 * 1024 * 1024  # 2 MB hard decompressed cap (anti gzip-bomb)
READ_CHUNK_BYTES = 16384
_URL_RE = re.compile(r"https?://[^\s<>'\"()\[\]]+", re.IGNORECASE)
_XML_BAD_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_CF_BLOCK_RE = re.compile(
    r"(just\s+a\s+moment|cf-browser-verification|attention\s+required!\s*\|\s*cloudflare)",
    re.IGNORECASE,
)

_CACHE_LOCK = threading.Lock()
_DEFAULT_HTTP_CACHE: dict[str, dict[str, Any]] = {}
_TG_RATE_LOCK = threading.Lock()
_LAST_TG_REQ_TS = 0.0


def reset_collector_caches() -> None:
    """Clear in-memory conditional-request and backoff caches (useful for tests)."""
    global _LAST_TG_REQ_TS
    with _CACHE_LOCK:
        _DEFAULT_HTTP_CACHE.clear()
    with _TG_RATE_LOCK:
        _LAST_TG_REQ_TS = 0.0


def safe_decompress(
    raw: bytes,
    encoding: str = "",
    max_bytes: int = MAX_DECOMPRESSED_BYTES,
) -> bytes:
    """Decompress gzip/deflate stream with strict output byte ceiling to stop gzip bombs."""
    enc = (encoding or "").lower()
    is_gzip = "gzip" in enc or raw[:2] == b"\x1f\x8b"
    is_deflate = "deflate" in enc

    if not is_gzip and not is_deflate:
        return raw[:max_bytes]

    wbits_list = [16 + zlib.MAX_WBITS] if is_gzip else [zlib.MAX_WBITS, -zlib.MAX_WBITS]
    for wbits in wbits_list:
        try:
            decomp = zlib.decompressobj(wbits)
            out = bytearray()
            mv = memoryview(raw)
            offset = 0
            chunk_size = 16384
            while offset < len(mv) and len(out) < max_bytes:
                remaining = max_bytes - len(out)
                piece = decomp.decompress(mv[offset : offset + chunk_size], remaining)
                if piece:
                    out.extend(piece)
                offset += chunk_size
                if decomp.eof:
                    break
            if len(out) < max_bytes:
                tail = decomp.flush(max_bytes - len(out))
                if tail:
                    out.extend(tail)
            return bytes(out[:max_bytes])
        except zlib.error:
            continue
    return raw[:max_bytes]


def _read_with_deadline(resp: Any, max_bytes: int, deadline: float) -> bytes:
    """Read HTTP body in bounded chunks while enforcing a hard total wall-clock deadline."""
    out = bytearray()
    while len(out) < max_bytes:
        if time.monotonic() > deadline:
            raise TimeoutError("hard read deadline exceeded")
        to_read = min(READ_CHUNK_BYTES, max_bytes - len(out))
        chunk = resp.read(to_read)
        if not chunk:
            break
        out.extend(chunk)
    return bytes(out)


def _parse_timestamp(value: Any) -> int:
    if value is None or value == "":
        return int(time.time())
    if isinstance(value, (int, float)):
        ts = int(value)
        if ts > 10_000_000_000:
            ts //= 1000
        return ts if ts > 0 else int(time.time())

    text = str(value).strip()
    if text.isdigit():
        return _parse_timestamp(int(text))

    try:
        iso_text = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
        dt = datetime.fromisoformat(iso_text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return int(dt.timestamp())
    except ValueError:
        pass

    try:
        dt = parsedate_to_datetime(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return int(dt.timestamp())
    except (TypeError, ValueError):
        pass

    return int(time.time())


def _throttle_telegram(min_interval: float) -> None:
    global _LAST_TG_REQ_TS
    if min_interval <= 0:
        return
    with _TG_RATE_LOCK:
        now = time.monotonic()
        wait = min_interval - (now - _LAST_TG_REQ_TS)
        if wait > 0:
            time.sleep(wait)
        _LAST_TG_REQ_TS = time.monotonic()


def _backoff_seconds(failures: int) -> int:
    return min(3600, 60 * (2 ** min(max(0, failures - 1), 6)))


def _http_get_conditional(
    url: str,
    source_key: str,
    timeout: int = 12,
    http_cache: Optional[dict[str, dict[str, Any]]] = None,
    user_agent: str = DEFAULT_USER_AGENT,
) -> tuple[str, int, str]:
    """Perform conditional GET with ETag/If-Modified-Since, hard deadline, and gzip-bomb cap.

    Returns (status_tag, http_code, text) where status_tag is 'ok' | 'not_modified' | 'backoff' | 'error'.
    """
    cache = http_cache if http_cache is not None else _DEFAULT_HTTP_CACHE
    now = time.time()

    with _CACHE_LOCK:
        entry = cache.setdefault(
            source_key,
            {"etag": "", "last_modified": "", "failures": 0, "next_retry_at": 0.0},
        )
        if entry.get("next_retry_at", 0.0) > now:
            return "backoff", 0, ""
        etag = str(entry.get("etag") or "")
        last_mod = str(entry.get("last_modified") or "")

    headers = {
        "User-Agent": user_agent,
        "Accept": "text/html,application/xhtml+xml,application/xml,application/rss+xml;q=0.9,*/*;q=0.8",
        "Accept-Encoding": "gzip, deflate",
    }
    if etag:
        headers["If-None-Match"] = etag
    if last_mod:
        headers["If-Modified-Since"] = last_mod

    req = urllib.request.Request(url, headers=headers, method="GET")
    hard_deadline = time.monotonic() + max(3.0, float(timeout) * 1.5)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status_code = int(getattr(resp, "status", 200))
            raw = _read_with_deadline(resp, MAX_COMPRESSED_BYTES, hard_deadline)
            enc_hdr = (resp.headers.get("Content-Encoding") or "").lower()
            decompressed = safe_decompress(raw, enc_hdr, max_bytes=MAX_DECOMPRESSED_BYTES)
            charset = resp.headers.get_content_charset() or "utf-8"
            try:
                text = decompressed.decode(charset, errors="replace")
            except LookupError:
                text = decompressed.decode("utf-8", errors="replace")

            new_etag = (resp.headers.get("ETag") or "").strip()
            new_last_mod = (resp.headers.get("Last-Modified") or "").strip()
            with _CACHE_LOCK:
                if new_etag:
                    entry["etag"] = new_etag
                if new_last_mod:
                    entry["last_modified"] = new_last_mod
                entry["failures"] = 0
                entry["next_retry_at"] = 0.0
            return "ok", status_code, text

    except urllib.error.HTTPError as exc:
        if int(exc.code) == 304:
            with _CACHE_LOCK:
                entry["failures"] = 0
                entry["next_retry_at"] = 0.0
            return "not_modified", 304, ""
        with _CACHE_LOCK:
            entry["failures"] = int(entry.get("failures", 0)) + 1
            entry["next_retry_at"] = time.time() + _backoff_seconds(entry["failures"])
        return "error", int(exc.code), f"HTTP {exc.code}"

    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        with _CACHE_LOCK:
            entry["failures"] = int(entry.get("failures", 0)) + 1
            entry["next_retry_at"] = time.time() + _backoff_seconds(entry["failures"])
        return "error", 0, redact.mask_text(str(getattr(exc, "reason", exc)))


def _record_source_outcome(
    db: Optional[Any],
    source_key: str,
    source_type: str,
    source_name: str,
    status_tag: str,
    err_msg: str = "",
) -> None:
    if db is None:
        return
    if status_tag in ("ok", "not_modified") and hasattr(db, "record_source_success"):
        db.record_source_success(
            source_key=source_key,
            source_type=source_type,
            source_name=source_name,
            status=status_tag,
        )
    elif status_tag == "error" and hasattr(db, "record_source_failure"):
        db.record_source_failure(
            source_key=source_key,
            error_msg=redact.mask_text(err_msg),
            source_type=source_type,
            source_name=source_name,
        )


def _extract_urls_from_text(text: str) -> list[str]:
    urls: list[str] = []
    seen: set[str] = set()
    for match in _URL_RE.findall(text or ""):
        clean = match.rstrip(".,;:!?，。；：！？")
        if clean and clean not in seen:
            seen.add(clean)
            urls.append(clean)
    return urls


class _HTMLTextExtractor(HTMLParser):
    """Lightweight HTML-to-text parser that also collects href URLs."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._parts: list[str] = []
        self.links: list[str] = []
        self._skip_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        tag_l = tag.lower()
        if tag_l in ("script", "style"):
            self._skip_depth += 1
            return
        if tag_l in ("br", "p", "div", "li", "tr"):
            self._parts.append("\n")
        if tag_l == "a":
            for k, v in attrs:
                if k.lower() == "href" and v and v.startswith(("http://", "https://")):
                    if v not in self.links:
                        self.links.append(v)

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l in ("script", "style") and self._skip_depth > 0:
            self._skip_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0:
            self._parts.append(data)

    def get_text(self) -> str:
        joined = "".join(self._parts)
        lines = [line.strip() for line in joined.splitlines()]
        return "\n".join(line for line in lines if line)


def _strip_html(raw_html: str) -> tuple[str, list[str]]:
    if not raw_html:
        return "", []
    parser = _HTMLTextExtractor()
    parser.feed(raw_html)
    parser.close()
    text = parser.get_text()
    urls = list(parser.links)
    for u in _extract_urls_from_text(text):
        if u not in urls:
            urls.append(u)
    return text, urls


class _TelegramChannelParser(HTMLParser):
    """Parse public Telegram preview HTML (https://t.me/s/{channel}) without external libraries."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.messages: list[dict[str, Any]] = []
        self._in_msg = False
        self._msg_div_depth = 0
        self._in_text = False
        self._text_div_depth = 0
        self._current: dict[str, Any] = {}

    @staticmethod
    def _attrs_dict(attrs: list[tuple[str, Optional[str]]]) -> dict[str, str]:
        return {k.lower(): (v or "") for k, v in attrs}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        tag_l = tag.lower()
        attr_map = self._attrs_dict(attrs)
        cls_tokens = set(attr_map.get("class", "").split())

        if tag_l == "div" and not self._in_msg and "tgme_widget_message" in cls_tokens and attr_map.get("data-post"):
            self._in_msg = True
            self._msg_div_depth = 1
            self._in_text = False
            self._text_div_depth = 0
            self._current = {
                "post_id": attr_map["data-post"].strip(),
                "text_parts": [],
                "links": [],
                "datetime": "",
            }
            return

        if not self._in_msg:
            return

        if tag_l == "div":
            self._msg_div_depth += 1
            if not self._in_text and "tgme_widget_message_text" in cls_tokens:
                self._in_text = True
                self._text_div_depth = 1
            elif self._in_text:
                self._text_div_depth += 1
            return

        if tag_l == "time" and attr_map.get("datetime") and not self._current["datetime"]:
            self._current["datetime"] = attr_map["datetime"].strip()
            return

        if self._in_text:
            if tag_l == "br":
                self._current["text_parts"].append("\n")
            elif tag_l == "a":
                href = attr_map.get("href", "").strip()
                if href.startswith(("http://", "https://")) and href not in self._current["links"]:
                    self._current["links"].append(href)

    def handle_endtag(self, tag: str) -> None:
        if not self._in_msg or tag.lower() != "div":
            return

        if self._in_text:
            self._text_div_depth -= 1
            if self._text_div_depth <= 0:
                self._in_text = False
                self._text_div_depth = 0

        self._msg_div_depth -= 1
        if self._msg_div_depth <= 0:
            self._finalize_current()
            self._in_msg = False
            self._msg_div_depth = 0

    def handle_data(self, data: str) -> None:
        if self._in_msg and self._in_text:
            self._current["text_parts"].append(data)

    def _finalize_current(self) -> None:
        post_id = self._current.get("post_id", "")
        raw_text = "".join(self._current.get("text_parts", []))
        lines = [line.strip() for line in raw_text.splitlines()]
        clean_text = "\n".join(line for line in lines if line).strip()
        if not post_id or not clean_text:
            return

        links = list(self._current.get("links", []))
        for u in _extract_urls_from_text(clean_text):
            if u not in links:
                links.append(u)

        self.messages.append(
            {
                "post_id": post_id,
                "text": clean_text,
                "links": links,
                "datetime": self._current.get("datetime", ""),
            }
        )


def fetch_telegram_channel(
    channel: str,
    timeout: int = 12,
    category_hint: str = "auto",
    http_cache: Optional[dict[str, dict[str, Any]]] = None,
    db: Optional[Any] = None,
    min_interval: float = 1.5,
) -> list[dict[str, Any]]:
    """Fetch recent public messages from https://t.me/s/{channel} with rate-limit, ETag, and backoff."""
    clean_channel = channel.strip().lstrip("@")
    clean_channel = re.sub(r"^https?://(?:t\.me|telegram\.me)/(?:s/)?", "", clean_channel).strip("/")
    if not clean_channel:
        return []

    source_key = f"tg:{clean_channel}"
    if db is not None and hasattr(db, "should_skip_source") and db.should_skip_source(source_key):
        return []

    _throttle_telegram(min_interval)

    url = f"https://t.me/s/{clean_channel}"
    status_tag, _code, page_html = _http_get_conditional(
        url=url,
        source_key=source_key,
        timeout=timeout,
        http_cache=http_cache,
    )
    if status_tag == "backoff":
        return []
    if status_tag == "not_modified":
        _record_source_outcome(db, source_key, "telegram", source_key, "not_modified")
        return []
    if status_tag != "ok":
        logger.warning("Failed to fetch Telegram channel %s: %s", clean_channel, redact.mask_text(page_html))
        _record_source_outcome(db, source_key, "telegram", source_key, "error", page_html)
        return []

    parser = _TelegramChannelParser()
    try:
        parser.feed(page_html)
        parser.close()
    except Exception as exc:
        logger.warning("Failed to parse Telegram HTML for %s: %s", clean_channel, redact.mask_text(str(exc)))
        _record_source_outcome(db, source_key, "telegram", source_key, "error", str(exc))
        return []

    _record_source_outcome(db, source_key, "telegram", source_key, "ok")

    results: list[dict[str, Any]] = []
    for msg in parser.messages:
        text = msg["text"]
        first_line = text.splitlines()[0].strip()[:140]
        post_url = f"https://t.me/{msg['post_id']}"
        results.append(
            {
                "source_type": "telegram",
                "source_name": source_key,
                "author": clean_channel,
                "external_id": msg["post_id"],
                "title": first_line,
                "content": text,
                "url": post_url,
                "external_urls": msg["links"],
                "category_hint": category_hint,
                "published_at": _parse_timestamp(msg["datetime"]),
            }
        )
    return results


def _local_tag(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1].lower()
    return tag.lower()


def _child_text(elem: ET.Element, candidate_names: tuple[str, ...]) -> str:
    for child in elem:
        if _local_tag(child.tag) in candidate_names:
            text = "".join(child.itertext()).strip()
            if text:
                return text
    return ""


def _atom_author(entry: ET.Element) -> str:
    for child in entry:
        if _local_tag(child.tag) == "author":
            name = _child_text(child, ("name",))
            if name:
                return name
            txt = "".join(child.itertext()).strip()
            if txt:
                return txt
    return ""


def _atom_link(entry: ET.Element) -> str:
    fallback = ""
    for child in entry:
        if _local_tag(child.tag) != "link":
            continue
        href = (child.attrib.get("href") or "").strip()
        rel = (child.attrib.get("rel") or "alternate").strip().lower()
        if href:
            if rel == "alternate":
                return href
            if not fallback:
                fallback = href
        elif child.text and child.text.strip():
            fallback = child.text.strip()
    return fallback


def fetch_rss_feed(
    name: str,
    url: str,
    timeout: int = 12,
    category_hint: str = "auto",
    http_cache: Optional[dict[str, dict[str, Any]]] = None,
    db: Optional[Any] = None,
) -> list[dict[str, Any]]:
    """Fetch and parse RSS 2.0 or Atom feed with ETag/If-Modified-Since and gzip-bomb cap."""
    if not url:
        return []
    source_key = f"rss:{name}"
    if db is not None and hasattr(db, "should_skip_source") and db.should_skip_source(source_key):
        return []

    safe_url = redact.mask_url(url)
    status_tag, _code, xml_text = _http_get_conditional(
        url=url,
        source_key=source_key,
        timeout=timeout,
        http_cache=http_cache,
    )
    if status_tag == "backoff":
        return []
    if status_tag == "not_modified":
        _record_source_outcome(db, source_key, "rss", name, "not_modified")
        return []
    if status_tag != "ok":
        logger.warning("Failed to fetch RSS feed %s (%s): %s", name, safe_url, redact.mask_text(xml_text))
        _record_source_outcome(db, source_key, "rss", name, "error", xml_text)
        return []

    xml_text = _XML_BAD_CHARS_RE.sub("", xml_text).lstrip("\ufeff \t\r\n")
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        logger.warning("Failed to parse XML for feed %s (%s): %s", name, safe_url, exc)
        _record_source_outcome(db, source_key, "rss", name, "error", f"XMLParseError: {exc}")
        return []

    _record_source_outcome(db, source_key, "rss", name, "ok")

    root_name = _local_tag(root.tag)
    items: list[dict[str, Any]] = []

    if root_name == "feed":
        for entry in root:
            if _local_tag(entry.tag) != "entry":
                continue
            raw_title = html.unescape(_child_text(entry, ("title",)))
            raw_body = _child_text(entry, ("content", "summary"))
            clean_body, ext_urls = _strip_html(raw_body)
            link = _atom_link(entry)
            pub_raw = _child_text(entry, ("published", "updated"))
            author = _atom_author(entry)
            title = raw_title.strip() or (clean_body.splitlines()[0][:140] if clean_body else "")
            if not title and not clean_body:
                continue
            items.append(
                {
                    "source_type": "rss",
                    "source_name": name,
                    "author": author,
                    "title": title,
                    "content": clean_body or title,
                    "url": link,
                    "external_urls": ext_urls,
                    "category_hint": category_hint,
                    "published_at": _parse_timestamp(pub_raw),
                }
            )
    else:
        rss_nodes = [elem for elem in root.iter() if _local_tag(elem.tag) == "item"]
        for node in rss_nodes:
            raw_title = html.unescape(_child_text(node, ("title",)))
            raw_body = _child_text(node, ("encoded", "description", "content"))
            clean_body, ext_urls = _strip_html(raw_body)
            link = _child_text(node, ("link", "guid"))
            pub_raw = _child_text(node, ("pubdate", "date", "published", "updated"))
            author = _child_text(node, ("creator", "author"))
            title = raw_title.strip() or (clean_body.splitlines()[0][:140] if clean_body else "")
            if not title and not clean_body:
                continue
            items.append(
                {
                    "source_type": "rss",
                    "source_name": name,
                    "author": author,
                    "title": title,
                    "content": clean_body or title,
                    "url": link,
                    "external_urls": ext_urls,
                    "category_hint": category_hint,
                    "published_at": _parse_timestamp(pub_raw),
                }
            )

    return items


def check_whmcs_stock(
    monitor_cfg: dict[str, Any],
    state_cache: dict[str, dict[str, Any]],
    timeout: int = 12,
    db: Optional[Any] = None,
) -> Optional[dict[str, Any]]:
    """Lightweight WHMCS/store direct stock probe with ETag, multi-confirmation, and cooldown."""
    if not monitor_cfg or not monitor_cfg.get("enabled", True):
        return None

    name = str(monitor_cfg.get("name") or "").strip()
    url = str(monitor_cfg.get("url") or "").strip()
    if not name or not url:
        return None

    source_key = f"whmcs:{name}"
    if db is not None and hasattr(db, "should_skip_source") and db.should_skip_source(source_key):
        return None

    out_kws = [
        str(k).strip().lower()
        for k in (monitor_cfg.get("out_of_stock_keywords") or ["out of stock", "缺货", "已售罄", "sold out"])
        if str(k).strip()
    ]
    in_kws = [str(k).strip().lower() for k in (monitor_cfg.get("in_stock_keywords") or []) if str(k).strip()]
    confirm_count = max(1, int(monitor_cfg.get("confirm_count", 2)))
    cooldown_sec = max(1, int(monitor_cfg.get("cooldown_minutes", 60))) * 60

    state = state_cache.setdefault(
        source_key,
        {
            "status": "unknown",
            "last_observed": "unknown",
            "was_out_of_stock": False,
            "in_stock_streak": 0,
            "last_alert_ts": 0,
            "etag": "",
            "last_modified": "",
            "failures": 0,
            "next_retry_at": 0.0,
        },
    )

    status_tag, _code, page_html = _http_get_conditional(
        url=url,
        source_key=source_key,
        timeout=timeout,
        http_cache=state_cache,
    )
    if status_tag == "backoff":
        return None
    if status_tag == "error":
        logger.warning("WHMCS stock check failed for %s (%s): %s", name, redact.mask_url(url), redact.mask_text(page_html))
        _record_source_outcome(db, source_key, "whmcs", name, "error", page_html)
        return None

    _record_source_outcome(db, source_key, "whmcs", name, status_tag)

    if status_tag == "not_modified":
        observed = str(state.get("last_observed") or "unknown")
    else:
        if _CF_BLOCK_RE.search(page_html):
            observed = "unknown"
        else:
            page_lower = page_html.lower()
            if any(kw in page_lower for kw in out_kws):
                observed = "out_of_stock"
            elif in_kws:
                observed = "in_stock" if any(kw in page_lower for kw in in_kws) else "unknown"
            else:
                observed = "in_stock"
        state["last_observed"] = observed

    now = int(time.time())

    if observed == "out_of_stock":
        state["status"] = "out_of_stock"
        state["was_out_of_stock"] = True
        state["in_stock_streak"] = 0
        return None

    if observed == "in_stock":
        if state.get("was_out_of_stock"):
            state["in_stock_streak"] = int(state.get("in_stock_streak", 0)) + 1
            if state["in_stock_streak"] >= confirm_count:
                state["status"] = "in_stock"
                state["was_out_of_stock"] = False
                state["in_stock_streak"] = 0
                if now - int(state.get("last_alert_ts", 0)) >= cooldown_sec:
                    state["last_alert_ts"] = now
                    return {
                        "source_type": "whmcs",
                        "source_name": source_key,
                        "author": name,
                        "title": f"[补货确认] {name} 已补货有货",
                        "content": f"直连库存监控检测到 {name} 由缺货转为有货（连续 {confirm_count} 次确认）\n链接: {url}",
                        "url": url,
                        "external_urls": [url],
                        "category_hint": "vps",
                        "is_priority": True,
                        "published_at": now,
                    }
        else:
            state["status"] = "in_stock"
            state["in_stock_streak"] = 0

    return None


def normalize_ingested_payload(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Normalize webhook JSON payload pushed from CF Worker / GitHub Actions (/api/ingest)."""
    if not isinstance(payload, dict):
        return []

    raw_list: list[Any]
    if isinstance(payload.get("items"), list):
        raw_list = payload["items"]
    elif isinstance(payload.get("tweets"), list):
        raw_list = payload["tweets"]
    elif isinstance(payload.get("data"), list):
        raw_list = payload["data"]
    else:
        raw_list = [payload]

    default_source_type = str(payload.get("source_type") or "").strip().lower()
    default_source_name = str(payload.get("source_name") or "").strip()
    default_category_hint = str(payload.get("category_hint") or "auto").strip().lower()

    normalized: list[dict[str, Any]] = []
    for entry in raw_list:
        if not isinstance(entry, dict):
            continue

        handle = str(entry.get("handle") or entry.get("username") or "").strip().lstrip("@")
        source_type = str(entry.get("source_type") or default_source_type).strip().lower()
        if not source_type:
            source_type = "x" if (handle or entry.get("tweet_id") or entry.get("tweet_url")) else "ingest"

        source_name = str(
            entry.get("source_name")
            or entry.get("author")
            or (f"x:@{handle}" if handle else "")
            or default_source_name
            or "webhook"
        ).strip()
        author = str(entry.get("author") or handle or source_name).strip()[:120]

        raw_content = str(
            entry.get("content")
            or entry.get("text")
            or entry.get("body")
            or entry.get("description")
            or ""
        ).strip()
        raw_title = str(entry.get("title") or "").strip()
        if not raw_title and raw_content:
            raw_title = raw_content.splitlines()[0].strip()[:140]
        if not raw_title and not raw_content:
            continue

        url = str(
            entry.get("url")
            or entry.get("link")
            or entry.get("tweet_url")
            or ""
        ).strip()

        ext_urls: list[str] = []
        raw_ext = entry.get("external_urls") or entry.get("urls") or []
        if isinstance(raw_ext, list):
            for u in raw_ext:
                u_str = str(u).strip()
                if u_str.startswith(("http://", "https://")) and u_str not in ext_urls:
                    ext_urls.append(u_str)
        for u in _extract_urls_from_text(raw_content):
            if u not in ext_urls:
                ext_urls.append(u)

        pub_raw = (
            entry.get("published_at")
            or entry.get("created_at")
            or entry.get("timestamp")
            or entry.get("date")
        )

        normalized.append(
            {
                "source_type": source_type,
                "source_name": source_name,
                "author": author,
                "title": raw_title,
                "content": raw_content or raw_title,
                "url": url,
                "external_urls": ext_urls,
                "category_hint": str(entry.get("category_hint") or default_category_hint).strip().lower(),
                "is_priority": bool(entry.get("is_priority", False)),
                "published_at": _parse_timestamp(pub_raw),
            }
        )

    return normalized
