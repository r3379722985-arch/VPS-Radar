from __future__ import annotations

import hashlib
import math
import re
import time
from typing import Any, Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

PRICE_PARSER_VERSION = 2

DEFAULT_EXCHANGE_RATES: dict[str, float] = {
    "USD": 1.0,
    "CNY": 7.2,
    "EUR": 0.92,
    "GBP": 0.79,
    "HKD": 7.8,
    "CAD": 1.38,
    "AUD": 1.54,
    "SGD": 1.34,
    "JPY": 152.0,
    "TWD": 32.5,
    "NZD": 1.68,
}

# Always stripped and treated as affiliate params regardless of path
PURE_AFF_QUERY_KEYS = frozenset(
    {
        "aff",
        "affid",
        "aff_id",
        "affiliate",
        "ref",
        "ref_id",
        "referrer",
        "referral",
        "invite",
        "inviter",
        "invite_code",
        "share",
        "share_id",
        "partner",
        "partner_id",
        "cps",
        "spread",
        "via",
    }
)

# Stripped ONLY when URL path is an affiliate/referral redirect endpoint (never on cart.php)
PATH_SCOPED_AFF_KEYS = frozenset({"pid", "code", "r"})

TRACKING_QUERY_KEYS = frozenset(
    {
        "fbclid",
        "gclid",
        "yclid",
        "mc_cid",
        "mc_eid",
        "spm",
        "from",
        "source",
        "feature",
        "s",
        "t",
    }
)

AFF_PATH_RE = re.compile(
    r"(^|/)(aff\.php|aff|affiliate|ref|invite)(/|$)",
    re.IGNORECASE,
)

AFF_TEXT_RE = re.compile(
    r"(aff\.php|含\s*aff|带\s*aff|走\s*aff|aff\s*链接|返佣|邀请码|推广链接|affiliate\s+link)",
    re.IGNORECASE,
)

AGGREGATOR_HOSTS = frozenset(
    {
        "t.me",
        "telegram.me",
        "nodeseek.com",
        "www.nodeseek.com",
        "v2ex.com",
        "www.v2ex.com",
        "lowendtalk.com",
        "www.lowendtalk.com",
        "lowendbox.com",
        "www.lowendbox.com",
        "linux.do",
        "hostloc.com",
        "x.com",
        "twitter.com",
    }
)

PREFIX_NOISE_RE = re.compile(
    r"^(?:\s*(?:RT\s+@\w+:?|\[[^\]]{1,16}\]|【[^】]{1,16}】|\([^)]{1,16}\)|#\S+|转发[:：]?|快讯[:：]?))+\s*",
    re.IGNORECASE,
)
URL_IN_TEXT_RE = re.compile(r"https?://\S+", re.IGNORECASE)
PRICE_DECIMAL_RE = re.compile(r"(\d+)\.\d{1,2}\b")
NON_WORD_RE = re.compile(r"[^\w\u4e00-\u9fff]+", re.UNICODE)
CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")

VPS_SPEC_RE = re.compile(
    r"\b(?:\d+\s*[cChH]\s*\d+\s*[gG]|kvm|vps|nat|vds|ipv4|ipv6|bgp|asn|tb/m|gbps|mbps)\b",
    re.IGNORECASE,
)

AIRPORT_FAULT_RE = re.compile(
    r"(跑路|失联|打不开|连不上|全红|挂了|拔线|拉闸|清退|删群|解散|换壳|停更|工单不回|老板跑|被喝茶|宕机|断流|炸了|崩了|无法连接|节点全挂|官网挂)",
    re.IGNORECASE,
)

AIRPORT_DUAL_OUTAGE_RE = re.compile(
    r"(官网.{0,8}订阅.{0,8}(双失联|都打不开|全挂|均失联|无法访问)|订阅.{0,8}官网.{0,8}(双失联|都打不开|全挂|均失联))",
    re.IGNORECASE,
)

# --- Unified Price / Currency / Period / Discount / Stock Patterns ---

_AMOUNT_PAT = r"(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?(?![\d,]|\.\d)"

_ISO_CODES_PAT = r"(?:USD|CAD|HKD|AUD|SGD|TWD|NZD|EUR|GBP|CNY|RMB|JPY)"

# Longest prefix symbols first; negative lookbehind protects '$' and '¥' from prefixed currency forms
_PREFIX_CUR_PAT = (
    r"(?:"
    r"(?<![A-Za-z])(?:CAD\$|HKD\$|AUD\$|SGD\$|TWD\$|NZD\$|USD\$|CA\$|C\$|HK\$|AU\$|A\$|SG\$|S\$|NT\$|NZ\$|US\$|\$)"
    r"|(?<![A-Za-z])(?:JP[¥￥]|CN[¥￥]|[¥￥])"
    r"|€|£"
    r"|(?<![A-Za-z])" + _ISO_CODES_PAT + r"(?![A-Za-z])"
    r"|人民币|美元|美金|加元|加币|港币|港元|澳元|新元|坡币|新台币|台币|纽元|新西兰元|欧元|英镑|日元"
    r")"
)

_SUFFIX_CUR_PAT = (
    r"(?:"
    r"(?<![A-Za-z])" + _ISO_CODES_PAT + r"(?![A-Za-z])"
    r"|美元|美金|刀|加元|加币|港币|港元|澳元|新元|坡币|新台币|台币|纽元|新西兰元"
    r"|欧元|欧(?!洲|美|盟)|英镑|镑|人民币|元(?!旦|素|数据)|块|日元|円"
    r")"
)

_TRAILING_CUR_PAT = (
    r"(?:"
    r"(?<![A-Za-z])" + _ISO_CODES_PAT + r"(?![A-Za-z])"
    r"|日元|円"
    r")"
)

# Prefix period (unambiguous billing terms preceding the price)
_PREFIX_PERIOD_PAT = (
    r"(?:"
    r"(?<![A-Za-z])(?:triennially|triennial|biennially|biennial"
    r"|semi[ \t-]?annually|semi[ \t-]?annual|semiannually|semiannual"
    r"|half[ \t-]?yearly|half[ \t-]?year|quarterly|quarter|monthly|annually|annual|yearly)(?![A-Za-z])"
    r"|(?<!\d)(?:3[ \t]*(?:years?|yrs?)|2[ \t]*(?:years?|yrs?)|1[ \t]*(?:year|yr))(?![A-Za-z])"
    r"|(?<!\d)(?:(?:三|3)[ \t]*年付?|(?:两|兩|二|2)[ \t]*年付?|(?:一|1)[ \t]*年付|半年付?|季付|季度|每季|月付|每月|年付|每年)"
    r")"
)

# Suffix period (longest / most specific first so semi-annually/biennially/triennially never fall back to annual)
_SUFFIX_PERIOD_EN_PAT = (
    r"(?:"
    r"triennially|triennial|3[ \t]*(?:years?|yrs?)|36[ \t]*(?:months?|mos?)"
    r"|biennially|biennial|2[ \t]*(?:years?|yrs?)|24[ \t]*(?:months?|mos?)"
    r"|semi[ \t-]?annually|semi[ \t-]?annual|semiannually|semiannual|half[ \t-]?yearly|half[ \t-]?year|6[ \t]*(?:months?|mos?)|semi"
    r"|quarterly|quarter|qtr|3[ \t]*(?:months?|mos?)"
    r"|monthly|month|mos?|p/m|pm"
    r"|annually|annual|yearly|year|yrs?|1[ \t]*(?:year|yr)|12[ \t]*(?:months?|mos?)"
    r")(?![A-Za-z])"
)

_SUFFIX_PERIOD_CN_PAT = (
    r"(?:"
    r"(?:三|3)[ \t]*年付?"
    r"|(?:两|兩|二|2)[ \t]*年付?"
    r"|(?:一|1)[ \t]*年付?"
    r"|半年付?"
    r"|季付|季度|每季|季(?!付|度|节)"
    r"|月付|每月|月(?!付|底|初|末|份|亮|饼|日|号)"
    r"|年付|每年|年(?!付|底|初|末|轻|龄|份|级|代|货|味)"
    r")"
)

_SUFFIX_PERIOD_CLAUSE = (
    r"(?:"
    r"(?:[ \t]*(?:/|\bper\b)[ \t]*|[ \t]+)(?P<s_per_en>" + _SUFFIX_PERIOD_EN_PAT + r")"
    r"|[ \t]*/[ \t]*(?P<s_per_short>[myq])(?![A-Za-z])"
    r"|(?:[ \t]*(?:/|每)[ \t]*|[ \t]*)(?P<s_per_cn>" + _SUFFIX_PERIOD_CN_PAT + r")"
    r")"
)

_PRICE_CORE_A = (
    r"(?P<p_cur_a>" + _PREFIX_CUR_PAT + r")[ \t]*(?P<amt1_a>" + _AMOUNT_PAT + r")(?:[ \t]*(?P<s_cur1_a>" + _SUFFIX_CUR_PAT + r"))?"
    r"|"
    r"(?<![A-Za-z0-9.,$€£¥￥])(?P<amt2_a>" + _AMOUNT_PAT + r")[ \t]*(?P<s_cur2_a>" + _SUFFIX_CUR_PAT + r")"
)

_PRICE_CORE_B = (
    r"(?P<p_cur_b>" + _PREFIX_CUR_PAT + r")[ \t]*(?P<amt1_b>" + _AMOUNT_PAT + r")(?:[ \t]*(?P<s_cur1_b>" + _SUFFIX_CUR_PAT + r"))?"
    r"|"
    r"(?<![A-Za-z0-9.,$€£¥￥])(?P<amt2_b>" + _AMOUNT_PAT + r")[ \t]*(?P<s_cur2_b>" + _SUFFIX_CUR_PAT + r")"
)

# Branch A handles prefix-period prices (e.g. '月付 $5 / 年付 $50') without consuming the next price's period;
# Branch B handles suffix-period / inline-code prices (e.g. 'C$5 CAD / Monthly', '$5/mo $50/yr').
PRICE_EXPR_RE = re.compile(
    r"(?:"
    r"(?P<p_per>" + _PREFIX_PERIOD_PAT + r")[ \t]*(?:[:：\-]|价|价格|特价|优惠价)?[ \t]*"
    r"(?:" + _PRICE_CORE_A + r")"
    r"(?:[ \t]+(?P<t_cur_a>" + _TRAILING_CUR_PAT + r"))?"
    r"|"
    r"(?:" + _PRICE_CORE_B + r")"
    r"(?:" + _SUFFIX_PERIOD_CLAUSE + r")?"
    r"(?:[ \t]+(?P<t_cur_b>" + _TRAILING_CUR_PAT + r"))?"
    r")",
    re.IGNORECASE,
)

PRICE_LINE_LABEL_RE = re.compile(
    r"^\s*(?:价格|價格|售价|售價|费用|費用|套餐价|月付价|年付价|price|pricing)\s*[:：]",
    re.IGNORECASE,
)

JPY_LINE_HINT_RE = re.compile(
    r"(?:(?<![A-Za-z])JPY(?![A-Za-z])|(?<![A-Za-z])JP[¥￥]|日元|円)",
    re.IGNORECASE,
)

SETUP_AFTER_RE = re.compile(
    r"^[ \t]*(?:setup(?:\s*fee)?|set-up(?:\s*fee)?|installation(?:\s*fee)?|one[\s-]?time(?:\s*fee)?|安装费|初装费|设置费|一次性(?:费用?)?)\b",
    re.IGNORECASE,
)

SETUP_BEFORE_RE = re.compile(
    r"(?:(?<![免无零0])(?:安装费|初装费|设置费|一次性(?:费用?)?)|(?<!no\s)(?<!free\s)(?:setup(?:\s*fee)?|set-up(?:\s*fee)?|installation(?:\s*fee)?|one[\s-]?time(?:\s*fee)?))\s*[:：]?\s*$",
    re.IGNORECASE,
)

ORIGINAL_PRICE_BEFORE_RE = re.compile(
    r"(?:原价|原價|折前价?|划线价|门市价|\bwas\b|\boriginally\b|\bregular\b|before\s+discount)\s*[:：]?\s*$",
    re.IGNORECASE,
)

DISCOUNTED_PRICE_BEFORE_RE = re.compile(
    r"(?:折后价?|折後价?|现价|現價|特价|优惠价|活动价|到手价?|实付|券后价?|折扣价|after\s+discount|\bnow\b|\bsale\b|\bpromo\b|\bfinal\b)\s*[:：]?\s*$",
    re.IGNORECASE,
)

COUPON_LINE_LABEL_RE = re.compile(
    r"^\s*(?:优惠|優惠|折扣|优惠码|優惠碼|coupon|promo|discount)\s*[:：]",
    re.IGNORECASE,
)

PCT_OFF_RE = re.compile(
    r"(?<!\d)(\d{1,2}(?:\.\d+)?)\s*%\s*off\b",
    re.IGNORECASE,
)

CN_DISCOUNT_RE = re.compile(
    r"(?<!\d)(\d(?:\.\d)?|[1-9]\d)\s*折",
)

STOCK_LINE_RE = re.compile(
    r"^\s*(?:库存|庫存|余量|餘量|现货|現貨|stock|availability)\s*[:：]\s*(.+?)\s*$",
    re.IGNORECASE,
)

STOCK_VAL_OOS_ZERO_RE = re.compile(r"^0(?:\s|$|[^\d.])")
STOCK_VAL_OOS_NO_RE = re.compile(
    r"^(?:n/a|na|no|none|false|否|暂无|暫無|无|無|空)(?:\b|[\s,，/（(]|可用|available|$)"
    r"|^n(?:\s+可用|\s+available|\s*$|[，,./;；)）])",
    re.IGNORECASE,
)
STOCK_VAL_OOS_WORD_RE = re.compile(
    r"(?:缺货|无货|無貨|暂无|暫無|已?售罄|已?售完|卖光|卖完|没货|沒貨|断货|无库存|無庫存|out\s+of\s+stock|sold\s+out|unavailable|\boos\b)",
    re.IGNORECASE,
)
STOCK_VAL_IN_QTY_RE = re.compile(
    r"^([1-9]\d*)(?:\s*(?:可用|台|个|件|份|available|in\s+stock|left|remaining)?(?:\b|$|\s))",
    re.IGNORECASE,
)
STOCK_VAL_IN_WORD_RE = re.compile(
    r"^(?:yes|true|有货|有貨|充足|现货|現貨|available|in\s+stock)(?:\b|[\s,，/（(]|可用|$)"
    r"|^y(?:\s+可用|\s+available|\s*$|[，,./;；)）])"
    r"|^有(?:\s*$|[，,./;；)）])",
    re.IGNORECASE,
)

STOCK_TEXT_OOS_RE = re.compile(
    r"(?:(?<!此前)(?<!之前)(?<!一直)(?<!长期)(?<!经常)(?<!曾经)(?<!即将)(?<!快要)(?:缺货|无货|無貨|已?售罄|已?售完|无库存|無庫存)"
    r"|(?<!was\s)(?<!previously\s)(?:\bout\s+of\s+stock\b|\bsold\s+out\b)"
    r"|(?:^|[\s,，:：(\[【])0\s*可用(?:\b|$|\s|[，,。！!）\]】]))",
    re.IGNORECASE,
)

STOCK_TEXT_IN_RE = re.compile(
    r"(?:(?<!没)(?<!无)(?<!不)(?:有货|有貨|现货|現貨)|(?<!out\sof\s)(?:\bback\s+in\s+stock\b|\bin\s+stock\b))",
    re.IGNORECASE,
)

PRODUCT_LINE_RE = re.compile(
    r"^\s*(?:产品|產品|套餐|机型|型号|plan|product)\s*[:：]\s*(.+?)\s*$",
    re.IGNORECASE,
)

FREE_DEAL_RE = re.compile(
    r"(?:\bfree\b|\$0\b|0元|免费领|永久免费|白嫖|零撸|0撸|免费额度|赠送\s*\$\d+)",
    re.IGNORECASE,
)

RISK_LEVELS_ORDERED = ("NONE", "L1", "L2", "L3", "L4")

_PERIOD_CN_LABELS: dict[str, str] = {
    "month": "月付",
    "quarter": "季付",
    "halfyear": "半年付",
    "year": "年付",
    "biennial": "两年付",
    "triennial": "三年付",
    "unknown": "未知周期",
}

_CURRENCY_SYMBOL_MAP: dict[str, tuple[str, bool]] = {
    "CAD$": ("CAD", True),
    "C$": ("CAD", False),
    "CA$": ("CAD", False),
    "CAD": ("CAD", True),
    "加元": ("CAD", False),
    "加币": ("CAD", False),
    "HKD$": ("HKD", True),
    "HK$": ("HKD", False),
    "HKD": ("HKD", True),
    "港币": ("HKD", False),
    "港元": ("HKD", False),
    "AUD$": ("AUD", True),
    "A$": ("AUD", False),
    "AU$": ("AUD", False),
    "AUD": ("AUD", True),
    "澳元": ("AUD", False),
    "SGD$": ("SGD", True),
    "S$": ("SGD", False),
    "SG$": ("SGD", False),
    "SGD": ("SGD", True),
    "新元": ("SGD", False),
    "坡币": ("SGD", False),
    "TWD$": ("TWD", True),
    "NT$": ("TWD", False),
    "TWD": ("TWD", True),
    "新台币": ("TWD", False),
    "台币": ("TWD", False),
    "NZD$": ("NZD", True),
    "NZ$": ("NZD", False),
    "NZD": ("NZD", True),
    "纽元": ("NZD", False),
    "新西兰元": ("NZD", False),
    "USD$": ("USD", True),
    "US$": ("USD", False),
    "$": ("USD", False),
    "USD": ("USD", True),
    "美元": ("USD", False),
    "美金": ("USD", False),
    "刀": ("USD", False),
    "€": ("EUR", False),
    "EUR": ("EUR", True),
    "欧元": ("EUR", False),
    "欧": ("EUR", False),
    "£": ("GBP", False),
    "GBP": ("GBP", True),
    "英镑": ("GBP", False),
    "镑": ("GBP", False),
    "CN¥": ("CNY", False),
    "CN￥": ("CNY", False),
    "¥": ("CNY", False),
    "￥": ("CNY", False),
    "CNY": ("CNY", True),
    "RMB": ("CNY", True),
    "人民币": ("CNY", False),
    "元": ("CNY", False),
    "块": ("CNY", False),
    "JP¥": ("JPY", False),
    "JP￥": ("JPY", False),
    "JPY": ("JPY", True),
    "日元": ("JPY", False),
    "円": ("JPY", False),
}


def _safe_int(val: Any, default: int) -> int:
    if val is None or isinstance(val, bool):
        return default
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def _safe_float(val: Any, default: float) -> float:
    if val is None or isinstance(val, bool):
        return default
    try:
        fv = float(val)
    except (TypeError, ValueError):
        return default
    return fv if math.isfinite(fv) else default


def is_airport_fault_signal(title: str, content: str) -> bool:
    """Return True only when text contains genuine outage/runaway/fault signals."""
    return bool(AIRPORT_FAULT_RE.search(f"{title or ''}\n{content or ''}"))


def _downgrade_risk_level(risk_level: str) -> str:
    idx = RISK_LEVELS_ORDERED.index(risk_level) if risk_level in RISK_LEVELS_ORDERED else 0
    if idx <= 1:
        return risk_level
    return RISK_LEVELS_ORDERED[idx - 1]


def strip_aff_and_canonicalize(url: str) -> tuple[str, bool]:
    """Validate http(s) scheme, strip pure AFF/tracking params safely, and canonicalize URL."""
    raw = CONTROL_CHAR_RE.sub("", str(url or "").strip())
    if not raw:
        return "", False

    try:
        parts = urlsplit(raw)
    except ValueError:
        return "", False

    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        return "", False
    if not parts.netloc:
        return "", False

    netloc = parts.netloc.lower()
    if scheme == "http" and netloc.endswith(":80"):
        netloc = netloc[:-3]
    elif scheme == "https" and netloc.endswith(":443"):
        netloc = netloc[:-4]

    path = re.sub(r"/{2,}", "/", parts.path or "/")
    if path != "/" and path.endswith("/"):
        path = path[:-1]

    is_aff_path = bool(AFF_PATH_RE.search(path))
    is_aff = is_aff_path

    kept_params: list[tuple[str, str]] = []
    for k, v in parse_qsl(parts.query, keep_blank_values=False):
        k_lower = k.lower()
        v_lower = v.lower()
        if k_lower.startswith("utm_"):
            if k_lower == "utm_medium" and ("aff" in v_lower or "cps" in v_lower or "promo" in v_lower):
                is_aff = True
            continue
        if k_lower in PURE_AFF_QUERY_KEYS:
            is_aff = True
            continue
        if k_lower in PATH_SCOPED_AFF_KEYS and is_aff_path:
            is_aff = True
            continue
        if k_lower in TRACKING_QUERY_KEYS:
            continue
        kept_params.append((k, v))

    kept_params.sort(key=lambda kv: (kv[0].lower(), kv[1]))
    clean_query = urlencode(kept_params, doseq=True)
    canonical = urlunsplit((scheme, netloc, path, clean_query, ""))
    return canonical, is_aff


def _normalize_text_for_fp(text: str) -> str:
    cleaned = PREFIX_NOISE_RE.sub("", str(text or ""))
    cleaned = URL_IN_TEXT_RE.sub(" ", cleaned)
    cleaned = PRICE_DECIMAL_RE.sub(r"\1", cleaned)
    cleaned = cleaned.lower()
    cleaned = NON_WORD_RE.sub("", cleaned)
    return cleaned


def compute_fingerprint(title: str, content: str, canonical_url: str) -> str:
    """Compute a stable deduplication fingerprint resilient to punctuation/price/repost jitter."""
    norm_title = _normalize_text_for_fp(title)
    norm_body = _normalize_text_for_fp(content)
    core_text = norm_title[:96] if len(norm_title) >= 12 else (norm_title + norm_body)[:120]

    url_part = ""
    if canonical_url:
        parsed = urlsplit(str(canonical_url))
        host = parsed.netloc.lower()
        if host and not any(host == h or host.endswith("." + h) for h in AGGREGATOR_HOSTS):
            url_part = f"{host}{parsed.path}?{parsed.query}" if parsed.query else f"{host}{parsed.path}"

    payload = f"url:{url_part}|txt:{core_text}" if url_part else f"txt:{core_text}"
    if not payload.strip("url:txt:|"):
        payload = str(canonical_url or title or content or "empty")
    return hashlib.sha256(payload.encode("utf-8", errors="ignore")).hexdigest()[:32]


def _normalize_currency_token(token: Optional[str]) -> tuple[str, bool]:
    raw = str(token or "").strip()
    if not raw:
        return "", False
    upper = raw.upper()
    if upper in _CURRENCY_SYMBOL_MAP:
        return _CURRENCY_SYMBOL_MAP[upper]
    if raw in _CURRENCY_SYMBOL_MAP:
        return _CURRENCY_SYMBOL_MAP[raw]
    return "", False


def _resolve_currency(
    p_tok: Optional[str],
    s_tok: Optional[str],
    t_tok: Optional[str],
    line: str,
) -> str:
    p_cur, p_iso = _normalize_currency_token(p_tok)
    s_cur, s_iso = _normalize_currency_token(s_tok)
    t_cur, t_iso = _normalize_currency_token(t_tok)

    # Explicit ISO codes (e.g. C$5 CAD, $5 CAD, €5 EUR, ¥500 / Monthly JPY) win over ambiguous symbols
    if s_cur and s_iso:
        return s_cur
    if t_cur and t_iso:
        return t_cur
    if p_cur and p_iso:
        return p_cur
    if t_cur:
        return t_cur
    if p_tok and p_tok.strip() in ("¥", "￥") and JPY_LINE_HINT_RE.search(line):
        return "JPY"
    if s_cur:
        return s_cur
    if p_cur:
        return p_cur
    return "USD"


def _period_multiplier(unit_raw: str) -> tuple[Optional[float], str]:
    """Return (annual_multiplier, canonical_period). Never defaults unknown period to year."""
    u = re.sub(r"\s+", " ", str(unit_raw or "").strip().lower())
    if not u:
        return None, "unknown"

    # Triennial (check before annual/year)
    if (
        "triennial" in u
        or re.fullmatch(r"3\s*(?:years?|yrs?)", u)
        or re.fullmatch(r"36\s*(?:months?|mos?)", u)
        or re.fullmatch(r"(?:三|3)\s*年付?", u)
    ):
        return 1.0 / 3.0, "triennial"

    # Biennial (check before annual/year)
    if (
        "biennial" in u
        or re.fullmatch(r"2\s*(?:years?|yrs?)", u)
        or re.fullmatch(r"24\s*(?:months?|mos?)", u)
        or re.fullmatch(r"(?:两|兩|二|2)\s*年付?", u)
    ):
        return 0.5, "biennial"

    # Semi-annual / Half-year (check before annual/year)
    if (
        "semi" in u
        or "half" in u
        or re.fullmatch(r"6\s*(?:months?|mos?)", u)
        or "半年" in u
    ):
        return 2.0, "halfyear"

    # Quarterly
    if (
        "quarter" in u
        or u in ("qtr", "q")
        or re.fullmatch(r"3\s*(?:months?|mos?)", u)
        or "季" in u
    ):
        return 4.0, "quarter"

    # Monthly
    if (
        u in ("m", "mo", "mos", "month", "monthly", "p/m", "pm")
        or "月" in u
    ):
        return 12.0, "month"

    # Annual / Yearly
    if (
        u in ("y", "yr", "yrs", "year", "yearly", "annual", "annually")
        or re.fullmatch(r"1\s*(?:year|yr)", u)
        or re.fullmatch(r"12\s*(?:months?|mos?)", u)
        or re.fullmatch(r"(?:一|1)\s*年付?", u)
        or "年" in u
    ):
        return 1.0, "year"

    return None, "unknown"


def _format_discount_label(factor: float) -> str:
    fold = round(factor * 10.0, 2)
    if abs(fold - round(fold)) < 1e-6:
        return f"{int(round(fold))}折"
    return f"{fold:g}折"


def _extract_discount_info(text: str) -> Optional[dict[str, Any]]:
    """Extract discount factor from coupon/promo lines or text without turning % into a price."""
    lines = str(text or "").splitlines()
    ordered_lines = [ln for ln in lines if COUPON_LINE_LABEL_RE.search(ln)] + [
        ln for ln in lines if not COUPON_LINE_LABEL_RE.search(ln)
    ]

    for ln in ordered_lines:
        pct_m = PCT_OFF_RE.search(ln)
        cn_m = CN_DISCOUNT_RE.search(ln)
        factor: Optional[float] = None
        raw_parts: list[str] = []

        if pct_m:
            try:
                pct = float(pct_m.group(1))
            except ValueError:
                pct = 0.0
            if 0.0 < pct < 95.0:
                factor = 1.0 - (pct / 100.0)
                raw_parts.append(pct_m.group(0).strip())

        if cn_m:
            try:
                val = float(cn_m.group(1))
            except ValueError:
                val = 0.0
            cn_factor: Optional[float] = None
            if 0.5 <= val < 10.0:
                cn_factor = val / 10.0
            elif 10.0 < val < 100.0:
                cn_factor = val / 100.0
            if cn_factor is not None and 0.05 <= cn_factor < 1.0:
                if factor is None:
                    factor = cn_factor
                raw_parts.append(cn_m.group(0).strip())

        if factor is not None and 0.05 <= factor < 1.0:
            raw_val = (
                COUPON_LINE_LABEL_RE.sub("", ln).strip()
                if COUPON_LINE_LABEL_RE.search(ln)
                else " / ".join(raw_parts)
            )
            return {
                "raw": raw_val[:80],
                "factor": round(factor, 4),
                "label": _format_discount_label(factor),
                "applied": False,
            }

    return None


def extract_stock_status(
    title: str,
    content: str,
    source_type: str = "",
) -> dict[str, Any]:
    """Parse inventory/stock status from labeled fields and full text.

    Standalone 'N'/'No'/'否' or '0' is treated as out_of_stock and NEVER as in_stock.
    Negative integers (e.g. WHMCS '-1' unlimited) remain 'unknown' rather than false OOS.
    """
    text = f"{title or ''}\n{content or ''}"
    seen_lines: set[str] = set()
    labeled_unknown_raw = ""

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line in seen_lines:
            continue
        seen_lines.add(line)

        m = STOCK_LINE_RE.match(line)
        if not m:
            continue
        val = m.group(1).strip()
        if not val:
            continue

        if STOCK_VAL_OOS_ZERO_RE.match(val):
            return {"status": "out_of_stock", "raw": line, "quantity": 0}
        if STOCK_VAL_OOS_NO_RE.match(val) or STOCK_VAL_OOS_WORD_RE.search(val):
            return {"status": "out_of_stock", "raw": line, "quantity": None}

        qty_m = STOCK_VAL_IN_QTY_RE.match(val)
        if qty_m:
            return {"status": "in_stock", "raw": line, "quantity": int(qty_m.group(1))}
        if STOCK_VAL_IN_WORD_RE.match(val):
            return {"status": "in_stock", "raw": line, "quantity": None}

        if not labeled_unknown_raw:
            labeled_unknown_raw = line

    # WHMCS monitor emits alerts only after confirming restock; avoid false OOS from prose
    if str(source_type or "").lower() != "whmcs":
        oos_m = STOCK_TEXT_OOS_RE.search(text)
        if oos_m:
            matched_raw = oos_m.group(0).strip()
            qty = 0 if matched_raw.startswith("0") else None
            return {"status": "out_of_stock", "raw": matched_raw, "quantity": qty}

    in_m = STOCK_TEXT_IN_RE.search(text)
    if in_m:
        return {"status": "in_stock", "raw": in_m.group(0).strip(), "quantity": None}

    return {"status": "unknown", "raw": labeled_unknown_raw, "quantity": None}


def extract_and_normalize_price(
    title: str,
    content: str,
    exchange_rates: Optional[dict[str, float]] = None,
) -> Optional[dict[str, Any]]:
    """Extract VPS/deal price with multi-currency & period support and normalize to annual_usd.

    If billing period cannot be determined, period='unknown' and period_known=False (never
    silently treated as annual).
    """
    rates = dict(DEFAULT_EXCHANGE_RATES)
    if isinstance(exchange_rates, dict):
        for k, v in exchange_rates.items():
            if v is None or isinstance(v, bool):
                continue
            try:
                fv = float(v)
            except (TypeError, ValueError):
                continue
            if math.isfinite(fv) and fv > 0:
                rates[str(k).upper()] = fv

    text = f"{title or ''}\n{content or ''}"
    discount_info = _extract_discount_info(text)

    candidates: list[dict[str, Any]] = []
    seen_lines: set[str] = set()

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line in seen_lines:
            continue
        seen_lines.add(line)

        on_price_line = bool(PRICE_LINE_LABEL_RE.search(line))

        for m in PRICE_EXPR_RE.finditer(line):
            amt_str = (
                m.group("amt1_a")
                or m.group("amt2_a")
                or m.group("amt1_b")
                or m.group("amt2_b")
                or ""
            )
            try:
                amount = float(amt_str.replace(",", ""))
            except ValueError:
                continue
            if not math.isfinite(amount) or amount <= 0:
                continue

            before_ctx = line[max(0, m.start() - 28):m.start()]
            after_ctx = line[m.end():min(len(line), m.end() + 28)]

            if SETUP_AFTER_RE.search(after_ctx) or SETUP_BEFORE_RE.search(before_ctx):
                continue

            p_cur = m.group("p_cur_a") or m.group("p_cur_b")
            s_cur = (
                m.group("s_cur1_a")
                or m.group("s_cur2_a")
                or m.group("s_cur1_b")
                or m.group("s_cur2_b")
            )
            t_cur = m.group("t_cur_a") or m.group("t_cur_b")
            currency = _resolve_currency(p_cur, s_cur, t_cur, line)
            rate = rates.get(currency)
            if not rate or not math.isfinite(rate) or rate <= 0:
                continue

            prefix_period_raw = m.group("p_per") or ""
            suffix_period_raw = (
                m.group("s_per_en")
                or m.group("s_per_short")
                or m.group("s_per_cn")
                or ""
            )

            mult: Optional[float] = None
            period = "unknown"
            if prefix_period_raw:
                mult, period = _period_multiplier(prefix_period_raw)
            if mult is None and suffix_period_raw:
                mult, period = _period_multiplier(suffix_period_raw)

            period_known = mult is not None and period != "unknown"
            annual_native: Optional[float] = None
            annual_usd: Optional[float] = None
            monthly_usd: Optional[float] = None

            if period_known and mult is not None:
                annual_native_exact = amount * mult
                annual_usd_exact = annual_native_exact / rate
                if not math.isfinite(annual_usd_exact) or annual_usd_exact < 0.5 or annual_usd_exact > 10000.0:
                    continue
                annual_native = round(annual_native_exact, 2)
                annual_usd = round(annual_usd_exact, 2)
                monthly_usd = round(annual_usd_exact / 12.0, 2)
            else:
                native_usd_exact = amount / rate
                if not math.isfinite(native_usd_exact) or native_usd_exact < 0.1 or native_usd_exact > 10000.0:
                    continue

            is_original = bool(ORIGINAL_PRICE_BEFORE_RE.search(before_ctx))
            is_discounted = bool(DISCOUNTED_PRICE_BEFORE_RE.search(before_ctx))

            candidates.append(
                {
                    "annual_usd": annual_usd,
                    "annual_native": annual_native,
                    "monthly_usd": monthly_usd,
                    "raw_price": m.group(0).strip(),
                    "currency": currency,
                    "amount": amount,
                    "period": period,
                    "period_known": period_known,
                    "on_price_line": on_price_line,
                    "is_original": is_original,
                    "is_discounted": is_discounted,
                }
            )

    if not candidates:
        return None

    # Selection priority:
    # 1. Known billing period over unknown period
    known_candidates = [c for c in candidates if c["period_known"]]
    pool = known_candidates if known_candidates else candidates

    # 2. Prefer explicit '价格:' / 'Price:' labeled lines when available
    price_line_pool = [c for c in pool if c["on_price_line"]]
    if price_line_pool:
        pool = price_line_pool

    # 3. Prefer discounted/current price over explicitly marked '原价'/'折前' price
    discounted_pool = [c for c in pool if c["is_discounted"]]
    if discounted_pool:
        pool = discounted_pool
    else:
        non_original_pool = [c for c in pool if not c["is_original"]]
        if non_original_pool:
            pool = non_original_pool

    # 4. Among remaining valid choices (e.g. '$5/mo or $50/yr'), pick lowest annualized USD
    if known_candidates:
        pool.sort(key=lambda c: float(c["annual_usd"]))
    else:
        pool.sort(key=lambda c: float(c["amount"]) / rates.get(c["currency"], 1.0))

    best = pool[0]

    coupon_out: Optional[dict[str, Any]] = None
    effective_annual_usd = best["annual_usd"]

    if discount_info is not None:
        coupon_out = dict(discount_info)
        # Only apply discount automatically when the selected price is explicitly pre-discount
        # and no post-discount price was given; never double-discount or assume pre-discount.
        if (
            best["period_known"]
            and best["annual_usd"] is not None
            and best["is_original"]
            and not best["is_discounted"]
        ):
            coupon_out["applied"] = True
            effective_annual_usd = round(float(best["annual_usd"]) * float(coupon_out["factor"]), 2)

    return {
        "currency": best["currency"],
        "amount": best["amount"],
        "period": best["period"],
        "period_known": best["period_known"],
        "annual_native": best["annual_native"],
        "annual_usd": best["annual_usd"],
        "monthly_usd": best["monthly_usd"],
        "effective_annual_usd": effective_annual_usd,
        "raw_price": best["raw_price"],
        "coupon": coupon_out,
        "parser_version": PRICE_PARSER_VERSION,
    }


def _match_keywords(text_lower: str, keywords: list[str]) -> list[str]:
    hits: list[str] = []
    for kw in keywords:
        clean = str(kw).strip()
        if clean and clean.lower() in text_lower:
            hits.append(clean)
    return hits


def _match_keywords_boundary(text_lower: str, keywords: list[str]) -> list[str]:
    """Boundary-aware keyword match for ASCII alphanumeric tokens (avoids GIAVPS->gia, 19929->9929)."""
    hits: list[str] = []
    for kw in keywords:
        clean = str(kw).strip()
        if not clean:
            continue
        low = clean.lower()
        if low not in text_lower:
            continue
        start_ascii = low[0].isascii() and low[0].isalnum()
        end_ascii = low[-1].isascii() and low[-1].isalnum()
        if start_ascii or end_ascii:
            pat = (
                (r"(?<![a-z0-9])" if start_ascii else "")
                + re.escape(low)
                + (r"(?![a-z0-9])" if end_ascii else "")
            )
            if re.search(pat, text_lower):
                hits.append(clean)
        else:
            hits.append(clean)
    return hits


def infer_price_identity(
    title: str,
    content: str,
    canonical_url: str,
    rules: dict[str, Any],
) -> tuple[str, str]:
    """Infer normalized (merchant, route) pair for 90-day historical price tracking."""
    safe_rules = rules if isinstance(rules, dict) else {}
    text_lower = f"{title or ''}\n{content or ''}".lower()
    vendor_hits = _match_keywords_boundary(text_lower, safe_rules.get("vps_trusted_vendors") or [])
    line_hits = _match_keywords_boundary(text_lower, safe_rules.get("vps_line_keywords") or [])

    merchant = vendor_hits[0].lower() if vendor_hits else ""
    if not merchant and canonical_url:
        host = urlsplit(str(canonical_url)).netloc.lower()
        if host and not any(host == h or host.endswith("." + h) for h in AGGREGATOR_HOSTS):
            parts = host.split(".")
            merchant = parts[-2] if len(parts) >= 2 else host

    route = line_hits[0].lower() if line_hits else "general"
    return merchant, route


def infer_price_plan_key(
    title: str,
    content: str,
    canonical_url: str,
    rules: dict[str, Any],
) -> str:
    """Infer a fine-grained plan key (merchant|route|product_or_spec) for history isolation."""
    merchant, route = infer_price_identity(title, content, canonical_url, rules)
    base = f"{merchant or 'unknown'}|{route or 'general'}"
    text = f"{title or ''}\n{content or ''}"
    for raw_line in text.splitlines():
        m = PRODUCT_LINE_RE.match(raw_line.strip())
        if m:
            prod = re.sub(r"\s+", " ", m.group(1).strip()).lower()[:64]
            if prod:
                return f"{base}|{prod}"
    return base


def _match_configured_airport(
    text_lower: str,
    source_name_lower: str,
    airports_cfg: list[dict[str, Any]],
) -> Optional[dict[str, Any]]:
    for ap in airports_cfg:
        if not isinstance(ap, dict):
            continue
        name = str(ap.get("name") or "").strip()
        if name and name.lower() in text_lower:
            return ap
        official_tg = str(ap.get("official_tg") or "").strip().lstrip("@").lower()
        if official_tg and (official_tg in source_name_lower or official_tg in text_lower):
            return ap
        homepage = str(ap.get("homepage") or "").strip()
        if homepage:
            host = urlsplit(homepage).netloc.lower()
            if host and host in text_lower:
                return ap
        for kw in ap.get("keywords") or []:
            kw_clean = str(kw).strip().lower()
            if kw_clean and kw_clean in text_lower:
                return ap
    return None


def _select_canonical_url(item_dict: dict[str, Any]) -> tuple[str, str, bool]:
    raw_url = str(item_dict.get("url") or "").strip()
    canonical_main, is_aff_main = strip_aff_and_canonicalize(raw_url)
    safe_raw_url = raw_url if canonical_main else ""
    is_aff = is_aff_main

    ext_urls = item_dict.get("external_urls") or []
    best_merchant_url = ""
    for candidate in ext_urls:
        c_url, c_aff = strip_aff_and_canonicalize(str(candidate))
        if c_aff:
            is_aff = True
        if c_url and not best_merchant_url:
            host = urlsplit(c_url).netloc.lower()
            if host and not any(host == h or host.endswith("." + h) for h in AGGREGATOR_HOSTS):
                best_merchant_url = c_url

    return safe_raw_url, (best_merchant_url or canonical_main), is_aff


def _detect_category(
    text: str,
    text_lower: str,
    category_hint: str,
    matched_airport: Optional[dict[str, Any]],
    rules: dict[str, Any],
) -> str:
    if matched_airport is not None:
        return "airport"

    airport_kws = rules.get("airport_keywords") or []
    airport_hits = _match_keywords(text_lower, airport_kws)
    vps_hits = (
        _match_keywords(text_lower, rules.get("vps_line_keywords") or [])
        + _match_keywords(text_lower, rules.get("vps_trusted_vendors") or [])
        + _match_keywords(text_lower, rules.get("vps_promo_keywords") or [])
    )
    deal_hits = _match_keywords(text_lower, rules.get("deal_high_value_keywords") or [])

    if category_hint == "airport" and (airport_hits or AIRPORT_FAULT_RE.search(text)):
        return "airport"
    if len(airport_hits) >= 2 and AIRPORT_FAULT_RE.search(text):
        return "airport"
    if airport_hits and any(w in text_lower for w in ("机场", "订阅", "梯子", "跑路", "拔线", "删群")):
        return "airport"

    if vps_hits or VPS_SPEC_RE.search(text):
        if deal_hits and not VPS_SPEC_RE.search(text) and category_hint == "deal":
            return "deal"
        return "vps"

    if deal_hits or FREE_DEAL_RE.search(text):
        return "deal"

    if category_hint in ("airport", "vps", "deal"):
        return category_hint
    return "deal"


def _evaluate_airport_risk(
    text: str,
    text_lower: str,
    matched_airport: Optional[dict[str, Any]],
    rules: dict[str, Any],
    db_stats: dict[str, Any],
) -> tuple[str, int, list[str], bool]:
    reasons: list[str] = []
    is_priority = bool(matched_airport and matched_airport.get("is_priority"))

    crypto_kws = rules.get("airport_l4_crypto_keywords") or [
        "仅支持USDT", "只收USDT", "仅收USDT", "只支持虚拟币", "仅限虚拟币", "只收虚拟币", "only usdt"
    ]
    group_kws = rules.get("airport_l4_group_keywords") or [
        "删群", "解散群", "全员禁言", "关闭群聊", "改名换壳", "换壳重开", "频道消失", "跑路实锤", "彻底跑路", "清退跑路"
    ]
    promo_kws = rules.get("airport_l4_promo_keywords") or [
        "永久套餐", "终身套餐", "永久不限流", "极低价永久", "买一送一", "超低价年付", "史低年付"
    ]
    maint_kws = rules.get("airport_maintenance_keywords") or [
        "例行维护", "正常维护", "维护公告", "维护通知", "线路维护", "系统升级", "升级维护", "预计恢复", "scheduled maintenance"
    ]

    crypto_hits = _match_keywords(text_lower, crypto_kws)
    group_hits = _match_keywords(text_lower, group_kws)
    promo_hits = _match_keywords(text_lower, promo_kws)
    maint_hits = _match_keywords(text_lower, maint_kws)
    fault_hit = bool(AIRPORT_FAULT_RE.search(text))

    indep_fault_sources = _safe_int(db_stats.get("recent_independent_sources"), 0)
    has_official_maintenance = bool(db_stats.get("official_maintenance_notice") or maint_hits)

    probe = db_stats.get("airport_probe") or {}
    probe_status = str(probe.get("health_status") or "").lower()
    consecutive_failures = _safe_int(probe.get("consecutive_failures"), 0)
    homepage_ok = probe.get("homepage_ok")
    sub_ok = probe.get("sub_ok")
    node_count = _safe_int(probe.get("node_count", -1), -1) if probe else -1
    baseline_nodes = _safe_float(probe.get("baseline_node_count"), -1.0) if probe else -1.0
    ssl_days_left = probe.get("ssl_days_left")
    notice_ratio = _safe_float(probe.get("announcement_node_ratio"), 0.0)
    fake_nodes_detected = bool(probe.get("fake_nodes_detected"))
    core_regions_zeroed = list(probe.get("core_regions_zeroed") or [])

    node_dropped = (
        baseline_nodes >= 4.0
        and node_count >= 0
        and node_count < baseline_nodes * 0.5
    )
    high_notice_nodes = notice_ratio >= 0.6 and node_count > 0

    # cf_protected is explicitly exempted from probe_abnormal
    probe_abnormal = (
        probe_status in ("down", "degraded")
        or node_dropped
        or high_notice_nodes
        or fake_nodes_detected
        or bool(core_regions_zeroed)
    )

    dual_outage = bool(
        AIRPORT_DUAL_OUTAGE_RE.search(text)
        or (
            probe_status == "down"
            and homepage_ok is False
            and (sub_ok is False or not (matched_airport or {}).get("sub_url"))
        )
    )

    l4_dimensions: list[str] = []
    if crypto_hits:
        l4_dimensions.append(f"仅收虚拟币({crypto_hits[0]})")
    if group_hits:
        l4_dimensions.append(f"删群/换壳/实锤({group_hits[0]})")
    if dual_outage:
        l4_dimensions.append("官网与订阅双失联")
    if promo_hits:
        l4_dimensions.append(f"异常低价/永久套餐({promo_hits[0]})")
    if high_notice_nodes:
        l4_dimensions.append(f"订阅大面积公告伪节点({int(notice_ratio * 100)}%)")
    if fake_nodes_detected:
        l4_dimensions.append("订阅假地址/回环节点")

    if probe_status == "down":
        reasons.append(f"主动探活失联(连续{max(1, consecutive_failures)}次)")
    elif probe_status == "degraded":
        reasons.append("主动探活异常/降级")
    elif probe_status == "cf_protected":
        reasons.append("官网CF盾豁免")

    if fake_nodes_detected:
        reasons.append("检测到回环/假地址节点")
    if core_regions_zeroed:
        reasons.append(f"核心地区节点清零({','.join(core_regions_zeroed)})")
    if node_dropped:
        reasons.append(f"订阅节点较7日中位数骤降({int(baseline_nodes)}->{node_count})")
    if ssl_days_left is not None and _safe_int(ssl_days_left, 999) <= 3:
        reasons.append(f"SSL证书异常(剩余{ssl_days_left}天)")
    if indep_fault_sources >= 2:
        reasons.append(f"24h独立故障源印证({indep_fault_sources}个)")

    risk_level = "L1"
    score = 70 if is_priority else 45

    if len(l4_dimensions) >= 2:
        risk_level = "L4"
        score = 98 if is_priority else 92
        reasons.insert(0, "命中多维L4跑路信号:" + "+".join(l4_dimensions[:3]))
    elif dual_outage and consecutive_failures >= 3 and indep_fault_sources >= 3:
        risk_level = "L4"
        score = 100 if is_priority else 94
        reasons.insert(0, "官网与订阅持续双失联且多源印证")
    elif fake_nodes_detected:
        risk_level = "L3"
        score = 95 if is_priority else 88
    elif (probe_abnormal and indep_fault_sources >= 2) or (indep_fault_sources >= 3 and fault_hit):
        risk_level = "L3"
        score = 94 if is_priority else 85
        if not reasons:
            reasons.append("多源故障交叉印证高危失联")
    elif probe_abnormal or (indep_fault_sources >= 2 and fault_hit) or group_hits:
        risk_level = "L2"
        score = 82 if is_priority else 68
        if group_hits:
            reasons.insert(0, f"单维高危舆情({group_hits[0]})")
        elif not reasons:
            reasons.append("探活或社区故障预警")
    else:
        risk_level = "L1"
        if promo_hits:
            reasons.append(f"单维促销信号观察({promo_hits[0]}，不单独判L4)")
        elif not reasons:
            reasons.append("单源故障/舆情观察")

    hard_exit_scam = bool((group_hits and (crypto_hits or dual_outage)) or fake_nodes_detected)
    if has_official_maintenance and not hard_exit_scam and risk_level in ("L2", "L3", "L4"):
        old_level = risk_level
        risk_level = _downgrade_risk_level(risk_level)
        score = max(35, score - 18)
        reasons.append(f"官方正常维护公告降级({old_level}->{risk_level})")

    is_fault = bool(fault_hit or probe_abnormal or risk_level in ("L2", "L3", "L4"))
    return risk_level, score, reasons, is_fault


def classify_and_score(
    item_dict: dict[str, Any],
    config: dict[str, Any],
    db_stats: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Classify item into airport/vps/deal, compute score/risk_level/historical-low, and normalize fields."""
    safe_item = item_dict if isinstance(item_dict, dict) else {}
    safe_cfg = config if isinstance(config, dict) else {}
    stats = db_stats if isinstance(db_stats, dict) else {}
    rules = safe_cfg.get("rules") if isinstance(safe_cfg.get("rules"), dict) else {}
    airports_cfg = safe_cfg.get("airports") if isinstance(safe_cfg.get("airports"), list) else []

    title = str(safe_item.get("title") or "").strip()
    content = str(safe_item.get("content") or "").strip()
    source_type = str(safe_item.get("source_type") or "unknown").strip()
    source_name = str(safe_item.get("source_name") or "unknown").strip()
    author = str(safe_item.get("author") or "").strip()[:120]
    category_hint = str(safe_item.get("category_hint") or "auto").strip().lower()
    published_at = _safe_int(safe_item.get("published_at"), int(time.time())) or int(time.time())

    if not title and content:
        title = content.splitlines()[0].strip()[:120]

    raw_url, canonical_url, url_is_aff = _select_canonical_url(safe_item)
    combined_text = f"{title}\n{content}"
    text_lower = combined_text.lower()
    source_lower = source_name.lower()

    is_aff = bool(url_is_aff or AFF_TEXT_RE.search(combined_text))
    fingerprint = compute_fingerprint(title, content, canonical_url)

    matched_airport = _match_configured_airport(text_lower, source_lower, airports_cfg)
    airport_name = str(matched_airport.get("name") or "") if matched_airport else ""

    category = _detect_category(
        text=combined_text,
        text_lower=text_lower,
        category_hint=category_hint,
        matched_airport=matched_airport,
        rules=rules,
    )

    block_keywords = list(rules.get("block_keywords") or []) + list(stats.get("extra_block_keywords") or [])
    blocked_sources = [str(s).lower() for s in (stats.get("extra_blocked_sources") or [])]

    realtime_threshold = _safe_int(rules.get("realtime_score_threshold"), 80)
    digest_threshold = _safe_int(rules.get("digest_score_threshold"), 60)

    block_hits = _match_keywords(text_lower, block_keywords)
    is_blocked_source = any(bs and (bs == source_lower or bs in source_lower) for bs in blocked_sources)
    if stats.get("muted_by_rule") or block_hits or is_blocked_source:
        reason = (
            f"命中屏蔽词:{','.join(block_hits[:3])}"
            if block_hits
            else "命中动态屏蔽规则"
        )
        return {
            "category": category,
            "source_type": source_type,
            "source_name": source_name,
            "author": author,
            "title": title,
            "content": content,
            "url": raw_url,
            "canonical_url": canonical_url,
            "fingerprint": fingerprint,
            "score": 0,
            "risk_level": "NONE",
            "is_aff": is_aff,
            "is_priority": False,
            "is_fault": False,
            "is_historical_low": False,
            "price_info": None,
            "price_merchant": "",
            "price_route": "",
            "price_plan_key": "",
            "price_eligible_for_history": False,
            "stock_status": "unknown",
            "stock_raw": "",
            "stock_quantity": None,
            "is_out_of_stock": False,
            "muted": True,
            "published_at": published_at,
            "reason": reason,
            "airport_name": airport_name,
            "should_push_realtime": False,
            "should_include_digest": False,
        }

    priority_hits = _match_keywords(text_lower, rules.get("priority_keywords") or [])
    is_priority = bool(
        safe_item.get("is_priority")
        or (matched_airport and matched_airport.get("is_priority"))
        or priority_hits
    )

    if category == "airport":
        risk_level, score, reasons, is_fault = _evaluate_airport_risk(
            text=combined_text,
            text_lower=text_lower,
            matched_airport=matched_airport,
            rules=rules,
            db_stats=stats,
        )
        if is_aff and risk_level == "L1":
            aff_penalty = _safe_int(rules.get("aff_penalty"), -20)
            score = max(0, score + aff_penalty)
            reasons.append("含推广特征降权")

        should_realtime = (
            risk_level in ("L3", "L4")
            or (is_priority and risk_level == "L2")
            or score >= realtime_threshold
        )
        should_digest = (not should_realtime) and (
            risk_level in ("L2", "L3", "L4") or score >= digest_threshold
        )
        return {
            "category": "airport",
            "source_type": source_type,
            "source_name": source_name,
            "author": author,
            "title": title,
            "content": content,
            "url": raw_url,
            "canonical_url": canonical_url,
            "fingerprint": fingerprint,
            "score": max(0, min(100, int(score))),
            "risk_level": risk_level,
            "is_aff": is_aff,
            "is_priority": is_priority,
            "is_fault": is_fault,
            "is_historical_low": False,
            "price_info": None,
            "price_merchant": "",
            "price_route": "",
            "price_plan_key": "",
            "price_eligible_for_history": False,
            "stock_status": "unknown",
            "stock_raw": "",
            "stock_quantity": None,
            "is_out_of_stock": False,
            "muted": False,
            "published_at": published_at,
            "reason": "; ".join(reasons),
            "airport_name": airport_name,
            "should_push_realtime": should_realtime,
            "should_include_digest": should_digest,
        }

    # VPS / Deal scoring (0 - 100)
    score = 35
    reasons: list[str] = []
    exchange_rates = rules.get("exchange_rates") or safe_cfg.get("exchange_rates")
    price_info = extract_and_normalize_price(title, content, exchange_rates=exchange_rates)
    price_merchant, price_route = infer_price_identity(title, content, canonical_url, rules)
    price_plan_key = infer_price_plan_key(title, content, canonical_url, rules)
    stock_info = extract_stock_status(title, content, source_type=source_type)
    stock_status = str(stock_info.get("status") or "unknown")
    stock_raw = str(stock_info.get("raw") or "")
    stock_quantity = stock_info.get("quantity")
    is_out_of_stock = stock_status == "out_of_stock"
    is_historical_low = False

    if source_type == "whmcs":
        score += 45
        reasons.append("WHMCS直连补货确认+45")

    if category == "vps":
        line_hits = _match_keywords_boundary(text_lower, rules.get("vps_line_keywords") or [])
        if line_hits:
            bonus = min(30, 20 + (len(line_hits) - 1) * 5)
            score += bonus
            reasons.append(f"优质线路({','.join(line_hits[:3])})+{bonus}")

        promo_hits = _match_keywords(text_lower, rules.get("vps_promo_keywords") or [])
        if promo_hits:
            bonus = min(20, 12 + (len(promo_hits) - 1) * 4)
            score += bonus
            reasons.append(f"促销信号({','.join(promo_hits[:3])})+{bonus}")

        vendor_hits = _match_keywords_boundary(text_lower, rules.get("vps_trusted_vendors") or [])
        if vendor_hits:
            score += 15
            reasons.append(f"口碑商家({vendor_hits[0]})+15")

        budget_usd = _safe_float(rules.get("budget_annual_price_usd"), 15.0)
        max_usd = _safe_float(rules.get("max_annual_price_usd"), 35.0)

        if not is_out_of_stock:
            if FREE_DEAL_RE.search(combined_text):
                score += 25
                reasons.append("免费/0元+25")
            elif price_info is not None:
                if not price_info.get("period_known") or price_info.get("effective_annual_usd") is None:
                    reasons.append("价格周期未知，未计入价格分")
                else:
                    eff_usd = float(price_info["effective_annual_usd"])
                    period = str(price_info.get("period") or "year")
                    raw_p = str(price_info.get("raw_price") or "")
                    coupon = price_info.get("coupon") or {}
                    coupon_note = (
                        f"，已按{coupon.get('label')}计算"
                        if coupon.get("applied") and coupon.get("label")
                        else ""
                    )

                    if eff_usd <= budget_usd:
                        score += 25
                        if period == "year":
                            reasons.append(f"低价年付(折合${eff_usd:.2f}/年{coupon_note})+25")
                        else:
                            p_cn = _PERIOD_CN_LABELS.get(period, period)
                            reasons.append(f"低价({p_cn} {raw_p}，折合${eff_usd:.2f}/年{coupon_note})+25")
                    elif eff_usd <= max_usd:
                        score += 15
                        if period == "year":
                            reasons.append(f"合理年付(折合${eff_usd:.2f}/年{coupon_note})+15")
                        else:
                            p_cn = _PERIOD_CN_LABELS.get(period, period)
                            reasons.append(f"合理价({p_cn} {raw_p}，折合${eff_usd:.2f}/年{coupon_note})+15")

                    # 90-day historical low comparison (sample >= 3)
                    price_stats = stats.get("price_stats") or {}
                    sample_cnt = _safe_int(price_stats.get("count"), 0)
                    median_usd = price_stats.get("median_usd")
                    min_usd = price_stats.get("min_usd")
                    if sample_cnt >= 3 and median_usd is not None:
                        med_f = _safe_float(median_usd, -1.0)
                        min_f = _safe_float(min_usd, -1.0)
                        if (med_f > 0 and eff_usd <= med_f * 0.8) or (min_f > 0 and eff_usd <= min_f):
                            is_historical_low = True
                            score += 15
                            reasons.append(f"折合${eff_usd:.2f}/年(90天史低)+15")
    else:
        deal_hits = _match_keywords(text_lower, rules.get("deal_high_value_keywords") or [])
        if deal_hits:
            bonus = min(35, 22 + (len(deal_hits) - 1) * 6)
            score += bonus
            reasons.append(f"高价值羊毛({','.join(deal_hits[:3])})+{bonus}")
        if not is_out_of_stock and FREE_DEAL_RE.search(combined_text):
            score += 20
            reasons.append("免费额度/白嫖+20")

    if priority_hits:
        score += 20
        reasons.append(f"个人关注({','.join(priority_hits[:2])})+20")
    elif safe_item.get("is_priority"):
        score += 15
        reasons.append("重点监控项+15")

    bad_vendor_hits = _match_keywords(text_lower, rules.get("low_reputation_vendors") or [])
    if bad_vendor_hits:
        score -= 40
        reasons.append(f"低信誉扣分({bad_vendor_hits[0]})-40")

    if is_aff:
        aff_penalty = _safe_int(rules.get("aff_penalty"), -20)
        score += aff_penalty
        reasons.append(f"含AFF({aff_penalty})")

    if is_out_of_stock:
        oos_penalty = _safe_int(rules.get("out_of_stock_penalty"), -10)
        if oos_penalty > 0:
            oos_penalty = -oos_penalty
        score += oos_penalty
        if stock_raw:
            reasons.append(f"缺货({stock_raw}){oos_penalty}")
        else:
            reasons.append(f"缺货{oos_penalty}")

    score = max(0, min(100, int(score)))
    # Out-of-stock items are strictly blocked from realtime push (may still enter digest)
    should_realtime = (not is_out_of_stock) and (score >= realtime_threshold)
    should_digest = (not should_realtime) and (score >= digest_threshold)

    price_eligible_for_history = bool(
        price_info is not None
        and price_info.get("period_known")
        and price_info.get("annual_usd") is not None
        and not is_out_of_stock
    )

    return {
        "category": category,
        "source_type": source_type,
        "source_name": source_name,
        "author": author,
        "title": title,
        "content": content,
        "url": raw_url,
        "canonical_url": canonical_url,
        "fingerprint": fingerprint,
        "score": score,
        "risk_level": "NONE",
        "is_aff": is_aff,
        "is_priority": is_priority,
        "is_fault": False,
        "is_historical_low": is_historical_low,
        "price_info": price_info,
        "price_merchant": price_merchant,
        "price_route": price_route,
        "price_plan_key": price_plan_key,
        "price_eligible_for_history": price_eligible_for_history,
        "stock_status": stock_status,
        "stock_raw": stock_raw,
        "stock_quantity": stock_quantity,
        "is_out_of_stock": is_out_of_stock,
        "muted": False,
        "published_at": published_at,
        "reason": "; ".join(reasons) if reasons else "常规收录",
        "airport_name": airport_name,
        "should_push_realtime": should_realtime,
        "should_include_digest": should_digest,
    }
