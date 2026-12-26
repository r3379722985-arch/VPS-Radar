from __future__ import annotations

import hashlib
import re
import time
from typing import Any, Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

DEFAULT_EXCHANGE_RATES: dict[str, float] = {
    "USD": 1.0,
    "CNY": 7.2,
    "EUR": 0.92,
    "GBP": 0.79,
    "HKD": 7.8,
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

_PERIOD_GROUP = r"(yr|year|annual|annually|年|mo|month|monthly|月|quarter|quarterly|季|半年|semi)"

PRICE_PREFIX_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("USD", re.compile(r"(?:\$|usd\s*)(\d+(?:\.\d{1,2})?)\s*(?:/|\s*per\s*|\s*每?)?\s*" + _PERIOD_GROUP + r"?", re.IGNORECASE)),
    ("CNY", re.compile(r"(?:¥|￥|rmb\s*|cny\s*)(\d+(?:\.\d{1,2})?)\s*(?:/|\s*每?)?\s*" + _PERIOD_GROUP + r"?", re.IGNORECASE)),
    ("EUR", re.compile(r"(?:€|eur\s*)(\d+(?:\.\d{1,2})?)\s*(?:/|\s*per\s*|\s*每?)?\s*" + _PERIOD_GROUP + r"?", re.IGNORECASE)),
    ("GBP", re.compile(r"(?:£|gbp\s*)(\d+(?:\.\d{1,2})?)\s*(?:/|\s*per\s*|\s*每?)?\s*" + _PERIOD_GROUP + r"?", re.IGNORECASE)),
)

PRICE_SUFFIX_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("USD", re.compile(r"(\d+(?:\.\d{1,2})?)\s*(?:刀|美元|美金|usd)\s*(?:/|\s*每?)?\s*" + _PERIOD_GROUP + r"?", re.IGNORECASE)),
    ("CNY", re.compile(r"(\d+(?:\.\d{1,2})?)\s*(?:元|块|rmb|cny)\s*(?:/|\s*每?)?\s*" + _PERIOD_GROUP + r"?", re.IGNORECASE)),
    ("EUR", re.compile(r"(\d+(?:\.\d{1,2})?)\s*(?:欧|欧元|eur)\s*(?:/|\s*每?)?\s*" + _PERIOD_GROUP + r"?", re.IGNORECASE)),
    ("GBP", re.compile(r"(\d+(?:\.\d{1,2})?)\s*(?:镑|英镑|gbp)\s*(?:/|\s*每?)?\s*" + _PERIOD_GROUP + r"?", re.IGNORECASE)),
)

FREE_DEAL_RE = re.compile(
    r"(?:\bfree\b|\$0\b|0元|免费领|永久免费|白嫖|零撸|0撸|免费额度|赠送\s*\$\d+)",
    re.IGNORECASE,
)

RISK_LEVELS_ORDERED = ("NONE", "L1", "L2", "L3", "L4")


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
    raw = CONTROL_CHAR_RE.sub("", (url or "").strip())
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
    cleaned = PREFIX_NOISE_RE.sub("", text or "")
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
        parsed = urlsplit(canonical_url)
        host = parsed.netloc.lower()
        if host and not any(host == h or host.endswith("." + h) for h in AGGREGATOR_HOSTS):
            url_part = f"{host}{parsed.path}?{parsed.query}" if parsed.query else f"{host}{parsed.path}"

    payload = f"url:{url_part}|txt:{core_text}" if url_part else f"txt:{core_text}"
    if not payload.strip("url:txt:|"):
        payload = canonical_url or title or content or "empty"
    return hashlib.sha256(payload.encode("utf-8", errors="ignore")).hexdigest()[:32]


def _period_multiplier(unit_raw: str) -> tuple[float, str]:
    u = (unit_raw or "").strip().lower()
    if u in ("mo", "month", "monthly", "月"):
        return 12.0, "month"
    if u in ("quarter", "quarterly", "季"):
        return 4.0, "quarter"
    if u in ("semi", "半年"):
        return 2.0, "halfyear"
    return 1.0, "year"


def extract_and_normalize_price(
    title: str,
    content: str,
    exchange_rates: Optional[dict[str, float]] = None,
) -> Optional[dict[str, Any]]:
    """Extract VPS/deal price in USD/CNY/EUR/GBP and normalize to annual_usd."""
    rates = dict(DEFAULT_EXCHANGE_RATES)
    if exchange_rates:
        for k, v in exchange_rates.items():
            if float(v) > 0:
                rates[str(k).upper()] = float(v)

    text = f"{title or ''}\n{content or ''}"
    candidates: list[dict[str, Any]] = []

    for currency, pattern in PRICE_PREFIX_PATTERNS + PRICE_SUFFIX_PATTERNS:
        rate = rates.get(currency, 1.0)
        for m in pattern.finditer(text):
            try:
                amount = float(m.group(1))
            except ValueError:
                continue
            if amount <= 0:
                continue
            mult, period = _period_multiplier(m.group(2) or "")
            annual_native = amount * mult
            annual_usd = annual_native / rate
            if annual_usd < 1.0 or annual_usd > 3000.0:
                continue
            candidates.append(
                {
                    "annual_usd": round(annual_usd, 2),
                    "raw_price": m.group(0).strip(),
                    "currency": currency,
                    "amount": amount,
                    "period": period,
                }
            )

    if not candidates:
        return None
    candidates.sort(key=lambda c: c["annual_usd"])
    return candidates[0]


def _match_keywords(text_lower: str, keywords: list[str]) -> list[str]:
    hits: list[str] = []
    for kw in keywords:
        clean = str(kw).strip()
        if clean and clean.lower() in text_lower:
            hits.append(clean)
    return hits


def infer_price_identity(
    title: str,
    content: str,
    canonical_url: str,
    rules: dict[str, Any],
) -> tuple[str, str]:
    """Infer normalized (merchant, route) pair for 90-day historical price tracking."""
    text_lower = f"{title or ''}\n{content or ''}".lower()
    vendor_hits = _match_keywords(text_lower, rules.get("vps_trusted_vendors") or [])
    line_hits = _match_keywords(text_lower, rules.get("vps_line_keywords") or [])

    merchant = vendor_hits[0].lower() if vendor_hits else ""
    if not merchant and canonical_url:
        host = urlsplit(canonical_url).netloc.lower()
        if host and not any(host == h or host.endswith("." + h) for h in AGGREGATOR_HOSTS):
            parts = host.split(".")
            merchant = parts[-2] if len(parts) >= 2 else host

    route = line_hits[0].lower() if line_hits else "general"
    return merchant, route


def _match_configured_airport(
    text_lower: str,
    source_name_lower: str,
    airports_cfg: list[dict[str, Any]],
) -> Optional[dict[str, Any]]:
    for ap in airports_cfg:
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

    indep_fault_sources = int(db_stats.get("recent_independent_sources") or 0)
    has_official_maintenance = bool(db_stats.get("official_maintenance_notice") or maint_hits)

    probe = db_stats.get("airport_probe") or {}
    probe_status = str(probe.get("health_status") or "").lower()
    consecutive_failures = int(probe.get("consecutive_failures") or 0)
    homepage_ok = probe.get("homepage_ok")
    sub_ok = probe.get("sub_ok")
    node_count = int(probe.get("node_count", -1)) if probe else -1
    baseline_nodes = float(probe.get("baseline_node_count", -1)) if probe and probe.get("baseline_node_count") is not None else -1.0
    ssl_days_left = probe.get("ssl_days_left")
    notice_ratio = float(probe.get("announcement_node_ratio") or 0.0)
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
    if ssl_days_left is not None and int(ssl_days_left) <= 3:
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
    stats = db_stats or {}
    rules = config.get("rules") or {}
    airports_cfg = config.get("airports") or []

    title = str(item_dict.get("title") or "").strip()
    content = str(item_dict.get("content") or "").strip()
    source_type = str(item_dict.get("source_type") or "unknown").strip()
    source_name = str(item_dict.get("source_name") or "unknown").strip()
    author = str(item_dict.get("author") or "").strip()[:120]
    category_hint = str(item_dict.get("category_hint") or "auto").strip().lower()
    published_at = int(item_dict.get("published_at") or time.time())

    if not title and content:
        title = content.splitlines()[0].strip()[:120]

    raw_url, canonical_url, url_is_aff = _select_canonical_url(item_dict)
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

    realtime_threshold = int(rules.get("realtime_score_threshold", 80))
    digest_threshold = int(rules.get("digest_score_threshold", 60))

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
            "muted": True,
            "published_at": published_at,
            "reason": reason,
            "airport_name": airport_name,
            "should_push_realtime": False,
            "should_include_digest": False,
        }

    priority_hits = _match_keywords(text_lower, rules.get("priority_keywords") or [])
    is_priority = bool(
        item_dict.get("is_priority")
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
            aff_penalty = int(rules.get("aff_penalty", -20))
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
            "muted": False,
            "published_at": published_at,
            "reason": "; ".join(reasons),
            "airport_name": airport_name,
            "should_push_realtime": should_realtime,
            "should_include_digest": should_digest,
        }

    # VPS / Deal scoring (0 - 100)
    score = 35
    reasons = []
    price_info = extract_and_normalize_price(title, content)
    price_merchant, price_route = infer_price_identity(title, content, canonical_url, rules)
    is_historical_low = False

    if source_type == "whmcs":
        score += 45
        reasons.append("WHMCS直连补货确认+45")

    if category == "vps":
        line_hits = _match_keywords(text_lower, rules.get("vps_line_keywords") or [])
        if line_hits:
            bonus = min(30, 20 + (len(line_hits) - 1) * 5)
            score += bonus
            reasons.append(f"优质线路({','.join(line_hits[:3])})+{bonus}")

        promo_hits = _match_keywords(text_lower, rules.get("vps_promo_keywords") or [])
        if promo_hits:
            bonus = min(20, 12 + (len(promo_hits) - 1) * 4)
            score += bonus
            reasons.append(f"促销信号({','.join(promo_hits[:3])})+{bonus}")

        vendor_hits = _match_keywords(text_lower, rules.get("vps_trusted_vendors") or [])
        if vendor_hits:
            score += 15
            reasons.append(f"口碑商家({vendor_hits[0]})+15")

        budget_usd = float(rules.get("budget_annual_price_usd", 15.0))
        max_usd = float(rules.get("max_annual_price_usd", 35.0))

        if FREE_DEAL_RE.search(combined_text):
            score += 25
            reasons.append("免费/0元+25")
        elif price_info is not None:
            annual_usd = float(price_info["annual_usd"])
            if annual_usd <= budget_usd:
                score += 25
                reasons.append(f"低价年付(折合${annual_usd:.2f}/年)+25")
            elif annual_usd <= max_usd:
                score += 15
                reasons.append(f"合理年付(折合${annual_usd:.2f}/年)+15")

            # 90-day historical low comparison (sample >= 3)
            price_stats = stats.get("price_stats") or {}
            sample_cnt = int(price_stats.get("count") or 0)
            median_usd = price_stats.get("median_usd")
            min_usd = price_stats.get("min_usd")
            if sample_cnt >= 3 and median_usd is not None:
                if annual_usd <= float(median_usd) * 0.8 or (
                    min_usd is not None and annual_usd <= float(min_usd)
                ):
                    is_historical_low = True
                    score += 15
                    reasons.append(f"折合${annual_usd:.2f}/年(90天史低)+15")
    else:
        deal_hits = _match_keywords(text_lower, rules.get("deal_high_value_keywords") or [])
        if deal_hits:
            bonus = min(35, 22 + (len(deal_hits) - 1) * 6)
            score += bonus
            reasons.append(f"高价值羊毛({','.join(deal_hits[:3])})+{bonus}")
        if FREE_DEAL_RE.search(combined_text):
            score += 20
            reasons.append("免费额度/白嫖+20")

    if priority_hits:
        score += 20
        reasons.append(f"个人关注({','.join(priority_hits[:2])})+20")
    elif item_dict.get("is_priority"):
        score += 15
        reasons.append("重点监控项+15")

    bad_vendor_hits = _match_keywords(text_lower, rules.get("low_reputation_vendors") or [])
    if bad_vendor_hits:
        score -= 40
        reasons.append(f"低信誉扣分({bad_vendor_hits[0]})-40")

    if is_aff:
        aff_penalty = int(rules.get("aff_penalty", -20))
        score += aff_penalty
        reasons.append(f"含AFF({aff_penalty})")

    score = max(0, min(100, int(score)))
    should_realtime = score >= realtime_threshold
    should_digest = (not should_realtime) and (score >= digest_threshold)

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
        "muted": False,
        "published_at": published_at,
        "reason": "; ".join(reasons) if reasons else "常规收录",
        "airport_name": airport_name,
        "should_push_realtime": should_realtime,
        "should_include_digest": should_digest,
    }
