from __future__ import annotations

import base64
import ipaddress
import json
import re
import socket
import ssl
import time
import urllib.error
import urllib.request
import zlib
from typing import Any, Optional
from urllib.parse import parse_qsl, unquote, urlsplit

from redact import SENSITIVE_QUERY_KEYS, mask_text, mask_url

HOMEPAGE_MAX_BYTES = 65536       # 64 KB cap for homepage HTML inspection
SUB_MAX_BYTES = 262144           # 256 KB strict cap for subscription payload
HOMEPAGE_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/128.0 Safari/537.36"
SUB_UA = "clash-verge/v1.7.7"

SINKHOLE_IPS = frozenset({"127.0.0.1", "0.0.0.0", "::1", "::"})
FAKE_HOSTS = frozenset({"127.0.0.1", "0.0.0.0", "localhost", "::1", "::", "invalid", "none", "null", "example.com", "example.invalid"})

MAINTENANCE_RE = re.compile(
    r"(系统维护|维护中|暂停服务|站点维护|升级维护|under\s+maintenance|service\s+unavailable|temporarily\s+unavailable|coming\s+soon)",
    re.IGNORECASE,
)
PARKING_RE = re.compile(
    r"(domain\s+is\s+for\s+sale|buy\s+this\s+domain|sedoparking|hugedomains|afternic|dan\.com|域名出售|该域名已过期|站点已关闭|澳门新葡京|线上娱乐城|威尼斯人)",
    re.IGNORECASE,
)
CF_CHALLENGE_RE = re.compile(
    r"(just\s+a\s+moment|cf-browser-verification|attention\s+required!\s*\|\s*cloudflare|checking\s+your\s+browser|__cf_chl_)",
    re.IGNORECASE,
)
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)

PROXY_SCHEME_RE = re.compile(
    r"^(?:vmess|vless|trojan|ss|ssr|hysteria|hysteria2|hy2|tuic|anytls|socks5|http)://",
    re.IGNORECASE,
)
CLASH_INLINE_NAME_RE = re.compile(r"['\"]?name['\"]?\s*:\s*(['\"]?)([^,'\"}\n]+)\1", re.IGNORECASE)
CLASH_INLINE_SERVER_RE = re.compile(r"['\"]?server['\"]?\s*:\s*(['\"]?)([^,'\"}\s]+)\1", re.IGNORECASE)
CLASH_INLINE_PORT_RE = re.compile(r"['\"]?port['\"]?\s*:\s*['\"]?(\d+)", re.IGNORECASE)

NOTICE_NODE_RE = re.compile(
    r"(官网失联|更换域名|最新域名|最新地址|新地址|官网|失联|通知|公告|群组|频道|到期|剩余流量|维护|套餐|续费|防失联|重置|跑路|清退|notice|expire|traffic|domain|maintenance)",
    re.IGNORECASE,
)

CORE_REGION_PATTERNS: dict[str, re.Pattern[str]] = {
    "HK": re.compile(r"(?:香港|🇭🇰|\bhk\b|\bhong\s*kong\b)", re.IGNORECASE),
    "JP": re.compile(r"(?:日本|东京|大阪|🇯🇵|\bjp\b|\bjapan\b|\btokyo\b|\bosaka\b)", re.IGNORECASE),
    "SG": re.compile(r"(?:新加坡|狮城|🇸🇬|\bsg\b|\bsingapore\b)", re.IGNORECASE),
    "US": re.compile(r"(?:美国|美西|美东|洛杉矶|硅谷|圣何塞|纽约|🇺🇸|\bus\b|\busa\b|\bunited\s*states\b)", re.IGNORECASE),
}


def _scrub_secret_from_text(text: str, raw_sub_url: str) -> str:
    if not text:
        return ""
    extra: list[str] = []
    if raw_sub_url:
        extra.append(raw_sub_url)
        try:
            q = urlsplit(raw_sub_url).query
            for k, v in parse_qsl(q, keep_blank_values=False):
                kl = k.lower()
                if v and len(v) >= 4 and (
                    kl in SENSITIVE_QUERY_KEYS or any(tok in kl for tok in ("token", "key", "pass", "auth", "secret"))
                ):
                    extra.append(v)
        except ValueError:
            pass
    return mask_text(text, extra_secrets=extra)


def _safe_decompress_bytes(raw: bytes, encoding: str, max_bytes: int) -> bytes:
    enc = (encoding or "").lower()
    is_gzip = "gzip" in enc or raw[:2] == b"\x1f\x8b"
    is_deflate = "deflate" in enc

    if not is_gzip and not is_deflate:
        return raw[:max_bytes]

    wbits_candidates = [16 + zlib.MAX_WBITS] if is_gzip else [zlib.MAX_WBITS, -zlib.MAX_WBITS]
    for wbits in wbits_candidates:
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


def _read_capped_body(resp: Any, max_bytes: int) -> bytes:
    raw = resp.read(max_bytes)
    enc = (resp.headers.get("Content-Encoding") or "").lower() if getattr(resp, "headers", None) else ""
    return _safe_decompress_bytes(raw, enc, max_bytes)


def _check_dns(hostname: str) -> tuple[bool, list[str], str]:
    if not hostname:
        return False, [], "空域名"
    try:
        infos = socket.getaddrinfo(hostname, None)
        ips = sorted({item[4][0] for item in infos if item and item[4]})
        if not ips:
            return False, [], "DNS无解析记录"
        if all(ip in SINKHOLE_IPS for ip in ips):
            return False, ips, f"DNS指向异常地址({','.join(ips)})"
        return True, ips, ""
    except socket.gaierror as exc:
        return False, [], f"DNS解析失败({exc.strerror or exc})"
    except OSError as exc:
        return False, [], f"DNS异常({exc})"


def _check_ssl_cert(hostname: str, port: int = 443, timeout: int = 10) -> tuple[Optional[int], str]:
    if not hostname:
        return None, ""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
        if not cert or "notAfter" not in cert:
            return None, "无法读取SSL证书"
        expire_ts = ssl.cert_time_to_seconds(cert["notAfter"])
        days_left = int((expire_ts - time.time()) // 86400)
        if days_left < 0:
            return days_left, f"SSL证书已过期({abs(days_left)}天)"
        if days_left <= 7:
            return days_left, f"SSL证书即将过期(剩余{days_left}天)"
        return days_left, ""
    except ssl.SSLCertVerificationError as exc:
        return 0, f"SSL证书校验失败({exc.verify_message or 'invalid'})"
    except (ssl.SSLError, TimeoutError, OSError) as exc:
        return None, f"TLS握手失败({exc})"


def _is_loopback_or_fake_host(host: str) -> bool:
    h = (host or "").strip().strip("[]").lower()
    if not h or h in FAKE_HOSTS or h.endswith(".invalid") or h.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(h)
        return bool(ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local)
    except ValueError:
        return False


def _is_single_host_reachable(host: str, port: int = 443, timeout: float = 3.0) -> bool:
    """Lightweight reachability check used only when all nodes collapse to a single host."""
    if _is_loopback_or_fake_host(host):
        return False
    ok, _ips, _err = _check_dns(host)
    if not ok:
        return False
    try:
        with socket.create_connection((host, port if port > 0 else 443), timeout=timeout):
            return True
    except OSError:
        return False


def _is_cf_challenge(status: int, headers: Any, body_text: str) -> bool:
    if headers:
        mitigated = (headers.get("cf-mitigated") or "").lower()
        if mitigated == "challenge":
            return True
        has_cf_ray = bool(headers.get("cf-ray"))
        server_hdr = (headers.get("server") or "").lower()
        if status in (403, 503) and (has_cf_ray or "cloudflare" in server_hdr):
            if CF_CHALLENGE_RE.search(body_text) or "cloudflare" in body_text.lower():
                return True
    return bool(status in (403, 503) and CF_CHALLENGE_RE.search(body_text))


def _probe_homepage(url: str, timeout: int = 10) -> dict[str, Any]:
    if not url:
        return {
            "http_status": 0,
            "latency_ms": 0,
            "homepage_ok": True,
            "cf_protected": False,
            "reason": "",
        }

    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": HOMEPAGE_UA,
            "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
            "Accept-Encoding": "gzip, deflate",
        },
        method="GET",
    )
    start = time.monotonic()
    status = 0
    body_text = ""
    resp_headers: Any = None

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", 200))
            resp_headers = resp.headers
            raw = _read_capped_body(resp, HOMEPAGE_MAX_BYTES)
            body_text = raw.decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        resp_headers = exc.headers
        try:
            raw = _read_capped_body(exc, HOMEPAGE_MAX_BYTES)
            body_text = raw.decode("utf-8", errors="replace")
        except Exception:
            body_text = ""
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        latency_ms = int((time.monotonic() - start) * 1000)
        return {
            "http_status": 0,
            "latency_ms": latency_ms,
            "homepage_ok": False,
            "cf_protected": False,
            "reason": f"官网连接失败({getattr(exc, 'reason', exc)})",
        }

    latency_ms = int((time.monotonic() - start) * 1000)
    title_match = TITLE_RE.search(body_text)
    page_title = re.sub(r"\s+", " ", title_match.group(1)).strip() if title_match else ""
    inspect_text = f"{page_title}\n{body_text[:4000]}"

    if _is_cf_challenge(status, resp_headers, inspect_text):
        return {
            "http_status": status,
            "latency_ms": latency_ms,
            "homepage_ok": True,
            "cf_protected": True,
            "reason": f"官网命中CF质询(HTTP {status})",
        }

    if PARKING_RE.search(inspect_text):
        return {
            "http_status": status,
            "latency_ms": latency_ms,
            "homepage_ok": False,
            "cf_protected": False,
            "reason": "官网疑似域名停放/被劫持",
        }

    if MAINTENANCE_RE.search(inspect_text):
        return {
            "http_status": status,
            "latency_ms": latency_ms,
            "homepage_ok": False,
            "cf_protected": False,
            "reason": f"官网提示维护/暂停(HTTP {status})",
        }

    if 200 <= status < 400:
        return {
            "http_status": status,
            "latency_ms": latency_ms,
            "homepage_ok": True,
            "cf_protected": False,
            "reason": "",
        }

    return {
        "http_status": status,
        "latency_ms": latency_ms,
        "homepage_ok": False,
        "cf_protected": False,
        "reason": f"官网状态码异常(HTTP {status})",
    }


def _parse_subscription_userinfo(header_val: str) -> tuple[dict[str, int], str]:
    parsed: dict[str, int] = {}
    if not header_val:
        return parsed, ""
    for part in header_val.split(";"):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        k_clean = k.strip().lower()
        v_clean = v.strip()
        if k_clean in ("upload", "download", "total", "expire"):
            try:
                parsed[k_clean] = int(float(v_clean))
            except ValueError:
                pass

    anomalies: list[str] = []
    now = int(time.time())
    if "total" in parsed:
        total = parsed["total"]
        used = parsed.get("upload", 0) + parsed.get("download", 0)
        if total == 0:
            anomalies.append("订阅总流量异常清零")
        elif total > 0 and used >= total:
            anomalies.append("订阅流量已耗尽")
    if "expire" in parsed:
        expire = parsed["expire"]
        if 0 < expire < now:
            anomalies.append("订阅状态已过期")

    return parsed, "; ".join(anomalies)


def _decode_b64_text(raw: str) -> str:
    compact = re.sub(r"\s+", "", raw or "")
    if not compact:
        return ""
    padded = compact + "=" * ((4 - len(compact) % 4) % 4)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            return decoder(padded.encode("ascii")).decode("utf-8", errors="replace")
        except Exception:
            continue
    return ""


def _parse_proxy_uri_node(uri: str) -> dict[str, Any]:
    raw = uri.strip()
    low = raw.lower()
    remark = unquote(raw.split("#", 1)[1]) if "#" in raw else ""
    host = ""
    port = 443

    if low.startswith("vmess://"):
        b64_part = raw[8:].split("#", 1)[0].strip()
        decoded = _decode_b64_text(b64_part)
        try:
            obj = json.loads(decoded)
            if isinstance(obj, dict):
                host = str(obj.get("add") or "").strip()
                try:
                    port = int(obj.get("port") or 443)
                except (TypeError, ValueError):
                    port = 443
                if obj.get("ps"):
                    remark = str(obj["ps"])
        except json.JSONDecodeError:
            pass
        return {"name": remark or raw, "server": host, "port": port}

    if low.startswith("ss://") and "@" not in raw.split("#", 1)[0]:
        b64_part = raw[5:].split("#", 1)[0].split("?", 1)[0].strip()
        decoded = _decode_b64_text(b64_part)
        if "@" in decoded:
            hostport = decoded.rsplit("@", 1)[1]
            parsed = urlsplit("http://" + hostport)
            host = parsed.hostname or ""
            port = parsed.port or 443
            return {"name": remark or raw, "server": host, "port": port}

    try:
        parsed = urlsplit(raw)
        host = parsed.hostname or ""
        port = parsed.port or 443
    except ValueError:
        pass
    return {"name": remark or raw, "server": host, "port": port}


def _parse_clash_yaml_nodes(text: str) -> list[dict[str, Any]]:
    nodes: list[dict[str, Any]] = []
    in_proxies = False
    current: Optional[dict[str, Any]] = None

    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not line.startswith((" ", "\t")) and stripped.endswith(":"):
            if current and (current.get("name") or current.get("server")):
                nodes.append(current)
                current = None
            in_proxies = stripped.lower() == "proxies:"
            continue
        if not in_proxies:
            continue

        if stripped.startswith("- "):
            if current and (current.get("name") or current.get("server")):
                nodes.append(current)
            item_body = stripped[2:].strip()
            m_name = CLASH_INLINE_NAME_RE.search(item_body)
            m_srv = CLASH_INLINE_SERVER_RE.search(item_body)
            m_port = CLASH_INLINE_PORT_RE.search(item_body)
            current = {
                "name": m_name.group(2).strip() if m_name else "",
                "server": m_srv.group(2).strip() if m_srv else "",
                "port": int(m_port.group(1)) if m_port else 443,
            }
            if item_body.startswith("{") and item_body.endswith("}"):
                nodes.append(current)
                current = None
        elif current is not None:
            if not current["name"]:
                m_name = CLASH_INLINE_NAME_RE.match(stripped)
                if m_name:
                    current["name"] = m_name.group(2).strip()
            if not current["server"]:
                m_srv = CLASH_INLINE_SERVER_RE.match(stripped)
                if m_srv:
                    current["server"] = m_srv.group(2).strip()
            m_port = CLASH_INLINE_PORT_RE.match(stripped)
            if m_port:
                current["port"] = int(m_port.group(1))

    if current and (current.get("name") or current.get("server")):
        nodes.append(current)
    return nodes


def _extract_subscription_nodes(raw_bytes: bytes) -> list[dict[str, Any]]:
    text = raw_bytes.decode("utf-8", errors="replace").strip()
    if not text:
        return []

    if "proxies:" in text[:8192]:
        yaml_nodes = _parse_clash_yaml_nodes(text)
        if yaml_nodes:
            return yaml_nodes

    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    direct_uris = [ln for ln in lines if PROXY_SCHEME_RE.match(ln)]
    if direct_uris:
        return [_parse_proxy_uri_node(u) for u in direct_uris]

    compact = re.sub(r"\s+", "", text)
    if len(compact) >= 16 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
        decoded_text = _decode_b64_text(compact)
        if decoded_text:
            dec_lines = [ln.strip() for ln in decoded_text.splitlines() if ln.strip()]
            b64_uris = [ln for ln in dec_lines if PROXY_SCHEME_RE.match(ln)]
            if b64_uris:
                return [_parse_proxy_uri_node(u) for u in b64_uris]

    return []


def _analyze_subscription_nodes(raw_bytes: bytes) -> dict[str, Any]:
    """Analyze node count, announcement ratio, core regions (HK/JP/SG/US), and fake/loopback hosts."""
    nodes = _extract_subscription_nodes(raw_bytes)
    total = len(nodes)
    region_counts: dict[str, int] = {"HK": 0, "JP": 0, "SG": 0, "US": 0}
    if total == 0:
        return {
            "total_nodes": 0,
            "real_nodes": 0,
            "announcement_nodes": 0,
            "announcement_ratio": 0.0,
            "region_counts": region_counts,
            "fake_nodes_detected": False,
            "fake_node_ratio": 0.0,
            "fake_node_reason": "",
        }

    notice_count = 0
    real_hosts: list[tuple[str, int]] = []
    for node in nodes:
        name = str(node.get("name") or "")
        server = str(node.get("server") or "").strip().strip("[]").lower()
        port = int(node.get("port") or 443)
        if NOTICE_NODE_RE.search(name):
            notice_count += 1
            continue
        if server:
            real_hosts.append((server, port))
        for region_key, pat in CORE_REGION_PATTERNS.items():
            if pat.search(name):
                region_counts[region_key] += 1
                break

    real_count = max(0, total - notice_count)
    notice_ratio = round(notice_count / total, 4)

    fake_detected = False
    fake_ratio = 0.0
    fake_reason = ""

    if real_hosts:
        loopback_hits = sum(1 for h, _p in real_hosts if _is_loopback_or_fake_host(h))
        fake_ratio = round(loopback_hits / len(real_hosts), 4)
        if fake_ratio > 0.30:
            fake_detected = True
            fake_reason = f"订阅存在大量回环/假地址节点(占比{int(fake_ratio * 100)}%)"
        else:
            unique_hosts = {h for h, _p in real_hosts}
            if len(real_hosts) >= 4 and len(unique_hosts) == 1:
                only_host, only_port = real_hosts[0]
                if not _is_single_host_reachable(only_host, only_port):
                    fake_detected = True
                    fake_ratio = 1.0
                    fake_reason = f"全部{len(real_hosts)}个节点塌缩至同一不可达地址({only_host})"

    return {
        "total_nodes": total,
        "real_nodes": real_count,
        "announcement_nodes": notice_count,
        "announcement_ratio": notice_ratio,
        "region_counts": region_counts,
        "fake_nodes_detected": fake_detected,
        "fake_node_ratio": fake_ratio,
        "fake_node_reason": fake_reason,
    }


def _probe_subscription(sub_url: str, timeout: int = 10) -> dict[str, Any]:
    if not sub_url:
        return {
            "sub_status": 0,
            "sub_ok": True,
            "node_count": -1,
            "real_node_count": -1,
            "announcement_node_count": 0,
            "announcement_node_ratio": 0.0,
            "region_counts": {"HK": 0, "JP": 0, "SG": 0, "US": 0},
            "fake_nodes_detected": False,
            "fake_node_ratio": 0.0,
            "sub_userinfo": "",
            "sub_userinfo_parsed": {},
            "userinfo_anomaly": "",
            "reason": "",
        }

    req = urllib.request.Request(
        sub_url,
        headers={
            "User-Agent": SUB_UA,
            "Accept": "*/*",
            "Accept-Encoding": "gzip, deflate",
        },
        method="GET",
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", 200))
            userinfo_raw = (resp.headers.get("Subscription-Userinfo") or "").strip()
            raw = _read_capped_body(resp, SUB_MAX_BYTES)
    except urllib.error.HTTPError as exc:
        return {
            "sub_status": int(exc.code),
            "sub_ok": False,
            "node_count": 0,
            "real_node_count": 0,
            "announcement_node_count": 0,
            "announcement_node_ratio": 0.0,
            "region_counts": {"HK": 0, "JP": 0, "SG": 0, "US": 0},
            "fake_nodes_detected": False,
            "fake_node_ratio": 0.0,
            "sub_userinfo": "",
            "sub_userinfo_parsed": {},
            "userinfo_anomaly": "",
            "reason": f"订阅接口异常(HTTP {exc.code})",
        }
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        safe_err = _scrub_secret_from_text(str(getattr(exc, "reason", exc)), sub_url)
        return {
            "sub_status": 0,
            "sub_ok": False,
            "node_count": 0,
            "real_node_count": 0,
            "announcement_node_count": 0,
            "announcement_node_ratio": 0.0,
            "region_counts": {"HK": 0, "JP": 0, "SG": 0, "US": 0},
            "fake_nodes_detected": False,
            "fake_node_ratio": 0.0,
            "sub_userinfo": "",
            "sub_userinfo_parsed": {},
            "userinfo_anomaly": "",
            "reason": f"订阅拉取失败({safe_err})",
        }

    userinfo_parsed, userinfo_anomaly = _parse_subscription_userinfo(userinfo_raw)
    analysis = _analyze_subscription_nodes(raw)
    total_nodes = analysis["total_nodes"]
    real_nodes = analysis["real_nodes"]
    notice_nodes = analysis["announcement_nodes"]
    notice_ratio = analysis["announcement_ratio"]
    region_counts = analysis["region_counts"]
    fake_detected = analysis["fake_nodes_detected"]
    fake_ratio = analysis["fake_node_ratio"]
    fake_reason = analysis["fake_node_reason"]

    if status >= 400:
        return {
            "sub_status": status,
            "sub_ok": False,
            "node_count": total_nodes,
            "real_node_count": real_nodes,
            "announcement_node_count": notice_nodes,
            "announcement_node_ratio": notice_ratio,
            "region_counts": region_counts,
            "fake_nodes_detected": fake_detected,
            "fake_node_ratio": fake_ratio,
            "sub_userinfo": userinfo_raw,
            "sub_userinfo_parsed": userinfo_parsed,
            "userinfo_anomaly": userinfo_anomaly,
            "reason": f"订阅返回HTTP {status}",
        }

    if total_nodes == 0:
        return {
            "sub_status": status,
            "sub_ok": False,
            "node_count": 0,
            "real_node_count": 0,
            "announcement_node_count": 0,
            "announcement_node_ratio": 0.0,
            "region_counts": region_counts,
            "fake_nodes_detected": False,
            "fake_node_ratio": 0.0,
            "sub_userinfo": userinfo_raw,
            "sub_userinfo_parsed": userinfo_parsed,
            "userinfo_anomaly": userinfo_anomaly,
            "reason": "订阅内容为空或无有效节点",
        }

    if real_nodes == 0:
        return {
            "sub_status": status,
            "sub_ok": False,
            "node_count": total_nodes,
            "real_node_count": 0,
            "announcement_node_count": notice_nodes,
            "announcement_node_ratio": notice_ratio,
            "region_counts": region_counts,
            "fake_nodes_detected": fake_detected,
            "fake_node_ratio": fake_ratio,
            "sub_userinfo": userinfo_raw,
            "sub_userinfo_parsed": userinfo_parsed,
            "userinfo_anomaly": userinfo_anomaly,
            "reason": f"订阅仅剩{total_nodes}条公告伪节点(占比100%)",
        }

    sub_reasons: list[str] = []
    sub_ok = True
    if fake_detected:
        sub_ok = False
        sub_reasons.append(fake_reason)
    if total_nodes >= 2 and notice_ratio >= 0.6:
        sub_ok = False
        sub_reasons.append(f"订阅大面积为公告伪节点(占比{int(notice_ratio * 100)}%)")
    if userinfo_anomaly:
        sub_reasons.append(userinfo_anomaly)

    return {
        "sub_status": status,
        "sub_ok": sub_ok,
        "node_count": total_nodes,
        "real_node_count": real_nodes,
        "announcement_node_count": notice_nodes,
        "announcement_node_ratio": notice_ratio,
        "region_counts": region_counts,
        "fake_nodes_detected": fake_detected,
        "fake_node_ratio": fake_ratio,
        "sub_userinfo": userinfo_raw,
        "sub_userinfo_parsed": userinfo_parsed,
        "userinfo_anomaly": userinfo_anomaly,
        "reason": "; ".join(sub_reasons),
    }


def probe_airport(
    airport_cfg: dict[str, Any],
    timeout: int = 10,
    baseline_node_count: Optional[float] = None,
    region_baseline: Optional[dict[str, int]] = None,
    db: Optional[Any] = None,
) -> dict[str, Any]:
    """Run lightweight health probe on an airport's DNS, SSL, homepage, and subscription."""
    name = str(airport_cfg.get("name") or "未命名机场").strip()
    homepage = str(airport_cfg.get("homepage") or "").strip()
    raw_sub_url = str(airport_cfg.get("sub_url") or "").strip()
    masked_sub_url = mask_url(raw_sub_url) if raw_sub_url else ""
    checked_at = int(time.time())

    if baseline_node_count is None and db is not None and hasattr(db, "get_airport_node_baseline"):
        try:
            baseline_node_count = db.get_airport_node_baseline(name, days=7)
        except Exception:
            baseline_node_count = None

    if region_baseline is None and db is not None and hasattr(db, "get_airport_region_baseline"):
        try:
            region_baseline = db.get_airport_region_baseline(name, days=7)
        except Exception:
            region_baseline = {}

    target_for_host = homepage or raw_sub_url
    parsed = urlsplit(target_for_host)
    hostname = parsed.hostname or ""
    scheme = (parsed.scheme or "https").lower()
    port = parsed.port or (443 if scheme == "https" else 80)

    reasons: list[str] = []

    dns_ok, dns_ips, dns_reason = _check_dns(hostname)
    if dns_reason:
        reasons.append(dns_reason)

    ssl_days_left: Optional[int] = None
    ssl_reason = ""
    if dns_ok and scheme == "https":
        ssl_days_left, ssl_reason = _check_ssl_cert(hostname, port=port, timeout=timeout)
        if ssl_reason:
            reasons.append(ssl_reason)

    if dns_ok and homepage:
        hp_res = _probe_homepage(homepage, timeout=timeout)
    elif not homepage:
        hp_res = {
            "http_status": 0,
            "latency_ms": 0,
            "homepage_ok": True,
            "cf_protected": False,
            "reason": "",
        }
    else:
        hp_res = {
            "http_status": 0,
            "latency_ms": 0,
            "homepage_ok": False,
            "cf_protected": False,
            "reason": "",
        }

    if hp_res["reason"]:
        reasons.append(hp_res["reason"])

    sub_res = _probe_subscription(raw_sub_url, timeout=timeout) if raw_sub_url else {
        "sub_status": 0,
        "sub_ok": True,
        "node_count": -1,
        "real_node_count": -1,
        "announcement_node_count": 0,
        "announcement_node_ratio": 0.0,
        "region_counts": {"HK": 0, "JP": 0, "SG": 0, "US": 0},
        "fake_nodes_detected": False,
        "fake_node_ratio": 0.0,
        "sub_userinfo": "",
        "sub_userinfo_parsed": {},
        "userinfo_anomaly": "",
        "reason": "",
    }
    if sub_res["reason"]:
        reasons.append(sub_res["reason"])

    # Compare against 7-day median node count baseline
    node_count = int(sub_res["node_count"])
    node_drop_pct = 0.0
    node_dropped = False
    if baseline_node_count is not None and baseline_node_count >= 4.0 and node_count >= 0:
        if node_count < baseline_node_count * 0.5:
            node_dropped = True
            node_drop_pct = round((1.0 - (node_count / baseline_node_count)) * 100.0, 1)
            reasons.append(f"节点数较7日中位数骤降{node_drop_pct}%({int(baseline_node_count)}->{node_count})")

    # Check core region zero-out against historical baseline
    region_counts: dict[str, int] = dict(sub_res["region_counts"])
    core_regions_zeroed: list[str] = []
    if raw_sub_url and region_baseline:
        for reg in ("HK", "JP", "SG", "US"):
            if int(region_baseline.get(reg) or 0) > 0 and int(region_counts.get(reg) or 0) == 0:
                core_regions_zeroed.append(reg)
        if core_regions_zeroed:
            reasons.append(f"核心地区节点清零({','.join(core_regions_zeroed)})")

    has_sub = bool(raw_sub_url)
    homepage_ok = bool(hp_res["homepage_ok"])
    cf_protected = bool(hp_res["cf_protected"])
    sub_ok = bool(sub_res["sub_ok"])
    fake_nodes_detected = bool(sub_res["fake_nodes_detected"])
    userinfo_anomaly = str(sub_res["userinfo_anomaly"] or "")

    # Health classification: fake/loopback nodes -> down; CF challenge exempted if sub healthy
    if fake_nodes_detected:
        health_status = "down"
    elif not dns_ok and (not has_sub or not sub_ok):
        health_status = "down"
    elif not homepage_ok and (not has_sub or not sub_ok):
        health_status = "down"
    elif has_sub and not sub_ok and (cf_protected or not homepage):
        health_status = "down"
    elif (
        (not homepage_ok)
        or (has_sub and not sub_ok)
        or node_dropped
        or bool(core_regions_zeroed)
        or bool(userinfo_anomaly)
    ):
        health_status = "degraded"
    elif ssl_days_left is not None and ssl_days_left <= 7:
        health_status = "degraded"
    elif cf_protected:
        health_status = "cf_protected"
        if has_sub and sub_ok:
            reasons.append("订阅正常(CF盾豁免预警)")
    else:
        health_status = "healthy"

    anomaly_reason = _scrub_secret_from_text("; ".join(reasons) if reasons else "正常", raw_sub_url)

    return {
        "airport_name": name,
        "homepage": homepage,
        "sub_url": masked_sub_url,
        "http_status": int(hp_res["http_status"]),
        "latency_ms": int(hp_res["latency_ms"]),
        "homepage_ok": homepage_ok,
        "cf_protected": cf_protected,
        "sub_status": int(sub_res["sub_status"]),
        "sub_ok": sub_ok,
        "node_count": node_count,
        "real_node_count": int(sub_res["real_node_count"]),
        "announcement_node_count": int(sub_res["announcement_node_count"]),
        "announcement_node_ratio": float(sub_res["announcement_node_ratio"]),
        "region_counts": region_counts,
        "core_regions_zeroed": core_regions_zeroed,
        "fake_nodes_detected": fake_nodes_detected,
        "fake_node_ratio": float(sub_res["fake_node_ratio"]),
        "baseline_node_count": baseline_node_count,
        "node_drop_pct": node_drop_pct,
        "sub_userinfo": str(sub_res["sub_userinfo"]),
        "sub_userinfo_parsed": sub_res["sub_userinfo_parsed"],
        "userinfo_anomaly": userinfo_anomaly,
        "ssl_days_left": ssl_days_left,
        "dns_ok": dns_ok,
        "dns_ips": dns_ips,
        "health_status": health_status,
        "anomaly_reason": anomaly_reason,
        "checked_at": checked_at,
    }
