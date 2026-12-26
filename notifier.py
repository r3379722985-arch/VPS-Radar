from __future__ import annotations

import html
import json
import logging
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Optional
from urllib.parse import urlsplit

import redact
from db import RadarDB

logger = logging.getLogger(__name__)

TG_MAX_MESSAGE_LEN = 3900
DEFAULT_UA = "VPSRadar/1.2 (+https://localhost; Python-stdlib)"


def _escape_html(text: Any) -> str:
    return html.escape(str(text or ""), quote=True)


def _format_ts(ts: Any) -> str:
    try:
        return time.strftime("%m-%d %H:%M", time.localtime(int(ts)))
    except (TypeError, ValueError, OSError):
        return ""


class Notifier:
    """Zero-dependency notification dispatcher with redaction, 429 retry_after backoff, and burst coalescing."""

    def __init__(
        self,
        config: dict[str, Any],
        db: Optional[RadarDB] = None,
        timeout: int = 12,
    ) -> None:
        self.config = config
        self.db = db
        self.timeout = int(config.get("http_timeout_sec", timeout))

        self._rate_lock = threading.Lock()
        self._tg_blocked_until = 0.0
        self._last_non_urgent_push_ts = 0.0
        self._burst_buffer: list[dict[str, Any]] = []
        self._burst_timer: Optional[threading.Timer] = None

    def _tg_cfg(self) -> dict[str, Any]:
        return (self.config.get("notify") or {}).get("telegram") or {}

    def _bark_cfg(self) -> dict[str, Any]:
        return (self.config.get("notify") or {}).get("bark") or {}

    def _rules_cfg(self) -> dict[str, Any]:
        return self.config.get("rules") or {}

    def _burst_window_sec(self) -> int:
        return max(0, int((self.config.get("notify") or {}).get("burst_window_sec", 15)))

    def _configured_sub_urls(self) -> list[tuple[str, str]]:
        pairs: list[tuple[str, str]] = []
        for ap in self.config.get("airports") or []:
            sub = str(ap.get("sub_url") or "").strip()
            hp = str(ap.get("homepage") or "").strip()
            if sub:
                pairs.append((sub, hp))
        return pairs

    def _extra_secrets(self) -> list[str]:
        secrets: list[str] = []
        tg_tok = str(self._tg_cfg().get("bot_token") or "").strip()
        if tg_tok:
            secrets.append(tg_tok)
        bark_key = str(self._bark_cfg().get("device_key") or "").strip()
        if bark_key:
            secrets.append(bark_key)
        for sub, _hp in self._configured_sub_urls():
            secrets.append(sub)
        return secrets

    def _redact_for_log(self, text: str) -> str:
        return redact.mask_text(text, extra_secrets=self._extra_secrets())

    def _sanitize_outbound_text(self, text: str) -> str:
        cleaned = str(text or "")
        for raw_sub, _hp in self._configured_sub_urls():
            cleaned = cleaned.replace(raw_sub, redact.mask_url(raw_sub))
        return redact.mask_text(cleaned)

    def _sanitize_outbound_link(self, url: str) -> str:
        raw = str(url or "").strip()
        if not raw:
            return ""
        try:
            parts = urlsplit(raw)
        except ValueError:
            return ""
        if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
            return ""
        for raw_sub, hp in self._configured_sub_urls():
            if raw == raw_sub:
                return hp if hp.startswith(("http://", "https://")) else redact.mask_url(raw)
        return redact.mask_url(raw)

    def is_telegram_enabled(self) -> bool:
        cfg = self._tg_cfg()
        return bool(cfg.get("enabled") and cfg.get("bot_token") and cfg.get("chat_id"))

    def is_bark_enabled(self) -> bool:
        cfg = self._bark_cfg()
        return bool(cfg.get("enabled") and cfg.get("device_key"))

    def _post_json(
        self,
        url: str,
        payload: dict[str, Any],
        timeout: Optional[int] = None,
        handle_tg_429: bool = False,
    ) -> tuple[bool, dict[str, Any]]:
        safe_url = self._redact_for_log(url)
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        attempts = 2 if handle_tg_429 else 1

        for attempt in range(attempts):
            if handle_tg_429:
                with self._rate_lock:
                    wait_needed = self._tg_blocked_until - time.monotonic()
                if wait_needed > 0:
                    if wait_needed <= 10.0:
                        time.sleep(wait_needed)
                    else:
                        logger.warning("Telegram rate-limited, deferring send (%.1fs left)", wait_needed)
                        return False, {"status": 429, "retry_after": wait_needed}

            req = urllib.request.Request(
                url,
                data=data,
                headers={
                    "User-Agent": DEFAULT_UA,
                    "Content-Type": "application/json; charset=utf-8",
                },
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=timeout or self.timeout) as resp:
                    raw = resp.read(65536).decode("utf-8", errors="replace")
                    try:
                        return True, json.loads(raw)
                    except json.JSONDecodeError:
                        return True, {"raw": raw}
            except urllib.error.HTTPError as exc:
                err_raw = ""
                try:
                    err_raw = exc.read(4096).decode("utf-8", errors="replace")
                except Exception:
                    pass
                err_safe = self._redact_for_log(err_raw)

                if handle_tg_429 and int(exc.code) == 429:
                    retry_after = 5.0
                    try:
                        parsed = json.loads(err_raw)
                        ra_val = ((parsed.get("parameters") or {}).get("retry_after"))
                        if ra_val is not None:
                            retry_after = max(1.0, min(60.0, float(ra_val)))
                    except (ValueError, TypeError, json.JSONDecodeError):
                        pass
                    with self._rate_lock:
                        self._tg_blocked_until = time.monotonic() + retry_after
                    logger.warning("Telegram 429 rate limit on %s, retry_after=%.1fs", safe_url, retry_after)
                    if attempt == 0 and retry_after <= 10.0:
                        time.sleep(retry_after)
                        continue
                    return False, {"status": 429, "retry_after": retry_after, "error": err_safe}

                logger.warning("HTTP POST %s failed (%s): %s", safe_url, exc.code, err_safe[:200])
                return False, {"status": exc.code, "error": err_safe}
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                safe_err = self._redact_for_log(str(exc))
                logger.warning("HTTP POST %s error: %s", safe_url, safe_err)
                return False, {"error": safe_err}

        return False, {"error": "exhausted"}

    def send_telegram(
        self,
        text: str,
        inline_buttons: Optional[list[list[dict[str, str]]]] = None,
        parse_mode: str = "HTML",
        disable_preview: bool = True,
        chat_id_override: Optional[str] = None,
    ) -> bool:
        cfg = self._tg_cfg()
        if not self.is_telegram_enabled():
            return False

        api_base = str(cfg.get("api_base") or "https://api.telegram.org").rstrip("/")
        bot_token = str(cfg["bot_token"]).strip()
        chat_id = str(chat_id_override or cfg["chat_id"]).strip()
        endpoint = f"{api_base}/bot{bot_token}/sendMessage"

        chunks = self._split_message(text, TG_MAX_MESSAGE_LEN)
        all_ok = True
        for idx, chunk in enumerate(chunks):
            payload: dict[str, Any] = {
                "chat_id": chat_id,
                "text": chunk,
                "parse_mode": parse_mode,
                "disable_web_page_preview": disable_preview,
            }
            if inline_buttons and idx == len(chunks) - 1:
                payload["reply_markup"] = {"inline_keyboard": inline_buttons}
            ok, resp = self._post_json(endpoint, payload, handle_tg_429=True)
            if not ok or (isinstance(resp, dict) and resp.get("ok") is False):
                all_ok = False
        return all_ok

    def answer_callback_query(self, callback_query_id: str, text: str = "") -> bool:
        cfg = self._tg_cfg()
        if not self.is_telegram_enabled():
            return False
        api_base = str(cfg.get("api_base") or "https://api.telegram.org").rstrip("/")
        bot_token = str(cfg["bot_token"]).strip()
        endpoint = f"{api_base}/bot{bot_token}/answerCallbackQuery"
        ok, _ = self._post_json(
            endpoint,
            {"callback_query_id": callback_query_id, "text": text[:180]},
            timeout=8,
            handle_tg_429=True,
        )
        return ok

    def handle_callback_action(self, cb_data: str) -> str:
        if self.db is None or ":" not in cb_data:
            return "无效指令"
        action, raw_id = cb_data.split(":", 1)
        try:
            item_id = int(raw_id)
        except ValueError:
            return "无效条目ID"

        item = self.db.get_item(item_id)
        if not item:
            return "条目不存在"

        if action == "star":
            new_state = not bool(item.get("starred"))
            self.db.set_item_starred(item_id, new_state)
            return "已星标" if new_state else "已取消星标"
        if action == "mute_src":
            source_name = str(item.get("source_name") or "").strip()
            if source_name:
                self.db.add_mute_rule("source", source_name, note="TG按钮静音来源")
            self.db.set_item_muted(item_id, True)
            return f"已静音来源: {source_name}"
        if action == "dismiss":
            self.db.set_item_muted(item_id, True)
            return "已标记处理"
        return "未知操作"

    def poll_telegram_callbacks(self, offset: int = 0, poll_timeout: int = 10) -> int:
        """Long-poll Telegram getUpdates once for callback queries."""
        cfg = self._tg_cfg()
        if not self.is_telegram_enabled() or self.db is None:
            return offset

        api_base = str(cfg.get("api_base") or "https://api.telegram.org").rstrip("/")
        bot_token = str(cfg["bot_token"]).strip()
        allowed_chat = str(cfg["chat_id"]).strip()
        query = urllib.parse.urlencode(
            {
                "offset": offset,
                "timeout": poll_timeout,
                "allowed_updates": json.dumps(["callback_query"]),
            }
        )
        url = f"{api_base}/bot{bot_token}/getUpdates?{query}"
        req = urllib.request.Request(url, headers={"User-Agent": DEFAULT_UA}, method="GET")

        try:
            with urllib.request.urlopen(req, timeout=poll_timeout + 6) as resp:
                data = json.loads(resp.read(131072).decode("utf-8", errors="replace"))
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            logger.debug("Telegram getUpdates skipped: %s", self._redact_for_log(str(exc)))
            return offset

        if not data.get("ok"):
            return offset

        next_offset = offset
        for upd in data.get("result") or []:
            uid = int(upd.get("update_id", 0))
            if uid >= next_offset:
                next_offset = uid + 1

            cb = upd.get("callback_query")
            if not cb:
                continue
            cb_id = str(cb.get("id") or "")
            cb_data = str(cb.get("data") or "")
            chat_id = str(((cb.get("message") or {}).get("chat") or {}).get("id") or "")
            if allowed_chat and chat_id != allowed_chat:
                self.answer_callback_query(cb_id, "无权操作")
                continue

            feedback = self.handle_callback_action(cb_data)
            self.answer_callback_query(cb_id, feedback)

        return next_offset

    def send_bark(
        self,
        title: str,
        body: str,
        url: Optional[str] = None,
        urgent: bool = False,
    ) -> bool:
        cfg = self._bark_cfg()
        if not self.is_bark_enabled():
            return False

        server_url = str(cfg.get("server_url") or "https://api.day.app").rstrip("/")
        device_key = str(cfg["device_key"]).strip()
        group = str(cfg.get("group") or "VPSRadar").strip()

        payload: dict[str, Any] = {
            "device_key": device_key,
            "title": self._sanitize_outbound_text(str(title or ""))[:120],
            "body": self._sanitize_outbound_text(str(body or ""))[:1000],
            "group": group,
        }
        safe_url = self._sanitize_outbound_link(url or "")
        if safe_url:
            payload["url"] = safe_url
        if urgent:
            payload["level"] = "timeSensitive"
            payload["sound"] = "alarm"

        ok, resp = self._post_json(f"{server_url}/push", payload)
        if ok and isinstance(resp, dict) and resp.get("code") in (None, 200):
            return True
        return ok

    def should_push_realtime(self, item: dict[str, Any]) -> bool:
        if item.get("muted"):
            return False
        if item.get("is_out_of_stock") or str(item.get("stock_status") or "").lower() == "out_of_stock":
            return False
        category = str(item.get("category") or "").lower()
        risk_level = str(item.get("risk_level") or "NONE").upper()
        score = int(item.get("score") or 0)
        is_priority = bool(item.get("is_priority"))
        threshold = int(self._rules_cfg().get("realtime_score_threshold", 80))

        if risk_level in ("L3", "L4"):
            return True
        if category == "airport" and is_priority and risk_level == "L2":
            return True
        if score >= threshold:
            return True
        return bool(item.get("should_push_realtime"))

    def _is_urgent_item(self, item: dict[str, Any]) -> bool:
        category = str(item.get("category") or "").lower()
        risk_level = str(item.get("risk_level") or "NONE").upper()
        score = int(item.get("score") or 0)
        source_type = str(item.get("source_type") or "").lower()
        return bool(
            risk_level in ("L3", "L4")
            or (category == "airport" and bool(item.get("is_priority")) and risk_level == "L2")
            or source_type == "whmcs"
            or score >= 90
        )

    def _build_item_telegram_html(self, item: dict[str, Any]) -> str:
        category = str(item.get("category") or "deal").lower()
        risk_level = str(item.get("risk_level") or "NONE").upper()
        score = int(item.get("score") or 0)
        title = self._sanitize_outbound_text(str(item.get("title") or "").strip())
        content = self._sanitize_outbound_text(str(item.get("content") or "").strip())
        source_name = str(item.get("source_name") or "").strip()
        reason = self._sanitize_outbound_text(str(item.get("reason") or "").strip())
        link = self._sanitize_outbound_link(str(item.get("canonical_url") or item.get("url") or ""))
        airport_name = str(item.get("airport_name") or "").strip()

        if category == "airport":
            badge = f"[机场预警 {risk_level}]"
        elif category == "vps":
            badge = f"[VPS {score}分]"
        else:
            badge = f"[羊毛 {score}分]"

        tags: list[str] = []
        if item.get("is_priority"):
            tags.append("重点")
        if item.get("is_out_of_stock") or str(item.get("stock_status") or "").lower() == "out_of_stock":
            tags.append("缺货")
        if item.get("is_historical_low"):
            tags.append("90天史低")
        if item.get("is_aff"):
            tags.append("原贴含AFF已清洗")
        tag_str = f" ({' / '.join(tags)})" if tags else ""

        snippet = ""
        if content and content != title:
            body_lines = content.splitlines()
            if title and body_lines:
                first_line = body_lines[0].strip()
                if first_line == title:
                    body_lines = body_lines[1:]
                    while body_lines and not body_lines[0].strip():
                        body_lines = body_lines[1:]
                elif len(title) >= 120 and first_line.startswith(title):
                    tail = first_line[len(title):].strip()
                    body_lines = ([tail] if tail else []) + body_lines[1:]
            snippet = "\n".join(body_lines).strip()
        if len(snippet) > 320:
            snippet = snippet[:317] + "..."

        lines = [
            f"<b>{_escape_html(badge)}{_escape_html(tag_str)}</b>",
            f"<b>{_escape_html(title)}</b>",
        ]
        if snippet:
            lines.append(_escape_html(snippet))
        if reason:
            lines.append(f"判定: {_escape_html(reason)}")
        if airport_name and self.db is not None:
            stats = self.db.get_airport_health_stats(airport_name, days=30)
            if stats.get("total_probes", 0) > 0:
                lines.append(
                    f"档案: {_escape_html(airport_name)} | 30日在线率 {stats['uptime_pct']}% | 历史预警 {stats['alert_count']}次"
                )
        lines.append(f"来源: {_escape_html(source_name)} | {_format_ts(item.get('published_at') or time.time())}")
        if link:
            lines.append(f'链接: <a href="{_escape_html(link)}">{_escape_html(link[:90])}</a>')
        return "\n".join(lines)

    def flush_burst_buffer(self) -> bool:
        """Send all buffered non-urgent burst items as one merged message."""
        with self._rate_lock:
            if self._burst_timer is not None:
                self._burst_timer.cancel()
                self._burst_timer = None
            if not self._burst_buffer:
                return False
            batch = list(self._burst_buffer)
            self._burst_buffer.clear()

        if len(batch) == 1:
            return self._send_single_item(batch[0], urgent=False)

        lines = [f"<b>[突发情报合并 ({len(batch)}条)]</b>"]
        for it in batch:
            cat = str(it.get("category") or "deal")
            badge = str(it.get("risk_level")) if cat == "airport" else f"{int(it.get('score') or 0)}分"
            title = self._sanitize_outbound_text(str(it.get("title") or "").strip())[:90]
            link = self._sanitize_outbound_link(str(it.get("canonical_url") or it.get("url") or ""))
            src = str(it.get("source_name") or "")
            if link:
                lines.append(
                    f'- [{_escape_html(badge)}] <a href="{_escape_html(link)}">{_escape_html(title)}</a> ({_escape_html(src)})'
                )
            else:
                lines.append(f"- [{_escape_html(badge)}] {_escape_html(title)} ({_escape_html(src)})")

        tg_ok = self.send_telegram("\n".join(lines)) if self.is_telegram_enabled() else False
        bark_ok = False
        if self.is_bark_enabled():
            bark_ok = self.send_bark(
                title=f"突发情报合并 ({len(batch)}条)",
                body=self._sanitize_outbound_text(str(batch[0].get("title") or ""))[:120],
                urgent=False,
            )
        return tg_ok or bark_ok

    def _send_single_item(self, item: dict[str, Any], urgent: bool) -> bool:
        category = str(item.get("category") or "deal").lower()
        risk_level = str(item.get("risk_level") or "NONE").upper()
        score = int(item.get("score") or 0)
        item_id = item.get("id")
        safe_link = self._sanitize_outbound_link(str(item.get("canonical_url") or item.get("url") or ""))

        buttons: Optional[list[list[dict[str, str]]]] = None
        if item_id is not None:
            buttons = [[
                {"text": "星标", "callback_data": f"star:{item_id}"},
                {"text": "静音来源", "callback_data": f"mute_src:{item_id}"},
                {"text": "已处理", "callback_data": f"dismiss:{item_id}"},
            ]]

        tg_ok = False
        bark_ok = False

        if self.is_telegram_enabled():
            tg_text = self._build_item_telegram_html(item)
            tg_ok = self.send_telegram(tg_text, inline_buttons=buttons)

        if self.is_bark_enabled():
            prefix = f"[{risk_level}] " if category == "airport" else f"[{score}分] "
            bark_title = f"{prefix}{str(item.get('title') or '')[:80]}"
            body_parts = [
                str(item.get("reason") or ""),
                f"来源: {item.get('source_name') or ''}",
            ]
            bark_body = " | ".join(p for p in body_parts if p)
            bark_ok = self.send_bark(
                title=bark_title,
                body=bark_body,
                url=safe_link or None,
                urgent=urgent,
            )

        return tg_ok or bark_ok

    def push_item(self, item: dict[str, Any]) -> bool:
        """Push urgent items immediately; coalesce rapid non-urgent bursts within burst_window_sec."""
        if not self.should_push_realtime(item):
            return False

        urgent = self._is_urgent_item(item)
        burst_win = self._burst_window_sec()

        if not urgent and burst_win > 0:
            now = time.monotonic()
            with self._rate_lock:
                within_window = (now - self._last_non_urgent_push_ts) < burst_win
                if within_window:
                    self._burst_buffer.append(dict(item))
                    if self._burst_timer is None:
                        t = threading.Timer(burst_win, self.flush_burst_buffer)
                        t.daemon = True
                        self._burst_timer = t
                        t.start()
                    return True
                self._last_non_urgent_push_ts = now

        return self._send_single_item(item, urgent=urgent)

    def send_daily_digest(
        self,
        items: list[dict[str, Any]],
        probe_summary: list[dict[str, Any]],
    ) -> bool:
        """Build and send concise evening digest to Telegram and Bark."""
        date_str = time.strftime("%Y-%m-%d", time.localtime())
        lines: list[str] = [f"<b>VPS / 机场情报晚报 ({date_str})</b>"]

        if probe_summary:
            lines.append("")
            lines.append("<b>[机场探活]</b>")
            for p in probe_summary:
                name = str(p.get("airport_name") or "")
                status = str(p.get("health_status") or "down")
                status_cn = {
                    "healthy": "正常",
                    "cf_protected": "正常(CF盾)",
                    "degraded": "降级",
                    "down": "失联",
                }.get(status, status)
                nodes = int(p.get("node_count", -1))
                node_str = f" 节点:{nodes}" if nodes >= 0 else ""
                ssl_days = p.get("ssl_days_left")
                ssl_str = f" SSL:{ssl_days}天" if ssl_days is not None else ""
                reason = self._sanitize_outbound_text(str(p.get("anomaly_reason") or ""))
                extra = f" ({reason})" if status in ("degraded", "down") and reason else ""
                lines.append(
                    f"- {_escape_html(name)}: <b>{status_cn}</b> HTTP {int(p.get('http_status') or 0)}{node_str}{ssl_str}{_escape_html(extra)}"
                )

        sections = [
            ("airport", "机场舆情"),
            ("vps", "VPS 特价"),
            ("deal", "实用羊毛"),
        ]
        total_listed = 0
        for cat_key, cat_title in sections:
            group = [it for it in items if str(it.get("category") or "") == cat_key]
            if not group:
                continue
            lines.append("")
            lines.append(f"<b>[{cat_title} ({len(group)})]</b>")
            for it in group[:15]:
                total_listed += 1
                badge = str(it.get("risk_level")) if cat_key == "airport" else f"{int(it.get('score') or 0)}分"
                title = self._sanitize_outbound_text(str(it.get("title") or "").strip())[:90]
                link = self._sanitize_outbound_link(str(it.get("canonical_url") or it.get("url") or ""))
                src = str(it.get("source_name") or "")
                if link:
                    lines.append(
                        f'- [{_escape_html(badge)}] <a href="{_escape_html(link)}">{_escape_html(title)}</a> ({_escape_html(src)})'
                    )
                else:
                    lines.append(
                        f"- [{_escape_html(badge)}] {_escape_html(title)} ({_escape_html(src)})"
                    )

        if total_listed == 0 and not probe_summary:
            lines.append("")
            lines.append("今日无达到日报阈值的新增情报。")

        tg_text = "\n".join(lines)
        tg_ok = self.send_telegram(tg_text) if self.is_telegram_enabled() else False

        bark_ok = False
        if self.is_bark_enabled():
            abnormal = sum(1 for p in probe_summary if p.get("health_status") in ("degraded", "down"))
            bark_body = f"收录 {len(items)} 条精选情报，机场异常 {abnormal} 家。"
            bark_ok = self.send_bark(
                title=f"情报晚报 {date_str}",
                body=bark_body,
                urgent=abnormal > 0,
            )

        return tg_ok or bark_ok

    def ping_healthcheck(self, url: Optional[str] = None) -> bool:
        target = (url if url is not None else str(self.config.get("healthcheck_url") or "")).strip()
        if not target:
            return False
        req = urllib.request.Request(target, headers={"User-Agent": DEFAULT_UA}, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                return 200 <= int(getattr(resp, "status", 200)) < 400
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            logger.warning(
                "Healthcheck ping failed (%s): %s",
                self._redact_for_log(target),
                self._redact_for_log(str(exc)),
            )
            return False

    @staticmethod
    def _split_message(text: str, max_len: int) -> list[str]:
        if len(text) <= max_len:
            return [text]
        chunks: list[str] = []
        current: list[str] = []
        current_len = 0
        for line in text.splitlines():
            add_len = len(line) + 1
            if current and current_len + add_len > max_len:
                chunks.append("\n".join(current))
                current = [line]
                current_len = len(line)
            else:
                current.append(line)
                current_len += add_len
        if current:
            chunks.append("\n".join(current))
        return chunks


class TelegramBotPoller:
    """Independent daemon poller for bidirectional Telegram commands and inline button callbacks."""

    def __init__(
        self,
        notifier: Notifier,
        db: RadarDB,
        callbacks: Optional[dict[str, Callable[..., Any]]] = None,
        get_rss_mb: Optional[Callable[[], float]] = None,
    ) -> None:
        self.notifier = notifier
        self.db = db
        self.callbacks = callbacks or {}
        self.get_rss_mb = get_rss_mb or (lambda: 0.0)
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._offset = 0
        self._started_at = time.time()

    def is_enabled(self) -> bool:
        cfg = self.notifier._tg_cfg()
        return bool(
            self.notifier.is_telegram_enabled()
            and cfg.get("enable_bot_commands", False)
        )

    def start(self) -> bool:
        if not self.is_enabled():
            return False
        if self._thread is not None and self._thread.is_alive():
            return True
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, name="tg-bot-poller", daemon=True)
        self._thread.start()
        logger.info("TelegramBotPoller started")
        return True

    def stop(self) -> None:
        self._stop_event.set()

    def _allowed_chat_id(self) -> str:
        return str(self.notifier._tg_cfg().get("chat_id") or "").strip()

    def _handle_command(self, text: str) -> str:
        raw = (text or "").strip()
        if not raw.startswith("/"):
            return ""
        parts = raw.split(None, 1)
        cmd = parts[0].split("@", 1)[0].lower()
        arg = parts[1].strip() if len(parts) > 1 else ""

        if cmd == "/status":
            summary = self.db.get_stats_summary()
            uptime_min = int((time.time() - self._started_at) // 60)
            rss = self.get_rss_mb()
            return (
                "<b>VPS Radar 运行状态</b>\n"
                f"- 运行时长: {uptime_min} 分钟\n"
                f"- 常驻内存: {rss:.1f} MB\n"
                f"- 24h 捕获: {summary['items_24h']} 条 (总计 {summary['total_items']})\n"
                f"- 24h 高危预警: {summary['high_risk_24h']} 条\n"
                f"- 异常采集源: {summary['failing_sources']} 个"
            )

        if cmd == "/probe":
            fn = self.callbacks.get("on_trigger_probe")
            if fn:
                fn()
            probes = self.db.get_latest_airport_probes()
            if not probes:
                return "当前未配置或尚无机场探活记录。"
            st_map = {"healthy": "正常", "cf_protected": "正常(CF盾)", "degraded": "降级", "down": "失联"}
            lines = ["<b>机场实时探活简报</b>"]
            for p in probes:
                st = st_map.get(str(p.get("health_status") or ""), str(p.get("health_status") or ""))
                nodes = int(p.get("node_count", -1))
                node_str = f" 节点:{nodes}" if nodes >= 0 else ""
                reason = self.notifier._sanitize_outbound_text(str(p.get("anomaly_reason") or ""))
                lines.append(
                    f"- {_escape_html(p.get('airport_name'))}: <b>{st}</b> HTTP {int(p.get('http_status') or 0)}{node_str} ({_escape_html(reason[:80])})"
                )
            return "\n".join(lines)

        if cmd == "/search":
            if not arg:
                return "用法: /search 关键词"
            items = self.db.search_items(query=arg, limit=5)
            if not items:
                return f"未检索到包含「{_escape_html(arg)}」的近期情报。"
            lines = [f"<b>检索结果: {_escape_html(arg)} (最近 {len(items)} 条)</b>"]
            for it in items:
                badge = str(it.get("risk_level")) if it.get("category") == "airport" else f"{int(it.get('score') or 0)}分"
                title = self.notifier._sanitize_outbound_text(str(it.get("title") or ""))[:85]
                link = self.notifier._sanitize_outbound_link(str(it.get("canonical_url") or it.get("url") or ""))
                if link:
                    lines.append(f'- [{_escape_html(badge)}] <a href="{_escape_html(link)}">{_escape_html(title)}</a>')
                else:
                    lines.append(f"- [{_escape_html(badge)}] {_escape_html(title)}")
            return "\n".join(lines)

        if cmd == "/mute":
            if not arg:
                return "用法: /mute 屏蔽关键词"
            self.db.add_mute_rule("keyword", arg, note="TG指令屏蔽")
            return f"已添加屏蔽词: <b>{_escape_html(arg)}</b>"

        if cmd == "/top":
            items = self.db.get_top_items(hours=24, limit=5)
            if not items:
                return "最近 24 小时暂无有效情报。"
            lines = ["<b>24h 高分情报 Top 5</b>"]
            for idx, it in enumerate(items, 1):
                badge = str(it.get("risk_level")) if it.get("category") == "airport" else f"{int(it.get('score') or 0)}分"
                title = self.notifier._sanitize_outbound_text(str(it.get("title") or ""))[:85]
                link = self.notifier._sanitize_outbound_link(str(it.get("canonical_url") or it.get("url") or ""))
                if link:
                    lines.append(f'{idx}. [{_escape_html(badge)}] <a href="{_escape_html(link)}">{_escape_html(title)}</a>')
                else:
                    lines.append(f"{idx}. [{_escape_html(badge)}] {_escape_html(title)}")
            return "\n".join(lines)

        if cmd in ("/start", "/help"):
            return (
                "<b>可用指令</b>\n"
                "/status - 查看运行状态与内存\n"
                "/probe - 立即触发机场探活\n"
                "/search 关键词 - 检索最近5条情报\n"
                "/mute 关键词 - 添加屏蔽词\n"
                "/top - 今日高分 Top 5"
            )

        return ""

    def process_update(self, upd: dict[str, Any]) -> bool:
        """Process one Telegram update object; strictly enforces chat_id authorization."""
        allowed_chat = self._allowed_chat_id()
        if not allowed_chat:
            return False

        cb = upd.get("callback_query")
        if cb:
            cb_id = str(cb.get("id") or "")
            cb_data = str(cb.get("data") or "")
            chat_id = str(((cb.get("message") or {}).get("chat") or {}).get("id") or "")
            if chat_id != allowed_chat:
                self.notifier.answer_callback_query(cb_id, "无权操作")
                return False
            feedback = self.notifier.handle_callback_action(cb_data)
            self.notifier.answer_callback_query(cb_id, feedback)
            return True

        msg = upd.get("message")
        if msg:
            chat_id = str((msg.get("chat") or {}).get("id") or "")
            if chat_id != allowed_chat:
                logger.warning("Ignored unauthorized Telegram command from chat_id=%s", chat_id)
                return False
            reply = self._handle_command(str(msg.get("text") or ""))
            if reply:
                self.notifier.send_telegram(reply, chat_id_override=allowed_chat)
                return True
        return False

    def poll_once(self, poll_timeout: int = 15) -> bool:
        """Execute a single getUpdates long poll. Returns True on success, False on network/API error."""
        cfg = self.notifier._tg_cfg()
        api_base = str(cfg.get("api_base") or "https://api.telegram.org").rstrip("/")
        bot_token = str(cfg.get("bot_token") or "").strip()
        if not bot_token:
            return False

        query = urllib.parse.urlencode(
            {
                "offset": self._offset,
                "timeout": poll_timeout,
                "allowed_updates": json.dumps(["message", "callback_query"]),
            }
        )
        url = f"{api_base}/bot{bot_token}/getUpdates?{query}"
        req = urllib.request.Request(url, headers={"User-Agent": DEFAULT_UA}, method="GET")

        try:
            with urllib.request.urlopen(req, timeout=poll_timeout + 8) as resp:
                data = json.loads(resp.read(131072).decode("utf-8", errors="replace"))
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            logger.warning("TelegramBotPoller poll error: %s", self.notifier._redact_for_log(str(exc)))
            return False

        if not isinstance(data, dict) or not data.get("ok"):
            return False

        for upd in data.get("result") or []:
            uid = int(upd.get("update_id", 0))
            if uid >= self._offset:
                self._offset = uid + 1
            try:
                self.process_update(upd)
            except Exception as exc:
                logger.warning("TelegramBotPoller handle error: %s", self.notifier._redact_for_log(str(exc)))
        return True

    def _run_loop(self) -> None:
        backoff = 5.0
        while not self._stop_event.is_set():
            ok = self.poll_once(poll_timeout=15)
            if ok:
                backoff = 5.0
            else:
                self._stop_event.wait(timeout=backoff)
                backoff = min(60.0, backoff * 2.0)
