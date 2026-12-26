from __future__ import annotations

import argparse
import concurrent.futures
import copy
import json
import logging
import os
import random
import signal
import sys
import tempfile
import threading
import time
from typing import Any, Optional
from urllib.parse import urlsplit

import collectors
import probe
import redact
import scorer
from db import RadarDB
from notifier import Notifier, TelegramBotPoller
from web import RadarWebServer, get_process_rss_mb

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
redact.install_root_redaction_filter()
logger = logging.getLogger("vps-radar")

_CONFIG_SAVE_LOCK = threading.RLock()


def load_config(path: str) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as fh:
        cfg = json.load(fh)
    if not isinstance(cfg, dict):
        raise ValueError("Config file root must be a JSON object")
    return cfg


def _extract_config_secrets(cfg: dict[str, Any]) -> list[str]:
    secrets: list[str] = []
    web_tok = str((cfg.get("web") or {}).get("access_token") or "").strip()
    if web_tok:
        secrets.append(web_tok)
    ingest_sec = str(cfg.get("ingest_secret") or "").strip()
    if ingest_sec:
        secrets.append(ingest_sec)
    notify = cfg.get("notify") or {}
    tg_tok = str((notify.get("telegram") or {}).get("bot_token") or "").strip()
    if tg_tok:
        secrets.append(tg_tok)
    bark_key = str((notify.get("bark") or {}).get("device_key") or "").strip()
    if bark_key:
        secrets.append(bark_key)
    for ap in cfg.get("airports") or []:
        sub = str(ap.get("sub_url") or "").strip()
        if sub:
            secrets.append(sub)
    return secrets


def _preserve_hidden_secrets(new_config: dict[str, Any], base_config: dict[str, Any]) -> dict[str, Any]:
    """Ensure hidden secrets (sub_url, bot_token, device_key, tokens) are never wiped when omitted."""
    merged = copy.deepcopy(new_config)

    # Preserve web.access_token and ingest_secret
    old_web = base_config.get("web") or {}
    new_web = merged.setdefault("web", {})
    if not str(new_web.get("access_token") or "").strip() and old_web.get("access_token"):
        new_web["access_token"] = old_web["access_token"]
    if not str(merged.get("ingest_secret") or "").strip() and base_config.get("ingest_secret"):
        merged["ingest_secret"] = base_config["ingest_secret"]

    # Preserve notify secrets
    old_notify = base_config.get("notify") or {}
    new_notify = merged.setdefault("notify", {})
    old_tg = old_notify.get("telegram") or {}
    new_tg = new_notify.setdefault("telegram", {})
    if not str(new_tg.get("bot_token") or "").strip() and old_tg.get("bot_token"):
        new_tg["bot_token"] = old_tg["bot_token"]

    old_bark = old_notify.get("bark") or {}
    new_bark = new_notify.setdefault("bark", {})
    if not str(new_bark.get("device_key") or "").strip() and old_bark.get("device_key"):
        new_bark["device_key"] = old_bark["device_key"]

    # Preserve existing airport sub_url when edited with blank sub_url
    old_sub_by_name = {
        str(ap.get("name") or "").strip(): str(ap.get("sub_url") or "").strip()
        for ap in (base_config.get("airports") or [])
        if str(ap.get("name") or "").strip() and str(ap.get("sub_url") or "").strip()
    }
    for ap in merged.get("airports") or []:
        name = str(ap.get("name") or "").strip()
        if not str(ap.get("sub_url") or "").strip() and name in old_sub_by_name:
            ap["sub_url"] = old_sub_by_name[name]

    return merged


def atomic_save_config(
    config_path: str,
    new_config: dict[str, Any],
    existing_config: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Thread-safe atomic config persistence: temp file + chmod 0600 + fsync + os.replace."""
    with _CONFIG_SAVE_LOCK:
        base_cfg: dict[str, Any] = {}
        if existing_config is not None:
            base_cfg = existing_config
        elif os.path.exists(config_path):
            try:
                base_cfg = load_config(config_path)
            except Exception:
                base_cfg = {}

        final_cfg = _preserve_hidden_secrets(new_config, base_cfg)
        abs_path = os.path.abspath(config_path)
        parent_dir = os.path.dirname(abs_path) or "."
        os.makedirs(parent_dir, exist_ok=True)

        tmp_path = ""
        try:
            fd, tmp_path = tempfile.mkstemp(prefix=".config.", suffix=".tmp", dir=parent_dir)
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(final_cfg, fh, ensure_ascii=False, indent=2)
                fh.write("\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, abs_path)
            os.chmod(abs_path, 0o600)
            tmp_path = ""
        finally:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

        redact.install_root_redaction_filter(_extract_config_secrets(final_cfg))
        return final_cfg


class RadarEngine:
    """Core single-process orchestrator for polling, WHMCS stock, probing, scoring, digesting, and web serving."""

    def __init__(
        self,
        config: dict[str, Any],
        config_path: Optional[str] = None,
    ) -> None:
        self.config = config
        self.config_path = config_path
        redact.install_root_redaction_filter(_extract_config_secrets(config))

        rules_cfg = config.get("rules") or {}
        exchange_rates = rules_cfg.get("exchange_rates") or config.get("exchange_rates")
        self.db = RadarDB(
            str(config.get("database_path") or "./data/radar.db"),
            exchange_rates=exchange_rates,
        )
        self.db.migrate_price_history(exchange_rates=exchange_rates)
        self.notifier = Notifier(config=config, db=self.db)
        self.bot_poller = TelegramBotPoller(
            notifier=self.notifier,
            db=self.db,
            callbacks={"on_trigger_probe": self.run_probe_cycle},
            get_rss_mb=get_process_rss_mb,
        )

        self._poll_lock = threading.Lock()
        self._probe_lock = threading.Lock()
        self._digest_lock = threading.Lock()
        self._config_lock = threading.RLock()
        self._stop_event = threading.Event()

        self._http_cache: dict[str, dict[str, Any]] = {}
        self._whmcs_state_cache: dict[str, dict[str, Any]] = {}

        self._last_prune_ts = 0
        self._last_maint_ts = 0
        self._last_digest_date = ""
        self._last_healthcheck_ts = 0
        self._web_server: Optional[RadarWebServer] = None

    def close(self) -> None:
        self._stop_event.set()
        self.bot_poller.stop()
        try:
            self.notifier.flush_burst_buffer()
        except Exception:
            pass
        if self._web_server is not None:
            try:
                self._web_server.shutdown()
            except Exception:
                pass
        self.db.close()

    def _configured_sub_urls(self) -> set[str]:
        with self._config_lock:
            return {
                str(ap.get("sub_url") or "").strip()
                for ap in (self.config.get("airports") or [])
                if str(ap.get("sub_url") or "").strip()
            }

    def _safe_evidence_url(self, candidate: str) -> str:
        raw = str(candidate or "").strip()
        if not raw:
            return ""
        if raw in self._configured_sub_urls():
            return ""
        parts = urlsplit(raw)
        if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
            return ""
        return redact.mask_url(raw)

    @staticmethod
    def _validate_http_url_optional(url: str, field_name: str) -> str:
        clean = (url or "").strip()
        if not clean:
            return ""
        parts = urlsplit(clean)
        if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
            raise ValueError(f"{field_name} 必须是有效的 http/https 链接")
        return clean

    def update_watchlist(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Apply watchlist mutations from Web UI, atomically save config.json, and hot-reload."""
        if not isinstance(payload, dict):
            raise ValueError("无效的请求体")

        action = str(payload.get("action") or "save_all").strip().lower()

        with self._config_lock:
            updated = copy.deepcopy(self.config)
            airports: list[dict[str, Any]] = list(updated.get("airports") or [])
            whmcs_list: list[dict[str, Any]] = list(updated.get("whmcs_monitors") or [])
            rules = updated.setdefault("rules", {})
            block_kws: list[str] = list(rules.get("block_keywords") or [])

            message = "配置已保存"

            if action in ("add_airport", "update_airport", "save_airport"):
                ap_in = payload.get("airport")
                if not isinstance(ap_in, dict):
                    raise ValueError("缺少 airport 对象")
                name = str(ap_in.get("name") or "").strip()
                if not name:
                    raise ValueError("机场名称不能为空")
                homepage = self._validate_http_url_optional(str(ap_in.get("homepage") or ""), "官网 URL")
                sub_url = self._validate_http_url_optional(str(ap_in.get("sub_url") or ""), "订阅 URL")
                official_tg = str(ap_in.get("official_tg") or "").strip().lstrip("@")
                kws_raw = ap_in.get("keywords") or [name]
                keywords = [str(k).strip() for k in kws_raw if str(k).strip()] or [name]
                is_priority = bool(ap_in.get("is_priority", False))

                existing_idx = next((i for i, a in enumerate(airports) if str(a.get("name") or "").strip() == name), -1)
                if existing_idx >= 0:
                    prev_sub = str(airports[existing_idx].get("sub_url") or "").strip()
                    airports[existing_idx] = {
                        "name": name,
                        "homepage": homepage,
                        "sub_url": sub_url or prev_sub,
                        "official_tg": official_tg,
                        "keywords": keywords,
                        "is_priority": is_priority,
                    }
                    message = f"已更新监控机场: {name}"
                else:
                    airports.append(
                        {
                            "name": name,
                            "homepage": homepage,
                            "sub_url": sub_url,
                            "official_tg": official_tg,
                            "keywords": keywords,
                            "is_priority": is_priority,
                        }
                    )
                    message = f"已新增监控机场: {name}"
                updated["airports"] = airports

            elif action == "delete_airport":
                name = str(payload.get("name") or "").strip()
                if not name:
                    raise ValueError("缺少机场名称")
                new_airports = [a for a in airports if str(a.get("name") or "").strip() != name]
                if len(new_airports) == len(airports):
                    raise ValueError(f"未找到机场: {name}")
                updated["airports"] = new_airports
                message = f"已删除监控机场: {name}"

            elif action in ("add_whmcs", "update_whmcs", "save_whmcs"):
                mon_in = payload.get("monitor")
                if not isinstance(mon_in, dict):
                    raise ValueError("缺少 monitor 对象")
                name = str(mon_in.get("name") or "").strip()
                url = self._validate_http_url_optional(str(mon_in.get("url") or ""), "补货链接")
                if not name or not url:
                    raise ValueError("套餐名称和补货链接不能为空")
                mon_obj = {
                    "name": name,
                    "url": url,
                    "out_of_stock_keywords": list(
                        mon_in.get("out_of_stock_keywords") or ["Out of Stock", "缺货", "已售罄", "Sold Out"]
                    ),
                    "in_stock_keywords": list(
                        mon_in.get("in_stock_keywords") or ["Order Summary", "Configure", "Add to Cart", "加入购物车", "继续"]
                    ),
                    "cooldown_minutes": max(1, int(mon_in.get("cooldown_minutes", 60))),
                    "confirm_count": max(1, int(mon_in.get("confirm_count", 2))),
                    "enabled": bool(mon_in.get("enabled", True)),
                }
                existing_idx = next((i for i, m in enumerate(whmcs_list) if str(m.get("name") or "").strip() == name), -1)
                if existing_idx >= 0:
                    whmcs_list[existing_idx] = mon_obj
                    message = f"已更新 WHMCS 监控: {name}"
                else:
                    whmcs_list.append(mon_obj)
                    message = f"已新增 WHMCS 监控: {name}"
                updated["whmcs_monitors"] = whmcs_list

            elif action == "delete_whmcs":
                name = str(payload.get("name") or "").strip()
                if not name:
                    raise ValueError("缺少 WHMCS 监控名称")
                new_list = [m for m in whmcs_list if str(m.get("name") or "").strip() != name]
                if len(new_list) == len(whmcs_list):
                    raise ValueError(f"未找到监控项: {name}")
                updated["whmcs_monitors"] = new_list
                message = f"已删除 WHMCS 监控: {name}"

            elif action == "add_block_keyword":
                kw = str(payload.get("keyword") or "").strip()
                if not kw:
                    raise ValueError("屏蔽词不能为空")
                if kw not in block_kws:
                    block_kws.append(kw)
                rules["block_keywords"] = block_kws
                message = f"已添加屏蔽词: {kw}"

            elif action == "delete_block_keyword":
                kw = str(payload.get("keyword") or "").strip()
                if not kw:
                    raise ValueError("缺少屏蔽词")
                rules["block_keywords"] = [k for k in block_kws if k != kw]
                message = f"已删除屏蔽词: {kw}"

            elif action == "save_all":
                if isinstance(payload.get("airports"), list):
                    cleaned_aps: list[dict[str, Any]] = []
                    for ap in payload["airports"]:
                        if not isinstance(ap, dict):
                            continue
                        aname = str(ap.get("name") or "").strip()
                        if not aname:
                            continue
                        cleaned_aps.append(
                            {
                                "name": aname,
                                "homepage": self._validate_http_url_optional(str(ap.get("homepage") or ""), "官网 URL"),
                                "sub_url": self._validate_http_url_optional(str(ap.get("sub_url") or ""), "订阅 URL"),
                                "official_tg": str(ap.get("official_tg") or "").strip().lstrip("@"),
                                "keywords": [str(k).strip() for k in (ap.get("keywords") or [aname]) if str(k).strip()],
                                "is_priority": bool(ap.get("is_priority", False)),
                            }
                        )
                    updated["airports"] = cleaned_aps
                if isinstance(payload.get("whmcs_monitors"), list):
                    cleaned_wm: list[dict[str, Any]] = []
                    for mon in payload["whmcs_monitors"]:
                        if not isinstance(mon, dict):
                            continue
                        mname = str(mon.get("name") or "").strip()
                        murl = self._validate_http_url_optional(str(mon.get("url") or ""), "补货链接")
                        if not mname or not murl:
                            continue
                        cleaned_wm.append(
                            {
                                "name": mname,
                                "url": murl,
                                "out_of_stock_keywords": list(mon.get("out_of_stock_keywords") or ["Out of Stock", "缺货"]),
                                "in_stock_keywords": list(mon.get("in_stock_keywords") or ["Order Summary", "Configure"]),
                                "cooldown_minutes": max(1, int(mon.get("cooldown_minutes", 60))),
                                "confirm_count": max(1, int(mon.get("confirm_count", 2))),
                                "enabled": bool(mon.get("enabled", True)),
                            }
                        )
                    updated["whmcs_monitors"] = cleaned_wm
                if isinstance(payload.get("block_keywords"), list):
                    rules["block_keywords"] = [str(k).strip() for k in payload["block_keywords"] if str(k).strip()]
                message = "监控清单已整体保存"
            else:
                raise ValueError(f"不支持的操作: {action}")

            if self.config_path:
                final_cfg = atomic_save_config(self.config_path, updated, existing_config=self.config)
            else:
                final_cfg = _preserve_hidden_secrets(updated, self.config)
                redact.install_root_redaction_filter(_extract_config_secrets(final_cfg))

            # Hot-reload in-place so web server and notifier see updates immediately
            self.config.clear()
            self.config.update(final_cfg)
            return {"ok": True, "message": message}

    def _find_matching_airport_cfg(self, raw_item: dict[str, Any]) -> Optional[dict[str, Any]]:
        title = str(raw_item.get("title") or "")
        content = str(raw_item.get("content") or "")
        source_name = str(raw_item.get("source_name") or "").lower()
        haystack = f"{title}\n{content}".lower()

        with self._config_lock:
            airports = list(self.config.get("airports") or [])

        for ap in airports:
            name = str(ap.get("name") or "").strip()
            if name and name.lower() in haystack:
                return ap
            official_tg = str(ap.get("official_tg") or "").strip().lstrip("@").lower()
            if official_tg and (official_tg in source_name or official_tg in haystack):
                return ap
            homepage = str(ap.get("homepage") or "").strip()
            if homepage:
                host = urlsplit(homepage).netloc.lower()
                if host and host in haystack:
                    return ap
            for kw in ap.get("keywords") or []:
                kw_l = str(kw).strip().lower()
                if kw_l and kw_l in haystack:
                    return ap
        return None

    def _has_recent_official_maintenance(self, airport_cfg: dict[str, Any]) -> bool:
        official_tg = str(airport_cfg.get("official_tg") or "").strip().lstrip("@").lower()
        if not official_tg:
            return False
        maint_kws = [
            str(k).strip().lower()
            for k in ((self.config.get("rules") or {}).get("airport_maintenance_keywords") or ["维护公告", "例行维护", "系统升级"])
            if str(k).strip()
        ]
        cutoff = int(time.time()) - 12 * 3600
        recent = self.db.search_items(category="airport", limit=40)
        for row in recent:
            if int(row.get("created_at") or 0) < cutoff:
                continue
            if official_tg in str(row.get("source_name") or "").lower():
                text_l = f"{row.get('title', '')}\n{row.get('content', '')}".lower()
                if any(kw in text_l for kw in maint_kws):
                    return True
        return False

    def _build_db_stats_for_item(self, raw_item: dict[str, Any]) -> dict[str, Any]:
        title = str(raw_item.get("title") or "")
        content = str(raw_item.get("content") or "")
        source_type = str(raw_item.get("source_type") or "unknown")
        source_name = str(raw_item.get("source_name") or "unknown")
        author = str(raw_item.get("author") or "").strip().lower()
        url = str(raw_item.get("url") or "")
        canonical_url, _ = scorer.strip_aff_and_canonicalize(url)
        fp = scorer.compute_fingerprint(title, content, canonical_url)

        active_mutes = self.db.get_active_mute_rules()
        extra_block_keywords = [r["pattern"] for r in active_mutes if r["rule_type"] == "keyword"]
        extra_blocked_sources = [r["pattern"] for r in active_mutes if r["rule_type"] == "source"]
        muted_by_rule = self.db.is_muted_by_rules(
            title=title,
            content=content,
            source_name=source_name,
            canonical_url=canonical_url,
            fingerprint=fp,
        )

        rules = self.config.get("rules") or {}
        _, price_canonical_url, _ = scorer._select_canonical_url(raw_item)
        merchant, route = scorer.infer_price_identity(title, content, price_canonical_url, rules)
        plan_key = scorer.infer_price_plan_key(title, content, price_canonical_url, rules)
        price_stats = (
            self.db.get_90d_price_median(merchant, route=route, days=90, plan_key=plan_key)
            if merchant
            else {"count": 0, "median_usd": None, "min_usd": None}
        )

        db_stats: dict[str, Any] = {
            "extra_block_keywords": extra_block_keywords,
            "extra_blocked_sources": extra_blocked_sources,
            "muted_by_rule": muted_by_rule,
            "recent_independent_sources": 0,
            "official_maintenance_notice": False,
            "airport_probe": {},
            "price_stats": price_stats,
        }

        matched_ap = self._find_matching_airport_cfg(raw_item)
        if matched_ap is not None:
            ap_name = str(matched_ap.get("name") or "")
            kws = [ap_name] + [str(k) for k in (matched_ap.get("keywords") or [])]
            src_info = self.db.count_recent_independent_sources(
                keywords=kws,
                category="airport",
                hours=24,
                airport_name=ap_name,
                fault_only=True,
            )
            indep_count = int(src_info["source_count"])
            current_is_fault = (
                source_type == "probe"
                or scorer.is_airport_fault_signal(title, content)
            )
            if current_is_fault:
                src_key = f"{source_type}:{source_name}"
                dedup_key = (
                    f"{src_key}:author:{author}"
                    if author and author != source_name.strip().lower()
                    else src_key
                )
                if dedup_key not in src_info["sources"]:
                    indep_count += 1
            db_stats["recent_independent_sources"] = indep_count
            db_stats["official_maintenance_notice"] = self._has_recent_official_maintenance(matched_ap)

            health = self.db.get_airport_health_stats(ap_name, days=30)
            latest = health.get("latest_probe") or {}
            probe_snap = raw_item.get("_probe_snapshot")
            if latest or isinstance(probe_snap, dict):
                snap = probe_snap if isinstance(probe_snap, dict) else {}
                zeroed_regions = list(snap.get("core_regions_zeroed") or [])
                if not zeroed_regions and latest:
                    reg_base = self.db.get_airport_region_baseline(ap_name, days=7)
                    raw_rc = latest.get("region_counts")
                    try:
                        cur_rc = json.loads(raw_rc) if isinstance(raw_rc, str) else (raw_rc or {})
                    except json.JSONDecodeError:
                        cur_rc = {}
                    for reg in ("HK", "JP", "SG", "US"):
                        if int(reg_base.get(reg) or 0) > 0 and int(cur_rc.get(reg) or 0) == 0:
                            zeroed_regions.append(reg)

                db_stats["airport_probe"] = {
                    "health_status": snap.get("health_status") or latest.get("health_status", ""),
                    "consecutive_failures": int(health.get("consecutive_failures") or 0),
                    "homepage_ok": bool(snap.get("homepage_ok") if "homepage_ok" in snap else latest.get("homepage_ok")),
                    "sub_ok": bool(snap.get("sub_ok") if "sub_ok" in snap else latest.get("sub_ok")),
                    "node_count": int(snap.get("node_count") if "node_count" in snap else latest.get("node_count", -1)),
                    "baseline_node_count": float(health.get("baseline_node_count", -1.0)),
                    "announcement_node_ratio": float(
                        snap.get("announcement_node_ratio")
                        if "announcement_node_ratio" in snap
                        else (latest.get("announcement_node_ratio") or 0.0)
                    ),
                    "fake_nodes_detected": bool(
                        snap.get("fake_nodes_detected")
                        if "fake_nodes_detected" in snap
                        else latest.get("fake_nodes_detected")
                    ),
                    "core_regions_zeroed": zeroed_regions,
                    "ssl_days_left": snap.get("ssl_days_left") if "ssl_days_left" in snap else latest.get("ssl_days_left"),
                }

        return db_stats

    def process_raw_item(self, raw_item: dict[str, Any]) -> dict[str, Any]:
        dedup_hours = int((self.config.get("rules") or {}).get("dedup_window_hours", 72))
        db_stats = self._build_db_stats_for_item(raw_item)
        scored = scorer.classify_and_score(raw_item, self.config, db_stats)

        # Hard safeguard: never persist any configured sub_url in items table
        sub_urls = self._configured_sub_urls()
        if scored["url"] in sub_urls:
            scored["url"] = ""
        if scored["canonical_url"] in sub_urls:
            scored["canonical_url"] = ""

        item_id, is_new = self.db.upsert_item(scored, dedup_window_hours=dedup_hours)
        scored["id"] = item_id

        # Record VPS normalized price into 90-day price_history (only known period & non-OOS)
        pinfo = scored.get("price_info")
        if (
            is_new
            and not scored["muted"]
            and scored["category"] == "vps"
            and scored.get("price_eligible_for_history")
            and isinstance(pinfo, dict)
            and pinfo.get("period_known")
        ):
            eff_usd = pinfo.get("effective_annual_usd")
            if eff_usd is None:
                eff_usd = pinfo.get("annual_usd")
            merchant = str(scored.get("price_merchant") or "")
            route = str(scored.get("price_route") or "general")
            plan_key = str(scored.get("price_plan_key") or "")
            if merchant and eff_usd is not None:
                self.db.record_price(
                    merchant=merchant,
                    route=route,
                    annual_usd=float(eff_usd),
                    raw_price=str(pinfo.get("raw_price") or ""),
                    currency=str(pinfo.get("currency") or "USD"),
                    source_name=scored["source_name"],
                    item_id=item_id,
                    plan_key=plan_key,
                    period=str(pinfo.get("period") or "unknown"),
                    amount=float(pinfo["amount"]) if pinfo.get("amount") is not None else None,
                    parser_version=int(pinfo.get("parser_version") or scorer.PRICE_PARSER_VERSION),
                )

        if (
            is_new
            and scored["category"] == "airport"
            and scored["airport_name"]
            and scored["risk_level"] in ("L2", "L3", "L4")
        ):
            evidence = self._safe_evidence_url(scored["canonical_url"] or scored["url"])
            self.db.record_airport_event(
                airport_name=scored["airport_name"],
                event_type="alert",
                risk_level=scored["risk_level"],
                summary=scored["title"][:240],
                evidence_url=evidence,
                source_name=scored["source_name"],
            )

        pushed = False
        if (
            is_new
            and not scored["muted"]
            and not scored.get("is_out_of_stock")
            and scored.get("should_push_realtime")
            and self.notifier.should_push_realtime(scored)
        ):
            pushed = self.notifier.push_item(scored)
            if pushed:
                self.db.mark_pushed_realtime(item_id)

        return {
            "id": item_id,
            "is_new": is_new,
            "pushed": pushed,
            "category": scored["category"],
            "score": scored["score"],
            "risk_level": scored["risk_level"],
            "is_historical_low": bool(scored.get("is_historical_low")),
            "stock_status": str(scored.get("stock_status") or "unknown"),
            "is_out_of_stock": bool(scored.get("is_out_of_stock")),
        }

    def run_poll_cycle(self, apply_jitter: bool = True) -> dict[str, int]:
        if not self._poll_lock.acquire(blocking=False):
            return {"fetched": 0, "inserted": 0, "duplicates": 0, "pushed": 0}

        with self._config_lock:
            timeout = int(self.config.get("http_timeout_sec", 12))
            tg_interval = float(self.config.get("tg_min_interval_sec", 1.5))
            sources = copy.deepcopy(self.config.get("sources") or {})
            airports = copy.deepcopy(self.config.get("airports") or [])
            whmcs_monitors = copy.deepcopy(self.config.get("whmcs_monitors") or [])

        tg_tasks: list[tuple[str, Any]] = []
        rss_tasks: list[tuple[str, Any]] = []
        whmcs_tasks: list[tuple[str, Any]] = []
        seen_tg: set[str] = set()

        for ch in sources.get("telegram_channels") or []:
            if not ch.get("enabled", True):
                continue
            handle = str(ch.get("channel") or "").strip().lstrip("@")
            if handle and handle.lower() not in seen_tg:
                seen_tg.add(handle.lower())
                hint = str(ch.get("category_hint") or "auto")
                tg_tasks.append(
                    (
                        f"tg:{handle}",
                        lambda h=handle, ht=hint: collectors.fetch_telegram_channel(
                            h,
                            timeout=timeout,
                            category_hint=ht,
                            http_cache=self._http_cache,
                            db=self.db,
                            min_interval=tg_interval,
                        ),
                    )
                )

        for ap in airports:
            tg_ch = str(ap.get("official_tg") or "").strip().lstrip("@")
            if tg_ch and tg_ch.lower() not in seen_tg:
                seen_tg.add(tg_ch.lower())
                tg_tasks.append(
                    (
                        f"tg:{tg_ch}",
                        lambda h=tg_ch: collectors.fetch_telegram_channel(
                            h,
                            timeout=timeout,
                            category_hint="airport",
                            http_cache=self._http_cache,
                            db=self.db,
                            min_interval=tg_interval,
                        ),
                    )
                )

        for feed in sources.get("rss_feeds") or []:
            if not feed.get("enabled", True):
                continue
            fname = str(feed.get("name") or "").strip()
            furl = str(feed.get("url") or "").strip()
            if fname and furl:
                hint = str(feed.get("category_hint") or "auto")
                rss_tasks.append(
                    (
                        f"rss:{fname}",
                        lambda n=fname, u=furl, ht=hint: collectors.fetch_rss_feed(
                            n,
                            u,
                            timeout=timeout,
                            category_hint=ht,
                            http_cache=self._http_cache,
                            db=self.db,
                        ),
                    )
                )

        for mon in whmcs_monitors:
            if not mon.get("enabled", True):
                continue
            mname = str(mon.get("name") or "").strip()
            if mname and mon.get("url"):
                whmcs_tasks.append(
                    (
                        f"whmcs:{mname}",
                        lambda cfg=mon: collectors.check_whmcs_stock(
                            cfg,
                            self._whmcs_state_cache,
                            timeout=timeout,
                            db=self.db,
                        ),
                    )
                )

        fetched = 0
        inserted = 0
        duplicates = 0
        pushed = 0

        try:
            raw_items: list[dict[str, Any]] = []

            def _run_group(group_tasks: list[tuple[str, Any]], max_workers: int, jitter_hi: float) -> None:
                if not group_tasks:
                    return
                with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
                    future_map = {}
                    for label, fn in group_tasks:
                        if apply_jitter and jitter_hi > 0:
                            time.sleep(random.uniform(0.05, jitter_hi))
                        future_map[pool.submit(fn)] = label
                    for fut in concurrent.futures.as_completed(future_map):
                        label = future_map[fut]
                        try:
                            res = fut.result()
                            if isinstance(res, list):
                                raw_items.extend(res)
                            elif isinstance(res, dict):
                                raw_items.append(res)
                        except Exception as exc:
                            logger.warning("Collector %s failed: %s", label, redact.mask_text(str(exc)))

            _run_group(tg_tasks, max_workers=1, jitter_hi=0.4)
            _run_group(rss_tasks, max_workers=3, jitter_hi=0.5)
            _run_group(whmcs_tasks, max_workers=2, jitter_hi=0.6)

            fetched = len(raw_items)
            for raw in raw_items:
                res = self.process_raw_item(raw)
                if res["is_new"]:
                    inserted += 1
                else:
                    duplicates += 1
                if res["pushed"]:
                    pushed += 1

            self._maybe_maintenance()
            logger.info(
                "Poll cycle done: fetched=%d inserted=%d duplicates=%d pushed=%d rss=%.1fMB",
                fetched,
                inserted,
                duplicates,
                pushed,
                get_process_rss_mb(),
            )
        finally:
            self._poll_lock.release()

        return {
            "fetched": fetched,
            "inserted": inserted,
            "duplicates": duplicates,
            "pushed": pushed,
        }

    def run_probe_cycle(self) -> dict[str, int]:
        if not self._probe_lock.acquire(blocking=False):
            return {"checked": 0, "abnormal": 0, "alerts": 0}

        with self._config_lock:
            timeout = int(self.config.get("http_timeout_sec", 10))
            airports = copy.deepcopy(self.config.get("airports") or [])

        checked = 0
        abnormal = 0
        alerts = 0

        try:
            for ap in airports:
                if not ap.get("homepage") and not ap.get("sub_url"):
                    continue
                res = probe.probe_airport(ap, timeout=timeout, db=self.db)
                self.db.record_airport_probe(res)
                checked += 1

                if res["health_status"] in ("degraded", "down"):
                    abnormal += 1
                    stats = self.db.get_airport_health_stats(res["airport_name"], days=30)
                    consec = int(stats.get("consecutive_failures") or 1)
                    if (
                        res["health_status"] == "down"
                        or res.get("fake_nodes_detected")
                        or consec >= 2
                        or bool(ap.get("is_priority"))
                    ):
                        safe_homepage = str(res.get("homepage") or "").strip()
                        synthetic_item = {
                            "source_type": "probe",
                            "source_name": "active_probe",
                            "author": "active_probe",
                            "title": f"{res['airport_name']} 探活异常 ({res['health_status']})",
                            "content": (
                                f"机场 {res['airport_name']} 主动探活异常: {res['anomaly_reason']} | "
                                f"HTTP {res['http_status']} | 节点数 {res['node_count']} | 连续异常 {consec} 次"
                            ),
                            "url": safe_homepage,
                            "external_urls": [],
                            "category_hint": "airport",
                            "is_priority": bool(ap.get("is_priority")),
                            "published_at": res["checked_at"],
                            "_probe_snapshot": res,
                        }
                        outcome = self.process_raw_item(synthetic_item)
                        if outcome["is_new"]:
                            alerts += 1

            logger.info("Probe cycle done: checked=%d abnormal=%d alerts=%d", checked, abnormal, alerts)
        finally:
            self._probe_lock.release()

        return {"checked": checked, "abnormal": abnormal, "alerts": alerts}

    def run_digest_cycle(self) -> dict[str, Any]:
        with self._digest_lock:
            min_score = int((self.config.get("rules") or {}).get("digest_score_threshold", 60))
            items = self.db.get_pending_digest_items(min_score=min_score, hours=24, limit=50)
            probes = self.db.get_latest_airport_probes()
            sent = self.notifier.send_daily_digest(items, probes)
            if sent and items:
                self.db.mark_pushed_digest([int(it["id"]) for it in items])
            logger.info("Digest cycle done: items=%d probes=%d sent=%s", len(items), len(probes), sent)
            return {"item_count": len(items), "probe_count": len(probes), "sent": sent}

    def handle_ingest(self, payload: dict[str, Any]) -> dict[str, int]:
        with self._config_lock:
            priority_handles = {
                str(acc.get("handle") or "").strip().lstrip("@").lower()
                for acc in ((self.config.get("sources") or {}).get("x_accounts") or [])
                if acc.get("enabled", True) and acc.get("is_priority")
            }
        normalized = collectors.normalize_ingested_payload(payload)
        inserted = 0
        duplicates = 0
        pushed = 0

        for item in normalized:
            src_lower = str(item.get("source_name") or "").lower()
            if any(h and f"@{h}" in src_lower for h in priority_handles):
                item["is_priority"] = True
            res = self.process_raw_item(item)
            if res["is_new"]:
                inserted += 1
            else:
                duplicates += 1
            if res["pushed"]:
                pushed += 1

        return {
            "received": len(normalized),
            "inserted": inserted,
            "duplicates": duplicates,
            "pushed": pushed,
        }

    def _maybe_maintenance(self) -> None:
        now = int(time.time())
        if now - self._last_maint_ts >= 3600:
            self._last_maint_ts = now
            try:
                m_res = self.db.maintenance()
                logger.debug("DB maintenance finished: %s", m_res)
            except Exception as exc:
                logger.warning("DB maintenance error: %s", exc)

        if now - self._last_prune_ts >= 86400:
            self._last_prune_ts = now
            rules = self.config.get("rules") or {}
            res = self.db.prune_old_data(
                low_score_days=int(rules.get("retention_days_low_score", 30)),
                high_score_days=int(rules.get("retention_days_high_score", 180)),
                low_score_cutoff=int(rules.get("digest_score_threshold", 60)),
                run_vacuum=False,
            )
            logger.info("DB prune finished: %s", res)

    def _scheduler_loop(self) -> None:
        poll_interval = max(30, int(self.config.get("poll_interval_sec", 180)))
        probe_interval = max(120, int(self.config.get("probe_interval_sec", 1800)))
        digest_hhmm = str(self.config.get("digest_time_hhmm") or "21:30").strip()

        next_poll = 0.0
        next_probe = 0.0

        while not self._stop_event.is_set():
            now = time.monotonic()
            if now >= next_poll:
                try:
                    self.run_poll_cycle()
                except Exception as exc:
                    logger.exception("Scheduled poll error: %s", exc)
                jitter = random.uniform(-5.0, 10.0)
                next_poll = time.monotonic() + max(30.0, poll_interval + jitter)

            if now >= next_probe:
                try:
                    self.run_probe_cycle()
                except Exception as exc:
                    logger.exception("Scheduled probe error: %s", exc)
                jitter = random.uniform(-10.0, 20.0)
                next_probe = time.monotonic() + max(120.0, probe_interval + jitter)

            today_str = time.strftime("%Y-%m-%d", time.localtime())
            hhmm_now = time.strftime("%H:%M", time.localtime())
            if self._last_digest_date != today_str and hhmm_now >= digest_hhmm:
                self._last_digest_date = today_str
                try:
                    self.run_digest_cycle()
                except Exception as exc:
                    logger.exception("Scheduled digest error: %s", exc)

            wall_now = int(time.time())
            if wall_now - self._last_healthcheck_ts >= 300:
                self._last_healthcheck_ts = wall_now
                if self.config.get("healthcheck_url"):
                    self.notifier.ping_healthcheck()

            self._stop_event.wait(timeout=5.0)

    def run_daemon(self) -> None:
        self._web_server = RadarWebServer(
            config=self.config,
            db=self.db,
            notifier=self.notifier,
            callbacks={
                "on_ingest": self.handle_ingest,
                "on_trigger_poll": self.run_poll_cycle,
                "on_trigger_probe": self.run_probe_cycle,
                "on_trigger_digest": self.run_digest_cycle,
                "on_save_watchlist": self.update_watchlist,
            },
        )

        sched_thread = threading.Thread(target=self._scheduler_loop, name="scheduler", daemon=True)
        sched_thread.start()

        if self.bot_poller.is_enabled():
            self.bot_poller.start()

        def _handle_signal(signum: int, _frame: Any) -> None:
            logger.info("Received signal %d, shutting down...", signum)
            self._stop_event.set()
            self.bot_poller.stop()
            if self._web_server is not None:
                threading.Thread(target=self._web_server.shutdown, daemon=True).start()

        signal.signal(signal.SIGTERM, _handle_signal)
        signal.signal(signal.SIGINT, _handle_signal)

        try:
            self._web_server.serve_forever()
        finally:
            self.close()


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Lightweight VPS & Airport Radar")
    parser.add_argument("--config", default="./config.json", help="Path to JSON config file")
    parser.add_argument("--once", action="store_true", help="Run one poll + probe cycle and exit")
    parser.add_argument("--digest", action="store_true", help="Generate and send daily digest now and exit")
    parser.add_argument("--probe-only", action="store_true", help="Run one airport probe cycle and exit")
    return parser.parse_args(argv)


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(argv)
    if not os.path.exists(args.config):
        logger.error("Config file not found: %s", args.config)
        return 1

    cfg = load_config(args.config)
    engine = RadarEngine(cfg, config_path=args.config)

    try:
        if args.probe_only:
            res = engine.run_probe_cycle()
            print(json.dumps(res, ensure_ascii=False))
            return 0
        if args.digest:
            res = engine.run_digest_cycle()
            print(json.dumps(res, ensure_ascii=False))
            return 0
        if args.once:
            poll_res = engine.run_poll_cycle()
            probe_res = engine.run_probe_cycle()
            if cfg.get("healthcheck_url"):
                engine.notifier.ping_healthcheck()
            print(json.dumps({"poll": poll_res, "probe": probe_res}, ensure_ascii=False))
            return 0

        engine.run_daemon()
        return 0
    finally:
        engine.close()


if __name__ == "__main__":
    sys.exit(main())
