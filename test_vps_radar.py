from __future__ import annotations

import base64
import copy
import gzip
import io
import json
import logging
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from email.message import Message
from unittest import mock

import collectors
import main as radar_main
import probe
import redact
import scorer
from db import RadarDB
from notifier import Notifier, TelegramBotPoller
from web import DASHBOARD_HTML, RadarWebServer, get_process_rss_mb


class _FakeHTTPResponse:
    def __init__(self, body: bytes, status: int = 200, headers: dict[str, str] | None = None) -> None:
        self._buf = io.BytesIO(body)
        self.status = status
        msg = Message()
        for k, v in (headers or {}).items():
            msg[k] = v
        self.headers = msg

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        return False


def _load_sample_config(db_path: str) -> dict:
    cfg_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.example.json")
    with open(cfg_path, "r", encoding="utf-8") as fh:
        cfg = json.load(fh)
    cfg["database_path"] = db_path
    cfg["web"]["host"] = "127.0.0.1"
    cfg["web"]["port"] = 0
    cfg["web"]["access_token"] = "test-web-token"
    cfg["ingest_secret"] = "test-ingest-secret"
    cfg["tg_min_interval_sec"] = 0.0
    cfg["notify"]["burst_window_sec"] = 0
    cfg["notify"]["telegram"] = {
        "enabled": True,
        "bot_token": "123456:SUPER_SECRET_BOT_TOKEN_XYZ",
        "chat_id": "999999",
        "api_base": "https://api.telegram.org",
        "enable_bot_commands": True,
    }
    cfg["notify"]["bark"] = {
        "enabled": True,
        "server_url": "https://api.day.app",
        "device_key": "FAKE_BARK_KEY",
        "group": "VPSRadarTest",
    }
    cfg["airports"] = [
        {
            "name": "蓝海机场",
            "homepage": "https://blueocean.example",
            "sub_url": "https://blueocean.example/sub?token=SECRET_SUB_TOKEN_111",
            "official_tg": "blueocean_notice",
            "keywords": ["蓝海机场", "blueocean"],
            "is_priority": True,
        }
    ]
    return cfg


class TestVPSRadar(unittest.TestCase):
    def setUp(self) -> None:
        collectors.reset_collector_caches()
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test_radar.db")
        self.config = _load_sample_config(self.db_path)
        self.db = RadarDB(self.db_path)

    def tearDown(self) -> None:
        self.db.close()
        self.tmpdir.cleanup()

    # 1. General AFF parameter strip and canonicalization
    def test_01_aff_strip_and_canonicalize(self) -> None:
        raw = "HTTPS://Example.COM:443/cart.php?a=add&gid=7&aff=12345&utm_source=tg&ref=xyz#top"
        clean, is_aff = scorer.strip_aff_and_canonicalize(raw)
        self.assertTrue(is_aff)
        self.assertEqual(clean, "https://example.com/cart.php?a=add&gid=7")

        clean_no_aff, is_aff2 = scorer.strip_aff_and_canonicalize("https://dmit.io/cart.php?a=add&gid=1")
        self.assertFalse(is_aff2)
        self.assertEqual(clean_no_aff, "https://dmit.io/cart.php?a=add&gid=1")

    # 2. WHMCS cart.php preserves pid (no false dedup), aff.php strips pid
    def test_02_whmcs_pid_preserved_and_aff_path_pid_stripped(self) -> None:
        u1, aff1 = scorer.strip_aff_and_canonicalize("https://dmit.io/cart.php?a=add&pid=100&aff=999")
        u2, aff2 = scorer.strip_aff_and_canonicalize("https://dmit.io/cart.php?a=add&pid=200&aff=999")
        self.assertTrue(aff1)
        self.assertTrue(aff2)
        self.assertEqual(u1, "https://dmit.io/cart.php?a=add&pid=100")
        self.assertEqual(u2, "https://dmit.io/cart.php?a=add&pid=200")
        self.assertNotEqual(u1, u2)

        s1 = scorer.classify_and_score(
            {
                "source_type": "telegram",
                "source_name": "tg:dmitnews",
                "title": "DMIT LAX CN2 GIA 补货",
                "content": "补货链接",
                "url": "https://dmit.io/cart.php?a=add&pid=100&aff=999",
                "category_hint": "vps",
            },
            self.config,
        )
        s2 = scorer.classify_and_score(
            {
                "source_type": "telegram",
                "source_name": "tg:dmitnews",
                "title": "DMIT LAX CN2 GIA 补货",
                "content": "补货链接",
                "url": "https://dmit.io/cart.php?a=add&pid=200&aff=999",
                "category_hint": "vps",
            },
            self.config,
        )
        id1, new1 = self.db.upsert_item(s1, dedup_window_hours=72)
        id2, new2 = self.db.upsert_item(s2, dedup_window_hours=72)
        self.assertTrue(new1)
        self.assertTrue(new2)
        self.assertNotEqual(id1, id2)

        u_aff, is_aff_p = scorer.strip_aff_and_canonicalize("https://dmit.io/aff.php?aff=88&pid=100&code=abc")
        self.assertTrue(is_aff_p)
        self.assertEqual(u_aff, "https://dmit.io/aff.php")

    # 3. Dangerous URL schemes (javascript:, data:, vbscript:) rejected
    def test_03_dangerous_url_schemes_blocked(self) -> None:
        for bad in (
            "javascript:alert(1)",
            "JAVASCRIPT:alert(document.cookie)",
            "data:text/html,<script>alert(1)</script>",
            "vbscript:msgbox(1)",
        ):
            clean, is_aff = scorer.strip_aff_and_canonicalize(bad)
            self.assertEqual(clean, "")
            self.assertFalse(is_aff)

        scored = scorer.classify_and_score(
            {
                "source_type": "rss",
                "source_name": "NodeSeek",
                "title": "测试XSS链接",
                "content": "测试",
                "url": "javascript:alert(1)",
                "external_urls": ["javascript:alert(2)", "data:text/html,hi"],
                "category_hint": "deal",
            },
            self.config,
        )
        self.assertEqual(scored["url"], "")
        self.assertEqual(scored["canonical_url"], "")

    # 4. 72-hour fingerprint dedup across AFF tails and punctuation jitter
    def test_04_fingerprint_dedup_72h(self) -> None:
        item1 = {
            "source_type": "telegram",
            "source_name": "tg:dmitnews",
            "title": "【神车】DMIT 美西 CN2 GIA 补货 $29.90/年",
            "content": "DMIT LAX Pro 限量补货 https://dmit.io/cart.php?a=add&pid=183&aff=111",
            "url": "https://dmit.io/cart.php?a=add&pid=183&aff=111",
            "external_urls": ["https://dmit.io/cart.php?a=add&pid=183&aff=111"],
            "category_hint": "vps",
        }
        item2 = {
            "source_type": "rss",
            "source_name": "NodeSeek",
            "title": "[速冲] DMIT 美西 CN2 GIA 补货 $29.99/年!",
            "content": "DMIT LAX Pro 限量补货 https://dmit.io/cart.php?a=add&pid=183&ref=999",
            "url": "https://dmit.io/cart.php?a=add&pid=183&ref=999",
            "external_urls": ["https://dmit.io/cart.php?a=add&pid=183&ref=999"],
            "category_hint": "vps",
        }
        s1 = scorer.classify_and_score(item1, self.config)
        s2 = scorer.classify_and_score(item2, self.config)
        self.assertEqual(s1["fingerprint"], s2["fingerprint"])

        id1, new1 = self.db.upsert_item(s1, dedup_window_hours=72)
        id2, new2 = self.db.upsert_item(s2, dedup_window_hours=72)
        self.assertTrue(new1)
        self.assertFalse(new2)
        self.assertEqual(id1, id2)
        self.assertEqual(self.db.get_item(id1)["dup_count"], 2)

    # 5. VPS scoring: high value + AFF penalty (-20) does not kill top deals
    def test_05_vps_scoring_high_value_and_aff_penalty(self) -> None:
        clean_item = {
            "source_type": "rss",
            "source_name": "NodeSeek",
            "title": "搬瓦工 CN2 GIA 黑五限量闪购 $29.9/年",
            "content": "BandwagonHost CN2 GIA 传家宝补货，年付 $29.9",
            "url": "https://bwh81.net/cart.php?a=add&pid=10",
            "category_hint": "vps",
        }
        aff_item = copy.deepcopy(clean_item)
        aff_item["url"] = "https://bwh81.net/cart.php?a=add&pid=10&aff=8888"

        s_clean = scorer.classify_and_score(clean_item, self.config)
        s_aff = scorer.classify_and_score(aff_item, self.config)

        self.assertEqual(s_clean["category"], "vps")
        self.assertEqual(s_clean["score"], 100)
        self.assertFalse(s_clean["is_aff"])
        self.assertTrue(s_aff["is_aff"])
        self.assertGreaterEqual(s_aff["score"], 80)

    # 6. Block keywords zero score & priority list boost
    def test_06_block_keywords_and_priority_boost(self) -> None:
        blocked = {
            "source_type": "rss",
            "source_name": "NodeSeek",
            "title": "溢价出 DMIT CN2 GIA 传家宝",
            "content": "明盘收勿扰，带原油出",
            "url": "https://nodeseek.com/post-1",
            "category_hint": "vps",
        }
        s_blk = scorer.classify_and_score(blocked, self.config)
        self.assertEqual(s_blk["score"], 0)
        self.assertTrue(s_blk["muted"])
        self.assertFalse(s_blk["should_push_realtime"])

        normal_vps = {
            "source_type": "rss",
            "source_name": "LowEndBox",
            "title": "普通美西 1C1G KVM 促销 $25/yr",
            "content": "Standard LA KVM VPS",
            "url": "https://vendor.example/plan1",
            "category_hint": "vps",
        }
        prio_vps = copy.deepcopy(normal_vps)
        prio_vps["title"] = "Netcup 普通美西 1C1G KVM 促销 $25/yr"

        s_norm = scorer.classify_and_score(normal_vps, self.config)
        s_prio = scorer.classify_and_score(prio_vps, self.config)
        self.assertTrue(s_prio["is_priority"])
        self.assertGreater(s_prio["score"], s_norm["score"])

    # 7. Deal classification & AI/cloud credits scoring
    def test_07_deal_scoring_ai_credits(self) -> None:
        deal = {
            "source_type": "rss",
            "source_name": "V2EX",
            "title": "Cloudflare 开发者活动赠送 $50 免费额度与 API额度",
            "content": "限时白嫖永久免费额度，无需绑卡直接领",
            "url": "https://cloudflare.com/promo",
            "category_hint": "deal",
        }
        res = scorer.classify_and_score(deal, self.config)
        self.assertEqual(res["category"], "deal")
        self.assertGreaterEqual(res["score"], 80)
        self.assertTrue(res["should_push_realtime"])

    # 8. Single "史低年付" never triggers L4; multi-dim triggers L4; maintenance downgrades risk
    def test_08_airport_l4_false_positive_and_maintenance_downgrade(self) -> None:
        promo_only = scorer.classify_and_score(
            {
                "source_type": "telegram",
                "source_name": "tg:gebaopiCloud",
                "title": "某老牌机场双十一史低年付活动",
                "content": "周年庆史低年付 8 折优惠",
                "url": "https://t.me/gebaopiCloud/10",
                "category_hint": "airport",
            },
            self.config,
            {"recent_independent_sources": 1},
        )
        self.assertEqual(promo_only["category"], "airport")
        self.assertNotEqual(promo_only["risk_level"], "L4")
        self.assertEqual(promo_only["risk_level"], "L1")

        multi_l4 = scorer.classify_and_score(
            {
                "source_type": "telegram",
                "source_name": "tg:airportbbq1",
                "title": "蓝海机场推永久不限流套餐且仅收USDT随后删群",
                "content": "疑似跑路前兆，官方群已解散",
                "url": "https://t.me/airportbbq1/101",
                "category_hint": "airport",
            },
            self.config,
            {"recent_independent_sources": 1},
        )
        self.assertEqual(multi_l4["risk_level"], "L4")
        self.assertTrue(multi_l4["should_push_realtime"])

        maint_downgrade = scorer.classify_and_score(
            {
                "source_type": "rss",
                "source_name": "NodeSeek",
                "title": "蓝海机场节点失联无法连接",
                "content": "官方已发例行维护公告，预计两小时恢复",
                "url": "https://nodeseek.com/post-50",
                "category_hint": "airport",
            },
            self.config,
            {
                "recent_independent_sources": 3,
                "official_maintenance_notice": True,
                "airport_probe": {"health_status": "degraded", "consecutive_failures": 1},
            },
        )
        self.assertEqual(maint_downgrade["risk_level"], "L2")

    # 9. Fault-only independent source counting excludes casual chatter & upgrades L3 at >=3
    def test_09_airport_fault_only_independent_sources_and_l3(self) -> None:
        for idx, src in enumerate(("NodeSeek", "V2EX", "Linux.do")):
            self.db.upsert_item(
                {
                    "category": "airport",
                    "source_type": "rss",
                    "source_name": src,
                    "author": f"user{idx}",
                    "title": f"蓝海机场速度测评怎么样 {idx}",
                    "content": "晚上看油管挺流畅的",
                    "url": f"https://example.com/review/{idx}",
                    "canonical_url": f"https://example.com/review/{idx}",
                    "fingerprint": f"fp_casual_{idx}",
                    "score": 30,
                    "risk_level": "NONE",
                    "is_fault": False,
                    "airport_name": "蓝海机场",
                }
            )
        cnt_casual = self.db.count_recent_independent_sources(
            keywords=["蓝海机场"], category="airport", hours=24, airport_name="蓝海机场", fault_only=True
        )
        self.assertEqual(cnt_casual["source_count"], 0)

        for idx, src in enumerate(("NodeSeek", "V2EX", "tg:airportbbq1")):
            self.db.upsert_item(
                {
                    "category": "airport",
                    "source_type": "rss" if idx < 2 else "telegram",
                    "source_name": src,
                    "author": f"reporter{idx}",
                    "title": f"蓝海机场全红打不开 {idx}",
                    "content": "官网失联节点全挂",
                    "url": f"https://example.com/fault/{idx}",
                    "canonical_url": f"https://example.com/fault/{idx}",
                    "fingerprint": f"fp_fault_{idx}",
                    "score": 70,
                    "risk_level": "L1",
                    "is_fault": True,
                    "airport_name": "蓝海机场",
                }
            )
        cnt_fault = self.db.count_recent_independent_sources(
            keywords=["蓝海机场"], category="airport", hours=24, airport_name="蓝海机场", fault_only=True
        )
        self.assertEqual(cnt_fault["source_count"], 3)

        l3 = scorer.classify_and_score(
            {
                "source_type": "rss",
                "source_name": "Linux.do",
                "title": "蓝海机场大面积失联官网打不开",
                "content": "节点全红工单不回",
                "url": "https://linux.do/t/123",
                "category_hint": "airport",
            },
            self.config,
            {
                "recent_independent_sources": cnt_fault["source_count"],
                "airport_probe": {"health_status": "down", "consecutive_failures": 2},
            },
        )
        self.assertEqual(l3["risk_level"], "L3")
        self.assertTrue(l3["should_push_realtime"])

    # 10. Telegram t.me/s/ HTML parsing + ETag 304 conditional request
    def test_10_telegram_html_parser_and_etag_304(self) -> None:
        sample_html = b"""
        <html><body>
          <div class="tgme_widget_message_wrap">
            <div class="tgme_widget_message" data-post="dmitnews/501">
              <div class="tgme_widget_message_bubble">
                <div class="tgme_widget_message_text">DMIT CN2 GIA \xe8\xa1\xa5\xe8\xb4\xa7<br/>
                  <a href="https://dmit.io/cart.php?a=add&amp;pid=183&amp;aff=12">Buy Now</a>
                </div>
                <div class="tgme_widget_message_footer">
                  <time datetime="2026-12-25T10:00:00+00:00">10:00</time>
                </div>
              </div>
            </div>
          </div>
        </body></html>
        """
        cache: dict = {}
        with mock.patch(
            "urllib.request.urlopen",
            return_value=_FakeHTTPResponse(sample_html, headers={"ETag": '"v1"'}),
        ):
            msgs = collectors.fetch_telegram_channel(
                "dmitnews", category_hint="vps", http_cache=cache, db=self.db, min_interval=0.0
            )
        self.assertEqual(len(msgs), 1)
        self.assertEqual(msgs[0]["source_name"], "tg:dmitnews")
        self.assertEqual(cache["tg:dmitnews"]["etag"], '"v1"')

        err_304 = urllib.error.HTTPError("https://t.me/s/dmitnews", 304, "Not Modified", Message(), None)
        with mock.patch("urllib.request.urlopen", side_effect=err_304):
            msgs2 = collectors.fetch_telegram_channel(
                "dmitnews", category_hint="vps", http_cache=cache, db=self.db, min_interval=0.0
            )
        self.assertEqual(msgs2, [])
        src_health = self.db.get_source_health("tg:dmitnews")
        self.assertEqual(src_health[0]["consecutive_failures"], 0)

    # 11. RSS 2.0 + Atom parsing + anti gzip-bomb cap
    def test_11_rss2_atom_and_gzip_bomb_cap(self) -> None:
        compressed_bomb = gzip.compress(b"A" * (5 * 1024 * 1024))
        decompressed = collectors.safe_decompress(compressed_bomb, "gzip", max_bytes=65536)
        self.assertEqual(len(decompressed), 65536)

        rss_xml = b"""<?xml version="1.0" encoding="UTF-8"?>
        <rss version="2.0"><channel><title>TestRSS</title>
          <item>
            <title>RackNerd Black Friday $10.99/yr</title>
            <link>https://lowendbox.com/blog/rn-bf/</link>
            <description><![CDATA[<p>1C1G KVM <a href="https://racknerd.com/deal?aff=9">link</a></p>]]></description>
            <pubDate>Fri, 25 Dec 2026 08:00:00 +0000</pubDate>
          </item>
        </channel></rss>"""

        atom_xml = b"""<?xml version="1.0" encoding="UTF-8"?>
        <feed xmlns="http://www.w3.org/2005/Atom">
          <title>V2EX</title>
          <entry>
            <title>Cloudflare Free Tier Update</title>
            <link rel="alternate" href="https://www.v2ex.com/t/99999"/>
            <author><name>alice</name></author>
            <content type="html">&lt;p&gt;Free workers quota&lt;/p&gt;</content>
            <updated>2026-12-25T09:00:00Z</updated>
          </entry>
        </feed>"""

        with mock.patch("urllib.request.urlopen", return_value=_FakeHTTPResponse(rss_xml)):
            rss_items = collectors.fetch_rss_feed("LowEndBox", "https://lowendbox.com/feed/", category_hint="vps")
        self.assertEqual(len(rss_items), 1)
        self.assertEqual(rss_items[0]["title"], "RackNerd Black Friday $10.99/yr")

        with mock.patch("urllib.request.urlopen", return_value=_FakeHTTPResponse(atom_xml)):
            atom_items = collectors.fetch_rss_feed("V2EX", "https://www.v2ex.com/index.xml", category_hint="deal")
        self.assertEqual(len(atom_items), 1)
        self.assertEqual(atom_items[0]["author"], "alice")
        self.assertEqual(atom_items[0]["url"], "https://www.v2ex.com/t/99999")

    # 12. WHMCS stock monitor requires 2 consecutive confirmations & respects cooldown
    def test_12_whmcs_stock_two_confirm_and_cooldown(self) -> None:
        mon_cfg = {
            "name": "DMIT-LAX-Pro-WEE",
            "url": "https://www.dmit.io/cart.php?a=add&pid=183",
            "out_of_stock_keywords": ["Out of Stock"],
            "in_stock_keywords": ["Order Summary"],
            "cooldown_minutes": 60,
            "confirm_count": 2,
            "enabled": True,
        }
        state_cache: dict = {}

        with mock.patch("urllib.request.urlopen", return_value=_FakeHTTPResponse(b"<div>Out of Stock</div>")):
            self.assertIsNone(collectors.check_whmcs_stock(mon_cfg, state_cache, db=self.db))
        with mock.patch("urllib.request.urlopen", return_value=_FakeHTTPResponse(b"<div>Order Summary</div>")):
            self.assertIsNone(collectors.check_whmcs_stock(mon_cfg, state_cache, db=self.db))
        with mock.patch("urllib.request.urlopen", return_value=_FakeHTTPResponse(b"<div>Order Summary</div>")):
            alert = collectors.check_whmcs_stock(mon_cfg, state_cache, db=self.db)
        self.assertIsNotNone(alert)
        self.assertEqual(alert["source_type"], "whmcs")

        with mock.patch("urllib.request.urlopen", return_value=_FakeHTTPResponse(b"<div>Out of Stock</div>")):
            self.assertIsNone(collectors.check_whmcs_stock(mon_cfg, state_cache, db=self.db))
        with mock.patch("urllib.request.urlopen", return_value=_FakeHTTPResponse(b"<div>Order Summary</div>")):
            self.assertIsNone(collectors.check_whmcs_stock(mon_cfg, state_cache, db=self.db))
        with mock.patch("urllib.request.urlopen", return_value=_FakeHTTPResponse(b"<div>Order Summary</div>")):
            self.assertIsNone(collectors.check_whmcs_stock(mon_cfg, state_cache, db=self.db))

    # 13. Homepage CF challenge + healthy subscription => cf_protected (no alert)
    def test_13_probe_cf_shield_exemption_when_sub_healthy(self) -> None:
        sub_uris = "\n".join(
            [
                "trojan://pass@hk1.example:443#HK-01",
                "vless://uuid@jp1.example:443#JP-01",
                "ss://abc@sg1.example:8388#SG-01",
            ]
        )
        b64_sub = base64.b64encode(sub_uris.encode("utf-8"))

        def fake_urlopen(req, timeout=10):
            if "/sub" in req.full_url:
                return _FakeHTTPResponse(b64_sub, status=200)
            hdrs = Message()
            hdrs["cf-ray"] = "8f1234567890-SJC"
            hdrs["cf-mitigated"] = "challenge"
            raise urllib.error.HTTPError(
                req.full_url,
                403,
                "Forbidden",
                hdrs,
                io.BytesIO(b"<html><title>Just a moment...</title><body>Cloudflare</body></html>"),
            )

        with (
            mock.patch("probe._check_dns", return_value=(True, ["104.21.1.1"], "")),
            mock.patch("probe._check_ssl_cert", return_value=(60, "")),
            mock.patch("urllib.request.urlopen", side_effect=fake_urlopen),
        ):
            res = probe.probe_airport(self.config["airports"][0], db=self.db)

        self.assertEqual(res["health_status"], "cf_protected")
        self.assertTrue(res["cf_protected"])
        self.assertTrue(res["sub_ok"])
        self.assertEqual(res["node_count"], 3)

        engine = radar_main.RadarEngine(self.config)
        try:
            with mock.patch("probe.probe_airport", return_value=res):
                cycle = engine.run_probe_cycle()
            self.assertEqual(cycle["checked"], 1)
            self.assertEqual(cycle["abnormal"], 0)
            self.assertEqual(cycle["alerts"], 0)
        finally:
            engine.close()

    # 14. Announcement fake nodes & 7-day median node drop >50% detected
    def test_14_probe_announcement_nodes_and_7d_baseline_drop(self) -> None:
        now = int(time.time())
        for days_ago, count in ((1, 20), (2, 22), (3, 20)):
            self.db.record_airport_probe(
                {
                    "airport_name": "蓝海机场",
                    "homepage": "https://blueocean.example",
                    "sub_url": "https://blueocean.example/sub?token=***",
                    "http_status": 200,
                    "latency_ms": 100,
                    "homepage_ok": True,
                    "sub_status": 200,
                    "sub_ok": True,
                    "node_count": count,
                    "ssl_days_left": 60,
                    "dns_ok": True,
                    "health_status": "healthy",
                    "anomaly_reason": "正常",
                    "checked_at": now - days_ago * 86400,
                }
            )

        self.assertEqual(self.db.get_airport_node_baseline("蓝海机场", days=7), 20.0)

        degraded_sub = "\n".join(
            [
                "trojan://p@a.example:443#官网失联请更换域名",
                "trojan://p@b.example:443#最新公告维护通知",
                "trojan://p@c.example:443#到期续费防失联群组",
                "trojan://p@d.example:443#HK-01",
            ]
        )
        b64_deg = base64.b64encode(degraded_sub.encode("utf-8"))

        def fake_urlopen(req, timeout=10):
            if "/sub" in req.full_url:
                return _FakeHTTPResponse(b64_deg, status=200)
            return _FakeHTTPResponse(b"<html><title>BlueOcean</title></html>", status=200)

        with (
            mock.patch("probe._check_dns", return_value=(True, ["1.2.3.4"], "")),
            mock.patch("probe._check_ssl_cert", return_value=(60, "")),
            mock.patch("urllib.request.urlopen", side_effect=fake_urlopen),
        ):
            res = probe.probe_airport(self.config["airports"][0], db=self.db)

        self.assertEqual(res["health_status"], "degraded")
        self.assertEqual(res["node_count"], 4)
        self.assertGreaterEqual(res["announcement_node_ratio"], 0.75)
        self.assertGreater(res["node_drop_pct"], 50.0)

    # 15. No homepage + secret sub_url -> zero sub_url/token leak in DB, items, probes, events
    def test_15_no_sub_url_leak_without_homepage(self) -> None:
        secret_tok = "ULTRA_PRIVATE_SUB_TOKEN_98765"
        secret_sub = f"https://sub-only.example/api/v1/client/subscribe/{secret_tok}"
        self.config["notify"]["telegram"]["enabled"] = False
        self.config["notify"]["bark"]["enabled"] = False
        self.config["airports"] = [
            {
                "name": "纯订阅机场",
                "homepage": "",
                "sub_url": secret_sub,
                "official_tg": "",
                "keywords": ["纯订阅机场"],
                "is_priority": True,
            }
        ]

        engine = radar_main.RadarEngine(self.config)
        server = RadarWebServer(config=self.config, db=engine.db, notifier=engine.notifier)
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        base = f"http://127.0.0.1:{server.bound_port}"

        try:
            with (
                mock.patch("probe._check_dns", return_value=(True, ["1.2.3.4"], "")),
                mock.patch("probe._check_ssl_cert", return_value=(45, "")),
                mock.patch("urllib.request.urlopen", side_effect=urllib.error.URLError(f"failed {secret_sub}")),
            ):
                cycle = engine.run_probe_cycle()
            self.assertEqual(cycle["abnormal"], 1)
            self.assertEqual(cycle["alerts"], 1)

            events = engine.db.get_airport_events(airport_name="纯订阅机场")
            for ev in events:
                self.assertEqual(ev["evidence_url"], "")
                self.assertNotIn(secret_tok, json.dumps(ev, ensure_ascii=False))

            for path in ("/api/items", "/api/probes"):
                req = urllib.request.Request(
                    f"{base}{path}",
                    headers={"Authorization": "Bearer test-web-token"},
                )
                with urllib.request.urlopen(req, timeout=5) as resp:
                    raw_text = resp.read().decode("utf-8")
                self.assertNotIn(secret_tok, raw_text)
                self.assertNotIn(secret_sub, raw_text)
                if path == "/api/probes":
                    parsed = json.loads(raw_text)
                    self.assertNotIn("sub_url", parsed["probes"][0])
                    self.assertEqual(parsed["probes"][0]["sub_domain"], "sub-only.example")
        finally:
            server.shutdown()
            engine.close()

    # 16. Notifier error logs never leak plaintext Telegram Bot Token
    def test_16_notifier_redacts_telegram_bot_token_on_error(self) -> None:
        notifier = Notifier(self.config, db=self.db)
        real_token = self.config["notify"]["telegram"]["bot_token"]
        bad_err = urllib.error.URLError(f"connect failed https://api.telegram.org/bot{real_token}/sendMessage")

        with (
            mock.patch("urllib.request.urlopen", side_effect=bad_err),
            self.assertLogs("notifier", level="WARNING") as log_ctx,
        ):
            ok = notifier.send_telegram("test alert")

        self.assertFalse(ok)
        joined_logs = "\n".join(log_ctx.output)
        self.assertNotIn(real_token, joined_logs)
        self.assertIn("bot***", joined_logs)

    # 17. Notifier push + digest masks sub_url
    def test_17_notifier_push_and_digest_masks_sub_url(self) -> None:
        sent_requests: list[tuple[str, dict]] = []

        def fake_urlopen(req, timeout=12):
            body = json.loads(req.data.decode("utf-8")) if req.data else {}
            sent_requests.append((req.full_url, body))
            return _FakeHTTPResponse(b'{"ok": true, "code": 200}')

        notifier = Notifier(self.config, db=self.db)
        urgent_item = {
            "id": 7,
            "category": "airport",
            "source_name": "tg:airportbbq1",
            "title": "蓝海机场删群跑路实锤",
            "content": "订阅 https://blueocean.example/sub?token=SECRET_SUB_TOKEN_111 失效",
            "canonical_url": "https://blueocean.example/sub?token=SECRET_SUB_TOKEN_111",
            "score": 98,
            "risk_level": "L4",
            "is_priority": True,
            "reason": "命中多维L4跑路信号",
            "published_at": int(time.time()),
        }

        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            ok = notifier.push_item(urgent_item)
            self.assertTrue(ok)
            digest_ok = notifier.send_daily_digest([urgent_item], [])
            self.assertTrue(digest_ok)

        payload_dump = json.dumps(sent_requests, ensure_ascii=False)
        self.assertNotIn("SECRET_SUB_TOKEN_111", payload_dump)
        tg_calls = [req for req in sent_requests if "sendMessage" in req[0]]
        bark_calls = [req for req in sent_requests if "/push" in req[0]]
        self.assertIn("reply_markup", tg_calls[0][1])
        self.assertEqual(bark_calls[0][1].get("level"), "timeSensitive")

    # 18. SQLite WAL + source_health + prune + maintenance()
    def test_18_db_wal_source_health_prune_and_maintenance(self) -> None:
        mode = self.db._conn.execute("PRAGMA journal_mode;").fetchone()[0]
        self.assertEqual(str(mode).lower(), "wal")

        self.db.record_source_failure("rss:TestFeed", "HTTP 503", source_type="rss", source_name="TestFeed", backoff_sec=300)
        self.assertTrue(self.db.should_skip_source("rss:TestFeed"))
        self.db.record_source_success("rss:TestFeed", source_type="rss", source_name="TestFeed")
        self.assertFalse(self.db.should_skip_source("rss:TestFeed"))

        old_ts = int(time.time()) - 40 * 86400
        id_low, _ = self.db.upsert_item(
            {
                "category": "deal",
                "source_type": "rss",
                "source_name": "V2EX",
                "title": "旧低分促销记录",
                "content": "普通优惠活动",
                "url": "https://old.example/1",
                "canonical_url": "https://old.example/1",
                "fingerprint": "fp_old_low_001",
                "score": 40,
                "risk_level": "NONE",
            }
        )
        id_keep, _ = self.db.upsert_item(
            {
                "category": "vps",
                "source_type": "rss",
                "source_name": "NodeSeek",
                "title": "Netcup G11 特价传家宝",
                "content": "欧洲大盘鸡年付特价",
                "url": "https://netcup.example/g11",
                "canonical_url": "https://netcup.example/g11",
                "fingerprint": "fp_netcup_keep_002",
                "score": 88,
                "risk_level": "NONE",
                "starred": True,
            }
        )
        self.db._conn.execute("UPDATE items SET created_at = ? WHERE id IN (?, ?)", (old_ts, id_low, id_keep))
        self.db._conn.commit()

        found = self.db.search_items(query="Netcup")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["id"], id_keep)

        pruned = self.db.prune_old_data(low_score_days=30, high_score_days=180, low_score_cutoff=60)
        self.assertEqual(pruned["deleted_low_score_items"], 1)
        self.assertIsNone(self.db.get_item(id_low))
        self.assertIsNotNone(self.db.get_item(id_keep))

        maint = self.db.maintenance()
        self.assertEqual(maint["checkpoint"][0], 0)
        self.assertGreaterEqual(maint["page_count"], 1)

    # 19. Web XSS hardening (no inline onclick) + no ?token= query auth
    def test_19_web_xss_safety_and_bearer_only_auth(self) -> None:
        self.assertNotIn('onclick="muteSource(', DASHBOARD_HTML)
        self.assertNotIn("onclick=", DASHBOARD_HTML)
        self.assertIn("addEventListener('click'", DASHBOARD_HTML)
        self.assertIn("data-source=", DASHBOARD_HTML)

        self.config["notify"]["telegram"]["enabled"] = False
        self.config["notify"]["bark"]["enabled"] = False
        engine = radar_main.RadarEngine(self.config)
        evil_source = "x');alert(1);//"
        item_id, _ = engine.db.upsert_item(
            {
                "category": "vps",
                "source_type": "rss",
                "source_name": evil_source,
                "title": "XSS source test",
                "content": "body",
                "url": "javascript:alert(1)",
                "canonical_url": "javascript:alert(1)",
                "fingerprint": "fp_xss_001",
                "score": 70,
                "risk_level": "NONE",
            }
        )
        server = RadarWebServer(config=self.config, db=engine.db, notifier=engine.notifier)
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        base = f"http://127.0.0.1:{server.bound_port}"

        try:
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(f"{base}/api/items?token=test-web-token", timeout=5)
            self.assertEqual(ctx.exception.code, 401)

            req = urllib.request.Request(
                f"{base}/api/items",
                headers={"Authorization": "Bearer test-web-token"},
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(data["count"], 1)
            self.assertEqual(data["items"][0]["url"], "")
            self.assertEqual(data["items"][0]["canonical_url"], "")

            act_req = urllib.request.Request(
                f"{base}/api/action",
                data=json.dumps({"action": "mute_source", "item_id": item_id, "source_name": evil_source}).encode("utf-8"),
                headers={"Authorization": "Bearer test-web-token", "Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(act_req, timeout=5) as resp:
                res = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(res["ok"])
        finally:
            server.shutdown()
            engine.close()

    # 20. Web E2E: /healthz, /api/ingest auth + dedup, /api/items, /api/stats
    def test_20_web_e2e_ingest_dedup_and_stats(self) -> None:
        self.config["notify"]["telegram"]["enabled"] = False
        self.config["notify"]["bark"]["enabled"] = False
        engine = radar_main.RadarEngine(self.config)
        engine.db.record_source_success("tg:dmitnews", source_type="telegram", source_name="tg:dmitnews")
        server = RadarWebServer(
            config=self.config,
            db=engine.db,
            notifier=engine.notifier,
            callbacks={"on_ingest": engine.handle_ingest},
        )
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        base = f"http://127.0.0.1:{server.bound_port}"

        try:
            with urllib.request.urlopen(f"{base}/healthz", timeout=5) as resp:
                health = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(health["status"], "ok")
            self.assertGreater(health["rss_mb"], 0)

            bad_req = urllib.request.Request(
                f"{base}/api/ingest",
                data=b'{"title":"x"}',
                headers={"Content-Type": "application/json", "X-Ingest-Secret": "wrong"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(bad_req, timeout=5)
            self.assertEqual(ctx.exception.code, 401)

            payload = {
                "source_type": "x",
                "items": [
                    {
                        "handle": "DMIT_INC",
                        "title": "DMIT LAX CN2 GIA Flash Sale $29.9/yr",
                        "content": "Restock now https://dmit.io/cart.php?a=add&pid=183&aff=555",
                        "url": "https://x.com/DMIT_INC/status/123456",
                    }
                ],
            }
            body_bytes = json.dumps(payload).encode("utf-8")
            good_req = urllib.request.Request(
                f"{base}/api/ingest",
                data=body_bytes,
                headers={"Content-Type": "application/json", "X-Ingest-Secret": "test-ingest-secret"},
                method="POST",
            )
            with urllib.request.urlopen(good_req, timeout=5) as resp:
                res1 = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(res1["ok"])
            self.assertEqual(res1["inserted"], 1)

            good_req2 = urllib.request.Request(
                f"{base}/api/ingest",
                data=body_bytes,
                headers={"Content-Type": "application/json", "X-Ingest-Secret": "test-ingest-secret"},
                method="POST",
            )
            with urllib.request.urlopen(good_req2, timeout=5) as resp:
                res2 = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(res2["inserted"], 0)
            self.assertEqual(res2["duplicates"], 1)

            items_req = urllib.request.Request(
                f"{base}/api/items?q=DMIT",
                headers={"Authorization": "Bearer test-web-token"},
            )
            with urllib.request.urlopen(items_req, timeout=5) as resp:
                items_data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(items_data["count"], 1)
            self.assertEqual(items_data["items"][0]["canonical_url"], "https://dmit.io/cart.php?a=add&pid=183")
            self.assertIn("$29.90/年", items_data["items"][0]["price_badge"])

            stats_req = urllib.request.Request(
                f"{base}/api/stats",
                headers={"Authorization": "Bearer test-web-token"},
            )
            with urllib.request.urlopen(stats_req, timeout=5) as resp:
                stats_data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(len(stats_data["sources"]), 1)
            self.assertEqual(stats_data["sources"][0]["source_key"], "tg:dmitnews")
        finally:
            server.shutdown()
            engine.close()

    # 21. x_worker.js syntax validity (node --check, no /*, RSS/Atom/JSON)
    def test_21_x_worker_js_syntax_and_formats(self) -> None:
        worker_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "x_worker.js")
        self.assertTrue(os.path.exists(worker_path))
        with open(worker_path, "r", encoding="utf-8") as fh:
            js_src = fh.read()

        self.assertNotIn("/*", js_src)
        self.assertNotIn("rsshub.app/twitter/user", js_src)
        self.assertNotIn("nitter.net", js_src)
        self.assertIn("parseRss2Items", js_src)
        self.assertIn("parseAtomEntries", js_src)
        self.assertIn("parseJsonItems", js_src)
        self.assertIn("X-Ingest-Secret", js_src)

        node_bin = shutil.which("node")
        if node_bin:
            proc = subprocess.run([node_bin, "--check", worker_path], capture_output=True, text=True, timeout=10)
            self.assertEqual(proc.returncode, 0, f"node --check failed: {proc.stderr}")

    # 22. V3: redact.mask_url handles query secrets, path secrets, high-entropy paths, preserves pid & t.me/s/
    def test_22_redact_mask_url_query_and_path_secrets(self) -> None:
        self.assertEqual(
            redact.mask_url("https://ap.example/sub?token=abc123456&flag=clash"),
            "https://ap.example/sub?token=%2A%2A%2A&flag=clash",
        )
        self.assertEqual(
            redact.mask_url("https://ap.example/link/SECRET1234567890"),
            "https://ap.example/link/***",
        )
        self.assertEqual(
            redact.mask_url("https://ap.example/sub/abcdef0123456789"),
            "https://ap.example/sub/***",
        )
        self.assertEqual(
            redact.mask_url("https://ap.example/api/v1/client/subscribe/mysecret"),
            "https://ap.example/api/v1/client/subscribe/***",
        )
        self.assertEqual(
            redact.mask_url("https://ap.example/s/SuperSecretPath99"),
            "https://ap.example/s/***",
        )
        # Preserve WHMCS pid and public Telegram channel preview /s/<channel>
        self.assertEqual(
            redact.mask_url("https://www.dmit.io/cart.php?a=add&pid=183"),
            "https://www.dmit.io/cart.php?a=add&pid=183",
        )
        self.assertEqual(
            redact.mask_url("https://t.me/s/bandwagonhostnews"),
            "https://t.me/s/bandwagonhostnews",
        )

    # 23. V3: SecretRedactFilter intercepts TG bot token, Bearer token, and path-based sub URLs
    def test_23_secret_redact_filter_on_logs(self) -> None:
        buf = io.StringIO()
        handler = logging.StreamHandler(buf)
        flt = redact.SecretRedactFilter()
        handler.addFilter(flt)

        test_logger = logging.getLogger("test.v3.redact")
        test_logger.setLevel(logging.INFO)
        test_logger.propagate = False
        test_logger.addHandler(handler)
        try:
            test_logger.warning(
                "Error calling https://api.telegram.org/bot123456:MY_SECRET_TOKEN/sendMessage "
                "with Authorization: Bearer TOP_SECRET_JWT_999 and https://ap.example/link/SECRET1234567890"
            )
            try:
                raise RuntimeError("boom https://ap.example/sub/abcdef0123456789")
            except RuntimeError:
                test_logger.exception("caught failure")
        finally:
            test_logger.removeHandler(handler)

        output = buf.getvalue()
        self.assertNotIn("MY_SECRET_TOKEN", output)
        self.assertNotIn("TOP_SECRET_JWT_999", output)
        self.assertNotIn("SECRET1234567890", output)
        self.assertNotIn("abcdef0123456789", output)
        self.assertIn("/bot***/", output)
        self.assertIn("Bearer ***", output)
        self.assertIn("/link/***", output)

    # 24. V3: python3 -W error -m py_compile zero warnings across all .py files
    def test_24_py_compile_zero_warnings(self) -> None:
        base_dir = os.path.dirname(os.path.abspath(__file__))
        py_files = [
            "redact.py",
            "db.py",
            "scorer.py",
            "probe.py",
            "collectors.py",
            "notifier.py",
            "web.py",
            "main.py",
            "test_vps_radar.py",
        ]
        paths = [os.path.join(base_dir, f) for f in py_files]
        proc = subprocess.run(
            [sys.executable, "-W", "error", "-m", "py_compile", *paths],
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(proc.returncode, 0, f"py_compile warning/error: {proc.stderr}")

    # 25. V3: VPS price extraction normalization ($12/yr, ¥99/年, $2/mo, €10/yr) + 90-day historical low
    def test_25_vps_price_normalization_and_90d_historical_low(self) -> None:
        p1 = scorer.extract_and_normalize_price("RackNerd 特价 $12/yr", "")
        self.assertIsNotNone(p1)
        self.assertEqual(p1["annual_usd"], 12.0)

        p2 = scorer.extract_and_normalize_price("月付小鸡 $2/mo", "")
        self.assertIsNotNone(p2)
        self.assertEqual(p2["annual_usd"], 24.0)

        p3 = scorer.extract_and_normalize_price("年付特价 ¥99/年", "")
        self.assertIsNotNone(p3)
        self.assertAlmostEqual(p3["annual_usd"], round(99.0 / 7.2, 2), places=2)

        p4 = scorer.extract_and_normalize_price("欧洲机 €10/yr", "")
        self.assertIsNotNone(p4)
        self.assertAlmostEqual(p4["annual_usd"], round(10.0 / 0.92, 2), places=2)

        # Seed 3 historical prices around $30/yr for dmit + cn2 gia
        for price in (30.0, 32.0, 29.0):
            self.db.record_price(merchant="dmit", route="cn2 gia", annual_usd=price)

        stats = self.db.get_90d_price_median("dmit", route="cn2 gia", days=90)
        self.assertEqual(stats["count"], 3)
        self.assertEqual(stats["median_usd"], 30.0)

        # New $20/yr deal (< 80% of $30 median) triggers is_historical_low=True & +15 bonus
        base_item = {
            "source_type": "rss",
            "source_name": "NodeSeek",
            "title": "DMIT CN2 GIA 特价 $20/yr",
            "content": "DMIT LAX CN2 GIA 1C1G",
            "url": "https://dmit.io/cart.php?a=add&pid=99",
            "category_hint": "vps",
        }
        res_with_hist = scorer.classify_and_score(base_item, self.config, {"price_stats": stats})
        self.assertTrue(res_with_hist["is_historical_low"])
        self.assertIn("90天史低", res_with_hist["reason"])

        # Higher $35/yr deal does not trigger historical low
        high_item = copy.deepcopy(base_item)
        high_item["title"] = "DMIT CN2 GIA 常规价 $35/yr"
        res_high = scorer.classify_and_score(high_item, self.config, {"price_stats": stats})
        self.assertFalse(res_high["is_historical_low"])

    # 26. V3: Airport core region zero-out detection (HK/JP/SG/US)
    def test_26_probe_core_region_zero_out(self) -> None:
        now = int(time.time())
        self.db.record_airport_probe(
            {
                "airport_name": "蓝海机场",
                "homepage": "https://blueocean.example",
                "sub_url": "https://blueocean.example/sub?token=***",
                "http_status": 200,
                "latency_ms": 80,
                "homepage_ok": True,
                "sub_status": 200,
                "sub_ok": True,
                "node_count": 8,
                "region_counts": {"HK": 3, "JP": 2, "SG": 2, "US": 1},
                "ssl_days_left": 60,
                "dns_ok": True,
                "health_status": "healthy",
                "anomaly_reason": "正常",
                "checked_at": now - 86400,
            }
        )

        # Now HK and JP completely disappear; only SG and US remain
        sub_uris = "\n".join(
            [
                "trojan://p@sg1.example:443#新加坡-01",
                "trojan://p@sg2.example:443#SG-02",
                "trojan://p@us1.example:443#美国-洛杉矶-01",
                "trojan://p@us2.example:443#US-02",
                "trojan://p@de1.example:443#德国-01",
                "trojan://p@uk1.example:443#英国-01",
            ]
        )
        b64_sub = base64.b64encode(sub_uris.encode("utf-8"))

        def fake_urlopen(req, timeout=10):
            if "/sub" in req.full_url:
                return _FakeHTTPResponse(b64_sub, status=200)
            return _FakeHTTPResponse(b"<html><title>BlueOcean</title></html>", status=200)

        with (
            mock.patch("probe._check_dns", return_value=(True, ["1.2.3.4"], "")),
            mock.patch("probe._check_ssl_cert", return_value=(60, "")),
            mock.patch("urllib.request.urlopen", side_effect=fake_urlopen),
        ):
            res = probe.probe_airport(self.config["airports"][0], db=self.db)

        self.assertEqual(res["health_status"], "degraded")
        self.assertIn("HK", res["core_regions_zeroed"])
        self.assertIn("JP", res["core_regions_zeroed"])
        self.assertNotIn("SG", res["core_regions_zeroed"])
        self.assertIn("核心地区节点清零", res["anomaly_reason"])

    # 27. V3: Airport fake / loopback node detection (127.0.0.1 / 0.0.0.0) elevates risk
    def test_27_probe_fake_loopback_nodes_detected(self) -> None:
        clash_yaml = b"""
proxies:
  - {name: "HK-01", type: trojan, server: 127.0.0.1, port: 443, password: abc}
  - {name: "JP-01", type: trojan, server: 0.0.0.0, port: 443, password: abc}
  - {name: "SG-01", type: trojan, server: localhost, port: 443, password: abc}
  - {name: "US-01", type: trojan, server: 1.2.3.4, port: 443, password: abc}
"""

        def fake_urlopen(req, timeout=10):
            if "/sub" in req.full_url:
                return _FakeHTTPResponse(clash_yaml, status=200)
            return _FakeHTTPResponse(b"<html><title>BlueOcean</title></html>", status=200)

        with (
            mock.patch("probe._check_dns", return_value=(True, ["1.2.3.4"], "")),
            mock.patch("probe._check_ssl_cert", return_value=(60, "")),
            mock.patch("urllib.request.urlopen", side_effect=fake_urlopen),
        ):
            res = probe.probe_airport(self.config["airports"][0], db=self.db)

        self.assertTrue(res["fake_nodes_detected"])
        self.assertEqual(res["health_status"], "down")
        self.assertGreater(res["fake_node_ratio"], 0.30)

        scored = scorer.classify_and_score(
            {
                "source_type": "probe",
                "source_name": "active_probe",
                "title": "蓝海机场探活异常",
                "content": res["anomaly_reason"],
                "url": "https://blueocean.example",
                "category_hint": "airport",
            },
            self.config,
            {
                "recent_independent_sources": 1,
                "airport_probe": {
                    "health_status": res["health_status"],
                    "fake_nodes_detected": True,
                    "homepage_ok": True,
                    "sub_ok": False,
                },
            },
        )
        self.assertIn(scored["risk_level"], ("L3", "L4"))
        self.assertTrue(scored["should_push_realtime"])

    # 28. V3: TelegramBotPoller commands (/status, /probe, /search, /mute, /top) & chat_id auth
    def test_28_telegram_bot_poller_commands_and_auth(self) -> None:
        self.db.upsert_item(
            {
                "category": "vps",
                "source_type": "rss",
                "source_name": "NodeSeek",
                "title": "DMIT CN2 GIA 年度神机",
                "content": "DMIT 补货",
                "url": "https://dmit.io/cart.php?a=add&pid=183",
                "canonical_url": "https://dmit.io/cart.php?a=add&pid=183",
                "fingerprint": "fp_bot_test_1",
                "score": 92,
                "risk_level": "NONE",
            }
        )

        replies: list[str] = []
        notifier = Notifier(self.config, db=self.db)
        probe_called = {"count": 0}

        def fake_send_tg(text: str, **_kwargs) -> bool:
            replies.append(text)
            return True

        def fake_probe() -> dict:
            probe_called["count"] += 1
            return {"checked": 1, "abnormal": 0, "alerts": 0}

        poller = TelegramBotPoller(
            notifier=notifier,
            db=self.db,
            callbacks={"on_trigger_probe": fake_probe},
            get_rss_mb=lambda: 32.5,
        )

        with mock.patch.object(notifier, "send_telegram", side_effect=fake_send_tg):
            # Unauthorized stranger chat_id MUST be rejected
            ok_stranger = poller.process_update({"message": {"chat": {"id": "111111"}, "text": "/status"}})
            self.assertFalse(ok_stranger)
            self.assertEqual(len(replies), 0)

            # Authorized chat_id commands
            self.assertTrue(poller.process_update({"message": {"chat": {"id": "999999"}, "text": "/status"}}))
            self.assertIn("32.5 MB", replies[-1])

            self.assertTrue(poller.process_update({"message": {"chat": {"id": "999999"}, "text": "/search DMIT"}}))
            self.assertIn("DMIT CN2 GIA", replies[-1])

            self.assertTrue(poller.process_update({"message": {"chat": {"id": "999999"}, "text": "/top"}}))
            self.assertIn("Top 5", replies[-1])

            self.assertTrue(poller.process_update({"message": {"chat": {"id": "999999"}, "text": "/mute 垃圾推广"}}))
            self.assertTrue(any(r["pattern"] == "垃圾推广" for r in self.db.get_active_mute_rules()))

            self.assertTrue(poller.process_update({"message": {"chat": {"id": "999999"}, "text": "/probe"}}))
            self.assertEqual(probe_called["count"], 1)

    # 29. V3: Web /api/config/watchlist atomic save (0600) preserves hidden sub_url & bot_token
    def test_29_web_watchlist_atomic_save_preserves_secrets(self) -> None:
        cfg_file = os.path.join(self.tmpdir.name, "config.json")
        with open(cfg_file, "w", encoding="utf-8") as fh:
            json.dump(self.config, fh, ensure_ascii=False, indent=2)
        os.chmod(cfg_file, 0o600)

        engine = radar_main.RadarEngine(copy.deepcopy(self.config), config_path=cfg_file)
        server = RadarWebServer(
            config=engine.config,
            db=engine.db,
            notifier=engine.notifier,
            callbacks={"on_save_watchlist": engine.update_watchlist},
        )
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        base = f"http://127.0.0.1:{server.bound_port}"
        auth_headers = {"Authorization": "Bearer test-web-token", "Content-Type": "application/json"}

        try:
            # GET watchlist must NOT expose plaintext sub_url
            get_req = urllib.request.Request(f"{base}/api/config/watchlist", headers=auth_headers)
            with urllib.request.urlopen(get_req, timeout=5) as resp:
                wl_raw = resp.read().decode("utf-8")
            self.assertNotIn("SECRET_SUB_TOKEN_111", wl_raw)
            wl_data = json.loads(wl_raw)
            self.assertTrue(wl_data["airports"][0]["sub_configured"])
            self.assertEqual(wl_data["airports"][0]["sub_domain"], "blueocean.example")

            # Edit existing airport with blank sub_url -> must preserve original sub_url and bot_token
            edit_body = json.dumps(
                {
                    "action": "save_airport",
                    "airport": {
                        "name": "蓝海机场",
                        "homepage": "https://blueocean-new.example",
                        "sub_url": "",
                        "official_tg": "blueocean_notice",
                        "keywords": ["蓝海机场"],
                        "is_priority": True,
                    },
                }
            ).encode("utf-8")
            req_edit = urllib.request.Request(f"{base}/api/config/watchlist", data=edit_body, headers=auth_headers, method="POST")
            with urllib.request.urlopen(req_edit, timeout=5) as resp:
                self.assertTrue(json.loads(resp.read().decode("utf-8"))["ok"])

            # Add WHMCS monitor & block keyword
            wm_body = json.dumps(
                {
                    "action": "add_whmcs",
                    "monitor": {"name": "TestPlan", "url": "https://dmit.io/cart.php?a=add&pid=300", "confirm_count": 2},
                }
            ).encode("utf-8")
            with urllib.request.urlopen(
                urllib.request.Request(f"{base}/api/config/watchlist", data=wm_body, headers=auth_headers, method="POST"),
                timeout=5,
            ) as resp:
                self.assertTrue(json.loads(resp.read().decode("utf-8"))["ok"])

            bk_body = json.dumps({"action": "add_block_keyword", "keyword": "测速广告"}).encode("utf-8")
            with urllib.request.urlopen(
                urllib.request.Request(f"{base}/api/config/watchlist", data=bk_body, headers=auth_headers, method="POST"),
                timeout=5,
            ) as resp:
                self.assertTrue(json.loads(resp.read().decode("utf-8"))["ok"])

            # Verify persisted file permissions (0600) and preserved secrets
            mode = stat.S_IMODE(os.stat(cfg_file).st_mode)
            self.assertEqual(mode, 0o600)
            saved = radar_main.load_config(cfg_file)
            self.assertEqual(saved["airports"][0]["homepage"], "https://blueocean-new.example")
            self.assertEqual(saved["airports"][0]["sub_url"], "https://blueocean.example/sub?token=SECRET_SUB_TOKEN_111")
            self.assertEqual(saved["notify"]["telegram"]["bot_token"], "123456:SUPER_SECRET_BOT_TOKEN_XYZ")
            self.assertIn("测速广告", saved["rules"]["block_keywords"])
            self.assertTrue(any(m["name"] == "TestPlan" for m in saved["whmcs_monitors"]))
        finally:
            server.shutdown()
            engine.close()

    # 30. V3: Notifier burst coalescing & Telegram 429 retry_after handling
    def test_30_notifier_burst_coalescing_and_429_retry_after(self) -> None:
        cfg = copy.deepcopy(self.config)
        cfg["notify"]["burst_window_sec"] = 30
        cfg["notify"]["bark"]["enabled"] = False
        notifier = Notifier(cfg, db=self.db)

        sent_texts: list[str] = []

        def fake_urlopen_ok(req, timeout=12):
            body = json.loads(req.data.decode("utf-8"))
            sent_texts.append(body.get("text", ""))
            return _FakeHTTPResponse(b'{"ok": true}')

        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen_ok):
            # 3 rapid non-urgent 82-score items -> 1st sent immediately, 2nd & 3rd buffered and merged on flush
            for idx in range(3):
                ok = notifier.push_item(
                    {
                        "id": idx + 1,
                        "category": "vps",
                        "source_name": "NodeSeek",
                        "title": f"特价VPS #{idx + 1}",
                        "content": "测试内容",
                        "canonical_url": f"https://vendor.example/{idx}",
                        "score": 82,
                        "risk_level": "NONE",
                    }
                )
                self.assertTrue(ok)
            self.assertEqual(len(sent_texts), 1)
            self.assertTrue(notifier.flush_burst_buffer())
            self.assertEqual(len(sent_texts), 2)
            self.assertIn("突发情报合并 (2条)", sent_texts[1])

        # Telegram 429 retry_after backoff test
        call_count = {"n": 0}
        sleep_calls: list[float] = []

        def fake_urlopen_429(req, timeout=12):
            call_count["n"] += 1
            if call_count["n"] == 1:
                raise urllib.error.HTTPError(
                    req.full_url,
                    429,
                    "Too Many Requests",
                    Message(),
                    io.BytesIO(b'{"ok": false, "parameters": {"retry_after": 2}}'),
                )
            return _FakeHTTPResponse(b'{"ok": true}')

        with (
            mock.patch("urllib.request.urlopen", side_effect=fake_urlopen_429),
            mock.patch("time.sleep", side_effect=lambda s: sleep_calls.append(s)),
        ):
            ok_after_retry = notifier.send_telegram("retry test")
        self.assertTrue(ok_after_retry)
        self.assertEqual(call_count["n"], 2)
        self.assertIn(2.0, sleep_calls)

    # 31. V3: github-actions-relay.yml exists and contains required secrets/headers
    def test_31_github_actions_relay_template(self) -> None:
        yml_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "github-actions-relay.yml")
        self.assertTrue(os.path.exists(yml_path))
        with open(yml_path, "r", encoding="utf-8") as fh:
            yml = fh.read()
        self.assertIn("*/15 * * * *", yml)
        self.assertIn("RADAR_INGEST_URL", yml)
        self.assertIn("RADAR_INGEST_SECRET", yml)
        self.assertIn("X-Ingest-Secret", yml)

    # 32. Process RSS memory assertion (far below 200MB cap)
    def test_32_process_rss_under_limit(self) -> None:
        rss_mb = get_process_rss_mb()
        self.assertGreater(rss_mb, 0.0)
        self.assertLess(rss_mb, 150.0, f"RSS memory too high: {rss_mb} MB")


if __name__ == "__main__":
    unittest.main(verbosity=2)
