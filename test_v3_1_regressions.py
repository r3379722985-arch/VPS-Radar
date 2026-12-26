from __future__ import annotations

import copy
import os
import sqlite3
import tempfile
import time
import unittest

import scorer
from db import RadarDB
from main import RadarEngine
from notifier import Notifier
from web import RadarWebServer

FIXED_RATES: dict[str, float] = {
    "USD": 1.0,
    "CNY": 7.2,
    "EUR": 0.92,
    "GBP": 0.79,
    "HKD": 7.8,
    "CAD": 1.40,
    "AUD": 1.50,
    "SGD": 1.35,
    "JPY": 150.0,
    "TWD": 32.0,
    "NZD": 1.65,
}

VMISS_SAMPLE_CONTENT = """商家: VMISS
域名: 2005年03月27日
系列: JP - Osaka - IIJ
产品: JP.OSA.IIJ.Basic
库存: N 可用
优惠: 10%OFF - 9 折
价格: C$5 CAD / Monthly
1 Core
1024 MB
10GB SSD
500Mbps Port
500GB Bandwidth
1 IPv4 Included
[购买] 🟢"""


def _make_base_config(db_path: str) -> dict:
    return {
        "database_path": db_path,
        "web": {"host": "127.0.0.1", "port": 0, "access_token": "tok"},
        "ingest_secret": "sec",
        "airports": [],
        "whmcs_monitors": [],
        "rules": {
            "realtime_score_threshold": 80,
            "digest_score_threshold": 60,
            "dedup_window_hours": 72,
            "aff_penalty": -20,
            "out_of_stock_penalty": -10,
            "max_annual_price_usd": 35.0,
            "budget_annual_price_usd": 15.0,
            "exchange_rates": dict(FIXED_RATES),
            "priority_keywords": ["DMIT", "BandwagonHost", "CN2 GIA"],
            "vps_line_keywords": ["CN2 GIA", "CMIN2", "AS9929", "9929", "IIJ", "软银", "GIA"],
            "vps_promo_keywords": ["黑五", "闪购", "限量", "补货", "特价", "史低"],
            "vps_trusted_vendors": ["DMIT", "BandwagonHost", "VMISS", "RackNerd", "V.PS"],
            "deal_high_value_keywords": ["免费额度", "白嫖"],
            "airport_keywords": ["机场", "订阅", "跑路"],
            "low_reputation_vendors": ["灵车"],
            "block_keywords": ["溢价出", "求购"],
        },
        "notify": {
            "burst_window_sec": 0,
            "telegram": {"enabled": False, "bot_token": "", "chat_id": ""},
            "bark": {"enabled": False, "device_key": ""},
        },
    }


class TestV31PriceParser(unittest.TestCase):
    """Covers bug_report_v3_1.md §4.5 cases 1–15 plus audit edge cases."""

    def test_01_cad_inline_code_and_monthly(self) -> None:
        info = scorer.extract_and_normalize_price(
            "", "价格: C$5 CAD / Monthly", exchange_rates=FIXED_RATES
        )
        self.assertIsNotNone(info)
        assert info is not None
        self.assertEqual(info["currency"], "CAD")
        self.assertEqual(info["period"], "month")
        self.assertTrue(info["period_known"])
        self.assertAlmostEqual(info["annual_native"], 60.0, places=2)
        self.assertAlmostEqual(info["annual_usd"], round(60.0 / FIXED_RATES["CAD"], 2), places=2)
        self.assertIn("CAD / Monthly", info["raw_price"])

    def test_02_monthly_suffix_variants(self) -> None:
        variants = [
            "$5 / Monthly",
            "$5 Monthly",
            "$5/mo",
            "$5 per month",
            "$5 月付",
            "$5/month",
            "$5/m",
            "$5 p/m",
            "$5 pm",
        ]
        for text in variants:
            with self.subTest(text=text):
                info = scorer.extract_and_normalize_price(text, "", exchange_rates=FIXED_RATES)
                self.assertIsNotNone(info)
                assert info is not None
                self.assertEqual(info["currency"], "USD")
                self.assertEqual(info["period"], "month")
                self.assertAlmostEqual(info["annual_usd"], 60.0, places=2)

    def test_03_prefix_period_monthly(self) -> None:
        for text in ("月付 $5", "Monthly $5", "Monthly: $5", "价格: 月付 $5"):
            with self.subTest(text=text):
                info = scorer.extract_and_normalize_price(text, "", exchange_rates=FIXED_RATES)
                self.assertIsNotNone(info)
                assert info is not None
                self.assertEqual(info["period"], "month")
                self.assertAlmostEqual(info["annual_usd"], 60.0, places=2)

    def test_04_quarterly_variants(self) -> None:
        for text in ("$30 / Quarterly", "$30 Quarterly", "季付 $30", "$30 季付"):
            with self.subTest(text=text):
                info = scorer.extract_and_normalize_price(text, "", exchange_rates=FIXED_RATES)
                self.assertIsNotNone(info)
                assert info is not None
                self.assertEqual(info["period"], "quarter")
                self.assertAlmostEqual(info["annual_usd"], 120.0, places=2)

    def test_05_semiannual_variants(self) -> None:
        for text in ("$50 / Semi-Annually", "$50 Semi-Annually", "半年付 $50", "$50 半年"):
            with self.subTest(text=text):
                info = scorer.extract_and_normalize_price(text, "", exchange_rates=FIXED_RATES)
                self.assertIsNotNone(info)
                assert info is not None
                self.assertEqual(info["period"], "halfyear")
                self.assertAlmostEqual(info["annual_usd"], 100.0, places=2)

    def test_06_annual_variants(self) -> None:
        for text in ("$40 / Annually", "$40 Annually", "$40/yr", "$40 Yearly", "$40 年付", "年付 $40"):
            with self.subTest(text=text):
                info = scorer.extract_and_normalize_price(text, "", exchange_rates=FIXED_RATES)
                self.assertIsNotNone(info)
                assert info is not None
                self.assertEqual(info["period"], "year")
                self.assertAlmostEqual(info["annual_usd"], 40.0, places=2)

    def test_07_biennial_and_triennial(self) -> None:
        for text in (
            "$70 / Biennially",
            "$70 Biennial",
            "Biennial $70",
            "$70 / 2 Years",
            "$70 / 2yr",
            "$70 / 24 months",
            "两年付 $70",
            "2年付 $70",
            "$70 两年付",
        ):
            with self.subTest(text=text):
                info = scorer.extract_and_normalize_price(text, "", exchange_rates=FIXED_RATES)
                self.assertIsNotNone(info)
                assert info is not None
                self.assertEqual(info["period"], "biennial")
                self.assertAlmostEqual(info["annual_usd"], 35.0, places=2)

        for text in (
            "$90 / Triennially",
            "Triennial $90",
            "$90 / 3 Years",
            "$90 / 3yr",
            "$90 / 36 months",
            "三年付 $90",
            "3年付 $90",
        ):
            with self.subTest(text=text):
                info = scorer.extract_and_normalize_price(text, "", exchange_rates=FIXED_RATES)
                self.assertIsNotNone(info)
                assert info is not None
                self.assertEqual(info["period"], "triennial")
                self.assertAlmostEqual(info["annual_usd"], 30.0, places=2)

    def test_08_usd_variants(self) -> None:
        for text in ("$5 USD / Monthly", "US$5 / Monthly", "5 USD monthly", "5刀/月"):
            with self.subTest(text=text):
                info = scorer.extract_and_normalize_price(text, "", exchange_rates=FIXED_RATES)
                self.assertIsNotNone(info)
                assert info is not None
                self.assertEqual(info["currency"], "USD")
                self.assertEqual(info["period"], "month")
                self.assertAlmostEqual(info["annual_usd"], 60.0, places=2)

    def test_09_multicurrency_and_mixed_matrix(self) -> None:
        matrix = [
            ("CA$5 / Monthly", "CAD", 60.0 / FIXED_RATES["CAD"]),
            ("CAD 5 / Monthly", "CAD", 60.0 / FIXED_RATES["CAD"]),
            ("5 CAD / Monthly", "CAD", 60.0 / FIXED_RATES["CAD"]),
            ("5 加元/月", "CAD", 60.0 / FIXED_RATES["CAD"]),
            ("C$5CAD/mo", "CAD", 60.0 / FIXED_RATES["CAD"]),
            ("$5 CAD / Monthly", "CAD", 60.0 / FIXED_RATES["CAD"]),
            ("C$5 USD / Monthly", "USD", 60.0),
            ("HK$40 / Monthly", "HKD", 480.0 / FIXED_RATES["HKD"]),
            ("HKD 40 / Monthly", "HKD", 480.0 / FIXED_RATES["HKD"]),
            ("40 HKD monthly", "HKD", 480.0 / FIXED_RATES["HKD"]),
            ("A$7 / Monthly", "AUD", 84.0 / FIXED_RATES["AUD"]),
            ("AUD 7 / Monthly", "AUD", 84.0 / FIXED_RATES["AUD"]),
            ("S$6 / Monthly", "SGD", 72.0 / FIXED_RATES["SGD"]),
            ("SGD 6 monthly", "SGD", 72.0 / FIXED_RATES["SGD"]),
            ("NT$150 / Monthly", "TWD", 1800.0 / FIXED_RATES["TWD"]),
            ("€10 / Monthly", "EUR", 120.0 / FIXED_RATES["EUR"]),
            ("10 EUR / Monthly", "EUR", 120.0 / FIXED_RATES["EUR"]),
            ("€5 EUR / Monthly", "EUR", 60.0 / FIXED_RATES["EUR"]),
            ("£8 / Monthly", "GBP", 96.0 / FIXED_RATES["GBP"]),
            ("8 GBP monthly", "GBP", 96.0 / FIXED_RATES["GBP"]),
            ("CN¥30 / Monthly", "CNY", 360.0 / FIXED_RATES["CNY"]),
            ("¥30 / Monthly", "CNY", 360.0 / FIXED_RATES["CNY"]),
            ("30元/月", "CNY", 360.0 / FIXED_RATES["CNY"]),
            ("JP¥500 / Monthly", "JPY", 6000.0 / FIXED_RATES["JPY"]),
            ("JP￥500 / Monthly", "JPY", 6000.0 / FIXED_RATES["JPY"]),
            ("500 JPY / Monthly", "JPY", 6000.0 / FIXED_RATES["JPY"]),
            ("500JPY/月", "JPY", 6000.0 / FIXED_RATES["JPY"]),
            ("500円/月", "JPY", 6000.0 / FIXED_RATES["JPY"]),
            ("¥500 / Monthly JPY", "JPY", 6000.0 / FIXED_RATES["JPY"]),
        ]
        for text, expected_cur, expected_usd in matrix:
            with self.subTest(text=text):
                info = scorer.extract_and_normalize_price(text, "", exchange_rates=FIXED_RATES)
                self.assertIsNotNone(info)
                assert info is not None
                self.assertEqual(info["currency"], expected_cur)
                self.assertEqual(info["period"], "month")
                self.assertAlmostEqual(info["annual_usd"], round(expected_usd, 2), places=2)

    def test_10_unknown_period_never_defaults_to_annual(self) -> None:
        info = scorer.extract_and_normalize_price("VMISS IIJ $5", "", exchange_rates=FIXED_RATES)
        self.assertIsNotNone(info)
        assert info is not None
        self.assertEqual(info["period"], "unknown")
        self.assertFalse(info["period_known"])
        self.assertIsNone(info["annual_usd"])

        cfg = _make_base_config(":memory:")
        scored = scorer.classify_and_score(
            {
                "title": "VMISS IIJ $5",
                "content": "VMISS IIJ $5 1C1G",
                "source_type": "tg",
                "source_name": "tg:test",
                "category_hint": "vps",
            },
            cfg,
        )
        self.assertIn("价格周期未知", scored["reason"])
        self.assertNotIn("低价年付", scored["reason"])
        self.assertFalse(scored["price_eligible_for_history"])

    def test_11_thousands_separator(self) -> None:
        for text, expected_cur, expected_usd in (
            ("$1,200 / Annually", "USD", 1200.0),
            ("$1,200.50 / Annually", "USD", 1200.5),
            ("C$1,400 CAD / Annually", "CAD", 1000.0),
            ("¥150,000 JPY / Annually", "JPY", 1000.0),
        ):
            with self.subTest(text=text):
                info = scorer.extract_and_normalize_price(text, "", exchange_rates=FIXED_RATES)
                self.assertIsNotNone(info)
                assert info is not None
                self.assertEqual(info["currency"], expected_cur)
                self.assertAlmostEqual(info["annual_usd"], expected_usd, places=2)

    def test_12_exclude_setup_fee(self) -> None:
        for text in (
            "$10 setup + $5/mo",
            "$10 setup fee + $5/mo",
            "$10 one-time setup + $5/mo",
            "Setup fee: $10, Monthly: $5",
            "初装费 $10 + 月付 $5",
            "一次性 $10 + $5/mo",
            "$10 一次性 + $5/mo",
            "免安装费 $5/mo",
            "No setup fee $5/mo",
        ):
            with self.subTest(text=text):
                info = scorer.extract_and_normalize_price(text, "", exchange_rates=FIXED_RATES)
                self.assertIsNotNone(info)
                assert info is not None
                self.assertEqual(info["period"], "month")
                self.assertAlmostEqual(info["annual_usd"], 60.0, places=2)

    def test_13_dual_period_and_original_vs_discounted(self) -> None:
        info = scorer.extract_and_normalize_price("原价 $60/年 折后 $30/年", "", exchange_rates=FIXED_RATES)
        self.assertIsNotNone(info)
        assert info is not None
        self.assertAlmostEqual(info["annual_usd"], 30.0, places=2)
        self.assertAlmostEqual(info["effective_annual_usd"], 30.0, places=2)

        dual_cases = [
            ("月付 $5 / 年付 $50", "year", 50.0),
            ("月付$5/年付$50", "year", 50.0),
            ("月付 $5，年付 $50", "year", 50.0),
            ("年付 $50 / 月付 $5", "year", 50.0),
            ("Monthly $5 / Annually $50", "year", 50.0),
            ("$5/mo or $50/yr", "year", 50.0),
            ("$5/mo $50/yr", "year", 50.0),
            ("月付 $3 / 年付 $40", "month", 36.0),
        ]
        for text, exp_period, exp_usd in dual_cases:
            with self.subTest(text=text):
                res = scorer.extract_and_normalize_price(text, "", exchange_rates=FIXED_RATES)
                self.assertIsNotNone(res)
                assert res is not None
                self.assertEqual(res["period"], exp_period)
                self.assertAlmostEqual(res["annual_usd"], exp_usd, places=2)

    def test_14_coupon_alone_and_pre_discount_application(self) -> None:
        self.assertIsNone(
            scorer.extract_and_normalize_price("优惠: 10%OFF - 9 折", "", exchange_rates=FIXED_RATES)
        )
        pre_disc = scorer.extract_and_normalize_price(
            "原价: $20 / Annually\n优惠: 10%OFF - 9 折",
            "",
            exchange_rates=FIXED_RATES,
        )
        self.assertIsNotNone(pre_disc)
        assert pre_disc is not None
        self.assertTrue(pre_disc["coupon"]["applied"])
        self.assertAlmostEqual(pre_disc["effective_annual_usd"], 18.0, places=2)

        already_disc = scorer.extract_and_normalize_price(
            "折后: $20 / Annually\n优惠: 10%OFF - 9 折",
            "",
            exchange_rates=FIXED_RATES,
        )
        self.assertIsNotNone(already_disc)
        assert already_disc is not None
        self.assertFalse(already_disc["coupon"]["applied"])
        self.assertAlmostEqual(already_disc["effective_annual_usd"], 20.0, places=2)

    def test_15_legacy_baseline_cases(self) -> None:
        expectations = [
            ("$12/yr", "USD", "year", 12.0),
            ("$2/mo", "USD", "month", 24.0),
            ("¥99/年", "CNY", "year", round(99.0 / FIXED_RATES["CNY"], 2)),
            ("€10/yr", "EUR", "year", round(10.0 / FIXED_RATES["EUR"], 2)),
        ]
        for text, cur, per, usd in expectations:
            with self.subTest(text=text):
                info = scorer.extract_and_normalize_price(text, "", exchange_rates=FIXED_RATES)
                self.assertIsNotNone(info)
                assert info is not None
                self.assertEqual(info["currency"], cur)
                self.assertEqual(info["period"], per)
                self.assertAlmostEqual(info["annual_usd"], usd, places=2)

    def test_boundary_keyword_matching(self) -> None:
        rules = _make_base_config(":memory:")["rules"]
        _, route1 = scorer.infer_price_identity("GIAVPS promo", "产品 19929", "", rules)
        self.assertEqual(route1, "general")

    def test_22_extreme_malformed_and_iso_dollar_inputs(self) -> None:
        for text, cur, per, usd in (
            ("CAD$5/mo", "CAD", "month", round(60.0 / FIXED_RATES["CAD"], 2)),
            ("USD$5/mo", "USD", "month", 60.0),
            ("HKD$40/mo", "HKD", "month", round(480.0 / FIXED_RATES["HKD"], 2)),
            ("AUD$7/mo", "AUD", "month", round(84.0 / FIXED_RATES["AUD"], 2)),
            ("SGD$6/mo", "SGD", "month", round(72.0 / FIXED_RATES["SGD"], 2)),
            ("TWD$150/mo", "TWD", "month", round(1800.0 / FIXED_RATES["TWD"], 2)),
            ("NZD$8/mo", "NZD", "month", round(96.0 / FIXED_RATES["NZD"], 2)),
            ("1年付 $15", "USD", "year", 15.0),
            ("一年付 $15", "USD", "year", 15.0),
            ("$15 / 1 year", "USD", "year", 15.0),
            ("$15 / 1yr", "USD", "year", 15.0),
            ("$15 / 12 months", "USD", "year", 15.0),
        ):
            with self.subTest(text=text):
                info = scorer.extract_and_normalize_price(text, "", exchange_rates=FIXED_RATES)
                self.assertIsNotNone(info)
                assert info is not None
                self.assertEqual(info["currency"], cur)
                self.assertEqual(info["period"], per)
                self.assertAlmostEqual(info["annual_usd"], usd, places=2)

        bad_rates = {
            "CAD": float("inf"),
            "USD": float("nan"),
            "EUR": -1.0,
            "GBP": 0,
            "HKD": "bad",
            "JPY": None,
            "AUD": True,
        }
        info_bad = scorer.extract_and_normalize_price("C$5 CAD / Monthly", "", exchange_rates=bad_rates)
        self.assertIsNotNone(info_bad)
        assert info_bad is not None
        self.assertEqual(info_bad["currency"], "CAD")
        self.assertAlmostEqual(
            info_bad["annual_usd"],
            round(60.0 / scorer.DEFAULT_EXCHANGE_RATES["CAD"], 2),
            places=2,
        )

        self.assertIsNone(scorer.extract_and_normalize_price(None, None, exchange_rates=None))
        self.assertEqual(scorer.extract_stock_status(None, None, source_type=None)["status"], "unknown")
        scored = scorer.classify_and_score(
            {"title": None, "content": None, "published_at": "bad_ts", "url": "javascript:alert(1)"},
            {
                "rules": {
                    "budget_annual_price_usd": None,
                    "max_annual_price_usd": "bad",
                    "realtime_score_threshold": None,
                    "out_of_stock_penalty": None,
                }
            },
            {"price_stats": {"count": "bad", "median_usd": float("nan")}},
        )
        self.assertEqual(scored["url"], "")
        self.assertGreaterEqual(scored["score"], 0)


class TestV31EndToEnd(unittest.TestCase):
    """Covers bug_report_v3_1.md §4.5 cases 16–21."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self._tmpdir.name, "radar.db")
        self.cfg = _make_base_config(self.db_path)

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_16_vmiss_full_message_and_history(self) -> None:
        engine = RadarEngine(copy.deepcopy(self.cfg))
        try:
            for idx, cad_price in enumerate((6.5, 7.0, 5.5), start=1):
                body = VMISS_SAMPLE_CONTENT.replace("库存: N 可用", "库存: 5 可用").replace(
                    "C$5 CAD / Monthly", f"C${cad_price} CAD / Monthly"
                )
                seed_res = engine.process_raw_item(
                    {
                        "source_type": "tg",
                        "source_name": "tg:vps_track_share",
                        "title": "商家: VMISS",
                        "content": body,
                        "url": f"https://xinai.ren/seed{idx}",
                        "external_urls": [f"https://xinai.ren/seed{idx}"],
                        "category_hint": "vps",
                    }
                )
                self.assertTrue(seed_res["is_new"])

            res = engine.process_raw_item(
                {
                    "source_type": "tg",
                    "source_name": "tg:vps_track_share",
                    "title": "商家: VMISS",
                    "content": VMISS_SAMPLE_CONTENT,
                    "url": "https://xinai.ren/d97991",
                    "external_urls": ["https://xinai.ren/d97991"],
                    "category_hint": "vps",
                }
            )
            item = engine.db.get_item(res["id"])
            assert item is not None
            self.assertLess(res["score"], 80)
            self.assertFalse(res["is_historical_low"])
            self.assertFalse(res["pushed"])
            self.assertTrue(res["is_out_of_stock"])
            self.assertNotIn("低价年付(折合$5.00/年)", item["reason"])
            self.assertNotIn("90天史低", item["reason"])
            self.assertIn("缺货", item["reason"])

            digest_items = engine.db.get_pending_digest_items(min_score=60)
            self.assertTrue(any(it["id"] == res["id"] for it in digest_items))

            cnt = engine.db._conn.execute("SELECT COUNT(*) FROM price_history").fetchone()[0]
            self.assertEqual(cnt, 3)

            in_stock_body = VMISS_SAMPLE_CONTENT.replace("库存: N 可用", "库存: Y 可用")
            scored_in = scorer.classify_and_score(
                {
                    "source_type": "tg",
                    "source_name": "tg:vps_track_share",
                    "title": "商家: VMISS",
                    "content": in_stock_body,
                    "url": "https://xinai.ren/instock1",
                    "category_hint": "vps",
                },
                self.cfg,
            )
            self.assertEqual(scored_in["price_info"]["currency"], "CAD")
            self.assertEqual(scored_in["price_info"]["period"], "month")
            self.assertEqual(scored_in["score"], 70)
            self.assertFalse(scored_in["should_push_realtime"])
        finally:
            engine.close()

    def test_17_notifier_first_line_dedup(self) -> None:
        notifier = Notifier(config=self.cfg)
        html_same_first = notifier._build_item_telegram_html(
            {
                "category": "vps",
                "score": 70,
                "title": "商家: VMISS",
                "content": VMISS_SAMPLE_CONTENT,
                "source_name": "tg:vps_track_share",
                "reason": "优质线路(IIJ)+20; 口碑商家(VMISS)+15",
                "canonical_url": "https://xinai.ren/d97991",
            }
        )
        self.assertEqual(html_same_first.count("商家: VMISS"), 1)
        self.assertIn("域名: 2005年03月27日", html_same_first)

        html_distinct = notifier._build_item_telegram_html(
            {
                "category": "vps",
                "score": 70,
                "title": "VMISS 大阪 IIJ 补货",
                "content": VMISS_SAMPLE_CONTENT,
                "source_name": "rss:NodeSeek",
                "reason": "优质线路(IIJ)+20",
                "canonical_url": "https://xinai.ren/d97991",
            }
        )
        self.assertIn("<b>VMISS 大阪 IIJ 补货</b>", html_distinct)
        self.assertEqual(html_distinct.count("商家: VMISS"), 1)

        html_equal = notifier._build_item_telegram_html(
            {
                "category": "vps",
                "score": 70,
                "title": "商家: VMISS",
                "content": "商家: VMISS",
                "source_name": "tg:test",
                "reason": "",
            }
        )
        self.assertEqual(html_equal.count("商家: VMISS"), 1)

    def test_18_stock_status_and_realtime_blocking(self) -> None:
        oos_variants = [
            "库存: N 可用",
            "库存: 0 可用",
            "库存: 0",
            "库存: 暂无",
            "库存: No",
            "库存: 否",
            "缺货",
            "Out of Stock",
            "Sold Out",
            "售罄",
            "已售罄",
        ]
        notifier = Notifier(config=self.cfg)
        for line in oos_variants:
            with self.subTest(oos=line):
                st = scorer.extract_stock_status("", line)
                self.assertEqual(st["status"], "out_of_stock")
                scored = scorer.classify_and_score(
                    {
                        "source_type": "tg",
                        "source_name": "tg:dmitnews",
                        "title": "DMIT CN2 GIA 补货",
                        "content": f"DMIT CN2 GIA 补货\n{line}\n价格: $10 / Annually",
                        "category_hint": "vps",
                    },
                    self.cfg,
                )
                self.assertTrue(scored["is_out_of_stock"])
                self.assertFalse(scored["should_push_realtime"])
                self.assertFalse(scored["price_eligible_for_history"])
                self.assertFalse(notifier.should_push_realtime(scored))

        for line in ("库存: Y 可用", "库存: 5 可用", "Stock: Available", "Stock: In Stock"):
            with self.subTest(in_stock=line):
                st = scorer.extract_stock_status("", line)
                self.assertEqual(st["status"], "in_stock")

        for line in ("库存: -1", "之前缺货，现在补货了", "即将售罄，抓紧上车"):
            with self.subTest(non_oos=line):
                st = scorer.extract_stock_status("", line)
                self.assertNotEqual(st["status"], "out_of_stock")

    def test_19_dirty_price_history_migration_and_idempotency(self) -> None:
        conn = sqlite3.connect(self.db_path)
        now = int(time.time())
        conn.executescript(
            """
            CREATE TABLE items (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                category TEXT NOT NULL,
                source_type TEXT NOT NULL,
                source_name TEXT NOT NULL,
                author TEXT NOT NULL DEFAULT '',
                title TEXT NOT NULL,
                content TEXT NOT NULL DEFAULT '',
                url TEXT NOT NULL DEFAULT '',
                canonical_url TEXT NOT NULL DEFAULT '',
                fingerprint TEXT NOT NULL,
                score INTEGER NOT NULL DEFAULT 0,
                risk_level TEXT NOT NULL DEFAULT 'NONE',
                is_aff INTEGER NOT NULL DEFAULT 0,
                is_priority INTEGER NOT NULL DEFAULT 0,
                is_fault INTEGER NOT NULL DEFAULT 0,
                pushed_realtime INTEGER NOT NULL DEFAULT 0,
                pushed_digest INTEGER NOT NULL DEFAULT 0,
                muted INTEGER NOT NULL DEFAULT 0,
                starred INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                published_at INTEGER NOT NULL,
                dup_count INTEGER NOT NULL DEFAULT 1,
                reason TEXT NOT NULL DEFAULT '',
                airport_name TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE price_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                merchant TEXT NOT NULL DEFAULT '',
                route TEXT NOT NULL DEFAULT '',
                plan_key TEXT NOT NULL DEFAULT '',
                annual_usd REAL NOT NULL,
                raw_price TEXT NOT NULL DEFAULT '',
                currency TEXT NOT NULL DEFAULT 'USD',
                source_name TEXT NOT NULL DEFAULT '',
                item_id INTEGER,
                recorded_at INTEGER NOT NULL
            );
            """
        )
        for idx, cad_val in enumerate((5.0, 5.5, 6.5), start=1):
            body = f"商家: VMISS\n系列: JP - Osaka - IIJ\n库存: Y 可用\n价格: C${cad_val} CAD / Monthly"
            cur = conn.execute(
                """
                INSERT INTO items (category, source_type, source_name, title, content, fingerprint, created_at, published_at)
                VALUES ('vps', 'tg', 'tg:vps_track_share', '商家: VMISS', ?, ?, ?, ?)
                """,
                (body, f"fp_legacy_{idx}", now - 3600 * idx, now - 3600 * idx),
            )
            iid = cur.lastrowid
            conn.execute(
                """
                INSERT INTO price_history (merchant, route, plan_key, annual_usd, raw_price, currency, source_name, item_id, recorded_at)
                VALUES ('vmiss', 'iij', 'vmiss:iij', ?, ?, 'USD', 'tg:vps_track_share', ?, ?)
                """,
                (cad_val, f"${cad_val}", iid, now - 3600 * idx),
            )
        cur_oos = conn.execute(
            """
            INSERT INTO items (category, source_type, source_name, title, content, fingerprint, created_at, published_at)
            VALUES ('vps', 'tg', 'tg:vps_track_share', '商家: VMISS', ?, 'fp_legacy_oos', ?, ?)
            """,
            (VMISS_SAMPLE_CONTENT, now - 5000, now - 5000),
        )
        conn.execute(
            """
            INSERT INTO price_history (merchant, route, plan_key, annual_usd, raw_price, currency, source_name, item_id, recorded_at)
            VALUES ('vmiss', 'iij', 'vmiss:iij', 5.0, '$5', 'USD', 'tg:vps_track_share', ?, ?)
            """,
            (cur_oos.lastrowid, now - 5000),
        )
        conn.execute(
            """
            INSERT INTO price_history (merchant, route, plan_key, annual_usd, raw_price, currency, source_name, item_id, recorded_at)
            VALUES ('vmiss', 'iij', 'vmiss:iij', 7.0, '$7', 'USD', 'tg:vps_track_share', NULL, ?)
            """,
            (now - 7200,),
        )
        conn.commit()
        conn.close()

        db = RadarDB(self.db_path, exchange_rates=FIXED_RATES)
        try:
            self.assertEqual(db.get_meta("price_parser_version"), str(scorer.PRICE_PARSER_VERSION))
            uv = db._conn.execute("PRAGMA user_version;").fetchone()[0]
            self.assertEqual(uv, scorer.PRICE_PARSER_VERSION)

            valid_cnt = db._conn.execute("SELECT COUNT(*) FROM price_history WHERE is_valid = 1").fetchone()[0]
            invalid_cnt = db._conn.execute("SELECT COUNT(*) FROM price_history WHERE is_valid = 0").fetchone()[0]
            self.assertEqual(valid_cnt, 3)
            self.assertEqual(invalid_cnt, 2)

            stats = db.get_90d_price_median("vmiss", route="iij", days=90)
            self.assertEqual(stats["count"], 3)
            self.assertAlmostEqual(stats["min_usd"], round(60.0 / 1.4, 2), places=2)
            self.assertAlmostEqual(stats["median_usd"], round(66.0 / 1.4, 2), places=2)

            scored = scorer.classify_and_score(
                {
                    "source_type": "tg",
                    "source_name": "tg:vps_track_share",
                    "title": "VMISS IIJ 特价年付 $30/yr",
                    "content": "商家: VMISS\n系列: IIJ\n库存: Y 可用\n价格: $30 / Annually",
                    "category_hint": "vps",
                },
                self.cfg,
                {"price_stats": stats},
            )
            self.assertTrue(scored["is_historical_low"])

            before_rows = [
                dict(r)
                for r in db._conn.execute("SELECT * FROM price_history ORDER BY id ASC").fetchall()
            ]
            second_res = db.migrate_price_history(exchange_rates=FIXED_RATES)
            self.assertFalse(second_res["migrated"])
            self.assertEqual(second_res["recalculated"], 0)
            self.assertEqual(second_res["invalidated"], 0)
            after_rows = [
                dict(r)
                for r in db._conn.execute("SELECT * FROM price_history ORDER BY id ASC").fetchall()
            ]
            self.assertEqual(before_rows, after_rows)
        finally:
            db.close()

    def test_20_historical_low_strict_merchant_route_isolation(self) -> None:
        db = RadarDB(self.db_path, exchange_rates=FIXED_RATES)
        try:
            db.record_price("vmiss", "iij", 60.0, "$60/yr", "USD", period="year", amount=60.0)
            for p in (80.0, 90.0, 100.0):
                db.record_price("dmit", "iij", p, f"${p}/yr", "USD", period="year", amount=p)
            for p in (200.0, 210.0, 220.0):
                db.record_price("vmiss", "cn2 gia", p, f"${p}/yr", "USD", period="year", amount=p)

            stats = db.get_90d_price_median("vmiss", route="iij", days=90)
            self.assertEqual(stats["count"], 1)
            self.assertEqual(stats["median_usd"], 60.0)

            scored = scorer.classify_and_score(
                {
                    "source_type": "tg",
                    "source_name": "tg:test",
                    "title": "VMISS IIJ $45/yr",
                    "content": "商家: VMISS\n系列: IIJ\n库存: Y 可用\n价格: $45 / Annually",
                    "category_hint": "vps",
                },
                self.cfg,
                {"price_stats": stats},
            )
            self.assertFalse(scored["is_historical_low"])
        finally:
            db.close()

    def test_21_web_price_badge_uses_exchange_rates_and_handles_unknown_period(self) -> None:
        db = RadarDB(self.db_path, exchange_rates=FIXED_RATES)
        notifier = Notifier(config=self.cfg, db=db)
        srv = RadarWebServer(config=self.cfg, db=db, notifier=notifier)
        try:
            row = {
                "category": "vps",
                "title": "商家: VMISS",
                "content": VMISS_SAMPLE_CONTENT,
                "reason": "优质线路(IIJ)+20; 口碑商家(VMISS)+15; 缺货(库存: N 可用)-10",
                "source_type": "tg",
            }
            srv._enrich_item_badges(row)
            expected_usd = round(60.0 / FIXED_RATES["CAD"], 2)
            self.assertNotIn("$5.00", row["price_badge"])
            self.assertIn(f"${expected_usd:.2f}/年", row["price_badge"])
            self.assertIn("缺货", row["alert_badges"])

            row_unknown = {
                "category": "vps",
                "title": "VMISS IIJ $5",
                "content": "VMISS IIJ $5",
                "reason": "价格周期未知，未计入价格分",
                "source_type": "tg",
            }
            srv._enrich_item_badges(row_unknown)
            self.assertEqual(row_unknown["price_badge"], "")
        finally:
            if hasattr(srv, "server_close"):
                srv.server_close()
            elif hasattr(srv, "_server"):
                srv._server.server_close()
            db.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
