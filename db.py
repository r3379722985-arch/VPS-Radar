from __future__ import annotations

import json
import logging
import os
import re
import shutil
import sqlite3
import statistics
import threading
import time
from typing import Any, Optional
from urllib.parse import urlsplit

import redact

logger = logging.getLogger(__name__)

VALID_CATEGORIES = ("airport", "vps", "deal")
VALID_RISK_LEVELS = ("NONE", "L1", "L2", "L3", "L4")
VALID_HEALTH_STATUSES = ("healthy", "cf_protected", "degraded", "down")
RISK_ORDER = {"NONE": 0, "L1": 1, "L2": 2, "L3": 3, "L4": 4}
_NON_ASCII_RE = re.compile(r"[^\x00-\x7f]")
_FAULT_SIGNAL_RE = re.compile(
    r"(跑路|失联|打不开|连不上|全红|挂了|拔线|拉闸|清退|删群|解散|换壳|停更|工单不回|老板跑|被喝茶|宕机|断流|炸了|崩了|无法连接|节点全挂|官网挂)",
    re.IGNORECASE,
)


class RadarDB:
    """Thread-safe SQLite storage with WAL mode, optional FTS5, price history, and source health tracking."""

    def __init__(
        self,
        db_path: str,
        exchange_rates: Optional[dict[str, float]] = None,
    ) -> None:
        self.db_path = db_path
        self._exchange_rates = dict(exchange_rates) if exchange_rates else None
        parent = os.path.dirname(os.path.abspath(db_path))
        if parent and not os.path.exists(parent):
            os.makedirs(parent, exist_ok=True)

        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            self.db_path,
            timeout=10.0,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        self.fts_enabled = False
        self.fts_tokenizer = "none"

        self._configure_pragmas()
        self._init_schema()
        self.migrate_price_history(exchange_rates=self._exchange_rates)

    def _configure_pragmas(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=NORMAL;")
            cur.execute("PRAGMA busy_timeout=5000;")
            cur.execute("PRAGMA foreign_keys=ON;")
            cur.execute("PRAGMA temp_store=MEMORY;")
            cur.execute("PRAGMA cache_size=-4096;")
            self._conn.commit()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS items (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    category TEXT NOT NULL CHECK(category IN ('airport', 'vps', 'deal')),
                    source_type TEXT NOT NULL,
                    source_name TEXT NOT NULL,
                    author TEXT NOT NULL DEFAULT '',
                    title TEXT NOT NULL,
                    content TEXT NOT NULL DEFAULT '',
                    url TEXT NOT NULL DEFAULT '',
                    canonical_url TEXT NOT NULL DEFAULT '',
                    fingerprint TEXT NOT NULL,
                    score INTEGER NOT NULL DEFAULT 0,
                    risk_level TEXT NOT NULL DEFAULT 'NONE' CHECK(risk_level IN ('NONE', 'L1', 'L2', 'L3', 'L4')),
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

                CREATE INDEX IF NOT EXISTS idx_items_fp_created
                    ON items(fingerprint, created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_items_canonical_created
                    ON items(canonical_url, created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_items_category_created
                    ON items(category, created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_items_digest
                    ON items(pushed_digest, pushed_realtime, muted, score, created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_items_risk_created
                    ON items(risk_level, created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_items_airport_created
                    ON items(airport_name, created_at DESC);

                CREATE TABLE IF NOT EXISTS airport_probes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    airport_name TEXT NOT NULL,
                    homepage TEXT NOT NULL DEFAULT '',
                    sub_url TEXT NOT NULL DEFAULT '',
                    http_status INTEGER NOT NULL DEFAULT 0,
                    latency_ms INTEGER NOT NULL DEFAULT 0,
                    homepage_ok INTEGER NOT NULL DEFAULT 0,
                    sub_status INTEGER NOT NULL DEFAULT 0,
                    sub_ok INTEGER NOT NULL DEFAULT 0,
                    node_count INTEGER NOT NULL DEFAULT -1,
                    announcement_node_ratio REAL NOT NULL DEFAULT 0.0,
                    region_counts TEXT NOT NULL DEFAULT '{}',
                    fake_nodes_detected INTEGER NOT NULL DEFAULT 0,
                    sub_userinfo TEXT NOT NULL DEFAULT '',
                    ssl_days_left INTEGER,
                    dns_ok INTEGER NOT NULL DEFAULT 0,
                    dns_ips TEXT NOT NULL DEFAULT '',
                    health_status TEXT NOT NULL CHECK(health_status IN ('healthy', 'cf_protected', 'degraded', 'down')),
                    anomaly_reason TEXT NOT NULL DEFAULT '',
                    checked_at INTEGER NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_probes_airport_checked
                    ON airport_probes(airport_name, checked_at DESC);

                CREATE TABLE IF NOT EXISTS airport_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    airport_name TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    risk_level TEXT NOT NULL DEFAULT 'L1' CHECK(risk_level IN ('NONE', 'L1', 'L2', 'L3', 'L4')),
                    summary TEXT NOT NULL,
                    evidence_url TEXT NOT NULL DEFAULT '',
                    source_name TEXT NOT NULL DEFAULT '',
                    created_at INTEGER NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_airport_events_name_time
                    ON airport_events(airport_name, created_at DESC);

                CREATE TABLE IF NOT EXISTS mute_rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    rule_type TEXT NOT NULL CHECK(rule_type IN ('keyword', 'source', 'domain', 'fingerprint')),
                    pattern TEXT NOT NULL,
                    expires_at INTEGER,
                    note TEXT NOT NULL DEFAULT '',
                    created_at INTEGER NOT NULL,
                    UNIQUE(rule_type, pattern)
                );

                CREATE INDEX IF NOT EXISTS idx_mute_rules_type_exp
                    ON mute_rules(rule_type, expires_at);

                CREATE TABLE IF NOT EXISTS source_health (
                    source_key TEXT PRIMARY KEY,
                    source_type TEXT NOT NULL DEFAULT '',
                    source_name TEXT NOT NULL DEFAULT '',
                    last_success_at INTEGER NOT NULL DEFAULT 0,
                    last_attempt_at INTEGER NOT NULL DEFAULT 0,
                    consecutive_failures INTEGER NOT NULL DEFAULT 0,
                    next_retry_at INTEGER NOT NULL DEFAULT 0,
                    last_status TEXT NOT NULL DEFAULT 'unknown',
                    last_error TEXT NOT NULL DEFAULT '',
                    total_success INTEGER NOT NULL DEFAULT 0,
                    total_failures INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS price_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    merchant TEXT NOT NULL DEFAULT '',
                    route TEXT NOT NULL DEFAULT '',
                    plan_key TEXT NOT NULL DEFAULT '',
                    annual_usd REAL NOT NULL,
                    raw_price TEXT NOT NULL DEFAULT '',
                    currency TEXT NOT NULL DEFAULT 'USD',
                    period TEXT NOT NULL DEFAULT 'unknown',
                    amount REAL,
                    parser_version INTEGER NOT NULL DEFAULT 2,
                    is_valid INTEGER NOT NULL DEFAULT 1,
                    source_name TEXT NOT NULL DEFAULT '',
                    item_id INTEGER,
                    recorded_at INTEGER NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_price_merchant_route_ts
                    ON price_history(merchant, route, recorded_at DESC);
                CREATE INDEX IF NOT EXISTS idx_price_plan_ts
                    ON price_history(plan_key, recorded_at DESC);
                """
            )
            self._migrate_existing_columns(cur)
            self._conn.commit()
            self._init_fts5()

    @staticmethod
    def _migrate_existing_columns(cur: sqlite3.Cursor) -> None:
        item_cols = {row[1] for row in cur.execute("PRAGMA table_info(items);").fetchall()}
        if "author" not in item_cols:
            cur.execute("ALTER TABLE items ADD COLUMN author TEXT NOT NULL DEFAULT '';")
        if "is_fault" not in item_cols:
            cur.execute("ALTER TABLE items ADD COLUMN is_fault INTEGER NOT NULL DEFAULT 0;")

        probe_cols = {row[1] for row in cur.execute("PRAGMA table_info(airport_probes);").fetchall()}
        if "announcement_node_ratio" not in probe_cols:
            cur.execute("ALTER TABLE airport_probes ADD COLUMN announcement_node_ratio REAL NOT NULL DEFAULT 0.0;")
        if "region_counts" not in probe_cols:
            cur.execute("ALTER TABLE airport_probes ADD COLUMN region_counts TEXT NOT NULL DEFAULT '{}';")
        if "fake_nodes_detected" not in probe_cols:
            cur.execute("ALTER TABLE airport_probes ADD COLUMN fake_nodes_detected INTEGER NOT NULL DEFAULT 0;")

        price_cols = {row[1] for row in cur.execute("PRAGMA table_info(price_history);").fetchall()}
        if "period" not in price_cols:
            cur.execute("ALTER TABLE price_history ADD COLUMN period TEXT NOT NULL DEFAULT 'unknown';")
        if "amount" not in price_cols:
            cur.execute("ALTER TABLE price_history ADD COLUMN amount REAL;")
        if "parser_version" not in price_cols:
            cur.execute("ALTER TABLE price_history ADD COLUMN parser_version INTEGER NOT NULL DEFAULT 1;")
        if "is_valid" not in price_cols:
            cur.execute("ALTER TABLE price_history ADD COLUMN is_valid INTEGER NOT NULL DEFAULT 1;")

    def get_meta(self, key: str, default: Optional[str] = None) -> Optional[str]:
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM meta WHERE key = ?",
                (str(key),),
            ).fetchone()
            return str(row["value"]) if row is not None else default

    def set_meta(self, key: str, value: str) -> None:
        now = int(time.time())
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO meta (key, value, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    value = excluded.value,
                    updated_at = excluded.updated_at
                """,
                (str(key), str(value), now),
            )
            self._conn.commit()

    def migrate_price_history(
        self,
        exchange_rates: Optional[dict[str, float]] = None,
        force: bool = False,
    ) -> dict[str, Any]:
        """Idempotently migrate legacy price_history rows using the v2 price parser.

        Rows linked to an existing item in `items` are re-parsed; rows that are out-of-stock,
        have unknown billing period, or lack source text are marked invalid (is_valid=0) so
        they never pollute 90-day historical-low comparisons.
        """
        import scorer

        target_ver = int(getattr(scorer, "PRICE_PARSER_VERSION", 2))
        rates = exchange_rates if exchange_rates is not None else self._exchange_rates

        with self._lock:
            user_ver = int(self._conn.execute("PRAGMA user_version;").fetchone()[0] or 0)
            meta_row = self._conn.execute(
                "SELECT value FROM meta WHERE key = 'price_parser_version'"
            ).fetchone()
            try:
                meta_ver = int(meta_row["value"]) if meta_row is not None else 0
            except (TypeError, ValueError):
                meta_ver = 0

            if not force and user_ver >= target_ver and meta_ver >= target_ver:
                return {
                    "migrated": False,
                    "recalculated": 0,
                    "invalidated": 0,
                    "version": target_ver,
                }

            legacy_rows = self._conn.execute(
                """
                SELECT id, item_id, annual_usd, raw_price, currency
                FROM price_history
                WHERE parser_version < ?
                """,
                (target_ver,),
            ).fetchall()

            recalculated = 0
            invalidated = 0

            for prow in legacy_rows:
                pid = int(prow["id"])
                item_id = prow["item_id"]
                item_row = None
                if item_id is not None:
                    item_row = self._conn.execute(
                        "SELECT title, content, source_type FROM items WHERE id = ?",
                        (int(item_id),),
                    ).fetchone()

                if item_row is not None:
                    title = str(item_row["title"] or "")
                    content = str(item_row["content"] or "")
                    source_type = str(item_row["source_type"] or "")
                    stock = scorer.extract_stock_status(title, content, source_type=source_type)
                    pinfo = scorer.extract_and_normalize_price(title, content, exchange_rates=rates)
                    eff_usd = (
                        pinfo.get("effective_annual_usd")
                        if isinstance(pinfo, dict) and pinfo.get("effective_annual_usd") is not None
                        else (pinfo.get("annual_usd") if isinstance(pinfo, dict) else None)
                    )
                    if (
                        stock.get("status") != "out_of_stock"
                        and isinstance(pinfo, dict)
                        and pinfo.get("period_known")
                        and eff_usd is not None
                    ):
                        self._conn.execute(
                            """
                            UPDATE price_history
                            SET annual_usd = ?,
                                raw_price = ?,
                                currency = ?,
                                period = ?,
                                amount = ?,
                                parser_version = ?,
                                is_valid = 1
                            WHERE id = ?
                            """,
                            (
                                round(float(eff_usd), 2),
                                str(pinfo.get("raw_price") or "")[:64],
                                str(pinfo.get("currency") or "USD").upper()[:12],
                                str(pinfo.get("period") or "unknown")[:24],
                                float(pinfo["amount"]) if pinfo.get("amount") is not None else None,
                                target_ver,
                                pid,
                            ),
                        )
                        recalculated += 1
                    else:
                        self._conn.execute(
                            """
                            UPDATE price_history
                            SET period = ?,
                                parser_version = ?,
                                is_valid = 0
                            WHERE id = ?
                            """,
                            (
                                str(pinfo.get("period") or "unknown")[:24] if isinstance(pinfo, dict) else "unknown",
                                target_ver,
                                pid,
                            ),
                        )
                        invalidated += 1
                else:
                    self._conn.execute(
                        """
                        UPDATE price_history
                        SET period = 'unknown',
                            parser_version = ?,
                            is_valid = 0
                        WHERE id = ?
                        """,
                        (target_ver, pid),
                    )
                    invalidated += 1

            now = int(time.time())
            self._conn.execute(
                """
                INSERT INTO meta (key, value, updated_at)
                VALUES ('price_parser_version', ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    value = excluded.value,
                    updated_at = excluded.updated_at
                """,
                (str(target_ver), now),
            )
            self._conn.execute(f"PRAGMA user_version = {int(target_ver)};")
            self._conn.commit()

            logger.info(
                "Price history migration v%d done: recalculated=%d invalidated=%d",
                target_ver,
                recalculated,
                invalidated,
            )
            return {
                "migrated": True,
                "recalculated": recalculated,
                "invalidated": invalidated,
                "version": target_ver,
            }

    def _init_fts5(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            exists = cur.execute(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='items_fts';"
            ).fetchone()
            if exists:
                sql_text = (exists["sql"] or "").lower()
                self.fts_enabled = True
                self.fts_tokenizer = "trigram" if "trigram" in sql_text else "unicode61"
                return

            for tokenizer in ("trigram", "unicode61"):
                try:
                    cur.executescript(
                        f"""
                        CREATE VIRTUAL TABLE IF NOT EXISTS items_fts USING fts5(
                            title,
                            content,
                            source_name,
                            content='items',
                            content_rowid='id',
                            tokenize='{tokenizer}'
                        );

                        CREATE TRIGGER IF NOT EXISTS items_ai AFTER INSERT ON items BEGIN
                            INSERT INTO items_fts(rowid, title, content, source_name)
                            VALUES (new.id, new.title, new.content, new.source_name);
                        END;

                        CREATE TRIGGER IF NOT EXISTS items_ad AFTER DELETE ON items BEGIN
                            INSERT INTO items_fts(items_fts, rowid, title, content, source_name)
                            VALUES ('delete', old.id, old.title, old.content, old.source_name);
                        END;

                        CREATE TRIGGER IF NOT EXISTS items_au AFTER UPDATE OF title, content, source_name ON items BEGIN
                            INSERT INTO items_fts(items_fts, rowid, title, content, source_name)
                            VALUES ('delete', old.id, old.title, old.content, old.source_name);
                            INSERT INTO items_fts(rowid, title, content, source_name)
                            VALUES (new.id, new.title, new.content, new.source_name);
                        END;
                        """
                    )
                    cur.execute("INSERT INTO items_fts(items_fts) VALUES ('rebuild');")
                    self._conn.commit()
                    self.fts_enabled = True
                    self.fts_tokenizer = tokenizer
                    return
                except sqlite3.OperationalError:
                    self._conn.rollback()
                    for stmt in (
                        "DROP TRIGGER IF EXISTS items_ai;",
                        "DROP TRIGGER IF EXISTS items_ad;",
                        "DROP TRIGGER IF EXISTS items_au;",
                        "DROP TABLE IF EXISTS items_fts;",
                    ):
                        try:
                            cur.execute(stmt)
                        except sqlite3.OperationalError:
                            pass
                    self._conn.commit()

            logger.warning("SQLite FTS5 unavailable; falling back to LIKE queries.")
            self.fts_enabled = False
            self.fts_tokenizer = "none"

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def wal_checkpoint(self, mode: str = "TRUNCATE") -> tuple[int, int, int]:
        safe_mode = mode.upper() if mode.upper() in ("PASSIVE", "FULL", "RESTART", "TRUNCATE") else "TRUNCATE"
        with self._lock:
            row = self._conn.execute(f"PRAGMA wal_checkpoint({safe_mode});").fetchone()
            if row:
                return int(row[0]), int(row[1]), int(row[2])
            return 0, 0, 0

    def maintenance(
        self,
        freelist_ratio_threshold: float = 0.35,
        min_free_disk_mb: int = 100,
    ) -> dict[str, Any]:
        """Run WAL checkpoint, PRAGMA optimize, and conditional safe VACUUM when fragmented."""
        with self._lock:
            ckpt = self.wal_checkpoint("TRUNCATE")
            self._conn.execute("PRAGMA optimize;")
            page_count = int(self._conn.execute("PRAGMA page_count;").fetchone()[0] or 0)
            freelist_count = int(self._conn.execute("PRAGMA freelist_count;").fetchone()[0] or 0)
            page_size = int(self._conn.execute("PRAGMA page_size;").fetchone()[0] or 4096)

            ratio = (freelist_count / page_count) if page_count > 0 else 0.0
            vacuum_ran = False

            if page_count >= 16 and ratio > freelist_ratio_threshold:
                db_bytes = page_count * page_size
                target_dir = os.path.dirname(os.path.abspath(self.db_path)) or "."
                try:
                    free_bytes = shutil.disk_usage(target_dir).free
                except OSError:
                    free_bytes = 0
                required_bytes = max(db_bytes * 2, int(min_free_disk_mb) * 1024 * 1024)
                if free_bytes >= required_bytes:
                    self._conn.execute("VACUUM;")
                    self.wal_checkpoint("TRUNCATE")
                    vacuum_ran = True

        return {
            "checkpoint": ckpt,
            "page_count": page_count,
            "freelist_count": freelist_count,
            "freelist_ratio": round(ratio, 4),
            "vacuum_ran": vacuum_ran,
        }

    @staticmethod
    def _row_to_dict(row: Optional[sqlite3.Row]) -> Optional[dict[str, Any]]:
        if row is None:
            return None
        return dict(row)

    @staticmethod
    def _is_generic_aggregator_url(url: str) -> bool:
        if not url:
            return True
        host = urlsplit(url).netloc.lower()
        generic_hosts = (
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
        )
        return any(host == h or host.endswith("." + h) for h in generic_hosts)

    def is_duplicate(
        self,
        fingerprint: str,
        canonical_url: str = "",
        window_hours: int = 72,
    ) -> Optional[dict[str, Any]]:
        cutoff = int(time.time()) - max(1, int(window_hours)) * 3600
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM items
                WHERE fingerprint = ? AND created_at >= ?
                ORDER BY created_at DESC
                LIMIT 1
                """,
                (fingerprint, cutoff),
            ).fetchone()
            if row:
                return dict(row)

            if canonical_url and not self._is_generic_aggregator_url(canonical_url):
                row = self._conn.execute(
                    """
                    SELECT * FROM items
                    WHERE canonical_url = ? AND created_at >= ?
                    ORDER BY created_at DESC
                    LIMIT 1
                    """,
                    (canonical_url, cutoff),
                ).fetchone()
                if row:
                    return dict(row)
        return None

    def upsert_item(
        self,
        item: dict[str, Any],
        dedup_window_hours: int = 72,
    ) -> tuple[int, bool]:
        now = int(time.time())
        category = str(item.get("category", "deal")).lower()
        if category not in VALID_CATEGORIES:
            category = "deal"

        risk_level = str(item.get("risk_level", "NONE")).upper()
        if risk_level not in VALID_RISK_LEVELS:
            risk_level = "NONE"

        title = str(item.get("title") or "").strip()[:500]
        content = str(item.get("content") or "").strip()[:4000]
        url = str(item.get("url") or "").strip()[:1000]
        canonical_url = str(item.get("canonical_url") or url).strip()[:1000]
        fingerprint = str(item.get("fingerprint") or "").strip()
        source_type = str(item.get("source_type") or "unknown").strip()[:32]
        source_name = str(item.get("source_name") or "unknown").strip()[:120]
        author = str(item.get("author") or "").strip()[:120]
        score = max(0, min(100, int(item.get("score", 0))))
        is_aff = 1 if item.get("is_aff") else 0
        is_priority = 1 if item.get("is_priority") else 0
        is_fault = 1 if (
            item.get("is_fault")
            or risk_level in ("L2", "L3", "L4")
            or bool(_FAULT_SIGNAL_RE.search(f"{title}\n{content}"))
        ) else 0
        muted = 1 if item.get("muted") else 0
        starred = 1 if item.get("starred") else 0
        published_at = int(item.get("published_at") or now)
        reason = str(item.get("reason") or "").strip()[:500]
        airport_name = str(item.get("airport_name") or "").strip()[:120]

        with self._lock:
            existing = self.is_duplicate(
                fingerprint=fingerprint,
                canonical_url=canonical_url,
                window_hours=dedup_window_hours,
            )
            if existing is not None:
                existing_id = int(existing["id"])
                new_score = max(int(existing["score"]), score)
                old_risk = str(existing["risk_level"])
                new_risk = (
                    risk_level
                    if RISK_ORDER.get(risk_level, 0) > RISK_ORDER.get(old_risk, 0)
                    else old_risk
                )
                new_priority = 1 if (existing["is_priority"] or is_priority) else 0
                new_fault = 1 if (existing["is_fault"] or is_fault) else 0
                new_reason = reason if new_score > int(existing["score"]) else str(existing["reason"] or reason)
                new_airport = str(existing["airport_name"] or airport_name)

                self._conn.execute(
                    """
                    UPDATE items
                    SET dup_count = dup_count + 1,
                        score = ?,
                        risk_level = ?,
                        is_priority = ?,
                        is_fault = ?,
                        reason = ?,
                        airport_name = ?
                    WHERE id = ?
                    """,
                    (new_score, new_risk, new_priority, new_fault, new_reason, new_airport, existing_id),
                )
                self._conn.commit()
                return existing_id, False

            cur = self._conn.execute(
                """
                INSERT INTO items (
                    category, source_type, source_name, author, title, content,
                    url, canonical_url, fingerprint, score, risk_level,
                    is_aff, is_priority, is_fault, pushed_realtime, pushed_digest,
                    muted, starred, created_at, published_at, dup_count,
                    reason, airport_name
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?, ?, 1, ?, ?)
                """,
                (
                    category,
                    source_type,
                    source_name,
                    author,
                    title,
                    content,
                    url,
                    canonical_url,
                    fingerprint,
                    score,
                    risk_level,
                    is_aff,
                    is_priority,
                    is_fault,
                    muted,
                    starred,
                    now,
                    published_at,
                    reason,
                    airport_name,
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid), True

    def get_item(self, item_id: int) -> Optional[dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM items WHERE id = ?",
                (int(item_id),),
            ).fetchone()
            return self._row_to_dict(row)

    def mark_pushed_realtime(self, item_id: int) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE items SET pushed_realtime = 1 WHERE id = ?",
                (int(item_id),),
            )
            self._conn.commit()

    def mark_pushed_digest(self, item_ids: list[int]) -> None:
        if not item_ids:
            return
        with self._lock:
            placeholders = ",".join("?" for _ in item_ids)
            self._conn.execute(
                f"UPDATE items SET pushed_digest = 1 WHERE id IN ({placeholders})",
                [int(i) for i in item_ids],
            )
            self._conn.commit()

    def get_pending_digest_items(
        self,
        min_score: int = 60,
        hours: int = 24,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        cutoff = int(time.time()) - max(1, int(hours)) * 3600
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM items
                WHERE pushed_digest = 0
                  AND pushed_realtime = 0
                  AND muted = 0
                  AND created_at >= ?
                  AND (score >= ? OR risk_level IN ('L2', 'L3', 'L4'))
                ORDER BY is_priority DESC, score DESC, created_at DESC
                LIMIT ?
                """,
                (cutoff, int(min_score), int(limit)),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_top_items(self, hours: int = 24, limit: int = 5) -> list[dict[str, Any]]:
        cutoff = int(time.time()) - max(1, int(hours)) * 3600
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM items
                WHERE muted = 0 AND created_at >= ?
                ORDER BY score DESC, is_priority DESC, created_at DESC
                LIMIT ?
                """,
                (cutoff, int(limit)),
            ).fetchall()
            return [dict(r) for r in rows]

    @staticmethod
    def _build_fts_query(raw_query: str) -> str:
        tokens = [t.strip() for t in re.split(r"\s+", raw_query.strip()) if t.strip()]
        escaped = ['"' + t.replace('"', '""') + '"' for t in tokens]
        return " AND ".join(escaped)

    def search_items(
        self,
        query: str = "",
        category: str = "",
        risk_level: str = "",
        min_score: int = 0,
        include_muted: bool = False,
        starred_only: bool = False,
        limit: int = 50,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        where_clauses: list[str] = []
        params: list[Any] = []

        if category and category in VALID_CATEGORIES:
            where_clauses.append("i.category = ?")
            params.append(category)
        if risk_level and risk_level.upper() in VALID_RISK_LEVELS:
            where_clauses.append("i.risk_level = ?")
            params.append(risk_level.upper())
        if min_score > 0:
            where_clauses.append("i.score >= ?")
            params.append(int(min_score))
        if not include_muted:
            where_clauses.append("i.muted = 0")
        if starred_only:
            where_clauses.append("i.starred = 1")

        clean_query = query.strip()
        use_fts = False
        if clean_query and self.fts_enabled:
            if self.fts_tokenizer == "trigram" and len(clean_query) >= 3:
                use_fts = True
            elif self.fts_tokenizer == "unicode61" and not _NON_ASCII_RE.search(clean_query):
                use_fts = True

        with self._lock:
            if clean_query and use_fts:
                fts_expr = self._build_fts_query(clean_query)
                sql_where = (" AND " + " AND ".join(where_clauses)) if where_clauses else ""
                sql = f"""
                    SELECT i.*
                    FROM items i
                    JOIN items_fts f ON f.rowid = i.id
                    WHERE items_fts MATCH ? {sql_where}
                    ORDER BY i.created_at DESC
                    LIMIT ? OFFSET ?
                """
                try:
                    rows = self._conn.execute(
                        sql,
                        [fts_expr] + params + [int(limit), int(offset)],
                    ).fetchall()
                    return [dict(r) for r in rows]
                except sqlite3.OperationalError:
                    pass

            if clean_query:
                like_pat = f"%{clean_query}%"
                where_clauses.append(
                    "(i.title LIKE ? OR i.content LIKE ? OR i.source_name LIKE ? OR i.airport_name LIKE ?)"
                )
                params.extend([like_pat, like_pat, like_pat, like_pat])

            sql_where = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""
            sql = f"""
                SELECT i.*
                FROM items i
                {sql_where}
                ORDER BY i.created_at DESC
                LIMIT ? OFFSET ?
            """
            rows = self._conn.execute(sql, params + [int(limit), int(offset)]).fetchall()
            return [dict(r) for r in rows]

    def record_price(
        self,
        merchant: str,
        route: str,
        annual_usd: float,
        raw_price: str = "",
        currency: str = "USD",
        source_name: str = "",
        item_id: Optional[int] = None,
        plan_key: str = "",
        recorded_at: Optional[int] = None,
        period: str = "year",
        amount: Optional[float] = None,
        parser_version: Optional[int] = None,
        is_valid: int = 1,
    ) -> int:
        import scorer

        m_clean = (merchant or "").strip().lower()[:80]
        r_clean = (route or "general").strip().lower()[:60]
        p_key = (plan_key or (f"{m_clean}:{r_clean}" if m_clean else r_clean)).strip().lower()[:140]
        ts = int(recorded_at or time.time())
        ver = int(parser_version if parser_version is not None else getattr(scorer, "PRICE_PARSER_VERSION", 2))
        per_clean = str(period or "unknown").strip().lower()[:24]
        amt_val = float(amount) if amount is not None else None
        valid_flag = 1 if is_valid else 0

        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO price_history (
                    merchant, route, plan_key, annual_usd, raw_price,
                    currency, period, amount, parser_version, is_valid,
                    source_name, item_id, recorded_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    m_clean,
                    r_clean,
                    p_key,
                    round(float(annual_usd), 2),
                    str(raw_price or "")[:64],
                    str(currency or "USD").upper()[:12],
                    per_clean,
                    amt_val,
                    ver,
                    valid_flag,
                    str(source_name or "")[:120],
                    int(item_id) if item_id is not None else None,
                    ts,
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def get_90d_price_median(
        self,
        merchant_or_route: str,
        route: str = "",
        days: int = 90,
        plan_key: str = "",
    ) -> dict[str, Any]:
        """Return 90-day sample count, median, and minimum annual USD price strictly within the same merchant+route."""
        import scorer

        cutoff = int(time.time()) - max(1, int(days)) * 86400
        key1 = (merchant_or_route or "").strip().lower()
        route_clean = (route or "").strip().lower()
        plan_clean = (plan_key or "").strip().lower()
        min_ver = int(getattr(scorer, "PRICE_PARSER_VERSION", 2))

        if not key1 and not route_clean and not plan_clean:
            return {"count": 0, "median_usd": None, "min_usd": None}

        with self._lock:
            rows: list[sqlite3.Row] = []
            # 1. Prefer exact product/plan-level history when available (>= 3 samples)
            if plan_clean and plan_clean.count("|") >= 2:
                rows = self._conn.execute(
                    """
                    SELECT annual_usd FROM price_history
                    WHERE plan_key = ?
                      AND is_valid = 1
                      AND parser_version >= ?
                      AND recorded_at >= ?
                    """,
                    (plan_clean, min_ver, cutoff),
                ).fetchall()

            # 2. Strict merchant + route scope (never mix other merchants or other routes)
            if len(rows) < 3 and key1 and route_clean:
                rows = self._conn.execute(
                    """
                    SELECT annual_usd FROM price_history
                    WHERE merchant = ?
                      AND route = ?
                      AND is_valid = 1
                      AND parser_version >= ?
                      AND recorded_at >= ?
                    """,
                    (key1, route_clean, min_ver, cutoff),
                ).fetchall()
            elif not rows and key1 and not route_clean:
                if ":" in key1 or "|" in key1:
                    rows = self._conn.execute(
                        """
                        SELECT annual_usd FROM price_history
                        WHERE plan_key = ?
                          AND is_valid = 1
                          AND parser_version >= ?
                          AND recorded_at >= ?
                        """,
                        (key1, min_ver, cutoff),
                    ).fetchall()
                else:
                    rows = self._conn.execute(
                        """
                        SELECT annual_usd FROM price_history
                        WHERE (merchant = ? OR (merchant = '' AND route = ?))
                          AND is_valid = 1
                          AND parser_version >= ?
                          AND recorded_at >= ?
                        """,
                        (key1, key1, min_ver, cutoff),
                    ).fetchall()

        prices = [float(r["annual_usd"]) for r in rows if float(r["annual_usd"]) > 0]
        if not prices:
            return {"count": 0, "median_usd": None, "min_usd": None}

        return {
            "count": len(prices),
            "median_usd": round(float(statistics.median(prices)), 2),
            "min_usd": round(min(prices), 2),
        }

    def count_recent_independent_sources(
        self,
        keywords: list[str],
        category: str = "airport",
        hours: int = 24,
        airport_name: str = "",
        fault_only: bool = True,
    ) -> dict[str, Any]:
        """Count distinct sources/authors reporting fault/outage signals in recent window."""
        cutoff = int(time.time()) - max(1, int(hours)) * 3600
        cleaned_kws = [kw.strip().lower() for kw in keywords if kw and kw.strip()]
        target_airport = airport_name.strip().lower()

        with self._lock:
            rows = self._conn.execute(
                """
                SELECT source_type, source_name, author, title, content,
                       airport_name, risk_level, is_fault, is_aff
                FROM items
                WHERE created_at >= ?
                  AND muted = 0
                  AND (? = '' OR category = ?)
                """,
                (cutoff, category, category),
            ).fetchall()

        matched_sources: set[str] = set()
        item_count = 0
        for row in rows:
            row_airport = str(row["airport_name"] or "").strip().lower()
            raw_text = f"{row['title']}\n{row['content']}"
            haystack = raw_text.lower()

            matched = False
            if target_airport and row_airport == target_airport:
                matched = True
            elif cleaned_kws and any(kw in haystack for kw in cleaned_kws):
                matched = True
            if not matched:
                continue

            if fault_only:
                is_risk = str(row["risk_level"] or "NONE") != "NONE"
                has_fault = bool(row["is_fault"]) or bool(_FAULT_SIGNAL_RE.search(raw_text))
                if not (is_risk or has_fault):
                    continue
                if bool(row["is_aff"]) and not has_fault:
                    continue

            item_count += 1
            author = str(row["author"] or "").strip().lower()
            src_key = f"{row['source_type']}:{row['source_name']}"
            if author and author != str(row["source_name"] or "").strip().lower():
                dedup_key = f"{src_key}:author:{author}"
            else:
                dedup_key = src_key
            matched_sources.add(dedup_key)

        return {
            "source_count": len(matched_sources),
            "item_count": item_count,
            "sources": sorted(matched_sources),
        }

    def record_airport_probe(self, probe_result: dict[str, Any]) -> int:
        now = int(probe_result.get("checked_at") or time.time())
        dns_ips_raw = probe_result.get("dns_ips", "")
        if isinstance(dns_ips_raw, (list, tuple)):
            dns_ips_str = ",".join(str(ip) for ip in dns_ips_raw)
        else:
            dns_ips_str = str(dns_ips_raw or "")

        health = str(probe_result.get("health_status") or "down").lower()
        if health not in VALID_HEALTH_STATUSES:
            health = "down"

        # Always mask sub_url before storing in SQLite
        masked_sub = redact.mask_url(str(probe_result.get("sub_url") or ""))
        region_counts_raw = probe_result.get("region_counts")
        if isinstance(region_counts_raw, dict):
            region_counts_json = json.dumps(region_counts_raw, ensure_ascii=False)
        elif isinstance(region_counts_raw, str) and region_counts_raw.strip():
            region_counts_json = region_counts_raw.strip()
        else:
            region_counts_json = "{}"

        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO airport_probes (
                    airport_name, homepage, sub_url, http_status, latency_ms,
                    homepage_ok, sub_status, sub_ok, node_count, announcement_node_ratio,
                    region_counts, fake_nodes_detected, sub_userinfo, ssl_days_left,
                    dns_ok, dns_ips, health_status, anomaly_reason, checked_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(probe_result.get("airport_name") or ""),
                    str(probe_result.get("homepage") or ""),
                    masked_sub[:1000],
                    int(probe_result.get("http_status") or 0),
                    int(probe_result.get("latency_ms") or 0),
                    1 if probe_result.get("homepage_ok") else 0,
                    int(probe_result.get("sub_status") or 0),
                    1 if probe_result.get("sub_ok") else 0,
                    int(probe_result.get("node_count", -1)),
                    float(probe_result.get("announcement_node_ratio") or 0.0),
                    region_counts_json[:500],
                    1 if probe_result.get("fake_nodes_detected") else 0,
                    str(probe_result.get("sub_userinfo") or "")[:500],
                    probe_result.get("ssl_days_left"),
                    1 if probe_result.get("dns_ok") else 0,
                    dns_ips_str[:300],
                    health,
                    redact.mask_text(str(probe_result.get("anomaly_reason") or ""))[:500],
                    now,
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def get_airport_node_baseline(self, airport_name: str, days: int = 7) -> Optional[float]:
        """Return median valid subscription node count over the past `days` days."""
        cutoff = int(time.time()) - max(1, int(days)) * 86400
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT node_count
                FROM airport_probes
                WHERE airport_name = ?
                  AND checked_at >= ?
                  AND sub_ok = 1
                  AND node_count > 0
                """,
                (airport_name, cutoff),
            ).fetchall()

        counts = [int(r["node_count"]) for r in rows]
        if not counts:
            return None
        return float(statistics.median(counts))

    def get_airport_region_baseline(self, airport_name: str, days: int = 7) -> dict[str, int]:
        """Return max observed node count per core region (HK/JP/SG/US) over the past `days` days."""
        cutoff = int(time.time()) - max(1, int(days)) * 86400
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT region_counts
                FROM airport_probes
                WHERE airport_name = ?
                  AND checked_at >= ?
                  AND sub_ok = 1
                  AND node_count > 0
                """,
                (airport_name, cutoff),
            ).fetchall()

        baseline: dict[str, int] = {"HK": 0, "JP": 0, "SG": 0, "US": 0}
        for row in rows:
            raw = str(row["region_counts"] or "").strip()
            if not raw or raw == "{}":
                continue
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if not isinstance(parsed, dict):
                continue
            for region in baseline:
                val = int(parsed.get(region) or 0)
                if val > baseline[region]:
                    baseline[region] = val
        return baseline

    def get_latest_airport_probes(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT p.*
                FROM airport_probes p
                INNER JOIN (
                    SELECT airport_name, MAX(checked_at) AS max_checked
                    FROM airport_probes
                    GROUP BY airport_name
                ) latest
                ON p.airport_name = latest.airport_name
                AND p.checked_at = latest.max_checked
                ORDER BY p.airport_name ASC
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def get_airport_probe_history(self, airport_name: str, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM airport_probes
                WHERE airport_name = ?
                ORDER BY checked_at DESC
                LIMIT ?
                """,
                (airport_name, int(limit)),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_airport_health_stats(self, airport_name: str, days: int = 30) -> dict[str, Any]:
        cutoff = int(time.time()) - max(1, int(days)) * 86400
        with self._lock:
            probes = self._conn.execute(
                """
                SELECT health_status, node_count, announcement_node_ratio,
                       region_counts, fake_nodes_detected, homepage_ok,
                       sub_ok, ssl_days_left, checked_at
                FROM airport_probes
                WHERE airport_name = ? AND checked_at >= ?
                ORDER BY checked_at DESC
                """,
                (airport_name, cutoff),
            ).fetchall()

            event_count_row = self._conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM airport_events
                WHERE airport_name = ? AND risk_level IN ('L2', 'L3', 'L4')
                """,
                (airport_name,),
            ).fetchone()

        total = len(probes)
        healthy = sum(1 for p in probes if p["health_status"] in ("healthy", "cf_protected"))
        uptime_pct = round((healthy / total) * 100.0, 1) if total > 0 else 100.0

        consecutive_failures = 0
        for p in probes:
            if p["health_status"] in ("down", "degraded"):
                consecutive_failures += 1
            else:
                break

        baseline_nodes = self.get_airport_node_baseline(airport_name, days=7)
        latest = dict(probes[0]) if probes else None
        return {
            "airport_name": airport_name,
            "total_probes": total,
            "uptime_pct": uptime_pct,
            "consecutive_failures": consecutive_failures,
            "baseline_node_count": baseline_nodes if baseline_nodes is not None else -1.0,
            "alert_count": int(event_count_row["cnt"]) if event_count_row else 0,
            "latest_probe": latest,
        }

    def record_airport_event(
        self,
        airport_name: str,
        event_type: str,
        risk_level: str,
        summary: str,
        evidence_url: str = "",
        source_name: str = "",
    ) -> int:
        rl = risk_level.upper() if risk_level.upper() in VALID_RISK_LEVELS else "L1"
        now = int(time.time())
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO airport_events (
                    airport_name, event_type, risk_level, summary,
                    evidence_url, source_name, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    airport_name[:120],
                    event_type[:64],
                    rl,
                    redact.mask_text(summary)[:500],
                    redact.mask_url(evidence_url)[:1000] if evidence_url else "",
                    source_name[:120],
                    now,
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def get_airport_events(self, airport_name: str = "", limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            if airport_name:
                rows = self._conn.execute(
                    """
                    SELECT * FROM airport_events
                    WHERE airport_name = ?
                    ORDER BY created_at DESC
                    LIMIT ?
                    """,
                    (airport_name, int(limit)),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT * FROM airport_events
                    ORDER BY created_at DESC
                    LIMIT ?
                    """,
                    (int(limit),),
                ).fetchall()
            return [dict(r) for r in rows]

    def record_source_success(
        self,
        source_key: str,
        source_type: str = "",
        source_name: str = "",
        status: str = "ok",
    ) -> None:
        now = int(time.time())
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO source_health (
                    source_key, source_type, source_name, last_success_at,
                    last_attempt_at, consecutive_failures, next_retry_at,
                    last_status, last_error, total_success, total_failures
                ) VALUES (?, ?, ?, ?, ?, 0, 0, ?, '', 1, 0)
                ON CONFLICT(source_key) DO UPDATE SET
                    source_type = COALESCE(NULLIF(excluded.source_type, ''), source_health.source_type),
                    source_name = COALESCE(NULLIF(excluded.source_name, ''), source_health.source_name),
                    last_success_at = excluded.last_success_at,
                    last_attempt_at = excluded.last_attempt_at,
                    consecutive_failures = 0,
                    next_retry_at = 0,
                    last_status = excluded.last_status,
                    last_error = '',
                    total_success = source_health.total_success + 1
                """,
                (source_key[:160], source_type[:32], source_name[:120], now, now, status[:32]),
            )
            self._conn.commit()

    def record_source_failure(
        self,
        source_key: str,
        error_msg: str,
        source_type: str = "",
        source_name: str = "",
        backoff_sec: Optional[int] = None,
    ) -> int:
        now = int(time.time())
        with self._lock:
            row = self._conn.execute(
                "SELECT consecutive_failures FROM source_health WHERE source_key = ?",
                (source_key[:160],),
            ).fetchone()
            new_fail = (int(row["consecutive_failures"]) if row else 0) + 1
            wait_sec = backoff_sec if backoff_sec is not None else min(3600, 60 * (2 ** min(new_fail - 1, 6)))
            next_retry = now + max(10, int(wait_sec))

            self._conn.execute(
                """
                INSERT INTO source_health (
                    source_key, source_type, source_name, last_success_at,
                    last_attempt_at, consecutive_failures, next_retry_at,
                    last_status, last_error, total_success, total_failures
                ) VALUES (?, ?, ?, 0, ?, ?, ?, 'error', ?, 0, 1)
                ON CONFLICT(source_key) DO UPDATE SET
                    source_type = COALESCE(NULLIF(excluded.source_type, ''), source_health.source_type),
                    source_name = COALESCE(NULLIF(excluded.source_name, ''), source_health.source_name),
                    last_attempt_at = excluded.last_attempt_at,
                    consecutive_failures = excluded.consecutive_failures,
                    next_retry_at = excluded.next_retry_at,
                    last_status = 'error',
                    last_error = excluded.last_error,
                    total_failures = source_health.total_failures + 1
                """,
                (
                    source_key[:160],
                    source_type[:32],
                    source_name[:120],
                    now,
                    new_fail,
                    next_retry,
                    redact.mask_text(str(error_msg or ""))[:300],
                ),
            )
            self._conn.commit()
            return new_fail

    def should_skip_source(self, source_key: str) -> bool:
        now = int(time.time())
        with self._lock:
            row = self._conn.execute(
                "SELECT next_retry_at FROM source_health WHERE source_key = ?",
                (source_key[:160],),
            ).fetchone()
            return bool(row and int(row["next_retry_at"] or 0) > now)

    def get_source_health(self, source_key: Optional[str] = None) -> list[dict[str, Any]]:
        with self._lock:
            if source_key:
                rows = self._conn.execute(
                    "SELECT * FROM source_health WHERE source_key = ?",
                    (source_key[:160],),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM source_health ORDER BY consecutive_failures DESC, last_attempt_at DESC"
                ).fetchall()
            return [dict(r) for r in rows]

    def add_mute_rule(
        self,
        rule_type: str,
        pattern: str,
        ttl_hours: Optional[int] = None,
        note: str = "",
    ) -> int:
        if rule_type not in ("keyword", "source", "domain", "fingerprint"):
            raise ValueError(f"Unsupported mute rule_type: {rule_type}")
        clean_pattern = pattern.strip().lower()
        if not clean_pattern:
            raise ValueError("Mute pattern cannot be empty")
        now = int(time.time())
        expires_at = (now + int(ttl_hours) * 3600) if ttl_hours is not None else None

        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO mute_rules (rule_type, pattern, expires_at, note, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(rule_type, pattern)
                DO UPDATE SET expires_at = excluded.expires_at,
                              note = excluded.note,
                              created_at = excluded.created_at
                """,
                (rule_type, clean_pattern, expires_at, note[:200], now),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def remove_mute_rule(self, rule_id: int) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM mute_rules WHERE id = ?", (int(rule_id),))
            self._conn.commit()
            return cur.rowcount > 0

    def get_active_mute_rules(self) -> list[dict[str, Any]]:
        now = int(time.time())
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM mute_rules
                WHERE expires_at IS NULL OR expires_at > ?
                ORDER BY created_at DESC
                """,
                (now,),
            ).fetchall()
            return [dict(r) for r in rows]

    def is_muted_by_rules(
        self,
        title: str,
        content: str,
        source_name: str,
        canonical_url: str,
        fingerprint: str = "",
    ) -> bool:
        rules = self.get_active_mute_rules()
        if not rules:
            return False
        text_lower = f"{title} {content}".lower()
        source_lower = source_name.strip().lower()
        host_lower = urlsplit(canonical_url).netloc.lower() if canonical_url else ""
        fp_lower = fingerprint.strip().lower()

        for rule in rules:
            rtype = rule["rule_type"]
            pat = rule["pattern"]
            if rtype == "keyword" and pat in text_lower:
                return True
            if rtype == "source" and (pat == source_lower or pat in source_lower):
                return True
            if rtype == "domain" and host_lower and (host_lower == pat or host_lower.endswith("." + pat)):
                return True
            if rtype == "fingerprint" and fp_lower and pat == fp_lower:
                return True
        return False

    def set_item_starred(self, item_id: int, starred: bool = True) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE items SET starred = ? WHERE id = ?",
                (1 if starred else 0, int(item_id)),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def set_item_muted(self, item_id: int, muted: bool = True) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE items SET muted = ? WHERE id = ?",
                (1 if muted else 0, int(item_id)),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def get_stats_summary(self) -> dict[str, Any]:
        now = int(time.time())
        day_ago = now - 86400
        with self._lock:
            total = self._conn.execute("SELECT COUNT(*) FROM items").fetchone()[0]
            today = self._conn.execute(
                "SELECT COUNT(*) FROM items WHERE created_at >= ?", (day_ago,)
            ).fetchone()[0]
            high_risk = self._conn.execute(
                "SELECT COUNT(*) FROM items WHERE risk_level IN ('L3', 'L4') AND created_at >= ?",
                (day_ago,),
            ).fetchone()[0]
            starred = self._conn.execute(
                "SELECT COUNT(*) FROM items WHERE starred = 1"
            ).fetchone()[0]
            failing_sources = self._conn.execute(
                "SELECT COUNT(*) FROM source_health WHERE consecutive_failures > 0"
            ).fetchone()[0]
            probes = self.get_latest_airport_probes()
        return {
            "total_items": int(total),
            "items_24h": int(today),
            "high_risk_24h": int(high_risk),
            "starred_items": int(starred),
            "tracked_airports": len(probes),
            "failing_sources": int(failing_sources),
            "fts_enabled": self.fts_enabled,
            "fts_tokenizer": self.fts_tokenizer,
        }

    def prune_old_data(
        self,
        low_score_days: int = 30,
        high_score_days: int = 180,
        probe_days: int = 90,
        price_days: int = 120,
        low_score_cutoff: int = 60,
        run_vacuum: bool = False,
    ) -> dict[str, int]:
        now = int(time.time())
        low_cutoff_ts = now - max(1, int(low_score_days)) * 86400
        high_cutoff_ts = now - max(1, int(high_score_days)) * 86400
        probe_cutoff_ts = now - max(1, int(probe_days)) * 86400
        price_cutoff_ts = now - max(1, int(price_days)) * 86400

        with self._lock:
            cur1 = self._conn.execute(
                """
                DELETE FROM items
                WHERE starred = 0
                  AND is_priority = 0
                  AND risk_level NOT IN ('L3', 'L4')
                  AND score < ?
                  AND created_at < ?
                """,
                (int(low_score_cutoff), low_cutoff_ts),
            )
            cur2 = self._conn.execute(
                """
                DELETE FROM items
                WHERE starred = 0
                  AND created_at < ?
                """,
                (high_cutoff_ts,),
            )
            cur3 = self._conn.execute(
                "DELETE FROM airport_probes WHERE checked_at < ?",
                (probe_cutoff_ts,),
            )
            cur4 = self._conn.execute(
                "DELETE FROM mute_rules WHERE expires_at IS NOT NULL AND expires_at <= ?",
                (now,),
            )
            cur5 = self._conn.execute(
                "DELETE FROM price_history WHERE recorded_at < ?",
                (price_cutoff_ts,),
            )
            self._conn.commit()

            self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            if run_vacuum:
                self._conn.execute("VACUUM;")

        return {
            "deleted_low_score_items": cur1.rowcount,
            "deleted_expired_items": cur2.rowcount,
            "deleted_old_probes": cur3.rowcount,
            "deleted_expired_mutes": cur4.rowcount,
            "deleted_old_prices": cur5.rowcount,
        }
