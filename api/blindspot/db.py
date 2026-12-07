"""Storage. One platform database plus one separate SQLite file per tenant
(full physical isolation: a tenant's data never shares a file with another's)."""
from __future__ import annotations

import json
import re
import sqlite3
import threading
import time
from contextlib import contextmanager
from typing import Any, Iterator

from . import config

TENANT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,39}$")
_init_lock = threading.Lock()
_initialized: set[str] = set()

PLATFORM_SCHEMA = """
CREATE TABLE IF NOT EXISTS tenants(
  id TEXT PRIMARY KEY, name TEXT NOT NULL, sector TEXT, created_at REAL NOT NULL,
  monthly_budget_usd REAL NOT NULL DEFAULT 300, disabled INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL REFERENCES tenants(id),
  username TEXT NOT NULL, display_name TEXT, role TEXT NOT NULL, pw_hash TEXT NOT NULL,
  totp_secret TEXT, totp_enabled INTEGER NOT NULL DEFAULT 0, failed_logins INTEGER NOT NULL DEFAULT 0,
  locked_until REAL NOT NULL DEFAULT 0, disabled INTEGER NOT NULL DEFAULT 0, created_at REAL NOT NULL,
  UNIQUE(tenant_id, username));
CREATE TABLE IF NOT EXISTS audit_anchors(
  id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL, seq INTEGER NOT NULL, head TEXT NOT NULL, ts REAL NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(
  token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, tenant_id TEXT NOT NULL,
  created_at REAL NOT NULL, expires_at REAL NOT NULL);
"""

TENANT_SCHEMA = """
CREATE TABLE IF NOT EXISTS rules(
  id TEXT PRIMARY KEY, title TEXT NOT NULL, yaml TEXT NOT NULL, normalized TEXT NOT NULL,
  techniques TEXT NOT NULL, level TEXT, category TEXT, status TEXT NOT NULL DEFAULT 'active',
  version INTEGER NOT NULL DEFAULT 1, created_at REAL NOT NULL, updated_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS rule_versions(
  rule_id TEXT NOT NULL, version INTEGER NOT NULL, yaml TEXT NOT NULL, created_at REAL NOT NULL,
  author TEXT NOT NULL, note TEXT, PRIMARY KEY(rule_id, version));
CREATE TABLE IF NOT EXISTS reports(
  id INTEGER PRIMARY KEY AUTOINCREMENT, rule_id TEXT NOT NULL, rule_version INTEGER NOT NULL,
  created_at REAL NOT NULL, overall REAL NOT NULL, verdict TEXT NOT NULL, trigger TEXT NOT NULL,
  report TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS reports_rule ON reports(rule_id, id);
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY AUTOINCREMENT, batch_id TEXT NOT NULL, received_at REAL NOT NULL,
  host TEXT, user TEXT, data TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS events_host ON events(host, id);
CREATE TABLE IF NOT EXISTS alerts(
  id INTEGER PRIMARY KEY AUTOINCREMENT, rule_id TEXT NOT NULL, rule_title TEXT, event_id INTEGER NOT NULL,
  batch_id TEXT, created_at REAL NOT NULL, host TEXT, user TEXT, technique TEXT, tactic TEXT,
  score REAL NOT NULL, severity TEXT NOT NULL, verdict TEXT NOT NULL, confidence REAL NOT NULL,
  status TEXT NOT NULL DEFAULT 'awaiting_review', disposition TEXT, reviewed_by TEXT, triage TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS alerts_host ON alerts(host, created_at);
CREATE TABLE IF NOT EXISTS approvals(
  id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, ref TEXT, title TEXT NOT NULL,
  payload TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', requested_by TEXT NOT NULL,
  created_by TEXT NOT NULL, created_at REAL NOT NULL, decided_by TEXT, decided_at REAL, note TEXT);
CREATE TABLE IF NOT EXISTS audit(
  seq INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
  target TEXT, detail TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS usage(
  month TEXT PRIMARY KEY, events INTEGER NOT NULL DEFAULT 0, bytes INTEGER NOT NULL DEFAULT 0,
  llm_usd REAL NOT NULL DEFAULT 0, llm_calls INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS labs(
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, day INTEGER NOT NULL, split TEXT NOT NULL,
  source TEXT, techniques TEXT NOT NULL, created_at REAL NOT NULL, created_by TEXT, results TEXT);
CREATE TABLE IF NOT EXISTS lab_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT, lab_id INTEGER NOT NULL, label TEXT NOT NULL, technique TEXT,
  category TEXT, product TEXT, data TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS lab_events_lab ON lab_events(lab_id);
CREATE TABLE IF NOT EXISTS notifications(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, kind TEXT NOT NULL, message TEXT NOT NULL,
  ref TEXT, read INTEGER NOT NULL DEFAULT 0);
"""


def _connect(path: str) -> sqlite3.Connection:
    con = sqlite3.connect(path, timeout=30)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("PRAGMA busy_timeout=30000")
    return con


@contextmanager
def platform() -> Iterator[sqlite3.Connection]:
    config.ensure_dirs()
    path = str(config.DATA_DIR / "platform.db")
    con = _connect(path)
    try:
        key = "platform:" + path
        if key not in _initialized:
            with _init_lock:
                con.executescript(PLATFORM_SCHEMA)
                _initialized.add(key)
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()


def check_tenant_id(tenant_id: str) -> str:
    if not isinstance(tenant_id, str) or not TENANT_ID_RE.match(tenant_id):
        raise ValueError("invalid tenant id")
    return tenant_id


@contextmanager
def tenant(tenant_id: str) -> Iterator[sqlite3.Connection]:
    check_tenant_id(tenant_id)
    config.ensure_dirs()
    path = str(config.DATA_DIR / "tenants" / f"{tenant_id}.db")
    con = _connect(path)
    try:
        key = "tenant:" + path
        if key not in _initialized:
            with _init_lock:
                con.executescript(TENANT_SCHEMA)
                cols = {r["name"] for r in con.execute("PRAGMA table_info(audit)")}
                if "alg" not in cols:  # v1.2 → v1.3 migration: legacy rows stay marked sha256
                    con.execute("ALTER TABLE audit ADD COLUMN alg TEXT NOT NULL DEFAULT 'sha256'")
                _initialized.add(key)
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()


def reset_cache() -> None:
    """Used by tests when DATA_DIR changes."""
    _initialized.clear()


def now() -> float:
    return time.time()


def month_key(ts: float | None = None) -> str:
    return time.strftime("%Y-%m", time.gmtime(ts or time.time()))


def dumps(v: Any) -> str:
    return json.dumps(v, ensure_ascii=False, sort_keys=True, default=str)


def loads(s: str | None, default: Any = None) -> Any:
    if s is None:
        return default
    return json.loads(s)


def row(r: sqlite3.Row | None) -> dict | None:
    return dict(r) if r is not None else None


def get_setting(tenant_id: str, key: str, default: Any = None) -> Any:
    with tenant(tenant_id) as con:
        r = con.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return loads(r["value"]) if r else default


def set_setting(tenant_id: str, key: str, value: Any) -> None:
    with tenant(tenant_id) as con:
        con.execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (key, dumps(value)))


def list_tenant_ids() -> list[str]:
    with platform() as con:
        return [r["id"] for r in con.execute("SELECT id FROM tenants WHERE disabled=0 ORDER BY id")]
