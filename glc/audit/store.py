"""Append-only SQLite audit log.

Every channel message, agent decision, policy verdict, and tool dispatch
lands here. Append-only is enforced at the application layer: only
`append()` is exposed; there is no update or delete function. The schema
ships with `audit_schema` version 1; bumping it requires a documented
migration step (see schema.sql).

Each append commits immediately so writes survive a hard kill.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any

DEFAULT_DIR = Path(os.path.expanduser("~/.glc"))

# leak 2 / A6: appends must be serialized so the hash chain stays linear even if
# two greenlets/threads write at once. (The Modal layer additionally pins
# max_containers=1 so cross-container writers can't split the file.)
_write_lock = threading.Lock()


def _resolve_path() -> str:
    """Resolve at call time, not import time, so tests that swap the env
    var see the change."""
    return os.getenv("GLC_AUDIT_DB", str(DEFAULT_DIR / "audit.sqlite"))


@contextmanager
def _conn():
    p = _resolve_path()
    Path(p).parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(p, isolation_level=None, timeout=30)  # autocommit; each insert flushes
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")  # A6: concurrent readers don't block the writer
    c.execute("PRAGMA busy_timeout=30000")
    try:
        yield c
    finally:
        c.close()


_SCHEMA_PATH = Path(__file__).parent / "schema.sql"


def _row_hash(prev_hash: str, payload: tuple) -> str:
    h = hashlib.sha256()
    h.update((prev_hash or "").encode())
    h.update(b"\x1e")
    h.update(json.dumps(payload, default=str, ensure_ascii=False).encode())
    return h.hexdigest()


def init_store() -> None:
    with _conn() as c:
        c.executescript(_SCHEMA_PATH.read_text())
        # migrate pre-hash-chain DBs (leak 2): add the columns if missing.
        cols = {r[1] for r in c.execute("PRAGMA table_info(audit_log)")}
        for col in ("prev_hash", "row_hash"):
            if col not in cols:
                c.execute(f"ALTER TABLE audit_log ADD COLUMN {col} TEXT")


def _jsonify(v: Any) -> str | None:
    if v is None:
        return None
    if isinstance(v, str):
        return v
    try:
        return json.dumps(v, default=str)
    except Exception:
        return json.dumps({"_repr": repr(v)})


class AuditStore:
    """Application-layer write-once store. The class deliberately exposes
    no update or delete methods. Reads (for the replay viewer) live in
    query() which is read-only."""

    def append(
        self,
        *,
        channel: str,
        channel_user_id: str,
        trust_level: str,
        event_type: str,
        session_id: str | None = None,
        tool: str | None = None,
        policy_verdict: str | None = None,
        params: Any = None,
        result: Any = None,
    ) -> int:
        ts = time.time()
        payload = (
            ts, session_id, channel, channel_user_id, trust_level,
            event_type, tool, policy_verdict, _jsonify(params), _jsonify(result),
        )
        # Serialize so the chain is linear; link each row to the previous head.
        with _write_lock, _conn() as c:
            prev = c.execute("SELECT row_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
            prev_hash = (prev["row_hash"] if prev else "") or ""
            rh = _row_hash(prev_hash, payload)
            cur = c.execute(
                """INSERT INTO audit_log
                   (ts, session_id, channel, channel_user_id, trust_level,
                    event_type, tool, policy_verdict, params_json, result_json,
                    prev_hash, row_hash)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                (*payload, prev_hash, rh),
            )
            return int(cur.lastrowid or 0)


_singleton: AuditStore | None = None


def get_store() -> AuditStore:
    global _singleton
    if _singleton is None:
        init_store()
        _singleton = AuditStore()
    return _singleton


def append(**kwargs: Any) -> int:
    return get_store().append(**kwargs)


def query(limit: int = 100, session_id: str | None = None, channel: str | None = None) -> list[dict]:
    q = "SELECT * FROM audit_log"
    where, args = [], []
    if session_id:
        where.append("session_id=?")
        args.append(session_id)
    if channel:
        where.append("channel=?")
        args.append(channel)
    if where:
        q += " WHERE " + " AND ".join(where)
    q += " ORDER BY ts DESC LIMIT ?"
    args.append(limit)
    with _conn() as c:
        return [dict(r) for r in c.execute(q, args).fetchall()]


def verify_chain() -> tuple[bool, str]:
    """Recompute the hash chain over the whole log. Returns (ok, detail).
    A deleted row breaks the prev_hash linkage; an edited row fails its own
    row_hash — either way this returns ok=False and points at the first break
    (leak 2 / invariant 7)."""
    prev_hash = ""
    with _conn() as c:
        rows = c.execute(
            """SELECT id, ts, session_id, channel, channel_user_id, trust_level,
                      event_type, tool, policy_verdict, params_json, result_json,
                      prev_hash, row_hash
               FROM audit_log ORDER BY id ASC"""
        ).fetchall()
    for r in rows:
        payload = (
            r["ts"], r["session_id"], r["channel"], r["channel_user_id"],
            r["trust_level"], r["event_type"], r["tool"], r["policy_verdict"],
            r["params_json"], r["result_json"],
        )
        if (r["prev_hash"] or "") != prev_hash:
            return False, f"chain break before id={r['id']} (deletion or reorder)"
        if _row_hash(prev_hash, payload) != r["row_hash"]:
            return False, f"row id={r['id']} was modified"
        prev_hash = r["row_hash"]
    return True, f"chain intact over {len(rows)} rows"


def schema_version() -> int:
    with _conn() as c:
        row = c.execute("SELECT MAX(version) AS v FROM audit_schema").fetchone()
        return int(row["v"] or 0)
