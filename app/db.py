"""SQLite persistence: analysis history and VirusTotal response cache."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from datetime import datetime, timezone
from typing import Any

from .config import settings

_lock = threading.Lock()


def _connect() -> sqlite3.Connection:
    settings.database_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(settings.database_path, timeout=15)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with _lock, _connect() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS analyses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                sender TEXT DEFAULT '',
                subject TEXT DEFAULT '',
                verdict TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                confidence REAL NOT NULL,
                ml_label TEXT,
                ml_prob REAL,
                ai_verdict TEXT,
                ai_model TEXT,
                duration_ms INTEGER DEFAULT 0,
                result_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS vt_cache (
                cache_key TEXT PRIMARY KEY,
                payload TEXT NOT NULL,
                fetched_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS mailboxes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL UNIQUE,
                name TEXT DEFAULT '',
                refresh_token_enc TEXT NOT NULL,
                added_at TEXT NOT NULL,
                last_scan_epoch INTEGER DEFAULT 0,
                last_scan_at TEXT,
                status TEXT NOT NULL DEFAULT 'active',
                last_error TEXT DEFAULT '',
                scan_count INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS scanned_emails (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                mailbox_id INTEGER NOT NULL,
                gmail_id TEXT NOT NULL,
                thread_id TEXT DEFAULT '',
                subject TEXT DEFAULT '',
                sender TEXT DEFAULT '',
                snippet TEXT DEFAULT '',
                received_at TEXT DEFAULT '',
                received_epoch INTEGER DEFAULT 0,
                verdict TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                confidence REAL NOT NULL DEFAULT 0,
                analysis_id INTEGER,
                ai_used INTEGER NOT NULL DEFAULT 0,
                scanned_at TEXT NOT NULL,
                UNIQUE(mailbox_id, gmail_id)
            );
            CREATE INDEX IF NOT EXISTS idx_scanned_mailbox
                ON scanned_emails(mailbox_id, received_epoch DESC);
            CREATE INDEX IF NOT EXISTS idx_scanned_verdict
                ON scanned_emails(verdict);
            CREATE TABLE IF NOT EXISTS blocked_senders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                mailbox_id INTEGER NOT NULL,
                sender_email TEXT NOT NULL,
                sender_name TEXT DEFAULT '',
                filter_id TEXT DEFAULT '',
                created_at TEXT NOT NULL,
                UNIQUE(mailbox_id, sender_email)
            );
            CREATE TABLE IF NOT EXISTS mailbox_actions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                mailbox_id INTEGER NOT NULL,
                scanned_id INTEGER,
                gmail_id TEXT DEFAULT '',
                action TEXT NOT NULL,
                sender TEXT DEFAULT '',
                subject TEXT DEFAULT '',
                status TEXT NOT NULL DEFAULT 'done',
                error TEXT DEFAULT '',
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_actions_mailbox
                ON mailbox_actions(mailbox_id, id DESC);
            """
        )
        _ensure_column(conn, "mailboxes", "granted_scopes", "TEXT DEFAULT ''")
        _ensure_column(conn, "scanned_emails", "action_status", "TEXT DEFAULT ''")
        _ensure_column(conn, "scanned_emails", "acted_at", "TEXT")


def _ensure_column(conn: sqlite3.Connection, table: str, column: str, decl: str) -> None:
    cols = {row[1] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")


def save_analysis(result: dict[str, Any]) -> int:
    with _lock, _connect() as conn:
        cur = conn.execute(
            """
            INSERT INTO analyses (
                created_at, sender, subject, verdict, risk_score, confidence,
                ml_label, ml_prob, ai_verdict, ai_model, duration_ms, result_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                result["created_at"],
                result.get("sender", ""),
                result.get("subject", ""),
                result["verdict"],
                result["risk_score"],
                result["confidence"],
                (result.get("ml") or {}).get("label"),
                (result.get("ml") or {}).get("probability"),
                (result.get("ai") or {}).get("verdict"),
                result.get("ai_model"),
                result.get("duration_ms", 0),
                json.dumps(result, ensure_ascii=False),
            ),
        )
        return int(cur.lastrowid)


# Analyses created by the Gmail monitor are linked from scanned_emails; the manual
# "Recent analyses" list only shows standalone manual checks.
_NOT_MONITORED = (
    "id NOT IN (SELECT analysis_id FROM scanned_emails WHERE analysis_id IS NOT NULL)"
)


def list_analyses(limit: int = 30) -> list[dict[str, Any]]:
    with _lock, _connect() as conn:
        rows = conn.execute(
            f"""
            SELECT id, created_at, sender, subject, verdict, risk_score, confidence,
                   ml_label, ai_model
            FROM analyses WHERE {_NOT_MONITORED} ORDER BY id DESC LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


def get_analysis(analysis_id: int) -> dict[str, Any] | None:
    with _lock, _connect() as conn:
        row = conn.execute(
            "SELECT result_json FROM analyses WHERE id = ?", (analysis_id,)
        ).fetchone()
    if row is None:
        return None
    data = json.loads(row["result_json"])
    data["id"] = analysis_id  # the stored JSON is written before the row id exists
    return data


def delete_analysis(analysis_id: int) -> bool:
    with _lock, _connect() as conn:
        cur = conn.execute(
            f"DELETE FROM analyses WHERE id = ? AND {_NOT_MONITORED}", (analysis_id,)
        )
        return cur.rowcount > 0


def clear_history() -> int:
    with _lock, _connect() as conn:
        cur = conn.execute(f"DELETE FROM analyses WHERE {_NOT_MONITORED}")
        return cur.rowcount


def get_stats() -> dict[str, Any]:
    with _lock, _connect() as conn:
        total = conn.execute(
            f"SELECT COUNT(*) AS c FROM analyses WHERE {_NOT_MONITORED}"
        ).fetchone()["c"]
        rows = conn.execute(
            f"SELECT verdict, COUNT(*) AS c, AVG(risk_score) AS avg_risk FROM analyses "
            f"WHERE {_NOT_MONITORED} GROUP BY verdict"
        ).fetchall()
    by_verdict = {row["verdict"]: row["c"] for row in rows}
    avg_risk = 0.0
    if rows:
        weighted = sum((row["avg_risk"] or 0) * row["c"] for row in rows)
        avg_risk = round(weighted / total, 1) if total else 0.0
    return {
        "total": total,
        "phishing": by_verdict.get("phishing", 0),
        "suspicious": by_verdict.get("suspicious", 0),
        "legitimate": by_verdict.get("legitimate", 0),
        "average_risk": avg_risk,
    }


# --- VirusTotal cache -------------------------------------------------------


def get_vt_cache(cache_key: str, ttl_hours: float) -> dict[str, Any] | None:
    with _lock, _connect() as conn:
        row = conn.execute(
            "SELECT payload, fetched_at FROM vt_cache WHERE cache_key = ?", (cache_key,)
        ).fetchone()
    if row is None:
        return None
    if time.time() - float(row["fetched_at"]) > ttl_hours * 3600:
        return None
    try:
        return json.loads(row["payload"])
    except json.JSONDecodeError:
        return None


def set_vt_cache(cache_key: str, payload: dict[str, Any]) -> None:
    with _lock, _connect() as conn:
        conn.execute(
            """
            INSERT INTO vt_cache (cache_key, payload, fetched_at) VALUES (?, ?, ?)
            ON CONFLICT(cache_key) DO UPDATE SET payload = excluded.payload, fetched_at = excluded.fetched_at
            """,
            (cache_key, json.dumps(payload, ensure_ascii=False), time.time()),
        )


# --- Staff mailboxes (Gmail OAuth) ------------------------------------------


def _public_mailbox(row: sqlite3.Row) -> dict[str, Any]:
    data = dict(row)
    data.pop("refresh_token_enc", None)
    return data


def upsert_mailbox(
    email: str, name: str, refresh_token_enc: str, granted_scopes: str = ""
) -> int:
    """Insert a new connected mailbox or refresh the token of an existing one."""
    email = email.strip().lower()
    with _lock, _connect() as conn:
        row = conn.execute(
            "SELECT id, refresh_token_enc, granted_scopes FROM mailboxes WHERE email = ?",
            (email,),
        ).fetchone()
        if row is not None:
            token = refresh_token_enc or row["refresh_token_enc"]
            scopes = granted_scopes or (row["granted_scopes"] or "")
            conn.execute(
                """
                UPDATE mailboxes
                SET name = ?, refresh_token_enc = ?, granted_scopes = ?,
                    status = 'active', last_error = ''
                WHERE id = ?
                """,
                (name, token, scopes, row["id"]),
            )
            return int(row["id"])
        cur = conn.execute(
            """
            INSERT INTO mailboxes (email, name, refresh_token_enc, granted_scopes, added_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (email, name, refresh_token_enc, granted_scopes, utc_now_iso()),
        )
        return int(cur.lastrowid)


def list_mailboxes() -> list[dict[str, Any]]:
    with _lock, _connect() as conn:
        rows = conn.execute(
            """
            SELECT m.*,
                   (SELECT COUNT(*) FROM scanned_emails s WHERE s.mailbox_id = m.id) AS scanned_count,
                   (SELECT COUNT(*) FROM scanned_emails s
                     WHERE s.mailbox_id = m.id AND s.verdict IN ('phishing', 'suspicious')) AS flagged_count
            FROM mailboxes m
            ORDER BY m.id
            """
        ).fetchall()
    return [_public_mailbox(row) for row in rows]


def get_mailbox(mailbox_id: int, include_secret: bool = False) -> dict[str, Any] | None:
    with _lock, _connect() as conn:
        row = conn.execute("SELECT * FROM mailboxes WHERE id = ?", (mailbox_id,)).fetchone()
    if row is None:
        return None
    return dict(row) if include_secret else _public_mailbox(row)


def set_mailbox_status(mailbox_id: int, status: str, error: str = "") -> None:
    with _lock, _connect() as conn:
        conn.execute(
            "UPDATE mailboxes SET status = ?, last_error = ? WHERE id = ?",
            (status, error, mailbox_id),
        )


def update_mailbox_scan(mailbox_id: int, next_epoch: int) -> None:
    with _lock, _connect() as conn:
        conn.execute(
            """
            UPDATE mailboxes
            SET last_scan_epoch = ?, last_scan_at = ?, scan_count = scan_count + 1,
                status = 'active', last_error = ''
            WHERE id = ?
            """,
            (int(next_epoch), utc_now_iso(), mailbox_id),
        )


def delete_mailbox(mailbox_id: int) -> bool:
    with _lock, _connect() as conn:
        conn.execute("DELETE FROM scanned_emails WHERE mailbox_id = ?", (mailbox_id,))
        cur = conn.execute("DELETE FROM mailboxes WHERE id = ?", (mailbox_id,))
        return cur.rowcount > 0


# --- Monitored (scanned) e-mails --------------------------------------------


def scanned_exists(mailbox_id: int, gmail_id: str) -> bool:
    with _lock, _connect() as conn:
        row = conn.execute(
            "SELECT 1 FROM scanned_emails WHERE mailbox_id = ? AND gmail_id = ?",
            (mailbox_id, gmail_id),
        ).fetchone()
    return row is not None


def add_scanned_email(
    *,
    mailbox_id: int,
    gmail_id: str,
    thread_id: str,
    subject: str,
    sender: str,
    snippet: str,
    received_at: str,
    received_epoch: int,
    verdict: str,
    risk_score: int,
    confidence: float,
    analysis_id: int | None,
    ai_used: bool,
) -> int | None:
    with _lock, _connect() as conn:
        cur = conn.execute(
            """
            INSERT OR IGNORE INTO scanned_emails (
                mailbox_id, gmail_id, thread_id, subject, sender, snippet,
                received_at, received_epoch, verdict, risk_score, confidence,
                analysis_id, ai_used, scanned_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                mailbox_id, gmail_id, thread_id, subject, sender, snippet,
                received_at, int(received_epoch), verdict, int(risk_score), float(confidence),
                analysis_id, 1 if ai_used else 0, utc_now_iso(),
            ),
        )
        return int(cur.lastrowid) if cur.rowcount else None


_SCANNED_SELECT = """
    SELECT s.id, s.mailbox_id, m.email AS mailbox_email, s.gmail_id, s.subject, s.sender,
           s.snippet, s.received_at, s.received_epoch, s.verdict, s.risk_score,
           s.confidence, s.analysis_id, s.ai_used, s.scanned_at,
           COALESCE(s.action_status, '') AS action_status, s.acted_at
    FROM scanned_emails s
    JOIN mailboxes m ON m.id = s.mailbox_id
"""


def list_scanned(
    *, mailbox_id: int | None = None, verdict: str | None = None, limit: int = 100
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if mailbox_id is not None:
        clauses.append("s.mailbox_id = ?")
        params.append(mailbox_id)
    if verdict:
        clauses.append("s.verdict = ?")
        params.append(verdict)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    params.append(max(1, min(int(limit), 500)))
    with _lock, _connect() as conn:
        rows = conn.execute(
            f"{_SCANNED_SELECT}{where} ORDER BY s.received_epoch DESC, s.id DESC LIMIT ?",
            tuple(params),
        ).fetchall()
    out = []
    for row in rows:
        item = dict(row)
        item["ai_used"] = bool(item.get("ai_used"))
        out.append(item)
    return out


def get_scanned(scanned_id: int) -> dict[str, Any] | None:
    with _lock, _connect() as conn:
        row = conn.execute(f"{_SCANNED_SELECT} WHERE s.id = ?", (scanned_id,)).fetchone()
    if row is None:
        return None
    item = dict(row)
    item["ai_used"] = bool(item.get("ai_used"))
    return item


# --- Blocked senders & mailbox action audit ----------------------------------


def add_blocked_sender(
    mailbox_id: int, sender_email: str, sender_name: str = "", filter_id: str = ""
) -> int:
    sender_email = sender_email.strip().lower()
    with _lock, _connect() as conn:
        cur = conn.execute(
            """
            INSERT INTO blocked_senders (mailbox_id, sender_email, sender_name, filter_id, created_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(mailbox_id, sender_email) DO UPDATE SET
                sender_name = excluded.sender_name,
                filter_id = COALESCE(NULLIF(excluded.filter_id, ''), blocked_senders.filter_id)
            """,
            (mailbox_id, sender_email, sender_name, filter_id or "", utc_now_iso()),
        )
        row = conn.execute(
            "SELECT id FROM blocked_senders WHERE mailbox_id = ? AND sender_email = ?",
            (mailbox_id, sender_email),
        ).fetchone()
        return int(row["id"]) if row else int(cur.lastrowid)


def set_block_filter_id(block_id: int, filter_id: str) -> None:
    with _lock, _connect() as conn:
        conn.execute(
            "UPDATE blocked_senders SET filter_id = ? WHERE id = ?", (filter_id, block_id)
        )


def list_blocked_senders(mailbox_id: int | None = None) -> list[dict[str, Any]]:
    with _lock, _connect() as conn:
        if mailbox_id is None:
            rows = conn.execute(
                "SELECT * FROM blocked_senders ORDER BY id DESC"
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM blocked_senders WHERE mailbox_id = ? ORDER BY id DESC",
                (mailbox_id,),
            ).fetchall()
    return [dict(row) for row in rows]


def get_blocked_sender(block_id: int) -> dict[str, Any] | None:
    with _lock, _connect() as conn:
        row = conn.execute(
            "SELECT * FROM blocked_senders WHERE id = ?", (block_id,)
        ).fetchone()
    return dict(row) if row else None


def is_blocked_sender(mailbox_id: int, sender_email: str) -> bool:
    with _lock, _connect() as conn:
        row = conn.execute(
            "SELECT 1 FROM blocked_senders WHERE mailbox_id = ? AND sender_email = ?",
            (mailbox_id, sender_email.strip().lower()),
        ).fetchone()
    return row is not None


def delete_blocked_sender(block_id: int) -> bool:
    with _lock, _connect() as conn:
        cur = conn.execute("DELETE FROM blocked_senders WHERE id = ?", (block_id,))
        return cur.rowcount > 0


def log_mailbox_action(
    *, mailbox_id: int, scanned_id: int | None, gmail_id: str, action: str,
    sender: str = "", subject: str = "", status: str = "done", error: str = "",
) -> int:
    with _lock, _connect() as conn:
        cur = conn.execute(
            """
            INSERT INTO mailbox_actions
                (mailbox_id, scanned_id, gmail_id, action, sender, subject, status, error, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (mailbox_id, scanned_id, gmail_id or "", action, sender, subject,
             status, error[:400], utc_now_iso()),
        )
        return int(cur.lastrowid)


def list_mailbox_actions(mailbox_id: int | None = None, limit: int = 50) -> list[dict[str, Any]]:
    with _lock, _connect() as conn:
        if mailbox_id is None:
            rows = conn.execute(
                "SELECT * FROM mailbox_actions ORDER BY id DESC LIMIT ?",
                (max(1, min(int(limit), 200)),),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM mailbox_actions WHERE mailbox_id = ? ORDER BY id DESC LIMIT ?",
                (mailbox_id, max(1, min(int(limit), 200))),
            ).fetchall()
    return [dict(row) for row in rows]


def set_scanned_action(scanned_id: int, action_status: str) -> None:
    with _lock, _connect() as conn:
        conn.execute(
            "UPDATE scanned_emails SET action_status = ?, acted_at = ? WHERE id = ?",
            (action_status, utc_now_iso() if action_status else None, scanned_id),
        )


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
