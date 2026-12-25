"""Neon (Mantra-X API cloud) data layer: clients, API keys, usage, audit.

Used by the admin console now and by the public API (step 3) later. API keys
are generated as ``mx_<64 hex>`` and stored only as SHA-256 hashes; the
plaintext is returned exactly once at creation.
"""
from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timezone
from typing import Any

from .config import settings


class AdminNeonError(Exception):
    pass


def _connect():
    if not settings.mantra_database_url:
        raise AdminNeonError(
            "MANTRAX_DATABASE_URL is not set. Add the Neon connection string "
            "in the Settings tab (or .env) to enable the admin console.")
    try:
        import psycopg
        from psycopg.rows import dict_row
    except ImportError as exc:  # pragma: no cover
        raise AdminNeonError("psycopg is not installed in this build.") from exc
    return psycopg.connect(settings.mantra_database_url, row_factory=dict_row, connect_timeout=15)


def _rows(sql: str, params: tuple = ()) -> list[dict[str, Any]]:
    with _connect() as conn, conn.cursor() as cur:
        cur.execute(sql, params)
        return cur.fetchall() if cur.description else []


def _one(sql: str, params: tuple = ()) -> dict[str, Any] | None:
    rows = _rows(sql, params)
    return rows[0] if rows else None


def _exec(sql: str, params: tuple = ()) -> None:
    with _connect() as conn, conn.cursor() as cur:
        cur.execute(sql, params)


def _jsonable(row: dict[str, Any]) -> dict[str, Any]:
    out = {}
    for key, value in row.items():
        out[key] = value.isoformat() if isinstance(value, datetime) else value
    return out


def audit(actor: str, action: str, detail: str = "") -> None:
    try:
        _exec("INSERT INTO admin_audit_log (actor, action, detail) VALUES (%s, %s, %s)",
              (actor, action, detail))
    except Exception:
        pass  # audit must never break the admin action itself


def ping() -> bool:
    return _one("SELECT 1 AS ok") is not None


def list_clients() -> list[dict[str, Any]]:
    rows = _rows(
        """
        SELECT c.*, COUNT(DISTINCT k.id) AS key_count,
               (SELECT COUNT(*) FROM api_usage u WHERE u.client_id = c.id
                 AND u.created_at >= date_trunc('month', now())) AS calls_this_month
        FROM api_clients c LEFT JOIN api_keys k ON k.client_id = c.id
        GROUP BY c.id ORDER BY c.created_at DESC
        """)
    return [_jsonable(r) for r in rows]


def create_client(name: str, contact_email: str = "", tier: str = "free",
                  monthly_quota: int = 1000) -> dict[str, Any]:
    row = _one(
        """INSERT INTO api_clients (name, contact_email, tier, monthly_quota)
           VALUES (%s, %s, %s, %s) RETURNING *""",
        (name.strip(), contact_email.strip(), tier, max(0, int(monthly_quota))))
    return _jsonable(row or {})


def set_client_active(client_id: int, active: bool) -> None:
    _exec("UPDATE api_clients SET active = %s WHERE id = %s", (active, client_id))


def create_api_key(client_id: int, label: str = "") -> tuple[str, dict[str, Any]]:
    plaintext = "mx_" + secrets.token_hex(32)
    key_hash = hashlib.sha256(plaintext.encode()).hexdigest()
    row = _one(
        """INSERT INTO api_keys (client_id, key_prefix, key_hash, label)
           VALUES (%s, %s, %s, %s) RETURNING *""",
        (client_id, plaintext[:11], key_hash, label.strip()))
    return plaintext, _jsonable(row or {})


def list_keys(client_id: int | None = None) -> list[dict[str, Any]]:
    if client_id:
        rows = _rows("SELECT * FROM api_keys WHERE client_id = %s ORDER BY created_at DESC",
                     (client_id,))
    else:
        rows = _rows("SELECT * FROM api_keys ORDER BY created_at DESC LIMIT 200")
    return [_jsonable(r) for r in rows]


def revoke_key(key_id: int) -> None:
    _exec("UPDATE api_keys SET active = FALSE WHERE id = %s", (key_id,))


def authenticate_key(plaintext: str) -> dict[str, Any] | None:
    """Resolve an API key to its client (used by the public API in step 3)."""
    if not plaintext:
        return None
    key_hash = hashlib.sha256(plaintext.encode()).hexdigest()
    row = _one(
        """
        SELECT k.id AS key_id, k.client_id, c.name AS client_name, c.tier,
               c.monthly_quota, c.active AS client_active
        FROM api_keys k JOIN api_clients c ON c.id = k.client_id
        WHERE k.key_hash = %s AND k.active = TRUE
        """, (key_hash,))
    if not row:
        return None
    _exec("UPDATE api_keys SET last_used_at = now() WHERE id = %s", (row["key_id"],))
    return _jsonable(row)


def usage_summary(client_id: int | None = None, days: int = 30) -> dict[str, Any]:
    clause = "WHERE created_at >= now() - (%s || ' days')::interval" if client_id is None else \
        "WHERE client_id = %s AND created_at >= now() - (%s || ' days')::interval"
    params = (str(days),) if client_id is None else (client_id, str(days))
    row = _one(f"SELECT COUNT(*) AS total FROM api_usage {clause}", params)
    by_endpoint = _rows(
        f"""SELECT endpoint, COUNT(*) AS calls FROM api_usage {clause}
            GROUP BY endpoint ORDER BY calls DESC""", params)
    by_day = _rows(
        f"""SELECT to_char(created_at, 'YYYY-MM-DD') AS day, COUNT(*) AS calls
            FROM api_usage {clause} GROUP BY day ORDER BY day""", params)
    return {
        "total_calls": int((row or {}).get("total", 0)),
        "by_endpoint": [_jsonable(r) for r in by_endpoint],
        "by_day": [_jsonable(r) for r in by_day],
    }


def record_usage(client_id: int | None, key_id: int | None, endpoint: str,
                 status_code: int = 200, latency_ms: int = 0) -> None:
    _exec(
        "INSERT INTO api_usage (client_id, api_key_id, endpoint, status_code, latency_ms) "
        "VALUES (%s, %s, %s, %s, %s)",
        (client_id, key_id, endpoint, status_code, latency_ms))


def recent_scans(limit: int = 50) -> list[dict[str, Any]]:
    rows = _rows("SELECT * FROM scan_records ORDER BY created_at DESC LIMIT %s",
                 (max(1, min(int(limit), 200)),))
    return [_jsonable(r) for r in rows]


def list_audit(limit: int = 50) -> list[dict[str, Any]]:
    rows = _rows("SELECT * FROM admin_audit_log ORDER BY created_at DESC LIMIT %s",
                 (max(1, min(int(limit), 200)),))
    return [_jsonable(r) for r in rows]
