"""Mantra-X FastAPI application: routes, pipeline orchestration and static UI hosting."""
from __future__ import annotations

import base64
import logging
import secrets
from contextlib import asynccontextmanager
from typing import Any
from urllib.parse import urlencode

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from . import admin_neon, db, gmail_client, google_oauth, ml_baseline, pipeline, scanner, threat_intel
from .config import ENV_FILE, env_settings_view, settings, update_env_settings
from .samples import SAMPLES
from .schemas import (
    AnalysisResult,
    AnalyzeRequest,
    HistoryItem,
    MailboxInfo,
    ScannedItem,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logger = logging.getLogger("mantra_x")

APP_VERSION = "1.1.0"
STATIC_DIR = settings.base_dir / "static"


@asynccontextmanager
async def lifespan(_: FastAPI):
    db.init_db()
    ml_baseline.load_model()
    scanner.start_poll_loop()
    logger.info(
        "Mantra-X %s ready | AI models: %s | VirusTotal: %s | Gmail OAuth: %s",
        APP_VERSION,
        " -> ".join(settings.openrouter_model_chain),
        "configured" if settings.virustotal_api_key else "not configured",
        "configured" if google_oauth.is_configured() else "not configured",
    )
    yield
    await scanner.stop_poll_loop()


app = FastAPI(
    title="Mantra-X",
    description=(
        "Hybrid e-mail phishing detection: supervised ML baseline + LLM analysis + "
        "VirusTotal intel, with an optional Gmail monitor for staff inboxes."
    ),
    version=APP_VERSION,
    lifespan=lifespan,
)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/", include_in_schema=False)
async def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/admin", include_in_schema=False)
async def admin_page() -> FileResponse:
    return FileResponse(STATIC_DIR / "admin.html")


def _require_admin(request: Request) -> str:
    """HTTP Basic admin auth (MANTRAX_ADMIN_USERNAME / MANTRAX_ADMIN_PASSWORD)."""
    if not settings.admin_password:
        raise HTTPException(
            status_code=503,
            detail="Admin password is not set. Add MANTRAX_ADMIN_PASSWORD in the Settings tab.",
        )
    header = request.headers.get("Authorization", "")
    username = ""
    password = ""
    if header.lower().startswith("basic "):
        try:
            decoded = base64.b64decode(header[6:]).decode("utf-8", "replace")
            username, _, password = decoded.partition(":")
        except Exception:
            pass
    ok = secrets.compare_digest(username, settings.admin_username) and \
        secrets.compare_digest(password, settings.admin_password)
    if not ok:
        raise HTTPException(
            status_code=401, detail="Admin login required.",
            headers={"WWW-Authenticate": 'Basic realm="Mantra-X Admin"'},
        )
    return username


def _admin_call(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except admin_neon.AdminNeonError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Admin Neon call failed")
        raise HTTPException(status_code=502, detail=f"Neon error: {exc}") from exc


@app.get("/api/admin/overview")
async def admin_overview(request: Request) -> dict[str, Any]:
    actor = _require_admin(request)
    _admin_call(admin_neon.ping)
    clients = _admin_call(admin_neon.list_clients)
    return {
        "actor": actor,
        "clients": len(clients),
        "active_clients": sum(1 for c in clients if c.get("active")),
        "usage_30d": _admin_call(admin_neon.usage_summary, None, 30),
        "recent_scans": _admin_call(admin_neon.recent_scans, 20),
    }


@app.get("/api/admin/clients")
async def admin_clients(request: Request) -> list[dict[str, Any]]:
    _require_admin(request)
    return _admin_call(admin_neon.list_clients)


@app.post("/api/admin/clients")
async def admin_create_client(request: Request, payload: dict[str, Any]) -> dict[str, Any]:
    actor = _require_admin(request)
    name = str(payload.get("name") or "").strip()
    if not name:
        raise HTTPException(status_code=422, detail="Client name is required.")
    client = _admin_call(
        admin_neon.create_client, name,
        str(payload.get("contact_email") or ""), str(payload.get("tier") or "free"),
        int(payload.get("monthly_quota") or 1000))
    _admin_call(admin_neon.audit, actor, "client.create", f"{name} (id={client.get('id')})")
    return client


@app.post("/api/admin/clients/{client_id}/active")
async def admin_client_active(request: Request, client_id: int, payload: dict[str, Any]) -> dict[str, Any]:
    actor = _require_admin(request)
    active = bool(payload.get("active", True))
    _admin_call(admin_neon.set_client_active, client_id, active)
    _admin_call(admin_neon.audit, actor, "client.set_active", f"id={client_id} active={active}")
    return {"client_id": client_id, "active": active}


@app.get("/api/admin/keys")
async def admin_keys(request: Request, client_id: int | None = Query(default=None)) -> list[dict[str, Any]]:
    _require_admin(request)
    return _admin_call(admin_neon.list_keys, client_id)


@app.post("/api/admin/clients/{client_id}/keys")
async def admin_create_key(request: Request, client_id: int, payload: dict[str, Any]) -> dict[str, Any]:
    actor = _require_admin(request)
    plaintext, row = _admin_call(
        admin_neon.create_api_key, client_id, str(payload.get("label") or ""))
    _admin_call(admin_neon.audit, actor, "key.create", f"client={client_id} key={row.get('key_prefix')}")
    return {"api_key": plaintext, "key": row}


@app.post("/api/admin/keys/{key_id}/revoke")
async def admin_revoke_key(request: Request, key_id: int) -> dict[str, Any]:
    actor = _require_admin(request)
    _admin_call(admin_neon.revoke_key, key_id)
    _admin_call(admin_neon.audit, actor, "key.revoke", f"id={key_id}")
    return {"revoked": key_id}


@app.get("/api/admin/usage")
async def admin_usage(request: Request, client_id: int | None = Query(default=None),
                      days: int = Query(default=30, ge=1, le=365)) -> dict[str, Any]:
    _require_admin(request)
    return _admin_call(admin_neon.usage_summary, client_id, days)


@app.get("/api/admin/scans")
async def admin_scans(request: Request, limit: int = Query(default=50, ge=1, le=200)) -> list[dict[str, Any]]:
    _require_admin(request)
    return _admin_call(admin_neon.recent_scans, limit)


@app.get("/api/admin/audit")
async def admin_audit(request: Request, limit: int = Query(default=50, ge=1, le=200)) -> list[dict[str, Any]]:
    _require_admin(request)
    return _admin_call(admin_neon.list_audit, limit)


# ---------------------------------------------------------------------------
# Manual analysis
# ---------------------------------------------------------------------------


@app.get("/api/health")
async def health() -> dict[str, Any]:
    info = ml_baseline.model_info()
    return {
        "status": "ok",
        "version": APP_VERSION,
        "ml_model": info,
        "ai": {
            "configured": bool(settings.openrouter_api_key),
            "models": settings.openrouter_model_chain,
        },
        "virustotal": {"configured": bool(settings.virustotal_api_key)},
        "gmail": {
            "configured": google_oauth.is_configured(),
            "poll_enabled": settings.gmail_poll_enabled,
            "poll_interval_seconds": settings.gmail_poll_interval_seconds,
        },
    }


@app.get("/api/settings")
async def get_settings() -> dict[str, Any]:
    """Editable configuration for the Settings tab. Secrets are never returned."""
    return {"env_file": str(ENV_FILE), "settings": env_settings_view()}


@app.post("/api/settings")
async def save_settings(payload: dict[str, Any]) -> dict[str, Any]:
    """Update allowlisted .env keys; blank meaning handled client-side.

    A value of "-" clears that key. Empty strings are ignored (keep current).
    """
    values = payload.get("values") or {}
    if not isinstance(values, dict):
        raise HTTPException(status_code=422, detail="Expected {\"values\": {...}}.")
    updates: dict[str, str] = {}
    for key, value in values.items():
        text = "" if value is None else str(value).strip()
        if text == "":
            continue
        updates[str(key)] = "" if text == "-" else text
    errors = update_env_settings(updates)
    if errors:
        raise HTTPException(status_code=422, detail=errors)
    return {"saved": sorted(updates), "settings": env_settings_view(), "env_file": str(ENV_FILE)}


@app.get("/api/samples")
async def samples() -> dict[str, Any]:
    return {"samples": SAMPLES}


@app.post("/api/analyze", response_model=AnalysisResult)
async def analyze(req: AnalyzeRequest) -> AnalysisResult:
    text = req.email_text.strip()
    if not text:
        raise HTTPException(status_code=422, detail="Email text is empty.")
    payload = await pipeline.analyze_email_text(text, triage=False)
    payload["id"] = db.save_analysis(payload)
    return AnalysisResult.model_validate(payload)


@app.get("/api/history", response_model=list[HistoryItem])
async def history(limit: int = Query(default=30, ge=1, le=100)) -> list[HistoryItem]:
    return [HistoryItem(**row) for row in db.list_analyses(limit=limit)]


@app.get("/api/history/{analysis_id}", response_model=AnalysisResult)
async def history_item(analysis_id: int) -> AnalysisResult:
    row = db.get_analysis(analysis_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Analysis not found.")
    return AnalysisResult.model_validate(row)


@app.delete("/api/history/{analysis_id}")
async def history_delete(analysis_id: int) -> dict[str, Any]:
    if not db.delete_analysis(analysis_id):
        raise HTTPException(status_code=404, detail="Analysis not found.")
    return {"deleted": analysis_id}


@app.delete("/api/history")
async def history_clear() -> dict[str, Any]:
    return {"deleted": db.clear_history()}


@app.get("/api/stats")
async def stats() -> dict[str, Any]:
    return db.get_stats()


# ---------------------------------------------------------------------------
# Gmail OAuth connect flow
# ---------------------------------------------------------------------------


def _monitor_redirect(**params: str) -> RedirectResponse:
    query = urlencode({"tab": "monitor", **params})
    return RedirectResponse(f"{settings.app_public_url}/?{query}", status_code=302)


@app.get("/auth/google/start", include_in_schema=False)
async def google_start() -> RedirectResponse:
    if not google_oauth.is_configured():
        raise HTTPException(
            status_code=503,
            detail="Google OAuth is not configured. Add GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET and GOOGLE_REDIRECT_URI to .env.",
        )
    return RedirectResponse(google_oauth.build_auth_url(), status_code=302)


@app.get("/auth/google/callback", include_in_schema=False)
async def google_callback(
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
) -> RedirectResponse:
    if error:
        logger.info("Google OAuth was cancelled or denied: %s", error)
        return _monitor_redirect(error="Google sign-in was cancelled. No mailbox was connected.")
    if not code or not state or not google_oauth.consume_state(state):
        return _monitor_redirect(
            error="The Google sign-in link was invalid or expired. Please click Connect Gmail and try again."
        )

    try:
        token = await google_oauth.exchange_code(code)
        refresh_token = token.get("refresh_token")
        if not refresh_token:
            return _monitor_redirect(
                error="Google did not return a refresh token. Remove Mantra-X from your Google account permissions and connect again."
            )
        info = await google_oauth.fetch_userinfo(token["access_token"])
        email = str(info["email"]).strip().lower()
        name = str(info.get("name") or "")
        mailbox_id = db.upsert_mailbox(
            email, name, google_oauth.encrypt_token(refresh_token),
            granted_scopes=str(token.get("scope") or ""),
        )
    except google_oauth.GoogleAuthError as exc:
        logger.warning("Google OAuth callback failed: %s", exc)
        return _monitor_redirect(error=f"Could not connect the mailbox: {exc}")
    except Exception:
        logger.exception("Unexpected error during Google OAuth callback")
        return _monitor_redirect(error="Unexpected error while connecting the mailbox. Check the server log and try again.")

    started = scanner.start_scan(mailbox_id, reason="connect")
    logger.info("Connected Gmail mailbox %s (id=%s), scan_started=%s", email, mailbox_id, started)
    return _monitor_redirect(connected=email)


# ---------------------------------------------------------------------------
# Mailbox monitor API
# ---------------------------------------------------------------------------


@app.get("/api/mailboxes", response_model=list[MailboxInfo])
async def mailboxes() -> list[MailboxInfo]:
    items: list[MailboxInfo] = []
    for mailbox in db.list_mailboxes():
        progress = scanner.get_scan_state(mailbox["id"])
        mailbox["scanning"] = bool(progress and progress.get("running"))
        mailbox["progress"] = progress
        mailbox["can_act"] = google_oauth.has_modify_scope(mailbox.get("granted_scopes"))
        items.append(MailboxInfo.model_validate(mailbox))
    return items


@app.post("/api/mailboxes/{mailbox_id}/scan")
async def mailbox_scan(mailbox_id: int) -> dict[str, Any]:
    if db.get_mailbox(mailbox_id) is None:
        raise HTTPException(status_code=404, detail="Mailbox not found.")
    started = scanner.start_scan(mailbox_id, reason="manual")
    return {
        "mailbox_id": mailbox_id,
        "started": started,
        "message": "Scan started." if started else "A scan is already running for this mailbox.",
    }


@app.delete("/api/mailboxes/{mailbox_id}")
async def mailbox_delete(mailbox_id: int) -> dict[str, Any]:
    if db.get_mailbox(mailbox_id) is None:
        raise HTTPException(status_code=404, detail="Mailbox not found.")
    scanner.cancel_scan(mailbox_id)
    db.delete_mailbox(mailbox_id)
    return {"deleted": mailbox_id}


@app.get("/api/scanned", response_model=list[ScannedItem])
async def scanned(
    mailbox_id: int | None = Query(default=None),
    verdict: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
) -> list[ScannedItem]:
    if verdict is not None and verdict not in ("phishing", "suspicious", "legitimate"):
        raise HTTPException(status_code=422, detail="verdict must be phishing, suspicious or legitimate.")
    rows = db.list_scanned(mailbox_id=mailbox_id, verdict=verdict, limit=limit)
    return [ScannedItem(**row) for row in rows]


@app.get("/api/scanned/{scanned_id}", response_model=AnalysisResult)
async def scanned_detail(scanned_id: int) -> AnalysisResult:
    row = db.get_scanned(scanned_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Scanned e-mail not found.")
    analysis = db.get_analysis(row["analysis_id"]) if row.get("analysis_id") else None
    if analysis is None:
        raise HTTPException(status_code=404, detail="The analysis for this e-mail is no longer available.")
    return AnalysisResult.model_validate(analysis)


# ---------------------------------------------------------------------------
# Inbox actions: trash / spam / block (+ undo) on monitored messages
# ---------------------------------------------------------------------------


async def _mailbox_access_token(mailbox_id: int) -> str:
    mailbox = db.get_mailbox(mailbox_id, include_secret=True)
    if mailbox is None:
        raise HTTPException(status_code=404, detail="Mailbox not found.")
    if not google_oauth.has_modify_scope(mailbox.get("granted_scopes")):
        raise HTTPException(
            status_code=403,
            detail="This mailbox is connected read-only. Reconnect Gmail to enable "
                   "delete/block actions (the new consent adds the modify scope).",
        )
    try:
        refresh_token = google_oauth.decrypt_token(mailbox["refresh_token_enc"])
        return await google_oauth.refresh_access_token(refresh_token)
    except google_oauth.GoogleAuthError as exc:
        db.set_mailbox_status(mailbox_id, "needs_reauth", str(exc))
        raise HTTPException(status_code=401, detail=f"Gmail re-authentication needed. {exc}") from exc


async def _apply_action(scanned_id: int, action: str) -> dict[str, Any]:
    row = db.get_scanned(scanned_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Scanned e-mail not found.")
    mailbox_id, gmail_id = int(row["mailbox_id"]), str(row["gmail_id"])
    sender_email = gmail_client.extract_sender_email(row.get("sender", ""))
    token = await _mailbox_access_token(mailbox_id)
    try:
        if action == "trash":
            await gmail_client.trash_message(token, gmail_id)
            new_status = "trashed"
        elif action == "untrash":
            await gmail_client.untrash_message(token, gmail_id)
            new_status = ""
        elif action == "spam":
            await gmail_client.modify_labels(
                token, gmail_id, add=["SPAM"], remove=["INBOX"])
            new_status = "spam"
        elif action == "unspam":
            await gmail_client.modify_labels(
                token, gmail_id, add=["INBOX"], remove=["SPAM"])
            new_status = ""
        elif action == "block":
            if not sender_email:
                raise HTTPException(
                    status_code=422, detail="Could not read a sender address to block.")
            block_id = db.add_blocked_sender(
                mailbox_id, sender_email,
                sender_name=gmail_client.sender_display_name(row.get("sender", "")))
            filter_id = ""
            try:
                filter_id = await gmail_client.create_block_filter(token, sender_email)
                if filter_id:
                    db.set_block_filter_id(block_id, filter_id)
            except gmail_client.GmailError:
                logger.warning("Block filter creation failed for %s; "
                               "blocklist record kept (scanner will auto-trash).", sender_email)
            await gmail_client.trash_message(token, gmail_id)
            new_status = "blocked"
        else:
            raise HTTPException(status_code=422, detail=f"Unknown action: {action}")
    except gmail_client.GmailError as exc:
        db.log_mailbox_action(
            mailbox_id=mailbox_id, scanned_id=scanned_id, gmail_id=gmail_id,
            action=action, sender=row.get("sender", ""), subject=row.get("subject", ""),
            status="error", error=str(exc))
        status = 403 if exc.status == 403 else 502
        raise HTTPException(status_code=status, detail=str(exc)) from exc

    db.set_scanned_action(scanned_id, new_status)
    db.log_mailbox_action(
        mailbox_id=mailbox_id, scanned_id=scanned_id, gmail_id=gmail_id,
        action=action, sender=row.get("sender", ""), subject=row.get("subject", ""))
    return {"scanned_id": scanned_id, "action": action, "action_status": new_status}


@app.post("/api/scanned/actions/bulk")
async def scanned_bulk(payload: dict[str, Any]) -> dict[str, Any]:
    ids = payload.get("ids") or []
    action = str(payload.get("action") or "")
    if action not in ("trash", "spam", "block"):
        raise HTTPException(status_code=422, detail="action must be trash, spam or block.")
    if not isinstance(ids, list) or not ids or len(ids) > 50:
        raise HTTPException(status_code=422, detail="ids must be a list of 1-50 scanned e-mail ids.")
    results = []
    for scanned_id in ids:
        try:
            results.append(await _apply_action(int(scanned_id), action))
        except HTTPException as exc:
            results.append({"scanned_id": scanned_id, "action": action,
                            "error": str(exc.detail), "status": exc.status_code})
    return {"action": action, "results": results}


@app.post("/api/scanned/{scanned_id}/trash")
async def scanned_trash(scanned_id: int) -> dict[str, Any]:
    return await _apply_action(scanned_id, "trash")


@app.post("/api/scanned/{scanned_id}/untrash")
async def scanned_untrash(scanned_id: int) -> dict[str, Any]:
    return await _apply_action(scanned_id, "untrash")


@app.post("/api/scanned/{scanned_id}/spam")
async def scanned_spam(scanned_id: int) -> dict[str, Any]:
    return await _apply_action(scanned_id, "spam")


@app.post("/api/scanned/{scanned_id}/unspam")
async def scanned_unspam(scanned_id: int) -> dict[str, Any]:
    return await _apply_action(scanned_id, "unspam")


@app.post("/api/scanned/{scanned_id}/block")
async def scanned_block(scanned_id: int) -> dict[str, Any]:
    return await _apply_action(scanned_id, "block")


@app.get("/api/blocked")
async def blocked_list_all() -> list[dict[str, Any]]:
    return db.list_blocked_senders(None)


@app.get("/api/mailboxes/{mailbox_id}/blocked")
async def blocked_list(mailbox_id: int) -> list[dict[str, Any]]:
    if db.get_mailbox(mailbox_id) is None:
        raise HTTPException(status_code=404, detail="Mailbox not found.")
    return db.list_blocked_senders(mailbox_id)


@app.delete("/api/blocked/{block_id}")
async def blocked_delete(block_id: int) -> dict[str, Any]:
    row = db.get_blocked_sender(block_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Blocked sender not found.")
    # Best effort: remove the Gmail filter too. If the mailbox is read-only the
    # blocklist record is still removed; the filter may keep working in Gmail.
    try:
        token = await _mailbox_access_token(int(row["mailbox_id"]))
        await gmail_client.delete_filter(token, row.get("filter_id", ""))
    except HTTPException:
        logger.info("Unblock %s: could not reach Gmail to remove filter; "
                    "removed Mantra-X blocklist record only.", row.get("sender_email"))
    db.delete_blocked_sender(block_id)
    db.log_mailbox_action(
        mailbox_id=int(row["mailbox_id"]), scanned_id=None, gmail_id="",
        action="unblock", sender=row.get("sender_email", ""))
    return {"deleted": block_id}


@app.get("/api/mailboxes/{mailbox_id}/actions")
async def mailbox_actions(mailbox_id: int, limit: int = Query(default=50, ge=1, le=200)) -> list[dict[str, Any]]:
    if db.get_mailbox(mailbox_id) is None:
        raise HTTPException(status_code=404, detail="Mailbox not found.")
    return db.list_mailbox_actions(mailbox_id, limit)
