"""Background Gmail scanner: polls connected mailboxes and triages new messages.

One scan per mailbox at a time; scans run one after another (a global semaphore)
so a burst of mailboxes cannot hammer OpenRouter or VirusTotal quotas at once.
"""
from __future__ import annotations

import asyncio
import logging
import time
from typing import Any

from . import db, gmail_client, google_oauth, pipeline
from .config import settings

logger = logging.getLogger("mantra_x.scanner")

_scan_states: dict[int, dict[str, Any]] = {}
_tasks: dict[int, asyncio.Task] = {}
_poll_task: asyncio.Task | None = None
_scan_semaphore: asyncio.Semaphore | None = None


def _semaphore() -> asyncio.Semaphore:
    global _scan_semaphore
    if _scan_semaphore is None:
        _scan_semaphore = asyncio.Semaphore(1)
    return _scan_semaphore


def get_scan_state(mailbox_id: int) -> dict[str, Any] | None:
    state = _scan_states.get(mailbox_id)
    return dict(state) if state is not None else None


def is_scanning(mailbox_id: int) -> bool:
    task = _tasks.get(mailbox_id)
    return bool(task is not None and not task.done())


def start_scan(mailbox_id: int, reason: str = "manual") -> bool:
    """Start a scan in the background. Returns False if one is already running."""
    task = _tasks.get(mailbox_id)
    if task is not None and not task.done():
        return False
    _scan_states[mailbox_id] = {
        "running": True,
        "phase": "queued",
        "reason": reason,
        "started_at": db.utc_now_iso(),
        "finished_at": None,
        "processed": 0,
        "total": 0,
        "new": 0,
        "current": "",
        "error": None,
    }
    _tasks[mailbox_id] = asyncio.create_task(_run_scan(mailbox_id))
    return True


def cancel_scan(mailbox_id: int) -> None:
    task = _tasks.pop(mailbox_id, None)
    if task is not None and not task.done():
        task.cancel()
    state = _scan_states.get(mailbox_id)
    if state is not None:
        state["running"] = False
        state["phase"] = "cancelled"


async def _run_scan(mailbox_id: int) -> None:
    state = _scan_states[mailbox_id]
    try:
        async with _semaphore():
            state["phase"] = "scanning"
            await _scan_mailbox(mailbox_id, state)
            state["phase"] = "done"
    except asyncio.CancelledError:
        state["phase"] = "cancelled"
        state["error"] = "Scan cancelled."
        raise
    except Exception as exc:  # keep the server alive whatever happens in a scan
        logger.exception("Scan failed for mailbox %s", mailbox_id)
        state["phase"] = "error"
        state["error"] = str(exc) or exc.__class__.__name__
        try:
            db.set_mailbox_status(mailbox_id, "active", state["error"])
        except Exception:
            pass
    finally:
        state["running"] = False
        state["finished_at"] = db.utc_now_iso()
        _tasks.pop(mailbox_id, None)


async def _scan_mailbox(mailbox_id: int, state: dict[str, Any]) -> None:
    mailbox = db.get_mailbox(mailbox_id, include_secret=True)
    if mailbox is None:
        state["error"] = "Mailbox was removed."
        return

    try:
        refresh_token = google_oauth.decrypt_token(mailbox["refresh_token_enc"])
    except google_oauth.GoogleAuthError as exc:
        db.set_mailbox_status(mailbox_id, "needs_reauth", str(exc))
        state["error"] = str(exc)
        return

    try:
        access_token = await google_oauth.refresh_access_token(refresh_token)
    except google_oauth.GoogleAuthError as exc:
        status = "needs_reauth" if exc.needs_reauth else "active"
        db.set_mailbox_status(mailbox_id, status, str(exc))
        state["error"] = str(exc)
        return

    now = int(time.time())
    cursor = int(mailbox["last_scan_epoch"] or 0)
    if cursor <= 0:
        cursor = now - settings.gmail_initial_lookback_days * 86400
    # Small overlap so a message landing during the previous scan is not missed;
    # the scanned_emails unique key makes re-listing harmless.
    query = f"after:{max(0, cursor - 60)} -in:chats"

    try:
        listed = await gmail_client.list_message_ids(
            access_token, query, settings.gmail_max_messages_per_scan
        )
    except gmail_client.GmailError as exc:
        db.set_mailbox_status(mailbox_id, "active", str(exc))
        state["error"] = str(exc)
        return

    new_ids = [mid for mid in listed if not db.scanned_exists(mailbox_id, mid)]
    state["total"] = len(new_ids)
    processed_epochs: list[int] = []
    new_count = 0

    for index, message_id in enumerate(new_ids, start=1):
        if db.get_mailbox(mailbox_id) is None:
            state["error"] = "Mailbox was removed during the scan."
            return
        state["current"] = f"Message {index} of {len(new_ids)}"
        try:
            msg = await gmail_client.get_message(access_token, message_id)
        except gmail_client.GmailError as exc:
            logger.warning("Could not fetch Gmail message %s: %s", message_id, exc)
            if exc.status == 401:
                db.set_mailbox_status(
                    mailbox_id, "needs_reauth", "Gmail access expired; reconnect the mailbox."
                )
                state["error"] = "Gmail access expired; reconnect the mailbox."
                return
            state["processed"] = index
            continue

        sender_email = gmail_client.extract_sender_email(msg.get("sender", ""))
        if sender_email and db.is_blocked_sender(mailbox_id, sender_email):
            # Blocked sender: trash without spending AI/VT quota on it.
            state["processed"] = index
            try:
                await gmail_client.trash_message(access_token, message_id)
                db.log_mailbox_action(
                    mailbox_id=mailbox_id, scanned_id=None, gmail_id=message_id,
                    action="block_auto_trash", sender=msg.get("sender", ""),
                    subject=msg.get("subject", ""),
                )
                logger.info("Blocked sender mail auto-trashed for %s: %s",
                            mailbox["email"], sender_email)
            except gmail_client.GmailError as exc:
                db.log_mailbox_action(
                    mailbox_id=mailbox_id, scanned_id=None, gmail_id=message_id,
                    action="block_auto_trash", sender=msg.get("sender", ""),
                    subject=msg.get("subject", ""), status="error", error=str(exc),
                )
                logger.warning("Could not auto-trash blocked mail %s: %s", message_id, exc)
            if msg["received_epoch"]:
                processed_epochs.append(int(msg["received_epoch"]))
            continue

        try:
            payload = await pipeline.analyze_email_text(msg["raw_text"], triage=True)
        except Exception:
            logger.exception("Analysis failed for Gmail message %s", message_id)
            state["processed"] = index
            continue

        analysis_id = db.save_analysis(payload)
        db.add_scanned_email(
            mailbox_id=mailbox_id,
            gmail_id=message_id,
            thread_id=msg["thread_id"],
            subject=msg["subject"],
            sender=msg["sender"],
            snippet=msg["snippet"],
            received_at=msg["received_at"],
            received_epoch=msg["received_epoch"],
            verdict=payload["verdict"],
            risk_score=payload["risk_score"],
            confidence=payload["confidence"],
            analysis_id=analysis_id,
            ai_used=not payload.get("ai_skipped", False),
        )
        new_count += 1
        state["processed"] = index
        state["new"] = new_count
        if msg["received_epoch"]:
            processed_epochs.append(int(msg["received_epoch"]))
        logger.info(
            "Scanned message %s/%s for %s: %s (%s)",
            index, len(new_ids), mailbox["email"], payload["verdict"], payload["risk_score"],
        )

    if len(listed) >= settings.gmail_max_messages_per_scan and processed_epochs:
        # Backlog larger than one batch: continue from the oldest message we handled;
        # already-scanned messages are skipped on the next pass.
        next_cursor = min(processed_epochs)
    else:
        next_cursor = int(time.time())
    db.update_mailbox_scan(mailbox_id, next_cursor)
    state["current"] = ""


async def _poll_loop() -> None:
    while True:
        try:
            await asyncio.sleep(max(30, settings.gmail_poll_interval_seconds))
            if not settings.gmail_poll_enabled or not google_oauth.is_configured():
                continue
            for mailbox in db.list_mailboxes():
                if mailbox["status"] == "needs_reauth":
                    continue
                if is_scanning(mailbox["id"]):
                    continue
                start_scan(mailbox["id"], reason="auto")
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Gmail poll loop error")


def start_poll_loop() -> None:
    global _poll_task
    if not settings.gmail_poll_enabled or not google_oauth.is_configured():
        logger.info("Gmail auto-polling disabled or Google OAuth not configured")
        return
    if _poll_task is None or _poll_task.done():
        _poll_task = asyncio.create_task(_poll_loop())
        logger.info("Gmail auto-poll loop started (every %ss)", settings.gmail_poll_interval_seconds)


async def stop_poll_loop() -> None:
    global _poll_task
    if _poll_task is not None:
        _poll_task.cancel()
        try:
            await _poll_task
        except (asyncio.CancelledError, Exception):
            pass
        _poll_task = None
    for mailbox_id in list(_tasks):
        task = _tasks.get(mailbox_id)
        if task is not None and not task.done():
            task.cancel()
