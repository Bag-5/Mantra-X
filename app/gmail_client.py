"""Minimal Gmail API client: list message ids and convert messages to RFC-822-like text."""
from __future__ import annotations

import base64
import html
import logging
import re
from datetime import datetime, timezone
from typing import Any

import httpx

from .config import settings

logger = logging.getLogger("mantra_x.gmail")

MAX_BODY_CHARS = 20_000


class GmailError(Exception):
    def __init__(self, message: str, *, status: int | None = None):
        super().__init__(message)
        self.status = status


def _decode_body(data: str) -> str:
    if not data:
        return ""
    padded = data + "=" * (-len(data) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8", errors="replace")
    except Exception:
        return ""


def _strip_html(text: str) -> str:
    text = re.sub(r"(?is)<(script|style).*?</\1>", " ", text)
    text = re.sub(r"(?i)<br\s*/?>|</p>|</div>|</tr>|</li>|</h[1-6]>", "\n", text)
    text = re.sub(r"<[^>]+>", " ", text)
    text = html.unescape(text)
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n\s*\n\s*\n+", "\n\n", text)
    return text.strip()


def _walk_parts(part: dict[str, Any]):
    yield part
    for child in part.get("parts") or []:
        yield from _walk_parts(child)


def extract_body(payload: dict[str, Any], snippet: str = "") -> str:
    """Prefer text/plain; fall back to stripped HTML; finally the Gmail snippet."""
    plain_chunks: list[str] = []
    html_chunks: list[str] = []
    for part in _walk_parts(payload):
        if part.get("filename"):
            continue  # skip attachments
        mime = (part.get("mimeType") or "").lower()
        if mime not in ("text/plain", "text/html"):
            continue
        data = ((part.get("body") or {}).get("data")) or ""
        text = _decode_body(data)
        if not text.strip():
            continue
        if mime == "text/plain":
            plain_chunks.append(text)
        else:
            html_chunks.append(_strip_html(text))
    body = "\n".join(plain_chunks).strip()
    if not body and html_chunks:
        body = "\n".join(html_chunks).strip()
    if not body:
        body = html.unescape(snippet or "").strip()
    return body[:MAX_BODY_CHARS]


def parse_message(message: dict[str, Any]) -> dict[str, Any]:
    """Turn a Gmail API message resource into fields + raw e-mail text for the pipeline."""
    payload = message.get("payload") or {}
    headers: dict[str, str] = {}
    for item in payload.get("headers") or []:
        name = (item.get("name") or "").strip().lower()
        if name and name not in headers:
            headers[name] = re.sub(r"\s+", " ", str(item.get("value") or "")).strip()

    sender = headers.get("from", "")
    reply_to = headers.get("reply-to", "")
    subject = headers.get("subject", "")
    date_header = headers.get("date", "")
    snippet = html.unescape(message.get("snippet") or "")
    body = extract_body(payload, snippet)

    internal_ms = message.get("internalDate")
    try:
        received_epoch = int(int(internal_ms) / 1000)
    except (TypeError, ValueError):
        received_epoch = 0
    received_at = (
        datetime.fromtimestamp(received_epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        if received_epoch
        else ""
    )

    header_lines = [
        f"From: {sender}" if sender else "",
        f"Reply-To: {reply_to}" if reply_to else "",
        f"Subject: {subject}" if subject else "",
        f"Date: {date_header}" if date_header else "",
    ]
    raw_text = "\n".join(line for line in header_lines if line) + "\n\n" + body
    return {
        "gmail_id": str(message.get("id") or ""),
        "thread_id": str(message.get("threadId") or ""),
        "subject": subject,
        "sender": sender,
        "snippet": snippet[:400],
        "body": body,
        "raw_text": raw_text.strip(),
        "received_at": received_at,
        "received_epoch": received_epoch,
    }


def extract_sender_email(sender: str) -> str:
    """Pull the bare address out of a From header ('Name <a@b.c>' -> 'a@b.c')."""
    match = re.search(r"<([^>]+)>", sender or "")
    addr = (match.group(1) if match else (sender or "")).strip().strip("<>\"'")
    parts = addr.split()
    addr = parts[0] if parts else addr
    return addr.lower() if "@" in addr else ""


def sender_display_name(sender: str) -> str:
    match = re.match(r'\s*"?([^"<]+?)"?\s*<', sender or "")
    return match.group(1).strip() if match else ""


def _headers(access_token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {access_token}", "Accept": "application/json"}


async def _get(
    client: httpx.AsyncClient,
    url: str,
    access_token: str,
    params: dict[str, Any] | None = None,
) -> dict[str, Any]:
    try:
        resp = await client.get(
            url, headers=_headers(access_token), params=params, timeout=settings.google_http_timeout
        )
    except httpx.TimeoutException as exc:
        raise GmailError("Gmail request timed out.") from exc
    except httpx.HTTPError as exc:
        raise GmailError(f"Gmail could not be reached ({exc.__class__.__name__}).") from exc

    if resp.status_code == 401:
        raise GmailError("Gmail rejected the access token.", status=401)
    if resp.status_code == 403:
        raise GmailError(
            "Gmail denied this action. The mailbox may still be connected read-only — "
            "reconnect it so Mantra-X gets the modify scope.",
            status=403,
        )
    if resp.status_code == 429:
        raise GmailError("Gmail rate limit reached; try again shortly.", status=429)
    if resp.status_code != 200:
        raise GmailError(f"Gmail returned HTTP {resp.status_code}.", status=resp.status_code)
    return resp.json()


async def list_message_ids(access_token: str, query: str, max_results: int) -> list[str]:
    """Return up to `max_results` message ids matching the Gmail search query (newest first)."""
    async with httpx.AsyncClient() as client:
        data = await _get(
            client,
            f"{settings.gmail_base_url}/users/me/messages",
            access_token,
            params={"q": query, "maxResults": max(1, min(int(max_results), 100))},
        )
    return [str(m["id"]) for m in (data.get("messages") or []) if m.get("id")]


async def get_message(access_token: str, message_id: str) -> dict[str, Any]:
    async with httpx.AsyncClient() as client:
        data = await _get(
            client,
            f"{settings.gmail_base_url}/users/me/messages/{message_id}",
            access_token,
            params={"format": "full"},
        )
    return parse_message(data)


async def _write(
    client: httpx.AsyncClient, method: str, url: str, access_token: str,
    *, json_body: dict[str, Any] | None = None, params: dict[str, Any] | None = None,
) -> dict[str, Any]:
    try:
        resp = await client.request(
            method, url, headers=_headers(access_token), json=json_body,
            params=params, timeout=settings.google_http_timeout,
        )
    except httpx.TimeoutException as exc:
        raise GmailError("Gmail request timed out.") from exc
    except httpx.HTTPError as exc:
        raise GmailError(f"Gmail could not be reached ({exc.__class__.__name__}).") from exc
    if resp.status_code == 401:
        raise GmailError("Gmail rejected the access token.", status=401)
    if resp.status_code == 403:
        raise GmailError(
            "Gmail denied this action. The mailbox may still be connected read-only — "
            "reconnect it so Mantra-X gets the modify scope.",
            status=403,
        )
    if resp.status_code == 429:
        raise GmailError("Gmail rate limit reached; try again shortly.", status=429)
    if resp.status_code not in (200, 201, 204):
        raise GmailError(f"Gmail returned HTTP {resp.status_code}.", status=resp.status_code)
    return resp.json() if resp.content else {}


def _self(path: str) -> str:
    return f"{settings.gmail_base_url}/users/me/{path}"


async def trash_message(access_token: str, message_id: str) -> None:
    async with httpx.AsyncClient() as client:
        await _write(client, "POST", _self(f"messages/{message_id}/trash"), access_token)


async def untrash_message(access_token: str, message_id: str) -> None:
    async with httpx.AsyncClient() as client:
        await _write(client, "POST", _self(f"messages/{message_id}/untrash"), access_token)


async def modify_labels(
    access_token: str, message_id: str,
    *, add: list[str] | None = None, remove: list[str] | None = None,
) -> None:
    body: dict[str, Any] = {}
    if add:
        body["addLabelIds"] = add
    if remove:
        body["removeLabelIds"] = remove
    async with httpx.AsyncClient() as client:
        await _write(client, "POST", _self(f"messages/{message_id}/modify"), access_token, json_body=body)


async def create_block_filter(access_token: str, sender_email: str) -> str:
    """Gmail filter: future mail from this sender skips the inbox into Trash."""
    body = {
        "criteria": {"from": sender_email},
        "action": {"removeLabelIds": ["INBOX"], "addLabelIds": ["TRASH"]},
    }
    async with httpx.AsyncClient() as client:
        data = await _write(client, "POST", _self("settings/filters"), access_token, json_body=body)
    return str(data.get("id") or "")


async def delete_filter(access_token: str, filter_id: str) -> None:
    if not filter_id:
        return
    async with httpx.AsyncClient() as client:
        await _write(client, "DELETE", _self(f"settings/filters/{filter_id}"), access_token)
