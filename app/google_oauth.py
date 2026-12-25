"""Google OAuth 2.0 helpers: consent URL, token exchange, refresh and token encryption.

The app uses the standard server-side "web application" flow:
  1. /auth/google/start redirects the staff member to Google with a one-time state value.
  2. Google redirects back to /auth/google/callback with an authorization code.
  3. The server exchanges the code for access + refresh tokens and stores the
     refresh token encrypted (Fernet) in SQLite.
"""
from __future__ import annotations

import base64
import hashlib
import logging
import secrets
import time
from typing import Any
from urllib.parse import urlencode

import httpx
from cryptography.fernet import Fernet, InvalidToken

from .config import settings

logger = logging.getLogger("mantra_x.google")

SCOPES = [
    "openid",
    "email",
    "profile",
    # gmail.modify covers read + trash/labels; gmail.settings.basic is required
    # by the Filters API used for "block sender". Existing read-only mailboxes
    # keep working for scanning but get a reconnect prompt for these actions.
    "https://www.googleapis.com/auth/gmail.modify",
    "https://www.googleapis.com/auth/gmail.settings.basic",
]

MODIFY_SCOPE = "https://www.googleapis.com/auth/gmail.modify"


def has_modify_scope(granted: str | None) -> bool:
    return MODIFY_SCOPE in (granted or "")

# One-time OAuth state values (CSRF protection). Single-process app, so memory is enough.
_pending_states: dict[str, float] = {}
_STATE_TTL_SECONDS = 600.0


class GoogleAuthError(Exception):
    def __init__(self, message: str, *, needs_reauth: bool = False):
        super().__init__(message)
        self.needs_reauth = needs_reauth


def is_configured() -> bool:
    return bool(
        settings.google_client_id
        and settings.google_client_secret
        and settings.google_redirect_uri
    )


# --- token encryption -------------------------------------------------------


def _fernet() -> Fernet:
    if settings.token_encryption_key:
        key = settings.token_encryption_key.encode()
    else:
        digest = hashlib.sha256(
            ("mantra-x-token-key:" + settings.google_client_secret).encode()
        ).digest()
        key = base64.urlsafe_b64encode(digest)
    return Fernet(key)


def encrypt_token(token: str) -> str:
    return _fernet().encrypt(token.encode()).decode()


def decrypt_token(blob: str) -> str:
    try:
        return _fernet().decrypt(blob.encode()).decode()
    except (InvalidToken, ValueError) as exc:
        raise GoogleAuthError(
            "Stored Google token could not be decrypted; please reconnect the mailbox.",
            needs_reauth=True,
        ) from exc


# --- OAuth state ------------------------------------------------------------


def _prune_states() -> None:
    now = time.time()
    for key in [k for k, exp in _pending_states.items() if exp < now]:
        _pending_states.pop(key, None)


def create_state() -> str:
    _prune_states()
    state = secrets.token_urlsafe(24)
    _pending_states[state] = time.time() + _STATE_TTL_SECONDS
    return state


def consume_state(state: str) -> bool:
    _prune_states()
    exp = _pending_states.pop(state, None)
    return bool(exp and exp >= time.time())


def build_auth_url() -> str:
    params = {
        "client_id": settings.google_client_id,
        "redirect_uri": settings.google_redirect_uri,
        "response_type": "code",
        "scope": " ".join(SCOPES),
        "access_type": "offline",
        "prompt": "consent",
        "include_granted_scopes": "true",
        "state": create_state(),
    }
    return f"{settings.google_auth_url}?{urlencode(params)}"


# --- token endpoint ---------------------------------------------------------


async def _token_request(data: dict[str, str]) -> dict[str, Any]:
    async with httpx.AsyncClient() as client:
        try:
            resp = await client.post(
                settings.google_token_url, data=data, timeout=settings.google_http_timeout
            )
        except httpx.TimeoutException as exc:
            raise GoogleAuthError("Google's token endpoint timed out.") from exc
        except httpx.HTTPError as exc:
            raise GoogleAuthError("Could not reach Google's token endpoint.") from exc

    if resp.status_code != 200:
        detail = ""
        error_code = ""
        try:
            payload = resp.json()
            error_code = str(payload.get("error") or "")
            detail = str(payload.get("error_description") or error_code or "")
        except Exception:
            detail = resp.text[:160]
        needs_reauth = error_code == "invalid_grant" or "invalid_grant" in detail.lower()
        raise GoogleAuthError(
            f"Google token request failed: {detail or f'HTTP {resp.status_code}'}",
            needs_reauth=needs_reauth,
        )
    return resp.json()


async def exchange_code(code: str) -> dict[str, Any]:
    return await _token_request(
        {
            "code": code,
            "client_id": settings.google_client_id,
            "client_secret": settings.google_client_secret,
            "redirect_uri": settings.google_redirect_uri,
            "grant_type": "authorization_code",
        }
    )


async def refresh_access_token(refresh_token: str) -> str:
    data = await _token_request(
        {
            "refresh_token": refresh_token,
            "client_id": settings.google_client_id,
            "client_secret": settings.google_client_secret,
            "grant_type": "refresh_token",
        }
    )
    token = data.get("access_token")
    if not token:
        raise GoogleAuthError("Google did not return an access token.")
    return str(token)


async def fetch_userinfo(access_token: str) -> dict[str, Any]:
    async with httpx.AsyncClient() as client:
        try:
            resp = await client.get(
                settings.google_userinfo_url,
                headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
                timeout=settings.google_http_timeout,
            )
        except httpx.HTTPError as exc:
            raise GoogleAuthError("Could not reach Google's user-info endpoint.") from exc
    if resp.status_code != 200:
        raise GoogleAuthError(f"Google user-info request failed (HTTP {resp.status_code}).")
    data = resp.json()
    if not data.get("email"):
        raise GoogleAuthError("Google did not return the mailbox address.")
    return data
