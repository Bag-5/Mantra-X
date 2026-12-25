"""Application settings, loaded from the project .env file."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

import platform
import sys

# PyInstaller frozen installs unpack read-only assets (models/, static/) to
# sys._MEIPASS; dev runs use the repo root. Writable state (.env, SQLite DB)
# lives in DATA_DIR so an installed copy never writes to Program Files.
BASE_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))


def _default_data_dir() -> Path:
    """Per-OS writable data directory for installed (frozen) copies."""
    override = os.environ.get("MANTRAX_DATA_DIR")
    if override:
        return Path(override)
    system = platform.system()
    if system == "Windows":
        return Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "Mantra-X"
    if system == "Darwin":
        return Path.home() / "Library" / "Application Support" / "Mantra-X"
    # Linux / other POSIX: XDG data home, falling back to ~/.local/share
    xdg = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg) if xdg else Path.home() / ".local" / "share"
    return base / "mantra-x"


DATA_DIR = _default_data_dir() if getattr(sys, "frozen", False) else Path(__file__).resolve().parent.parent
_env_file = DATA_DIR / ".env"
load_dotenv(_env_file if _env_file.exists() else BASE_DIR / ".env")


def _env(name: str, default: str = "") -> str:
    value = os.getenv(name, default)
    return value.strip() if isinstance(value, str) else ""


def _env_int(name: str, default: int) -> int:
    try:
        return int(_env(name, str(default)))
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(_env(name, str(default)))
    except ValueError:
        return default


def _env_bool(name: str, default: bool) -> bool:
    value = _env(name, "1" if default else "0").lower()
    return value in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class Settings:
    base_dir: Path = BASE_DIR

    # Server
    app_host: str = _env("APP_HOST", "127.0.0.1")
    app_port: int = _env_int("APP_PORT", 8123)

    # OpenRouter (AI-assisted analysis layer)
    openrouter_api_key: str = _env("OPENROUTER_API_KEY")
    openrouter_model_primary: str = _env(
        "OPENROUTER_MODEL_PRIMARY", "nvidia/nemotron-3.5-super-vl:free"
    )
    openrouter_model_fallback: str = _env(
        "OPENROUTER_MODEL_FALLBACK", "nvidia/nemotron-3.5-lightning:free"
    )
    openrouter_model_tertiary: str = _env("OPENROUTER_MODEL_TERTIARY")
    openrouter_base_url: str = _env(
        "OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1"
    ).rstrip("/")
    openrouter_timeout: float = _env_float("OPENROUTER_TIMEOUT_SECONDS", 60.0)

    # VirusTotal (threat-intelligence layer)
    virustotal_api_key: str = _env("VIRUSTOTAL_API_KEY")
    virustotal_base_url: str = _env(
        "VIRUSTOTAL_BASE_URL", "https://www.virustotal.com/api/v3"
    ).rstrip("/")
    virustotal_timeout: float = _env_float("VIRUSTOTAL_TIMEOUT_SECONDS", 15.0)
    virustotal_max_domains: int = _env_int("VIRUSTOTAL_MAX_DOMAINS", 3)
    virustotal_cache_ttl_hours: float = _env_float("VIRUSTOTAL_CACHE_TTL_HOURS", 24.0)

    # Google OAuth + Gmail monitor (staff mailbox scanning)
    google_client_id: str = _env("GOOGLE_CLIENT_ID")
    google_client_secret: str = _env("GOOGLE_CLIENT_SECRET")
    google_redirect_uri: str = _env(
        "GOOGLE_REDIRECT_URI", "http://localhost:8123/auth/google/callback"
    )
    google_auth_url: str = _env(
        "GOOGLE_AUTH_URL", "https://accounts.google.com/o/oauth2/v2/auth"
    )
    google_token_url: str = _env("GOOGLE_TOKEN_URL", "https://oauth2.googleapis.com/token")
    google_userinfo_url: str = _env(
        "GOOGLE_USERINFO_URL", "https://openidconnect.googleapis.com/v1/userinfo"
    )
    google_http_timeout: float = _env_float("GOOGLE_HTTP_TIMEOUT_SECONDS", 20.0)
    gmail_base_url: str = _env(
        "GMAIL_BASE_URL", "https://gmail.googleapis.com/gmail/v1"
    ).rstrip("/")
    # Optional dedicated Fernet key for encrypting stored refresh tokens.
    # If unset, a key is derived from GOOGLE_CLIENT_SECRET.
    token_encryption_key: str = _env("TOKEN_ENCRYPTION_KEY")
    # Public base URL used for redirects after the OAuth callback (must match
    # the host the browser uses so the session lands on the right origin).
    app_public_url: str = _env("APP_PUBLIC_URL", "http://localhost:8123").rstrip("/")
    gmail_poll_enabled: bool = _env_bool("GMAIL_POLL_ENABLED", True)
    gmail_poll_interval_seconds: int = _env_int("GMAIL_POLL_INTERVAL_SECONDS", 300)
    gmail_initial_lookback_days: int = _env_int("GMAIL_INITIAL_LOOKBACK_DAYS", 7)
    gmail_max_messages_per_scan: int = _env_int("GMAIL_MAX_MESSAGES_PER_SCAN", 20)
    # Messages at or above this ML phishing probability always get the AI + VirusTotal layers.
    gmail_ai_ml_threshold: float = _env_float("GMAIL_AI_ML_THRESHOLD", 0.30)

    # Admin console + Neon (API clients/keys/usage). Password never in repo.
    admin_username: str = _env("MANTRAX_ADMIN_USERNAME", "Bag-5")
    admin_password: str = _env("MANTRAX_ADMIN_PASSWORD")
    mantra_database_url: str = _env("MANTRAX_DATABASE_URL")

    # Storage and model artefacts
    database_path: Path = (
        Path(p) if Path(p := _env("DATABASE_PATH", "data/mantra_x.db")).is_absolute()
        else DATA_DIR / p
    )
    model_path: Path = BASE_DIR / "models" / "baseline.pkl"
    metrics_path: Path = BASE_DIR / "models" / "metrics.json"

    @property
    def openrouter_model_chain(self) -> list[str]:
        """Ordered, de-duplicated list of models to try: primary -> fallback -> optional tertiary."""
        seen: set[str] = set()
        chain: list[str] = []
        for model in (
            self.openrouter_model_primary,
            self.openrouter_model_fallback,
            self.openrouter_model_tertiary,
        ):
            if model and model not in seen:
                seen.add(model)
                chain.append(model)
        return chain


settings = Settings()

# ---------------------------------------------------------------------------
# Runtime-editable settings (Settings tab in the UI)
# Only allowlisted keys can be read/changed via /api/settings. Secret values
# are never returned by the API - only whether one is set.
# ---------------------------------------------------------------------------

ENV_FILE: Path = DATA_DIR / ".env" if (DATA_DIR / ".env").exists() or getattr(sys, "frozen", False) else BASE_DIR / ".env"

# key -> (settings attribute, kind)  kind: str | int | float | bool
EDITABLE_ENV: dict[str, tuple[str, str]] = {
    "OPENROUTER_API_KEY": ("openrouter_api_key", "str"),
    "OPENROUTER_MODEL_PRIMARY": ("openrouter_model_primary", "str"),
    "OPENROUTER_MODEL_FALLBACK": ("openrouter_model_fallback", "str"),
    "OPENROUTER_MODEL_TERTIARY": ("openrouter_model_tertiary", "str"),
    "OPENROUTER_TIMEOUT_SECONDS": ("openrouter_timeout", "float"),
    "VIRUSTOTAL_API_KEY": ("virustotal_api_key", "str"),
    "GOOGLE_CLIENT_ID": ("google_client_id", "str"),
    "GOOGLE_CLIENT_SECRET": ("google_client_secret", "str"),
    "GOOGLE_REDIRECT_URI": ("google_redirect_uri", "str"),
    "APP_PUBLIC_URL": ("app_public_url", "str"),
    "TOKEN_ENCRYPTION_KEY": ("token_encryption_key", "str"),
    "GMAIL_POLL_ENABLED": ("gmail_poll_enabled", "bool"),
    "GMAIL_POLL_INTERVAL_SECONDS": ("gmail_poll_interval_seconds", "int"),
    "GMAIL_INITIAL_LOOKBACK_DAYS": ("gmail_initial_lookback_days", "int"),
    "GMAIL_MAX_MESSAGES_PER_SCAN": ("gmail_max_messages_per_scan", "int"),
    "GMAIL_AI_ML_THRESHOLD": ("gmail_ai_ml_threshold", "float"),
    "MANTRAX_ADMIN_USERNAME": ("admin_username", "str"),
    "MANTRAX_ADMIN_PASSWORD": ("admin_password", "str"),
    "MANTRAX_DATABASE_URL": ("mantra_database_url", "str"),
}
SECRET_ENV_KEYS = {"OPENROUTER_API_KEY", "VIRUSTOTAL_API_KEY", "GOOGLE_CLIENT_SECRET", "TOKEN_ENCRYPTION_KEY", "MANTRAX_ADMIN_PASSWORD", "MANTRAX_DATABASE_URL"}


def _coerce(kind: str, value: str):
    if kind == "int":
        return int(value)
    if kind == "float":
        return float(value)
    if kind == "bool":
        return value.strip().lower() in ("1", "true", "yes", "on")
    return value.strip()


def env_settings_view() -> list[dict]:
    """Public view of editable settings. Secret values are never included."""
    view = []
    for key, (attr, kind) in EDITABLE_ENV.items():
        current = getattr(settings, attr)
        item: dict = {
            "key": key,
            "kind": kind,
            "secret": key in SECRET_ENV_KEYS,
            "configured": bool(current) and str(current).lower() not in ("", "0", "false"),
        }
        if key not in SECRET_ENV_KEYS:
            item["value"] = current if isinstance(current, str) else str(current).lower() if isinstance(current, bool) else current
        view.append(item)
    return view


def update_env_settings(updates: dict[str, str]) -> dict:
    """Persist allowlisted updates to .env and apply them to the live settings.

    Values are validated/coerced first; the .env file is rewritten atomically
    (temp file + rename). Returns {key: error} for rejected keys, empty if all
    applied. Empty string clears a key.
    """
    errors: dict[str, str] = {}
    coerced: dict[str, object] = {}
    for key, raw in updates.items():
        if key not in EDITABLE_ENV:
            errors[key] = "not an editable setting"
            continue
        if "\n" in raw or "\r" in raw:
            errors[key] = "value contains a line break"
            continue
        attr, kind = EDITABLE_ENV[key]
        try:
            coerced[key] = _coerce(kind, raw) if raw.strip() != "" else ("" if kind == "str" else _coerce(kind, "0"))
        except (ValueError, TypeError):
            errors[key] = f"invalid {kind} value"
    if errors:
        return errors

    # Rewrite .env preserving unrelated lines/comments.
    existing = ENV_FILE.read_text(encoding="utf-8").splitlines() if ENV_FILE.exists() else []
    seen: set[str] = set()
    out: list[str] = []
    for line in existing:
        stripped = line.strip()
        key = stripped.split("=", 1)[0].strip() if "=" in stripped and not stripped.startswith("#") else None
        if key in coerced:
            out.append(f"{key}={updates[key].strip()}")
            seen.add(key)
        else:
            out.append(line)
    for key in coerced:
        if key not in seen:
            out.append(f"{key}={updates[key].strip()}")

    ENV_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = ENV_FILE.with_suffix(".env.next")
    tmp.write_text("\n".join(out) + "\n", encoding="utf-8")
    tmp.replace(ENV_FILE)

    # Apply live so API keys/models take effect without a service restart.
    for key, value in coerced.items():
        attr, _kind = EDITABLE_ENV[key]
        object.__setattr__(settings, attr, value)
    return {}
