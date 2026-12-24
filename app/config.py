"""Application settings, loaded from the project .env file."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

import sys

# PyInstaller frozen installs unpack read-only assets (models/, static/) to
# sys._MEIPASS; dev runs use the repo root. Writable state (.env, SQLite DB)
# lives in DATA_DIR so an installed copy never writes to Program Files.
BASE_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
DATA_DIR = Path(
    os.environ.get("MANTRAX_DATA_DIR")
    or Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "Mantra-X"
) if getattr(sys, "frozen", False) else Path(__file__).resolve().parent.parent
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
