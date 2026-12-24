"""Frozen-service entrypoint for Mantra-X (PyInstaller).

Runs the FastAPI app object directly (no import-string re-import, which is
unreliable inside a frozen bundle). Host/port come from .env via app.config.
"""
from __future__ import annotations

import uvicorn

from app.config import settings
from app.main import app

if __name__ == "__main__":
    uvicorn.run(app, host=settings.app_host, port=settings.app_port, log_level="info")
