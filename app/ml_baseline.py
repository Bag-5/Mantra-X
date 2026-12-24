"""Supervised machine-learning baseline: loads the trained TF-IDF pipeline."""
from __future__ import annotations

import logging
from typing import Any

import joblib

from .config import settings

logger = logging.getLogger("mantra_x.ml")

_bundle: dict[str, Any] | None = None
_load_attempted = False


def load_model() -> dict[str, Any] | None:
    """Load the trained pipeline once and keep it in memory."""
    global _bundle, _load_attempted
    if _load_attempted:
        return _bundle
    _load_attempted = True
    try:
        if not settings.model_path.exists():
            logger.warning("Baseline model not found at %s", settings.model_path)
            return None
        _bundle = joblib.load(settings.model_path)
        logger.info("Loaded baseline model: %s", _bundle.get("name", "unknown"))
    except Exception as exc:  # pragma: no cover - defensive
        logger.exception("Failed to load baseline model: %s", exc)
        _bundle = None
    return _bundle


def model_info() -> dict[str, Any]:
    bundle = load_model()
    if not bundle:
        return {"loaded": False, "name": None, "trained_at": None}
    return {
        "loaded": True,
        "name": bundle.get("name"),
        "trained_at": bundle.get("trained_at"),
    }


def predict(text: str) -> dict[str, Any] | None:
    """Return {label, probability, model_name} or None if the model is unavailable."""
    bundle = load_model()
    if not bundle:
        return None
    pipeline = bundle["pipeline"]
    try:
        proba = float(pipeline.predict_proba([text])[0][1])  # class 1 = phishing
    except Exception as exc:  # pragma: no cover - defensive
        logger.exception("Baseline prediction failed: %s", exc)
        return None
    threshold = float(bundle.get("threshold", 0.5))
    return {
        "label": "phishing" if proba >= threshold else "legitimate",
        "probability": round(min(max(proba, 0.0), 1.0), 4),
        "model_name": bundle.get("name", "baseline"),
    }
