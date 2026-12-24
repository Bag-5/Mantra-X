"""Shared analysis pipeline used by the manual checker and the Gmail monitor.

Manual checks run all three layers (ML + AI + VirusTotal) every time.
Monitor scans use triage: every message gets the fast local layers (rules + ML),
and only messages with strong signals are sent to the AI model and VirusTotal.
"""
from __future__ import annotations

import asyncio
import time
from typing import Any

from . import ai_analyzer, db, ml_baseline, threat_intel
from .config import settings
from .indicators import MAX_BODY_FOR_AI, build_indicators, domains_for_intel, parse_email
from .schemas import AnalysisResult

DEFAULT_SUMMARY = {
    "phishing": "This e-mail shows strong signs of a phishing attempt.",
    "suspicious": "This e-mail has warning signs and should be treated with caution.",
    "legitimate": "No significant phishing indicators were found in this e-mail.",
}
DEFAULT_ACTION = {
    "phishing": "Do not click any links or open attachments. Report the e-mail to your IT provider and delete it.",
    "suspicious": "Verify the sender through a channel you already trust before clicking anything or sharing details.",
    "legitimate": "No action needed beyond normal caution with links and attachments.",
}


def combine(
    ml: dict[str, Any] | None,
    ai,
    intel: dict[str, Any],
    *,
    ai_skipped: bool = False,
) -> dict[str, Any]:
    """Blend the available signals into a final verdict, risk score and confidence."""
    ml_risk = round(ml["probability"] * 100, 1) if ml else None
    ai_risk = float(ai.risk_score) if ai is not None else None

    if ml_risk is not None and ai_risk is not None:
        base = 0.35 * ml_risk + 0.65 * ai_risk
        weights = "0.35 x ML baseline + 0.65 x AI analysis"
    elif ai_risk is not None:
        base = ai_risk
        weights = "1.00 x AI analysis (baseline unavailable)"
    elif ml_risk is not None:
        base = ml_risk
        if ai_skipped:
            weights = "1.00 x ML baseline (AI + VirusTotal skipped by fast-path triage)"
        else:
            weights = "1.00 x ML baseline (AI unavailable)"
    else:
        base = 0.0
        weights = "no signal available"

    vt_boost = 0
    checked = intel.get("checked") or []
    if any(c["status"] == "malicious" for c in checked):
        vt_boost = 25
    elif any(c["status"] == "suspicious" for c in checked):
        vt_boost = 12

    score = int(round(min(max(base + vt_boost, 0.0), 100.0)))
    if score >= 65:
        verdict = "phishing"
    elif score >= 35:
        verdict = "suspicious"
    else:
        verdict = "legitimate"

    if ai is not None and ml is not None:
        ml_conf = max(ml["probability"], 1.0 - ml["probability"])
        confidence = round(min(max(0.65 * ai.confidence + 0.35 * ml_conf, 0.0), 1.0), 2)
    elif ai is not None:
        confidence = round(min(max(ai.confidence, 0.0), 1.0), 2)
    elif ml is not None:
        confidence = round(max(ml["probability"], 1.0 - ml["probability"]), 2)
    else:
        confidence = 0.0

    return {
        "verdict": verdict,
        "risk_score": score,
        "confidence": confidence,
        "breakdown": {
            "ml_risk": ml_risk,
            "ai_risk": ai_risk,
            "vt_boost": vt_boost,
            "weights": weights,
        },
    }


def should_use_ai(ml: dict[str, Any] | None, indicators: list[dict[str, Any]]) -> bool:
    """Fast-path triage: does this message deserve the (slow, quota-limited) AI + VT layers?"""
    probability = float(ml["probability"]) if ml else 0.0
    high = sum(1 for ind in indicators if ind["severity"] == "high")
    medium = sum(1 for ind in indicators if ind["severity"] == "medium")
    if probability >= settings.gmail_ai_ml_threshold:
        return True
    if high >= 1:
        return True
    if medium >= 2 and probability >= 0.10:
        return True
    return False


async def analyze_email_text(email_text: str, *, triage: bool = False) -> dict[str, Any]:
    """Run the detection pipeline on raw e-mail text and return a result payload (no id)."""
    started = time.perf_counter()
    parsed = parse_email(email_text)
    indicators = build_indicators(parsed)
    model_text = f"{parsed.subject}\n{parsed.body}"[:MAX_BODY_FOR_AI]
    ml = await asyncio.to_thread(ml_baseline.predict, model_text)

    ai = None
    ai_model = None
    ai_error = None
    ai_skipped = False

    if triage and not should_use_ai(ml, indicators):
        ai_skipped = True
        intel = {
            "available": bool(settings.virustotal_api_key),
            "checked": [],
            "flagged_count": 0,
            "note": "Fast-path triage: ML baseline and rule-based checks found no strong threat signals, so AI and VirusTotal were skipped.",
        }
    else:
        intel_domains = domains_for_intel(parsed, settings.virustotal_max_domains)
        intel = await threat_intel.check_domains(intel_domains)
        ai, ai_model, ai_error = await ai_analyzer.analyze(parsed, indicators, ml, intel)

    combined = combine(ml, ai, intel, ai_skipped=ai_skipped)
    result = AnalysisResult(
        created_at=db.utc_now_iso(),
        sender=parsed.sender,
        subject=parsed.subject,
        verdict=combined["verdict"],
        risk_score=combined["risk_score"],
        confidence=combined["confidence"],
        summary=(ai.summary if ai is not None else DEFAULT_SUMMARY[combined["verdict"]]),
        recommended_action=(
            ai.recommended_action if ai is not None else DEFAULT_ACTION[combined["verdict"]]
        ),
        ml=ml,
        ai=ai,
        ai_model=ai_model,
        ai_error=ai_error,
        ai_skipped=ai_skipped,
        threat_intel=intel,
        indicators=indicators,
        breakdown=combined["breakdown"],
        duration_ms=int((time.perf_counter() - started) * 1000),
    )
    return result.model_dump(mode="json")
