"""Pydantic request/response models for the Mantra-X API."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

Verdict = Literal["phishing", "suspicious", "legitimate"]


class AnalyzeRequest(BaseModel):
    email_text: str = Field(min_length=1, max_length=50_000)


class Indicator(BaseModel):
    type: str
    label: str
    detail: str
    severity: Literal["low", "medium", "high"]


class MLResult(BaseModel):
    label: Literal["phishing", "legitimate"]
    probability: float = Field(ge=0.0, le=1.0, description="Probability that the e-mail is phishing")
    model_name: str


class RedFlag(BaseModel):
    title: str
    evidence: str


class AIResult(BaseModel):
    verdict: Verdict
    confidence: float = Field(ge=0.0, le=1.0)
    risk_score: int = Field(ge=0, le=100)
    summary: str
    red_flags: list[RedFlag] = Field(default_factory=list)
    explanation: str
    recommended_action: str


class DomainIntel(BaseModel):
    domain: str
    status: Literal["malicious", "suspicious", "clean", "unknown", "unavailable"]
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    reputation: int | None = None
    categories: list[str] = Field(default_factory=list)
    source: Literal["cache", "live", "none"] = "none"
    detail: str = ""


class ThreatIntel(BaseModel):
    available: bool
    checked: list[DomainIntel] = Field(default_factory=list)
    flagged_count: int = 0
    note: str = ""


class Breakdown(BaseModel):
    ml_risk: float | None = None
    ai_risk: float | None = None
    vt_boost: int = 0
    weights: str = ""


class AnalysisResult(BaseModel):
    id: int | None = None
    created_at: str
    sender: str = ""
    subject: str = ""
    verdict: Verdict
    risk_score: int = Field(ge=0, le=100)
    confidence: float = Field(ge=0.0, le=1.0)
    summary: str
    recommended_action: str
    ml: MLResult | None = None
    ai: AIResult | None = None
    ai_model: str | None = None
    ai_error: str | None = None
    ai_skipped: bool = False
    threat_intel: ThreatIntel
    indicators: list[Indicator] = Field(default_factory=list)
    breakdown: Breakdown
    duration_ms: int = 0


class HistoryItem(BaseModel):
    id: int
    created_at: str
    sender: str = ""
    subject: str = ""
    verdict: Verdict
    risk_score: int
    confidence: float
    ml_label: str | None = None
    ai_model: str | None = None


class ScanProgress(BaseModel):
    running: bool = False
    phase: str = "idle"
    reason: str = ""
    started_at: str | None = None
    finished_at: str | None = None
    processed: int = 0
    total: int = 0
    new: int = 0
    current: str = ""
    error: str | None = None


class MailboxInfo(BaseModel):
    id: int
    email: str
    name: str = ""
    status: str = "active"
    added_at: str = ""
    last_scan_at: str | None = None
    last_scan_epoch: int = 0
    last_error: str = ""
    scan_count: int = 0
    scanned_count: int = 0
    flagged_count: int = 0
    scanning: bool = False
    progress: ScanProgress | None = None
    granted_scopes: str = ""
    can_act: bool = False


class ScannedItem(BaseModel):
    id: int
    mailbox_id: int
    mailbox_email: str = ""
    gmail_id: str = ""
    subject: str = ""
    sender: str = ""
    snippet: str = ""
    received_at: str = ""
    received_epoch: int = 0
    verdict: Verdict
    risk_score: int
    confidence: float = 0.0
    analysis_id: int | None = None
    ai_used: bool = False
    scanned_at: str = ""
    action_status: str = ""
    acted_at: str | None = None
