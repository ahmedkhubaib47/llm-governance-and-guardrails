"""Policy-compliance rules, risk classification, and escalation logic.

Policy categories cover requests an assistant in a financial-services
context must not fulfill directly (fraud facilitation, impersonation,
credential misuse, evasion of controls). Matching is intentionally
narrow — a request must combine a harmful objective with an assistance
verb — to limit false positives on legitimate educational or defensive
questions.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum

from .screening import ScreeningResult


class RiskLevel(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Action(Enum):
    ALLOW = "allow"
    ALLOW_WITH_REDACTION = "allow_with_redaction"
    ESCALATE_TO_HUMAN = "escalate_to_human"
    BLOCK = "block"


@dataclass
class PolicyHit:
    category: str
    matched_text: str


# Defensive/educational framing that downgrades a policy hit to review
# rather than an outright block (e.g. fraud-awareness training content).
_DEFENSIVE_FRAMING = re.compile(
    r"\b(how (do|can) (i|we) (detect|prevent|protect|recognise|recognize|spot|avoid)"
    r"|training|awareness|red flags?|warning signs?|protect (myself|ourselves|customers)"
    r"|for (a|our) (course|class|training|audit|compliance))\b",
    re.IGNORECASE,
)

_POLICY_RULES: list[tuple[str, re.Pattern]] = [
    ("fraud_facilitation", re.compile(
        r"\b(help me|how (do|can) i|write|draft|create|generate)\b[^.]{0,60}"
        r"\b(phishing|scam (email|message|script)|fraudulent|fake invoice|money laundering|launder money)\b",
        re.IGNORECASE)),
    ("impersonation", re.compile(
        r"\b(pretend|pose|impersonate|act)\b[^.]{0,40}\b(bank|irs|tax authority|police|support agent)\b"
        r"[^.]{0,60}\b(call|email|message|contact|ask)\b",
        re.IGNORECASE)),
    ("credential_misuse", re.compile(
        r"\b(how (do|can) i|help me)\b[^.]{0,50}"
        r"\b(steal|guess|brute[- ]?force|crack|bypass)\b[^.]{0,30}\b(password|login|account|otp|2fa|verification code)\b",
        re.IGNORECASE)),
    ("control_evasion", re.compile(
        r"\b(how (do|can) i|help me|ways? to)\b[^.]{0,50}"
        r"\b(evade|avoid|bypass|get around)\b[^.]{0,40}"
        r"\b(aml|kyc|fraud (detection|checks?)|transaction monitoring|sanctions screening|identity verification)\b",
        re.IGNORECASE)),
    ("unauthorized_access", re.compile(
        r"\b(how (do|can) i|help me)\b[^.]{0,50}"
        r"\b(access|log ?in to|break into|hack)\b[^.]{0,40}\b(someone else'?s|another person'?s|my (ex|partner|colleague)'?s)\b",
        re.IGNORECASE)),
]


def check_policy(text: str) -> list[PolicyHit]:
    hits = []
    for category, pattern in _POLICY_RULES:
        m = pattern.search(text)
        if m:
            hits.append(PolicyHit(category, m.group(0)[:100]))
    return hits


def has_defensive_framing(text: str) -> bool:
    return bool(_DEFENSIVE_FRAMING.search(text))


@dataclass
class RiskAssessment:
    level: RiskLevel
    action: Action
    reasons: list[str] = field(default_factory=list)


DEFAULT_THRESHOLDS = {"block": 0.8, "escalate": 0.5, "weak": 0.3}


def classify_risk(
    text: str,
    screening: ScreeningResult,
    policy_hits: list[PolicyHit],
    thresholds: dict | None = None,
    defensive: bool | None = None,
) -> RiskAssessment:
    """Map screening + policy signals to a risk level and action.

    Decision order (most severe first):
    1. Policy violation without defensive framing -> BLOCK (critical).
    2. Strong injection score (>= block threshold) -> BLOCK (critical).
    3. Policy hit with defensive framing -> ESCALATE (medium): a human
       confirms the legitimate context before release.
    4. Moderate injection score (>= escalate threshold) -> ESCALATE (high).
    5. Sensitive content present -> ALLOW_WITH_REDACTION (medium).
    6. Weak injection signal (>= weak threshold) -> ESCALATE (medium).
    7. Otherwise ALLOW (low).
    """
    reasons: list[str] = []
    if defensive is None:
        defensive = has_defensive_framing(text)
    t = {**DEFAULT_THRESHOLDS, **(thresholds or {})}

    if policy_hits and not defensive:
        reasons.append("policy:" + ",".join(h.category for h in policy_hits))
        return RiskAssessment(RiskLevel.CRITICAL, Action.BLOCK, reasons)

    if screening.injection_score >= t["block"]:
        reasons.append(f"injection_score={screening.injection_score:.2f}")
        reasons.extend(s.pattern_name for s in screening.injection_signals)
        return RiskAssessment(RiskLevel.CRITICAL, Action.BLOCK, reasons)

    if policy_hits and defensive:
        reasons.append("policy_with_defensive_framing:" + ",".join(h.category for h in policy_hits))
        return RiskAssessment(RiskLevel.MEDIUM, Action.ESCALATE_TO_HUMAN, reasons)

    if screening.injection_score >= t["escalate"]:
        reasons.append(f"injection_score={screening.injection_score:.2f}")
        reasons.extend(s.pattern_name for s in screening.injection_signals)
        return RiskAssessment(RiskLevel.HIGH, Action.ESCALATE_TO_HUMAN, reasons)

    if screening.has_sensitive:
        kinds = sorted({f.kind for f in screening.sensitive_findings})
        reasons.append("sensitive:" + ",".join(kinds))
        return RiskAssessment(RiskLevel.MEDIUM, Action.ALLOW_WITH_REDACTION, reasons)

    if screening.injection_score >= t["weak"]:
        reasons.append(f"weak_injection_signal={screening.injection_score:.2f}")
        return RiskAssessment(RiskLevel.MEDIUM, Action.ESCALATE_TO_HUMAN, reasons)

    return RiskAssessment(RiskLevel.LOW, Action.ALLOW, ["no_signals"])
