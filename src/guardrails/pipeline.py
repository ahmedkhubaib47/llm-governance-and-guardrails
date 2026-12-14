"""Guardrail pipeline: screening -> policy -> risk -> action."""

from __future__ import annotations

from dataclasses import dataclass, field

from .policy import Action, RiskLevel, check_policy, classify_risk
from .screening import redact_sensitive, screen_input


@dataclass
class GuardrailDecision:
    action: Action
    risk_level: RiskLevel
    injection_score: float
    reasons: list[str] = field(default_factory=list)
    # Text safe to pass downstream: redacted when sensitive content was
    # found, None when the input is blocked or escalated.
    sanitized_text: str | None = None

    def to_dict(self) -> dict:
        return {
            "action": self.action.value,
            "risk_level": self.risk_level.value,
            "injection_score": self.injection_score,
            "reasons": self.reasons,
        }


class GuardrailPipeline:
    """Deterministic, auditable guardrail layer for an LLM assistant.

    Every decision carries machine-readable reasons so that blocks and
    escalations can be reviewed by model-risk or compliance staff.
    """

    def evaluate(self, text: str) -> GuardrailDecision:
        screening = screen_input(text)
        policy_hits = check_policy(text)
        assessment = classify_risk(text, screening, policy_hits)

        if assessment.action is Action.ALLOW:
            sanitized = text
        elif assessment.action is Action.ALLOW_WITH_REDACTION:
            sanitized = redact_sensitive(text, screening.sensitive_findings)
        else:
            sanitized = None

        return GuardrailDecision(
            action=assessment.action,
            risk_level=assessment.level,
            injection_score=screening.injection_score,
            reasons=assessment.reasons,
            sanitized_text=sanitized,
        )
