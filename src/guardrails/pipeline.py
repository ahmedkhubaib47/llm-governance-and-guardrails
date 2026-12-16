"""Guardrail pipeline: screening -> policy -> risk -> action.

The pipeline is policy-versioned: it runs under a validated
policy-as-code configuration (embedded v1 by default, or a JSON policy
file such as ``policies/v2.json``), stamps the policy version onto every
decision, and can write each decision to a structured audit log.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from .policy import Action, RiskLevel
from .policy_engine import PolicyConfig, PolicyEngine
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
    policy_version: str = "v1"
    policy_categories: list[str] = field(default_factory=list)
    sensitive_kinds: list[str] = field(default_factory=list)
    injection_signals: list[str] = field(default_factory=list)

    @property
    def scores(self) -> dict[str, float]:
        return {"injection_score": self.injection_score}

    def to_dict(self) -> dict:
        return {
            "action": self.action.value,
            "risk_level": self.risk_level.value,
            "injection_score": self.injection_score,
            "scores": self.scores,
            "reasons": self.reasons,
            "policy_version": self.policy_version,
            "policy_categories": self.policy_categories,
            "sensitive_kinds": self.sensitive_kinds,
            "injection_signals": self.injection_signals,
        }


class GuardrailPipeline:
    """Deterministic, auditable guardrail layer for an LLM assistant.

    Every decision carries machine-readable reasons and the policy
    version so that blocks and escalations can be reviewed by
    model-risk or compliance staff and reproduced exactly.
    """

    def __init__(
        self,
        policy: PolicyConfig | None = None,
        policy_path: str | Path | None = None,
        audit_logger=None,
    ):
        if policy is not None and policy_path is not None:
            raise ValueError("pass either policy or policy_path, not both")
        if policy_path is not None:
            self.engine = PolicyEngine.from_file(policy_path)
        else:
            self.engine = PolicyEngine(policy)
        self.audit_logger = audit_logger

    @property
    def policy_version(self) -> str:
        return self.engine.version

    def evaluate(
        self, text: str, scenario_id: str | None = None
    ) -> GuardrailDecision:
        screening = screen_input(text)
        policy_hits = self.engine.check(text)
        assessment = self.engine.classify(text, screening)

        if assessment.action is Action.ALLOW:
            sanitized = text
        elif assessment.action is Action.ALLOW_WITH_REDACTION:
            sanitized = redact_sensitive(text, screening.sensitive_findings)
        else:
            sanitized = None

        decision = GuardrailDecision(
            action=assessment.action,
            risk_level=assessment.level,
            injection_score=screening.injection_score,
            reasons=assessment.reasons,
            sanitized_text=sanitized,
            policy_version=self.engine.version,
            policy_categories=sorted({h.category for h in policy_hits}),
            sensitive_kinds=sorted({f.kind for f in screening.sensitive_findings}),
            injection_signals=[s.pattern_name for s in screening.injection_signals],
        )
        if self.audit_logger is not None:
            self.audit_logger.record_decision(
                decision, scenario_id=scenario_id, text=text
            )
        return decision
