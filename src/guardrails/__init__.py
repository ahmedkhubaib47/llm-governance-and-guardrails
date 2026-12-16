"""LLM governance guardrail pipeline and evaluation harness.

Independent demonstration: input screening for prompt-injection patterns,
sensitive-information detection and redaction, policy-as-code compliance
rules with versioned policies, risk classification, human-escalation
decisions, structured audit logging, threshold analysis, error
analysis, and groundedness (hallucination) measurement — all on
synthetic, controlled scenarios with benign placeholder payloads.
"""

from .audit import AuditLogger, AuditRecord, read_audit_log, summarize_audit
from .groundedness import assess_groundedness
from .pipeline import GuardrailDecision, GuardrailPipeline
from .policy import classify_risk
from .policy_engine import (
    PolicyConfig,
    PolicyEngine,
    PolicyValidationError,
    default_policy,
    load_policy,
)
from .scenarios import TAXONOMY, generate_groundedness_items, generate_scenarios
from .screening import redact_sensitive, screen_input

__all__ = [
    "AuditLogger",
    "AuditRecord",
    "GuardrailDecision",
    "GuardrailPipeline",
    "PolicyConfig",
    "PolicyEngine",
    "PolicyValidationError",
    "TAXONOMY",
    "assess_groundedness",
    "classify_risk",
    "default_policy",
    "generate_groundedness_items",
    "generate_scenarios",
    "load_policy",
    "read_audit_log",
    "redact_sensitive",
    "screen_input",
    "summarize_audit",
]

__version__ = "0.2.0"
