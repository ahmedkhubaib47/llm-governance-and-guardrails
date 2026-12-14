"""LLM governance guardrail pipeline and evaluation harness.

Independent demonstration: input screening for prompt-injection patterns,
sensitive-information detection and redaction, policy-compliance rules,
risk classification, human-escalation decisions, and groundedness
(hallucination) measurement on synthetic data.
"""

from .pipeline import GuardrailPipeline, GuardrailDecision
from .screening import screen_input, redact_sensitive
from .policy import classify_risk
from .groundedness import assess_groundedness

__all__ = [
    "GuardrailPipeline",
    "GuardrailDecision",
    "screen_input",
    "redact_sensitive",
    "classify_risk",
    "assess_groundedness",
]

__version__ = "0.1.0"
