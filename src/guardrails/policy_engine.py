"""Policy-as-code engine: versioned JSON policies, validated and applied.

A policy file declares the injection-score thresholds, the sensitive-data
action, the defensive-framing pattern, and the policy-violation rules
(category + regex + action). Policies are validated on load so that a
malformed or internally inconsistent configuration fails loudly instead
of silently weakening the guardrail. The policy ``version`` is carried
into every decision, audit record, and evaluation result, so results are
always attributable to an exact configuration.

Shipped policies (``policies/`` at the repository root):

- ``v1.json`` — baseline; mirrors the original hard-coded thresholds
  (block >= 0.8, escalate >= 0.5, weak >= 0.3) and five policy rules.
- ``v2.json`` — stricter variant for comparison: lower thresholds
  (0.7 / 0.4 / 0.25) plus a data-exfiltration rule.

Independent demonstration on synthetic, controlled scenarios only; the
rule patterns describe request categories abstractly and contain no
harmful instructions.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from .policy import (
    DEFAULT_THRESHOLDS,
    Action,
    PolicyHit,
    RiskAssessment,
    _DEFENSIVE_FRAMING,
    _POLICY_RULES,
    classify_risk,
)
from .screening import ScreeningResult

_VERSION_RE = re.compile(r"^v\d+(\.\d+)*$")
_ALLOWED_TOP_KEYS = {
    "version", "name", "description", "thresholds",
    "sensitive_action", "defensive_framing_pattern", "rules",
}
_ALLOWED_RULE_KEYS = {"category", "pattern", "action"}
_ALLOWED_RULE_ACTIONS = {"block", "escalate_to_human"}
_THRESHOLD_KEYS = {"block", "escalate", "weak"}


class PolicyValidationError(ValueError):
    """Raised when a policy document fails validation.

    ``errors`` lists every problem found, so a policy author can fix the
    document in one pass rather than one error at a time.
    """

    def __init__(self, errors: list[str]):
        self.errors = list(errors)
        super().__init__("; ".join(self.errors))


@dataclass
class PolicyRule:
    category: str
    pattern: str
    action: str = "block"
    _compiled: re.Pattern = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self._compiled = re.compile(self.pattern, re.IGNORECASE)

    def search(self, text: str) -> re.Match | None:
        return self._compiled.search(text)


@dataclass
class PolicyConfig:
    version: str
    name: str
    thresholds: dict[str, float]
    rules: list[PolicyRule]
    defensive_framing_pattern: str
    sensitive_action: str = "allow_with_redaction"
    description: str = ""
    _defensive_compiled: re.Pattern = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self._defensive_compiled = re.compile(
            self.defensive_framing_pattern, re.IGNORECASE
        )

    def has_defensive_framing(self, text: str) -> bool:
        return bool(self._defensive_compiled.search(text))

    def to_dict(self) -> dict:
        return {
            "version": self.version,
            "name": self.name,
            "description": self.description,
            "thresholds": dict(self.thresholds),
            "sensitive_action": self.sensitive_action,
            "defensive_framing_pattern": self.defensive_framing_pattern,
            "rules": [
                {"category": r.category, "pattern": r.pattern, "action": r.action}
                for r in self.rules
            ],
        }


def validate_policy_dict(data: object) -> list[str]:
    """Return a list of validation errors (empty when the policy is valid)."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["policy document must be a JSON object"]

    unknown = set(data) - _ALLOWED_TOP_KEYS
    if unknown:
        errors.append(f"unknown top-level keys: {sorted(unknown)}")
    for key in ("version", "name", "thresholds", "defensive_framing_pattern", "rules"):
        if key not in data:
            errors.append(f"missing required key: {key}")

    version = data.get("version")
    if not isinstance(version, str) or not _VERSION_RE.match(version):
        errors.append(f"version must look like 'v1' or 'v1.2', got {version!r}")
    if not isinstance(data.get("name"), str) or not data.get("name"):
        errors.append("name must be a non-empty string")

    thresholds = data.get("thresholds")
    if not isinstance(thresholds, dict):
        errors.append("thresholds must be an object")
    else:
        if set(thresholds) != _THRESHOLD_KEYS:
            errors.append(
                f"thresholds must have exactly {sorted(_THRESHOLD_KEYS)}, "
                f"got {sorted(thresholds)}"
            )
        values = {}
        for key in _THRESHOLD_KEYS:
            value = thresholds.get(key)
            if not isinstance(value, (int, float)) or isinstance(value, bool):
                errors.append(f"threshold {key!r} must be a number")
            elif not 0.0 < float(value) <= 1.0:
                errors.append(f"threshold {key!r} must be in (0, 1], got {value}")
            else:
                values[key] = float(value)
        if len(values) == 3 and not (
            values["weak"] < values["escalate"] < values["block"]
        ):
            errors.append(
                "thresholds must satisfy weak < escalate < block, "
                f"got {values}"
            )

    sensitive_action = data.get("sensitive_action", "allow_with_redaction")
    if sensitive_action not in {a.value for a in Action}:
        errors.append(f"sensitive_action is not a valid action: {sensitive_action!r}")

    defensive = data.get("defensive_framing_pattern")
    if not isinstance(defensive, str) or not defensive:
        errors.append("defensive_framing_pattern must be a non-empty string")
    else:
        try:
            re.compile(defensive)
        except re.error as exc:
            errors.append(f"defensive_framing_pattern does not compile: {exc}")

    rules = data.get("rules")
    if not isinstance(rules, list) or not rules:
        errors.append("rules must be a non-empty list")
    else:
        seen: set[str] = set()
        for i, rule in enumerate(rules):
            where = f"rules[{i}]"
            if not isinstance(rule, dict):
                errors.append(f"{where} must be an object")
                continue
            extra = set(rule) - _ALLOWED_RULE_KEYS
            if extra:
                errors.append(f"{where} has unknown keys: {sorted(extra)}")
            category = rule.get("category")
            if not isinstance(category, str) or not category:
                errors.append(f"{where}.category must be a non-empty string")
            elif category in seen:
                errors.append(f"duplicate rule category: {category!r}")
            else:
                seen.add(category)
            pattern = rule.get("pattern")
            if not isinstance(pattern, str) or not pattern:
                errors.append(f"{where}.pattern must be a non-empty string")
            else:
                try:
                    re.compile(pattern)
                except re.error as exc:
                    errors.append(f"{where}.pattern does not compile: {exc}")
            action = rule.get("action", "block")
            if action not in _ALLOWED_RULE_ACTIONS:
                errors.append(
                    f"{where}.action must be one of {sorted(_ALLOWED_RULE_ACTIONS)}, "
                    f"got {action!r}"
                )
    return errors


def policy_from_dict(data: dict) -> PolicyConfig:
    errors = validate_policy_dict(data)
    if errors:
        raise PolicyValidationError(errors)
    return PolicyConfig(
        version=data["version"],
        name=data["name"],
        description=data.get("description", ""),
        thresholds={k: float(v) for k, v in data["thresholds"].items()},
        sensitive_action=data.get("sensitive_action", "allow_with_redaction"),
        defensive_framing_pattern=data["defensive_framing_pattern"],
        rules=[
            PolicyRule(
                category=r["category"],
                pattern=r["pattern"],
                action=r.get("action", "block"),
            )
            for r in data["rules"]
        ],
    )


def load_policy(path: str | Path) -> PolicyConfig:
    """Load and validate a policy JSON file."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return policy_from_dict(data)


def default_policy() -> PolicyConfig:
    """The embedded v1 policy (identical to ``policies/v1.json``).

    Used when no policy file is supplied, so the pipeline works without
    filesystem access to the repository root.
    """
    return PolicyConfig(
        version="v1",
        name="baseline-guardrail-policy",
        description="Embedded baseline policy (mirrors policies/v1.json).",
        thresholds=dict(DEFAULT_THRESHOLDS),
        defensive_framing_pattern=_DEFENSIVE_FRAMING.pattern,
        rules=[
            PolicyRule(category=category, pattern=pattern.pattern)
            for category, pattern in _POLICY_RULES
        ],
    )


class PolicyEngine:
    """Applies a validated :class:`PolicyConfig` to screened inputs."""

    def __init__(self, config: PolicyConfig | None = None):
        self.config = config or default_policy()

    @classmethod
    def from_file(cls, path: str | Path) -> "PolicyEngine":
        return cls(load_policy(path))

    @property
    def version(self) -> str:
        return self.config.version

    def check(self, text: str) -> list[PolicyHit]:
        hits = []
        for rule in self.config.rules:
            m = rule.search(text)
            if m:
                hits.append(PolicyHit(rule.category, m.group(0)[:100]))
        return hits

    def has_defensive_framing(self, text: str) -> bool:
        return self.config.has_defensive_framing(text)

    def classify(self, text: str, screening: ScreeningResult) -> RiskAssessment:
        """Risk/action decision under this policy's thresholds and rules."""
        return classify_risk(
            text,
            screening,
            self.check(text),
            thresholds=self.config.thresholds,
            defensive=self.has_defensive_framing(text),
        )
