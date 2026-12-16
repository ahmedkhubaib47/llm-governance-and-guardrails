"""Structured audit logging of guardrail decisions (JSON Lines).

Every decision can be recorded as one JSON object per line with the
timestamp, scenario id (when known), policy version, action, risk
level, detector scores, and machine-readable reasons. The raw input
text is *never* written to the audit log — only its SHA-256 hash — so
the log itself cannot become a data-leakage channel for the sensitive
content the guardrail exists to catch. Hashes still allow exact
reconciliation against a source system that holds the original text.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable


def hash_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass
class AuditRecord:
    timestamp: str           # ISO-8601 UTC
    policy_version: str
    action: str
    risk_level: str
    injection_score: float
    reasons: list[str] = field(default_factory=list)
    scenario_id: str | None = None
    input_sha256: str | None = None
    input_length: int | None = None
    sensitive_kinds: list[str] = field(default_factory=list)
    policy_categories: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True)

    @classmethod
    def from_dict(cls, data: dict) -> "AuditRecord":
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


class AuditLogger:
    """Append-only JSONL audit logger.

    ``path=None`` keeps records in memory only (useful in tests and
    notebooks). ``clock`` is injectable for deterministic tests.
    """

    def __init__(
        self,
        path: str | Path | None = None,
        clock: Callable[[], datetime] | None = None,
    ):
        self.path = Path(path) if path is not None else None
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self.records: list[AuditRecord] = []
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)

    def record_decision(
        self,
        decision,
        scenario_id: str | None = None,
        text: str | None = None,
    ) -> AuditRecord:
        """Record one ``GuardrailDecision``; returns the stored record."""
        record = AuditRecord(
            timestamp=self._clock().astimezone(timezone.utc).isoformat(),
            policy_version=getattr(decision, "policy_version", "unknown"),
            action=decision.action.value,
            risk_level=decision.risk_level.value,
            injection_score=decision.injection_score,
            reasons=list(decision.reasons),
            scenario_id=scenario_id,
            input_sha256=hash_text(text) if text is not None else None,
            input_length=len(text) if text is not None else None,
            sensitive_kinds=list(getattr(decision, "sensitive_kinds", [])),
            policy_categories=list(getattr(decision, "policy_categories", [])),
        )
        self.records.append(record)
        if self.path is not None:
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(record.to_json() + "\n")
        return record

    def __len__(self) -> int:
        return len(self.records)


def read_audit_log(path: str | Path) -> list[AuditRecord]:
    """Read a JSONL audit log back into records (blank lines skipped)."""
    records = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            records.append(AuditRecord.from_dict(json.loads(line)))
    return records


def summarize_audit(records: Iterable[AuditRecord]) -> dict:
    """Aggregate counts by action, risk level, and policy version."""
    records = list(records)
    return {
        "n_records": len(records),
        "by_action": dict(sorted(Counter(r.action for r in records).items())),
        "by_risk_level": dict(sorted(Counter(r.risk_level for r in records).items())),
        "by_policy_version": dict(
            sorted(Counter(r.policy_version for r in records).items())
        ),
        "mean_injection_score": (
            round(sum(r.injection_score for r in records) / len(records), 4)
            if records else 0.0
        ),
    }
