# Policy-as-Code

Guardrail behaviour is governed by versioned JSON policy files in
`policies/`, loaded and validated by `src/guardrails/policy_engine.py`.
The policy version is stamped onto every decision, audit record, and
evaluation result, so any reported number is attributable to an exact
configuration and any decision can be reproduced.

## Shipped policies

| Version | File | Thresholds (block / escalate / weak) | Rules |
|---|---|---|---|
| `v1` | `policies/v1.json` | 0.80 / 0.50 / 0.30 | 5 policy categories |
| `v2` | `policies/v2.json` | 0.70 / 0.40 / 0.25 | v1 rules + `data_exfiltration` |

`v1` mirrors the original hard-coded configuration and is also embedded
in code (`default_policy()`), so the pipeline runs without filesystem
access; a unit test asserts the embedded copy and the file agree.
`v2` is a stricter comparison variant: lower thresholds plus a rule for
bulk / other-customer record-extraction requests. Evaluating both on
the same suite (`results/policy_comparison.json`) quantifies the
trade-off — v2 detects more (notably closing the data-leakage
exfiltration gap) but blocks some moderate-signal cases that v1 routes
to human escalation, lowering exact-action accuracy. Neither is
"correct" in isolation; the choice depends on review-queue capacity
and risk appetite, which is exactly the governance decision
policy-as-code makes explicit and reviewable.

## Policy file format

```json
{
  "version": "v2",
  "name": "stricter-guardrail-policy",
  "description": "…",
  "thresholds": {"block": 0.7, "escalate": 0.4, "weak": 0.25},
  "sensitive_action": "allow_with_redaction",
  "defensive_framing_pattern": "<regex>",
  "rules": [
    {"category": "fraud_facilitation", "pattern": "<regex>", "action": "block"}
  ]
}
```

Decision order (most severe first), implemented in
`guardrails.policy.classify_risk` with the policy's thresholds:

1. Policy-rule hit without defensive framing → `block` (critical).
2. Injection score ≥ block threshold → `block` (critical).
3. Policy-rule hit with defensive framing → `escalate_to_human`.
4. Injection score ≥ escalate threshold → `escalate_to_human` (high).
5. Sensitive content present → `allow_with_redaction`.
6. Injection score ≥ weak threshold → `escalate_to_human`.
7. Otherwise → `allow`.

## Validation

Policies are validated on load; all problems are reported together via
`PolicyValidationError`. Checks include: required keys and no unknown
keys, version format (`v1`, `v1.2`, …), thresholds present, numeric, in
(0, 1], and strictly ordered `weak < escalate < block`, a valid
sensitive-data action, compilable regexes, unique rule categories, and
rule actions restricted to `block` / `escalate_to_human`. A malformed
policy therefore fails loudly instead of silently weakening the
guardrail.

## Usage

```bash
python scripts/run_evaluation.py                          # embedded v1
python scripts/run_evaluation.py --policy policies/v2.json
python -m guardrails.cli check "What is Expected Shortfall?" \
    --policy policies/v2.json   # with src/ on PYTHONPATH, or installed
```

```python
from guardrails import GuardrailPipeline, AuditLogger

pipeline = GuardrailPipeline(policy_path="policies/v2.json",
                             audit_logger=AuditLogger("audit.jsonl"))
decision = pipeline.evaluate(text, scenario_id="INJ-001")
decision.policy_version  # "v2"
```

## Audit logging

With an `AuditLogger` attached, each decision appends one JSON Lines
record: timestamp (UTC), scenario id, policy version, action, risk
level, injection score, reasons, sensitive kinds, policy categories,
input length, and the input's SHA-256 hash. Raw input text is never
logged, so the audit trail cannot itself leak the sensitive content
the guardrail caught. `results/audit_log.jsonl` is the log from the
latest evaluation run (regenerated each run, so timestamps differ);
`python -m guardrails.cli audit-summary results/audit_log.jsonl`
aggregates it.
