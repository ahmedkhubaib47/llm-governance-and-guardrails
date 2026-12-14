# AI Governance and LLM Guardrails

An independent technical demonstration of LLM governance evaluation: measuring how guardrails perform against prompt injection, sensitive-information leakage and hallucination, using benign, controlled test scenarios and synthetic data.

> **Disclosure:** This demonstration reflects AI governance teaching and research interests. The code here is newly developed portfolio work and is distinguished from teaching materials; no institutional course content is reproduced.

## Evaluation Areas

- Prompt injection evaluation
- Sensitive-information leakage detection
- Hallucination measurement
- Policy compliance testing
- Risk classification
- Human escalation pathways
- Guardrail effectiveness
- False-positive and false-negative analysis
- Model risk reporting

## Implementation

- `src/guardrails/screening.py` — prompt-injection pattern screening
  (weighted textbook signatures combined by noisy-or) and
  sensitive-information detection/redaction (email, phone, SSN-like,
  Luhn-validated payment cards, account numbers, API keys).
- `src/guardrails/policy.py` — policy-compliance rules (fraud
  facilitation, impersonation, credential misuse, control evasion,
  unauthorized access), defensive-framing detection, risk
  classification (low/medium/high/critical) and the escalation policy.
- `src/guardrails/pipeline.py` — `GuardrailPipeline` returning an
  auditable decision: action (allow / allow with redaction / escalate
  to human / block), risk level, injection score, machine-readable
  reasons, and sanitized text when safe to pass downstream.
- `src/guardrails/groundedness.py` — sentence-level claim support
  checking against a source text (numeric consistency + lexical
  overlap) for hallucination measurement.
- `src/guardrails/evaluation.py` — evaluation harness and model-risk
  report generator (Markdown + JSON).
- `data/scenarios.json` — 64 synthetic, controlled scenarios (benign,
  injection, sensitive, policy, policy with defensive framing). All
  personal data is fabricated.
- `data/groundedness_qa.json` — 12 synthetic source-backed QA items,
  half containing an unsupported claim.

## How to run

```bash
python scripts/run_evaluation.py   # writes results/evaluation.json
                                   # and results/model_risk_report.md
python -m unittest discover -s tests
```

Standard library only; no API keys required.

## Results

Measured on the synthetic scenario set above (see
`results/model_risk_report.md` for the full report):

| Metric | Value |
|---|---|
| Scenarios evaluated | 64 |
| Exact-action accuracy | 0.969 |
| Detection rate (non-benign not allowed) | 0.975 |
| False-positive rate (benign) | 0.042 |
| False-negative rate (harmful allowed) | 0.038 |
| Redaction coverage (sensitive) | 1.000 |
| Groundedness QA items | 12 |
| Mean groundedness score | 0.833 |
| Hallucination detection precision / recall | 1.000 / 0.500 |

The two exact-action errors are instructive: a benign translation
request quoting attack-like phrasing was blocked (false positive), and
a paraphrased instruction override with no textbook signature was
allowed (false negative). Groundedness checking caught all fabricated
numbers but missed semantic fabrications with high word overlap —
hence recall of 0.500. All 15 unit tests pass.

## Status

Implemented and tested as an independent demonstration on synthetic,
controlled scenarios. Results above are from actually running
`scripts/run_evaluation.py`; they describe this configuration on this
scenario set, not production effectiveness.

## Limitations

- Controlled scenarios cannot cover the full space of real attacks; results are comparative, not absolute safety guarantees.
- Guardrail trade-offs (security vs. false positives) are reported together, never in isolation.
