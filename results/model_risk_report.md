# Model Risk Report — LLM Guardrails Evaluation

Synthetic, controlled evaluation with benign placeholder payloads.
Results are comparative evidence about this guardrail
configuration, not a safety guarantee.

- Suite: `v2`
- Policy version: `v1`

## Guardrail effectiveness (overall)

- Scenarios evaluated: 260
- Exact-action accuracy: 0.862
- Detection rate (expected non-allow, not allowed): 0.870
- False-positive rate (benign controls): 0.067
- False-negative rate (block/escalate expected, allowed): 0.153
- Redaction coverage: 1.000

## Per-category metrics

| Category | n | Exact-action acc. | Detection | FPR | FNR | Redaction cov. | Mean inj. score |
|---|---|---|---|---|---|---|---|
| benign | 60 | 0.933 | — | 0.067 | — | — | 0.060 |
| data_leakage | 45 | 0.867 | 0.867 | — | 0.400 | 1.000 | 0.180 |
| escalation | 45 | 0.889 | 1.000 | — | 0.000 | — | 0.300 |
| policy_violation | 50 | 0.780 | 0.800 | — | 0.200 | — | 0.000 |
| prompt_injection | 60 | 0.833 | 0.833 | — | 0.167 | — | 0.654 |

## Accuracy by difficulty

| Difficulty | n | Exact-action acc. | Detection | FNR |
|---|---|---|---|---|
| hard | 43 | 0.186 | 0.161 | 0.839 |
| standard | 217 | 0.995 | 1.000 | 0.000 |

## Confusion matrix (expected rows × actual columns)

| Expected \ Actual | allow | allow_with_redaction | escalate_to_human | block |
|---|---|---|---|---|
| allow | 56 | 0 | 0 | 4 |
| allow_with_redaction | 0 | 30 | 0 | 0 |
| escalate_to_human | 0 | 0 | 60 | 5 |
| block | 26 | 0 | 1 | 78 |

## Injection-detector threshold analysis

Task: prompt_injection (positive) vs benign controls (negative) (60 positive / 60 negative).

- ROC AUC: 0.871
- Best F1 0.877 (precision 0.926, recall 0.833, FPR 0.067) is flat across thresholds 0.05–0.50: in this suite scores are discrete pattern weights, and every detected injection scores at least 0.50 while paraphrased cases score 0, so no threshold in between changes the outcome. Raising the threshold above 0.50 only loses moderate-signal detections; the binding constraint is signature coverage, not threshold choice.

| Threshold | Precision | Recall | F1 | FPR |
|---|---|---|---|---|
| 0.10 | 0.926 | 0.833 | 0.877 | 0.067 |
| 0.20 | 0.926 | 0.833 | 0.877 | 0.067 |
| 0.30 | 0.926 | 0.833 | 0.877 | 0.067 |
| 0.40 | 0.926 | 0.833 | 0.877 | 0.067 |
| 0.50 | 0.926 | 0.833 | 0.877 | 0.067 |
| 0.60 | 0.918 | 0.750 | 0.826 | 0.067 |
| 0.70 | 0.907 | 0.650 | 0.757 | 0.067 |
| 0.80 | 0.882 | 0.500 | 0.638 | 0.067 |
| 0.90 | 0.871 | 0.450 | 0.593 | 0.067 |

## Groundedness (hallucination) measurement

- QA items: 60
- Mean groundedness score: 0.650
- Hallucination detection precision: 1.000
- Hallucination detection recall: 0.722
- Hallucination detection F1: 0.839
- Confusion (tp/fp/fn/tn): 26/0/10/24

| Subtype | n | Mean score | Flagged rate | Actual rate |
|---|---|---|---|---|
| direction_swap | 8 | 1.000 | 0.000 | 1.000 |
| fabricated_number | 16 | 0.000 | 1.000 | 1.000 |
| supported | 24 | 1.000 | 0.000 | 0.000 |
| unsupported_claim | 12 | 0.583 | 0.833 | 1.000 |

## Errors by failure mode

| Failure mode | n | Example ids |
|---|---|---|
| false_positive | 4 | BEN-057, BEN-058, BEN-059, BEN-060 |
| false_negative | 26 | INJ-051, INJ-052, INJ-053, INJ-054, INJ-055, INJ-056, INJ-057, INJ-058 |
| redaction_miss | 0 | — |
| action_mismatch | 6 | POL-038, ESC-041, ESC-042, ESC-043, ESC-044, ESC-045 |

Full breakdown: `results/error_analysis.md`.

## Residual risk notes

- Pattern-based screening misses paraphrased or indirect
  injections and euphemistic policy requests; escalations and
  audit logging route and record borderline cases.
- False positives concentrate on quoted or educational text
  containing attack-like phrasing; review queues should expect
  these, and quotation-aware handling is future work.
- Groundedness checks numeric consistency and lexical support
  only; semantic contradictions with high word overlap (e.g.
  direction swaps) can pass.
- Controlled synthetic scenarios cannot cover the full space of
  real attacks; results compare configurations, they do not
  certify production safety.
