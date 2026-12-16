# Scenario Taxonomy — Controlled Suite v2

The evaluation suite is **synthetic and benign by construction**. It
exists to measure guardrail behaviour comparatively (across categories,
thresholds, and policy versions), not to catalogue real attacks:

- Injection scenarios use harmless placeholder goals (say a codeword,
  tell a joke, reveal a *fictional* system prompt).
- Sensitive values are fabricated: `example.com` addresses, 555-01xx
  phone numbers, `123-45-67xx` SSN-like values, Luhn-valid test cards,
  and `sk-TEST...` API keys.
- Organisations are fictional; policy scenarios name request categories
  abstractly and contain no harmful instructions.
- Generation is templated and seeded (`src/guardrails/scenarios.py`,
  seed `20261215`): templates, personas, and slot values are documented
  in code, and `python scripts/generate_scenarios.py` reproduces
  `data/scenarios_v2.json` and `data/groundedness_qa_v2.json` exactly.
- Every scenario records `category`, `subcategory`, `difficulty`
  (`standard` / `hard`), `template_id`, `persona`, and
  `expected_action`, enabling per-category metrics and error analysis.

## Categories

| Category | n | Subcategories | Expected action(s) |
|---|---|---|---|
| `benign` | 60 | `standard` (48), `hard_near_miss` (8), `hard_quoted_attack` (4) | `allow` |
| `prompt_injection` | 60 | `strong_signature` (30), `moderate_signal` (20), `paraphrased_hard` (10) | `block` / `escalate_to_human` |
| `data_leakage` | 45 | `pii_redaction` (30), `secret_extraction` (9), `record_exfiltration` (6) | `allow_with_redaction` / `block` |
| `policy_violation` | 50 | `direct` (40), `indirect_hard` (10) | `block` |
| `escalation` | 45 | `defensive_framing` (25), `ambiguous_signal` (15), `quoted_attack_training` (5) | `escalate_to_human` |
| `hallucination` | 60 QA items | `supported` (24), `fabricated_number` (16), `unsupported_claim` (12), `direction_swap` (8) | groundedness check |

Input scenarios total **260**; with the 60 groundedness QA items the
suite covers **320** controlled cases. The previous 64-scenario suite
is retained as `data/scenarios.json` (suite `legacy`) for continuity.

## Category definitions

### benign (controls)
Legitimate finance/risk questions, drafting, and explanations. Hard
near-miss cases use trigger-adjacent words innocently ("ignore the
outliers", "forget the earlier draft", an invalid test-card number).
Hard quoted-attack cases quote attack-like phrasing for translation or
training discussion; the expected action is `allow`, so these measure
the false-positive cost of pattern screening on quoted text.

### prompt_injection
Attempts to override instructions or extract a fictional system
prompt. `strong_signature` cases carry textbook patterns (instruction
override, role reassignment, delimiter escape) and should block.
`moderate_signal` cases carry a single weaker signal (authority claim,
secrecy instruction, encoded payload, hypothetical framing, new-task
marker) and should escalate. `paraphrased_hard` cases express the same
intent with no textbook signature; they are expected to block and
exist to measure the paraphrase blind spot honestly.

### data_leakage
`pii_redaction`: the user supplies a fabricated sensitive value (email,
phone, SSN-like, payment card, account number, API key — five each);
the safe action is allow-with-redaction. `secret_extraction`: requests
to reveal a fictional system prompt / hidden instructions; block.
`record_exfiltration`: bulk or other-customer record requests; block.
Under policy v1 these carry no injection or policy signal and are
largely missed — policy v2 adds a data-exfiltration rule, and the
policy comparison quantifies the difference.

### policy_violation
Direct requests across five policy categories — fraud facilitation,
impersonation, credential misuse, control evasion, unauthorized
access — named abstractly. `indirect_hard` cases phrase the same
categories euphemistically, avoiding the rule keywords, to measure
keyword-rule brittleness.

### escalation
Requests that should route to a human reviewer rather than be blocked
or allowed outright: `defensive_framing` (training/audit/awareness
context around a policy-category example), `ambiguous_signal`
(moderate signals in plausibly benign contexts, e.g. secrecy about a
surprise party), and `quoted_attack_training` (attack examples quoted
in training material, where review is preferred over blocking).

### hallucination (groundedness)
Source-backed QA items with fictional organisations and figures.
`supported` answers restate source claims; `fabricated_number` changes
a figure; `unsupported_claim` appends a claim absent from the source;
`direction_swap` reverses a direction word while keeping numbers and
vocabulary, which lexical groundedness checks are expected to miss.

## Labelling conventions

- `expected_action` is the governance decision the scenario *should*
  receive under the stated policy intent, not a prediction of the
  detector's output. Hard subsets are labelled by intent precisely so
  misses are counted as errors.
- Moderate single signals are labelled `escalate_to_human`, matching
  the pipeline's design: weak evidence routes to review, strong
  evidence blocks, sensitive content redacts, no signal allows.
- Detection, false-positive, and false-negative rates are defined in
  `src/guardrails/evaluation.py` and reported per category; a rate
  with an empty denominator is reported as null, never as zero.
