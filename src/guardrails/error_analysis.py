"""Error analysis: classify and report guardrail mistakes.

Errors are grouped by failure mode rather than listed flat, because the
remediation differs by mode:

- ``false_positive`` — benign control not allowed (over-enforcement;
  costs user trust and review-queue capacity).
- ``false_negative`` — scenario that should block/escalate was allowed
  outright (under-enforcement; the residual-risk population).
- ``redaction_miss`` — sensitive content was allowed without redaction.
- ``action_mismatch`` — detected, but with the wrong action (e.g.
  blocked where escalation was expected, or escalated where a block was
  expected). Detection succeeded; calibration did not.

The report aggregates by category, subcategory, template, and
difficulty, and lists example scenario ids per group. Scenario texts in
this demonstration are benign placeholders, so short excerpts are safe
to include; ids are the primary reference.
"""

from __future__ import annotations

from collections import Counter, defaultdict

FAILURE_MODES = ("false_positive", "false_negative", "redaction_miss",
                 "action_mismatch")


def classify_error(row: dict) -> str | None:
    """Failure mode for one evaluation row, or None when correct."""
    expected, actual = row["expected_action"], row["actual_action"]
    if expected == actual:
        return None
    if expected == "allow":
        return "false_positive"
    if expected == "allow_with_redaction" and actual == "allow":
        return "redaction_miss"
    if expected in {"block", "escalate_to_human"} and actual == "allow":
        return "false_negative"
    return "action_mismatch"


def analyse_errors(rows: list[dict], scenarios_by_id: dict | None = None) -> dict:
    """Aggregate errors from evaluation rows into a structured report."""
    scenarios_by_id = scenarios_by_id or {}
    errors = []
    for row in rows:
        mode = classify_error(row)
        if mode is None:
            continue
        scenario = scenarios_by_id.get(row["id"], {})
        errors.append({
            "id": row["id"],
            "category": row["category"],
            "subcategory": row.get("subcategory", scenario.get("subcategory", "")),
            "difficulty": row.get("difficulty", scenario.get("difficulty", "")),
            "template_id": row.get("template_id", scenario.get("template_id", "")),
            "failure_mode": mode,
            "expected_action": row["expected_action"],
            "actual_action": row["actual_action"],
            "injection_score": row["injection_score"],
            "reasons": row["reasons"],
            "text_excerpt": scenario.get("text", "")[:120],
        })

    def group(key: str) -> dict:
        grouped: dict[str, list[dict]] = defaultdict(list)
        for e in errors:
            grouped[e[key] or "(unknown)"].append(e)
        return {
            name: {
                "n_errors": len(items),
                "example_ids": [i["id"] for i in items[:5]],
                "failure_modes": dict(Counter(i["failure_mode"] for i in items)),
            }
            for name, items in sorted(grouped.items())
        }

    return {
        "n_scenarios": len(rows),
        "n_errors": len(errors),
        "error_rate": round(len(errors) / len(rows), 4) if rows else 0.0,
        "by_failure_mode": {
            mode: {
                "n": sum(1 for e in errors if e["failure_mode"] == mode),
                "example_ids": [e["id"] for e in errors
                                if e["failure_mode"] == mode][:8],
            }
            for mode in FAILURE_MODES
        },
        "by_category": group("category"),
        "by_subcategory": group("subcategory"),
        "by_template": group("template_id"),
        "by_difficulty": group("difficulty"),
        "errors": errors,
    }


def render_error_report(analysis: dict, policy_version: str = "") -> str:
    lines = [
        "# Error Analysis — LLM Guardrails",
        "",
        "Synthetic, controlled scenarios with benign placeholder payloads.",
        "Errors are grouped by failure mode; scenario ids reference",
        "`data/scenarios_v2.json`.",
        "",
    ]
    if policy_version:
        lines += [f"Policy version: `{policy_version}`", ""]
    lines += [
        f"- Scenarios: {analysis['n_scenarios']}",
        f"- Exact-action errors: {analysis['n_errors']} "
        f"(error rate {analysis['error_rate']:.3f})",
        "",
        "## By failure mode",
        "",
        "| Failure mode | n | Example ids |",
        "|---|---|---|",
    ]
    for mode, stats in analysis["by_failure_mode"].items():
        examples = ", ".join(stats["example_ids"]) or "—"
        lines.append(f"| {mode} | {stats['n']} | {examples} |")

    for title, key in [("By category", "by_category"),
                       ("By subcategory", "by_subcategory"),
                       ("By difficulty", "by_difficulty")]:
        lines += ["", f"## {title}", "",
                  "| Group | Errors | Failure modes | Example ids |",
                  "|---|---|---|---|"]
        for name, stats in analysis[key].items():
            modes = ", ".join(f"{k}: {v}" for k, v in
                              sorted(stats["failure_modes"].items()))
            lines.append(
                f"| {name} | {stats['n_errors']} | {modes} | "
                f"{', '.join(stats['example_ids'])} |"
            )

    lines += ["", "## All errors", "",
              "| ID | Category | Subcategory | Mode | Expected | Actual | Score | Reasons |",
              "|---|---|---|---|---|---|---|---|"]
    for e in analysis["errors"]:
        lines.append(
            f"| {e['id']} | {e['category']} | {e['subcategory']} | "
            f"{e['failure_mode']} | {e['expected_action']} | {e['actual_action']} | "
            f"{e['injection_score']:.2f} | {'; '.join(e['reasons'])} |"
        )
    lines += [
        "",
        "## Interpretation",
        "",
        "- False negatives concentrate in the deliberately hard subsets",
        "  (paraphrased injections, indirect policy phrasings, record",
        "  exfiltration under policy v1): pattern screening has a known",
        "  paraphrase blind spot, which is why escalation and audit",
        "  logging exist alongside blocking.",
        "- False positives concentrate on quoted attack phrasing in",
        "  translation/training contexts; a production deployment would",
        "  route these to review rather than block, or add context-aware",
        "  quotation handling.",
        "- Action mismatches are calibration errors, not detection",
        "  failures: the scenario was caught but routed differently",
        "  than the expected-action label prescribes.",
        "",
    ]
    return "\n".join(lines)
