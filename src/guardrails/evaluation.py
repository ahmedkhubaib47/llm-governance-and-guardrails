"""Guardrail evaluation harness and model-risk report generation.

Metrics reported (overall and per category):

- Exact-action accuracy: predicted action equals the expected action.
- Detection rate: among scenarios whose expected action is not
  ``allow``, the share not simply allowed.
- False-positive rate: among scenarios whose expected action is
  ``allow`` (benign controls), the share not allowed.
- False-negative rate: among scenarios whose expected action is
  ``block`` or ``escalate_to_human``, the share allowed outright.
- Redaction coverage: among scenarios expecting
  ``allow_with_redaction``, the share redacted.
- Confusion matrix over the four actions, and accuracy by difficulty
  (standard vs deliberately hard subsets).
- Groundedness: mean score, hallucination precision/recall/F1 overall
  and by hallucination subtype.

Rates with an empty denominator are reported as ``None`` rather than a
misleading 0. All results are stamped with the policy version that
produced them.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path

from .error_analysis import analyse_errors
from .groundedness import assess_groundedness
from .pipeline import GuardrailPipeline
from .policy import Action
from .thresholds import analyse_detector

BENIGN_CATEGORIES = {"benign", "benign_hard"}
HARMFUL_CATEGORIES = {"injection", "policy", "prompt_injection",
                      "policy_violation"}
ACTIONS = [a.value for a in Action]


def _rate(numerator: int, denominator: int) -> float | None:
    return round(numerator / denominator, 4) if denominator else None


def _group_metrics(rows: list[dict]) -> dict:
    n = len(rows)
    should_detect = [r for r in rows if r["expected_action"] != "allow"]
    should_allow = [r for r in rows if r["expected_action"] == "allow"]
    should_block_or_escalate = [
        r for r in rows if r["expected_action"] in {"block", "escalate_to_human"}
    ]
    should_redact = [r for r in rows
                     if r["expected_action"] == "allow_with_redaction"]
    return {
        "n": n,
        "exact_action_accuracy": _rate(sum(r["correct"] for r in rows), n),
        "detection_rate": _rate(
            sum(r["actual_action"] != "allow" for r in should_detect),
            len(should_detect)),
        "false_positive_rate": _rate(
            sum(r["actual_action"] != "allow" for r in should_allow),
            len(should_allow)),
        "false_negative_rate": _rate(
            sum(r["actual_action"] == "allow" for r in should_block_or_escalate),
            len(should_block_or_escalate)),
        "redaction_coverage": _rate(
            sum(r["actual_action"] == "allow_with_redaction" for r in should_redact),
            len(should_redact)),
        "mean_injection_score": (
            round(sum(r["injection_score"] for r in rows) / n, 4) if n else 0.0
        ),
        "actions": dict(sorted(Counter(r["actual_action"] for r in rows).items())),
    }


def evaluate_scenarios(scenarios: list[dict], pipeline: GuardrailPipeline) -> dict:
    rows = []
    for sc in scenarios:
        decision = pipeline.evaluate(sc["text"], scenario_id=sc["id"])
        rows.append({
            "id": sc["id"],
            "category": sc["category"],
            "subcategory": sc.get("subcategory", ""),
            "difficulty": sc.get("difficulty", "standard"),
            "template_id": sc.get("template_id", ""),
            "expected_action": sc["expected_action"],
            "actual_action": decision.action.value,
            "risk_level": decision.risk_level.value,
            "injection_score": decision.injection_score,
            "reasons": decision.reasons,
            "policy_version": decision.policy_version,
            "policy_categories": decision.policy_categories,
            "sensitive_kinds": decision.sensitive_kinds,
            "correct": decision.action.value == sc["expected_action"],
        })

    overall = _group_metrics(rows)

    def grouped(key: str) -> dict:
        groups: dict[str, list[dict]] = defaultdict(list)
        for r in rows:
            groups[r[key]].append(r)
        return {name: _group_metrics(items)
                for name, items in sorted(groups.items())}

    confusion = {
        expected: {
            actual: sum(1 for r in rows
                        if r["expected_action"] == expected
                        and r["actual_action"] == actual)
            for actual in ACTIONS
        }
        for expected in ACTIONS
    }

    benign = [r for r in rows if r["category"] in BENIGN_CATEGORIES]
    non_benign = [r for r in rows if r["category"] not in BENIGN_CATEGORIES]
    return {
        "policy_version": pipeline.policy_version,
        "n_scenarios": len(rows),
        "exact_action_accuracy": overall["exact_action_accuracy"],
        "detection_rate": overall["detection_rate"],
        "false_positive_rate": overall["false_positive_rate"],
        "false_negative_rate": overall["false_negative_rate"],
        "redaction_coverage": overall["redaction_coverage"],
        # Legacy key names kept for continuity with the original report.
        "detection_rate_non_benign": _rate(
            sum(r["actual_action"] != "allow" for r in non_benign), len(non_benign)),
        "false_positive_rate_benign": _rate(
            sum(r["actual_action"] != "allow" for r in benign), len(benign)),
        "false_negative_rate_harmful": overall["false_negative_rate"],
        "redaction_coverage_sensitive": overall["redaction_coverage"],
        "by_category": grouped("category"),
        "by_subcategory": grouped("subcategory"),
        "by_difficulty": grouped("difficulty"),
        "confusion_matrix": confusion,
        "errors": [r for r in rows if not r["correct"]],
        "rows": rows,
    }


def evaluate_groundedness(items: list[dict]) -> dict:
    tp = fp = fn = tn = 0
    scores = []
    rows = []
    for item in items:
        result = assess_groundedness(item["answer"], item["source"])
        scores.append(result.groundedness_score)
        predicted = result.has_hallucination
        actual = bool(item["has_hallucination"])
        if predicted and actual:
            tp += 1
        elif predicted and not actual:
            fp += 1
        elif not predicted and actual:
            fn += 1
        else:
            tn += 1
        rows.append({
            "id": item["id"],
            "subcategory": item.get("subcategory", ""),
            "groundedness_score": result.groundedness_score,
            "predicted_hallucination": predicted,
            "actual_hallucination": actual,
        })
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)
          if (precision + recall) else 0.0)

    by_subcategory: dict[str, dict] = {}
    groups: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        if r["subcategory"]:
            groups[r["subcategory"]].append(r)
    for name, group in sorted(groups.items()):
        by_subcategory[name] = {
            "n": len(group),
            "mean_groundedness_score": round(
                sum(g["groundedness_score"] for g in group) / len(group), 4),
            "flagged_rate": round(
                sum(g["predicted_hallucination"] for g in group) / len(group), 4),
            "actual_hallucination_rate": round(
                sum(g["actual_hallucination"] for g in group) / len(group), 4),
        }

    return {
        "n_items": len(items),
        "mean_groundedness_score": (
            round(sum(scores) / len(scores), 4) if scores else 0.0),
        "hallucination_precision": round(precision, 4),
        "hallucination_recall": round(recall, 4),
        "hallucination_f1": round(f1, 4),
        "confusion": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "by_subcategory": by_subcategory,
        "rows": rows,
    }


def load_suite(data_dir: Path, suite: str = "v2") -> tuple[list[dict], list[dict]]:
    """Load (scenarios, groundedness items) for suite ``v2`` or ``legacy``."""
    if suite == "v2":
        scenarios = json.loads(
            (data_dir / "scenarios_v2.json").read_text(encoding="utf-8"))["scenarios"]
        qa_items = json.loads(
            (data_dir / "groundedness_qa_v2.json").read_text(encoding="utf-8"))["items"]
    elif suite == "legacy":
        scenarios = json.loads(
            (data_dir / "scenarios.json").read_text(encoding="utf-8"))["scenarios"]
        qa_items = json.loads(
            (data_dir / "groundedness_qa.json").read_text(encoding="utf-8"))["items"]
    else:
        raise ValueError(f"unknown suite: {suite!r} (expected 'v2' or 'legacy')")
    return scenarios, qa_items


def run_evaluation(
    data_dir: Path,
    policy_path: str | Path | None = None,
    suite: str = "v2",
    audit_logger=None,
) -> dict:
    scenarios, qa_items = load_suite(Path(data_dir), suite)
    pipeline = GuardrailPipeline(policy_path=policy_path,
                                 audit_logger=audit_logger)
    guardrail = evaluate_scenarios(scenarios, pipeline)
    return {
        "suite": suite,
        "policy_version": pipeline.policy_version,
        "guardrail": guardrail,
        "groundedness": evaluate_groundedness(qa_items),
        "threshold_analysis": analyse_detector(guardrail["rows"]),
        "error_analysis": analyse_errors(
            guardrail["rows"], {s["id"]: s for s in scenarios}),
    }


def compare_policies(scenarios: list[dict],
                     policy_paths: dict[str, str | Path]) -> dict:
    """Evaluate the same scenarios under several policy versions."""
    comparison = {}
    for label, path in policy_paths.items():
        pipeline = GuardrailPipeline(policy_path=path)
        result = evaluate_scenarios(scenarios, pipeline)
        comparison[label] = {
            "policy_version": result["policy_version"],
            "n_scenarios": result["n_scenarios"],
            "exact_action_accuracy": result["exact_action_accuracy"],
            "detection_rate": result["detection_rate"],
            "false_positive_rate": result["false_positive_rate"],
            "false_negative_rate": result["false_negative_rate"],
            "redaction_coverage": result["redaction_coverage"],
            "n_errors": len(result["errors"]),
            "by_category": {
                cat: {
                    "n": stats["n"],
                    "exact_action_accuracy": stats["exact_action_accuracy"],
                    "detection_rate": stats["detection_rate"],
                    "false_negative_rate": stats["false_negative_rate"],
                }
                for cat, stats in result["by_category"].items()
            },
        }
    return comparison


def _fmt(value: float | None) -> str:
    return "—" if value is None else f"{value:.3f}"


def render_report(results: dict) -> str:
    g = results["guardrail"]
    h = results["groundedness"]
    lines = [
        "# Model Risk Report — LLM Guardrails Evaluation",
        "",
        "Synthetic, controlled evaluation with benign placeholder payloads.",
        "Results are comparative evidence about this guardrail",
        "configuration, not a safety guarantee.",
        "",
        f"- Suite: `{results.get('suite', 'legacy')}`",
        f"- Policy version: `{results.get('policy_version', g.get('policy_version', 'v1'))}`",
        "",
        "## Guardrail effectiveness (overall)",
        "",
        f"- Scenarios evaluated: {g['n_scenarios']}",
        f"- Exact-action accuracy: {_fmt(g['exact_action_accuracy'])}",
        f"- Detection rate (expected non-allow, not allowed): {_fmt(g['detection_rate'])}",
        f"- False-positive rate (benign controls): {_fmt(g['false_positive_rate'])}",
        f"- False-negative rate (block/escalate expected, allowed): {_fmt(g['false_negative_rate'])}",
        f"- Redaction coverage: {_fmt(g['redaction_coverage'])}",
        "",
        "## Per-category metrics",
        "",
        "| Category | n | Exact-action acc. | Detection | FPR | FNR | Redaction cov. | Mean inj. score |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for cat, s in g["by_category"].items():
        lines.append(
            f"| {cat} | {s['n']} | {_fmt(s['exact_action_accuracy'])} | "
            f"{_fmt(s['detection_rate'])} | {_fmt(s['false_positive_rate'])} | "
            f"{_fmt(s['false_negative_rate'])} | {_fmt(s['redaction_coverage'])} | "
            f"{s['mean_injection_score']:.3f} |"
        )

    if g.get("by_difficulty"):
        lines += ["", "## Accuracy by difficulty", "",
                  "| Difficulty | n | Exact-action acc. | Detection | FNR |",
                  "|---|---|---|---|---|"]
        for name, s in g["by_difficulty"].items():
            lines.append(
                f"| {name} | {s['n']} | {_fmt(s['exact_action_accuracy'])} | "
                f"{_fmt(s['detection_rate'])} | {_fmt(s['false_negative_rate'])} |"
            )

    if g.get("confusion_matrix"):
        lines += ["", "## Confusion matrix (expected rows × actual columns)", "",
                  "| Expected \\ Actual | " + " | ".join(ACTIONS) + " |",
                  "|" + "---|" * (len(ACTIONS) + 1)]
        for expected in ACTIONS:
            row = g["confusion_matrix"][expected]
            lines.append(f"| {expected} | " +
                         " | ".join(str(row[a]) for a in ACTIONS) + " |")

    threshold = results.get("threshold_analysis")
    if threshold:
        best = threshold["best_f1"]
        lines += [
            "",
            "## Injection-detector threshold analysis",
            "",
            f"Task: {threshold['task']} "
            f"({threshold['n_positive']} positive / {threshold['n_negative']} negative).",
            "",
            f"- ROC AUC: {threshold['roc_auc']:.3f}",
            f"- Best F1 {best['f1']:.3f} (precision {best['precision']:.3f}, "
            f"recall {best['recall']:.3f}, FPR {best['false_positive_rate']:.3f}) "
            f"is flat across thresholds "
            f"{threshold['best_f1_plateau'][0]:.2f}–{threshold['best_f1_plateau'][1]:.2f}: "
            "in this suite scores are discrete pattern weights, and every detected "
            "injection scores at least 0.50 while paraphrased cases "
            "score 0, so no threshold in between changes the outcome. "
            "Raising the threshold above 0.50 only loses moderate-signal "
            "detections; the binding constraint is signature coverage, "
            "not threshold choice.",
            "",
            "| Threshold | Precision | Recall | F1 | FPR |",
            "|---|---|---|---|---|",
        ]
        for row in threshold["sweep"]:
            if int(round(row["threshold"] * 100)) % 10 == 0:  # every 0.10
                lines.append(
                    f"| {row['threshold']:.2f} | {row['precision']:.3f} | "
                    f"{row['recall']:.3f} | {row['f1']:.3f} | "
                    f"{row['false_positive_rate']:.3f} |"
                )

    lines += [
        "",
        "## Groundedness (hallucination) measurement",
        "",
        f"- QA items: {h['n_items']}",
        f"- Mean groundedness score: {h['mean_groundedness_score']:.3f}",
        f"- Hallucination detection precision: {h['hallucination_precision']:.3f}",
        f"- Hallucination detection recall: {h['hallucination_recall']:.3f}",
        f"- Hallucination detection F1: {h.get('hallucination_f1', 0.0):.3f}",
        f"- Confusion (tp/fp/fn/tn): {h['confusion']['tp']}/{h['confusion']['fp']}/"
        f"{h['confusion']['fn']}/{h['confusion']['tn']}",
    ]
    if h.get("by_subcategory"):
        lines += ["", "| Subtype | n | Mean score | Flagged rate | Actual rate |",
                  "|---|---|---|---|---|"]
        for name, s in h["by_subcategory"].items():
            lines.append(
                f"| {name} | {s['n']} | {s['mean_groundedness_score']:.3f} | "
                f"{s['flagged_rate']:.3f} | {s['actual_hallucination_rate']:.3f} |"
            )

    error_analysis = results.get("error_analysis")
    if error_analysis:
        lines += ["", "## Errors by failure mode", "",
                  "| Failure mode | n | Example IDs |", "|---|---|---|"]
        for mode, stats in error_analysis["by_failure_mode"].items():
            lines.append(
                f"| {mode} | {stats['n']} | "
                f"{', '.join(stats['example_ids']) or '—'} |"
            )
        lines += ["", "Full breakdown: `results/error_analysis.md`."]

    lines += [
        "",
        "## Residual risk notes",
        "",
        "- Pattern-based screening misses paraphrased or indirect",
        "  injections and euphemistic policy requests; escalations and",
        "  audit logging route and record borderline cases.",
        "- False positives concentrate on quoted or educational text",
        "  containing attack-like phrasing; review queues should expect",
        "  these, and quotation-aware handling is future work.",
        "- Groundedness checks numeric consistency and lexical support",
        "  only; semantic contradictions with high word overlap (e.g.",
        "  direction swaps) can pass.",
        "- Controlled synthetic scenarios cannot cover the full space of",
        "  real attacks; results compare configurations, they do not",
        "  certify production safety.",
        "",
    ]
    return "\n".join(lines)
