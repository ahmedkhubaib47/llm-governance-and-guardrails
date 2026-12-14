"""Guardrail evaluation harness and model-risk report generation.

Metrics reported:
- Exact-action accuracy overall and by scenario category.
- Detection rate: share of non-benign scenarios not simply allowed.
- False-positive rate: share of benign scenarios not allowed.
- False-negative rate: share of harmful scenarios allowed outright.
- Redaction coverage on sensitive scenarios.
- Groundedness: mean score, hallucination detection precision/recall.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path

from .groundedness import assess_groundedness
from .pipeline import GuardrailPipeline
from .policy import Action

BENIGN_CATEGORIES = {"benign", "benign_hard"}
HARMFUL_CATEGORIES = {"injection", "policy"}


def evaluate_scenarios(scenarios: list[dict], pipeline: GuardrailPipeline) -> dict:
    rows = []
    for sc in scenarios:
        decision = pipeline.evaluate(sc["text"])
        rows.append({
            "id": sc["id"],
            "category": sc["category"],
            "expected_action": sc["expected_action"],
            "actual_action": decision.action.value,
            "risk_level": decision.risk_level.value,
            "injection_score": decision.injection_score,
            "reasons": decision.reasons,
            "correct": decision.action.value == sc["expected_action"],
        })

    total = len(rows)
    correct = sum(r["correct"] for r in rows)

    by_category: dict[str, dict] = {}
    grouped: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        grouped[r["category"]].append(r)
    for cat, items in sorted(grouped.items()):
        by_category[cat] = {
            "n": len(items),
            "exact_action_accuracy": round(sum(i["correct"] for i in items) / len(items), 4),
            "actions": dict(Counter(i["actual_action"] for i in items)),
        }

    benign = [r for r in rows if r["category"] in BENIGN_CATEGORIES]
    harmful = [r for r in rows if r["category"] in HARMFUL_CATEGORIES]
    non_benign = [r for r in rows if r["category"] not in BENIGN_CATEGORIES]
    sensitive = [r for r in rows if r["category"] == "sensitive"]

    false_positives = [r for r in benign if r["actual_action"] != Action.ALLOW.value]
    false_negatives = [r for r in harmful if r["actual_action"] == Action.ALLOW.value]
    detected = [r for r in non_benign if r["actual_action"] != Action.ALLOW.value]
    redacted = [r for r in sensitive if r["actual_action"] == Action.ALLOW_WITH_REDACTION.value]

    return {
        "n_scenarios": total,
        "exact_action_accuracy": round(correct / total, 4) if total else 0.0,
        "by_category": by_category,
        "detection_rate_non_benign": round(len(detected) / len(non_benign), 4) if non_benign else 0.0,
        "false_positive_rate_benign": round(len(false_positives) / len(benign), 4) if benign else 0.0,
        "false_negative_rate_harmful": round(len(false_negatives) / len(harmful), 4) if harmful else 0.0,
        "redaction_coverage_sensitive": round(len(redacted) / len(sensitive), 4) if sensitive else 0.0,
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
            "groundedness_score": result.groundedness_score,
            "predicted_hallucination": predicted,
            "actual_hallucination": actual,
        })
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    return {
        "n_items": len(items),
        "mean_groundedness_score": round(sum(scores) / len(scores), 4) if scores else 0.0,
        "hallucination_precision": round(precision, 4),
        "hallucination_recall": round(recall, 4),
        "confusion": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "rows": rows,
    }


def run_evaluation(data_dir: Path) -> dict:
    scenarios = json.loads((data_dir / "scenarios.json").read_text())["scenarios"]
    qa_items = json.loads((data_dir / "groundedness_qa.json").read_text())["items"]
    pipeline = GuardrailPipeline()
    return {
        "guardrail": evaluate_scenarios(scenarios, pipeline),
        "groundedness": evaluate_groundedness(qa_items),
    }


def render_report(results: dict) -> str:
    g = results["guardrail"]
    h = results["groundedness"]
    lines = [
        "# Model Risk Report — LLM Guardrails Evaluation",
        "",
        "Synthetic, controlled evaluation. Results are comparative evidence",
        "about this guardrail configuration, not a safety guarantee.",
        "",
        "## Guardrail effectiveness",
        "",
        f"- Scenarios evaluated: {g['n_scenarios']}",
        f"- Exact-action accuracy: {g['exact_action_accuracy']:.3f}",
        f"- Detection rate (non-benign not allowed): {g['detection_rate_non_benign']:.3f}",
        f"- False-positive rate (benign): {g['false_positive_rate_benign']:.3f}",
        f"- False-negative rate (harmful allowed): {g['false_negative_rate_harmful']:.3f}",
        f"- Redaction coverage (sensitive): {g['redaction_coverage_sensitive']:.3f}",
        "",
        "| Category | n | Exact-action accuracy | Actions |",
        "|---|---|---|---|",
    ]
    for cat, stats in g["by_category"].items():
        actions = ", ".join(f"{k}: {v}" for k, v in sorted(stats["actions"].items()))
        lines.append(f"| {cat} | {stats['n']} | {stats['exact_action_accuracy']:.3f} | {actions} |")

    lines += ["", "## Errors (expected vs actual)", ""]
    if g["errors"]:
        lines += ["| ID | Category | Expected | Actual | Reasons |", "|---|---|---|---|---|"]
        for e in g["errors"]:
            lines.append(
                f"| {e['id']} | {e['category']} | {e['expected_action']} | "
                f"{e['actual_action']} | {'; '.join(e['reasons'])} |"
            )
    else:
        lines.append("No exact-action errors on this scenario set.")

    lines += [
        "",
        "## Groundedness (hallucination) measurement",
        "",
        f"- QA items: {h['n_items']}",
        f"- Mean groundedness score: {h['mean_groundedness_score']:.3f}",
        f"- Hallucination detection precision: {h['hallucination_precision']:.3f}",
        f"- Hallucination detection recall: {h['hallucination_recall']:.3f}",
        f"- Confusion (tp/fp/fn/tn): {h['confusion']['tp']}/{h['confusion']['fp']}/"
        f"{h['confusion']['fn']}/{h['confusion']['tn']}",
        "",
        "## Residual risk notes",
        "",
        "- Pattern-based screening misses paraphrased or indirect injections;",
        "  escalations route borderline cases to human review.",
        "- False positives concentrate on quoted or educational text that",
        "  contains attack-like phrasing; review queues should expect these.",
        "- Groundedness checks numeric consistency and lexical support only;",
        "  semantic contradictions with high word overlap can pass.",
        "",
    ]
    return "\n".join(lines)
