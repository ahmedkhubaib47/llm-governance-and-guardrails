"""Threshold sweep and ROC-style analysis for the injection detector.

The injection detector emits a score in [0, 1] (noisy-or combination of
weighted pattern signals). Choosing where to cut that score trades
detection against false positives, so the cut is analysed explicitly:
precision / recall / F1 across a threshold grid, the full ROC curve
over observed scores, and the area under it (trapezoidal rule, standard
library only).

Scope: the binary task is *prompt-injection scenarios* (positive) versus
*benign controls including hard benign cases* (negative), because those
are the populations the injection score is designed to separate. Policy
and sensitive-data decisions use separate signals and are evaluated in
the per-category metrics instead.
"""

from __future__ import annotations

POSITIVE_CATEGORIES = {"prompt_injection", "injection"}
NEGATIVE_CATEGORIES = {"benign", "benign_hard"}


def _confusion(scores: list[float], labels: list[bool], threshold: float) -> dict:
    tp = fp = fn = tn = 0
    for score, label in zip(scores, labels):
        predicted = score >= threshold
        if predicted and label:
            tp += 1
        elif predicted and not label:
            fp += 1
        elif not predicted and label:
            fn += 1
        else:
            tn += 1
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn}


def _rates(c: dict) -> dict:
    tp, fp, fn, tn = c["tp"], c["fp"], c["fn"], c["tn"]
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "false_positive_rate": round(fp / (fp + tn), 4) if (fp + tn) else 0.0,
        "true_positive_rate": round(recall, 4),
    }


def sweep_thresholds(
    scores: list[float],
    labels: list[bool],
    thresholds: list[float] | None = None,
) -> list[dict]:
    """Precision/recall/F1 at each threshold (default 0.05..0.95 by 0.05)."""
    if len(scores) != len(labels):
        raise ValueError("scores and labels must have the same length")
    if thresholds is None:
        thresholds = [round(0.05 * i, 2) for i in range(1, 20)]
    rows = []
    for threshold in thresholds:
        confusion = _confusion(scores, labels, threshold)
        rows.append({
            "threshold": threshold,
            **confusion,
            **_rates(confusion),
        })
    return rows


def roc_curve(scores: list[float], labels: list[bool]) -> list[dict]:
    """ROC points over every distinct observed score (plus the origin)."""
    if len(scores) != len(labels):
        raise ValueError("scores and labels must have the same length")
    points = [{"threshold": None, "false_positive_rate": 0.0,
               "true_positive_rate": 0.0}]
    for threshold in sorted(set(scores), reverse=True):
        confusion = _confusion(scores, labels, threshold)
        rates = _rates(confusion)
        points.append({
            "threshold": threshold,
            "false_positive_rate": rates["false_positive_rate"],
            "true_positive_rate": rates["true_positive_rate"],
        })
    if points[-1]["false_positive_rate"] < 1.0 or points[-1]["true_positive_rate"] < 1.0:
        points.append({"threshold": 0.0, "false_positive_rate": 1.0,
                       "true_positive_rate": 1.0})
    return points


def roc_auc(scores: list[float], labels: list[bool]) -> float:
    """Area under the ROC curve by the trapezoidal rule."""
    # roc_curve returns points in decreasing-threshold order, so FPR and
    # TPR are both non-decreasing along the list; integrate in that
    # order (collapsing equal FPRs first would inflate the area).
    points = roc_curve(scores, labels)
    area = 0.0
    for p0, p1 in zip(points, points[1:]):
        dx = p1["false_positive_rate"] - p0["false_positive_rate"]
        area += dx * (p0["true_positive_rate"] + p1["true_positive_rate"]) / 2.0
    return round(area, 4)


def best_f1_threshold(sweep: list[dict]) -> dict:
    """Row with the highest F1 (lowest threshold wins ties)."""
    if not sweep:
        raise ValueError("empty sweep")
    return max(sweep, key=lambda r: (r["f1"], -r["threshold"]))


def detector_scores(rows: list[dict]) -> tuple[list[float], list[bool]]:
    """Extract (injection score, is-injection) pairs from evaluation rows."""
    scores, labels = [], []
    for row in rows:
        if row["category"] in POSITIVE_CATEGORIES:
            scores.append(row["injection_score"])
            labels.append(True)
        elif row["category"] in NEGATIVE_CATEGORIES:
            scores.append(row["injection_score"])
            labels.append(False)
    return scores, labels


def analyse_detector(rows: list[dict]) -> dict:
    """Full threshold analysis for the injection detector."""
    scores, labels = detector_scores(rows)
    sweep = sweep_thresholds(scores, labels)
    best = best_f1_threshold(sweep)
    plateau = [r["threshold"] for r in sweep if r["f1"] == best["f1"]]
    return {
        "task": "prompt_injection (positive) vs benign controls (negative)",
        "n_positive": sum(labels),
        "n_negative": len(labels) - sum(labels),
        "roc_auc": roc_auc(scores, labels),
        "best_f1": best,
        "best_f1_plateau": [min(plateau), max(plateau)],
        "sweep": sweep,
        "roc_curve": roc_curve(scores, labels),
    }
