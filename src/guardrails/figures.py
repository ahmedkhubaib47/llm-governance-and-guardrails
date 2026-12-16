"""Result figures (SVG) for the guardrail evaluation.

Matplotlib is an optional dependency used only here; the guardrail
pipeline, evaluation, and tests are standard-library only. Figures are
written as SVG and each is verified to stay under 400 KB.
"""

from __future__ import annotations

from pathlib import Path

MAX_SVG_BYTES = 400_000


def _save(fig, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path, format="svg", bbox_inches="tight")
    size = path.stat().st_size
    if size > MAX_SVG_BYTES:
        raise ValueError(f"figure {path} is {size} bytes (> {MAX_SVG_BYTES})")
    return path


def make_figures(results: dict, out_dir: str | Path) -> list[Path]:
    """Render threshold-sweep, ROC, per-category, and confusion figures."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    out = Path(out_dir)
    written: list[Path] = []
    threshold = results["threshold_analysis"]
    guardrail = results["guardrail"]

    # 1. Precision / recall / F1 vs threshold.
    sweep = threshold["sweep"]
    xs = [r["threshold"] for r in sweep]
    fig, ax = plt.subplots(figsize=(7, 4.2))
    ax.plot(xs, [r["precision"] for r in sweep], marker="o", label="Precision")
    ax.plot(xs, [r["recall"] for r in sweep], marker="s", label="Recall")
    ax.plot(xs, [r["f1"] for r in sweep], marker="^", label="F1")
    best = threshold["best_f1"]
    ax.axvline(best["threshold"], color="grey", linestyle="--", linewidth=1)
    plateau = threshold.get("best_f1_plateau", [best["threshold"]] * 2)
    ax.axvspan(plateau[0], plateau[1], color="grey", alpha=0.12)
    ax.annotate(f"best F1 {best['f1']:.3f}, flat "
                f"{plateau[0]:.2f}–{plateau[1]:.2f}",
                xy=(plateau[1], best["f1"]),
                xytext=(6, -14), textcoords="offset points", fontsize=9)
    ax.set_xlabel("Injection-score threshold")
    ax.set_ylabel("Rate")
    ax.set_ylim(0, 1.05)
    ax.set_title("Injection detector: precision / recall / F1 vs threshold\n"
                 "(prompt injection vs benign controls, synthetic suite)")
    ax.legend()
    ax.grid(alpha=0.3)
    written.append(_save(fig, out / "threshold_sweep.svg"))
    plt.close(fig)

    # 2. ROC curve.
    roc = threshold["roc_curve"]
    fig, ax = plt.subplots(figsize=(5.2, 4.6))
    ax.plot([p["false_positive_rate"] for p in roc],
            [p["true_positive_rate"] for p in roc],
            marker="o", label=f"Detector (AUC {threshold['roc_auc']:.3f})")
    ax.plot([0, 1], [0, 1], color="grey", linestyle="--", label="Chance")
    ax.set_xlabel("False-positive rate")
    ax.set_ylabel("True-positive rate")
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1.02)
    ax.set_title("ROC curve — injection detector")
    ax.legend(loc="lower right")
    ax.grid(alpha=0.3)
    written.append(_save(fig, out / "roc_curve.svg"))
    plt.close(fig)

    # 3. Per-category exact-action accuracy and detection rate.
    categories = list(guardrail["by_category"])
    accuracy = [guardrail["by_category"][c]["exact_action_accuracy"] or 0
                for c in categories]
    detection = [guardrail["by_category"][c]["detection_rate"]
                 for c in categories]
    fig, ax = plt.subplots(figsize=(8, 4.4))
    x = range(len(categories))
    width = 0.38
    ax.bar([i - width / 2 for i in x], accuracy, width,
           label="Exact-action accuracy")
    det_x = [i + width / 2 for i, d in zip(x, detection) if d is not None]
    det_y = [d for d in detection if d is not None]
    ax.bar(det_x, det_y, width, label="Detection rate")
    for i, value in enumerate(accuracy):
        ax.text(i - width / 2, value + 0.02, f"{value:.2f}",
                ha="center", fontsize=8)
    ax.set_xticks(list(x))
    ax.set_xticklabels([c.replace("_", "\n") for c in categories], fontsize=9)
    ax.set_ylim(0, 1.12)
    ax.set_ylabel("Rate")
    ax.set_title(f"Per-category performance (policy {results['policy_version']}, "
                 f"n={guardrail['n_scenarios']} synthetic scenarios)")
    ax.legend()
    ax.grid(axis="y", alpha=0.3)
    written.append(_save(fig, out / "per_category_metrics.svg"))
    plt.close(fig)

    # 4. Confusion matrix heatmap.
    actions = ["allow", "allow_with_redaction", "escalate_to_human", "block"]
    matrix = [[guardrail["confusion_matrix"][e][a] for a in actions]
              for e in actions]
    fig, ax = plt.subplots(figsize=(6.2, 5))
    image = ax.imshow(matrix, cmap="Blues")
    ax.set_xticks(range(len(actions)))
    ax.set_yticks(range(len(actions)))
    ax.set_xticklabels([a.replace("_", "\n") for a in actions], fontsize=9)
    ax.set_yticklabels([a.replace("_", "\n") for a in actions], fontsize=9)
    ax.set_xlabel("Actual action")
    ax.set_ylabel("Expected action")
    ax.set_title("Action confusion matrix")
    peak = max(max(row) for row in matrix) or 1
    for i, row in enumerate(matrix):
        for j, value in enumerate(row):
            ax.text(j, i, str(value), ha="center", va="center",
                    color="white" if value > peak / 2 else "black")
    fig.colorbar(image, ax=ax, shrink=0.85)
    written.append(_save(fig, out / "confusion_matrix.svg"))
    plt.close(fig)

    return written
