"""Run the guardrail + groundedness evaluation and write results/."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from guardrails.evaluation import render_report, run_evaluation  # noqa: E402


def main() -> None:
    results = run_evaluation(ROOT / "data")
    out_dir = ROOT / "results"
    out_dir.mkdir(exist_ok=True)

    summary = {
        "guardrail": {k: v for k, v in results["guardrail"].items() if k != "rows"},
        "groundedness": {k: v for k, v in results["groundedness"].items() if k != "rows"},
    }
    (out_dir / "evaluation.json").write_text(json.dumps(summary, indent=2))
    (out_dir / "model_risk_report.md").write_text(render_report(results))

    g, h = results["guardrail"], results["groundedness"]
    print(f"Scenarios: {g['n_scenarios']}  exact-action accuracy: {g['exact_action_accuracy']:.3f}")
    print(f"Detection rate (non-benign): {g['detection_rate_non_benign']:.3f}")
    print(f"False-positive rate (benign): {g['false_positive_rate_benign']:.3f}")
    print(f"False-negative rate (harmful): {g['false_negative_rate_harmful']:.3f}")
    print(f"Redaction coverage: {g['redaction_coverage_sensitive']:.3f}")
    print(f"Groundedness mean: {h['mean_groundedness_score']:.3f}  "
          f"hallucination precision/recall: {h['hallucination_precision']:.3f}/{h['hallucination_recall']:.3f}")
    print(f"Wrote {out_dir / 'evaluation.json'} and {out_dir / 'model_risk_report.md'}")


if __name__ == "__main__":
    main()
