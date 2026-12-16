"""Run the guardrail + groundedness evaluation and write results/.

Usage:
    python scripts/run_evaluation.py [--policy policies/v2.json]
                                     [--suite v2|legacy] [--figures]
Writes results/evaluation.json, results/model_risk_report.md,
results/error_analysis.{md,json}, results/audit_log.jsonl and
results/policy_comparison.json (plus results/figures/*.svg with
--figures).
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from guardrails.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main(["evaluate", *sys.argv[1:]]))
