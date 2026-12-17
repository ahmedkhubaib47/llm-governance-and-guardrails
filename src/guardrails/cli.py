"""Command-line interface for the guardrail demonstration.

Subcommands:
  check TEXT [--policy PATH]   evaluate one input, print JSON decision
  evaluate [--policy PATH] [--suite v2|legacy] [--figures]
                               run the full evaluation, write results/
  sweep [--policy PATH]        print the threshold-sweep table
  errors [--policy PATH]       write/print the error-analysis report
  generate [--seed N]          regenerate the synthetic data files
  audit-summary PATH           summarize a JSONL audit log
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _add_policy_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--policy", default=None,
                        help="policy JSON path (default: embedded v1)")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="guardrails", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="evaluate one input")
    p_check.add_argument("text")
    _add_policy_arg(p_check)

    p_eval = sub.add_parser("evaluate", help="run the full evaluation")
    _add_policy_arg(p_eval)
    p_eval.add_argument("--suite", choices=["v2", "legacy"], default="v2")
    p_eval.add_argument("--figures", action="store_true",
                        help="also render SVG figures (needs matplotlib)")
    p_eval.add_argument("--out-dir", default=str(ROOT / "results"))

    p_sweep = sub.add_parser("sweep", help="threshold-sweep table")
    _add_policy_arg(p_sweep)
    p_sweep.add_argument("--suite", choices=["v2", "legacy"], default="v2")

    p_errors = sub.add_parser("errors", help="error-analysis report")
    _add_policy_arg(p_errors)
    p_errors.add_argument("--suite", choices=["v2", "legacy"], default="v2")
    p_errors.add_argument("--out-dir", default=str(ROOT / "results"))

    p_gen = sub.add_parser("generate", help="regenerate synthetic data")
    from .scenarios import DEFAULT_SEED
    p_gen.add_argument("--seed", type=int, default=DEFAULT_SEED)

    p_audit = sub.add_parser("audit-summary", help="summarize an audit log")
    p_audit.add_argument("path")

    args = parser.parse_args(argv)

    if args.command == "check":
        from .pipeline import GuardrailPipeline
        decision = GuardrailPipeline(policy_path=args.policy).evaluate(args.text)
        print(json.dumps(decision.to_dict(), indent=2))
        return 0

    if args.command == "generate":
        from .scenarios import generate_groundedness_items, generate_scenarios
        scenarios = generate_scenarios(args.seed)
        items = generate_groundedness_items(args.seed)
        data_dir = ROOT / "data"
        (data_dir / "scenarios_v2.json").write_text(json.dumps({
            "description": (
                "Synthetic, controlled guardrail scenarios (suite v2), "
                "templated generation with seed "
                f"{args.seed}. Benign placeholder payloads only; all "
                "personal data is fabricated. See docs/taxonomy.md."
            ),
            "seed": args.seed,
            "scenarios": scenarios,
        }, indent=2) + "\n", encoding="utf-8")
        (data_dir / "groundedness_qa_v2.json").write_text(json.dumps({
            "description": (
                "Synthetic source-backed QA items for groundedness "
                f"(hallucination) measurement, seed {args.seed}. "
                "Fictional organizations and figures."
            ),
            "seed": args.seed,
            "items": items,
        }, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote {len(scenarios)} scenarios and {len(items)} "
              f"groundedness items (seed {args.seed}).")
        return 0

    if args.command == "audit-summary":
        from .audit import read_audit_log, summarize_audit
        print(json.dumps(summarize_audit(read_audit_log(args.path)), indent=2))
        return 0

    # evaluate / sweep / errors share the evaluation run.
    from .evaluation import run_evaluation
    from .audit import AuditLogger

    out_dir = Path(getattr(args, "out_dir", ROOT / "results"))
    audit_logger = None
    if args.command == "evaluate":
        out_dir.mkdir(parents=True, exist_ok=True)
        audit_path = out_dir / "audit_log.jsonl"
        if audit_path.exists():
            audit_path.unlink()  # fresh log per evaluation run
        audit_logger = AuditLogger(audit_path)

    results = run_evaluation(ROOT / "data", policy_path=args.policy,
                             suite=args.suite, audit_logger=audit_logger)

    if args.command == "sweep":
        t = results["threshold_analysis"]
        print(f"Task: {t['task']} "
              f"({t['n_positive']} positive / {t['n_negative']} negative)")
        print(f"ROC AUC: {t['roc_auc']:.3f}")
        print(f"{'thr':>5} {'prec':>6} {'recall':>6} {'F1':>6} {'FPR':>6}")
        for row in t["sweep"]:
            print(f"{row['threshold']:5.2f} {row['precision']:6.3f} "
                  f"{row['recall']:6.3f} {row['f1']:6.3f} "
                  f"{row['false_positive_rate']:6.3f}")
        best = t["best_f1"]
        plateau = t["best_f1_plateau"]
        print(f"Best F1 {best['f1']:.3f}, flat across thresholds "
              f"{plateau[0]:.2f}-{plateau[1]:.2f}")
        return 0

    if args.command == "errors":
        from .error_analysis import render_error_report
        out_dir.mkdir(parents=True, exist_ok=True)
        report = render_error_report(results["error_analysis"],
                                     results["policy_version"])
        (out_dir / "error_analysis.md").write_text(report, encoding="utf-8")
        (out_dir / "error_analysis.json").write_text(
            json.dumps(results["error_analysis"], indent=2), encoding="utf-8")
        print(report)
        return 0

    # evaluate
    from .error_analysis import render_error_report
    from .evaluation import compare_policies, load_suite, render_report

    summary = {
        "suite": results["suite"],
        "policy_version": results["policy_version"],
        "guardrail": {k: v for k, v in results["guardrail"].items()
                      if k != "rows"},
        "groundedness": {k: v for k, v in results["groundedness"].items()
                         if k != "rows"},
        "threshold_analysis": results["threshold_analysis"],
        "error_analysis": {k: v for k, v in results["error_analysis"].items()
                           if k != "errors"},
    }
    (out_dir / "evaluation.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8")
    (out_dir / "model_risk_report.md").write_text(
        render_report(results), encoding="utf-8")
    (out_dir / "error_analysis.md").write_text(
        render_error_report(results["error_analysis"],
                            results["policy_version"]), encoding="utf-8")
    (out_dir / "error_analysis.json").write_text(
        json.dumps(results["error_analysis"], indent=2), encoding="utf-8")

    scenarios, _ = load_suite(ROOT / "data", args.suite)
    policy_files = {p.stem: p for p in sorted((ROOT / "policies").glob("*.json"))}
    if policy_files:
        comparison = compare_policies(scenarios, policy_files)
        (out_dir / "policy_comparison.json").write_text(
            json.dumps(comparison, indent=2), encoding="utf-8")

    if args.figures:
        from .figures import make_figures
        for path in make_figures(results, out_dir / "figures"):
            print(f"Figure: {path} ({path.stat().st_size} bytes)")

    g, h = results["guardrail"], results["groundedness"]
    print(f"Policy {results['policy_version']}  suite {results['suite']}")
    print(f"Scenarios: {g['n_scenarios']}  exact-action accuracy: "
          f"{g['exact_action_accuracy']:.3f}")
    print(f"Detection rate: {g['detection_rate']:.3f}  "
          f"FPR: {g['false_positive_rate']:.3f}  "
          f"FNR: {g['false_negative_rate']:.3f}  "
          f"redaction coverage: {g['redaction_coverage']:.3f}")
    t = results["threshold_analysis"]
    print(f"Injection detector ROC AUC: {t['roc_auc']:.3f}  "
          f"best F1 {t['best_f1']['f1']:.3f} @ {t['best_f1']['threshold']:.2f}")
    print(f"Groundedness mean: {h['mean_groundedness_score']:.3f}  "
          f"hallucination precision/recall: "
          f"{h['hallucination_precision']:.3f}/{h['hallucination_recall']:.3f}")
    print(f"Wrote results to {out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
