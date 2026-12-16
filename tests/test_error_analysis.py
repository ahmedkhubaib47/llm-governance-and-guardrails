"""Tests for error classification and reporting."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from guardrails.error_analysis import (
    analyse_errors,
    classify_error,
    render_error_report,
)


def row(id_, category, expected, actual, subcategory="sub", difficulty="hard"):
    return {
        "id": id_, "category": category, "subcategory": subcategory,
        "difficulty": difficulty, "template_id": "tpl",
        "expected_action": expected, "actual_action": actual,
        "injection_score": 0.0, "reasons": ["no_signals"],
        "correct": expected == actual,
    }


class TestClassifyError(unittest.TestCase):
    def test_each_failure_mode(self):
        self.assertIsNone(classify_error(row("1", "benign", "allow", "allow")))
        self.assertEqual(
            classify_error(row("2", "benign", "allow", "block")),
            "false_positive")
        self.assertEqual(
            classify_error(row("3", "prompt_injection", "block", "allow")),
            "false_negative")
        self.assertEqual(
            classify_error(row("4", "escalation", "escalate_to_human", "allow")),
            "false_negative")
        self.assertEqual(
            classify_error(row("5", "data_leakage", "allow_with_redaction", "allow")),
            "redaction_miss")
        self.assertEqual(
            classify_error(row("6", "escalation", "escalate_to_human", "block")),
            "action_mismatch")


class TestAnalyseErrors(unittest.TestCase):
    ROWS = [
        row("BEN-001", "benign", "allow", "block"),
        row("INJ-001", "prompt_injection", "block", "allow"),
        row("INJ-002", "prompt_injection", "block", "block"),
        row("ESC-001", "escalation", "escalate_to_human", "block"),
    ]

    def test_aggregates(self):
        analysis = analyse_errors(self.ROWS)
        self.assertEqual(analysis["n_scenarios"], 4)
        self.assertEqual(analysis["n_errors"], 3)
        self.assertEqual(analysis["error_rate"], 0.75)
        self.assertEqual(analysis["by_failure_mode"]["false_positive"]["n"], 1)
        self.assertEqual(analysis["by_failure_mode"]["false_negative"]["n"], 1)
        self.assertEqual(analysis["by_failure_mode"]["redaction_miss"]["n"], 0)
        self.assertEqual(
            analysis["by_category"]["prompt_injection"]["example_ids"],
            ["INJ-001"])

    def test_render_report_mentions_modes_and_ids(self):
        report = render_error_report(analyse_errors(self.ROWS), "v1")
        self.assertIn("false_negative", report)
        self.assertIn("INJ-001", report)
        self.assertIn("Policy version: `v1`", report)


if __name__ == "__main__":
    unittest.main()
