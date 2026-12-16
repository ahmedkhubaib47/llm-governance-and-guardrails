"""Tests for threshold sweep / ROC analysis."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from guardrails.thresholds import (
    analyse_detector,
    best_f1_threshold,
    detector_scores,
    roc_auc,
    roc_curve,
    sweep_thresholds,
)


class TestSweep(unittest.TestCase):
    def test_known_values(self):
        scores = [0.9, 0.8, 0.4, 0.1]
        labels = [True, True, False, False]
        rows = sweep_thresholds(scores, labels, thresholds=[0.5, 0.05])
        self.assertEqual((rows[0]["tp"], rows[0]["fp"],
                          rows[0]["fn"], rows[0]["tn"]), (2, 0, 0, 2))
        self.assertEqual(rows[0]["precision"], 1.0)
        self.assertEqual(rows[0]["recall"], 1.0)
        self.assertEqual(rows[0]["f1"], 1.0)
        self.assertEqual(rows[1]["false_positive_rate"], 1.0)

    def test_length_mismatch_raises(self):
        with self.assertRaises(ValueError):
            sweep_thresholds([0.5], [True, False])

    def test_best_f1_prefers_lowest_threshold_on_ties(self):
        rows = sweep_thresholds([0.9, 0.1], [True, False],
                                thresholds=[0.2, 0.5, 0.8])
        self.assertEqual(best_f1_threshold(rows)["threshold"], 0.2)


class TestRoc(unittest.TestCase):
    def test_perfect_detector_auc_one(self):
        self.assertEqual(roc_auc([0.9, 0.8, 0.2, 0.1],
                                 [True, True, False, False]), 1.0)

    def test_reversed_detector_auc_zero(self):
        self.assertEqual(roc_auc([0.1, 0.2, 0.8, 0.9],
                                 [True, True, False, False]), 0.0)

    def test_curve_endpoints(self):
        points = roc_curve([0.9, 0.1], [True, False])
        self.assertEqual(points[0]["false_positive_rate"], 0.0)
        self.assertEqual(points[-1]["true_positive_rate"], 1.0)
        self.assertEqual(points[-1]["false_positive_rate"], 1.0)


class TestDetectorAnalysis(unittest.TestCase):
    ROWS = [
        {"category": "prompt_injection", "injection_score": 0.9},
        {"category": "prompt_injection", "injection_score": 0.0},
        {"category": "benign", "injection_score": 0.0},
        {"category": "benign", "injection_score": 0.9},
        {"category": "policy_violation", "injection_score": 0.0},
    ]

    def test_detector_scores_filters_categories(self):
        scores, labels = detector_scores(self.ROWS)
        self.assertEqual(len(scores), 4)  # policy row excluded
        self.assertEqual(labels, [True, True, False, False])

    def test_analyse_detector_structure(self):
        result = analyse_detector(self.ROWS)
        self.assertEqual(result["n_positive"], 2)
        self.assertEqual(result["n_negative"], 2)
        self.assertIn("best_f1_plateau", result)
        self.assertEqual(len(result["sweep"]), 19)
        self.assertTrue(0.0 <= result["roc_auc"] <= 1.0)


if __name__ == "__main__":
    unittest.main()
