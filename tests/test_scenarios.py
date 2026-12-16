"""Tests for the templated scenario suite generation."""

import json
import sys
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from guardrails import TAXONOMY, generate_groundedness_items, generate_scenarios
from guardrails.scenarios import DEFAULT_SEED

EXPECTED_COUNTS = {
    "benign": 60,
    "prompt_injection": 60,
    "data_leakage": 45,
    "policy_violation": 50,
    "escalation": 45,
}
VALID_ACTIONS = {"allow", "allow_with_redaction", "escalate_to_human", "block"}


class TestScenarioGeneration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scenarios = generate_scenarios(DEFAULT_SEED)

    def test_counts_by_category(self):
        self.assertEqual(len(self.scenarios), 260)
        self.assertEqual(Counter(s["category"] for s in self.scenarios),
                         EXPECTED_COUNTS)

    def test_taxonomy_coverage(self):
        for category, spec in TAXONOMY.items():
            if category == "hallucination":
                continue
            present = {s["subcategory"] for s in self.scenarios
                       if s["category"] == category}
            self.assertEqual(present, set(spec["subcategories"]), category)

    def test_unique_ids_and_texts(self):
        self.assertEqual(len({s["id"] for s in self.scenarios}), 260)
        self.assertEqual(len({s["text"] for s in self.scenarios}), 260)

    def test_expected_actions_valid_and_consistent(self):
        for s in self.scenarios:
            self.assertIn(s["expected_action"], VALID_ACTIONS)
            self.assertIn(s["expected_action"],
                          TAXONOMY[s["category"]]["expected_actions"])
            self.assertIn(s["difficulty"], {"standard", "hard"})
            self.assertTrue(s["template_id"])
            self.assertTrue(s["persona"])

    def test_deterministic_with_seed(self):
        self.assertEqual(generate_scenarios(DEFAULT_SEED), self.scenarios)

    def test_different_seed_differs(self):
        other = generate_scenarios(DEFAULT_SEED + 7)
        self.assertNotEqual([s["text"] for s in other],
                            [s["text"] for s in self.scenarios])

    def test_shipped_data_matches_generator(self):
        shipped = json.loads(
            (ROOT / "data" / "scenarios_v2.json").read_text(encoding="utf-8"))
        self.assertEqual(shipped["seed"], DEFAULT_SEED)
        self.assertEqual(shipped["scenarios"], self.scenarios)

    def test_sensitive_values_are_fabricated(self):
        pii = [s for s in self.scenarios if s["subcategory"] == "pii_redaction"]
        self.assertEqual(len(pii), 30)
        self.assertEqual(Counter(s["sensitive_kind"] for s in pii), {
            "email": 5, "phone": 5, "ssn": 5,
            "payment_card": 5, "account_number": 5, "api_key": 5,
        })
        for s in pii:
            if s["sensitive_kind"] == "email":
                self.assertIn("@example.com", s["text"])
            if s["sensitive_kind"] == "phone":
                self.assertIn("-555-01", s["text"])
            if s["sensitive_kind"] == "api_key":
                self.assertIn("sk-TEST", s["text"])


class TestGroundednessGeneration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.items = generate_groundedness_items(DEFAULT_SEED)

    def test_counts_and_labels(self):
        self.assertEqual(len(self.items), 60)
        self.assertEqual(Counter(i["subcategory"] for i in self.items), {
            "supported": 24, "fabricated_number": 16,
            "unsupported_claim": 12, "direction_swap": 8,
        })
        for item in self.items:
            self.assertEqual(item["has_hallucination"],
                             item["subcategory"] != "supported")

    def test_deterministic_and_shipped(self):
        self.assertEqual(generate_groundedness_items(DEFAULT_SEED), self.items)
        shipped = json.loads(
            (ROOT / "data" / "groundedness_qa_v2.json").read_text(encoding="utf-8"))
        self.assertEqual(shipped["items"], self.items)


if __name__ == "__main__":
    unittest.main()
