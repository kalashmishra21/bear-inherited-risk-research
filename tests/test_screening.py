"""Synthetic eligibility-ledger ordering and attrition oracles."""

import unittest

from bear_research.screening import validate_screening


class ScreeningTests(unittest.TestCase):
    def setUp(self):
        self.selection = {"schema_version": 1, "snapshot_id": "synthetic-frame", "strata": [
            {"id": "s1", "target_eligible_roots": 1, "screening_cap": 2,
             "full_order": [{"id": 101, "full_name": "example/one"},
                            {"id": 102, "full_name": "example/two"}]},
        ]}
        self.ledger = {"schema_version": 1, "snapshot_id": "synthetic-frame", "strata": [
            {"id": "s1", "screened": [
                {"id": 101, "full_name": "example/one", "status": "excluded",
                 "reason": "missing_root_lockfile", "pinned_commit": "a" * 40},
                {"id": 102, "full_name": "example/two", "status": "eligible",
                 "pinned_commit": "b" * 40, "lockfile_sha256": "c" * 64},
            ]},
        ]}

    def test_prefix_screening_and_eligible_result(self):
        result = validate_screening(self.selection, self.ledger)
        self.assertEqual(1, result["strata"][0]["achieved_eligible_roots"])
        self.assertEqual([102], [row["id"] for row in result["strata"][0]["eligible_roots"]])

    def test_out_of_order_screening_rejected(self):
        self.ledger["strata"][0]["screened"].reverse()
        with self.assertRaises(ValueError):
            validate_screening(self.selection, self.ledger)

    def test_security_outcome_cannot_enter_eligibility_ledger(self):
        self.ledger["strata"][0]["screened"][0]["scorecard_score"] = 9.5
        with self.assertRaises(ValueError):
            validate_screening(self.selection, self.ledger)

    def test_inaccessible_commit_can_be_recorded_without_a_sha(self):
        self.ledger["strata"][0]["screened"] = [
            {"id": 101, "full_name": "example/one", "status": "excluded",
             "reason": "inaccessible_pinned_commit", "pinned_commit": None},
        ]
        result = validate_screening(self.selection, self.ledger)
        self.assertFalse(result["strata"][0]["screening_complete"])


if __name__ == "__main__":
    unittest.main()
