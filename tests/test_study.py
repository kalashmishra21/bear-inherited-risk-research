"""Synthetic root-level Q1–Q3 aggregation oracles; human execution only."""

import unittest

from bear_research.study import summarize_study


def analysis(*, root_status, graph_status="complete", weak=None, unknown=None, synthetic=False):
    return {
        "schema_version": 1,
        "fixture_kind": "SYNTHETIC_ONLY_NOT_OBSERVED" if synthetic else "OBSERVED_CLAIM_USER_SUPPLIED",
        "graph_completeness": graph_status,
        "q1": {"unmapped_dependency_versions": 0, "repositories_with_check_lists": 2,
               "checks": {"Pinned-Dependencies": {
            "eligible_repositories": 2, "evaluated_repositories": 1,
            "inconclusive_repositories": 1, "missing_repositories": 0,
            "low_repositories": 1,
        }}},
        "q2": {"root_status": root_status, "root_threshold_exploratory": 7.0,
               "weak_threshold_exploratory": 5.0,
               "inheritance_evaluated": root_status == "well_scored",
               "weak_dependency_repositories": {"direct": weak or [], "transitive": []} if root_status == "well_scored" else None,
               "unknown_dependency_repositories": {"direct": unknown or [], "transitive": []} if root_status == "well_scored" else None},
        "osv": {"dependency_versions": 3, "complete_queries": 1,
                "partial_queries": 1, "unknown_queries": 1},
    }


class StudyTests(unittest.TestCase):
    def test_root_denominators_and_unknown_are_separate(self):
        summaries = [("r1", analysis(root_status="well_scored", weak=["github.com/x/y"])),
                     ("r2", analysis(root_status="well_scored", unknown=["github.com/a/b"])),
                     ("r3", analysis(root_status="unknown_scorecard"))]
        result = summarize_study(summaries, {"sampled_roots": 3, "shared_package_versions": [],
                                             "shared_repositories": []})
        self.assertEqual(3, result["root_count"])
        self.assertEqual(2, result["q2"]["well_scored_roots"])
        self.assertEqual(1, result["q2"]["observed_weak_roots"])
        self.assertEqual(1, result["q2"]["observed_weak_direct_roots"])
        self.assertEqual(0, result["q2"]["observed_weak_transitive_roots"])
        self.assertEqual(1, result["q2"]["unknown_direct_evidence_roots"])
        self.assertEqual(1, result["q2"]["unknown_dependency_evidence_roots"])
        self.assertEqual(3, result["q1"]["checks"]["Pinned-Dependencies"]["evaluated_root_repository_observations"])
        self.assertEqual(3, result["osv_coverage"]["unknown_queries"])

    def test_partial_graph_never_counts_as_no_weak(self):
        result = summarize_study([("r", analysis(root_status="well_scored", graph_status="partial"))],
                                 {"sampled_roots": 1, "shared_package_versions": [], "shared_repositories": []})
        self.assertEqual(1, result["q2"]["partial_graph_roots"])
        self.assertEqual(0, result["q2"]["observed_no_weak_with_complete_coverage_roots"])

    def test_synthetic_input_rejected_for_empirical_mode(self):
        with self.assertRaises(ValueError):
            summarize_study([("r", analysis(root_status="well_scored", synthetic=True))],
                            {"sampled_roots": 1, "shared_package_versions": [], "shared_repositories": []},
                            empirical=True)

    def test_check_absent_from_one_root_counts_as_missing_coverage(self):
        first = analysis(root_status="unknown_scorecard")
        second = analysis(root_status="unknown_scorecard")
        second["q1"]["checks"] = {}
        result = summarize_study([("first", first), ("second", second)],
                                 {"sampled_roots": 2, "shared_package_versions": [], "shared_repositories": []})
        counts = result["q1"]["checks"]["Pinned-Dependencies"]
        self.assertEqual(2, counts["missing_root_repository_observations"])
        self.assertEqual(4, counts["eligible_root_repository_observations"])

    def test_mixed_scorecard_versions_are_visible_in_study(self):
        first = analysis(root_status="well_scored")
        second = analysis(root_status="well_scored")
        first["q1"]["scorecard_versions_with_check_lists"] = {"v5.6.0": 2}
        second["q1"]["scorecard_versions_with_check_lists"] = {"v5.7.0": 2}
        result = summarize_study([("first", first), ("second", second)],
                                 {"sampled_roots": 2, "shared_package_versions": [],
                                  "shared_repositories": []})
        self.assertTrue(result["q1"]["mixed_scorecard_versions"])
        self.assertEqual({"v5.6.0": 2, "v5.7.0": 2},
                         result["q1"]["scorecard_version_root_repository_observations"])


if __name__ == "__main__":
    unittest.main()
