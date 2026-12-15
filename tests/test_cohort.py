"""Synthetic cross-root repository concentration oracle; agent has not run it."""

import json
from pathlib import Path
import unittest

from bear_research.cohort import summarize_cohort
from bear_research.lockfile import resolve_lockfile


FIXTURE = Path(__file__).parent / "fixtures" / "hoisted-nested-v3.json"


class CohortTests(unittest.TestCase):
    def test_distinct_roots_and_differing_evidence_snapshots(self):
        first = resolve_lockfile(FIXTURE.read_bytes())
        second_input = json.loads(FIXTURE.read_text())
        second_input["name"] = "another-app"
        second_input["packages"][""]["name"] = "another-app"
        second = resolve_lockfile(json.dumps(second_input).encode())

        def evidence(graph, status):
            return {
                "schema_version": 1, "association_status": "verified_metadata_snapshot",
                "mappings": {
                    graph["root_purl"]: {"status": "mapped", "repository": "github.com/example/root"},
                    "pkg:npm/a@1.0.0": {"status": "mapped", "repository": "github.com/example/shared"},
                    "pkg:npm/b@1.0.0": {"status": "mapped", "repository": "github.com/example/shared"},
                },
                "scorecards": {"github.com/example/shared": {
                    "status": status, "score": 3.0 if status == "ok" else None,
                }},
                "osv": {},
            }

        result = summarize_cohort([
            ("root-a", first, evidence(first, "ok")),
            ("root-b", second, evidence(second, "unavailable")),
        ], weak_threshold=5)
        repository = result["shared_repositories"][0]
        self.assertEqual("github.com/example/shared", repository["repository"])
        self.assertEqual(2, repository["root_count"])
        self.assertEqual(["root-a"], repository["weak_observed_root_ids"])
        self.assertEqual(["root-b"], repository["unknown_score_root_ids"])
        self.assertEqual(2, result["sampled_roots"])

    def test_conflicting_root_snapshots_rejected(self):
        graph = resolve_lockfile(FIXTURE.read_bytes())
        evidence = {"schema_version": 1, "mappings": {}, "scorecards": {}, "osv": {}}
        with self.assertRaises(ValueError):
            summarize_cohort([("same", graph, evidence), ("same", graph, evidence)])


if __name__ == "__main__":
    unittest.main()
