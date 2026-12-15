"""Synthetic oracle for the narrow native npm direct-dependency comparison."""

import json
from pathlib import Path
import unittest

from bear_research.lockfile import resolve_lockfile
from bear_research.native_compare import compare_direct


FIXTURE = Path(__file__).parent / "fixtures" / "hoisted-nested-v3.json"


class NativeCompareTests(unittest.TestCase):
    def test_equal_direct_production_package_versions(self):
        graph = resolve_lockfile(FIXTURE.read_bytes())
        result = compare_direct(graph, [
            {"name": "a", "version": "1.0.0"},
            {"name": "b", "version": "1.0.0"},
        ])
        self.assertEqual([], result["only_in_lockfile_graph"])
        self.assertEqual([], result["only_in_native_query"])
        self.assertEqual("agreement_on_direct_name_version_pairs", result["comparison_status"])

    def test_missing_native_direct_dependency_is_visible(self):
        graph = resolve_lockfile(FIXTURE.read_bytes())
        result = compare_direct(graph, [{"name": "a", "version": "1.0.0"}])
        self.assertEqual(["b@1.0.0"], result["only_in_lockfile_graph"])
        self.assertEqual("disagreement_needs_investigation", result["comparison_status"])

    def test_malformed_native_response_rejected(self):
        graph = resolve_lockfile(FIXTURE.read_bytes())
        with self.assertRaises(ValueError):
            compare_direct(graph, [{"name": "a"}])

    def test_partial_graph_cannot_claim_agreement(self):
        payload = json.loads(FIXTURE.read_text())
        payload["packages"][""]["dependencies"]["missing"] = "1.0.0"
        graph = resolve_lockfile(json.dumps(payload).encode())
        result = compare_direct(graph, [
            {"name": "a", "version": "1.0.0"},
            {"name": "b", "version": "1.0.0"},
        ])
        self.assertEqual("partial_graph_cannot_establish_agreement", result["comparison_status"])


if __name__ == "__main__":
    unittest.main()
