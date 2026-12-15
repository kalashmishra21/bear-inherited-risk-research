"""Offline synthetic sharing oracle; not executed by the agent."""

import json
import unittest
from pathlib import Path

from bear_research.lockfile import resolve_lockfile
from bear_research.shared import shared_versions


FIXTURE = Path(__file__).parent / "fixtures" / "hoisted-nested-v3.json"


class SharedTests(unittest.TestCase):
    def test_counts_distinct_roots_not_instances(self):
        first = json.loads(FIXTURE.read_text())
        second = json.loads(FIXTURE.read_text())
        second["name"] = second["packages"][""]["name"] = "second-synthetic-app"
        del second["packages"]["node_modules/b"]["dependencies"]["dup"]
        del second["packages"]["node_modules/b/node_modules/dup"]
        a = resolve_lockfile(json.dumps(first).encode())
        b = resolve_lockfile(json.dumps(second).encode())
        result = shared_versions([("root-a", a), ("root-b", b), ("root-a", a)])
        self.assertEqual(2, result["sampled_roots"])
        self.assertEqual(0, result["partial_roots"])
        shared = {item["purl"]: item for item in result["shared_versions"]}
        self.assertEqual(2, shared["pkg:npm/shared@1.0.0"]["root_count"])
        self.assertEqual(2, shared["pkg:npm/dup@1.0.0"]["root_count"])
        self.assertNotIn("pkg:npm/dup@2.0.0", shared)

    def test_identical_dependency_tables_share_nested_version(self):
        first = json.loads(FIXTURE.read_text())
        second = json.loads(FIXTURE.read_text())
        second["name"] = second["packages"][""]["name"] = "second-synthetic-app"
        a = resolve_lockfile(json.dumps(first).encode())
        b = resolve_lockfile(json.dumps(second).encode())
        shared = {item["purl"]: item for item in shared_versions([("root-a", a), ("root-b", b)])["shared_versions"]}
        self.assertEqual(2, shared["pkg:npm/dup@2.0.0"]["root_count"])
        self.assertEqual(["root-a", "root-b"], shared["pkg:npm/dup@2.0.0"]["root_ids"])

    def test_partial_coverage_is_reported(self):
        payload = json.loads(FIXTURE.read_text())
        payload["packages"][""]["dependencies"]["absent"] = "1.0.0"
        result = shared_versions([("root-a", resolve_lockfile(json.dumps(payload).encode()))])
        self.assertEqual(1, result["partial_roots"])
        self.assertEqual([], result["shared_versions"])

    def test_conflicting_snapshot_for_same_root_rejected(self):
        first = resolve_lockfile(FIXTURE.read_bytes())
        changed = json.loads(FIXTURE.read_text())
        changed["packages"]["node_modules/a"]["version"] = "1.0.1"
        second = resolve_lockfile(json.dumps(changed).encode())
        with self.assertRaises(ValueError):
            shared_versions([("root-a", first), ("root-a", second)])

    def test_missing_nodes_cannot_count_as_complete(self):
        graph = resolve_lockfile(FIXTURE.read_bytes())
        del graph["nodes"]
        with self.assertRaises(ValueError):
            shared_versions([("root-a", graph)])

    def test_malformed_depth_cannot_silently_undercount(self):
        graph = resolve_lockfile(FIXTURE.read_bytes())
        graph["nodes"][1]["depth"] = "2"
        with self.assertRaises(ValueError):
            shared_versions([("root-a", graph)])


if __name__ == "__main__":
    unittest.main()
