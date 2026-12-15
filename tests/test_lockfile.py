"""Offline synthetic fixtures; agent has not executed these tests."""

import json
import unittest
from pathlib import Path

from bear_research.lockfile import LockfileError, resolve_lockfile


FIXTURE = Path(__file__).parent / "fixtures" / "hoisted-nested-v3.json"


class LockfileTests(unittest.TestCase):
    def test_hoisted_nested_and_depth(self):
        graph = resolve_lockfile(FIXTURE.read_bytes(), include_dev=True)
        self.assertEqual("complete", graph["completeness"])
        edges = {(e["from"], e["to"], e["scope"]) for e in graph["edges"]}
        self.assertIn(("node_modules/a", "node_modules/shared", "runtime"), edges)
        self.assertIn(("node_modules/b", "node_modules/shared", "runtime"), edges)
        self.assertIn(("node_modules/a", "node_modules/dup", "runtime"), edges)
        self.assertIn(("node_modules/b", "node_modules/b/node_modules/dup", "runtime"), edges)
        self.assertIn(("", "node_modules/devtool", "development"), edges)
        nodes = {n["path"]: n for n in graph["nodes"]}
        self.assertEqual(1, nodes["node_modules/a"]["depth"])
        self.assertEqual(2, nodes["node_modules/shared"]["depth"])
        self.assertEqual("pkg:npm/dup@2.0.0", nodes["node_modules/b/node_modules/dup"]["purl"])
        self.assertEqual(7, len(nodes))

    def test_dev_exclusion_keeps_instance_unreachable(self):
        graph = resolve_lockfile(FIXTURE.read_bytes(), include_dev=False)
        self.assertIsNone(next(n for n in graph["nodes"] if n["path"] == "node_modules/devtool")["depth"])
        self.assertFalse(any(e["to"] == "node_modules/devtool" for e in graph["edges"]))

    def test_missing_requirement_is_not_empty_graph(self):
        payload = json.loads(FIXTURE.read_text())
        payload["packages"][""]["dependencies"]["absent"] = "1.0.0"
        graph = resolve_lockfile(json.dumps(payload).encode())
        self.assertEqual("partial", graph["completeness"])
        self.assertEqual("missing_target", graph["unresolved"][0]["reason"])

    def test_peer_is_explicitly_unresolved(self):
        payload = json.loads(FIXTURE.read_text())
        payload["packages"]["node_modules/a"]["peerDependencies"] = {"peer": "^1"}
        graph = resolve_lockfile(json.dumps(payload).encode())
        self.assertEqual("partial", graph["completeness"])
        self.assertIn("peer_requirement_not_inferred", {item["reason"] for item in graph["unresolved"]})

    def test_links_and_older_format_are_rejected(self):
        payload = json.loads(FIXTURE.read_text())
        payload["lockfileVersion"] = 2
        with self.assertRaises(LockfileError):
            resolve_lockfile(json.dumps(payload).encode())
        payload["lockfileVersion"] = 3
        payload["packages"]["node_modules/a"]["link"] = True
        with self.assertRaises(LockfileError):
            resolve_lockfile(json.dumps(payload).encode())

    def test_serialization_is_deterministic(self):
        first = resolve_lockfile(FIXTURE.read_bytes())
        second = resolve_lockfile(FIXTURE.read_bytes())
        self.assertEqual(first, second)
        self.assertEqual(json.dumps(first, sort_keys=True), json.dumps(second, sort_keys=True))

    def test_scoped_alias_preserves_installed_and_package_names(self):
        payload = json.loads(FIXTURE.read_text())
        payload["packages"][""]["dependencies"]["alias"] = "npm:@Scope/Real@1.0.0"
        payload["packages"]["node_modules/alias"] = {"name": "@Scope/Real", "version": "1.0.0"}
        graph = resolve_lockfile(json.dumps(payload).encode())
        node = next(n for n in graph["nodes"] if n["path"] == "node_modules/alias")
        self.assertEqual("pkg:npm/%40Scope/Real@1.0.0", node["purl"])
        self.assertTrue(any(e["requested_name"] == "alias" and e["to"] == "node_modules/alias" for e in graph["edges"]))

    def test_invalid_nested_path_rejected(self):
        payload = json.loads(FIXTURE.read_text())
        payload["packages"]["node_modules/a/lib/node_modules/x"] = {"version": "1.0.0"}
        with self.assertRaises(LockfileError):
            resolve_lockfile(json.dumps(payload).encode())

    def test_local_source_rejected(self):
        payload = json.loads(FIXTURE.read_text())
        payload["packages"]["node_modules/a"]["resolved"] = "file:../a"
        with self.assertRaises(LockfileError):
            resolve_lockfile(json.dumps(payload).encode())

    def test_context_is_explicit_and_checked(self):
        context = {
            "source_url": "https://example.invalid/project",
            "source_revision": "0123456789abcdef",
            "retrieved_at_utc": "2026-12-13T00:00:00Z",
            "npm_version": "11.20.0",
            "node_version": "26.13.1",
            "os": "linux",
            "architecture": "x64",
            "registry_host": "registry.npmjs.org",
            "install_flags": [],
        }
        graph = resolve_lockfile(FIXTURE.read_bytes(), resolution_context=context)
        self.assertEqual("user_supplied_unverified", graph["resolution_context"]["status"])
        self.assertEqual("registry.npmjs.org", graph["resolution_context"]["registry_host"])
        with self.assertRaises(LockfileError):
            resolve_lockfile(FIXTURE.read_bytes(), resolution_context={"npm_version": "11"})

    def test_cycle_has_finite_shortest_depths(self):
        payload = json.loads(FIXTURE.read_text())
        payload["packages"]["node_modules/a"]["dependencies"]["b"] = "1.0.0"
        payload["packages"]["node_modules/b"]["dependencies"]["a"] = "1.0.0"
        graph = resolve_lockfile(json.dumps(payload).encode())
        nodes = {node["path"]: node for node in graph["nodes"]}
        self.assertEqual(1, nodes["node_modules/a"]["depth"])
        self.assertEqual(1, nodes["node_modules/b"]["depth"])
        self.assertIn(("node_modules/b", "node_modules/a"), {(e["from"], e["to"]) for e in graph["edges"]})


if __name__ == "__main__":
    unittest.main()
