"""Synthetic CycloneDX export oracles; unrun by the agent."""

import json
from pathlib import Path
import unittest

from bear_research.lockfile import resolve_lockfile
from bear_research.sbom import to_cyclonedx


FIXTURE = Path(__file__).parent / "fixtures" / "hoisted-nested-v3.json"


class SbomTests(unittest.TestCase):
    def test_edges_and_references_remain_distinct(self):
        graph = resolve_lockfile(FIXTURE.read_bytes())
        bom = to_cyclonedx(graph)
        self.assertEqual("CycloneDX", bom["bomFormat"])
        self.assertEqual("1.6", bom["specVersion"])
        root = bom["metadata"]["component"]["bom-ref"]
        dependencies = {item["ref"]: item["dependsOn"] for item in bom["dependencies"]}
        self.assertEqual(6, len(dependencies))
        self.assertEqual(2, len(dependencies[root]))
        self.assertEqual(len(dependencies), len(set(dependencies)))

    def test_same_purl_at_two_paths_keeps_two_components(self):
        payload = json.loads(FIXTURE.read_text())
        payload["packages"]["node_modules/a/node_modules/shared"] = {"version": "1.0.0"}
        bom = to_cyclonedx(resolve_lockfile(json.dumps(payload).encode()))
        matches = [item for item in bom["components"] if item["purl"] == "pkg:npm/shared@1.0.0"]
        self.assertEqual(2, len(matches))
        self.assertNotEqual(matches[0]["bom-ref"], matches[1]["bom-ref"])

    def test_partial_graph_cannot_be_exported_as_complete_sbom(self):
        payload = json.loads(FIXTURE.read_text())
        payload["packages"][""]["dependencies"]["absent"] = "1.0.0"
        with self.assertRaises(ValueError):
            to_cyclonedx(resolve_lockfile(json.dumps(payload).encode()))


if __name__ == "__main__":
    unittest.main()
