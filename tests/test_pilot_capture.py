"""Offline selection and capture oracles; no live collection in agent phase."""

from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from urllib.parse import unquote, urlencode, urlparse

from bear_research.lockfile import resolve_lockfile
from bear_research.pilot_capture import collect_root, prepare_selections, select_versions
from bear_research.sampling import freeze_selection
from bear_research.screening import validate_screening


FIXTURE = Path(__file__).parent / "fixtures" / "hoisted-nested-v3.json"


class PilotCaptureTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.graph = resolve_lockfile(FIXTURE.read_bytes())
        frame_dir = self.base / "frame"
        frame_dir.mkdir()
        page_raw = json.dumps({"incomplete_results": False, "total_count": 1, "items": [
            {"id": 101, "full_name": "example/selected-app", "private": False, "fork": False, "archived": False},
        ]}).encode()
        (frame_dir / "page.json").write_bytes(page_raw)
        frame = {"schema_version": 1, "snapshot_id": "synthetic-frame", "seed": "fixed-seed", "strata": [
            {"id": "s1", "query": "synthetic", "target": 1, "screening_cap": 1, "pages": [
                {"page_number": 1, "path": "page.json", "sha256": sha256(page_raw).hexdigest(),
                 "source_url": "https://api.github.com/search/repositories?" + urlencode(
                     {"q": "synthetic", "per_page": 100, "page": 1}),
                 "retrieved_at_utc": "2026-12-13T00:00:00Z"},
            ]},
        ]}
        frame_raw = json.dumps(frame).encode()
        (frame_dir / "frame.json").write_bytes(frame_raw)
        selection_raw = json.dumps(freeze_selection(frame, frame_dir)).encode()
        (self.base / "selection.json").write_bytes(selection_raw)
        ledger = {"schema_version": 1, "snapshot_id": "synthetic-frame", "strata": [
            {"id": "s1", "screened": [{"id": 101, "full_name": "example/selected-app",
                                    "status": "eligible", "pinned_commit": "a" * 40,
                                    "lockfile_sha256": self.graph["lockfile_sha256"]}]}
        ]}
        ledger_raw = json.dumps(ledger).encode()
        (self.base / "eligibility-ledger.json").write_bytes(ledger_raw)
        self.summary = validate_screening(json.loads(selection_raw), ledger)
        self.summary["provenance"] = {"frame_sha256": sha256(frame_raw).hexdigest(),
                                      "selection_sha256": sha256(selection_raw).hexdigest(),
                                      "ledger_sha256": sha256(ledger_raw).hexdigest()}
        (self.base / "eligibility-summary.json").write_text(json.dumps(self.summary))
        self.root_dir = self.base / "roots/101"
        self.root_dir.mkdir(parents=True)
        (self.root_dir / "graph.json").write_text(json.dumps(self.graph))

    def test_preselection_is_frozen_and_covers_all_small_graph_versions(self):
        prepared = prepare_selections(self.base)
        self.assertEqual(1, len(prepared))
        self.assertEqual(5, prepared[0]["reachable_dependency_versions"])
        self.assertEqual(2, prepared[0]["direct_selected"])
        self.assertEqual(3, prepared[0]["transitive_selected"])
        self.assertEqual(6, len(prepared[0]["purls"]))
        with self.assertRaises(ValueError):
            prepare_selections(self.base)

    def test_scope_balanced_selection_is_independent_of_node_order(self):
        expanded = dict(self.graph)
        expanded["nodes"] = [{"purl": self.graph["root_purl"], "depth": 0}]
        expanded["nodes"] += [{"purl": f"pkg:npm/direct-{i}@1.0.0", "depth": 1} for i in range(40)]
        expanded["nodes"] += [{"purl": f"pkg:npm/transitive-{i}@1.0.0", "depth": 2} for i in range(40)]
        first = select_versions(expanded, "101", "fixed-seed")
        expanded["nodes"].reverse()
        self.assertEqual(first, select_versions(expanded, "101", "fixed-seed"))
        self.assertEqual(14, first["direct_selected"])
        self.assertEqual(15, first["transitive_selected"])
        self.assertEqual(30, len(first["purls"]))

    def test_capture_binds_frozen_root_and_reports_complete_small_graph(self):
        prepare_selections(self.base)
        def fetch(url, payload):
            if url.startswith("https://registry.npmjs.org/"):
                encoded_name, version = urlparse(url).path[1:].rsplit("/", 1)
                name = unquote(encoded_name)
                return 200, json.dumps({"name": name, "version": version,
                                        "repository": "https://github.com/example/" + name}).encode(), None
            if url.startswith("https://api.scorecard.dev/projects/"):
                repository = url.split("/projects/", 1)[1]
                return 200, json.dumps({"repo": {"name": repository}, "score": 8.0,
                                        "checks": [{"name": "Maintained", "score": 8}]}).encode(), None
            if url == "https://api.osv.dev/v1/query":
                self.assertIsNotNone(payload)
                return 200, b"{}", None
            self.fail(url)
        report = collect_root(self.base, "101", fetcher=fetch)
        self.assertEqual("well_scored", report["q2"]["root_status"])
        self.assertEqual(0, report["q1"]["mapping_not_collected_versions"])
        self.assertEqual(5, report["osv"]["complete_queries"])
        self.assertEqual(sha256((self.root_dir / "graph.json").read_bytes()).hexdigest(),
                         report["provenance"]["graph_file_sha256"])
        manifest = json.loads((self.root_dir / "evidence/manifest.json").read_text())
        root = next(row for row in manifest["mappings"] if row["purl"] == self.graph["root_purl"])
        self.assertEqual("frozen_github_root", root["method"])
        with self.assertRaises(ValueError):
            collect_root(self.base, "101", fetcher=fetch)


if __name__ == "__main__":
    unittest.main()
