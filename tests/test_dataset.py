"""Synthetic checksum-bound offline empirical replay oracles."""

from hashlib import sha256
import json
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
import unittest
from urllib.parse import urlencode

from bear_research.dataset import _validate_empirical_linkage, prepare_empirical_manifest, replay_dataset
from bear_research.lockfile import resolve_lockfile
from bear_research.pilot_capture import select_versions
from bear_research.screening import validate_screening
from bear_research.sampling import freeze_selection


FIXTURE = Path(__file__).parent / "fixtures" / "hoisted-nested-v3.json"
EVIDENCE = Path(__file__).parent / "fixtures" / "evidence" / "manifest.json"


class DatasetTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        graph_raw = (json.dumps(resolve_lockfile(FIXTURE.read_bytes()), sort_keys=True) + "\n").encode()
        evidence_raw = EVIDENCE.read_bytes()
        (self.base / "graph.json").write_bytes(graph_raw)
        (self.base / "evidence.json").write_bytes(evidence_raw)
        copytree(EVIDENCE.parent / "raw", self.base / "raw")
        self.manifest = {"schema_version": 1, "sample_kind": "integration",
                         "roots": [{"root_id": "synthetic-a",
                                    "graph": {"path": "graph.json", "sha256": sha256(graph_raw).hexdigest()},
                                    "evidence": {"path": "evidence.json", "sha256": sha256(evidence_raw).hexdigest()}}]}

    def _frozen_linkage(self, repository, lockfile_digest):
        frame_dir = self.base / "frame"
        frame_dir.mkdir(exist_ok=True)
        page_raw = json.dumps({"incomplete_results": False, "total_count": 1, "items": [
            {"id": 101, "full_name": repository, "private": False, "fork": False, "archived": False},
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
        selection = freeze_selection(frame, frame_dir)
        ledger = {"schema_version": 1, "snapshot_id": "synthetic-frame", "strata": [
            {"id": "s1", "screened": [{"id": 101, "full_name": repository, "status": "eligible",
                                    "pinned_commit": "a" * 40, "lockfile_sha256": lockfile_digest}]},
        ]}
        selection_raw = json.dumps(selection).encode()
        ledger_raw = json.dumps(ledger).encode()
        summary = validate_screening(selection, ledger)
        summary["provenance"] = {"frame_sha256": sha256(frame_raw).hexdigest(),
                                  "selection_sha256": sha256(selection_raw).hexdigest(),
                                  "ledger_sha256": sha256(ledger_raw).hexdigest()}
        summary_raw = json.dumps(summary).encode()
        (self.base / "selection.json").write_bytes(selection_raw)
        (self.base / "ledger.json").write_bytes(ledger_raw)
        (self.base / "eligibility.json").write_bytes(summary_raw)
        link = {"frame": {"path": "frame/frame.json", "sha256": sha256(frame_raw).hexdigest()},
                "selection": {"path": "selection.json", "sha256": sha256(selection_raw).hexdigest()},
                "eligibility_ledger": {"path": "ledger.json", "sha256": sha256(ledger_raw).hexdigest()},
                "eligibility_summary": {"path": "eligibility.json", "sha256": sha256(summary_raw).hexdigest()}}
        return link, summary_raw

    def test_checksum_bound_synthetic_replay(self):
        result = replay_dataset(self.manifest, self.base)
        self.assertEqual(1, result["study"]["root_count"])
        self.assertEqual(["synthetic-a"], result["study"]["synthetic_root_ids"])
        self.assertEqual("SYNTHETIC_ONLY_NOT_OBSERVED", result["roots"][0]["analysis"]["fixture_kind"])

    def test_modified_graph_checksum_rejected(self):
        self.manifest["roots"][0]["graph"]["sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            replay_dataset(self.manifest, self.base)

    def test_synthetic_root_rejected_from_empirical_mode(self):
        self.manifest["sample_kind"] = "frozen_frame_empirical"
        with self.assertRaises(ValueError):
            replay_dataset(self.manifest, self.base)

    def test_empirical_link_requires_exact_eligible_root_ids(self):
        link, _ = self._frozen_linkage("example/app", "b" * 64)
        result = _validate_empirical_linkage(link, self.base, {"101"})
        self.assertEqual(link["selection"]["sha256"], result["selection_sha256"])
        self.assertEqual("github.com/example/app", result["eligible_roots"]["101"]["repository"])
        with self.assertRaises(ValueError):
            _validate_empirical_linkage(link, self.base, {"102"})

    def test_empirical_link_rejects_summary_not_supported_by_ledger(self):
        link, _ = self._frozen_linkage("example/app", "b" * 64)
        summary = json.loads((self.base / "eligibility.json").read_text())
        summary["strata"][0]["eligible_roots"][0]["full_name"] = "example/other"
        raw = json.dumps(summary).encode()
        (self.base / "eligibility.json").write_bytes(raw)
        link["eligibility_summary"]["sha256"] = sha256(raw).hexdigest()
        with self.assertRaises(ValueError):
            _validate_empirical_linkage(link, self.base, {"101"})

    def _empirical_inputs(self):
        graph = json.loads((self.base / "graph.json").read_text())
        link, summary_raw = self._frozen_linkage("example/selected-app", graph["lockfile_sha256"])
        summary = json.loads(summary_raw)
        summary_digest = sha256(summary_raw).hexdigest()
        selected = select_versions(graph, "101", "fixed-seed")
        selected["graph_sha256"] = sha256((self.base / "graph.json").read_bytes()).hexdigest()
        selected_raw = json.dumps(selected).encode()
        (self.base / "evidence-selection.json").write_bytes(selected_raw)
        evidence = {"schema_version": 1, "fixture_kind": "OBSERVED_CLAIM_USER_SUPPLIED",
                    "graph_lockfile_sha256": graph["lockfile_sha256"],
                    "capture_selection": selected["purls"],
                    "mappings": [{"purl": graph["root_purl"], "status": "mapped",
                                  "repository": "github.com/example/selected-app",
                                  "method": "frozen_github_root",
                                  "source_url": "https://github.com/example/selected-app/tree/" + "a" * 40,
                                  "retrieved_at_utc": "2026-12-13T00:00:00Z",
                                  "source_sha256": summary_digest}] + [
                        {"purl": purl, "status": "unknown", "method": "synthetic-uncollected",
                         "source_url": "https://example.invalid/metadata", "retrieved_at_utc": "2026-12-13T00:00:00Z",
                         "source_sha256": "b" * 64}
                        for purl in selected["purls"] if purl != graph["root_purl"]],
                    "scorecards": [], "osv": []}
        evidence_raw = json.dumps(evidence).encode()
        (self.base / "evidence.json").write_bytes(evidence_raw)
        self.manifest = {"schema_version": 1, "sample_kind": "frozen_frame_empirical",
                         **link,
                         "roots": [{"root_id": "101", "graph": self.manifest["roots"][0]["graph"],
                                    "evidence_selection": {"path": "evidence-selection.json",
                                                           "sha256": sha256(selected_raw).hexdigest()},
                                    "evidence": {"path": "evidence.json", "sha256": sha256(evidence_raw).hexdigest()}}]}
        return evidence, summary

    def test_empirical_root_is_bound_to_frozen_github_repository(self):
        self._empirical_inputs()
        result = replay_dataset(self.manifest, self.base)
        self.assertEqual("unknown_scorecard", result["roots"][0]["analysis"]["q2"]["root_status"])
        self.assertEqual("github.com/example/selected-app",
                         result["provenance"]["frozen_frame_linkage"]["eligible_roots"]["101"]["repository"])

    def test_empirical_root_preserves_frozen_github_spelling(self):
        evidence, _ = self._empirical_inputs()
        ledger = json.loads((self.base / "ledger.json").read_text())
        ledger["strata"][0]["screened"][0]["full_name"] = "Example/Selected-App"
        frame = json.loads((self.base / "frame/frame.json").read_text())
        page = json.loads((self.base / "frame/page.json").read_text())
        page["items"][0]["full_name"] = "Example/Selected-App"
        page_raw = json.dumps(page).encode()
        (self.base / "frame/page.json").write_bytes(page_raw)
        frame["strata"][0]["pages"][0]["sha256"] = sha256(page_raw).hexdigest()
        frame_raw = json.dumps(frame).encode()
        (self.base / "frame/frame.json").write_bytes(frame_raw)
        selection = freeze_selection(frame, self.base / "frame")
        selection_raw = json.dumps(selection).encode()
        ledger_raw = json.dumps(ledger).encode()
        (self.base / "selection.json").write_bytes(selection_raw)
        (self.base / "ledger.json").write_bytes(ledger_raw)
        summary = validate_screening(selection, ledger)
        summary["provenance"] = {"frame_sha256": sha256(frame_raw).hexdigest(),
                                  "selection_sha256": sha256(selection_raw).hexdigest(),
                                  "ledger_sha256": sha256(ledger_raw).hexdigest()}
        summary_raw = json.dumps(summary).encode()
        (self.base / "eligibility.json").write_bytes(summary_raw)
        evidence["mappings"][0]["repository"] = "github.com/Example/Selected-App"
        evidence["mappings"][0]["source_url"] = "https://github.com/Example/Selected-App/tree/" + "a" * 40
        evidence["mappings"][0]["source_sha256"] = sha256(summary_raw).hexdigest()
        evidence_raw = json.dumps(evidence).encode()
        (self.base / "evidence.json").write_bytes(evidence_raw)
        for key, raw in (("frame", frame_raw), ("selection", selection_raw),
                         ("eligibility_ledger", ledger_raw), ("eligibility_summary", summary_raw)):
            self.manifest[key]["sha256"] = sha256(raw).hexdigest()
        self.manifest["roots"][0]["evidence"]["sha256"] = sha256(evidence_raw).hexdigest()
        result = replay_dataset(self.manifest, self.base)
        self.assertEqual("github.com/example/selected-app",
                         result["provenance"]["frozen_frame_linkage"]["eligible_roots"]["101"]["repository"])

    def test_empirical_root_rejects_unrelated_npm_repository(self):
        evidence, _ = self._empirical_inputs()
        evidence["mappings"][0]["repository"] = "github.com/example/unrelated"
        raw = json.dumps(evidence).encode()
        (self.base / "evidence.json").write_bytes(raw)
        self.manifest["roots"][0]["evidence"]["sha256"] = sha256(raw).hexdigest()
        with self.assertRaises(ValueError):
            replay_dataset(self.manifest, self.base)

    def test_empirical_evidence_selection_cannot_change_after_capture(self):
        self._empirical_inputs()
        evidence = json.loads((self.base / "evidence.json").read_text())
        evidence["capture_selection"] = [self.manifest["roots"][0]["root_id"]]
        raw = json.dumps(evidence).encode()
        (self.base / "evidence.json").write_bytes(raw)
        self.manifest["roots"][0]["evidence"]["sha256"] = sha256(raw).hexdigest()
        with self.assertRaises(ValueError):
            replay_dataset(self.manifest, self.base)

    def test_prepare_manifest_binds_all_frozen_inputs(self):
        self._empirical_inputs()
        (self.base / "eligibility-ledger.json").write_bytes((self.base / "ledger.json").read_bytes())
        (self.base / "eligibility-summary.json").write_bytes((self.base / "eligibility.json").read_bytes())
        root = self.base / "roots/101/evidence"
        root.mkdir(parents=True)
        (root.parent / "graph.json").write_bytes((self.base / "graph.json").read_bytes())
        (root.parent / "evidence-selection.json").write_bytes((self.base / "evidence-selection.json").read_bytes())
        (root / "manifest.json").write_bytes((self.base / "evidence.json").read_bytes())
        result = prepare_empirical_manifest(self.base)
        self.assertEqual(["101"], [row["root_id"] for row in result["roots"]])
        self.assertEqual(sha256((self.base / "ledger.json").read_bytes()).hexdigest(),
                         result["eligibility_ledger"]["sha256"])


if __name__ == "__main__":
    unittest.main()
