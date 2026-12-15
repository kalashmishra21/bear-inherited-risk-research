"""Synthetic offline evidence oracles; no agent-side execution."""

from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from bear_research.analysis import analyze_evidence
from bear_research.evidence import EvidenceError, load_evidence
from bear_research.lockfile import resolve_lockfile


FIXTURE = Path(__file__).parent / "fixtures" / "hoisted-nested-v3.json"
SYNTHETIC_MANIFEST = Path(__file__).parent / "fixtures" / "evidence" / "manifest.json"
STAMP = "2026-12-13T01:00:00Z"


class EvidenceTests(unittest.TestCase):
    def test_saved_synthetic_replay_preserves_fixture_label(self):
        graph = resolve_lockfile(FIXTURE.read_bytes())
        manifest = json.loads(SYNTHETIC_MANIFEST.read_text())
        evidence = load_evidence(graph, manifest, SYNTHETIC_MANIFEST.parent)
        result = analyze_evidence(graph, evidence)
        self.assertEqual("SYNTHETIC_ONLY_NOT_OBSERVED", result["fixture_kind"])
        self.assertEqual("well_scored", result["q2"]["root_status"])
        self.assertEqual(["github.com/example/a"], result["q2"]["weak_dependency_repositories"]["direct"])

    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.graph = resolve_lockfile(FIXTURE.read_bytes())
        self.manifest = {"schema_version": 1, "mappings": [], "scorecards": [], "osv": []}

    def snapshot(self, group, key, body, source_url):
        raw = json.dumps(body, sort_keys=True).encode("utf-8")
        path = f"{group}-{len(self.manifest[group])}.json"
        (self.base / path).write_bytes(raw)
        field = "repository" if group == "scorecards" else "purl"
        entry = {
            field: key,
            "http_status": 200,
            "source_url": source_url,
            "retrieved_at_utc": STAMP,
            "body_path": path,
            "body_sha256": sha256(raw).hexdigest(),
        }
        if group == "osv":
            entry["request"] = {"package": {"purl": key}}
        self.manifest[group].append(entry)
        return entry

    def mapped(self, purl, repository):
        self.manifest["mappings"].append({
            "purl": purl,
            "status": "mapped",
            "repository": repository,
            "method": "synthetic-package-metadata",
            "source_url": "https://example.invalid/metadata",
            "retrieved_at_utc": STAMP,
            "source_sha256": "a" * 64,
        })

    def test_missingness_check_denominators_and_osv_pagination(self):
        root = self.graph["root_purl"]
        a, b = "pkg:npm/a@1.0.0", "pkg:npm/b@1.0.0"
        self.mapped(root, "github.com/example/root")
        self.mapped(a, "github.com/example/a")
        self.mapped(b, "github.com/example/b")
        self.snapshot("scorecards", "github.com/example/root", {
            "repo": {"name": "github.com/example/root"}, "date": "2026-12-01", "score": 8.0,
            "checks": [{"name": "Code-Review", "score": 8}],
        }, "https://api.scorecard.dev/projects/github.com/example/root")
        self.snapshot("scorecards", "github.com/example/a", {
            "repo": {"name": "github.com/example/a"}, "date": "2026-12-01", "score": 3.0,
            "checks": [{"name": "Code-Review", "score": 2, "reason": "synthetic missing review control"},
                       {"name": "Branch-Protection", "score": -1}],
        }, "https://api.scorecard.dev/projects/github.com/example/a")
        self.manifest["scorecards"].append({
            "repository": "github.com/example/b", "http_status": 404,
            "source_url": "https://api.scorecard.dev/projects/github.com/example/b", "retrieved_at_utc": STAMP,
        })
        self.snapshot("osv", a, {"vulns": [{"id": "OSV-1"}, {"id": "OSV-1"}]}, "https://api.osv.dev/v1/query")
        self.snapshot("osv", b, {}, "https://api.osv.dev/v1/query")
        self.snapshot("osv", "pkg:npm/shared@1.0.0", {"next_page_token": "more"}, "https://api.osv.dev/v1/query")
        evidence = load_evidence(self.graph, self.manifest, self.base)
        result = analyze_evidence(self.graph, evidence, root_threshold=7.0, weak_threshold=5.0)
        self.assertEqual("well_scored", result["q2"]["root_status"])
        self.assertEqual(["github.com/example/a"], result["q2"]["weak_dependency_repositories"]["direct"])
        self.assertEqual(1, result["q1"]["checks"]["Code-Review"]["evaluated_repositories"])
        self.assertEqual(1, result["q1"]["checks"]["Code-Review"]["low_repositories"])
        self.assertEqual("synthetic missing review control",
                         result["q1"]["checks"]["Code-Review"]["low_observations"][0]["reason"])
        self.assertEqual(1, result["q1"]["checks"]["Branch-Protection"]["inconclusive_repositories"])
        self.assertEqual({"unknown": 1}, result["q1"]["scorecard_versions_with_check_lists"])
        self.assertEqual(2, result["osv"]["complete_queries"])
        self.assertEqual(1, result["osv"]["partial_queries"])
        self.assertEqual(2, result["osv"]["unknown_queries"])
        self.assertEqual(1, result["osv"]["matched_package_versions"])
        self.assertEqual(1, result["osv"]["known_no_match_versions"])
        root_provenance = next(item for item in result["provenance"]["scorecards"] if item["repository"] == "github.com/example/root")
        self.assertEqual("2026-12-01", root_provenance["result_date"])
        self.assertEqual(STAMP, root_provenance["retrieved_at_utc"])

    def test_unmapped_direct_versions_remain_visible_in_q2(self):
        self.mapped(self.graph["root_purl"], "github.com/example/root")
        self.mapped("pkg:npm/a@1.0.0", "github.com/example/a")
        self.snapshot("scorecards", "github.com/example/root", {
            "repo": {"name": "github.com/example/root"}, "score": 8.0, "checks": [],
        }, "https://api.scorecard.dev/projects/github.com/example/root")
        evidence = load_evidence(self.graph, self.manifest, self.base)
        result = analyze_evidence(self.graph, evidence)
        self.assertEqual("well_scored", result["q2"]["root_status"])
        self.assertEqual(["pkg:npm/b@1.0.0"], result["q2"]["unmapped_dependency_versions"]["direct"])
        self.assertEqual(["pkg:npm/dup@1.0.0", "pkg:npm/dup@2.0.0", "pkg:npm/shared@1.0.0"],
                         result["q2"]["unmapped_dependency_versions"]["transitive"])
        self.assertEqual(4, result["q1"]["unmapped_dependency_versions"])
        self.assertEqual(4, result["q1"]["mapping_not_collected_versions"])
        self.assertEqual(0, result["q1"]["mapping_unknown_versions"])
        self.assertEqual([], result["q2"]["weak_dependency_repositories"]["direct"])

    def test_failed_mapping_is_distinct_from_uncaptured_mapping(self):
        self.manifest["mappings"].append({
            "purl": "pkg:npm/a@1.0.0", "status": "unknown", "method": "npm_metadata_unavailable_or_unusable",
            "source_url": "https://registry.npmjs.org/a/1.0.0", "retrieved_at_utc": STAMP,
            "source_sha256": "a" * 64,
        })
        result = analyze_evidence(self.graph, load_evidence(self.graph, self.manifest, self.base))
        self.assertEqual(5, result["q1"]["reachable_dependency_versions"])
        self.assertEqual(4, result["q1"]["mapping_not_collected_versions"])
        self.assertEqual(1, result["q1"]["mapping_unknown_versions"])
        self.assertEqual(5, result["q1"]["unmapped_dependency_versions"])

    def test_shared_repository_keeps_direct_and_transitive_scope(self):
        self.mapped(self.graph["root_purl"], "github.com/example/root")
        self.mapped("pkg:npm/a@1.0.0", "github.com/example/library")
        self.mapped("pkg:npm/dup@1.0.0", "github.com/example/library")
        self.snapshot("scorecards", "github.com/example/root", {
            "repo": {"name": "github.com/example/root"}, "score": 8.0,
        }, "https://api.scorecard.dev/projects/github.com/example/root")
        self.snapshot("scorecards", "github.com/example/library", {
            "repo": {"name": "github.com/example/library"}, "score": 3.0,
        }, "https://api.scorecard.dev/projects/github.com/example/library")
        result = analyze_evidence(self.graph, load_evidence(self.graph, self.manifest, self.base))
        self.assertEqual(["github.com/example/library"], result["q2"]["weak_dependency_repositories"]["direct"])
        self.assertEqual(["github.com/example/library"], result["q2"]["weak_dependency_repositories"]["transitive"])
        self.assertEqual(1, result["q1"]["mapped_dependency_repositories"])

    def test_integrity_mismatch_blocks_analysis(self):
        entry = self.snapshot("osv", "pkg:npm/a@1.0.0", {}, "https://api.osv.dev/v1/query")
        entry["body_sha256"] = "0" * 64
        with self.assertRaises(EvidenceError):
            load_evidence(self.graph, self.manifest, self.base)

    def test_wrong_scorecard_repository_is_malformed_not_mapped(self):
        self.mapped("pkg:npm/a@1.0.0", "github.com/example/a")
        self.snapshot("scorecards", "github.com/example/a", {
            "repo": {"name": "github.com/example/other"}, "score": 9.0,
        }, "https://api.scorecard.dev/projects/github.com/example/a")
        evidence = load_evidence(self.graph, self.manifest, self.base)
        self.assertEqual("malformed", evidence["scorecards"]["github.com/example/a"]["status"])

    def test_duplicate_mapping_rejected(self):
        self.mapped("pkg:npm/a@1.0.0", "github.com/example/a")
        self.mapped("pkg:npm/a@1.0.0", "github.com/example/other")
        with self.assertRaises(EvidenceError):
            load_evidence(self.graph, self.manifest, self.base)

    def test_npm_metadata_binds_version_and_repository(self):
        purl = "pkg:npm/a@1.0.0"
        raw = json.dumps({
            "name": "a", "version": "1.0.0",
            "repository": {"url": "git+https://github.com/Example/A.git"},
        }).encode()
        (self.base / "npm-a.json").write_bytes(raw)
        self.manifest["mappings"].append({
            "purl": purl, "status": "mapped", "repository": "github.com/example/a",
            "method": "npm_version_metadata", "source_url": "https://registry.npmjs.org/a/1.0.0",
            "retrieved_at_utc": STAMP, "http_status": 200,
            "body_path": "npm-a.json", "body_sha256": sha256(raw).hexdigest(),
        })
        evidence = load_evidence(self.graph, self.manifest, self.base)
        self.assertEqual("verified_metadata_snapshot", evidence["association_status"])
        self.assertEqual("github.com/example/a", evidence["mappings"][purl]["repository"])
        self.assertEqual("github.com/Example/A", evidence["mappings"][purl]["repository_observed"])
        self.manifest["mappings"][0]["repository"] = "github.com/example/other"
        with self.assertRaises(EvidenceError):
            load_evidence(self.graph, self.manifest, self.base)

    def test_npm_metadata_wrong_version_rejected(self):
        raw = json.dumps({
            "name": "a", "version": "2.0.0", "repository": "https://github.com/example/a",
        }).encode()
        (self.base / "wrong.json").write_bytes(raw)
        self.manifest["mappings"].append({
            "purl": "pkg:npm/a@1.0.0", "status": "mapped", "repository": "github.com/example/a",
            "method": "npm_version_metadata", "source_url": "https://registry.npmjs.org/a/1.0.0",
            "retrieved_at_utc": STAMP, "http_status": 200,
            "body_path": "wrong.json", "body_sha256": sha256(raw).hexdigest(),
        })
        with self.assertRaises(EvidenceError):
            load_evidence(self.graph, self.manifest, self.base)

    def test_osv_page_chain_deduplicates_ids_and_finishes(self):
        purl = "pkg:npm/a@1.0.0"
        first = self.snapshot("osv", purl, {
            "vulns": [{"id": "OSV-1"}], "next_page_token": "next-1",
        }, "https://api.osv.dev/v1/query")
        second = self.snapshot("osv", purl, {
            "vulns": [{"id": "OSV-1"}, {"id": "OSV-2"}],
        }, "https://api.osv.dev/v1/query")
        second["request"] = {"package": {"purl": purl}, "page_token": "next-1"}
        self.manifest["osv"] = [{"purl": purl, "pages": [first, second]}]
        record = load_evidence(self.graph, self.manifest, self.base)["osv"][purl]
        self.assertEqual("complete", record["status"])
        self.assertEqual(["OSV-1", "OSV-2"], record["advisory_ids"])
        self.assertEqual(2, len(record["pages"]))

    def test_osv_page_chain_rejects_wrong_token(self):
        purl = "pkg:npm/a@1.0.0"
        first = self.snapshot("osv", purl, {"next_page_token": "next-1"}, "https://api.osv.dev/v1/query")
        second = self.snapshot("osv", purl, {}, "https://api.osv.dev/v1/query")
        second["request"] = {"package": {"purl": purl}, "page_token": "wrong"}
        self.manifest["osv"] = [{"purl": purl, "pages": [first, second]}]
        with self.assertRaises(EvidenceError):
            load_evidence(self.graph, self.manifest, self.base)

    def test_network_failure_is_unavailable_not_an_http_response(self):
        self.mapped("pkg:npm/a@1.0.0", "github.com/example/a")
        self.manifest["scorecards"].append({
            "repository": "github.com/example/a", "http_status": None,
            "transport_error": "timeout",
            "source_url": "https://api.scorecard.dev/projects/github.com/example/a",
            "retrieved_at_utc": STAMP,
        })
        record = load_evidence(self.graph, self.manifest, self.base)["scorecards"]["github.com/example/a"]
        self.assertEqual("unavailable", record["status"])
        self.assertIsNone(record["http_status"])
        self.assertEqual("timeout", record["transport_error"])

    def test_bound_manifest_rejects_wrong_lockfile_graph(self):
        self.manifest["graph_lockfile_sha256"] = "0" * 64
        with self.assertRaises(EvidenceError):
            load_evidence(self.graph, self.manifest, self.base)


if __name__ == "__main__":
    unittest.main()
