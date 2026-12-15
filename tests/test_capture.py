"""Offline fake-transport oracle for the human-run bounded capture helper."""

from pathlib import Path
from tempfile import TemporaryDirectory
import json
import unittest

from bear_research.capture import capture_selected
from bear_research.evidence import load_evidence
from bear_research.lockfile import resolve_lockfile


FIXTURE = Path(__file__).parent / "fixtures" / "hoisted-nested-v3.json"
STAMP = "2026-12-13T01:00:00Z"


class CaptureTests(unittest.TestCase):
    def test_captured_pages_replay_offline(self):
        graph = resolve_lockfile(FIXTURE.read_bytes())
        root, a = graph["root_purl"], "pkg:npm/a@1.0.0"
        mappings = [
            {"purl": purl, "status": "mapped", "repository": repo,
             "method": "synthetic-manual", "source_url": "https://example.invalid/source",
             "retrieved_at_utc": STAMP, "source_sha256": "a" * 64}
            for purl, repo in [(root, "github.com/example/root"), (a, "github.com/example/a")]
        ]
        calls = []

        def fake_fetch(url, payload):
            calls.append((url, payload))
            if "scorecard.dev" in url:
                repo = url.removeprefix("https://api.scorecard.dev/projects/")
                return 200, json.dumps({"repo": {"name": repo}, "score": 8, "checks": []}).encode(), None
            if payload == {"package": {"purl": a}}:
                return 200, b'{"vulns":[{"id":"SYNTHETIC-1"}],"next_page_token":"next"}', None
            if payload == {"package": {"purl": a}, "page_token": "next"}:
                return 200, b'{"vulns":[{"id":"SYNTHETIC-2"}]}', None
            return 200, b'{}', None

        with TemporaryDirectory() as directory:
            manifest = capture_selected(graph, mappings, [root, a], Path(directory), fake_fetch,
                                        timestamp=lambda: STAMP, fixture_kind="SYNTHETIC_ONLY_NOT_OBSERVED")
            self.assertEqual("SYNTHETIC_ONLY_NOT_OBSERVED", manifest["fixture_kind"])
            evidence = load_evidence(graph, manifest, Path(directory))
            self.assertEqual("complete", evidence["osv"][a]["status"])
            self.assertEqual(["SYNTHETIC-1", "SYNTHETIC-2"], evidence["osv"][a]["advisory_ids"])
            self.assertEqual(5, len(calls))

    def test_duplicate_selected_versions_rejected(self):
        graph = resolve_lockfile(FIXTURE.read_bytes())
        with TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                capture_selected(graph, [], [graph["root_purl"]] * 11, Path(directory), lambda *_: None)

    def test_scorecard_request_preserves_observed_github_case(self):
        graph = resolve_lockfile(FIXTURE.read_bytes())
        purl = "pkg:npm/a@1.0.0"
        mappings = [{"purl": purl, "status": "mapped", "repository": "github.com/Example/SomeRepo",
                     "method": "synthetic-manual", "source_url": "https://example.invalid/source",
                     "retrieved_at_utc": STAMP, "source_sha256": "a" * 64}]
        requested = []
        def fake_fetch(url, payload):
            if url.startswith("https://api.scorecard.dev/"):
                requested.append(url)
                return 200, b'{"repo":{"name":"github.com/Example/SomeRepo"},"score":8,"checks":[]}', None
            return 200, b"{}", None
        with TemporaryDirectory() as directory:
            manifest = capture_selected(graph, mappings, [purl], Path(directory), fake_fetch,
                                        timestamp=lambda: STAMP, fixture_kind="SYNTHETIC_ONLY_NOT_OBSERVED")
            self.assertEqual(["https://api.scorecard.dev/projects/github.com/Example/SomeRepo"], requested)
            record = load_evidence(graph, manifest, Path(directory))["scorecards"]["github.com/example/somerepo"]
            self.assertEqual("ok", record["status"])


if __name__ == "__main__":
    unittest.main()
