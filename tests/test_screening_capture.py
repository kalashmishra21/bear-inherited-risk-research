"""Offline oracles for human-run frozen-order eligibility capture."""

from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from urllib.parse import urlencode

from bear_research.sampling import freeze_selection
from bear_research.screening_capture import capture_screening


FIXTURE = Path(__file__).parent / "fixtures" / "hoisted-nested-v3.json"
COMMIT = "a" * 40


class ScreeningCaptureTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.frame_dir = self.base / "frame"
        self.frame_dir.mkdir()
        page_raw = json.dumps({"incomplete_results": False, "total_count": 2, "items": [
            {"id": 101, "full_name": "example/one", "private": False, "fork": False, "archived": False},
            {"id": 102, "full_name": "example/two", "private": False, "fork": False, "archived": False},
        ]}).encode()
        (self.frame_dir / "page.json").write_bytes(page_raw)
        frame = {"schema_version": 1, "snapshot_id": "frozen-synthetic", "seed": "fixed-seed",
                 "strata": [{"id": "s1", "query": "synthetic", "target": 1, "screening_cap": 2,
                             "pages": [{"page_number": 1, "path": "page.json",
                                        "sha256": sha256(page_raw).hexdigest(),
                                        "source_url": "https://api.github.com/search/repositories?" + urlencode(
                                            {"q": "synthetic", "per_page": 100, "page": 1}),
                                        "retrieved_at_utc": "2026-12-13T00:00:00Z"}]}]}
        (self.frame_dir / "frame.json").write_text(json.dumps(frame))
        selection = freeze_selection(frame, self.frame_dir)
        (self.frame_dir / "selection.json").write_text(json.dumps(selection))
        self.order = selection["strata"][0]["full_order"]
        self.lock = FIXTURE.read_bytes()
        locked_root = json.loads(self.lock)["packages"][""]
        self.package = json.dumps({key: locked_root[key] for key in
                                   ("name", "version", "dependencies", "optionalDependencies",
                                    "devDependencies", "peerDependencies") if key in locked_root}).encode()

    def fetcher(self, url, limit):
        self.assertGreater(limit, 0)
        if "/repos/" in url and "/commits/" not in url:
            full_name = url.split("/repos/", 1)[1]
            repo_id = {"example/one": 101, "example/two": 102}[full_name]
            return 200, json.dumps({"id": repo_id, "full_name": full_name, "private": False,
                                    "fork": False, "archived": False, "default_branch": "main",
                                    "temp_clone_token": "must-never-be-saved"}).encode()
        if "/commits/main" in url:
            return 200, json.dumps({"sha": COMMIT}).encode()
        if url.endswith("/package.json"):
            return 200, self.package
        if url.endswith("/package-lock.json"):
            return 200, self.lock
        self.fail(url)

    def test_eligible_root_has_pinned_sources_and_graph(self):
        summary = capture_screening(self.frame_dir, self.base / "capture", fetcher=self.fetcher,
                                    timestamp=lambda: "2026-12-13T00:00:00Z")
        first, second = self.order
        self.assertEqual([first["id"]], [row["id"] for row in summary["strata"][0]["eligible_roots"]])
        self.assertEqual(sha256(self.lock).hexdigest(), summary["strata"][0]["eligible_roots"][0]["lockfile_sha256"])
        self.assertTrue((self.base / "capture/roots" / str(first["id"]) / "graph.json").is_file())
        self.assertFalse((self.base / "capture/roots" / str(second["id"])).exists())
        self.assertEqual(sha256((self.frame_dir / "selection.json").read_bytes()).hexdigest(),
                         summary["provenance"]["selection_sha256"])
        self.assertEqual((self.frame_dir / "page.json").read_bytes(),
                         (self.base / "capture/frame/page.json").read_bytes())
        saved_repository = (self.base / "capture/roots" / str(first["id"]) / "repository.json").read_text()
        self.assertNotIn("must-never-be-saved", saved_repository)

    def test_missing_lockfile_preserves_exclusion_then_screens_next(self):
        first, second = self.order
        def fetch(url, limit):
            if first["full_name"] + "/" in url and url.endswith("/package-lock.json"):
                return 404, b"not found"
            return self.fetcher(url, limit)
        summary = capture_screening(self.frame_dir, self.base / "capture", fetcher=fetch,
                                    timestamp=lambda: "2026-12-13T00:00:00Z")
        ledger = json.loads((self.base / "capture/eligibility-ledger.json").read_text())
        self.assertEqual("missing_root_lockfile", ledger["strata"][0]["screened"][0]["reason"])
        self.assertEqual(second["id"], summary["strata"][0]["eligible_roots"][0]["id"])
        self.assertTrue((self.base / "capture/roots" / str(first["id"]) / "capture.json").is_file())

    def test_rate_limit_is_not_an_eligibility_exclusion(self):
        first = self.order[0]
        def fetch(url, limit):
            if url.endswith("/repos/" + first["full_name"]):
                return 403, b"rate limited"
            return self.fetcher(url, limit)
        with self.assertRaisesRegex(ValueError, "HTTP 403"):
            capture_screening(self.frame_dir, self.base / "capture", fetcher=fetch)
        self.assertFalse((self.base / "capture/eligibility-summary.json").exists())
        record = json.loads((self.base / "capture/roots" / str(first["id"]) / "capture.json").read_text())
        self.assertEqual(403, record["observations"]["repository"]["http_status"])

    def test_changed_frame_page_blocks_screening_before_network(self):
        (self.frame_dir / "page.json").write_bytes(b"{}")
        def unexpected_fetch(url, limit):
            self.fail("tampered frame must not trigger network capture")
        with self.assertRaises(ValueError):
            capture_screening(self.frame_dir, self.base / "capture", fetcher=unexpected_fetch)
        self.assertFalse((self.base / "capture").exists())

    def test_stale_root_manifest_is_excluded_before_security_collection(self):
        first, second = self.order
        stale = json.loads(self.package)
        stale["dependencies"] = {"different-package": "1.0.0"}
        def fetch(url, limit):
            if first["full_name"] + "/" in url and url.endswith("/package.json"):
                return 200, json.dumps(stale).encode()
            return self.fetcher(url, limit)
        summary = capture_screening(self.frame_dir, self.base / "capture", fetcher=fetch,
                                    timestamp=lambda: "2026-12-13T00:00:00Z")
        ledger = json.loads((self.base / "capture/eligibility-ledger.json").read_text())
        self.assertEqual("root_manifest_lockfile_mismatch", ledger["strata"][0]["screened"][0]["reason"])
        self.assertEqual(second["id"], summary["strata"][0]["eligible_roots"][0]["id"])
        self.assertFalse((self.base / "capture/roots" / str(first["id"]) / "graph.json").exists())


if __name__ == "__main__":
    unittest.main()
