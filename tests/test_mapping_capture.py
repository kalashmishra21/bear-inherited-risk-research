"""Synthetic exact-version npm repository-mapping capture oracles."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from bear_research.lockfile import resolve_lockfile
from bear_research.mapping_capture import capture_mappings


FIXTURE = Path(__file__).parent / "fixtures" / "hoisted-nested-v3.json"


class MappingCaptureTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.graph = resolve_lockfile(FIXTURE.read_bytes())

    def test_exact_version_metadata_creates_verified_mapping_entry(self):
        def fetch(url, payload):
            self.assertIsNone(payload)
            self.assertEqual("https://registry.npmjs.org/a/1.0.0", url)
            return 200, json.dumps({"name": "a", "version": "1.0.0",
                                    "repository": {"url": "git+https://github.com/example/a.git"}}).encode(), None
        result = capture_mappings(self.graph, ["pkg:npm/a@1.0.0"], self.base,
                                  fetcher=fetch, timestamp=lambda: "2026-12-13T00:00:00Z")
        row = result["mappings"][0]
        self.assertEqual("mapped", row["status"])
        self.assertEqual("github.com/example/a", row["repository"])
        self.assertEqual("npm_version_metadata", row["method"])
        self.assertTrue((self.base / "mappings.json").is_file())

    def test_identity_mismatch_is_unknown_not_mapped(self):
        def fetch(url, payload):
            return 200, b'{"name":"other","version":"1.0.0","repository":"https://github.com/example/a"}', None
        result = capture_mappings(self.graph, ["pkg:npm/a@1.0.0"], self.base,
                                  fetcher=fetch, timestamp=lambda: "2026-12-13T00:00:00Z")
        self.assertEqual("unknown", result["mappings"][0]["status"])

    def test_non_200_metadata_is_unknown(self):
        def fetch(url, payload):
            return 404, b"", None
        result = capture_mappings(self.graph, ["pkg:npm/a@1.0.0"], self.base,
                                  fetcher=fetch, timestamp=lambda: "2026-12-13T00:00:00Z")
        self.assertEqual("unknown", result["mappings"][0]["status"])

    def test_github_git_transport_urls_from_npm_metadata_are_mapped(self):
        cases = [
            ("git://github.com/TooTallNate/node-agent-base.git", "github.com/TooTallNate/node-agent-base"),
            ("git+ssh://git@github.com/follow-redirects/follow-redirects.git",
             "github.com/follow-redirects/follow-redirects"),
        ]
        for repository_url, expected in cases:
            with self.subTest(repository_url=repository_url), TemporaryDirectory() as directory:
                def fetch(url, payload):
                    self.assertEqual("https://registry.npmjs.org/a/1.0.0", url)
                    body = {"name": "a", "version": "1.0.0", "repository": {"type": "git", "url": repository_url}}
                    return 200, json.dumps(body).encode(), None
                result = capture_mappings(self.graph, ["pkg:npm/a@1.0.0"], Path(directory),
                                          fetcher=fetch, timestamp=lambda: "2026-12-13T00:00:00Z")
                self.assertEqual("mapped", result["mappings"][0]["status"])
                self.assertEqual(expected, result["mappings"][0]["repository"])

    def test_unexpected_ssh_user_is_not_a_github_mapping(self):
        def fetch(url, payload):
            body = {"name": "a", "version": "1.0.0",
                    "repository": "git+ssh://other@github.com/follow-redirects/follow-redirects.git"}
            return 200, json.dumps(body).encode(), None
        result = capture_mappings(self.graph, ["pkg:npm/a@1.0.0"], self.base,
                                  fetcher=fetch, timestamp=lambda: "2026-12-13T00:00:00Z")
        self.assertEqual("unknown", result["mappings"][0]["status"])

    def test_frozen_application_root_uses_selected_github_repository(self):
        root = self.graph["root_purl"]
        frozen = {"repository": "github.com/Example/Selected-App",
                  "pinned_commit": "a" * 40,
                  "eligibility_summary_sha256": "b" * 64,
                  "lockfile_sha256": self.graph["lockfile_sha256"]}
        def unexpected_fetch(url, payload):
            self.fail("selected application root must not be resolved through npm metadata")
        result = capture_mappings(self.graph, [root], self.base, fetcher=unexpected_fetch,
                                  timestamp=lambda: "2026-12-13T00:00:00Z", frozen_root=frozen)
        row = result["mappings"][0]
        self.assertEqual("frozen_github_root", row["method"])
        self.assertEqual(frozen["repository"], row["repository"])
        self.assertEqual(frozen["eligibility_summary_sha256"], row["source_sha256"])
        self.assertEqual("https://github.com/Example/Selected-App/tree/" + "a" * 40, row["source_url"])

    def test_frozen_root_rejects_different_lockfile(self):
        frozen = {"repository": "github.com/example/selected-app",
                  "pinned_commit": "a" * 40,
                  "eligibility_summary_sha256": "b" * 64,
                  "lockfile_sha256": "0" * 64}
        with self.assertRaises(ValueError):
            capture_mappings(self.graph, [self.graph["root_purl"]], self.base, frozen_root=frozen)

    def test_dependency_metadata_cannot_replace_frozen_root_identity(self):
        frozen = {"repository": "github.com/example/selected-app",
                  "pinned_commit": "a" * 40,
                  "eligibility_summary_sha256": "b" * 64,
                  "lockfile_sha256": self.graph["lockfile_sha256"]}
        def fetch(url, payload):
            self.assertEqual("https://registry.npmjs.org/a/1.0.0", url)
            return 200, b'{"name":"a","version":"1.0.0","repository":"https://github.com/example/a"}', None
        result = capture_mappings(self.graph, [self.graph["root_purl"], "pkg:npm/a@1.0.0"], self.base,
                                  fetcher=fetch, timestamp=lambda: "2026-12-13T00:00:00Z", frozen_root=frozen)
        rows = {row["purl"]: row for row in result["mappings"]}
        self.assertEqual("github.com/example/selected-app", rows[self.graph["root_purl"]]["repository"])
        self.assertEqual("github.com/example/a", rows["pkg:npm/a@1.0.0"]["repository"])


if __name__ == "__main__":
    unittest.main()
