"""Synthetic frozen-frame sampling oracles; human execution only."""

from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from bear_research.sampling import freeze_selection
from bear_research.frame_capture import capture_frame


class SamplingTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.query = "language:JavaScript fork:false archived:false stars:100..199"
        self.items = [
            {"id": 101, "full_name": "example/one", "private": False, "fork": False, "archived": False},
            {"id": 102, "full_name": "example/two", "private": False, "fork": False, "archived": False},
        ]

    def frame(self, *, items=None, total_count=2, incomplete=False):
        raw = json.dumps({
            "total_count": total_count, "incomplete_results": incomplete,
            "items": self.items if items is None else items,
        }, sort_keys=True).encode()
        (self.base / "page-1.json").write_bytes(raw)
        return {
            "schema_version": 1, "snapshot_id": "SYNTHETIC-frame", "seed": "public-seed",
            "strata": [{
                "id": "s1", "query": self.query, "target": 1, "screening_cap": 2,
                "pages": [{"path": "page-1.json", "sha256": sha256(raw).hexdigest(),
                           "source_url": "https://api.github.com/search/repositories?q=language%3AJavaScript+fork%3Afalse+archived%3Afalse+stars%3A100..199&per_page=100&page=1",
                           "retrieved_at_utc": "2026-12-13T02:00:00Z", "page_number": 1}],
            }],
        }

    def test_deterministic_rank_and_reserve_order(self):
        result = freeze_selection(self.frame(), self.base)
        self.assertEqual(2, result["frame_repositories"])
        self.assertEqual(1, len(result["strata"][0]["initial_selection"]))
        self.assertEqual(1, len(result["strata"][0]["reserve_order"]))
        self.assertEqual(2, result["strata"][0]["screening_cap"])
        self.assertEqual({101, 102}, {row["id"] for row in result["strata"][0]["full_order"]})
        self.assertEqual(result, freeze_selection(self.frame(), self.base))

    def test_incomplete_or_truncated_frame_rejected(self):
        with self.assertRaises(ValueError):
            freeze_selection(self.frame(total_count=3), self.base)
        with self.assertRaises(ValueError):
            freeze_selection(self.frame(incomplete=True), self.base)

    def test_duplicate_repository_id_rejected(self):
        with self.assertRaises(ValueError):
            freeze_selection(self.frame(items=[self.items[0], self.items[0]]), self.base)

    def test_human_capture_preserves_exact_raw_page_and_selection(self):
        expected = {"total_count": 2, "incomplete_results": False, "items": self.items}
        raw = json.dumps(expected).encode()
        plan = {"schema_version": 1, "snapshot_id": "SYNTHETIC-frame", "seed": "public-seed",
                "strata": [{"id": "s1", "query": self.query, "target": 1, "screening_cap": 2}]}
        def fetch(url):
            self.assertIn("page=1", url)
            return raw
        output = self.base / "captured"
        selection = capture_frame(plan, output, fetcher=fetch,
                                  timestamp=lambda: "2026-12-13T02:00:00Z")
        self.assertEqual(2, selection["frame_repositories"])
        self.assertEqual(raw, (output / "s1-page-1.json").read_bytes())
        self.assertTrue((output / "frame.json").is_file())


if __name__ == "__main__":
    unittest.main()
