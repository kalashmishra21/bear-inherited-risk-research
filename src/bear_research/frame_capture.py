"""Bounded, human-run capture of a predeclared GitHub repository search frame.

This module performs network requests only when explicitly run by a human.
It never screens candidates using Scorecard, OSV, or graph outcomes.
"""

import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from .sampling import freeze_selection


_STRATUM = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")
_MAX_PAGE_BYTES = 8 * 1024 * 1024


def _timestamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _fetch(url: str) -> bytes:
    headers = {"Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28",
               "User-Agent": "bear-independent-research/0.1"}
    token = os.environ.get("BEAR_GITHUB_TOKEN")
    if token:
        headers["Authorization"] = "Bearer " + token
    request = Request(url, headers=headers)
    with urlopen(request, timeout=20) as response:
        raw = response.read(_MAX_PAGE_BYTES + 1)
    if len(raw) > _MAX_PAGE_BYTES:
        raise ValueError("search page exceeds bounded response size")
    return raw


def _url(query: str, number: int) -> str:
    return "https://api.github.com/search/repositories?" + urlencode(
        {"q": query, "per_page": 100, "page": number})


def capture_frame(plan: dict, output_dir: Path, fetcher=_fetch, *, timestamp=_timestamp) -> dict:
    if not isinstance(plan, dict) or plan.get("schema_version") != 1 or not isinstance(plan.get("strata"), list) or not plan["strata"]:
        raise ValueError("frame plan must declare schema v1 and strata")
    if not isinstance(plan.get("seed"), str) or not plan["seed"] or not isinstance(plan.get("snapshot_id"), str) or not plan["snapshot_id"]:
        raise ValueError("frame plan requires a public seed and snapshot ID")
    ids = set()
    for row in plan["strata"]:
        if (not isinstance(row, dict) or not isinstance(row.get("id"), str)
                or not _STRATUM.fullmatch(row["id"]) or row["id"] in ids
                or not isinstance(row.get("query"), str) or not row["query"]
                or type(row.get("target")) is not int or row["target"] < 1
                or type(row.get("screening_cap")) is not int
                or row["screening_cap"] < row["target"] or row["screening_cap"] > 1000):
            raise ValueError("invalid or duplicate predeclared stratum")
        ids.add(row["id"])
    output_dir = Path(output_dir)
    if output_dir.exists():
        raise ValueError("frame snapshot directory already exists; use a new ID")
    output_dir.mkdir(parents=True)
    strata = []
    for row in plan["strata"]:
        pages = []
        number, total = 1, None
        while total is None or len(pages) < (total + 99) // 100:
            if number > 10:
                raise ValueError("search frame exceeds ten pages; split the declared stratum")
            url = _url(row["query"], number)
            raw = fetcher(url)
            if not isinstance(raw, bytes) or len(raw) > _MAX_PAGE_BYTES:
                raise ValueError("invalid or oversized search response bytes")
            body = json.loads(raw)
            if not isinstance(body, dict) or body.get("incomplete_results") is not False or type(body.get("total_count")) is not int:
                raise ValueError("GitHub search result incomplete or malformed")
            if body["total_count"] > 1000:
                raise ValueError("search result exceeds the 1,000-item cap; split stratum")
            if total is None:
                total = body["total_count"]
            elif total != body["total_count"]:
                raise ValueError("search frame total changed across pages")
            name = f"{row['id']}-page-{number}.json"
            with (output_dir / name).open("xb") as stream:
                stream.write(raw)
            pages.append({"page_number": number, "path": name, "sha256": sha256(raw).hexdigest(),
                          "source_url": url, "retrieved_at_utc": timestamp()})
            number += 1
        strata.append({"id": row["id"], "query": row["query"], "target": row["target"],
                       "screening_cap": row["screening_cap"], "pages": pages})
    frame = {"schema_version": 1, "snapshot_id": plan["snapshot_id"],
             "seed": plan["seed"], "strata": strata}
    selection = freeze_selection(frame, output_dir)
    (output_dir / "frame.json").write_text(json.dumps(frame, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    (output_dir / "selection.json").write_text(json.dumps(selection, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return selection


def main() -> None:
    parser = argparse.ArgumentParser(description="Human-run capture of a frozen GitHub search frame")
    parser.add_argument("plan", type=Path)
    parser.add_argument("new_output_dir", type=Path)
    args = parser.parse_args()
    raw = args.plan.read_bytes()
    capture_frame(json.loads(raw), args.new_output_dir)


if __name__ == "__main__":
    main()
