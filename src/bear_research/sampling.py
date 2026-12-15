"""Deterministic selection order from complete, frozen GitHub search pages.

This does not query GitHub, screen lockfiles, or produce a representative sample.
"""

import argparse
from datetime import datetime
from hashlib import sha256
import json
from pathlib import Path
import re
from urllib.parse import parse_qs, urlparse


_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_FULL_NAME = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def _read_page(base: Path, page: dict, query: str, expected_number: int) -> tuple[list[dict], int, dict]:
    if not isinstance(page, dict) or page.get("page_number") != expected_number:
        raise ValueError("frame pages must be numbered contiguously from one")
    relative, digest = page.get("path"), page.get("sha256")
    if not isinstance(relative, str) or not relative or not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
        raise ValueError("frame page path and SHA-256 are required")
    target = (base.resolve() / relative).resolve()
    if not target.is_relative_to(base.resolve()) or not target.is_file():
        raise ValueError("frame page must be inside snapshot directory")
    url = page.get("source_url")
    parsed = urlparse(url) if isinstance(url, str) else None
    if parsed is None or parsed.scheme != "https" or parsed.netloc != "api.github.com" or parsed.path != "/search/repositories" or parsed.username or parsed.password or parsed.fragment:
        raise ValueError("frame page must identify GitHub repository search")
    params = parse_qs(parsed.query)
    if params.get("q") != [query] or params.get("page") != [str(expected_number)] or params.get("per_page") != ["100"]:
        raise ValueError("frame page URL does not match declared query or pagination")
    stamp = page.get("retrieved_at_utc")
    if not isinstance(stamp, str) or not stamp.endswith("Z"):
        raise ValueError("UTC frame retrieval time is required")
    try:
        datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("invalid UTC frame retrieval time") from exc
    raw = target.read_bytes()
    if sha256(raw).hexdigest() != digest:
        raise ValueError("frame page checksum mismatch")
    try:
        body = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("invalid GitHub search JSON") from exc
    if not isinstance(body, dict) or body.get("incomplete_results") is not False:
        raise ValueError("GitHub search page incomplete or malformed")
    total = body.get("total_count")
    items = body.get("items")
    if type(total) is not int or total < 0 or total > 1000 or not isinstance(items, list) or len(items) > 100:
        raise ValueError("GitHub search page count invalid or above 1,000-result cap")
    return items, total, {"source_url": url, "retrieved_at_utc": stamp, "sha256": digest}


def freeze_selection(frame: dict, base_dir: Path) -> dict:
    """Reject incomplete frames; rank all repository IDs before eligibility/outcomes."""
    if not isinstance(frame, dict) or frame.get("schema_version") != 1:
        raise ValueError("unsupported frame manifest")
    snapshot_id, seed, strata = frame.get("snapshot_id"), frame.get("seed"), frame.get("strata")
    if any(not isinstance(value, str) or not value for value in (snapshot_id, seed)) or not isinstance(strata, list) or not strata:
        raise ValueError("frame requires snapshot ID, public seed and strata")
    all_ids, stratum_ids, result_strata = set(), set(), []
    for stratum in strata:
        if not isinstance(stratum, dict):
            raise ValueError("malformed stratum")
        stratum_id, query, target = stratum.get("id"), stratum.get("query"), stratum.get("target")
        cap = stratum.get("screening_cap")
        pages = stratum.get("pages")
        if (not isinstance(stratum_id, str) or not stratum_id or stratum_id in stratum_ids
                or not isinstance(query, str) or not query
                or type(target) is not int or target < 1
                or type(cap) is not int or cap < target or cap > 1000
                or not isinstance(pages, list) or not pages or len(pages) > 10):
            raise ValueError("invalid stratum declaration")
        stratum_ids.add(stratum_id)
        observed_total = None
        candidates, sources = [], []
        for number, page in enumerate(pages, 1):
            items, total, provenance = _read_page(base_dir, page, query, number)
            if observed_total is not None and total != observed_total:
                raise ValueError("GitHub search total changed across captured pages")
            observed_total = total
            candidates.extend(items)
            sources.append(provenance)
        if len(candidates) != observed_total or target > len(candidates):
            raise ValueError("frame pages do not cover declared total or target")
        cap = min(cap, len(candidates))
        ranked = []
        for item in candidates:
            if not isinstance(item, dict) or type(item.get("id")) is not int or item["id"] < 1 or not isinstance(item.get("full_name"), str) or not _FULL_NAME.fullmatch(item["full_name"]):
                raise ValueError("malformed repository identity in frame")
            if item.get("private") is not False or item.get("fork") is not False or item.get("archived") is not False:
                raise ValueError("frame includes private, fork or archived repository")
            repo_id = item["id"]
            if repo_id in all_ids:
                raise ValueError("duplicate repository ID within or across strata")
            all_ids.add(repo_id)
            rank = sha256(f"{seed}\0{stratum_id}\0{repo_id}".encode()).hexdigest()
            ranked.append({"id": repo_id, "full_name": item["full_name"], "rank_sha256": rank})
        ranked.sort(key=lambda row: (row["rank_sha256"], row["id"]))
        result_strata.append({
            "id": stratum_id, "query": query, "frame_repositories": len(ranked),
            "target_eligible_roots": target, "screening_cap": cap, "source_pages": sources,
            "initial_selection": ranked[:target], "reserve_order": ranked[target:cap],
            "full_order": ranked,
        })
    return {
        "schema_version": 1, "measure": "frozen_frame_selection_order_not_observed_sample",
        "snapshot_id": snapshot_id, "seed": seed,
        "frame_repositories": len(all_ids), "strata": result_strata,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Freeze deterministic order from complete GitHub search pages")
    parser.add_argument("frame_manifest", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    raw = args.frame_manifest.read_bytes()
    result = freeze_selection(json.loads(raw), args.frame_manifest.parent)
    result["frame_manifest_sha256"] = sha256(raw).hexdigest()
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
