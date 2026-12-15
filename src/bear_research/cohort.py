"""Offline Q3 concentration across distinct sampled roots and evidence snapshots."""

from collections import defaultdict
from hashlib import sha256
import argparse
import json
import math
from pathlib import Path

from .evidence import load_evidence
from .shared import shared_versions


def summarize_cohort(roots: list[tuple[str, dict, dict]], *, weak_threshold: float = 5.0) -> dict:
    """Count observed roots by package version and mapped source repository.

    A Scorecard result is evaluated per root's captured snapshot. Different
    snapshots for one repository are never silently collapsed into one score.
    """
    if (isinstance(weak_threshold, bool) or not isinstance(weak_threshold, (int, float))
            or not math.isfinite(weak_threshold) or not 0 <= weak_threshold <= 10):
        raise ValueError("weak threshold must be between 0 and 10")
    root_ids = set()
    mapped_roots = defaultdict(set)
    weak_roots = defaultdict(set)
    unknown_roots = defaultdict(set)
    unmapped_roots = set()
    partial_roots = set()
    synthetic_roots = set()
    sharing_inputs = []
    for root_id, graph, evidence in roots:
        if not isinstance(root_id, str) or not root_id or root_id in root_ids:
            raise ValueError("each root snapshot requires a unique stable ID")
        root_ids.add(root_id)
        if not isinstance(graph, dict) or graph.get("schema_version") != 1 or graph.get("completeness") not in {"complete", "partial"}:
            raise ValueError(f"unsupported graph for {root_id!r}")
        if not isinstance(evidence, dict) or evidence.get("schema_version") != 1:
            raise ValueError(f"unsupported evidence for {root_id!r}")
        if graph["completeness"] == "partial":
            partial_roots.add(root_id)
        if evidence.get("fixture_kind") == "SYNTHETIC_ONLY_NOT_OBSERVED":
            synthetic_roots.add(root_id)
        sharing_inputs.append((root_id, graph))
        mappings, scorecards = evidence["mappings"], evidence["scorecards"]
        root_mapping = mappings.get(graph["root_purl"], {})
        root_repository = root_mapping.get("repository") if root_mapping.get("status") == "mapped" else None
        seen_repositories = set()
        for node in graph["nodes"]:
            depth = node.get("depth")
            if not isinstance(depth, int) or isinstance(depth, bool) or depth <= 0:
                continue
            mapping = mappings.get(node["purl"], {})
            if mapping.get("status") != "mapped":
                unmapped_roots.add(root_id)
                continue
            repository = mapping["repository"]
            if repository != root_repository:
                seen_repositories.add(repository)
        for repository in seen_repositories:
            mapped_roots[repository].add(root_id)
            scorecard = scorecards.get(repository, {})
            score = scorecard.get("score") if scorecard.get("status") == "ok" else None
            if score is None:
                unknown_roots[repository].add(root_id)
            elif isinstance(score, bool) or not isinstance(score, (int, float)) or not math.isfinite(score) or not 0 <= score <= 10:
                raise ValueError("invalid normalized Scorecard score")
            elif score < weak_threshold:
                weak_roots[repository].add(root_id)
    package_sharing = shared_versions(sharing_inputs)
    return {
        "schema_version": 1,
        "measure": "observed_concentration_in_supplied_roots",
        "sampled_roots": len(root_ids),
        "partial_root_ids": sorted(partial_roots),
        "synthetic_root_ids": sorted(synthetic_roots),
        "roots_with_unmapped_dependency_versions": sorted(unmapped_roots),
        "weak_threshold_exploratory": float(weak_threshold),
        "shared_package_versions": package_sharing["shared_versions"],
        "shared_repositories": [
            {
                "repository": repository,
                "root_count": len(ids),
                "root_ids": sorted(ids),
                "weak_observed_root_ids": sorted(weak_roots[repository]),
                "unknown_score_root_ids": sorted(unknown_roots[repository]),
            }
            for repository, ids in sorted(mapped_roots.items()) if len(ids) >= 2
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Summarize observed Q3 concentration offline")
    parser.add_argument("manifest", type=Path, help="JSON roots with id, graph and evidence manifest paths")
    parser.add_argument("output", type=Path)
    parser.add_argument("--weak-threshold", type=float, default=5.0)
    args = parser.parse_args()
    raw = args.manifest.read_bytes()
    manifest = json.loads(raw)
    if not isinstance(manifest, dict) or not isinstance(manifest.get("roots"), list):
        raise ValueError("cohort manifest requires a roots array")
    roots, sources = [], []
    for item in manifest["roots"]:
        graph_path = args.manifest.parent / item["graph"]
        evidence_path = args.manifest.parent / item["evidence"]
        graph_raw, evidence_raw = graph_path.read_bytes(), evidence_path.read_bytes()
        graph = json.loads(graph_raw)
        evidence = load_evidence(graph, json.loads(evidence_raw), evidence_path.parent)
        roots.append((item["id"], graph, evidence))
        sources.append({
            "root_id": item["id"], "graph_sha256": sha256(graph_raw).hexdigest(),
            "evidence_manifest_sha256": sha256(evidence_raw).hexdigest(),
            "association_status": evidence["association_status"],
        })
    result = summarize_cohort(roots, weak_threshold=args.weak_threshold)
    result["provenance"] = {
        "cohort_manifest_sha256": sha256(raw).hexdigest(),
        "roots": sorted(sources, key=lambda row: row["root_id"]),
    }
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
