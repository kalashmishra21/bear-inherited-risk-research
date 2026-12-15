"""Offline cross-root package-version overlap, with explicit coverage limits."""

from collections import defaultdict
import json
from pathlib import Path


def shared_versions(roots: list[tuple[str, dict]]) -> dict:
    """Count distinct supplied root IDs per observed reachable package version.

    Root IDs must identify distinct sampled applications or projects. This
    function does not infer repository identity or weak security signals.
    """
    snapshots = {}
    by_purl = defaultdict(set)
    for root_id, graph in roots:
        if not isinstance(root_id, str) or not root_id:
            raise ValueError("each root requires a nonempty stable ID")
        if not isinstance(graph, dict):
            raise ValueError(f"malformed graph for {root_id!r}")
        if graph.get("schema_version") != 1 or graph.get("completeness") not in {"complete", "partial"}:
            raise ValueError(f"unsupported graph for {root_id!r}")
        digest = graph.get("lockfile_sha256")
        if not isinstance(digest, str) or len(digest) != 64:
            raise ValueError(f"missing lockfile digest for {root_id!r}")
        if not isinstance(graph.get("nodes"), list) or not graph["nodes"]:
            raise ValueError(f"missing nodes for root {root_id!r}")
        if root_id in snapshots:
            if snapshots[root_id] != graph:
                raise ValueError(f"conflicting snapshots for root {root_id!r}")
            continue
        snapshots[root_id] = graph
        for node in graph.get("nodes", []):
            if not isinstance(node, dict) or not isinstance(node.get("purl"), str) or not isinstance(node.get("path"), str):
                raise ValueError(f"malformed node for root {root_id!r}")
            depth = node.get("depth")
            if depth is not None and (not isinstance(depth, int) or isinstance(depth, bool) or depth < 0):
                raise ValueError(f"invalid depth for root {root_id!r}")
            if isinstance(depth, int) and not isinstance(depth, bool) and depth > 0:
                by_purl[node["purl"]].add(root_id)
    return {
        "schema_version": 1,
        "measure": "observed_reachable_package_versions",
        "sampled_roots": len(snapshots),
        "partial_roots": sum(graph["completeness"] == "partial" for graph in snapshots.values()),
        "shared_versions": [
            {"purl": purl, "root_count": len(root_ids), "root_ids": sorted(root_ids)}
            for purl, root_ids in sorted(by_purl.items()) if len(root_ids) >= 2
        ],
    }


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Summarize observed shared package versions offline")
    parser.add_argument("manifest", type=Path, help="JSON with roots [{id, graph}]")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    roots = []
    for item in manifest["roots"]:
        graph_path = args.manifest.parent / item["graph"]
        roots.append((item["id"], json.loads(graph_path.read_text(encoding="utf-8"))))
    result = shared_versions(roots)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
