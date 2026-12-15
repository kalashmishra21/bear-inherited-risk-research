"""Narrow, deterministic comparison with npm's lockfile-only direct query.

This compares name/version pairs of root production dependencies only. npm's
query output is not treated as an installation-instance edge oracle.
"""

from hashlib import sha256
import argparse
import json
from pathlib import Path


def compare_direct(graph: dict, native_query: object) -> dict:
    if not isinstance(graph, dict) or graph.get("schema_version") != 1 or not isinstance(graph.get("edges"), list) or not isinstance(graph.get("nodes"), list):
        raise ValueError("unsupported graph")
    if graph.get("include_dev") is not False:
        raise ValueError("comparison requires the default graph without root development edges")
    if not isinstance(native_query, list):
        raise ValueError("npm query output must be a JSON array")
    nodes = {node["path"]: node for node in graph["nodes"]}
    graph_pairs = set()
    for edge in graph["edges"]:
        if edge["from"] != "":
            continue
        target = nodes.get(edge["to"])
        if target is None or edge.get("scope") not in {"runtime", "optional"}:
            raise ValueError("malformed root graph edge")
        graph_pairs.add(f"{target['name']}@{target['version']}")
    native_pairs = set()
    for item in native_query:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not item["name"] or not isinstance(item.get("version"), str) or not item["version"]:
            raise ValueError("npm query item lacks name or version")
        native_pairs.add(f"{item['name']}@{item['version']}")
    only_graph, only_native = sorted(graph_pairs - native_pairs), sorted(native_pairs - graph_pairs)
    if only_graph or only_native:
        comparison_status = "disagreement_needs_investigation"
    elif graph.get("completeness") != "complete":
        comparison_status = "partial_graph_cannot_establish_agreement"
    else:
        comparison_status = "agreement_on_direct_name_version_pairs"
    return {
        "schema_version": 1,
        "unit": "distinct_direct_production_name_version_pair",
        "comparison_status": comparison_status,
        "graph_completeness": graph.get("completeness"),
        "native_selector": ":root > .prod",
        "only_in_lockfile_graph": only_graph,
        "only_in_native_query": only_native,
        "common_pairs": sorted(graph_pairs & native_pairs),
        "limitations": "Neither pair agreement nor mismatch establishes full transitive edge equivalence; optional and peer classification may differ.",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Compare direct production pairs with native npm query output")
    parser.add_argument("graph", type=Path)
    parser.add_argument("native_query", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    graph_raw, native_raw = args.graph.read_bytes(), args.native_query.read_bytes()
    result = compare_direct(json.loads(graph_raw), json.loads(native_raw))
    result["provenance"] = {
        "graph_sha256": sha256(graph_raw).hexdigest(),
        "native_query_sha256": sha256(native_raw).hexdigest(),
    }
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
