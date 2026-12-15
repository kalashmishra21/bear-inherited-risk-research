"""CycloneDX 1.6 representation of a complete lockfile-derived instance graph.

This is a derived resolution-record SBOM, not a Syft observation or proof of
the installed runtime inventory. Partial graphs are rejected.
"""

from hashlib import sha256
import argparse
import json
from pathlib import Path


def _component(node: dict, bom_ref: str, *, root: bool) -> dict:
    return {
        "type": "application" if root else "library",
        "bom-ref": bom_ref,
        "name": node["name"],
        "version": node["version"],
        "purl": node["purl"],
        "properties": [{"name": "bear:install-path", "value": node["path"] or "."}],
    }


def to_cyclonedx(graph: dict) -> dict:
    """Preserve installation-instance edges with unique deterministic BOM refs."""
    if (not isinstance(graph, dict) or graph.get("schema_version") != 1
            or graph.get("completeness") != "complete" or graph.get("unresolved")
            or not isinstance(graph.get("nodes"), list) or not isinstance(graph.get("edges"), list)):
        raise ValueError("CycloneDX export requires a complete graph v1")
    digest = graph.get("lockfile_sha256")
    if not isinstance(digest, str) or len(digest) != 64:
        raise ValueError("missing lockfile digest")
    reachable = {}
    for node in graph["nodes"]:
        if not isinstance(node, dict) or not isinstance(node.get("path"), str):
            raise ValueError("malformed graph node")
        if node.get("depth") is not None:
            if node["path"] in reachable:
                raise ValueError("duplicate installation path")
            if any(not isinstance(node.get(field), str) or not node[field] for field in ("name", "version", "purl")):
                raise ValueError("malformed reachable component")
            reachable[node["path"]] = node
    if "" not in reachable or reachable[""]["depth"] != 0 or reachable[""]["purl"] != graph.get("root_purl"):
        raise ValueError("missing graph root")
    refs = {path: "bear:instance:" + sha256((digest + "\0" + path).encode()).hexdigest() for path in reachable}
    edges = {path: set() for path in reachable}
    for edge in graph["edges"]:
        if not isinstance(edge, dict) or edge.get("from") not in refs or edge.get("to") not in refs:
            raise ValueError("edge references missing installation instance")
        edges[edge["from"]].add(refs[edge["to"]])
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": _component(reachable[""], refs[""], root=True),
            "properties": [{"name": "bear:graph-source", "value": "npm-package-lock-v3"},
                           {"name": "bear:lockfile-sha256", "value": digest}],
        },
        "components": [_component(reachable[path], refs[path], root=False) for path in sorted(reachable) if path],
        "dependencies": [
            {"ref": refs[path], "dependsOn": sorted(edges[path])}
            for path in sorted(reachable)
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Export a complete lockfile graph as derived CycloneDX 1.6")
    parser.add_argument("graph", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    bom = to_cyclonedx(json.loads(args.graph.read_text(encoding="utf-8")))
    args.output.write_text(json.dumps(bom, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
