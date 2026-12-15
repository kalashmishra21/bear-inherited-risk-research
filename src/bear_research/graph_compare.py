"""Offline comparison of observed npm package-version edges across sources.

Installed paths, generic resolution, logical npm trees and SBOM/GUAC views are
different evidence types. This module never interprets missing edges as zero.
"""

import argparse
from collections import deque
from hashlib import sha256
import json
from pathlib import Path
from urllib.parse import unquote

from .lockfile import LockfileError, _purl


def _npm_purl(name: object, version: object) -> str:
    if not isinstance(name, str) or not isinstance(version, str):
        raise ValueError("npm name and exact version are required")
    try:
        return _purl(name.lower(), version)
    except LockfileError as exc:
        raise ValueError("unsupported npm package-version identity") from exc


def _canonical_purl(value: object) -> str | None:
    if not isinstance(value, str) or not value.startswith("pkg:npm/") or "?" in value or "#" in value:
        return None
    remainder = value[len("pkg:npm/"):]
    if "@" not in remainder:
        return None
    encoded_name, version = remainder.rsplit("@", 1)
    try:
        return _npm_purl(unquote(encoded_name), unquote(version))
    except ValueError:
        return None


def _view(source: str, context: str, root: str | None, nodes: set[str], edges: set[tuple[str, str]],
          *, status: str, edge_status: str, **extra) -> dict:
    return {"schema_version": 1, "source": source, "context": context,
            "root_purl": root, "status": status, "edge_status": edge_status,
            "nodes": sorted(nodes), "edges": [list(edge) for edge in sorted(edges)], **extra}


def lockfile_view(graph: dict) -> dict:
    if not isinstance(graph, dict) or graph.get("schema_version") != 1 or graph.get("completeness") not in {"complete", "partial"}:
        raise ValueError("unsupported lockfile graph")
    reachable = {node["path"]: _canonical_purl(node["purl"]) for node in graph["nodes"] if node.get("depth") is not None}
    if not reachable or any(purl is None for purl in reachable.values()) or reachable.get("") != _canonical_purl(graph.get("root_purl")):
        raise ValueError("lockfile graph has unsupported reachable identity")
    edges = set()
    for edge in graph["edges"]:
        if edge["from"] not in reachable or edge["to"] not in reachable:
            raise ValueError("lockfile edge references unreachable instance")
        edges.add((reachable[edge["from"]], reachable[edge["to"]]))
    return _view("lockfile", "application_lockfile", reachable[""], set(reachable.values()), edges,
                 status=graph["completeness"], edge_status="observed",
                 instance_count=len(reachable), instance_edge_count=len(graph["edges"]),
                 collapsed_version_edge_count=len(edges), resolution_validity=graph.get("resolution_validity"))


def depsdev_view(data: object, expected_root: str) -> dict:
    if data is None:
        return _view("deps_dev", "generic_historical_resolution", expected_root, set(), set(),
                     status="unavailable", edge_status="unknown")
    if not isinstance(data, dict) or not isinstance(data.get("nodes"), list) or not data["nodes"] or not isinstance(data.get("edges"), list):
        raise ValueError("malformed deps.dev dependency response")
    identifiers, self_nodes = [], []
    for index, node in enumerate(data["nodes"]):
        if not isinstance(node, dict) or not isinstance(node.get("versionKey"), dict):
            raise ValueError("malformed deps.dev node")
        key = node["versionKey"]
        if key.get("system") != "NPM":
            raise ValueError("non-npm deps.dev node in npm comparison")
        identifiers.append(_npm_purl(key.get("name"), key.get("version")))
        if node.get("relation") == "SELF":
            self_nodes.append(index)
    if len(self_nodes) != 1 or identifiers[self_nodes[0]] != expected_root:
        raise ValueError("deps.dev SELF node does not match pinned root")
    adjacency = {index: [] for index in range(len(identifiers))}
    for edge in data["edges"]:
        if not isinstance(edge, dict):
            raise ValueError("malformed deps.dev edge")
        source, target = edge.get("fromNode"), edge.get("toNode")
        if type(source) is not int or type(target) is not int or source not in adjacency or target not in adjacency:
            raise ValueError("deps.dev edge references invalid node index")
        adjacency[source].append(target)
    seen, queue = {self_nodes[0]}, deque([self_nodes[0]])
    while queue:
        for child in adjacency[queue.popleft()]:
            if child not in seen:
                seen.add(child)
                queue.append(child)
    edges = {(identifiers[source], identifiers[target]) for source in seen for target in adjacency[source] if target in seen}
    partial = bool(data.get("error")) or len(seen) != len(identifiers) or any(node.get("errors") for node in data["nodes"])
    return _view("deps_dev", "generic_historical_resolution", expected_root,
                 {identifiers[index] for index in seen}, edges,
                 status="partial" if partial else "complete", edge_status="observed",
                 unreachable_nodes=len(identifiers) - len(seen))


def cyclonedx_view(bom: dict, *, source: str = "cyclonedx") -> dict:
    if not isinstance(bom, dict) or bom.get("bomFormat") != "CycloneDX" or not isinstance(bom.get("metadata"), dict):
        raise ValueError("malformed CycloneDX document")
    root = bom["metadata"].get("component")
    components = bom.get("components", [])
    if (root is not None and not isinstance(root, dict)) or not isinstance(components, list):
        raise ValueError("CycloneDX root or components missing")
    if root is None and source != "syft":
        raise ValueError("derived CycloneDX root missing")
    refs, unsupported = {}, 0
    for component in ([root] if root is not None else []) + components:
        if not isinstance(component, dict) or not isinstance(component.get("bom-ref"), str) or not component["bom-ref"]:
            raise ValueError("CycloneDX component lacks bom-ref")
        ref = component["bom-ref"]
        if ref in refs:
            raise ValueError("duplicate CycloneDX bom-ref")
        canonical = _canonical_purl(component.get("purl"))
        if canonical is None:
            unsupported += 1
        refs[ref] = canonical
    root_purl = refs[root["bom-ref"]] if root is not None else None
    if root is not None and root_purl is None and source != "syft":
        raise ValueError("CycloneDX root lacks comparable npm pURL")
    dependencies = bom.get("dependencies")
    if dependencies is None:
        return _view(source, "installed_observation" if source == "syft" else "lockfile_derived_sbom",
                     root_purl, {p for p in refs.values() if p}, set(), status="partial",
                     edge_status="unknown", unsupported_components=unsupported,
                     unrepresented_components=len(refs),
                     duplicate_version_instances=len([p for p in refs.values() if p]) - len({p for p in refs.values() if p}))
    if not isinstance(dependencies, list):
        raise ValueError("CycloneDX dependencies must be an array")
    edges, ambiguous = set(), 0
    declared_refs = set()
    for item in dependencies:
        if not isinstance(item, dict) or item.get("ref") not in refs or not isinstance(item.get("dependsOn"), list):
            raise ValueError("malformed CycloneDX dependency entry")
        declared_refs.add(item["ref"])
        for target in item["dependsOn"]:
            if target not in refs:
                raise ValueError("CycloneDX dependency references missing component")
            if refs[item["ref"]] is None or refs[target] is None:
                ambiguous += 1
            else:
                edges.add((refs[item["ref"]], refs[target]))
    values = [p for p in refs.values() if p]
    unrepresented = len(set(refs) - declared_refs)
    return _view(source, "installed_observation" if source == "syft" else "lockfile_derived_sbom",
                 root_purl, set(values), edges,
                 status="partial" if ambiguous or unsupported or root_purl is None or unrepresented else "complete",
                 edge_status="observed", unsupported_components=unsupported, ambiguous_edges=ambiguous,
                 unrepresented_components=unrepresented,
                 duplicate_version_instances=len(values) - len(set(values)), root_identity_status="observed" if root_purl is not None else "unknown")


def _guac_purls(package: object) -> set[str]:
    if not isinstance(package, dict) or not isinstance(package.get("namespaces"), list):
        return set()
    result = set()
    for namespace in package["namespaces"]:
        if not isinstance(namespace, dict) or not isinstance(namespace.get("names"), list):
            continue
        for name in namespace["names"]:
            if not isinstance(name, dict) or not isinstance(name.get("versions"), list):
                continue
            for version in name["versions"]:
                if isinstance(version, dict):
                    purl = _canonical_purl(version.get("purl"))
                    if purl is None and isinstance(package.get("type"), str) and package["type"].lower() == "npm":
                        namespace_value, local_name, exact_version = namespace.get("namespace"), name.get("name"), version.get("version")
                        if isinstance(namespace_value, str) and isinstance(local_name, str):
                            full_name = f"{namespace_value}/{local_name}" if namespace_value else local_name
                            try:
                                purl = _npm_purl(full_name, exact_version)
                            except ValueError:
                                pass
                    if purl:
                        result.add(purl)
    return result


def guac_view(response: dict, expected_origin: str) -> dict:
    if not isinstance(expected_origin, str) or not expected_origin:
        raise ValueError("GUAC comparison requires exact SBOM origin")
    data = response.get("data", response) if isinstance(response, dict) else None
    if not isinstance(data, dict) or response.get("errors") or not isinstance(data.get("IsDependency"), list):
        raise ValueError("malformed GUAC GraphQL dependency export")
    matching = [edge for edge in data["IsDependency"] if isinstance(edge, dict) and edge.get("origin") == expected_origin]
    if not matching:
        return _view("guac", "sbom_ingested_graph", None, set(), set(), status="unavailable",
                     edge_status="unknown", scoped_origin=expected_origin, matched_origin_edges=0)
    edges, nodes = set(), set()
    ambiguous, unversioned = 0, 0
    for edge in matching:
        sources, targets = _guac_purls(edge.get("package")), _guac_purls(edge.get("dependencyPackage"))
        if not sources or not targets:
            unversioned += 1
            continue
        if len(sources) != 1 or len(targets) != 1:
            ambiguous += 1
            continue
        source, target = next(iter(sources)), next(iter(targets))
        nodes.update((source, target))
        edges.add((source, target))
    return _view("guac", "sbom_ingested_graph", None, nodes, edges,
                 status="partial" if ambiguous or unversioned else "observed",
                 edge_status="observed", scoped_origin=expected_origin,
                 matched_origin_edges=len(matching), ambiguous_edges=ambiguous,
                 unversioned_edges=unversioned)


def npm_ls_view(data: dict) -> dict:
    if not isinstance(data, dict):
        raise ValueError("npm ls JSON must be an object")
    root = _npm_purl(data.get("name"), data.get("version"))
    nodes, edges = {root}, set()
    missing = 0
    def visit(parent: str, item: dict) -> None:
        nonlocal missing
        children = item.get("dependencies", {})
        if not isinstance(children, dict):
            raise ValueError("npm ls dependencies must be an object")
        for declared_name, child in children.items():
            if not isinstance(child, dict):
                missing += 1
                continue
            try:
                purl = _npm_purl(child.get("name", declared_name), child.get("version"))
            except ValueError:
                missing += 1
                continue
            nodes.add(purl)
            edges.add((parent, purl))
            visit(purl, child)
    visit(root, data)
    partial = missing or data.get("problems") or data.get("error")
    return _view("npm_ls", "logical_tree", root, nodes, edges,
                 status="partial" if partial else "observed", edge_status="observed",
                 missing_or_unsupported_children=missing)


def compare_views(reference: dict, comparison: dict) -> dict:
    if reference.get("root_purl") and comparison.get("root_purl") and reference["root_purl"] != comparison["root_purl"]:
        status = "root_identity_mismatch"
    elif reference.get("edge_status") == "unknown" or comparison.get("edge_status") == "unknown":
        status = "not_comparable_missing_edges"
    else:
        status = None
    result = {"schema_version": 1, "reference_source": reference.get("source"),
              "comparison_source": comparison.get("source"),
              "reference_status": reference.get("status"), "comparison_status": comparison.get("status"),
              "reference_context": reference.get("context"), "comparison_context": comparison.get("context")}
    if status:
        return {**result, "status": status, "common_edge_count": None,
                "only_in_reference_count": None, "only_in_comparison_count": None,
                "only_in_reference": None, "only_in_comparison": None}
    left = {tuple(edge) for edge in reference["edges"]}
    right = {tuple(edge) for edge in comparison["edges"]}
    if comparison.get("context") == "lockfile_derived_sbom" and left == right and reference.get("status") == "complete" and comparison.get("status") == "complete":
        status = "derived_representation_agrees"
    elif reference.get("status") == "partial" or comparison.get("status") == "partial":
        status = "partial_observed_difference_only"
    elif left != right:
        status = "contextual_difference_observed"
    else:
        status = "observed_version_edges_agree"
    # A source with partial edge coverage cannot establish absence of an edge.
    # The opposing source may still contribute observed edges absent from a
    # complete reference; keep the two directional claims independent.
    left_only_known = comparison.get("status") != "partial"
    right_only_known = reference.get("status") != "partial"
    return {**result, "status": status, "common_edge_count": len(left & right),
            "only_in_reference_count": len(left - right) if left_only_known else None,
            "only_in_comparison_count": len(right - left) if right_only_known else None,
            "only_in_reference": [list(edge) for edge in sorted(left - right)] if left_only_known else None,
            "only_in_comparison": [list(edge) for edge in sorted(right - left)] if right_only_known else None}


def main() -> None:
    parser = argparse.ArgumentParser(description="Compare pinned npm graph views offline")
    parser.add_argument("graph", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--depsdev", type=Path)
    parser.add_argument("--npm-ls", type=Path)
    parser.add_argument("--derived-cdx", type=Path)
    parser.add_argument("--syft-cdx", type=Path)
    parser.add_argument("--guac-export", type=Path)
    parser.add_argument("--guac-origin")
    args = parser.parse_args()
    graph_raw = args.graph.read_bytes()
    reference = lockfile_view(json.loads(graph_raw))
    sources = {}
    optional = [("deps_dev", args.depsdev), ("npm_ls", args.npm_ls),
                ("derived_cdx", args.derived_cdx),
                ("syft", args.syft_cdx), ("guac", args.guac_export)]
    for name, path in optional:
        if path is None:
            continue
        raw = path.read_bytes()
        data = json.loads(raw)
        if name == "deps_dev":
            view = depsdev_view(data, reference["root_purl"])
        elif name == "npm_ls":
            view = npm_ls_view(data)
        elif name == "derived_cdx":
            view = cyclonedx_view(data, source="derived_cdx")
        elif name == "syft":
            view = cyclonedx_view(data, source="syft")
        else:
            view = guac_view(data, args.guac_origin)
        sources[name] = {"view": view, "comparison": compare_views(reference, view),
                         "input_sha256": sha256(raw).hexdigest()}
    result = {"schema_version": 1, "reference": reference,
              "reference_sha256": sha256(graph_raw).hexdigest(), "sources": sources}
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
