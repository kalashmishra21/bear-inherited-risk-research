"""Preselect bounded graph evidence before human-run Scorecard/OSV capture."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from .analysis import analyze_evidence
from .capture import MAX_SELECTED_PURLS, capture_selected
from .evidence import load_evidence
from .mapping_capture import capture_mappings
from .screening import validate_screening
from .sampling import freeze_selection


def _eligible(base: Path) -> tuple[dict, dict, bytes, list[dict]]:
    selection_raw = (base / "selection.json").read_bytes()
    selection = json.loads(selection_raw)
    frame_raw = (base / "frame/frame.json").read_bytes()
    if selection != freeze_selection(json.loads(frame_raw), base / "frame"):
        raise ValueError("selection does not replay from copied frame")
    summary_raw = (base / "eligibility-summary.json").read_bytes()
    summary = json.loads(summary_raw)
    ledger_raw = (base / "eligibility-ledger.json").read_bytes()
    expected = validate_screening(selection, json.loads(ledger_raw))
    if (selection.get("schema_version") != 1 or summary.get("schema_version") != 1
            or selection.get("snapshot_id") != summary.get("snapshot_id")
            or {key: value for key, value in summary.items() if key != "provenance"} != expected
            or summary.get("provenance") != {
                "frame_sha256": sha256(frame_raw).hexdigest(),
                "selection_sha256": sha256(selection_raw).hexdigest(),
                "ledger_sha256": sha256(ledger_raw).hexdigest()}):
        raise ValueError("eligibility summary is not bound to the frozen selection")
    rows = []
    for stratum in summary["strata"]:
        if not stratum.get("screening_complete"):
            raise ValueError("screening must finish before evidence preselection")
        rows.extend(stratum["eligible_roots"])
    if len({row["id"] for row in rows}) != len(rows):
        raise ValueError("duplicate eligible root ID")
    return selection, summary, summary_raw, rows


def select_versions(graph: dict, root_id: str, seed: str) -> dict:
    """Retain every version when possible; otherwise sample each depth scope."""
    root = graph["root_purl"]
    depths = {}
    for node in graph["nodes"]:
        depth = node.get("depth")
        if isinstance(depth, int) and not isinstance(depth, bool) and depth > 0:
            purl = node["purl"]
            depths[purl] = min(depth, depths.get(purl, depth))
    def rank(purl: str) -> tuple[str, str]:
        return sha256(f"{seed}\0{root_id}\0{purl}".encode()).hexdigest(), purl
    direct = sorted((purl for purl, depth in depths.items() if depth == 1), key=rank)
    transitive = sorted((purl for purl, depth in depths.items() if depth > 1), key=rank)
    cap = MAX_SELECTED_PURLS - 1
    selected = direct[:min(len(direct), cap // 2)] + transitive[:min(len(transitive), cap - min(len(direct), cap // 2))]
    remaining = sorted(set(depths) - set(selected), key=rank)
    selected.extend(remaining[:cap - len(selected)])
    chosen = set(selected)
    return {"schema_version": 1, "root_id": root_id, "root_purl": root,
            "strategy": "all_if_within_cap_else_seeded_scope_balanced_versions",
            "max_selected_purls": MAX_SELECTED_PURLS,
            "reachable_dependency_versions": len(depths),
            "direct_total": len(direct), "transitive_total": len(transitive),
            "direct_selected": sum(depths[purl] == 1 for purl in chosen),
            "transitive_selected": sum(depths[purl] > 1 for purl in chosen),
            "purls": sorted({root, *chosen})}


def prepare_selections(base: Path) -> list[dict]:
    selection, _, _, rows = _eligible(base)
    prepared = []
    for row in rows:
        directory = base / "roots" / str(row["id"])
        graph_raw = (directory / "graph.json").read_bytes()
        graph = json.loads(graph_raw)
        if graph.get("lockfile_sha256") != row["lockfile_sha256"]:
            raise ValueError("eligible graph does not match pinned lockfile")
        item = select_versions(graph, str(row["id"]), selection["seed"])
        item["graph_sha256"] = sha256(graph_raw).hexdigest()
        prepared.append((directory / "evidence-selection.json", item))
    if any(path.exists() or (path.parent / "evidence").exists() for path, _ in prepared):
        raise ValueError("evidence selection or capture already exists; preserve the snapshot")
    for path, item in prepared:
        with path.open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(json.dumps(item, indent=2, sort_keys=True) + "\n")
    return [item for _, item in prepared]


def collect_root(base: Path, root_id: str, fetcher=None) -> dict:
    selection, _, summary_raw, rows = _eligible(base)
    matches = [row for row in rows if str(row["id"]) == root_id]
    if len(matches) != 1:
        raise ValueError("root ID is not uniquely eligible")
    row = matches[0]
    directory = base / "roots" / root_id
    graph_raw = (directory / "graph.json").read_bytes()
    graph = json.loads(graph_raw)
    item = json.loads((directory / "evidence-selection.json").read_text())
    expected = select_versions(graph, root_id, selection["seed"])
    if (item != {**expected, "graph_sha256": sha256(graph_raw).hexdigest()}
            or graph.get("lockfile_sha256") != row["lockfile_sha256"]):
        raise ValueError("evidence selection or graph changed after preselection")
    output = directory / "evidence"
    if output.exists():
        raise ValueError("evidence capture already exists; preserve the snapshot")
    frozen_root = {"repository": "github.com/" + row["full_name"],
                   "pinned_commit": row["pinned_commit"],
                   "eligibility_summary_sha256": sha256(summary_raw).hexdigest(),
                   "lockfile_sha256": row["lockfile_sha256"]}
    selected = item["purls"]
    if fetcher is None:
        mappings = capture_mappings(graph, selected, output, frozen_root=frozen_root)
        manifest = capture_selected(graph, mappings["mappings"], selected, output)
    else:
        mappings = capture_mappings(graph, selected, output, fetcher=fetcher, frozen_root=frozen_root)
        manifest = capture_selected(graph, mappings["mappings"], selected, output, fetcher=fetcher)
    report = analyze_evidence(graph, load_evidence(graph, manifest, output))
    report["provenance"]["graph_file_sha256"] = sha256(graph_raw).hexdigest()
    report["provenance"]["manifest_sha256"] = sha256((output / "manifest.json").read_bytes()).hexdigest()
    (directory / "analysis.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Preselect and collect bounded empirical evidence")
    parser.add_argument("mode", choices=["prepare", "collect"])
    parser.add_argument("dataset_dir", type=Path)
    parser.add_argument("root_id", nargs="?")
    args = parser.parse_args()
    if args.mode == "prepare":
        if args.root_id is not None:
            parser.error("prepare does not take a root ID")
        for item in prepare_selections(args.dataset_dir):
            print(item["root_id"], item["reachable_dependency_versions"],
                  item["direct_selected"], item["transitive_selected"])
    else:
        if args.root_id is None:
            parser.error("collect requires an eligible root ID")
        report = collect_root(args.dataset_dir, args.root_id)
        print(args.root_id, report["q1"]["mapped_dependency_repositories"],
              report["q1"]["mapping_not_collected_versions"], report["q2"]["root_status"])


if __name__ == "__main__":
    main()
