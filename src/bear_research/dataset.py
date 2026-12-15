"""Deterministic offline replay of a checksum-bound root cohort.

The manifest is a declaration of supplied roots, not evidence that its
sampling frame or empirical observations have been independently validated.
"""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re

from .analysis import analyze_evidence
from .cohort import summarize_cohort
from .evidence import _repository, load_evidence
from .study import summarize_study
from .screening import validate_screening
from .pilot_capture import select_versions
from .sampling import freeze_selection


_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_COMMIT = re.compile(r"^[0-9a-f]{40}$")


def _read_pinned(base: Path, item: dict) -> tuple[dict, str, Path]:
    if not isinstance(item, dict) or not isinstance(item.get("path"), str) or not isinstance(item.get("sha256"), str):
        raise ValueError("each input requires a relative path and SHA-256")
    if not _DIGEST.fullmatch(item["sha256"]):
        raise ValueError("invalid input SHA-256")
    target = (base.resolve() / item["path"]).resolve()
    if not target.is_relative_to(base.resolve()) or not target.is_file():
        raise ValueError("dataset input must be inside manifest directory")
    raw = target.read_bytes()
    digest = sha256(raw).hexdigest()
    if digest != item["sha256"]:
        raise ValueError(f"dataset input checksum mismatch: {item['path']}")
    return json.loads(raw), digest, target


def _validate_empirical_linkage(manifest: dict, base: Path, root_ids: set[str]) -> dict:
    frame, frame_digest, frame_path = _read_pinned(base, manifest.get("frame"))
    selection, selection_digest, _ = _read_pinned(base, manifest.get("selection"))
    ledger, ledger_digest, _ = _read_pinned(base, manifest.get("eligibility_ledger"))
    summary, summary_digest, _ = _read_pinned(base, manifest.get("eligibility_summary"))
    expected_summary = validate_screening(selection, ledger)
    if (selection != freeze_selection(frame, frame_path.parent)
            or selection.get("schema_version") != 1 or summary.get("schema_version") != 1
            or not isinstance(selection.get("seed"), str) or not selection["seed"]
            or selection.get("snapshot_id") != summary.get("snapshot_id")
            or {key: value for key, value in summary.items() if key != "provenance"} != expected_summary
            or summary.get("provenance") != {"frame_sha256": frame_digest,
                                            "selection_sha256": selection_digest,
                                            "ledger_sha256": ledger_digest}
            or not isinstance(summary.get("strata"), list)):
        raise ValueError("eligibility summary is not bound to frozen selection")
    eligible = {}
    for stratum in summary["strata"]:
        if not isinstance(stratum, dict) or not isinstance(stratum.get("eligible_roots"), list):
            raise ValueError("malformed eligibility summary")
        for row in stratum["eligible_roots"]:
            if (not isinstance(row, dict) or type(row.get("id")) is not int or row["id"] < 1
                    or not isinstance(row.get("full_name"), str)
                    or not isinstance(row.get("pinned_commit"), str)
                    or not _COMMIT.fullmatch(row["pinned_commit"])
                    or not isinstance(row.get("lockfile_sha256"), str)
                    or not _DIGEST.fullmatch(row["lockfile_sha256"])):
                raise ValueError("invalid eligible GitHub repository ID")
            root_id = str(row["id"])
            if root_id in eligible:
                raise ValueError("duplicate eligible GitHub repository ID")
            eligible[root_id] = {"repository": _repository("github.com/" + row["full_name"]),
                                 "repository_observed": "github.com/" + row["full_name"],
                                 "pinned_commit": row["pinned_commit"],
                                 "lockfile_sha256": row["lockfile_sha256"]}
    if set(eligible) != root_ids:
        raise ValueError("dataset roots do not exactly match frozen eligible repository IDs")
    return {"snapshot_id": selection["snapshot_id"], "seed": selection["seed"],
            "frame_sha256": frame_digest,
            "selection_sha256": selection_digest,
            "eligibility_ledger_sha256": ledger_digest,
            "eligibility_summary_sha256": summary_digest,
            "eligible_roots": dict(sorted(eligible.items()))}


def replay_dataset(manifest: dict, base_dir: Path) -> dict:
    if (not isinstance(manifest, dict) or manifest.get("schema_version") != 1
            or manifest.get("sample_kind") not in {"integration", "frozen_frame_empirical"}
            or not isinstance(manifest.get("roots"), list) or not manifest["roots"]):
        raise ValueError("dataset requires schema v1, sample kind and nonempty roots")
    rows, analyses, cohorts, provenance = [], [], [], []
    seen = set()
    declared_ids = []
    for item in manifest["roots"]:
        if not isinstance(item, dict) or not isinstance(item.get("root_id"), str) or not item["root_id"]:
            raise ValueError("dataset root IDs must be unique and nonempty")
        declared_ids.append(item["root_id"])
    if len(set(declared_ids)) != len(declared_ids):
        raise ValueError("dataset root IDs must be unique and nonempty")
    if manifest["sample_kind"] == "frozen_frame_empirical":
        linkage = _validate_empirical_linkage(manifest, base_dir, set(declared_ids))
    else:
        linkage = None
    root_threshold = manifest.get("root_threshold_exploratory", 7.0)
    weak_threshold = manifest.get("weak_threshold_exploratory", 5.0)
    for item in manifest["roots"]:
        if not isinstance(item, dict) or not isinstance(item.get("root_id"), str) or not item["root_id"] or item["root_id"] in seen:
            raise ValueError("dataset root IDs must be unique and nonempty")
        root_id = item["root_id"]
        seen.add(root_id)
        graph, graph_digest, _ = _read_pinned(base_dir, item.get("graph"))
        evidence_manifest, evidence_digest, evidence_path = _read_pinned(base_dir, item.get("evidence"))
        evidence = load_evidence(graph, evidence_manifest, evidence_path.parent)
        if linkage is not None:
            expected = linkage["eligible_roots"][root_id]
            evidence_selection, selection_digest, _ = _read_pinned(base_dir, item.get("evidence_selection"))
            expected_selection = select_versions(graph, root_id, linkage["seed"])
            if (evidence_selection != {**expected_selection, "graph_sha256": graph_digest}
                    or evidence_manifest.get("capture_selection") != expected_selection["purls"]
                    or sorted(row.get("purl") for row in evidence_manifest.get("mappings", []))
                    != expected_selection["purls"]):
                raise ValueError("empirical evidence does not match preselected package versions")
            root_mapping = evidence["mappings"].get(graph["root_purl"])
            if graph.get("lockfile_sha256") != expected["lockfile_sha256"]:
                raise ValueError("empirical root graph does not match eligible lockfile")
            if (root_mapping is None or root_mapping.get("method") != "frozen_github_root"
                    or root_mapping.get("status") != "mapped"
                    or root_mapping.get("repository") != expected["repository"]
                    or root_mapping.get("source_sha256") != linkage["eligibility_summary_sha256"]
                    or root_mapping.get("source_url") !=
                    f"https://{expected['repository_observed']}/tree/{expected['pinned_commit']}"):
                raise ValueError("empirical root mapping is not bound to the frozen GitHub repository")
        report = analyze_evidence(graph, evidence, root_threshold=root_threshold,
                                  weak_threshold=weak_threshold)
        rows.append({"root_id": root_id, "analysis": report})
        analyses.append((root_id, report))
        cohorts.append((root_id, graph, evidence))
        provenance.append({"root_id": root_id, "graph_sha256": graph_digest,
                           "evidence_manifest_sha256": evidence_digest,
                           "evidence_selection_sha256": selection_digest if linkage is not None else None,
                           "lockfile_sha256": graph["lockfile_sha256"]})
    cohort = summarize_cohort(cohorts, weak_threshold=weak_threshold)
    study = summarize_study(analyses, cohort,
                            empirical=manifest["sample_kind"] == "frozen_frame_empirical")
    return {"schema_version": 1, "sample_kind": manifest["sample_kind"],
            "interpretation": "offline_supplied_roots_descriptive_only", "roots": sorted(rows, key=lambda row: row["root_id"]),
            "cohort": cohort, "study": study,
            "provenance": {"sources": sorted(provenance, key=lambda row: row["root_id"]),
                           "frozen_frame_linkage": linkage}}


def prepare_empirical_manifest(base: Path) -> dict:
    """Bind an already captured frozen cohort without copying or overwriting evidence."""
    def pin(relative: str) -> dict:
        target = base / relative
        if not target.is_file():
            raise ValueError(f"missing empirical input: {relative}")
        return {"path": relative, "sha256": sha256(target.read_bytes()).hexdigest()}
    manifest = {"schema_version": 1, "sample_kind": "frozen_frame_empirical",
                "frame": pin("frame/frame.json"),
                "selection": pin("selection.json"),
                "eligibility_ledger": pin("eligibility-ledger.json"),
                "eligibility_summary": pin("eligibility-summary.json"),
                "root_threshold_exploratory": 7.0, "weak_threshold_exploratory": 5.0}
    summary = json.loads((base / "eligibility-summary.json").read_bytes())
    roots = [row for stratum in summary["strata"] for row in stratum["eligible_roots"]]
    if not roots:
        raise ValueError("frozen frame has no eligible roots")
    _validate_empirical_linkage(manifest, base, {str(row["id"]) for row in roots})
    manifest["roots"] = [
        {"root_id": str(row["id"]),
         "graph": pin(f"roots/{row['id']}/graph.json"),
         "evidence_selection": pin(f"roots/{row['id']}/evidence-selection.json"),
         "evidence": pin(f"roots/{row['id']}/evidence/manifest.json")}
        for row in sorted(roots, key=lambda item: item["id"])
    ]
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description="Replay pinned BEAR root graphs and evidence offline")
    parser.add_argument("dataset_manifest", type=Path)
    parser.add_argument("output", type=Path, nargs="?")
    parser.add_argument("--prepare", action="store_true", help="write a new manifest from completed frozen captures")
    args = parser.parse_args()
    if args.prepare:
        if args.output is not None:
            parser.error("--prepare takes a dataset directory only")
        target = args.dataset_manifest / "dataset-manifest.json"
        document = prepare_empirical_manifest(args.dataset_manifest)
        with target.open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(json.dumps(document, indent=2, sort_keys=True) + "\n")
        print("frozen empirical roots", len(document["roots"]))
        return
    if args.output is None:
        parser.error("dataset replay requires an output file")
    raw = args.dataset_manifest.read_bytes()
    result = replay_dataset(json.loads(raw), args.dataset_manifest.parent)
    result["provenance"]["dataset_manifest_sha256"] = sha256(raw).hexdigest()
    with args.output.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(json.dumps(result, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
