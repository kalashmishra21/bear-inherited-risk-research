"""Offline root-level Q1–Q3 dataset summary from pinned analysis snapshots.

Counts describe supplied roots only. This module computes no ecosystem prevalence,
confidence interval, or causal security-risk estimate.
"""

import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path


def summarize_study(analyses: list[tuple[str, dict]], cohort: dict, *, empirical: bool = False) -> dict:
    if not analyses or not isinstance(cohort, dict) or cohort.get("sampled_roots") != len(analyses):
        raise ValueError("cohort and root analysis counts disagree")
    ids = [root_id for root_id, _ in analyses]
    if any(not isinstance(root_id, str) or not root_id for root_id in ids) or len(set(ids)) != len(ids):
        raise ValueError("root IDs must be unique nonempty strings")
    q1 = defaultdict(lambda: defaultdict(int))
    scorecard_versions = defaultdict(int)
    root_statuses = defaultdict(int)
    q2 = defaultdict(int)
    osv = defaultdict(int)
    root_thresholds, weak_thresholds = set(), set()
    synthetic = []
    check_names = sorted({name for _, report in analyses for name in report["q1"]["checks"]})
    for root_id, report in analyses:
        if not isinstance(report, dict) or report.get("schema_version") != 1:
            raise ValueError("unsupported root report")
        if report.get("fixture_kind") == "SYNTHETIC_ONLY_NOT_OBSERVED":
            synthetic.append(root_id)
        elif report.get("fixture_kind") != "OBSERVED_CLAIM_USER_SUPPLIED":
            raise ValueError("root report fixture status unknown")
        root_q1, root_q2, root_osv = report["q1"], report["q2"], report["osv"]
        for version, count in root_q1.get("scorecard_versions_with_check_lists", {}).items():
            scorecard_versions[version] += count
        root_thresholds.add(root_q2["root_threshold_exploratory"])
        weak_thresholds.add(root_q2["weak_threshold_exploratory"])
        root_status = root_q2["root_status"]
        root_statuses[root_status] += 1
        q2["unmapped_dependency_roots"] += bool(root_q1["unmapped_dependency_versions"])
        q2["partial_graph_roots"] += report["graph_completeness"] != "complete"
        if root_status == "well_scored":
            q2["well_scored_roots"] += 1
            weak = root_q2["weak_dependency_repositories"]
            unknown = root_q2["unknown_dependency_repositories"]
            weak_found = any(weak[scope] for scope in ("direct", "transitive"))
            unknown_found = any(unknown[scope] for scope in ("direct", "transitive"))
            unmapped_by_scope = root_q2.get("unmapped_dependency_versions", {"direct": [], "transitive": []})
            for scope in ("direct", "transitive"):
                q2[f"observed_weak_{scope}_roots"] += bool(weak[scope])
                q2[f"unknown_{scope}_evidence_roots"] += bool(unknown[scope] or unmapped_by_scope[scope])
            q2["observed_weak_roots"] += weak_found
            q2["unknown_dependency_evidence_roots"] += unknown_found or bool(root_q1["unmapped_dependency_versions"])
            q2["observed_no_weak_with_complete_coverage_roots"] += (
                not weak_found and not unknown_found and not root_q1["unmapped_dependency_versions"]
                and report["graph_completeness"] == "complete"
            )
        for name in check_names:
            counts = root_q1["checks"].get(name)
            eligible = root_q1["repositories_with_check_lists"]
            q1[name]["eligible_root_repository_observations"] += eligible
            if counts is None:
                q1[name]["missing_root_repository_observations"] += eligible
                continue
            if (counts["evaluated_repositories"] + counts["inconclusive_repositories"]
                    + counts["missing_repositories"] != eligible):
                raise ValueError("per-check denominator does not match eligible repositories")
            q1[name]["evaluated_root_repository_observations"] += counts["evaluated_repositories"]
            q1[name]["inconclusive_root_repository_observations"] += counts["inconclusive_repositories"]
            q1[name]["missing_root_repository_observations"] += counts["missing_repositories"]
            q1[name]["low_root_repository_observations"] += counts["low_repositories"]
        for key in ("dependency_versions", "complete_queries", "partial_queries", "unknown_queries"):
            osv[key] += root_osv[key]
    if len(root_thresholds) != 1 or len(weak_thresholds) != 1:
        raise ValueError("root reports use different exploratory thresholds")
    if empirical and (synthetic or cohort.get("synthetic_root_ids")):
        raise ValueError("synthetic fixtures cannot enter an empirical dataset")
    return {
        "schema_version": 1,
        "measure": "descriptive_supplied_roots_only",
        "sample_kind": "empirical_user_supplied_unverified" if empirical else "integration_or_exploratory",
        "root_count": len(ids), "root_ids": sorted(ids), "synthetic_root_ids": sorted(synthetic),
        "q1": {"unit": "root_by_distinct_dependency_repository_by_check",
               "scorecard_version_root_repository_observations": dict(sorted(scorecard_versions.items())),
               "mixed_scorecard_versions": len(scorecard_versions) > 1,
               "checks": {name: dict(sorted(counts.items())) for name, counts in sorted(q1.items())}},
        "q2": {"unit": "root_application", "root_status_counts": dict(sorted(root_statuses.items())),
               "root_threshold_exploratory": next(iter(root_thresholds)),
               "weak_threshold_exploratory": next(iter(weak_thresholds)),
               **{key: q2[key] for key in ("well_scored_roots", "observed_weak_roots",
                    "observed_weak_direct_roots", "observed_weak_transitive_roots",
                    "unknown_direct_evidence_roots", "unknown_transitive_evidence_roots",
                    "unknown_dependency_evidence_roots", "unmapped_dependency_roots",
                    "partial_graph_roots", "observed_no_weak_with_complete_coverage_roots")}},
        "q3": {"unit": "distinct_root", "shared_package_versions": cohort.get("shared_package_versions"),
               "shared_repositories": cohort.get("shared_repositories")},
        "osv_coverage": dict(sorted(osv.items())),
    }


def _read_pinned(base: Path, entry: dict) -> tuple[dict, str]:
    relative, digest = entry.get("path"), entry.get("sha256")
    if not isinstance(relative, str) or not isinstance(digest, str) or len(digest) != 64:
        raise ValueError("dataset input requires path and SHA-256")
    path = (base.resolve() / relative).resolve()
    if not path.is_relative_to(base.resolve()) or not path.is_file():
        raise ValueError("dataset input path leaves manifest directory")
    raw = path.read_bytes()
    if sha256(raw).hexdigest() != digest:
        raise ValueError("dataset input checksum mismatch")
    return json.loads(raw), digest


def main() -> None:
    parser = argparse.ArgumentParser(description="Aggregate pinned offline BEAR root reports")
    parser.add_argument("manifest", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    raw = args.manifest.read_bytes()
    manifest = json.loads(raw)
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1 or not isinstance(manifest.get("roots"), list):
        raise ValueError("dataset manifest requires schema v1 and roots")
    if manifest.get("sample_kind") not in {"integration", "frozen_frame_empirical"}:
        raise ValueError("dataset sample kind must be explicit")
    base = args.manifest.parent
    cohort, cohort_digest = _read_pinned(base, manifest["cohort"])
    analyses, input_digests = [], []
    for row in manifest["roots"]:
        if not isinstance(row, dict) or not isinstance(row.get("root_id"), str):
            raise ValueError("invalid root row")
        report, digest = _read_pinned(base, row["analysis"])
        analyses.append((row["root_id"], report))
        input_digests.append({"root_id": row["root_id"], "analysis_sha256": digest})
    result = summarize_study(analyses, cohort, empirical=manifest["sample_kind"] == "frozen_frame_empirical")
    result["provenance"] = {"dataset_manifest_sha256": sha256(raw).hexdigest(),
                            "cohort_sha256": cohort_digest,
                            "root_analyses": sorted(input_digests, key=lambda row: row["root_id"])}
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
