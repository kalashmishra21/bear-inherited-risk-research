"""Deterministic offline summaries with explicit evidence denominators."""

from hashlib import sha256
from collections import Counter
import argparse
import json
import math
from pathlib import Path

from .evidence import load_evidence


def _threshold(value: float, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not 0 <= value <= 10:
        raise ValueError(f"{label} must be between 0 and 10")
    return float(value)


def _score(scorecards: dict, repository: str | None) -> float | None:
    record = scorecards.get(repository) if repository else None
    return record.get("score") if record and record.get("status") == "ok" else None


def analyze_evidence(graph: dict, evidence: dict, *, root_threshold: float = 7.0, weak_threshold: float = 5.0) -> dict:
    """Summarize Q1/Q2 evidence for one lockfile graph; never estimate prevalence."""
    root_threshold = _threshold(root_threshold, "root threshold")
    weak_threshold = _threshold(weak_threshold, "weak threshold")
    if graph.get("schema_version") != 1 or evidence.get("schema_version") != 1:
        raise ValueError("unsupported input schema")
    mappings = evidence["mappings"]
    scorecards = evidence["scorecards"]
    osv = evidence["osv"]
    root_mapping = mappings.get(graph["root_purl"], {})
    root_repo = root_mapping.get("repository") if root_mapping.get("status") == "mapped" else None
    root_score = _score(scorecards, root_repo)
    if root_repo is None:
        root_status = "unknown_mapping"
    elif root_score is None:
        root_status = "unknown_scorecard"
    elif root_score >= root_threshold:
        root_status = "well_scored"
    else:
        root_status = "below_root_threshold"

    dependency_purls = set()
    repository_depths = {}
    repository_scopes = {}
    unmapped_depths = {}
    uncollected_depths = {}
    unknown_mapping_depths = {}
    for node in graph["nodes"]:
        depth = node.get("depth")
        if not isinstance(depth, int) or isinstance(depth, bool) or depth <= 0:
            continue
        purl = node["purl"]
        dependency_purls.add(purl)
        mapping = mappings.get(purl)
        if mapping is None or mapping.get("status") != "mapped":
            unmapped_depths[purl] = min(depth, unmapped_depths.get(purl, depth))
            target = uncollected_depths if mapping is None else unknown_mapping_depths
            target[purl] = min(depth, target.get(purl, depth))
            continue
        repository = mapping["repository"]
        repository_depths[repository] = min(depth, repository_depths.get(repository, depth))
        repository_scopes.setdefault(repository, set()).add("direct" if depth == 1 else "transitive")

    repository_status = {}
    for repository in sorted(repository_depths):
        record = scorecards.get(repository)
        if record is None:
            repository_status[repository] = "missing_snapshot"
        elif record["status"] != "ok":
            repository_status[repository] = record["status"]
        elif record.get("score") is None:
            repository_status[repository] = "inconclusive"
        else:
            repository_status[repository] = "evaluated"

    check_records = {
        repository: scorecards[repository]["checks"]
        for repository in sorted(repository_depths)
        if repository in scorecards
        and scorecards[repository]["status"] == "ok"
        and scorecards[repository].get("checks_status") == "available"
    }
    check_versions = Counter(scorecards[repository].get("scorecard_version") or "unknown"
                             for repository in check_records)
    check_names = sorted({name for checks in check_records.values() for name in checks})
    check_summary = {}
    for name in check_names:
        scores = [checks[name] for checks in check_records.values() if name in checks]
        evaluated = [score for score in scores if score >= 0]
        check_summary[name] = {
            "eligible_repositories": len(check_records),
            "evaluated_repositories": len(evaluated),
            "inconclusive_repositories": sum(score == -1 for score in scores),
            "missing_repositories": len(check_records) - len(scores),
            "low_repositories": sum(score < weak_threshold for score in evaluated),
            "low_observations": [
                {"repository": repository, "score": checks[name],
                 "reason": scorecards[repository].get("check_reasons", {}).get(name)}
                for repository, checks in sorted(check_records.items())
                if name in checks and 0 <= checks[name] < weak_threshold
            ],
        }

    weak = {"direct": [], "transitive": []}
    unknown = {"direct": [], "transitive": []}
    for repository in sorted(repository_scopes):
        if repository == root_repo:
            continue
        score = _score(scorecards, repository)
        for category in sorted(repository_scopes[repository]):
            if score is None:
                unknown[category].append(repository)
            elif score < weak_threshold:
                weak[category].append(repository)

    osv_by_purl = {}
    for purl in sorted(dependency_purls):
        record = osv.get(purl)
        osv_by_purl[purl] = {
            "status": record["status"] if record else "missing_snapshot",
            "advisory_ids": record["advisory_ids"] if record else [],
        }
    complete_osv = [item for item in osv_by_purl.values() if item["status"] == "complete"]
    partial_osv = [item for item in osv_by_purl.values() if item["status"] == "partial"]

    return {
        "schema_version": 1,
        "fixture_kind": evidence.get("fixture_kind", "OBSERVED_CLAIM_USER_SUPPLIED"),
        "interpretation": "exploratory_offline_evidence_only",
        "graph_completeness": graph["completeness"],
        "association_status": evidence["association_status"],
        "provenance": {
            "lockfile_sha256": graph["lockfile_sha256"],
            "mappings": [
                {"purl": purl, **mapping}
                for purl, mapping in sorted(mappings.items())
            ],
            "scorecards": [
                {"repository": repo, "status": record["status"], "source_url": record["source_url"],
                 "retrieved_at_utc": record["retrieved_at_utc"], "body_sha256": record["body_sha256"],
                 "result_date": record.get("result_date"),
                 "scorecard_version": record.get("scorecard_version"),
                 "repository_commit": record.get("repository_commit")}
                for repo, record in sorted(scorecards.items())
            ],
            "osv": [
                {"purl": purl, "status": record["status"], "source_url": record["source_url"],
                 "retrieved_at_utc": record["retrieved_at_utc"], "body_sha256": record["body_sha256"],
                 "pages": record.get("pages", [])}
                for purl, record in sorted(osv.items())
            ],
        },
        "q1": {
            "unit": "distinct_mapped_dependency_repository",
            "mapped_dependency_repositories": len(repository_depths),
            "reachable_dependency_versions": len(dependency_purls),
            "unmapped_dependency_versions": len(unmapped_depths),
            "mapping_not_collected_versions": len(uncollected_depths),
            "mapping_unknown_versions": len(unknown_mapping_depths),
            "repositories_with_check_lists": len(check_records),
            "repositories_without_check_lists": len(repository_depths) - len(check_records),
            "scorecard_versions_with_check_lists": dict(sorted(check_versions.items())),
            "mixed_scorecard_versions": len(check_versions) > 1,
            "repository_status": dict(sorted(repository_status.items())),
            "checks": check_summary,
            "check_gap_threshold_exploratory": weak_threshold,
        },
        "q2": {
            "root_status": root_status,
            "root_score": root_score,
            "root_threshold_exploratory": root_threshold,
            "weak_threshold_exploratory": weak_threshold,
            "excluded_same_source_repository": int(root_repo in repository_depths) if root_repo else 0,
            "inheritance_evaluated": root_status == "well_scored",
            "unmapped_dependency_versions": {
                "direct": sorted(purl for purl, depth in unmapped_depths.items() if depth == 1),
                "transitive": sorted(purl for purl, depth in unmapped_depths.items() if depth > 1),
            },
            "mapping_not_collected_versions": {
                "direct": sorted(purl for purl, depth in uncollected_depths.items() if depth == 1),
                "transitive": sorted(purl for purl, depth in uncollected_depths.items() if depth > 1),
            },
            "weak_dependency_repositories": weak if root_status == "well_scored" else None,
            "unknown_dependency_repositories": unknown if root_status == "well_scored" else None,
        },
        "osv": {
            "unit": "distinct_reachable_package_version",
            "dependency_versions": len(dependency_purls),
            "complete_queries": len(complete_osv),
            "partial_queries": len(partial_osv),
            "unknown_queries": len(dependency_purls) - len(complete_osv) - len(partial_osv),
            "matched_package_versions": sum(bool(item["advisory_ids"]) for item in osv_by_purl.values()),
            "known_no_match_versions": sum(not item["advisory_ids"] for item in complete_osv),
            "by_package_version": osv_by_purl,
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Replay saved Scorecard and OSV evidence offline")
    parser.add_argument("graph", type=Path)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--root-threshold", type=float, default=7.0)
    parser.add_argument("--weak-threshold", type=float, default=5.0)
    args = parser.parse_args()
    graph_raw = args.graph.read_bytes()
    graph = json.loads(graph_raw)
    manifest_raw = args.manifest.read_bytes()
    manifest = json.loads(manifest_raw)
    evidence = load_evidence(graph, manifest, args.manifest.parent)
    result = analyze_evidence(graph, evidence, root_threshold=args.root_threshold, weak_threshold=args.weak_threshold)
    result["provenance"]["graph_file_sha256"] = sha256(graph_raw).hexdigest()
    result["provenance"]["manifest_sha256"] = sha256(manifest_raw).hexdigest()
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
