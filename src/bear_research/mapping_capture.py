"""Human-run bounded capture of exact-version npm repository assertions.

The npm version metadata repository field is a publisher assertion, not proof
that the package artifact was built from that repository.
"""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
from urllib.parse import quote

from .capture import MAX_SELECTED_PURLS, _http_fetch, _store_response, _timestamp
from .evidence import EvidenceError, _metadata_repository, _npm_identity, _observed_repository, load_evidence


_COMMIT = re.compile(r"^[0-9a-f]{40}$")
_DIGEST = re.compile(r"^[0-9a-f]{64}$")


def capture_mappings(graph: dict, selected_purls: list[str], output_dir: Path,
                     fetcher=_http_fetch, *, timestamp=_timestamp,
                     frozen_root: dict | None = None) -> dict:
    output_dir = Path(output_dir)
    if not isinstance(selected_purls, list) or not 1 <= len(selected_purls) <= MAX_SELECTED_PURLS or len(set(selected_purls)) != len(selected_purls):
        raise ValueError(f"select 1–{MAX_SELECTED_PURLS} distinct exact package versions")
    if not isinstance(graph, dict) or not isinstance(graph.get("nodes"), list):
        raise ValueError("unsupported graph")
    reachable = {node["purl"] for node in graph["nodes"] if isinstance(node, dict) and node.get("depth") is not None}
    if not set(selected_purls) <= reachable:
        raise ValueError("selected package version is not reachable")
    if frozen_root is not None:
        if (not isinstance(frozen_root, dict)
                or set(frozen_root) != {"repository", "pinned_commit", "eligibility_summary_sha256", "lockfile_sha256"}
                or frozen_root["lockfile_sha256"] != graph.get("lockfile_sha256")
                or graph.get("root_purl") not in selected_purls
                or not isinstance(frozen_root["pinned_commit"], str)
                or not _COMMIT.fullmatch(frozen_root["pinned_commit"])
                or not isinstance(frozen_root["eligibility_summary_sha256"], str)
                or not _DIGEST.fullmatch(frozen_root["eligibility_summary_sha256"])):
            raise ValueError("frozen root requires the selected root, pinned commit and matching eligibility summary")
        root_repository = _observed_repository(frozen_root["repository"])
    output_dir.mkdir(parents=True, exist_ok=True)
    target = output_dir / "mappings.json"
    if target.exists():
        raise ValueError("mapping snapshot already exists; use a new directory")
    rows = []
    for purl in sorted(selected_purls):
        if frozen_root is not None and purl == graph["root_purl"]:
            rows.append({"purl": purl, "status": "mapped", "repository": root_repository,
                         "method": "frozen_github_root",
                         "source_url": f"https://{root_repository}/tree/{frozen_root['pinned_commit']}",
                         "retrieved_at_utc": timestamp(),
                         "source_sha256": frozen_root["eligibility_summary_sha256"]})
            continue
        name, version = _npm_identity(purl)
        url = f"https://registry.npmjs.org/{quote(name, safe='')}/{quote(version, safe='')}"
        entry, body = _store_response(output_dir, "npm-metadata", url, None, fetcher, timestamp)
        source_digest = entry.get("body_sha256") or sha256((url + "\0" + str(entry["http_status"])).encode()).hexdigest()
        row = {"purl": purl, "status": "unknown", "method": "npm_metadata_unavailable_or_unusable",
               "source_sha256": source_digest, "source_url": url,
               "retrieved_at_utc": entry["retrieved_at_utc"],
               "metadata_http_status": entry["http_status"],
               "metadata_body_path": entry.get("body_path"),
               "metadata_transport_error": entry.get("transport_error")}
        if entry["http_status"] == 200 and isinstance(body, dict) and body.get("name") == name and body.get("version") == version:
            try:
                repository = _metadata_repository(body.get("repository"))
            except EvidenceError:
                pass
            else:
                row = {"purl": purl, "status": "mapped", "method": "npm_version_metadata",
                       "repository": repository, **entry}
        rows.append(row)
    document = {"schema_version": 1, "graph_lockfile_sha256": graph["lockfile_sha256"],
                "selection": sorted(selected_purls), "mappings": rows}
    load_evidence(graph, {"schema_version": 1, "graph_lockfile_sha256": graph["lockfile_sha256"],
                          "mappings": rows, "scorecards": [], "osv": []}, output_dir)
    with target.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(json.dumps(document, indent=2, sort_keys=True) + "\n")
    return document


def main() -> None:
    parser = argparse.ArgumentParser(description="Capture exact-version npm repository mapping assertions")
    parser.add_argument("graph", type=Path)
    parser.add_argument("output_dir", type=Path)
    parser.add_argument("--purl", action="append", required=True)
    parser.add_argument("--eligibility-summary", type=Path)
    parser.add_argument("--root-id")
    args = parser.parse_args()
    graph = json.loads(args.graph.read_text(encoding="utf-8"))
    if (args.eligibility_summary is None) != (args.root_id is None):
        parser.error("--eligibility-summary and --root-id must be supplied together")
    frozen_root = None
    if args.eligibility_summary is not None:
        raw = args.eligibility_summary.read_bytes()
        summary = json.loads(raw)
        if not isinstance(summary, dict) or summary.get("schema_version") != 1 or not isinstance(summary.get("strata"), list):
            raise ValueError("invalid eligibility summary")
        if any(not isinstance(stratum, dict) or not isinstance(stratum.get("eligible_roots"), list)
               or any(not isinstance(row, dict) for row in stratum["eligible_roots"])
               for stratum in summary["strata"]):
            raise ValueError("invalid eligible root rows")
        matches = [row for stratum in summary["strata"] for row in stratum.get("eligible_roots", [])
                   if str(row.get("id")) == args.root_id]
        if len(matches) != 1:
            raise ValueError("root ID is not unique in the eligibility summary")
        row = matches[0]
        frozen_root = {"repository": "github.com/" + row["full_name"],
                       "pinned_commit": row["pinned_commit"],
                       "eligibility_summary_sha256": sha256(raw).hexdigest(),
                       "lockfile_sha256": row["lockfile_sha256"]}
    capture_mappings(graph, args.purl, args.output_dir, frozen_root=frozen_root)


if __name__ == "__main__":
    main()
