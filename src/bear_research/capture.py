"""Bounded, human-run capture of public Scorecard and OSV response snapshots.

This module performs network requests only when its CLI or capture function is
explicitly run by a human. It never installs packages or executes their code.
"""

from datetime import datetime, timezone
from hashlib import sha256
import argparse
import json
from pathlib import Path
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from .evidence import load_evidence


MAX_BODY = 2 * 1024 * 1024
MAX_SELECTED_PURLS = 30
MAX_OSV_PAGES = 4


def _timestamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _http_fetch(url: str, payload: dict | None) -> tuple[int | None, bytes, str | None]:
    body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode() if payload else None
    headers = {"User-Agent": "bear-independent-research/0.1", "Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    for attempt in range(3):
        try:
            with urlopen(Request(url, data=body, headers=headers), timeout=15) as response:
                status = response.status
                raw = response.read(MAX_BODY + 1)
            error = None
        except HTTPError as exc:
            status = exc.code
            raw = exc.read(MAX_BODY + 1)
            error = None
        except (URLError, TimeoutError, OSError) as exc:
            status, raw, error = None, b"", type(exc).__name__
        if len(raw) > MAX_BODY:
            raise ValueError("API response exceeds bounded capture size")
        if status not in {None, 429, 500, 502, 503, 504} or attempt == 2:
            return status, raw, error
        time.sleep(2 ** attempt)
    raise AssertionError("unreachable retry state")


def _store_response(output_dir: Path, label: str, url: str, payload: dict | None,
                    fetcher, timestamp) -> tuple[dict, object | None]:
    status, raw, error = fetcher(url, payload)
    if status is not None and (type(status) is not int or not 100 <= status <= 599):
        raise ValueError("capture transport returned invalid HTTP status")
    if status is None and (not isinstance(error, str) or not error):
        raise ValueError("capture transport failure requires an error label")
    if not isinstance(raw, bytes) or len(raw) > MAX_BODY:
        raise ValueError("capture response is not bounded bytes")
    entry = {"source_url": url, "retrieved_at_utc": timestamp(), "http_status": status}
    if payload is not None:
        entry["request"] = payload
    if status is None:
        entry["transport_error"] = error
    if status != 200:
        return entry, None
    name = f"raw/{label}-{sha256((url + json.dumps(payload, sort_keys=True)).encode()).hexdigest()[:16]}.json"
    path = output_dir / name
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)
    entry.update({"body_path": name, "body_sha256": sha256(raw).hexdigest()})
    try:
        return entry, json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        return entry, None


def capture_selected(graph: dict, mappings: list[dict], selected_purls: list[str],
                     output_dir: Path, fetcher=_http_fetch, *, timestamp=_timestamp,
                     fixture_kind="OBSERVED_CLAIM_USER_SUPPLIED") -> dict:
    """Capture at most thirty explicitly selected reachable package versions.

    Creates one new manifest. A failed or partial capture is kept in its own
    directory; retries should use a new directory rather than overwrite it.
    """
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = output_dir / "manifest.json"
    if manifest_path.exists():
        raise ValueError("capture manifest already exists; use a new snapshot directory")
    if not isinstance(selected_purls, list) or not 1 <= len(selected_purls) <= MAX_SELECTED_PURLS or len(set(selected_purls)) != len(selected_purls):
        raise ValueError(f"select 1–{MAX_SELECTED_PURLS} distinct package versions")
    if not isinstance(graph, dict) or not isinstance(graph.get("nodes"), list):
        raise ValueError("unsupported graph")
    reachable = {node["purl"] for node in graph["nodes"] if isinstance(node, dict) and node.get("depth") is not None}
    if not set(selected_purls) <= reachable:
        raise ValueError("selected package version is not reachable in this graph")
    if fixture_kind not in {"SYNTHETIC_ONLY_NOT_OBSERVED", "OBSERVED_CLAIM_USER_SUPPLIED"}:
        raise ValueError("invalid fixture kind")
    initial = {"schema_version": 1, "fixture_kind": fixture_kind,
               "mappings": mappings, "scorecards": [], "osv": []}
    normalized = load_evidence(graph, initial, output_dir)
    repo_spellings = {}
    for purl in sorted(selected_purls):
        mapping = normalized["mappings"].get(purl, {})
        if mapping.get("status") == "mapped":
            canonical = mapping["repository"]
            observed = mapping.get("repository_observed") or canonical
            # Prefer the pinned GitHub root spelling when it is available.
            if canonical not in repo_spellings or mapping.get("method") == "frozen_github_root":
                repo_spellings[canonical] = observed
    scorecards = []
    for repo, observed in sorted(repo_spellings.items()):
        url = f"https://api.scorecard.dev/projects/{observed}"
        entry, _ = _store_response(output_dir, "scorecard", url, None, fetcher, timestamp)
        scorecards.append({"repository": repo, **entry})
    osv = []
    for purl in sorted(selected_purls):
        pages = []
        token = None
        for _ in range(MAX_OSV_PAGES):
            request = {"package": {"purl": purl}}
            if token:
                request["page_token"] = token
            entry, body = _store_response(output_dir, "osv", "https://api.osv.dev/v1/query",
                                          request, fetcher, timestamp)
            pages.append(entry)
            if entry["http_status"] != 200 or not isinstance(body, dict):
                break
            token = body.get("next_page_token")
            if not isinstance(token, str) or not token:
                break
        osv.append({"purl": purl, "pages": pages})
    manifest = {
        "schema_version": 1, "fixture_kind": fixture_kind,
        "graph_lockfile_sha256": graph["lockfile_sha256"],
        "capture_selection": sorted(selected_purls),
        "capture_limits": {"max_selected_purls": MAX_SELECTED_PURLS, "max_osv_pages": MAX_OSV_PAGES},
        "mappings": mappings, "scorecards": scorecards, "osv": osv,
    }
    # Validate associations and captured hashes before exposing the manifest.
    load_evidence(graph, manifest, output_dir)
    with manifest_path.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description="Human-run, bounded public Scorecard/OSV snapshot capture")
    parser.add_argument("graph", type=Path)
    parser.add_argument("mappings_file", type=Path, help="JSON {mappings:[...]} inside output directory")
    parser.add_argument("output_dir", type=Path)
    parser.add_argument("--purl", action="append", required=True, help=f"one reachable exact package-version pURL; repeat at most {MAX_SELECTED_PURLS} times")
    args = parser.parse_args()
    if args.mappings_file.parent.resolve() != args.output_dir.resolve():
        raise ValueError("mappings file must be inside the capture directory")
    graph = json.loads(args.graph.read_text(encoding="utf-8"))
    mapping_doc = json.loads(args.mappings_file.read_text(encoding="utf-8"))
    if not isinstance(mapping_doc, dict) or not isinstance(mapping_doc.get("mappings"), list):
        raise ValueError("mappings file requires a mappings array")
    capture_selected(graph, mapping_doc["mappings"], args.purl, args.output_dir)


if __name__ == "__main__":
    main()
