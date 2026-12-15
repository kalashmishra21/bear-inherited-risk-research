"""Human-run, frozen-order eligibility screening without package execution.

Only GitHub repository metadata and pinned root manifests are fetched. Security
outcomes and graph comparisons play no part in eligibility decisions.
"""

import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen

from .lockfile import LockfileError, resolve_lockfile
from .screening import validate_screening
from .sampling import freeze_selection


_SHA = re.compile(r"^[0-9a-f]{40}$")
_MAX_API = 2 * 1024 * 1024
_MAX_MANIFEST = 16 * 1024 * 1024


def _fetch(url: str, limit: int) -> tuple[int, bytes]:
    headers = {"User-Agent": "bear-independent-research/0.1", "Accept": "application/vnd.github+json"}
    token = os.environ.get("BEAR_GITHUB_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = "Bearer " + token
    try:
        with urlopen(Request(url, headers=headers), timeout=20) as response:
            status, body = response.status, response.read(limit + 1)
    except HTTPError as exc:
        status, body = exc.code, exc.read(limit + 1)
    if len(body) > limit:
        raise ValueError("screening response exceeds bounded size")
    return status, body


def _save_response(directory: Path, label: str, url: str, limit: int, fetcher, timestamp) -> tuple[int, bytes, dict]:
    status, raw = fetcher(url, limit)
    if type(status) is not int or not 100 <= status <= 599 or not isinstance(raw, bytes) or len(raw) > limit:
        raise ValueError("invalid screening response")
    record = {"source_url": url, "retrieved_at_utc": timestamp(), "http_status": status,
              "response_sha256": sha256(raw).hexdigest()}
    if status == 200:
        saved = raw
        if label in {"repository", "commit"}:
            body = _json(raw)
            fields = ("id", "full_name", "private", "fork", "archived", "default_branch") if label == "repository" else ("sha",)
            saved = (json.dumps({key: body.get(key) for key in fields},
                                sort_keys=True, separators=(",", ":")) + "\n").encode()
            record["saved_body_kind"] = "selected_public_fields"
        path = directory / (label + ".json")
        with path.open("xb") as stream:
            stream.write(saved)
        record["body_path"] = path.name
        record["body_sha256"] = sha256(saved).hexdigest()
    return status, raw, record


def _json(body: bytes) -> dict:
    try:
        value = json.loads(body)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("malformed GitHub screening JSON") from exc
    if not isinstance(value, dict):
        raise ValueError("GitHub screening response must be an object")
    return value


def _timestamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _screen_one(row: dict, directory: Path, fetcher, timestamp) -> dict:
    repo_id, full_name = row["id"], row["full_name"]
    directory.mkdir(parents=True)
    observations = {}

    def get(label: str, url: str, limit: int = _MAX_API) -> tuple[int, bytes]:
        status, body, record = _save_response(directory, label, url, limit, fetcher, timestamp)
        observations[label] = record
        pending = directory / "capture.json.tmp"
        pending.write_text(json.dumps({"observations": observations, "decision": None},
                                      indent=2, sort_keys=True) + "\n", encoding="utf-8")
        pending.replace(directory / "capture.json")
        return status, body

    def excluded(reason: str, pinned_commit: str | None) -> dict:
        result = {"id": repo_id, "full_name": full_name, "status": "excluded",
                  "reason": reason, "pinned_commit": pinned_commit}
        (directory / "capture.json").write_text(json.dumps({"observations": observations, "decision": result},
                                                  indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return result

    status, raw = get("repository", f"https://api.github.com/repos/{full_name}")
    if status == 404:
        return excluded("inaccessible_pinned_commit", None)
    if status != 200:
        raise ValueError(f"GitHub repository lookup returned HTTP {status} for {repo_id}")
    repository = _json(raw)
    if (repository.get("id") != repo_id or repository.get("full_name") != full_name
            or repository.get("private") is not False or repository.get("fork") is not False
            or repository.get("archived") is not False):
        raise ValueError(f"frozen repository identity or eligibility drifted: {repo_id}")
    branch = repository.get("default_branch")
    if not isinstance(branch, str) or not branch:
        return excluded("inaccessible_pinned_commit", None)
    status, raw = get("commit", f"https://api.github.com/repos/{full_name}/commits/{quote(branch, safe='')}")
    if status == 404:
        return excluded("inaccessible_pinned_commit", None)
    if status != 200:
        raise ValueError(f"GitHub commit lookup returned HTTP {status} for {repo_id}")
    commit = _json(raw).get("sha")
    if not isinstance(commit, str) or not _SHA.fullmatch(commit):
        raise ValueError(f"invalid pinned commit for {repo_id}")
    prefix = f"https://raw.githubusercontent.com/{full_name}/{commit}/"
    status, package_raw = get("package", prefix + "package.json", _MAX_MANIFEST)
    if status == 404:
        return excluded("missing_root_package_json", commit)
    if status != 200:
        raise ValueError(f"pinned package.json returned HTTP {status} for {repo_id}")
    status, lock_raw = get("package-lock", prefix + "package-lock.json", _MAX_MANIFEST)
    if status == 404:
        return excluded("missing_root_lockfile", commit)
    if status != 200:
        raise ValueError(f"pinned package-lock.json returned HTTP {status} for {repo_id}")
    try:
        package, lock = _json(package_raw), _json(lock_raw)
    except ValueError:
        return excluded("parser_unsupported_feature", commit)
    if lock.get("lockfileVersion") != 3:
        return excluded("unsupported_lockfile_format", commit)
    if "workspaces" in package:
        return excluded("workspace_or_link", commit)
    if package.get("name") != lock.get("name") or package.get("version") != lock.get("version"):
        return excluded("root_identity_mismatch", commit)
    locked_root = lock.get("packages", {}).get("") if isinstance(lock.get("packages"), dict) else None
    if not isinstance(locked_root, dict):
        return excluded("parser_unsupported_feature", commit)
    for field in ("dependencies", "optionalDependencies", "devDependencies", "peerDependencies"):
        declared, locked = package.get(field, {}), locked_root.get(field, {})
        if not isinstance(declared, dict) or not isinstance(locked, dict) or declared != locked:
            return excluded("root_manifest_lockfile_mismatch", commit)
    try:
        graph = resolve_lockfile(lock_raw)
    except LockfileError as exc:
        return excluded("workspace_or_link" if "workspace or linked package" in str(exc)
                        else "parser_unsupported_feature", commit)
    result = {"id": repo_id, "full_name": full_name, "status": "eligible",
              "pinned_commit": commit, "lockfile_sha256": sha256(lock_raw).hexdigest()}
    (directory / "graph.json").write_text(json.dumps(graph, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (directory / "capture.json").write_text(json.dumps({"observations": observations, "decision": result},
                                              indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return result


def capture_screening(frame_dir: Path, output_dir: Path, fetcher=_fetch, *, timestamp=_timestamp) -> dict:
    selection_raw = (frame_dir / "selection.json").read_bytes()
    frame_raw = (frame_dir / "frame.json").read_bytes()
    selection = _json(selection_raw)
    frame = _json(frame_raw)
    if selection != freeze_selection(frame, frame_dir):
        raise ValueError("selection does not replay from captured frame pages")
    output_dir.mkdir(parents=True, exist_ok=False)
    (output_dir / "selection.json").write_bytes(selection_raw)
    copied_frame = output_dir / "frame"
    copied_frame.mkdir()
    (copied_frame / "frame.json").write_bytes(frame_raw)
    for stratum in frame["strata"]:
        for page in stratum["pages"]:
            (copied_frame / page["path"]).write_bytes((frame_dir / page["path"]).read_bytes())
    ledger = {"schema_version": 1, "snapshot_id": selection["snapshot_id"], "strata": []}
    for stratum in selection["strata"]:
        screened = []
        ledger["strata"].append({"id": stratum["id"], "screened": screened})
        eligible = 0
        for row in stratum["full_order"][:stratum["screening_cap"]]:
            if eligible >= stratum["target_eligible_roots"]:
                break
            candidate_dir = output_dir / "roots" / str(row["id"])
            result = _screen_one(row, candidate_dir, fetcher, timestamp)
            screened.append(result)
            eligible += result["status"] == "eligible"
            pending = output_dir / "eligibility-ledger.json.tmp"
            pending.write_text(json.dumps(ledger, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            pending.replace(output_dir / "eligibility-ledger.json")
    summary = validate_screening(selection, ledger)
    summary["provenance"] = {"frame_sha256": sha256(frame_raw).hexdigest(),
                             "selection_sha256": sha256(selection_raw).hexdigest(),
                             "ledger_sha256": sha256((output_dir / "eligibility-ledger.json").read_bytes()).hexdigest()}
    (output_dir / "eligibility-summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Human-run frozen-order npm lockfile eligibility capture")
    parser.add_argument("frame_dir", type=Path, help="directory containing frame.json, selection.json and raw pages")
    parser.add_argument("new_output_dir", type=Path)
    args = parser.parse_args()
    result = capture_screening(args.frame_dir, args.new_output_dir)
    for row in result["strata"]:
        print(row["id"], row["achieved_eligible_roots"], row["target_eligible_roots"],
              "screened", row["screened_repositories"], "complete", row["screening_complete"])


if __name__ == "__main__":
    main()
