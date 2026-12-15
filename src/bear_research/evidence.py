"""Offline, provenance-checked Scorecard and OSV response replay.

This module never performs HTTP requests. Manifest associations are supplied
by the researcher and remain unverified until independently checked.
"""

from datetime import datetime
from hashlib import sha256
import json
import math
from pathlib import Path
import re
from urllib.parse import unquote, urlparse


class EvidenceError(ValueError):
    """Manifest or raw-response integrity prevents trustworthy replay."""


_REPOSITORY = re.compile(r"^github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_NPM_NAME = re.compile(r"^(?:@[A-Za-z0-9._-]+/)?[A-Za-z0-9._-]+$")


def _repository(value: object) -> str:
    if not isinstance(value, str) or not _REPOSITORY.fullmatch(value):
        raise EvidenceError(f"unsupported repository identity: {value!r}")
    _, owner, repo = value.split("/")
    if owner in {".", ".."} or repo in {".", ".."}:
        raise EvidenceError(f"invalid repository identity: {value!r}")
    return value.lower()


def _observed_repository(value: object) -> str:
    """Validate an observed GitHub spelling without changing API path case."""
    _repository(value)
    return value


def _npm_identity(purl: str) -> tuple[str, str]:
    if not purl.startswith("pkg:npm/") or "@" not in purl[len("pkg:npm/"):]:
        raise EvidenceError("mapping requires a versioned npm pURL")
    encoded_name, version = purl[len("pkg:npm/"):].rsplit("@", 1)
    name = unquote(encoded_name)
    if not _NPM_NAME.fullmatch(name) or not version or "?" in version or "#" in version:
        raise EvidenceError("invalid mapped npm package identity")
    return name, version


def _metadata_repository(value: object) -> str:
    if isinstance(value, dict):
        value = value.get("url")
    if not isinstance(value, str):
        raise EvidenceError("npm metadata has no usable repository URL")
    url = value.strip()
    if url.startswith("git+https://"):
        url = url[len("git+"):]
    if url.startswith("git@github.com:"):
        url = "https://github.com/" + url[len("git@github.com:"):]
    parsed = urlparse(url)
    github_transport = ((parsed.scheme in {"https", "git"} and parsed.netloc.lower() == "github.com")
                        or (parsed.scheme == "git+ssh" and parsed.netloc.lower() == "git@github.com"))
    if not github_transport or parsed.query:
        raise EvidenceError("unsupported npm metadata repository URL")
    path = parsed.path.removesuffix(".git").strip("/")
    if len(path.split("/")) != 2:
        raise EvidenceError("npm metadata repository is not a GitHub repository root")
    return _observed_repository("github.com/" + path)


def _verified_npm_mapping(entry: dict, base_dir: Path) -> dict:
    purl = entry["purl"]
    name, version = _npm_identity(purl)
    source_url = entry.get("source_url")
    parsed = urlparse(source_url) if isinstance(source_url, str) else None
    if (parsed is None or parsed.scheme != "https" or parsed.netloc != "registry.npmjs.org"
            or parsed.query or parsed.fragment or parsed.username or parsed.password
            or not parsed.path.startswith("/") or "/" not in parsed.path[1:]):
        raise EvidenceError("npm metadata URL must identify an exact registry version")
    encoded_name, observed_version = parsed.path[1:].rsplit("/", 1)
    if unquote(encoded_name) != name or unquote(observed_version) != version:
        raise EvidenceError("npm metadata URL does not match package version")
    metadata, body = _response(entry, base_dir)
    if metadata["http_status"] != 200 or not isinstance(body, dict):
        raise EvidenceError("verified npm mapping requires a valid 200 metadata snapshot")
    if body.get("name") != name or body.get("version") != version:
        raise EvidenceError("npm metadata body does not match package version")
    observed_repository = _metadata_repository(body.get("repository"))
    repository = _repository(observed_repository)
    if repository != _repository(entry.get("repository")):
        raise EvidenceError("npm metadata repository does not match mapping")
    return {
        "status": "mapped", "repository": repository,
        "repository_observed": observed_repository,
        "method": "npm_version_metadata", "association_status": "verified_metadata_snapshot",
        "source_sha256": metadata["body_sha256"], **metadata,
    }


def _provenance(entry: dict) -> dict:
    url = entry.get("source_url")
    stamp = entry.get("retrieved_at_utc")
    if not isinstance(url, str) or not isinstance(stamp, str) or not stamp.endswith("Z"):
        raise EvidenceError("source_url and UTC retrieval timestamp are required")
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password or parsed.fragment:
        raise EvidenceError("source_url must be an HTTPS URL without credentials or fragment")
    try:
        datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    except ValueError as exc:
        raise EvidenceError("invalid UTC retrieval timestamp") from exc
    return {"source_url": url, "retrieved_at_utc": stamp}


def _response(entry: dict, base_dir: Path) -> tuple[dict, object | None]:
    status = entry.get("http_status")
    transport_error = entry.get("transport_error")
    if status is None:
        if not isinstance(transport_error, str) or not transport_error:
            raise EvidenceError("null HTTP status requires a transport error")
    elif not isinstance(status, int) or isinstance(status, bool) or not 100 <= status <= 599:
        raise EvidenceError("http_status must be an integer HTTP code or null transport failure")
    provenance = _provenance(entry)
    if status != 200:
        if "body_path" in entry or "body_sha256" in entry:
            raise EvidenceError("non-200 snapshots must not masquerade as a validated body")
        return {**provenance, "http_status": status, "transport_error": transport_error,
                "body_sha256": None}, None
    body_path, expected = entry.get("body_path"), entry.get("body_sha256")
    if not isinstance(body_path, str) or not body_path or not isinstance(expected, str) or not _DIGEST.fullmatch(expected):
        raise EvidenceError("200 snapshots require a relative body path and SHA-256")
    if Path(body_path).is_absolute():
        raise EvidenceError("response body path must be relative")
    base = base_dir.resolve()
    target = (base / body_path).resolve()
    if not target.is_relative_to(base) or not target.is_file():
        raise EvidenceError("response body must be a file within the evidence directory")
    raw = target.read_bytes()
    if sha256(raw).hexdigest() != expected:
        raise EvidenceError(f"response body checksum mismatch: {body_path}")
    metadata = {**provenance, "http_status": 200, "body_sha256": expected, "body_path": body_path}
    try:
        return metadata, json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        return metadata, None


def _overall_score(value: object) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not -1 <= value <= 10:
        raise ValueError("invalid aggregate Scorecard score")
    return None if value == -1 else float(value)


def _scorecard_body(body: object, repository: str) -> dict:
    if not isinstance(body, dict) or not isinstance(body.get("repo"), dict):
        raise ValueError("missing Scorecard repository identity")
    if _repository(body["repo"].get("name")) != repository:
        raise ValueError("Scorecard repository does not match manifest")
    aggregate = _overall_score(body.get("score"))
    checks_raw = body.get("checks")
    checks = {}
    check_reasons = {}
    checks_status = "missing" if checks_raw is None else "available"
    if checks_raw is not None:
        if not isinstance(checks_raw, list):
            raise ValueError("checks must be an array")
        for item in checks_raw:
            if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not item["name"]:
                raise ValueError("malformed Scorecard check")
            score = item.get("score")
            if not isinstance(score, int) or isinstance(score, bool) or not -1 <= score <= 10:
                raise ValueError("invalid Scorecard check score")
            if item["name"] in checks:
                raise ValueError("duplicate Scorecard check")
            checks[item["name"]] = score
            check_reasons[item["name"]] = item.get("reason") if isinstance(item.get("reason"), str) else None
    version = body.get("scorecard", {})
    if not isinstance(version, dict):
        raise ValueError("malformed Scorecard version")
    result_date = body.get("date")
    if result_date is not None and not isinstance(result_date, str):
        raise ValueError("malformed Scorecard result date")
    return {
        "status": "ok", "score": aggregate, "checks_status": checks_status,
        "checks": dict(sorted(checks.items())), "result_date": result_date,
        "check_reasons": dict(sorted(check_reasons.items())),
        "scorecard_version": version.get("version") if isinstance(version.get("version"), str) else None,
        "repository_commit": body["repo"].get("commit") if isinstance(body["repo"].get("commit"), str) else None,
    }


def _osv_body(body: object) -> dict:
    if not isinstance(body, dict) or "error" in body:
        raise ValueError("malformed OSV response")
    vulns = body.get("vulns", [])
    if not isinstance(vulns, list):
        raise ValueError("OSV vulns must be an array")
    ids = set()
    for vuln in vulns:
        if not isinstance(vuln, dict) or not isinstance(vuln.get("id"), str) or not vuln["id"]:
            raise ValueError("malformed OSV advisory ID")
        ids.add(vuln["id"])
    token = body.get("next_page_token")
    if token is not None and (not isinstance(token, str) or not token):
        raise ValueError("invalid OSV pagination token")
    return {"status": "partial" if token else "complete", "advisory_ids": sorted(ids), "next_page_token": token}


def _osv_pages(entry: dict, purl: str, base_dir: Path) -> dict:
    pages = entry.get("pages")
    if pages is None:
        pages = [entry]
    if not isinstance(pages, list) or not 1 <= len(pages) <= 32:
        raise EvidenceError("OSV page chain must contain 1–32 captured pages")
    advisory_ids = set()
    page_provenance = []
    next_token = None
    seen_tokens = set()
    final_status = "partial"
    for index, page in enumerate(pages):
        if not isinstance(page, dict):
            raise EvidenceError("malformed OSV page manifest")
        request = {"package": {"purl": purl}}
        if index:
            if next_token is None:
                raise EvidenceError("OSV page follows a completed response")
            request["page_token"] = next_token
        if page.get("request") != request or page.get("source_url") != "https://api.osv.dev/v1/query":
            raise EvidenceError("OSV page request must bind exact pURL and continuation token")
        metadata, body = _response(page, base_dir)
        page_provenance.append({**metadata, "request": request})
        if metadata["http_status"] != 200:
            final_status = "partial" if index else "unavailable"
            if index != len(pages) - 1:
                raise EvidenceError("OSV page chain continues after failed HTTP response")
            break
        try:
            normalized = _osv_body(body)
        except ValueError:
            final_status = "partial" if index else "malformed"
            if index != len(pages) - 1:
                raise EvidenceError("OSV page chain continues after malformed response")
            break
        advisory_ids.update(normalized["advisory_ids"])
        next_token = normalized["next_page_token"]
        final_status = normalized["status"]
        if next_token:
            if next_token in seen_tokens:
                raise EvidenceError("OSV continuation token repeated")
            seen_tokens.add(next_token)
        elif index != len(pages) - 1:
            raise EvidenceError("OSV page chain continues after completed response")
    return {
        **page_provenance[0],
        "status": final_status,
        "advisory_ids": sorted(advisory_ids),
        "next_page_token": next_token if final_status == "partial" else None,
        "pages": page_provenance,
    }


def load_evidence(graph: dict, manifest: dict, base_dir: Path) -> dict:
    """Validate a local manifest and normalize its independently captured responses."""
    if (not isinstance(graph, dict) or graph.get("schema_version") != 1
            or graph.get("completeness") not in {"complete", "partial"}
            or not isinstance(graph.get("nodes"), list) or not graph["nodes"]):
        raise EvidenceError("unsupported graph")
    for node in graph["nodes"]:
        if (not isinstance(node, dict) or not isinstance(node.get("purl"), str)
                or not isinstance(node.get("path"), str)):
            raise EvidenceError("malformed graph node")
        depth = node.get("depth")
        if depth is not None and (not isinstance(depth, int) or isinstance(depth, bool) or depth < 0):
            raise EvidenceError("malformed graph depth")
    if not any(node["path"] == "" and node["depth"] == 0 and node["purl"] == graph.get("root_purl") for node in graph["nodes"]):
        raise EvidenceError("missing graph root identity")
    purls = {node["purl"] for node in graph["nodes"]}
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
        raise EvidenceError("unsupported evidence manifest")
    bound_digest = manifest.get("graph_lockfile_sha256")
    if bound_digest is not None and bound_digest != graph.get("lockfile_sha256"):
        raise EvidenceError("evidence manifest is bound to a different lockfile graph")
    fixture_kind = manifest.get("fixture_kind", "OBSERVED_CLAIM_USER_SUPPLIED")
    if fixture_kind not in {"SYNTHETIC_ONLY_NOT_OBSERVED", "OBSERVED_CLAIM_USER_SUPPLIED"}:
        raise EvidenceError("unsupported evidence fixture kind")
    if any(not isinstance(manifest.get(field, []), list) for field in ("mappings", "scorecards", "osv")):
        raise EvidenceError("evidence manifest collections must be arrays")
    mappings, scorecards, osv = {}, {}, {}
    for entry in manifest.get("mappings", []):
        if not isinstance(entry, dict) or entry.get("purl") not in purls or entry["purl"] in mappings:
            raise EvidenceError("invalid or duplicate package mapping")
        status = entry.get("status")
        if status not in {"mapped", "ambiguous", "unknown"}:
            raise EvidenceError("invalid mapping status")
        if entry.get("method") == "npm_version_metadata":
            if status != "mapped":
                raise EvidenceError("verified npm mapping must be mapped")
            mappings[entry["purl"]] = _verified_npm_mapping(entry, base_dir)
            continue
        metadata = _provenance(entry)
        method = entry.get("method")
        if not isinstance(method, str) or not method:
            raise EvidenceError("mapping method is required")
        source_hash = entry.get("source_sha256")
        if not isinstance(source_hash, str) or not _DIGEST.fullmatch(source_hash):
            raise EvidenceError("mapping source_sha256 is required")
        repository = _repository(entry.get("repository")) if status == "mapped" else None
        mappings[entry["purl"]] = {
            "status": status, "repository": repository,
            "repository_observed": entry.get("repository") if status == "mapped" else None,
            "method": method, "association_status": "user_supplied_unverified",
            "source_sha256": source_hash, **metadata,
        }
    referenced_repositories = {item["repository"] for item in mappings.values() if item["repository"]}
    for entry in manifest.get("scorecards", []):
        if not isinstance(entry, dict):
            raise EvidenceError("malformed Scorecard manifest entry")
        repository = _repository(entry.get("repository"))
        if repository not in referenced_repositories or repository in scorecards:
            raise EvidenceError("unassociated or duplicate Scorecard snapshot")
        expected_url = f"https://api.scorecard.dev/projects/{repository}"
        source_url = entry.get("source_url")
        if not isinstance(source_url, str) or source_url.lower() != expected_url:
            raise EvidenceError("Scorecard source URL does not match repository")
        metadata, body = _response(entry, base_dir)
        if metadata["http_status"] != 200:
            scorecards[repository] = {**metadata, "status": "unavailable", "score": None, "checks": {}}
            continue
        try:
            normalized = _scorecard_body(body, repository)
        except (ValueError, EvidenceError):
            normalized = {"status": "malformed", "score": None, "checks": {}}
        scorecards[repository] = {**metadata, **normalized}
    for entry in manifest.get("osv", []):
        if not isinstance(entry, dict) or entry.get("purl") not in purls or entry["purl"] in osv:
            raise EvidenceError("unassociated or duplicate OSV snapshot")
        purl = entry["purl"]
        osv[purl] = _osv_pages(entry, purl, base_dir)
    return {
        "schema_version": 1,
        "fixture_kind": fixture_kind,
        "association_status": "mixed" if len({item["association_status"] for item in mappings.values()}) > 1 else (next(iter(mappings.values()))["association_status"] if mappings else "no_mappings"),
        "mappings": dict(sorted(mappings.items())),
        "scorecards": dict(sorted(scorecards.items())),
        "osv": dict(sorted(osv.items())),
    }
