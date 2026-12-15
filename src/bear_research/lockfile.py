"""Conservative npm package-lock v3 installation-instance graph extraction.

This reads a resolution record. It does not resolve package version ranges,
install packages, or infer peer relationships from npm's peer constraints.
"""

from __future__ import annotations

from collections import deque
from hashlib import sha256
import json
import re
from urllib.parse import quote

from . import __version__


class LockfileError(ValueError):
    """The input cannot be represented under this prototype's contract."""


_VERSION = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]+)?$")
_PACKAGE = re.compile(r"^(?:@[a-zA-Z0-9._-]+/)?[a-zA-Z0-9._-]+$")
_CONTEXT_KEYS = {
    "source_url", "source_revision", "retrieved_at_utc", "npm_version",
    "node_version", "os", "architecture", "registry_host", "install_flags",
}


def _context(value: dict | None) -> dict:
    if value is None:
        return {"status": "unspecified"}
    if not isinstance(value, dict) or set(value) != _CONTEXT_KEYS:
        raise LockfileError("resolution context requires all documented fields")
    if any(not isinstance(value[key], str) or not value[key] for key in _CONTEXT_KEYS - {"install_flags"}):
        raise LockfileError("resolution context fields must be nonempty strings")
    if not isinstance(value["install_flags"], list) or not all(isinstance(flag, str) for flag in value["install_flags"]):
        raise LockfileError("install_flags must be a string list")
    return {"status": "user_supplied_unverified", **value}


def _path_name(path: str) -> str:
    """Extract the installed package name, including a possible npm scope."""
    if not path.startswith("node_modules/"):
        raise LockfileError(f"unsupported package path: {path!r}")
    segments = path.split("/node_modules/")
    names = [segments[0][len("node_modules/"):], *segments[1:]]
    if not all(_PACKAGE.fullmatch(name) for name in names):
        raise LockfileError(f"unsupported package path: {path!r}")
    return names[-1]


def _purl(name: str, version: str) -> str:
    if not _PACKAGE.fullmatch(name) or not _VERSION.fullmatch(version):
        raise LockfileError(f"invalid npm identity: {name!r} @ {version!r}")
    if name.startswith("@"):
        namespace, package = name.split("/", 1)
        return f"pkg:npm/{quote(namespace, safe='')}/{quote(package, safe='')}@{version}"
    return f"pkg:npm/{quote(name, safe='')}@{version}"


def _target_path(owner: str, installed_name: str, packages: dict) -> str | None:
    """Apply Node's ancestor node_modules search to locked installation paths."""
    cursor = owner
    while True:
        candidate = f"{cursor}/node_modules/{installed_name}" if cursor else f"node_modules/{installed_name}"
        if candidate in packages:
            return candidate
        if not cursor:
            return None
        marker = cursor.rfind("/node_modules/")
        cursor = cursor[:marker] if marker >= 0 else ""


def _requirements(record: dict, field: str, owner: str) -> dict[str, str]:
    value = record.get(field, {})
    if not isinstance(value, dict):
        raise LockfileError(f"{field} must be an object at {owner!r}")
    for name, spec in value.items():
        if not isinstance(name, str) or not _PACKAGE.fullmatch(name) or not isinstance(spec, str):
            raise LockfileError(f"invalid {field} entry at {owner!r}")
    return value


def resolve_lockfile(raw: bytes, *, include_dev: bool = False, resolution_context: dict | None = None) -> dict:
    """Return a deterministic, provenance-bearing graph from npm lockfile v3.

    Missing targets and peer declarations make the graph partial. Workspace
    links and non-registry package identities are rejected; callers must not
    treat such inputs as empty graphs.
    """
    try:
        document = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise LockfileError("invalid JSON lockfile") from exc
    if not isinstance(document, dict) or document.get("lockfileVersion") != 3:
        raise LockfileError("only npm package-lock version 3 is supported")
    packages = document.get("packages")
    if not isinstance(packages, dict) or "" not in packages:
        raise LockfileError("lockfile requires packages with a root entry")
    root = packages[""]
    if not isinstance(root, dict):
        raise LockfileError("root package entry must be an object")
    root_name, root_version = root.get("name"), root.get("version")
    if not isinstance(root_name, str) or not isinstance(root_version, str):
        raise LockfileError("root requires exact name and version")
    if document.get("name") != root_name or document.get("version") != root_version:
        raise LockfileError("top-level and root package identities disagree")

    identities = {}
    for path, record in packages.items():
        if not isinstance(path, str) or not isinstance(record, dict):
            raise LockfileError("package paths and entries must be objects")
        if record.get("link") is True:
            raise LockfileError(f"workspace or linked package unsupported: {path!r}")
        resolved = record.get("resolved")
        if resolved is not None and (not isinstance(resolved, str) or not resolved.startswith(("https://", "http://"))):
            raise LockfileError(f"non-HTTP package source unsupported: {path!r}")
        installed_name = root_name if path == "" else _path_name(path)
        name, version = record.get("name", installed_name), record.get("version")
        if not isinstance(name, str) or not isinstance(version, str):
            raise LockfileError(f"missing package identity at {path!r}")
        identities[path] = {"name": name, "version": version, "purl": _purl(name, version)}

    depths = {"": 0}
    queue = deque([""])
    edges = []
    unresolved = []
    while queue:
        owner = queue.popleft()
        record = packages[owner]
        requirements = {}
        for name in _requirements(record, "dependencies", owner):
            requirements[name] = "runtime"
        for name in _requirements(record, "optionalDependencies", owner):
            requirements[name] = "optional"
        if owner == "" and include_dev:
            for name in _requirements(record, "devDependencies", owner):
                requirements.setdefault(name, "development")
        for name in sorted(requirements):
            target = _target_path(owner, name, packages)
            if target is None:
                unresolved.append({"from": owner, "name": name, "reason": "missing_target"})
                continue
            edges.append({"from": owner, "to": target, "requested_name": name, "scope": requirements[name]})
            if target not in depths:
                depths[target] = depths[owner] + 1
                queue.append(target)
        for name in sorted(_requirements(record, "peerDependencies", owner)):
            unresolved.append({"from": owner, "name": name, "reason": "peer_requirement_not_inferred"})

    nodes = [{"path": path, **identities[path], "depth": depths.get(path)} for path in sorted(packages)]
    return {
        "schema_version": 1,
        "parser_version": __version__,
        "graph_source": "npm-package-lock-v3",
        "lockfile_sha256": sha256(raw).hexdigest(),
        "root_purl": identities[""]["purl"],
        "include_dev": include_dev,
        "resolution_context": _context(resolution_context),
        "resolution_validity": "not_checked",
        "completeness": "partial" if unresolved else "complete",
        "nodes": nodes,
        "edges": sorted(edges, key=lambda edge: (edge["from"], edge["to"], edge["scope"], edge["requested_name"])),
        "unresolved": sorted(unresolved, key=lambda item: (item["from"], item["name"], item["reason"])),
    }
