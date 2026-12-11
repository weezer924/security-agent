"""list_inventory: what are we actually running?

Sources, all read-only:
  * a directory  -> lockfiles found in it (package-lock.json, requirements.txt,
                    poetry.lock, composer.lock, Gemfile.lock, go.mod) plus an
                    optional ``security-inventory.yaml`` manifest
  * a YAML file  -> a manifest of services / OS packages that no lockfile
                    describes (e.g. "php 7.4.10 on the web EC2")
  * host:<id>    -> AWS SSM Inventory (AWS:Application) for an EC2 instance

Versions are normalised the same way everywhere (leading 'v', '=', '^', '~'
stripped) because lookup_cves consumes this output directly.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections import Counter
import tomllib
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

import yaml

from ..errors import ErrorCode, from_aws, tool_error
from ..models import InventoryItem, InventoryPage

MANIFEST_NAME = "security-inventory.yaml"
_SKIP_DIRS = {"node_modules", "vendor", ".git", ".venv", "venv", "__pycache__", "dist", "build"}


def normalize_version(v: str) -> str:
    v = v.strip()
    v = re.sub(r"^[=^~v]+", "", v)
    return v.split("+")[0] if v.count("+") == 1 and not v.endswith("+") else v


# ------------------------------------------------------------------ lockfiles


def _npm(path: Path) -> Iterable[InventoryItem]:
    data = json.loads(path.read_text())
    pkgs = data.get("packages")
    if pkgs:  # lockfile v2/v3
        root = pkgs.get("", {})
        declared = {**root.get("dependencies", {}), **root.get("devDependencies", {}),
                    **root.get("optionalDependencies", {})}
        for key, meta in pkgs.items():
            if not key or "version" not in meta or meta.get("link"):
                continue
            name = meta.get("name") or key.split("node_modules/")[-1]
            # Direct = the copy installed at the top of node_modules for a package the root declares.
            top_level = key == f"node_modules/{name}"
            yield InventoryItem(name=name, version=normalize_version(meta["version"]), type="app-dependency",
                                location=str(path), ecosystem="npm", direct=top_level and name in declared,
                                dev=bool(meta.get("dev") or meta.get("devOptional")))
        return

    def walk(deps: dict[str, Any]) -> Iterable[InventoryItem]:  # lockfile v1
        for name, meta in deps.items():
            if "version" in meta:
                yield InventoryItem(name=name, version=normalize_version(meta["version"]), type="app-dependency",
                                    location=str(path), ecosystem="npm")
            yield from walk(meta.get("dependencies", {}))

    yield from walk(data.get("dependencies", {}))


_REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*===?\s*([^\s;#]+)")


def _requirements(path: Path) -> Iterable[InventoryItem]:
    for line in path.read_text().splitlines():
        m = _REQ.match(line)
        if m:
            yield InventoryItem(name=m.group(1).lower(), version=normalize_version(m.group(2)),
                                type="app-dependency", location=str(path), ecosystem="pip")


def _poetry(path: Path) -> Iterable[InventoryItem]:
    for pkg in tomllib.loads(path.read_text()).get("package", []):
        yield InventoryItem(name=pkg["name"].lower(), version=normalize_version(pkg["version"]),
                            type="app-dependency", location=str(path), ecosystem="pip")


def _composer(path: Path) -> Iterable[InventoryItem]:
    data = json.loads(path.read_text())
    for pkg in data.get("packages", []) + data.get("packages-dev", []):
        yield InventoryItem(name=pkg["name"], version=normalize_version(pkg["version"]),
                            type="app-dependency", location=str(path), ecosystem="composer")


_GEM = re.compile(r"^    ([A-Za-z0-9_.-]+) \(([^)]+)\)$")


def _gemfile(path: Path) -> Iterable[InventoryItem]:
    in_specs = False
    for line in path.read_text().splitlines():
        if line.strip() == "specs:":
            in_specs = True
            continue
        if in_specs and line and not line.startswith(" "):
            in_specs = False
        if in_specs and (m := _GEM.match(line)):
            yield InventoryItem(name=m.group(1), version=normalize_version(m.group(2).split("-")[0]),
                                type="app-dependency", location=str(path), ecosystem="rubygems")


_GOREQ = re.compile(r"^\s*(?:require\s+)?([a-zA-Z0-9.\-_/]+\.[a-zA-Z]+/[^\s]+)\s+(v[^\s]+)")


def _gomod(path: Path) -> Iterable[InventoryItem]:
    for line in path.read_text().splitlines():
        if (m := _GOREQ.match(line)) and not line.strip().startswith("module"):
            yield InventoryItem(name=m.group(1), version=normalize_version(m.group(2)),
                                type="app-dependency", location=str(path), ecosystem="go")


PARSERS: dict[str, Callable[[Path], Iterable[InventoryItem]]] = {
    "package-lock.json": _npm,
    "requirements.txt": _requirements,
    "poetry.lock": _poetry,
    "composer.lock": _composer,
    "Gemfile.lock": _gemfile,
    "go.mod": _gomod,
}

# ------------------------------------------------------------------- manifest


def _manifest(path: Path) -> Iterable[InventoryItem]:
    """Manifest format:

    location: web-prod (i-0abc...)      # optional default location
    services:
      - {name: php, version: 7.4.10}
      - {name: wordpress, version: 5.7.2}
      - {name: apache, version: 2.4.51, cpe: "cpe:2.3:a:apache:http_server"}
    os_packages:
      - {name: openssl, version: 1.1.1k}
    """
    try:
        data = yaml.safe_load(path.read_text()) or {}
    except yaml.YAMLError as exc:
        raise tool_error(ErrorCode.INVALID_INPUT, f"{path}: invalid YAML: {exc}") from exc
    default_loc = str(data.get("location") or path)
    for key, typ in (("services", "service"), ("os_packages", "os-package"), ("dependencies", "app-dependency")):
        for entry in data.get(key) or []:
            if "name" not in entry or "version" not in entry:
                raise tool_error(ErrorCode.INVALID_INPUT, f"{path}: every {key} entry needs name and version")
            eco = entry.get("ecosystem") or ("cpe" if typ != "app-dependency" else None)
            # An explicit CPE prefix wins, so lookup_cves can query NVD for products it has no mapping for.
            name = entry.get("cpe") or entry["name"]
            yield InventoryItem(name=str(name), version=normalize_version(str(entry["version"])), type=typ,
                                location=str(entry.get("location") or default_loc), ecosystem=eco)


def scan_path(path: Path) -> list[InventoryItem]:
    if not path.exists():
        raise tool_error(ErrorCode.NOT_FOUND, f"scope path {path} does not exist")
    if path.is_file():
        if path.suffix in {".yaml", ".yml"}:
            return list(_manifest(path))
        parser = PARSERS.get(path.name)
        if not parser:
            raise tool_error(ErrorCode.INVALID_INPUT, f"{path}: not a known lockfile or a .yaml manifest")
        return list(parser(path))
    items: list[InventoryItem] = []
    for f in sorted(path.rglob("*")):
        if any(part in _SKIP_DIRS for part in f.relative_to(path).parts[:-1]):
            continue
        if f.name in PARSERS:
            items.extend(PARSERS[f.name](f))
        elif f.name == MANIFEST_NAME:
            items.extend(_manifest(f))
    return items


# ------------------------------------------------------------------------ SSM


def scan_host(instance_id: str, ssm_client: Any) -> list[InventoryItem]:
    items: list[InventoryItem] = []
    token: str | None = None
    try:
        while True:
            kw: dict[str, Any] = {"InstanceId": instance_id, "TypeName": "AWS:Application", "MaxResults": 50}
            if token:
                kw["NextToken"] = token
            resp = ssm_client.list_inventory_entries(**kw)
            for e in resp.get("Entries", []):
                if e.get("Name") and e.get("Version"):
                    items.append(InventoryItem(name=e["Name"], version=normalize_version(e["Version"]),
                                               type="os-package", location=f"host:{instance_id}", ecosystem="cpe"))
            token = resp.get("NextToken")
            if not token:
                break
    except Exception as exc:  # noqa: BLE001
        raise from_aws(exc, f"SSM inventory for {instance_id}") from exc
    if not items:
        raise tool_error(ErrorCode.NOT_FOUND,
                         f"no SSM inventory for {instance_id}; is the SSM agent installed and inventory collection on?")
    return items


def check_allowed(path: Path, allowed_roots: list[Path]) -> Path:
    """Resolve ``path`` (following symlinks) and refuse anything outside the allowlist.

    The model picks the scope argument, so without this it could point the scanner at any directory
    on the machine (home directory, /). Only roots the operator listed are readable.
    """
    resolved = path.expanduser().resolve()
    for root in allowed_roots:
        root = root.expanduser().resolve()
        if resolved == root or root in resolved.parents:
            return resolved
    raise tool_error(
        ErrorCode.PERMISSION_DENIED,
        f"{path} is outside the allowed scope ({', '.join(str(r) for r in allowed_roots)}). "
        "The operator sets it with --scope / SECURITY_AGENT_ALLOWED_PATHS.",
    )


def list_inventory(scope: list[str] | None, type_filter: str | None, *, ssm_client_factory: Callable[[], Any],
                   default_scope: list[str] | None = None,
                   allowed_roots: list[Path] | None = None) -> list[InventoryItem]:
    """Full, de-duplicated inventory in a stable order (direct deps first). Use ``page`` to serve it."""
    targets = scope or default_scope or ["."]
    roots = allowed_roots if allowed_roots is not None else [Path.cwd()]
    items: list[InventoryItem] = []
    for target in targets:
        if target.startswith("host:"):
            items.extend(scan_host(target.removeprefix("host:"), ssm_client_factory()))
        else:
            items.extend(scan_path(check_allowed(Path(target), roots)))
    if type_filter:
        items = [i for i in items if i.type == type_filter]
    seen: set[tuple[str, str, str, str]] = set()
    unique = []
    for i in items:
        key = (i.name, i.version, i.type, i.location)
        if key not in seen:
            seen.add(key)
            unique.append(i)
    # Stable order so pages don't shift between calls: services and OS packages first (fewest, often most
    # exposed), then direct dependencies, then transitive ones; dev-only last within each group.
    type_rank = {"service": 0, "os-package": 1, "app-dependency": 2}
    unique.sort(key=lambda i: (type_rank[i.type], i.direct is not True, bool(i.dev), i.ecosystem or "",
                               i.name.lower(), i.version, i.location))
    return unique


# ----------------------------------------------------------------- pagination
# A big monorepo lockfile is thousands of packages: hundreds of KB as one tool
# result, which clients cut off silently. The tool returns pages instead, with
# a total and a cursor, so the agent can tell when it has seen everything.

DEFAULT_PAGE_SIZE = 200
MAX_PAGE_SIZE = 500


def _fingerprint(items: list[InventoryItem]) -> str:
    h = hashlib.sha256()
    for i in items:
        h.update(f"{i.type}|{i.ecosystem}|{i.name}|{i.version}|{i.location}\n".encode())
    return h.hexdigest()[:16]


def _encode_cursor(offset: int, fp: str) -> str:
    return base64.urlsafe_b64encode(json.dumps({"o": offset, "f": fp}).encode()).decode().rstrip("=")


def _decode_cursor(cursor: str) -> tuple[int, str]:
    try:
        raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4))
        data = json.loads(raw)
        return int(data["o"]), str(data["f"])
    except (ValueError, KeyError, TypeError) as exc:
        raise tool_error(ErrorCode.INVALID_INPUT, "cursor is not one this tool returned") from exc


def page(items: list[InventoryItem], *, cursor: str | None, limit: int, name: str | None = None,
         direct_only: bool = False, include_dev: bool = True) -> InventoryPage:
    if not 1 <= limit <= MAX_PAGE_SIZE:
        raise tool_error(ErrorCode.INVALID_INPUT, f"limit must be 1..{MAX_PAGE_SIZE}")
    if name:
        needle = name.lower()
        items = [i for i in items if needle in i.name.lower()]
    if direct_only:
        items = [i for i in items if i.direct or i.type != "app-dependency"]
    if not include_dev:
        items = [i for i in items if not i.dev]
    fp = _fingerprint(items)
    offset = 0
    if cursor:
        offset, cursor_fp = _decode_cursor(cursor)
        if cursor_fp != fp:
            raise tool_error(ErrorCode.INVALID_INPUT,
                             "inventory or filters changed since this cursor was issued; start again without cursor")
        if not 0 <= offset <= len(items):
            raise tool_error(ErrorCode.INVALID_INPUT, "cursor offset out of range")
    chunk = items[offset:offset + limit]
    nxt = offset + len(chunk)
    counts = Counter(i.ecosystem or i.type for i in items)
    return InventoryPage(items=chunk, total=len(items), offset=offset,
                         next_cursor=_encode_cursor(nxt, fp) if nxt < len(items) else None,
                         counts=dict(sorted(counts.items())))
