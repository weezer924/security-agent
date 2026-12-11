"""Large lockfiles: every package must be reachable through pages, none silently dropped."""

from __future__ import annotations

import json

import pytest
from mcp import Client
from mcp.server.mcpserver.exceptions import ToolError

from security_agent.server import Deps, build_server
from security_agent.tools.inventory import list_inventory, page
from security_agent.util import NullCache

N_TRANSITIVE = 1800
DIRECT = {"mongoose": "6.0.4", "jsonwebtoken": "8.5.1", "lodash": "4.17.20", "axios": "0.21.1"}


@pytest.fixture
def big_repo(tmp_path):
    pkgs = {"": {"name": "big-api", "version": "1.0.0", "dependencies": {k: f"^{v}" for k, v in DIRECT.items()},
                 "devDependencies": {"jest": "^27.0.0"}}}
    # transitive packages with long names, so the whole list is well past any single-result cap
    for i in range(N_TRANSITIVE):
        pkgs[f"node_modules/@scope-{i % 40}/transitive-package-with-a-long-name-{i}"] = {"version": f"1.{i}.0"}
    for name, ver in DIRECT.items():
        pkgs[f"node_modules/{name}"] = {"version": ver}
    pkgs["node_modules/jest"] = {"version": "27.0.6", "dev": True}
    # nested older copy of axios under another package: transitive, not direct
    pkgs["node_modules/@scope-1/transitive-package-with-a-long-name-1/node_modules/axios"] = {"version": "0.18.0"}
    pkgs["node_modules/local-lib"] = {"link": True, "resolved": "packages/local-lib"}
    (tmp_path / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": pkgs}))
    assert (tmp_path / "package-lock.json").stat().st_size > 150_000
    return tmp_path


def _all(repo):
    return list_inventory([str(repo)], None, ssm_client_factory=lambda: None, allowed_roots=[repo])


def test_paging_covers_everything_exactly_once(big_repo):
    items = _all(big_repo)
    expected = N_TRANSITIVE + len(DIRECT) + 1 + 1  # + jest + nested axios
    assert len(items) == expected
    seen, cursor, pages = [], None, 0
    while True:
        p = page(items, cursor=cursor, limit=200)
        pages += 1
        assert p.total == expected
        seen += [(i.name, i.version) for i in p.items]
        # one page stays far below the agent's per-result cap
        assert len(p.model_dump_json()) < 60_000
        cursor = p.next_cursor
        if cursor is None:
            break
    assert pages == -(-expected // 200)
    assert len(seen) == len(set(seen)) == expected


def test_direct_deps_come_first(big_repo):
    first = page(_all(big_repo), cursor=None, limit=200).items
    assert [(i.name, i.version) for i in first[:4]] == sorted(DIRECT.items())
    assert all(i.direct for i in first[:4])
    axios = [i for i in _all(big_repo) if i.name == "axios"]
    assert {(i.version, i.direct) for i in axios} == {("0.21.1", True), ("0.18.0", False)}


def test_filters(big_repo):
    items = _all(big_repo)
    direct = page(items, cursor=None, limit=500, direct_only=True)
    assert {i.name for i in direct.items} == set(DIRECT) | {"jest"} and direct.next_cursor is None  # jest: direct dev dep
    assert page(items, cursor=None, limit=500, name="JSONWEB").items[0].name == "jsonwebtoken"
    no_dev = page(items, cursor=None, limit=500, include_dev=False)
    assert no_dev.total == len(items) - 1
    assert page(items, cursor=None, limit=10).counts == {"npm": len(items)}


def test_stale_or_bad_cursor_is_refused(big_repo):
    items = _all(big_repo)
    cursor = page(items, cursor=None, limit=100).next_cursor
    with pytest.raises(ToolError, match="INVALID_INPUT: inventory or filters changed"):
        page(items, cursor=cursor, limit=100, name="axios")
    with pytest.raises(ToolError, match="INVALID_INPUT: cursor"):
        page(items, cursor="not-a-cursor", limit=100)
    with pytest.raises(ToolError, match="INVALID_INPUT: limit"):
        page(items, cursor=None, limit=0)


async def test_paging_through_mcp(big_repo):
    server = build_server(Deps(aws=lambda s: None, cache=NullCache(), default_scope=[str(big_repo)]))
    names, cursor = set(), None
    async with Client(server) as c:
        while True:
            args = {"limit": 500} | ({"cursor": cursor} if cursor else {})
            res = await c.call_tool("list_inventory", args)
            assert not res.is_error
            body = res.structured_content
            names |= {i["name"] for i in body["items"]}
            cursor = body["next_cursor"]
            if not cursor:
                break
    assert set(DIRECT) <= names and len(names) == N_TRANSITIVE + len(DIRECT) + 1
