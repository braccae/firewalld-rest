from __future__ import annotations

import asyncio

import httpx
import pytest

from fw_mcp.config import Config, HostConfig
from fw_mcp.server import create_server

HOST = "proxmox-1"
def make_config(tls_files) -> Config:
    return Config(
        hosts={
            HOST: HostConfig(
                alias=HOST,
                base_url="https://proxmox-1.mesh.homelabb.cc:8443",
            )
        },
        request_timeout=5.0,
        ca_file=str(tls_files.ca),
        client_cert=str(tls_files.cert),
        client_key=str(tls_files.key),
        config_path="/tmp/hosts.yaml",
    )


def run(coro):
    return asyncio.run(coro)


def test_tools_registered_and_instructions_list_hosts(tls_files):
    mcp = create_server(make_config(tls_files))

    async def inspect():
        tools = await mcp.list_tools()
        return [t.name for t in tools], mcp.instructions

    names, instructions = run(inspect())
    assert names == ["list_ports", "add_port", "remove_port", "commit_zone"]
    assert HOST in instructions
    assert "override_protection" in instructions


def test_list_ports_tool_returns_structured_result(tls_files):
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200,
            json={"zone": "public", "ports": [{"port": 443, "protocol": "tcp"}]},
        )

    mcp = create_server(make_config(tls_files), transport=httpx.MockTransport(handler))
    result = run(mcp.call_tool("list_ports", {"host": HOST, "zone": "public"}))
    assert result.structured_content == {
        "host": HOST,
        "zone": "public",
        "ok": True,
        "detail": "1 port(s) enabled",
        "request_id": result.structured_content["request_id"],
        "ports": ["443/tcp"],
    }
    assert len(seen) == 1
    assert "X-API-Key" not in seen[0].headers
    assert seen[0].headers["X-Request-ID"] == result.structured_content["request_id"]


def test_add_port_tool_passes_defaults_and_explicit_values(tls_files):
    bodies: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        import json

        bodies.append(json.loads(request.content))
        return httpx.Response(200, json={"ok": True})

    mcp = create_server(make_config(tls_files), transport=httpx.MockTransport(handler))
    run(mcp.call_tool("add_port", {"host": HOST, "zone": "public", "port": 8080}))
    run(
        mcp.call_tool(
            "add_port",
            {"host": HOST, "zone": "public", "port": 8081, "protocol": "udp", "timeout": 30},
        )
    )
    assert bodies == [
        {"port": 8080, "protocol": "tcp", "timeout": 300},
        {"port": 8081, "protocol": "udp", "timeout": 30},
    ]


def test_remove_port_tool_passes_override(tls_files):
    urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        urls.append(str(request.url))
        return httpx.Response(200, json={"ok": True})

    mcp = create_server(make_config(tls_files), transport=httpx.MockTransport(handler))
    run(mcp.call_tool("remove_port", {"host": HOST, "zone": "public", "port": 22}))
    run(
        mcp.call_tool(
            "remove_port",
            {
                "host": HOST,
                "zone": "public",
                "port": 22,
                "override_protection": True,
            },
        )
    )
    assert urls == [
        "https://proxmox-1.mesh.homelabb.cc:8443/v1/zones/public/ports/22/tcp",
        "https://proxmox-1.mesh.homelabb.cc:8443/v1/zones/public/ports/22/tcp?override=true",
    ]


def test_commit_zone_tool(tls_files):
    bodies: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        import json

        bodies.append(json.loads(request.content))
        return httpx.Response(200, json={"ok": True})

    mcp = create_server(make_config(tls_files), transport=httpx.MockTransport(handler))
    res = run(mcp.call_tool("commit_zone", {"host": HOST, "zone": "public"}))
    assert res.structured_content["ok"] is True
    res = run(
        mcp.call_tool("commit_zone", {"host": HOST, "zone": "public", "operation": "reload"})
    )
    assert res.structured_content["ok"] is True
    assert bodies == [{"operation": "runtimeToPermanent"}, {"operation": "reload"}]


def test_unknown_host_and_daemon_error_are_structured(tls_files):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            403,
            json={"error": {"code": "protected_port", "message": "protected"}},
        )

    mcp = create_server(make_config(tls_files), transport=httpx.MockTransport(handler))

    unknown = run(mcp.call_tool("list_ports", {"host": "nope", "zone": "public"}))
    assert unknown.structured_content["ok"] is False
    assert "unknown host" in unknown.structured_content["detail"]

    denied = run(mcp.call_tool("remove_port", {"host": HOST, "zone": "public", "port": 22}))
    assert denied.structured_content["ok"] is False
    assert "HTTP 403" in denied.structured_content["detail"]


@pytest.mark.parametrize(
    "arguments",
    [
        {"host": HOST, "zone": "public", "port": 0},
        {"host": HOST, "zone": "public", "port": 70000},
        {"host": HOST, "zone": "public", "port": 443, "protocol": "icmp"},
        {"host": HOST, "zone": "public", "port": 443, "timeout": -1},
        {"host": HOST, "zone": "public", "port": 443, "timeout": 999999},
    ],
)
def test_tool_schema_rejects_bad_arguments(tls_files, arguments):
    def fail(request):  # pragma: no cover
        raise AssertionError("HTTP request should not be made")

    mcp = create_server(make_config(tls_files), transport=httpx.MockTransport(fail))
    with pytest.raises(Exception):
        run(mcp.call_tool("add_port", arguments))
