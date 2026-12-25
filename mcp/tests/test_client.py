from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass

import httpx
import pytest

from fw_mcp.client import FirewallRestClient
from fw_mcp.config import Config, HostConfig

HOST = "proxmox-1"
ZONE = "public"


@dataclass
class Recorded:
    method: str
    url: httpx.URL
    headers: httpx.Headers
    body: bytes


class Recorder:
    def __init__(self, response_factory):
        self.requests: list[Recorded] = []
        self._response_factory = response_factory

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(
            Recorded(
                method=request.method,
                url=request.url,
                headers=request.headers,
                body=request.content,
            )
        )
        return self._response_factory(request)


def make_config(tls_files) -> Config:
    hosts = {
        HOST: HostConfig(
            alias=HOST,
            base_url="https://proxmox-1.mesh.homelabb.cc:8443",
        )
    }
    return Config(
        hosts=hosts,
        request_timeout=2.0,
        ca_file=str(tls_files.ca),
        client_cert=str(tls_files.cert),
        client_key=str(tls_files.key),
        config_path="/tmp/hosts.yaml",
    )


def run(coro):
    return asyncio.run(coro)


def test_list_ports_request_and_sorting(tls_files):
    recorder = Recorder(
        lambda req: httpx.Response(
            200,
            json={
                "zone": ZONE,
                "ports": [
                    {"port": 8080, "protocol": "tcp"},
                    {"port": 443, "protocol": "udp"},
                    {"port": 443, "protocol": "tcp"},
                ],
            },
            headers={"X-Request-ID": "srv-req-1"},
        )
    )
    client = FirewallRestClient(make_config(tls_files), transport=httpx.MockTransport(recorder))
    result = run(client.list_ports(HOST, ZONE))

    assert result.ok is True
    assert result.host == HOST and result.zone == ZONE
    assert result.ports == ["443/tcp", "443/udp", "8080/tcp"]
    assert result.request_id == "srv-req-1"
    assert len(recorder.requests) == 1
    req = recorder.requests[0]
    assert req.method == "GET"
    assert str(req.url) == "https://proxmox-1.mesh.homelabb.cc:8443/v1/zones/public/ports"
    assert "X-API-Key" not in req.headers
    assert "Authorization" not in req.headers
    assert req.headers["X-Request-ID"]
    assert req.headers["Accept"] == "application/json"


def test_add_port_posts_typed_body(tls_files):
    recorder = Recorder(lambda req: httpx.Response(200, json={"ok": True}))
    client = FirewallRestClient(make_config(tls_files), transport=httpx.MockTransport(recorder))
    result = run(client.add_port(HOST, ZONE, 8443, "tcp", 60))
    assert result.ok is True
    assert "60s auto-revert" in result.detail
    req = recorder.requests[0]
    assert req.method == "POST"
    assert str(req.url) == "https://proxmox-1.mesh.homelabb.cc:8443/v1/zones/public/ports"
    assert json.loads(req.body) == {"port": 8443, "protocol": "tcp", "timeout": 60}
    assert req.headers["content-type"].startswith("application/json")


def test_add_port_timeout_zero(tls_files):
    recorder = Recorder(lambda req: httpx.Response(200, json={"ok": True}))
    client = FirewallRestClient(make_config(tls_files), transport=httpx.MockTransport(recorder))
    result = run(client.add_port(HOST, ZONE, 8080, "udp", 0))
    assert result.ok is True
    assert "without auto-revert" in result.detail
    assert json.loads(recorder.requests[0].body)["timeout"] == 0


def test_remove_port_override_query(tls_files):
    recorder = Recorder(lambda req: httpx.Response(200, json={"ok": True}))
    client = FirewallRestClient(make_config(tls_files), transport=httpx.MockTransport(recorder))

    result = run(client.remove_port(HOST, ZONE, 22, "tcp"))
    assert result.ok is True
    req = recorder.requests[0]
    assert req.method == "DELETE"
    assert str(req.url) == "https://proxmox-1.mesh.homelabb.cc:8443/v1/zones/public/ports/22/tcp"

    result = run(client.remove_port(HOST, ZONE, 22, "tcp", override_protection=True))
    assert result.ok is True
    req = recorder.requests[1]
    assert str(req.url) == "https://proxmox-1.mesh.homelabb.cc:8443/v1/zones/public/ports/22/tcp?override=true"
    assert "protected-port override" in result.detail


def test_commit_zone_operations(tls_files):
    recorder = Recorder(lambda req: httpx.Response(200, json={"ok": True}))
    client = FirewallRestClient(make_config(tls_files), transport=httpx.MockTransport(recorder))

    result = run(client.commit_zone(HOST, ZONE))
    assert result.ok is True
    assert json.loads(recorder.requests[0].body) == {"operation": "runtimeToPermanent"}

    result = run(client.commit_zone(HOST, ZONE, "reload"))
    assert result.ok is True
    assert json.loads(recorder.requests[1].body) == {"operation": "reload"}
    assert "discarded" in result.detail


def test_unknown_host_never_calls_http(tls_files):
    def fail(request):  # pragma: no cover - must not run
        raise AssertionError("HTTP request should not be made")

    client = FirewallRestClient(make_config(tls_files), transport=httpx.MockTransport(fail))
    result = run(client.list_ports("db-1", ZONE))
    assert result.ok is False
    assert "unknown host" in result.detail
    assert "proxmox-1" in result.detail


@pytest.mark.parametrize(
    "method,args",
    [
        ("list_ports", ("bad;zone",)),
        ("add_port", (ZONE, 0, "tcp", 10)),
        ("add_port", (ZONE, 70000, "tcp", 10)),
        ("add_port", (ZONE, 443, "icmp", 10)),
        ("add_port", (ZONE, 443, "tcp", -1)),
        ("add_port", (ZONE, 443, "tcp", 999999)),
        ("remove_port", (ZONE, 0, "tcp", False)),
        ("commit_zone", (ZONE, "resetToDefaults")),
    ],
)
def test_client_validation_blocks_request(tls_files, method, args):
    def fail(request):  # pragma: no cover - must not run
        raise AssertionError("HTTP request should not be made")

    client = FirewallRestClient(make_config(tls_files), transport=httpx.MockTransport(fail))
    if method == "list_ports":
        result = run(client.list_ports(HOST, *args))
    else:
        result = run(getattr(client, method)(HOST, *args))
    assert result.ok is False
    assert result.request_id is None


def test_bool_port_rejected(tls_files):
    def fail(request):  # pragma: no cover
        raise AssertionError("HTTP request should not be made")

    client = FirewallRestClient(make_config(tls_files), transport=httpx.MockTransport(fail))
    result = run(client.add_port(HOST, ZONE, True, "tcp", 10))  # type: ignore[arg-type]
    assert result.ok is False


def test_daemon_error_response_is_structured(tls_files):
    recorder = Recorder(
        lambda req: httpx.Response(
            403,
            json={
                "error": {"code": "protected_port", "message": "port 22/tcp is protected"},
                "request_id": "server-rid",
            },
            headers={"X-Request-ID": "server-rid"},
        )
    )
    client = FirewallRestClient(make_config(tls_files), transport=httpx.MockTransport(recorder))
    result = run(client.remove_port(HOST, ZONE, 22, "tcp"))
    assert result.ok is False
    assert "HTTP 403 protected_port" in result.detail
    assert "protected" in result.detail
    assert result.request_id == "server-rid"


def test_non_json_success_is_error(tls_files):
    recorder = Recorder(lambda req: httpx.Response(200, text="<html>oops</html>"))
    client = FirewallRestClient(make_config(tls_files), transport=httpx.MockTransport(recorder))
    result = run(client.list_ports(HOST, ZONE))
    assert result.ok is False
    assert "non-JSON" in result.detail


def test_malformed_ports_payload_is_error(tls_files):
    for payload in (
        {"zone": ZONE, "ports": "nope"},
        {"zone": ZONE, "ports": [{"port": "443", "protocol": "tcp"}]},
        {"zone": ZONE, "ports": [{"port": 99999, "protocol": "tcp"}]},
        {"zone": ZONE, "ports": [{"port": 443, "protocol": "sctp"}]},
        {"zone": ZONE, "ports": ["443/tcp"]},
    ):
        recorder = Recorder(lambda req, p=payload: httpx.Response(200, json=p))
        client = FirewallRestClient(make_config(tls_files), transport=httpx.MockTransport(recorder))
        result = run(client.list_ports(HOST, ZONE))
        assert result.ok is False
        assert "payload" in result.detail or "malformed" in result.detail


def test_timeout_and_connection_errors(tls_files):
    def timeout_handler(request):
        raise httpx.ReadTimeout("timed out", request=request)

    client = FirewallRestClient(make_config(tls_files), transport=httpx.MockTransport(timeout_handler))
    result = run(client.list_ports(HOST, ZONE))
    assert result.ok is False
    assert "timed out" in result.detail

    def connect_handler(request):
        raise httpx.ConnectError("connection refused", request=request)

    client = FirewallRestClient(make_config(tls_files), transport=httpx.MockTransport(connect_handler))
    result = run(client.list_ports(HOST, ZONE))
    assert result.ok is False
    assert "ConnectError" in result.detail


def test_redirect_is_not_followed(tls_files):
    recorder = Recorder(
        lambda req: httpx.Response(302, headers={"Location": "https://evil.example/steal"})
    )
    client = FirewallRestClient(make_config(tls_files), transport=httpx.MockTransport(recorder))
    result = run(client.list_ports(HOST, ZONE))
    assert result.ok is False
    assert "HTTP 302" in result.detail
    assert len(recorder.requests) == 1


def test_zone_is_url_encoded(tls_files):
    recorder = Recorder(lambda req: httpx.Response(200, json={"zone": ZONE, "ports": []}))
    client = FirewallRestClient(make_config(tls_files), transport=httpx.MockTransport(recorder))
    # Client-side validation rejects unsafe names before URL construction.
    result = run(client.list_ports(HOST, "public/../trusted"))
    assert result.ok is False
    assert recorder.requests == []
