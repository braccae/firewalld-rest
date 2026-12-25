"""HTTPS client used by the MCP tools to call firewalld-dbus-rest."""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

import httpx

from .config import Config, HostConfig, build_ssl_context
from .models import ToolResult

ZONE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
PROTOCOLS = ("tcp", "udp")
OPERATIONS = ("runtimeToPermanent", "reload")
MAX_TIMEOUT_SECONDS = 86400
MAX_DETAIL_ERROR_CHARS = 300


@dataclass(frozen=True)
class _Reply:
    ok: bool
    status: int | None
    body: dict[str, Any] | None
    request_id: str
    detail: str


def _safe_request_id(value: str) -> str:
    value = value.strip()
    if value and len(value) <= 128 and all(c.isalnum() or c in "._-" for c in value):
        return value
    return str(uuid.uuid4())


class FirewallRestClient:
    """Thin, allowlisted HTTPS client for configured host aliases."""

    def __init__(self, config: Config, *, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._config = config
        self._transport = transport
        self._ssl_context = build_ssl_context(config)

    def _unknown_host(self, host: str, zone: str) -> ToolResult:
        known = ", ".join(self._config.known_hosts)
        return ToolResult(
            host=host,
            zone=zone,
            ok=False,
            detail=f"unknown host {host!r}; known hosts: {known}",
        )

    def _validate_zone(self, host: str, zone: str) -> ToolResult | None:
        if not isinstance(zone, str) or not ZONE_RE.match(zone):
            return ToolResult(
                host=host,
                zone=str(zone),
                ok=False,
                detail="invalid zone name",
            )
        return None

    def _validate_port(self, host: str, zone: str, port: int) -> ToolResult | None:
        if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
            return ToolResult(
                host=host,
                zone=zone,
                ok=False,
                detail="port must be an integer between 1 and 65535",
            )
        return None

    def _validate_protocol(self, host: str, zone: str, protocol: str) -> ToolResult | None:
        if protocol not in PROTOCOLS:
            return ToolResult(
                host=host,
                zone=zone,
                ok=False,
                detail='protocol must be "tcp" or "udp"',
            )
        return None

    def _validate_timeout(self, host: str, zone: str, timeout: int) -> ToolResult | None:
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, int)
            or not (0 <= timeout <= MAX_TIMEOUT_SECONDS)
        ):
            return ToolResult(
                host=host,
                zone=zone,
                ok=False,
                detail=f"timeout must be an integer between 0 and {MAX_TIMEOUT_SECONDS} seconds",
            )
        return None

    async def _send(
        self,
        host_cfg: HostConfig,
        *,
        method: str,
        path: str,
        json_body: dict[str, Any] | None = None,
        params: dict[str, str] | None = None,
    ) -> _Reply:
        request_id = str(uuid.uuid4())
        headers = {
            "X-Request-ID": request_id,
            "Accept": "application/json",
        }
        timeout = httpx.Timeout(self._config.request_timeout)

        try:
            async with httpx.AsyncClient(
                verify=self._ssl_context,
                timeout=timeout,
                transport=self._transport,
                trust_env=False,
                follow_redirects=False,
            ) as client:
                response = await client.request(
                    method,
                    f"{host_cfg.base_url}{path}",
                    headers=headers,
                    json=json_body,
                    params=params,
                )
        except httpx.TimeoutException:
            return _Reply(
                ok=False,
                status=None,
                body=None,
                request_id=request_id,
                detail=f"request to {host_cfg.alias} timed out after {self._config.request_timeout:g}s",
            )
        except httpx.HTTPError as exc:
            return _Reply(
                ok=False,
                status=None,
                body=None,
                request_id=request_id,
                detail=f"request to {host_cfg.alias} failed: {type(exc).__name__}",
            )

        response_request_id = _safe_request_id(
            response.headers.get("X-Request-ID") or request_id
        )

        body: dict[str, Any] | None = None
        try:
            parsed = response.json()
            if isinstance(parsed, dict):
                body = parsed
        except (ValueError, TypeError):
            body = None

        if 200 <= response.status_code < 300:
            if body is None:
                return _Reply(
                    ok=False,
                    status=response.status_code,
                    body=None,
                    request_id=response_request_id,
                    detail=f"HTTP {response.status_code} from daemon with non-JSON response",
                )
            return _Reply(
                ok=True,
                status=response.status_code,
                body=body,
                request_id=response_request_id,
                detail="",
            )

        code = ""
        message = ""
        if body is not None:
            error_obj = body.get("error")
            if isinstance(error_obj, dict):
                raw_code = error_obj.get("code")
                raw_message = error_obj.get("message")
                if isinstance(raw_code, str):
                    code = raw_code
                if isinstance(raw_message, str):
                    message = raw_message
        detail = f"HTTP {response.status_code}"
        if code:
            detail += f" {code}"
        if message:
            if len(message) > MAX_DETAIL_ERROR_CHARS:
                message = message[:MAX_DETAIL_ERROR_CHARS] + "..."
            detail += f": {message}"
        return _Reply(
            ok=False,
            status=response.status_code,
            body=body,
            request_id=response_request_id,
            detail=detail,
        )

    def _host(self, alias: str) -> HostConfig | None:
        return self._config.hosts.get(alias)

    async def list_ports(self, host: str, zone: str) -> ToolResult:
        host_cfg = self._host(host)
        if host_cfg is None:
            return self._unknown_host(host, zone)
        if err := self._validate_zone(host, zone):
            return err

        reply = await self._send(
            host_cfg,
            method="GET",
            path=f"/v1/zones/{quote(zone, safe='')}/ports",
        )
        if not reply.ok:
            return ToolResult(
                host=host,
                zone=zone,
                ok=False,
                detail=reply.detail,
                request_id=reply.request_id,
            )

        assert reply.body is not None
        raw_ports = reply.body.get("ports")
        if not isinstance(raw_ports, list):
            return ToolResult(
                host=host,
                zone=zone,
                ok=False,
                detail="daemon returned an unexpected ports payload",
                request_id=reply.request_id,
            )

        ports: list[str] = []
        for entry in raw_ports:
            if not isinstance(entry, dict):
                return ToolResult(
                    host=host,
                    zone=zone,
                    ok=False,
                    detail="daemon returned a malformed port entry",
                    request_id=reply.request_id,
                )
            port = entry.get("port")
            protocol = entry.get("protocol")
            if (
                isinstance(port, bool)
                or not isinstance(port, int)
                or not (1 <= port <= 65535)
                or protocol not in PROTOCOLS
            ):
                return ToolResult(
                    host=host,
                    zone=zone,
                    ok=False,
                    detail="daemon returned a malformed port entry",
                    request_id=reply.request_id,
                )
            ports.append(f"{port}/{protocol}")
        ports.sort(key=lambda p: (int(p.split("/", 1)[0]), p))
        return ToolResult(
            host=host,
            zone=zone,
            ok=True,
            detail=f"{len(ports)} port(s) enabled",
            request_id=reply.request_id,
            ports=ports,
        )

    async def add_port(
        self,
        host: str,
        zone: str,
        port: int,
        protocol: str = "tcp",
        timeout: int = 300,
    ) -> ToolResult:
        host_cfg = self._host(host)
        if host_cfg is None:
            return self._unknown_host(host, zone)
        for err in (
            self._validate_zone(host, zone),
            self._validate_port(host, zone, port),
            self._validate_protocol(host, zone, protocol),
            self._validate_timeout(host, zone, timeout),
        ):
            if err is not None:
                return err

        reply = await self._send(
            host_cfg,
            method="POST",
            path=f"/v1/zones/{quote(zone, safe='')}/ports",
            json_body={"port": port, "protocol": protocol, "timeout": timeout},
        )
        return self._simple_result(
            host,
            zone,
            reply,
            success_detail=(
                f"added {port}/{protocol} to {zone} with {timeout}s auto-revert"
                if timeout > 0
                else f"added {port}/{protocol} to {zone} without auto-revert"
            ),
        )

    async def remove_port(
        self,
        host: str,
        zone: str,
        port: int,
        protocol: str = "tcp",
        override_protection: bool = False,
    ) -> ToolResult:
        host_cfg = self._host(host)
        if host_cfg is None:
            return self._unknown_host(host, zone)
        for err in (
            self._validate_zone(host, zone),
            self._validate_port(host, zone, port),
            self._validate_protocol(host, zone, protocol),
        ):
            if err is not None:
                return err

        params = {"override": "true"} if override_protection else None
        reply = await self._send(
            host_cfg,
            method="DELETE",
            path=f"/v1/zones/{quote(zone, safe='')}/ports/{port}/{quote(protocol, safe='')}",
            params=params,
        )
        suffix = " (protected-port override)" if override_protection else ""
        return self._simple_result(
            host,
            zone,
            reply,
            success_detail=f"removed {port}/{protocol} from {zone}{suffix}",
        )

    async def commit_zone(
        self,
        host: str,
        zone: str,
        operation: str = "runtimeToPermanent",
    ) -> ToolResult:
        host_cfg = self._host(host)
        if host_cfg is None:
            return self._unknown_host(host, zone)
        if err := self._validate_zone(host, zone):
            return err
        if operation not in OPERATIONS:
            return ToolResult(
                host=host,
                zone=zone,
                ok=False,
                detail='operation must be "runtimeToPermanent" or "reload"',
            )

        reply = await self._send(
            host_cfg,
            method="POST",
            path=f"/v1/zones/{quote(zone, safe='')}/commit",
            json_body={"operation": operation},
        )
        success_detail = (
            "runtime configuration saved to permanent configuration"
            if operation == "runtimeToPermanent"
            else "firewalld reloaded from permanent configuration; runtime-only changes discarded"
        )
        return self._simple_result(host, zone, reply, success_detail=success_detail)

    @staticmethod
    def _simple_result(
        host: str,
        zone: str,
        reply: _Reply,
        *,
        success_detail: str,
    ) -> ToolResult:
        if not reply.ok:
            return ToolResult(
                host=host,
                zone=zone,
                ok=False,
                detail=reply.detail,
                request_id=reply.request_id,
            )
        return ToolResult(
            host=host,
            zone=zone,
            ok=True,
            detail=success_detail,
            request_id=reply.request_id,
        )
