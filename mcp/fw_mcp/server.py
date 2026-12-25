"""FastMCP tool definitions for firewalld-dbus-rest."""

from __future__ import annotations

from typing import Annotated, Literal

import httpx
from fastmcp import FastMCP
from pydantic import Field

from .client import FirewallRestClient
from .config import Config
from .models import ToolResult

Protocol = Literal["tcp", "udp"]
CommitOperation = Literal["runtimeToPermanent", "reload"]

PortNumber = Annotated[int, Field(ge=1, le=65535, description="TCP or UDP port (1-65535)")]
TimeoutSeconds = Annotated[
    int,
    Field(
        ge=0,
        le=86400,
        description="Runtime auto-revert timeout in seconds; 0 disables auto-revert",
    ),
]


def create_server(
    config: Config,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> FastMCP:
    """Build the FastMCP server from an already-validated config."""

    client = FirewallRestClient(config, transport=transport)
    host_summary = ", ".join(config.known_hosts)

    instructions = (
        "Manage firewalld zones on the configured homelab hosts through "
        "firewalld-dbus-rest over HTTPS. Use only the configured host aliases: "
        f"{host_summary}. "
        "Port additions are runtime-only and auto-revert after the timeout "
        "(default 300 seconds) unless committed with commit_zone. Deleting "
        "protected ports (for example SSH or the REST daemon port) requires "
        "override_protection=true and must only be used when explicitly intended. "
        "Call list_ports before changing rules and prefer short timeouts so "
        "connectivity changes self-revert."
    )

    mcp = FastMCP(
        name="firewalld-rest",
        instructions=instructions,
        strict_input_validation=True,
    )

    @mcp.tool
    async def list_ports(
        host: Annotated[str, Field(description="Logical host alias from hosts.yaml")],
        zone: Annotated[
            str,
            Field(description="firewalld zone name, e.g. public, internal, dmz, trusted"),
        ],
    ) -> ToolResult:
        """List the runtime ports enabled in a firewalld zone on a managed host."""
        return await client.list_ports(host, zone)

    @mcp.tool
    async def add_port(
        host: Annotated[str, Field(description="Logical host alias from hosts.yaml")],
        zone: Annotated[str, Field(description="firewalld zone name")],
        port: PortNumber,
        protocol: Annotated[Protocol, Field(description="Transport protocol")] = "tcp",
        timeout: Annotated[
            TimeoutSeconds,
            Field(
                description=(
                    "Auto-revert timeout in seconds (default 300). "
                    "The rule disappears automatically unless committed."
                )
            ),
        ] = 300,
    ) -> ToolResult:
        """Add a runtime port rule to a zone, with automatic revert after timeout."""
        return await client.add_port(host, zone, port, protocol, timeout)

    @mcp.tool
    async def remove_port(
        host: Annotated[str, Field(description="Logical host alias from hosts.yaml")],
        zone: Annotated[str, Field(description="firewalld zone name")],
        port: PortNumber,
        protocol: Annotated[Protocol, Field(description="Transport protocol")] = "tcp",
        override_protection: Annotated[
            bool,
            Field(
                description=(
                    "Must be true to remove a protected port such as SSH or the "
                    "management port. Leave false unless explicitly intended."
                )
            ),
        ] = False,
    ) -> ToolResult:
        """Remove a runtime port rule from a zone."""
        return await client.remove_port(host, zone, port, protocol, override_protection)

    @mcp.tool
    async def commit_zone(
        host: Annotated[str, Field(description="Logical host alias from hosts.yaml")],
        zone: Annotated[str, Field(description="firewalld zone name to validate/scope the commit")],
        operation: Annotated[
            CommitOperation,
            Field(
                description=(
                    "runtimeToPermanent saves runtime rules to permanent config; "
                    "reload discards runtime-only rules and reloads from permanent config"
                )
            ),
        ] = "runtimeToPermanent",
    ) -> ToolResult:
        """Explicitly persist runtime rules or reload firewalld from permanent config."""
        return await client.commit_zone(host, zone, operation)

    return mcp
