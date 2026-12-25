"""Structured tool results returned by the MCP server."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict


class ToolResult(BaseModel):
    """Result of a firewalld-rest MCP tool call."""

    model_config = ConfigDict(extra="forbid")

    host: str
    zone: str
    ok: bool
    detail: str
    request_id: str | None = None
    ports: list[str] | None = None
