"""Command-line entry point for the firewalld-rest MCP server."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from collections.abc import Sequence

from .config import ConfigError, build_ssl_context, load_config
from .server import create_server

log = logging.getLogger("fw_mcp")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fw-mcp",
        description="MCP server for firewalld-dbus-rest instances",
    )
    parser.add_argument(
        "--config",
        default=None,
        help="path to hosts.yaml (default: $FW_MCP_CONFIG or /etc/fw-mcp/hosts.yaml)",
    )
    parser.add_argument(
        "--check-config",
        action="store_true",
        help="validate hosts.yaml and mTLS material, then exit",
    )
    parser.add_argument(
        "--transport",
        choices=("http", "stdio"),
        default=None,
        help="MCP transport (default: $MCP_TRANSPORT or http)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    log_level = os.environ.get("FW_MCP_LOG_LEVEL", "INFO").upper()
    logging.basicConfig(
        level=getattr(logging, log_level, logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        stream=sys.stderr,
    )

    config_path = args.config or os.environ.get("FW_MCP_CONFIG", "/etc/fw-mcp/hosts.yaml")
    try:
        config = load_config(config_path)
        if args.check_config:
            build_ssl_context(config)
    except ConfigError as exc:
        print(f"fw-mcp: configuration error: {exc}", file=sys.stderr)
        return 2

    if args.check_config:
        print(
            json.dumps(
                {
                    "ok": True,
                    "config": config.config_path,
                    "hosts": list(config.known_hosts),
                    "request_timeout": config.request_timeout,
                    "mtls": True,
                    "ca_file": config.ca_file,
                    "client_cert": config.client_cert,
                },
                sort_keys=True,
            )
        )
        return 0

    transport = (args.transport or os.environ.get("MCP_TRANSPORT") or "http").strip().lower()
    if transport not in ("http", "stdio"):
        print(f"fw-mcp: unsupported transport {transport!r}", file=sys.stderr)
        return 2

    try:
        mcp = create_server(config)
    except ConfigError as exc:
        print(f"fw-mcp: configuration error: {exc}", file=sys.stderr)
        return 2

    if transport == "stdio":
        log.info("starting MCP server transport=stdio hosts=%s", ",".join(config.known_hosts))
        mcp.run(transport="stdio", show_banner=False)
        return 0

    host = os.environ.get("MCP_HOST", "0.0.0.0")
    port_raw = os.environ.get("MCP_PORT", "8000")
    try:
        port = int(port_raw)
    except ValueError:
        print(f"fw-mcp: invalid MCP_PORT {port_raw!r}", file=sys.stderr)
        return 2
    if not (1 <= port <= 65535):
        print(f"fw-mcp: MCP_PORT must be between 1 and 65535, got {port}", file=sys.stderr)
        return 2

    path = os.environ.get("MCP_PATH", "/mcp")
    if not path.startswith("/"):
        print(f"fw-mcp: MCP_PATH must start with '/', got {path!r}", file=sys.stderr)
        return 2

    log.info(
        "starting MCP server transport=http host=%s port=%d path=%s hosts=%s",
        host,
        port,
        path,
        ",".join(config.known_hosts),
    )
    mcp.run(
        transport="http",
        host=host,
        port=port,
        path=path,
        show_banner=False,
    )
    return 0
