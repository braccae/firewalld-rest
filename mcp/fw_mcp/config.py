"""Strict loader for the read-only MCP host inventory (hosts.yaml)."""

from __future__ import annotations

import os
import re
import ssl
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit

import yaml

ALIAS_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")

TOP_LEVEL_KEYS = frozenset({"hosts", "request_timeout", "ca_file", "client_cert", "client_key"})
HOST_KEYS = frozenset({"url"})
REQUIRED_TLS_KEYS = ("ca_file", "client_cert", "client_key")

DEFAULT_TIMEOUT = 5.0


class ConfigError(ValueError):
    """Raised when hosts.yaml or its TLS material is invalid."""


@dataclass(frozen=True)
class HostConfig:
    alias: str
    base_url: str


@dataclass(frozen=True)
class Config:
    hosts: Mapping[str, HostConfig]
    request_timeout: float
    ca_file: str
    client_cert: str
    client_key: str
    config_path: str

    @property
    def known_hosts(self) -> tuple[str, ...]:
        return tuple(sorted(self.hosts))


class _UniqueKeyLoader(yaml.SafeLoader):
    """SafeLoader that rejects duplicate mapping keys instead of overwriting."""


def _construct_mapping(loader: _UniqueKeyLoader, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        try:
            duplicate = key in mapping
        except TypeError as exc:
            raise ConfigError(f"YAML mapping key is not hashable: {key!r}") from exc
        if duplicate:
            raise ConfigError(f"duplicate YAML key {key!r}")
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_mapping,
)


def _reject_unknown_keys(mapping: Mapping[str, Any], allowed: frozenset[str], where: str) -> None:
    unknown = sorted(str(k) for k in mapping if k not in allowed)
    if unknown:
        raise ConfigError(f"{where}: unknown key(s): {', '.join(unknown)}")


def _validate_url(alias: str, raw_url: Any) -> str:
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ConfigError(f"host {alias!r}: url must be a non-empty string")
    url = raw_url.strip()
    parts = urlsplit(url)
    if parts.scheme.lower() != "https":
        raise ConfigError(f"host {alias!r}: url must use https:// (got {parts.scheme or 'no scheme'!r})")
    if parts.username is not None or parts.password is not None:
        raise ConfigError(f"host {alias!r}: url must not contain credentials")
    if not parts.hostname:
        raise ConfigError(f"host {alias!r}: url has no hostname")
    try:
        _ = parts.port
    except ValueError as exc:
        raise ConfigError(f"host {alias!r}: url has an invalid port") from exc
    if parts.query or parts.fragment:
        raise ConfigError(f"host {alias!r}: url must not contain a query string or fragment")
    if parts.path not in ("", "/"):
        raise ConfigError(f"host {alias!r}: url must not contain a path prefix")
    return url.rstrip("/")


def _resolve_file(raw: Any, key: str, base_dir: Path) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise ConfigError(f"{key} must be a non-empty file path string")
    path = Path(raw).expanduser()
    if not path.is_absolute():
        path = base_dir / path
    path = path.resolve()
    if not path.is_file():
        raise ConfigError(f"{key} does not exist or is not a file: {path}")
    try:
        if path.stat().st_size == 0:
            raise ConfigError(f"{key} is empty: {path}")
    except OSError as exc:
        raise ConfigError(f"cannot inspect {key} {path}: {exc}") from exc
    return str(path)


def load_config(path: str | os.PathLike[str]) -> Config:
    """Load and strictly validate hosts.yaml and mTLS file paths."""

    config_path = Path(path)

    try:
        raw_text = config_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"cannot read config {config_path}: {exc}") from exc

    try:
        data = yaml.load(raw_text, Loader=_UniqueKeyLoader)
    except ConfigError:
        raise
    except yaml.YAMLError as exc:
        raise ConfigError(f"invalid YAML in {config_path}: {exc}") from exc

    if not isinstance(data, dict):
        raise ConfigError("hosts config must be a YAML mapping at the top level")
    _reject_unknown_keys(data, TOP_LEVEL_KEYS, "top level")

    timeout_raw = data.get("request_timeout", DEFAULT_TIMEOUT)
    if isinstance(timeout_raw, bool) or not isinstance(timeout_raw, (int, float)):
        raise ConfigError("request_timeout must be a number of seconds")
    request_timeout = float(timeout_raw)
    if not (0.1 <= request_timeout <= 60.0):
        raise ConfigError("request_timeout must be between 0.1 and 60 seconds")

    base_dir = config_path.resolve().parent
    tls_files: dict[str, str] = {}
    for key in REQUIRED_TLS_KEYS:
        if key not in data:
            raise ConfigError(f"missing required top-level key: {key}")
        tls_files[key] = _resolve_file(data[key], key, base_dir)

    hosts_raw = data.get("hosts")
    if not isinstance(hosts_raw, dict) or not hosts_raw:
        raise ConfigError("hosts must be a non-empty mapping of alias -> {url}")

    hosts: dict[str, HostConfig] = {}
    for alias, entry in hosts_raw.items():
        if not isinstance(alias, str) or not ALIAS_RE.match(alias):
            raise ConfigError(
                f"invalid host alias {alias!r}: use lowercase letters, digits, '.', '_' or '-'"
            )
        if not isinstance(entry, dict):
            raise ConfigError(f"host {alias!r}: entry must be a mapping")
        _reject_unknown_keys(entry, HOST_KEYS, f"host {alias!r}")
        base_url = _validate_url(alias, entry.get("url"))
        hosts[alias] = HostConfig(alias=alias, base_url=base_url)

    return Config(
        hosts=hosts,
        request_timeout=request_timeout,
        ca_file=tls_files["ca_file"],
        client_cert=tls_files["client_cert"],
        client_key=tls_files["client_key"],
        config_path=str(config_path),
    )


def build_ssl_context(config: Config) -> ssl.SSLContext:
    """Build the client-side TLS context for OpenBao PKI mTLS.

    The CA bundle verifies the host server certificate and the client
    certificate/key present the MCP identity to each host.
    """
    try:
        ctx = ssl.create_default_context(cafile=config.ca_file)
        ctx.load_cert_chain(certfile=config.client_cert, keyfile=config.client_key)
    except (OSError, ssl.SSLError) as exc:
        raise ConfigError(f"invalid mTLS client configuration: {exc}") from exc
    # The client authenticates with certificates, not legacy TLS renegotiation.
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx
