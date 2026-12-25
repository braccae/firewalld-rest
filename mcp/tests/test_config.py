from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from fw_mcp.config import ConfigError, build_ssl_context, load_config
from fw_mcp.main import main


def base_yaml(
    tls_files,
    hosts: str = "  h1:\n    url: https://h1.example\n",
    *,
    ca_file: str | None = None,
    client_cert: str | None = None,
    client_key: str | None = None,
    extra_top: str = "",
    include_tls: bool = True,
) -> str:
    lines: list[str] = []
    if include_tls:
        lines.append(f"ca_file: {tls_files.ca if ca_file is None else ca_file}")
        lines.append(f"client_cert: {tls_files.cert if client_cert is None else client_cert}")
        lines.append(f"client_key: {tls_files.key if client_key is None else client_key}")
    if extra_top:
        lines.append(extra_top.rstrip())
    lines.append("hosts:")
    lines.append(hosts.rstrip("\n"))
    return "\n".join(lines) + "\n"


def write_config(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "hosts.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_load_valid_config_with_relative_tls_paths(tmp_path, tls_files):
    tls_dir = tmp_path / "tls"
    tls_dir.mkdir()
    shutil.copyfile(tls_files.ca, tls_dir / "ca.pem")
    shutil.copyfile(tls_files.cert, tls_dir / "client.pem")
    shutil.copyfile(tls_files.key, tls_dir / "client.key")
    path = write_config(
        tmp_path,
        "request_timeout: 2.5\n"
        "ca_file: tls/ca.pem\n"
        "client_cert: tls/client.pem\n"
        "client_key: tls/client.key\n"
        "hosts:\n"
        "  proxmox-1:\n"
        "    url: https://proxmox-1.mesh.homelabb.cc:8443/\n"
        "  db-1:\n"
        "    url: https://db-1.mesh.homelabb.cc:8443\n",
    )

    cfg = load_config(path)
    assert cfg.known_hosts == ("db-1", "proxmox-1")
    assert cfg.hosts["proxmox-1"].base_url == "https://proxmox-1.mesh.homelabb.cc:8443"
    assert cfg.request_timeout == 2.5
    assert cfg.ca_file == str((tls_dir / "ca.pem").resolve())
    assert cfg.client_cert == str((tls_dir / "client.pem").resolve())
    assert cfg.client_key == str((tls_dir / "client.key").resolve())
    assert build_ssl_context(cfg) is not None


def test_invalid_configs(tmp_path, tls_files):
    empty_file = tmp_path / "empty.pem"
    empty_file.write_text("")

    cases = [
        (base_yaml(tls_files, hosts="  BadHost:\n    url: https://h1.example\n"), "invalid host alias"),
        (base_yaml(tls_files, hosts="  h1:\n    url: http://h1.example:8443\n"), "must use https"),
        (base_yaml(tls_files, hosts="  h1:\n    url: https://user:pass@h1.example\n"), "credentials"),
        (base_yaml(tls_files, hosts="  h1:\n    url: https://h1.example/prefix\n"), "path prefix"),
        (base_yaml(tls_files, hosts="  h1:\n    url: https://h1.example?x=1\n"), "query"),
        (
            base_yaml(
                tls_files,
                hosts="  h1:\n    url: https://h1.example\n    secret_env: OLD_KEY\n",
            ),
            "unknown key",
        ),
        (
            base_yaml(
                tls_files,
                hosts="  h1:\n    url: https://h1.example\n  h1:\n    url: https://h2.example\n",
            ),
            "duplicate YAML key",
        ),
        (base_yaml(tls_files, extra_top="request_timeout: 100\n"), "request_timeout"),
        (base_yaml(tls_files, extra_top="unknown: true\n"), "unknown key"),
        (base_yaml(tls_files, ca_file="missing-ca.pem"), "ca_file does not exist"),
        (base_yaml(tls_files, ca_file=str(empty_file)), "ca_file is empty"),
        (base_yaml(tls_files, client_cert="missing-cert.pem"), "client_cert does not exist"),
        (base_yaml(tls_files, client_key="missing-key.pem"), "client_key does not exist"),
        (
            "ca_file: " + str(tls_files.ca) + "\nclient_cert: " + str(tls_files.cert) + "\n"
            "hosts:\n  h1:\n    url: https://h1.example\n",
            "missing required top-level key: client_key",
        ),
        (
            "hosts:\n  h1:\n    url: https://h1.example\n",
            "missing required top-level key: ca_file",
        ),
        ("- just\n- a list\n", "mapping"),
    ]

    for i, (text, match) in enumerate(cases):
        path = write_config(tmp_path, text)
        with pytest.raises(ConfigError, match=match):
            load_config(path)


def test_empty_hosts_rejected(tmp_path, tls_files):
    path = write_config(
        tmp_path,
        f"ca_file: {tls_files.ca}\nclient_cert: {tls_files.cert}\n"
        f"client_key: {tls_files.key}\nhosts: {{}}\n",
    )
    with pytest.raises(ConfigError, match="hosts must be a non-empty mapping"):
        load_config(path)


def test_missing_file(tmp_path):
    with pytest.raises(ConfigError, match="cannot read config"):
        load_config(tmp_path / "nope.yaml")


def test_missing_hosts_section(tmp_path, tls_files):
    path = write_config(
        tmp_path,
        f"ca_file: {tls_files.ca}\nclient_cert: {tls_files.cert}\nclient_key: {tls_files.key}\n",
    )
    with pytest.raises(ConfigError, match="hosts must be a non-empty mapping"):
        load_config(path)


def test_cli_check_config(tmp_path, tls_files, capsys):
    path = write_config(
        tmp_path,
        base_yaml(
            tls_files,
            hosts=(
                "  proxmox-1:\n    url: https://proxmox-1.mesh.homelabb.cc:8443\n"
                "  db-1:\n    url: https://db-1.mesh.homelabb.cc:8443\n"
            ),
        ),
    )
    rc = main(["--config", str(path), "--check-config"])
    assert rc == 0
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert payload["ok"] is True
    assert payload["hosts"] == ["db-1", "proxmox-1"]
    assert payload["mtls"] is True
    assert "BEGIN PRIVATE KEY" not in out
    assert str(tls_files.key) != payload.get("client_key")


def test_cli_check_config_rejects_missing_or_invalid_tls(tmp_path, tls_files, capsys):
    bad_ca = tmp_path / "bad-ca.pem"
    bad_ca.write_text("not a certificate\n")
    path = write_config(tmp_path, base_yaml(tls_files, ca_file=str(bad_ca)))

    rc = main(["--config", str(path), "--check-config"])
    assert rc == 2
    err = capsys.readouterr().err
    assert "invalid mTLS" in err

    path = write_config(tmp_path, base_yaml(tls_files, client_key=str(tmp_path / "missing.key")))
    rc = main(["--config", str(path), "--check-config"])
    assert rc == 2
    assert "client_key does not exist" in capsys.readouterr().err
