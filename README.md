# firewalld-rest

Host-native `firewalld-dbus-rest` daemon (Go) plus a containerized FastMCP
server for managing firewalld on AlmaLinux 10 `bootc` homelab hosts over
Cloudflare Mesh (`10.64.0.0/16`, `*.mesh.homelabb.cc`).

Authentication and transport security use **mTLS with certificates issued by
OpenBao PKI**: each host serves a certificate for its mesh FQDN and verifies a
client certificate from the MCP server; the MCP server verifies each host
certificate and presents its own client certificate. There are no shared API
keys, no custom static CA directory, and no plaintext mode.

```text
[OpenBao PKI]
   |  issues short-lived server certs (per host) and client cert (MCP)
   v
[MCP Server Quadlet (rootless Podman)]
   |  HTTPS + mTLS over Cloudflare Mesh (10.64.0.0/16)
   |  client cert/key + OpenBao CA bundle from Podman secret mounts
   v
[Each AlmaLinux 10 bootc host]
   |-- systemd-sysusers: fwrest (UID/GID 2150, non-root)
   |-- /etc/fwrest/tls/{server.crt,server.key,ca-bundle.pem} from OpenBao Agent
   |-- firewalld-dbus-rest.service (Go static binary, mTLS on :8443)
   |   |-- verifies client cert against OpenBao CA and --mtls-allowed-clients
   |   `-- SIGHUP atomically reloads cert/key/CA for rotation
   |-- Polkit rule: /usr/share/polkit-1/rules.d/50-fwrest-firewalld.rules
   `-- System D-Bus: org.fedoraproject.FirewallD1 (zone ports + commit only)
```

The daemon is deliberately narrow: it exposes only runtime zone port
inspection/addition/removal and explicit commit/reload operations. It never
accepts arbitrary D-Bus destinations, zones, ports, protocols, or firewall
operations from callers.

## Repository layout

```text
cmd/firewalld-dbus-rest/            Go daemon entrypoint
internal/firewalld/                 Minimal D-Bus client + error classification
internal/server/                    mTLS identity auth, validation, handlers, audit logging
internal/tlsconfig/                 Atomic TLS cert/key/client-CA reloader
deploy/bootc/Containerfile          Multi-stage bootc image build
deploy/host/sysusers.d/             fwrest service account
deploy/host/polkit-1/rules.d/       Narrow Polkit rule for fwrest
deploy/host/systemd/system/         Hardened systemd unit
deploy/quadlet/fwrest-mcp.container Rootless Podman Quadlet for the MCP server
mcp/                                FastMCP server, container image, hosts.yaml example
scripts/smoke-test.sh               Real-firewalld mTLS end-to-end smoke test
```

## API

All endpoints except `/v1/health` require a verified mTLS client certificate
whose CommonName, DNS SAN, or URI SAN exactly matches one of the configured
`--mtls-allowed-clients`. `/v1/health` is reachable over TLS without a client
certificate for liveness checks; it touches neither D-Bus nor any sensitive
state. The server never accepts plaintext HTTP.

Every response includes `X-Request-ID` (the caller's value if it matches
`[A-Za-z0-9._-]{1,128}`, otherwise a generated ID).

| Method | Path | D-Bus call | Notes |
| :--- | :--- | :--- | :--- |
| `GET` | `/v1/health` | none | No client certificate required; liveness only |
| `GET` | `/v1/zones/{zone}/ports` | `zone.getPorts` | Returns sorted `{zone, ports:[{port, protocol}]}` |
| `POST` | `/v1/zones/{zone}/ports` | `zone.addPort` | Body: `{port, protocol, timeout?}`; `timeout` defaults to 300s |
| `DELETE` | `/v1/zones/{zone}/ports/{port}/{proto}` | `zone.removePort` | Protected ports require `?override=true` |
| `POST` | `/v1/zones/{zone}/commit` | `runtimeToPermanent` or `reload` | Body: `{operation?}`; default `runtimeToPermanent` |

Validation rules:

- Zones must match `^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$` and be in
  `--allowed-zones` (default `public,internal,dmz,trusted`).
- Ports must be integers `1-65535` with no leading zeros.
- Protocols are limited to `tcp` and `udp`.
- Timeouts are `0` (no auto-revert) through `--max-timeout` (default 86400s);
  omitted timeout uses `--default-timeout` (default 300s).
- `DELETE` refuses protected ports (default `22/tcp,8443/tcp`) with `403
  protected_port` unless `?override=true`.
- `POST .../commit` accepts `{"operation":"runtimeToPermanent"}` or
  `{"operation":"reload"}`. `reload` discards runtime-only rules. The D-Bus
  call is global; the `{zone}` path segment is still validated against the
  allowlist.
- JSON bodies are limited to 8 KiB, unknown fields are rejected, and
  `Content-Type: application/json` is required when a content type is sent.

Examples (assuming OpenBao-issued client material):

```bash
BASE=https://proxmox-1.mesh.homelabb.cc:8443
CA=/path/to/openbao-ca-bundle.pem
CERT=/path/to/fw-mcp-client-chain.pem
KEY=/path/to/fw-mcp-client.key

# No client cert needed for health, but server cert is still verified.
curl -sS --cacert "$CA" "$BASE/v1/health"
# {"status":"ok"}

# Missing client cert: 401 JSON response.
curl -sS --cacert "$CA" "$BASE/v1/zones/public/ports"
# {"error":{"code":"unauthorized","message":"client certificate required"},"request_id":"..."}

# Valid but unlisted client identity: 403 JSON response.
# Invalid CA chain: TLS handshake fails before HTTP.

curl -sS --cacert "$CA" --cert "$CERT" --key "$KEY" \
  "$BASE/v1/zones/public/ports"
# {"zone":"public","ports":[{"port":5173,"protocol":"tcp"}]}

curl -sS --cacert "$CA" --cert "$CERT" --key "$KEY" \
  -H 'Content-Type: application/json' \
  -d '{"port":8080,"protocol":"tcp","timeout":60}' \
  "$BASE/v1/zones/public/ports"

curl -sS --cacert "$CA" --cert "$CERT" --key "$KEY" \
  -X DELETE "$BASE/v1/zones/public/ports/8080/tcp"

curl -sS --cacert "$CA" --cert "$CERT" --key "$KEY" \
  -H 'Content-Type: application/json' \
  -d '{"operation":"runtimeToPermanent"}' \
  "$BASE/v1/zones/public/commit"
```

Errors are JSON: `{"error":{"code":"...","message":"..."},"request_id":"..."}`.
The journal records JSON access logs with request ID, caller IP, matched client
identity, certificate CommonName, zone, port, protocol, timeout, operation,
override, and outcome. Request headers, bodies, keys, and certificates are
never logged.

## Phase 1: Host-native daemon

### Build and local run

```bash
make build                       # bin/firewalld-dbus-rest
make test                        # Go tests + MCP tests
sudo make smoke                  # mTLS smoke test against real firewalld
```

Daemon flags:

| Flag | Default | Purpose |
| :--- | :--- | :--- |
| `--host` | `127.0.0.1` | Bind address |
| `--port` | `8443` | Bind port |
| `--tls-cert` | required | PEM server certificate chain (OpenBao PKI) |
| `--tls-key` | required | PEM server private key |
| `--tls-client-ca` | required | PEM CA bundle used to verify client certificates |
| `--mtls-allowed-clients` | required | Comma-separated allowed client cert CommonName / DNS SAN / URI SAN identities |
| `--allowed-zones` | `public,internal,dmz,trusted` | Zone allowlist |
| `--protected-ports` | `22/tcp,8443/tcp` | Protected `port/proto` entries (empty disables) |
| `--default-timeout` | `300` | Default `addPort` timeout seconds |
| `--max-timeout` | `86400` | Maximum accepted timeout seconds |
| `--dbus-timeout` | `5s` | Per-call D-Bus timeout |
| `--log-level` | `info` | `debug`, `info`, `warn`, `error` |

TLS is mandatory; the daemon refuses to start unless `--tls-cert`, `--tls-key`,
`--tls-client-ca`, and at least one `--mtls-allowed-clients` value are supplied.
The TLS listener uses `VerifyClientCertIfGiven`: client certificates are
verified against the CA bundle when presented, while `/v1/health` remains
usable without one; the middleware requires a matching client identity for
every other route. `SIGHUP` reloads the server cert/key and client CA bundle
atomically, keeping the previous configuration if loading fails.

### Bootc image integration

`deploy/bootc/Containerfile` builds the static binary and installs:

- `/usr/lib/sysusers.d/fwrest.conf` (`fwrest` UID/GID `2150`, matching the
  2000-2999 service account range).
- `/usr/share/polkit-1/rules.d/50-fwrest-firewalld.rules` — grants only
  `fwrest` the firewalld actions the daemon needs: `.config` (add/remove
  ports, reload, runtimeToPermanent), `.config.info` (getPorts), `.info`, and
  `.all`. The `.config.info` action is separate from `.config` in firewalld and
  is required for `getPorts`.
- `/usr/lib/systemd/system/firewalld-dbus-rest.service` — runs as `fwrest`,
  reads `/etc/fwrest/tls/{server.crt,server.key,ca-bundle.pem}`, passes
  `--mtls-allowed-clients fw-mcp.mesh.homelabb.cc` (adjust to your identity),
  and is hardened (`ProtectSystem=strict`, `NoNewPrivileges=yes`, empty
  capability set, etc.).

```bash
podman build -f deploy/bootc/Containerfile \
  --build-arg BASE_IMAGE=quay.io/almalinuxorg/almalinux-bootc:10 \
  -t registry.lab.homelabb.cc/homelab/almalinux-bootc-fwrest:10 .
```

OpenBao PKI certificates land in `/etc/fwrest/tls` readably by `fwrest`:

```bash
install -d -m 0750 -o root -g fwrest /etc/fwrest/tls
chgrp fwrest /etc/fwrest/tls/server.key
chmod 0640 /etc/fwrest/tls/server.key
chmod 0644 /etc/fwrest/tls/server.crt /etc/fwrest/tls/ca-bundle.pem
```

The unit binds `0.0.0.0:8443` because the mesh/WARP IP is not fixed at boot.
Restrict port 8443 at the firewall layer so only the MCP host can reach it.
**Caveat:** the `trusted` zone has an accept-all target, so rich rules cannot
restrict it. Use a dedicated mesh zone with the default/reject target and an
accept rich rule for only the MCP host IP, or bind the daemon to a fixed mesh
address if your deployment has one. Verify from the console before rolling out
so you do not lock yourself out. Example dedicated-zone shape:

```bash
# Illustrative only; adapt interface/source and test from console first.
firewall-cmd --permanent --new-zone=mesh
firewall-cmd --permanent --zone=mesh --add-source=10.64.0.0/16
firewall-cmd --permanent --zone=mesh \
  --add-rich-rule='rule family=ipv4 source address=<MCP_HOST_IP>/32 port port=8443 protocol=tcp accept'
firewall-cmd --reload
```

## Phase 2: OpenBao PKI certificates (mTLS)

Assume OpenBao's PKI secrets engine is mounted at `pki` with a root/intermediate
CA configured. Issue certificates from **separate PKI roles** so server
certificates cannot be used as client certificates and vice versa (EKU flags
enforced by OpenBao and verified by Go's TLS stack). The examples use `bao`
with administrative access; for automation give OpenBao Agent a least-privilege
policy limited to issuing its own role and reading the CA chain.

```bash
# Server-role: only subdomains under mesh.homelabb.cc, server EKU only.
bao write pki/roles/fwrest-server \
  allowed_domains=mesh.homelabb.cc \
  allow_subdomains=true \
  allow_bare_domains=false \
  require_cn=true \
  server_flag=true \
  client_flag=false \
  key_type=ec \
  key_bits=256 \
  ttl=24h \
  max_ttl=168h

# Client-role: exact MCP identity only, client EKU only.
bao write pki/roles/fwrest-client \
  allowed_domains=fw-mcp.mesh.homelabb.cc \
  allow_bare_domains=true \
  allow_subdomains=false \
  require_cn=true \
  server_flag=false \
  client_flag=true \
  key_type=ec \
  key_bits=256 \
  ttl=24h \
  max_ttl=168h
```

Issue and install a per-host server certificate (for example on `proxmox-1`):

```bash
HOST=proxmox-1.mesh.homelabb.cc
bao write -format=json pki/issue/fwrest-server \
  common_name="$HOST" alt_names="$HOST" ttl=24h > /tmp/fwrest-server.json

install -d -m 0750 -o root -g fwrest /etc/fwrest/tls
jq -r '.data.certificate' /tmp/fwrest-server.json > /etc/fwrest/tls/server.crt
jq -r '.data.ca_chain[]?' /tmp/fwrest-server.json >> /etc/fwrest/tls/server.crt
jq -r '.data.ca_chain[]?' /tmp/fwrest-server.json > /etc/fwrest/tls/ca-bundle.pem
jq -r '.data.private_key' /tmp/fwrest-server.json > /etc/fwrest/tls/server.key
rm -f /tmp/fwrest-server.json
chown root:fwrest /etc/fwrest/tls/server.key
chmod 0640 /etc/fwrest/tls/server.key
chmod 0644 /etc/fwrest/tls/server.crt /etc/fwrest/tls/ca-bundle.pem
systemctl enable --now firewalld-dbus-rest.service
systemctl status firewalld-dbus-rest.service
```

If your PKI uses an intermediate CA, make sure `ca-bundle.pem` contains the
full CA chain needed to verify both peer directions (issuing CA + root). The
same bundle is used for host-to-client and MCP-to-server verification.

Issue the MCP client certificate once and keep it only in Podman secrets on the
MCP host:

```bash
bao write -format=json pki/issue/fwrest-client \
  common_name=fw-mcp.mesh.homelabb.cc \
  alt_names=fw-mcp.mesh.homelabb.cc ttl=24h > /tmp/fwrest-client.json

jq -r '.data.certificate' /tmp/fwrest-client.json > client-chain.pem
jq -r '.data.ca_chain[]?' /tmp/fwrest-client.json >> client-chain.pem
jq -r '.data.private_key' /tmp/fwrest-client.json > client.key
jq -r '.data.ca_chain[]?' /tmp/fwrest-client.json > ca-bundle.pem
chmod 0600 client.key client-chain.pem ca-bundle.pem
rm -f /tmp/fwrest-client.json
```

### Rotation

- **Host server cert/key/CA:** OpenBao Agent (or your provisioning script)
  renders new files under `/etc/fwrest/tls` and runs
  `systemctl reload firewalld-dbus-rest.service` (or `kill -HUP`). The daemon
  atomically swaps the TLS configuration; existing connections finish with the
  old cert and new connections use the new one. If reload fails, the previous
  TLS configuration stays active.
- **MCP client cert/key:** reissue with OpenBao, update the Podman secrets
  (`podman secret create --replace ...`), and restart the Quadlet
  (`systemctl --user restart fwrest-mcp.service`) so the secret mounts refresh.
- **MCP allowed identity changes:** update the server unit's
  `--mtls-allowed-clients` list and restart the host daemon.

### Verify from a mesh-connected machine

```bash
# Health without client cert: server cert must verify, HTTP 200.
curl -sS -o /dev/null -w '%{http_code}\n' --cacert ca-bundle.pem \
  https://proxmox-1.mesh.homelabb.cc:8443/v1/health

# Protected endpoint without client cert: HTTP 401.
curl -sS -o /dev/null -w '%{http_code}\n' --cacert ca-bundle.pem \
  https://proxmox-1.mesh.homelabb.cc:8443/v1/zones/public/ports

# With the MCP client cert/key: HTTP 200.
curl -sS -o /dev/null -w '%{http_code}\n' --cacert ca-bundle.pem \
  --cert client-chain.pem --key client.key \
  https://proxmox-1.mesh.homelabb.cc:8443/v1/zones/public/ports
```

## Phase 3: Containerized MCP server (rootless Podman Quadlet)

### Host inventory and mTLS secrets

```bash
sudo install -d -m 0755 /etc/fw-mcp
sudo install -m 0644 mcp/hosts.yaml.example /etc/fw-mcp/hosts.yaml
# Edit host aliases/URLs; ca_file/client_cert/client_key point at /run/secrets/*
```

`hosts.yaml` is strictly validated: unknown keys (including any legacy
`secret_env`), duplicate YAML keys, non-HTTPS URLs, URL credentials/paths/
queries, missing/empty TLS files, and invalid certificate/key pairs all fail
startup (and `--check-config`). Host entries contain only `url`; the client
certificate identity is global to the MCP process.

Create Podman secrets as the rootless service user that will run the Quadlet.
The files are the OpenBao-issued PEMs from Phase 2:

```bash
podman secret create --replace fwrest-mcp-ca ca-bundle.pem
podman secret create --replace fwrest-mcp-client-cert client-chain.pem
podman secret create --replace fwrest-mcp-client-key client.key
```

The Quadlet mounts them as files with owner `2150:2150` and mode `0400`:

```text
/run/secrets/fwrest-ca.crt
/run/secrets/fwrest-client.crt
/run/secrets/fwrest-client.key
```

The MCP tools are `list_ports`, `add_port`, `remove_port`, and `commit_zone`.
Inputs are validated by the FastMCP schema and again in the client; host
aliases are resolved strictly from `hosts.yaml`. Requests use a 5s timeout
(configurable via `request_timeout`), OpenBao CA verification with SNI/hostname
checking, mTLS client authentication, no redirect following, no proxy
environment inheritance, and a per-call `X-Request-ID`. Every tool returns a
structured result:

```json
{"host":"proxmox-1","zone":"public","ok":true,"detail":"1 port(s) enabled","request_id":"...","ports":["443/tcp"]}
```

`add_port` defaults to `timeout=300`; `remove_port` defaults to
`override_protection=false`; `commit_zone` defaults to `runtimeToPermanent`.

### Build and deploy

```bash
podman build -f mcp/Containerfile -t localhost/firewalld-rest-mcp:latest mcp

# Validate config and mTLS material without serving:
podman run --rm \
  --secret fwrest-mcp-ca,type=mount,target=fwrest-ca.crt,uid=2150,gid=2150,mode=0400 \
  --secret fwrest-mcp-client-cert,type=mount,target=fwrest-client.crt,uid=2150,gid=2150,mode=0400 \
  --secret fwrest-mcp-client-key,type=mount,target=fwrest-client.key,uid=2150,gid=2150,mode=0400 \
  -v /etc/fw-mcp/hosts.yaml:/etc/fw-mcp/hosts.yaml:ro,Z \
  --read-only --tmpfs /tmp --tmpfs /run/secrets \
  localhost/firewalld-rest-mcp:latest --check-config
```

Install `deploy/quadlet/fwrest-mcp.container` as
`~/.config/containers/systemd/fwrest-mcp.container` for the service user. Keep
the `Tmpfs=/run/secrets` line alongside `ReadOnly=true` on current Podman/crun,
where secret mounts otherwise fail on a read-only rootfs. Adjust `PublishPort`
to the management/mesh address, and enable lingering so the user service starts
at boot:

```bash
loginctl enable-linger "$USER"
systemctl --user daemon-reload
systemctl --user start fwrest-mcp.service
journalctl --user -u fwrest-mcp.service -f
```

MCP clients connect to `http://<mcp-host>:8000/mcp` with the streamable HTTP
transport (or set `MCP_TRANSPORT=stdio` if launching the container per client).
Restrict ingress to port 8000 to your MCP clients as well.

## Phase 4: Verification checklist

| Check | How | Expected result |
| :--- | :--- | :--- |
| Health without client cert | `curl --cacert ca-bundle.pem .../v1/health` | `200 {"status":"ok"}`, no D-Bus call |
| Protected endpoint without client cert | `curl --cacert ... .../v1/zones/public/ports` | `401 unauthorized` before D-Bus |
| Client cert signed by wrong CA | `curl --cert other ...` | TLS handshake failure, no HTTP |
| Client cert with unlisted identity | valid CA cert for another CN/SAN | `403 client_certificate_not_allowed` |
| Valid MCP client cert | `curl --cert client-chain.pem --key client.key ...` | `200` with port list |
| Invalid zone / port (`0`, `70000`, `;id`) | `make test`, `sudo make smoke`, or curl | `400` validation error, no D-Bus call |
| Runtime add with `timeout=60` | `POST` port with timeout 60 | Port appears in `firewall-cmd --list-ports`; disappears after timeout |
| Attempt to drop SSH / management port | `DELETE .../22/tcp` | `403 protected_port` unless `?override=true` |
| Audit log check | `journalctl -u firewalld-dbus-rest` | Caller IP, `X-Request-ID`, `client_identity`, `client_cert_cn`, zone, port, proto, timeout, outcome; no keys/certs |
| Reboot survival test | Add runtime port, reboot without commit; second add + `POST .../commit`, reboot | Runtime-only rule gone after reboot; committed rule survives |
| Cert rotation test | Replace `/etc/fwrest/tls/*` from OpenBao, `systemctl reload`, reconnect | New cert served, old connections finish; failed reload keeps old cert |
| MCP end-to-end | Call `list_ports` / timed `add_port` via MCP client | Structured `{host, zone, ok, detail}` result; auto-revert works |

`make test` covers Go unit tests (mTLS identity matching, validation, protected
ports, error mapping, audit logging, TLS reloader) and MCP tests (strict config
matching, mTLS context construction, tool schema/behavior). `sudo make smoke`
generates a throwaway OpenBao-style PKI, runs the real daemon against real
firewalld over mTLS, verifies identity rejection and timed auto-revert, and
restores the original port state.

## Releases and CI

GitHub Actions workflows live in `.github/workflows/`:

- `ci.yml` runs Go formatting/vet/race tests and the MCP pytest suite on pushes
  to `main` and pull requests.
- `release.yml` runs tests, cross-compiles static Linux binaries for
  `x86_64` (`linux/amd64`) and `aarch64` (`linux/arm64`) with the release tag
  injected via `-X main.version=...`, and on `v*` tag pushes publishes a GitHub
  release containing:
  - `firewalld-dbus-rest-linux-x86_64`
  - `firewalld-dbus-rest-linux-aarch64`
  - `SHA256SUMS`

Create a release with:

```bash
git tag v0.1.0
git push origin v0.1.0
```

The workflow can also be run manually via `workflow_dispatch` to produce build
artifacts without publishing a release.

## Notes

- OpenBao itself is not embedded: the repo documents the PKI roles, issuance
  flow, least-privilege OpenBao Agent provisioning, and consumes the resulting
  PEMs as host files and Podman secret mounts.
- `runtimeToPermanent` and `reload` act on the whole firewalld runtime, not a
  single zone. Use `commit_zone` deliberately after verifying the listed ports.
- `trusted`/accept-all zones do not enforce rich-rule restrictions; plan mesh
  ingress accordingly (see Phase 1 caveat).
- `--mtls-allowed-clients` matches certificate CommonName, DNS SANs, or URI
  SANs (for example a SPIFFE URI) exactly; list more than one identity with
  commas if you run multiple MCP instances or rotate identities.
- Server certificates must include the host's mesh FQDN in a DNS SAN; the MCP
  client enforces hostname verification.
- `make test-mcp` creates `.venv-mcp` and installs the pinned MCP runtime lock
  plus pytest; the container image installs only `mcp/requirements.lock`.
