#!/usr/bin/env bash
# End-to-end mTLS smoke test against the real local firewalld over system D-Bus.
# Requires root (to talk to firewalld without a Polkit agent), curl, openssl,
# and firewall-cmd. Run from the repository root:
#   sudo ./scripts/smoke-test.sh
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
    echo "smoke-test.sh must run as root (real firewalld D-Bus access)" >&2
    exit 1
fi

for cmd in curl firewall-cmd openssl; do
    command -v "${cmd}" >/dev/null || { echo "${cmd} is required" >&2; exit 1; }
done

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
PORT=${SMOKE_PORT:-18080}
ZONE=${SMOKE_ZONE:-public}
BASE="https://127.0.0.1:${PORT}"
CLIENT_IDENTITY="network-tools-mcp.mesh.homelabb.cc"
TMPDIR=$(mktemp -d /tmp/fwrest-smoke.XXXXXX)
BIN="${TMPDIR}/firewalld-dbus-rest"
LOG="${TMPDIR}/daemon.log"
CA_CERT="${TMPDIR}/ca.crt"
CA_KEY="${TMPDIR}/ca.key"
SERVER_CERT="${TMPDIR}/server.crt"
SERVER_KEY="${TMPDIR}/server.key"
CLIENT_CERT="${TMPDIR}/client.crt"
CLIENT_KEY="${TMPDIR}/client.key"
WRONG_CERT="${TMPDIR}/wrong-client.crt"
WRONG_KEY="${TMPDIR}/wrong-client.key"

DAEMON_PID=""
TEST_PORT=""
TEST_RANGE="50100-50200"
ADDED_RANGE=0

cleanup() {
    if [[ -n "${TEST_PORT}" ]]; then
        firewall-cmd --zone="${ZONE}" --remove-port="${TEST_PORT}/tcp" >/dev/null 2>&1 || true
    fi
    if [[ "${ADDED_RANGE}" == "1" ]]; then
        firewall-cmd --zone="${ZONE}" --remove-port="${TEST_RANGE}/tcp" >/dev/null 2>&1 || true
    fi
    if [[ -n "${DAEMON_PID}" ]] && kill -0 "${DAEMON_PID}" 2>/dev/null; then
        kill "${DAEMON_PID}" 2>/dev/null || true
        wait "${DAEMON_PID}" 2>/dev/null || true
    fi
    rm -rf "${TMPDIR}"
}
trap cleanup EXIT

echo "[1/9] preparing daemon binary"
if [[ -x "${REPO_ROOT}/bin/firewalld-dbus-rest" ]]; then
    cp "${REPO_ROOT}/bin/firewalld-dbus-rest" "${BIN}"
else
    command -v go >/dev/null || { echo "go is required to build the daemon" >&2; exit 1; }
    (cd "${REPO_ROOT}" && go build -o "${BIN}" ./cmd/firewalld-dbus-rest)
fi

make_cert() {
    local name=$1 cn=$2 eku=$3 san=$4
    openssl req -newkey rsa:2048 -nodes -subj "/CN=${cn}" \
        -keyout "${TMPDIR}/${name}.key" -out "${TMPDIR}/${name}.csr" >/dev/null 2>&1
    cat >"${TMPDIR}/${name}.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=${eku}
subjectAltName=${san}
EOF
    openssl x509 -req -sha256 -days 1 -set_serial "$5" \
        -in "${TMPDIR}/${name}.csr" \
        -CA "${CA_CERT}" -CAkey "${CA_KEY}" \
        -extfile "${TMPDIR}/${name}.ext" \
        -out "${TMPDIR}/${name}.crt" >/dev/null 2>&1
}

echo "[2/9] generating throwaway OpenBao-style PKI material"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -subj "/CN=OpenBao Smoke Test CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -keyout "${CA_KEY}" -out "${CA_CERT}" >/dev/null 2>&1
make_cert server localhost serverAuth "DNS:localhost,IP:127.0.0.1" 1001
make_cert client "${CLIENT_IDENTITY}" clientAuth "DNS:${CLIENT_IDENTITY}" 1002
make_cert wrong-client other-client.mesh.homelabb.cc clientAuth "DNS:other-client.mesh.homelabb.cc" 1003

echo "[3/9] starting mTLS daemon on ${BASE} (zone ${ZONE})"
"${BIN}" \
    --host 127.0.0.1 \
    --port "${PORT}" \
    --tls-cert "${SERVER_CERT}" \
    --tls-key "${SERVER_KEY}" \
    --tls-client-ca "${CA_CERT}" \
    --mtls-allowed-clients "${CLIENT_IDENTITY}" \
    --allowed-zones "${ZONE},internal,dmz,trusted" \
    --protected-ports 22/tcp,8443/tcp \
    --default-timeout 5 \
    --log-level debug >"${LOG}" 2>&1 &
DAEMON_PID=$!

for _ in $(seq 1 50); do
    if curl -fsS --cacert "${CA_CERT}" "${BASE}/v1/health" >/dev/null 2>&1; then
        break
    fi
    if ! kill -0 "${DAEMON_PID}" 2>/dev/null; then
        echo "daemon exited early; log:" >&2
        cat "${LOG}" >&2
        exit 1
    fi
    sleep 0.1
done
curl -fsS --cacert "${CA_CERT}" "${BASE}/v1/health" >/dev/null

expect_status() {
    local want=$1
    shift
    local body_file
    body_file=$(mktemp "${TMPDIR}/body.XXXXXX")
    local got
    got=$(curl -sS --cacert "${CA_CERT}" -o "${body_file}" -w '%{http_code}' "$@")
    if [[ "${got}" != "${want}" ]]; then
        echo "expected HTTP ${want}, got ${got} for: $*" >&2
        cat "${body_file}" >&2
        exit 1
    fi
    cat "${body_file}"
}

echo "[4/9] health without client cert, and mTLS auth checks"
expect_status 200 "${BASE}/v1/health" >/dev/null
expect_status 401 "${BASE}/v1/zones/${ZONE}/ports" >/dev/null
expect_status 403 --cert "${WRONG_CERT}" --key "${WRONG_KEY}" \
    "${BASE}/v1/zones/${ZONE}/ports" >/dev/null

echo "[5/9] validation checks"
expect_status 400 --cert "${CLIENT_CERT}" --key "${CLIENT_KEY}" \
    "${BASE}/v1/zones/nope/ports" >/dev/null
expect_status 400 --cert "${CLIENT_CERT}" --key "${CLIENT_KEY}" -H 'Content-Type: application/json' \
    -d '{"port":0,"protocol":"tcp"}' "${BASE}/v1/zones/${ZONE}/ports" >/dev/null
expect_status 400 --cert "${CLIENT_CERT}" --key "${CLIENT_KEY}" -H 'Content-Type: application/json' \
    -d '{"port":443,"protocol":"icmp"}' "${BASE}/v1/zones/${ZONE}/ports" >/dev/null

echo "[6/9] list ports (including port range)"
if ! firewall-cmd --zone="${ZONE}" --query-port="${TEST_RANGE}/tcp" >/dev/null 2>&1; then
    firewall-cmd --zone="${ZONE}" --add-port="${TEST_RANGE}/tcp" >/dev/null
    ADDED_RANGE=1
fi
list_body=$(expect_status 200 --cert "${CLIENT_CERT}" --key "${CLIENT_KEY}" \
    "${BASE}/v1/zones/${ZONE}/ports")
if ! grep -q '"port_end":50200' <<<"${list_body}"; then
    echo "list ports did not include range ${TEST_RANGE}: ${list_body}" >&2
    exit 1
fi
if [[ "${ADDED_RANGE}" == "1" ]]; then
    firewall-cmd --zone="${ZONE}" --remove-port="${TEST_RANGE}/tcp" >/dev/null
    ADDED_RANGE=0
fi

for candidate in 45999 45998 45997 45996 45995; do
    if ! firewall-cmd --zone="${ZONE}" --query-port="${candidate}/tcp" >/dev/null 2>&1; then
        TEST_PORT="${candidate}"
        break
    fi
done
if [[ -z "${TEST_PORT}" ]]; then
    echo "could not find a free test port" >&2
    exit 1
fi

echo "[7/9] timed add + auto-revert (port/tcp ${TEST_PORT})"
expect_status 200 --cert "${CLIENT_CERT}" --key "${CLIENT_KEY}" -H 'Content-Type: application/json' \
    -d "{\"port\":${TEST_PORT},\"protocol\":\"tcp\",\"timeout\":2}" \
    "${BASE}/v1/zones/${ZONE}/ports" >/dev/null
firewall-cmd --zone="${ZONE}" --query-port="${TEST_PORT}/tcp" >/dev/null
sleep 3
if firewall-cmd --zone="${ZONE}" --query-port="${TEST_PORT}/tcp" >/dev/null 2>&1; then
    echo "timed port ${TEST_PORT}/tcp did not auto-revert" >&2
    exit 1
fi

echo "[8/9] manual add/remove and protected-port refusal"
expect_status 200 --cert "${CLIENT_CERT}" --key "${CLIENT_KEY}" -H 'Content-Type: application/json' \
    -d "{\"port\":${TEST_PORT},\"protocol\":\"tcp\",\"timeout\":0}" \
    "${BASE}/v1/zones/${ZONE}/ports" >/dev/null
firewall-cmd --zone="${ZONE}" --query-port="${TEST_PORT}/tcp" >/dev/null
expect_status 200 --cert "${CLIENT_CERT}" --key "${CLIENT_KEY}" -X DELETE \
    "${BASE}/v1/zones/${ZONE}/ports/${TEST_PORT}/tcp" >/dev/null
expect_status 404 --cert "${CLIENT_CERT}" --key "${CLIENT_KEY}" -X DELETE \
    "${BASE}/v1/zones/${ZONE}/ports/${TEST_PORT}/tcp" >/dev/null
expect_status 403 --cert "${CLIENT_CERT}" --key "${CLIENT_KEY}" -X DELETE \
    "${BASE}/v1/zones/${ZONE}/ports/22/tcp" >/dev/null
TEST_PORT=""

echo "[9/9] audit log checks"
if grep -q "PRIVATE KEY" "${LOG}"; then
    echo "private key material appeared in daemon logs" >&2
    exit 1
fi
grep -q '"outcome":"ok"' "${LOG}"
grep -q '"client_identity":"'"${CLIENT_IDENTITY}"'"' "${LOG}"
grep -q '"outcome":"client_certificate_not_allowed"' "${LOG}"
grep -q '"zone":"'"${ZONE}"'"' "${LOG}"

echo "PASS: mTLS smoke test succeeded"
