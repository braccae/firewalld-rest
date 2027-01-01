package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"homelabb.cc/firewalld-rest/internal/firewalld"
)

const testClientIdentity = "network-tools-mcp.mesh.homelabb.cc"

type fakeFirewall struct {
	mu sync.Mutex

	ports []firewalld.Port

	getPortsErr error
	addErr      error
	removeErr   error
	commitErr   error
	reloadErr   error

	calls []string

	lastAddZone  string
	lastAddPort  int
	lastAddProto string
	lastAddTO    int

	lastRemoveZone  string
	lastRemovePort  int
	lastRemoveProto string
}

func (f *fakeFirewall) record(call string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
}

func (f *fakeFirewall) callList() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func (f *fakeFirewall) GetPorts(ctx context.Context, zone string) ([]firewalld.Port, error) {
	f.record("getPorts:" + zone)
	if f.getPortsErr != nil {
		return nil, f.getPortsErr
	}
	return append([]firewalld.Port(nil), f.ports...), nil
}

func (f *fakeFirewall) AddPort(ctx context.Context, zone string, port int, protocol string, timeout int) error {
	f.record("addPort:" + zone)
	f.mu.Lock()
	f.lastAddZone, f.lastAddPort, f.lastAddProto, f.lastAddTO = zone, port, protocol, timeout
	f.mu.Unlock()
	return f.addErr
}

func (f *fakeFirewall) RemovePort(ctx context.Context, zone string, port int, protocol string) error {
	f.record("removePort:" + zone)
	f.mu.Lock()
	f.lastRemoveZone, f.lastRemovePort, f.lastRemoveProto = zone, port, protocol
	f.mu.Unlock()
	return f.removeErr
}

func (f *fakeFirewall) RuntimeToPermanent(ctx context.Context) error {
	f.record("runtimeToPermanent")
	return f.commitErr
}

func (f *fakeFirewall) Reload(ctx context.Context) error {
	f.record("reload")
	return f.reloadErr
}

type testEnv struct {
	srv    *Server
	fw     *fakeFirewall
	logBuf *bytes.Buffer
}

func newTestEnv(t *testing.T, configure func(*Config)) *testEnv {
	t.Helper()
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	cfg := Config{
		AllowedZones:   []string{"public", "internal", "dmz", "trusted"},
		ProtectedPorts: []string{"22/tcp", "8443/tcp"},
		DefaultTimeout: 300,
		MaxTimeout:     86400,
		AllowedClients: []string{testClientIdentity},
		DbusTimeout:    2 * time.Second,
		Logger:         logger,
	}
	if configure != nil {
		configure(&cfg)
	}
	fw := &fakeFirewall{}
	srv, err := New(cfg, fw)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return &testEnv{srv: srv, fw: fw, logBuf: &buf}
}

func testCert(cn string, dnsNames []string, uris ...*url.URL) *x509.Certificate {
	return &x509.Certificate{
		Subject:  pkix.Name{CommonName: cn},
		DNSNames: dnsNames,
		URIs:     uris,
	}
}

func validClientCert() *x509.Certificate {
	return testCert(testClientIdentity, []string{testClientIdentity})
}

func (e *testEnv) do(method, target, body string, headers map[string]string) *httptest.ResponseRecorder {
	return e.doWithCert(method, target, body, headers, validClientCert())
}

func (e *testEnv) doNoCert(method, target, body string, headers map[string]string) *httptest.ResponseRecorder {
	return e.doWithCert(method, target, body, headers, nil)
}

func (e *testEnv) doWithCert(method, target, body string, headers map[string]string, cert *x509.Certificate) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.RemoteAddr = "10.64.9.9:42424"
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if cert != nil {
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	} else {
		req.TLS = &tls.ConnectionState{}
	}
	rec := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, req)
	return rec
}

func authHeaders() map[string]string {
	return map[string]string{}
}

func jsonHeaders() map[string]string {
	return map[string]string{"Content-Type": "application/json"}
}

func decodeBody(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response %q: %v", rec.Body.String(), err)
	}
	return out
}

func errorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	body := decodeBody(t, rec)
	errObj, ok := body["error"].(map[string]any)
	if !ok {
		t.Fatalf("expected error object, got %s", rec.Body.String())
	}
	code, _ := errObj["code"].(string)
	return code
}

func TestHealthNeedsNoAuthAndTouchesNoFirewall(t *testing.T) {
	env := newTestEnv(t, nil)
	rec := env.do(http.MethodGet, "/v1/health", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := decodeBody(t, rec)
	if body["status"] != "ok" {
		t.Fatalf("body = %v", body)
	}
	if got := env.fw.callList(); len(got) != 0 {
		t.Fatalf("firewall calls = %v, want none", got)
	}
	if rec.Header().Get("X-Request-ID") == "" {
		t.Fatal("missing X-Request-ID header")
	}
}

func TestMTLSMissingCertificateReturns401BeforeDbus(t *testing.T) {
	env := newTestEnv(t, nil)

	rec := env.doNoCert(http.MethodGet, "/v1/zones/public/ports", "", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	if got := rec.Header().Get("WWW-Authenticate"); !strings.Contains(got, "Mutual") {
		t.Fatalf("WWW-Authenticate = %q", got)
	}
	if code := errorCode(t, rec); code != "unauthorized" {
		t.Fatalf("code = %q", code)
	}

	// A request with no TLS state at all must be rejected the same way.
	req := httptest.NewRequest(http.MethodGet, "/v1/zones/public/ports", nil)
	req.RemoteAddr = "10.64.9.9:42424"
	raw := httptest.NewRecorder()
	env.srv.Handler().ServeHTTP(raw, req)
	if raw.Code != http.StatusUnauthorized {
		t.Fatalf("nil TLS status = %d, want 401", raw.Code)
	}

	if got := env.fw.callList(); len(got) != 0 {
		t.Fatalf("firewall calls = %v, want none", got)
	}
}

func TestMTLSClientIdentityMatching(t *testing.T) {
	uri, err := url.Parse("spiffe://homelabb.cc/firewalld-rest/client")
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name       string
		cert       *x509.Certificate
		wantStatus int
		wantCode   string
	}{
		{
			name:       "common name match",
			cert:       testCert(testClientIdentity, nil),
			wantStatus: http.StatusOK,
		},
		{
			name:       "DNS SAN match",
			cert:       testCert("other-cn", []string{testClientIdentity}),
			wantStatus: http.StatusOK,
		},
		{
			name:       "URI SAN match",
			cert:       testCert("other-cn", []string{"other.example"}, uri),
			wantStatus: http.StatusOK,
		},
		{
			name:       "not allowed",
			cert:       testCert("other-cn", []string{"other.example"}),
			wantStatus: http.StatusForbidden,
			wantCode:   "client_certificate_not_allowed",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t, func(c *Config) {
				c.AllowedClients = []string{testClientIdentity, uri.String()}
			})
			rec := env.doWithCert(http.MethodGet, "/v1/zones/public/ports", "", nil, tc.cert)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d body=%s", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if tc.wantCode != "" {
				if code := errorCode(t, rec); code != tc.wantCode {
					t.Fatalf("code = %q, want %q", code, tc.wantCode)
				}
				if got := env.fw.callList(); len(got) != 0 {
					t.Fatalf("denied request touched firewall: %v", got)
				}
			}
		})
	}
}

func TestInvalidConfigRejected(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))
	fw := &fakeFirewall{}

	bad := []Config{
		{AllowedZones: []string{"public;bad"}, AllowedClients: []string{testClientIdentity}, MaxTimeout: 60, Logger: logger},
		{AllowedZones: nil, AllowedClients: []string{testClientIdentity}, MaxTimeout: 60, Logger: logger},
		{AllowedZones: []string{"public"}, AllowedClients: nil, MaxTimeout: 60, Logger: logger},
		{AllowedZones: []string{"public"}, AllowedClients: []string{"   "}, MaxTimeout: 60, Logger: logger},
		{AllowedZones: []string{"public"}, AllowedClients: []string{testClientIdentity}, ProtectedPorts: []string{"22"}, MaxTimeout: 60, Logger: logger},
		{AllowedZones: []string{"public"}, AllowedClients: []string{testClientIdentity}, ProtectedPorts: []string{"0/tcp"}, MaxTimeout: 60, Logger: logger},
		{AllowedZones: []string{"public"}, AllowedClients: []string{testClientIdentity}, ProtectedPorts: []string{"22/icmp"}, MaxTimeout: 60, Logger: logger},
		{AllowedZones: []string{"public"}, AllowedClients: []string{testClientIdentity}, DefaultTimeout: 120, MaxTimeout: 60, Logger: logger},
	}
	for i, cfg := range bad {
		if _, err := New(cfg, fw); err == nil {
			t.Fatalf("case %d: expected error", i)
		}
	}
	if _, err := New(Config{AllowedZones: []string{"public"}, AllowedClients: []string{testClientIdentity}}, nil); err == nil {
		t.Fatal("expected error for nil firewall")
	}
}

func TestListPortsReturnsSortedPorts(t *testing.T) {
	env := newTestEnv(t, nil)
	env.fw.ports = []firewalld.Port{
		{Port: 8080, Protocol: "tcp"},
		{Port: 443, Protocol: "udp"},
		{Port: 443, Protocol: "tcp"},
	}
	rec := env.do(http.MethodGet, "/v1/zones/public/ports", "", authHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	var resp listPortsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	want := []firewalld.Port{{Port: 443, Protocol: "tcp"}, {Port: 443, Protocol: "udp"}, {Port: 8080, Protocol: "tcp"}}
	if len(resp.Ports) != len(want) {
		t.Fatalf("ports = %v, want %v", resp.Ports, want)
	}
	for i := range want {
		if resp.Ports[i] != want[i] {
			t.Fatalf("ports = %v, want %v", resp.Ports, want)
		}
	}
}

func TestListPortsIncludesRangeAndOmitsEmptyPortEnd(t *testing.T) {
	env := newTestEnv(t, nil)
	env.fw.ports = []firewalld.Port{
		{Port: 5173, Protocol: "tcp"},
		{Port: 50100, PortEnd: 50200, Protocol: "tcp"},
	}
	rec := env.do(http.MethodGet, "/v1/zones/public/ports", "", authHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, `{"port":5173,"protocol":"tcp"}`) {
		t.Fatalf("single port missing or unexpected port_end: %s", body)
	}
	if !strings.Contains(body, `{"port":50100,"port_end":50200,"protocol":"tcp"}`) {
		t.Fatalf("range port missing port_end: %s", body)
	}
}

func TestListPortsEmptyIsArrayNotNull(t *testing.T) {
	env := newTestEnv(t, nil)
	env.fw.ports = nil
	rec := env.do(http.MethodGet, "/v1/zones/public/ports", "", authHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"ports":[]`) {
		t.Fatalf("body = %s, want empty array", rec.Body.String())
	}
}

func TestValidationErrors(t *testing.T) {
	env := newTestEnv(t, nil)

	cases := []struct {
		name   string
		method string
		target string
		body   string
		ct     bool
		want   string
	}{
		{"zone not allowed", "GET", "/v1/zones/evil/ports", "", false, "invalid_zone"},
		{"zone injection", "GET", "/v1/zones/public;id/ports", "", false, "invalid_zone"},
		{"port zero", "POST", "/v1/zones/public/ports", `{"port":0,"protocol":"tcp"}`, true, "invalid_port"},
		{"port high", "POST", "/v1/zones/public/ports", `{"port":70000,"protocol":"tcp"}`, true, "invalid_port"},
		{"port string", "POST", "/v1/zones/public/ports", `{"port":"443","protocol":"tcp"}`, true, "invalid_request"},
		{"protocol icmp", "POST", "/v1/zones/public/ports", `{"port":443,"protocol":"icmp"}`, true, "invalid_protocol"},
		{"timeout negative", "POST", "/v1/zones/public/ports", `{"port":443,"protocol":"tcp","timeout":-1}`, true, "invalid_timeout"},
		{"timeout too big", "POST", "/v1/zones/public/ports", `{"port":443,"protocol":"tcp","timeout":999999}`, true, "invalid_timeout"},
		{"unknown field", "POST", "/v1/zones/public/ports", `{"port":443,"protocol":"tcp","nope":1}`, true, "invalid_request"},
		{"bad content type", "POST", "/v1/zones/public/ports", `{"port":443,"protocol":"tcp"}`, false, "invalid_request"},
		{"delete leading zero", "DELETE", "/v1/zones/public/ports/0443/tcp", "", false, "invalid_port"},
		{"delete high port", "DELETE", "/v1/zones/public/ports/70000/tcp", "", false, "invalid_port"},
		{"delete injection port", "DELETE", "/v1/zones/public/ports/;id/tcp", "", false, "invalid_port"},
		{"delete bad proto", "DELETE", "/v1/zones/public/ports/443/icmp", "", false, "invalid_protocol"},
		{"delete bad override", "DELETE", "/v1/zones/public/ports/8080/tcp?override=yes", "", false, "invalid_override"},
		{"commit bad op", "POST", "/v1/zones/public/commit", `{"operation":"resetToDefaults"}`, true, "invalid_operation"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			headers := authHeaders()
			if tc.name == "bad content type" {
				headers["Content-Type"] = "text/plain"
			} else if tc.method == "POST" && tc.ct {
				headers = jsonHeaders()
			}
			rec := env.do(tc.method, tc.target, tc.body, headers)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
			}
			if code := errorCode(t, rec); code != tc.want {
				t.Fatalf("code = %q, want %q (body=%s)", code, tc.want, rec.Body.String())
			}
		})
	}
	if got := env.fw.callList(); len(got) != 0 {
		t.Fatalf("firewall calls = %v, want none", got)
	}
}

func TestAddPortDefaultsAndExplicitTimeout(t *testing.T) {
	env := newTestEnv(t, nil)

	cases := []struct {
		name        string
		body        string
		wantPort    int
		wantProto   string
		wantTimeout int
	}{
		{"default", `{"port":443,"protocol":"tcp"}`, 443, "tcp", 300},
		{"explicit", `{"port":8443,"protocol":"tcp","timeout":60}`, 8443, "tcp", 60},
		{"zero", `{"port":53,"protocol":"udp","timeout":0}`, 53, "udp", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := env.do(http.MethodPost, "/v1/zones/public/ports", tc.body, jsonHeaders())
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
			}
			if env.fw.lastAddZone != "public" || env.fw.lastAddPort != tc.wantPort || env.fw.lastAddProto != tc.wantProto {
				t.Fatalf("unexpected add args: zone=%q port=%d proto=%q", env.fw.lastAddZone, env.fw.lastAddPort, env.fw.lastAddProto)
			}
			if env.fw.lastAddTO != tc.wantTimeout {
				t.Fatalf("timeout = %d, want %d", env.fw.lastAddTO, tc.wantTimeout)
			}
			body := decodeBody(t, rec)
			if body["ok"] != true {
				t.Fatalf("body = %v", body)
			}
			if int(body["timeout"].(float64)) != tc.wantTimeout {
				t.Fatalf("response timeout = %v", body["timeout"])
			}
		})
	}
}

func TestRemovePortProtectionAndOverride(t *testing.T) {
	env := newTestEnv(t, nil)

	rec := env.do(http.MethodDelete, "/v1/zones/public/ports/22/tcp", "", authHeaders())
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	if code := errorCode(t, rec); code != "protected_port" {
		t.Fatalf("code = %q", code)
	}
	if got := env.fw.callList(); len(got) != 0 {
		t.Fatalf("protected delete touched firewall: %v", got)
	}

	rec = env.do(http.MethodDelete, "/v1/zones/public/ports/22/tcp?override=true", "", authHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("override status = %d body=%s", rec.Code, rec.Body.String())
	}
	if env.fw.lastRemovePort != 22 || env.fw.lastRemoveProto != "tcp" {
		t.Fatalf("unexpected remove args: %d/%s", env.fw.lastRemovePort, env.fw.lastRemoveProto)
	}

	rec = env.do(http.MethodDelete, "/v1/zones/dmz/ports/8443/tcp?override=1", "", authHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("override=1 status = %d", rec.Code)
	}

	rec = env.do(http.MethodDelete, "/v1/zones/internal/ports/8080/tcp", "", authHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("normal delete status = %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestEmptyProtectedPortsAllowsDelete(t *testing.T) {
	env := newTestEnv(t, func(c *Config) { c.ProtectedPorts = nil })
	rec := env.do(http.MethodDelete, "/v1/zones/public/ports/22/tcp", "", authHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestCommitOperations(t *testing.T) {
	env := newTestEnv(t, nil)

	rec := env.do(http.MethodPost, "/v1/zones/public/commit", "", authHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("empty body status = %d body=%s", rec.Code, rec.Body.String())
	}
	if got := env.fw.callList(); len(got) != 1 || got[0] != "runtimeToPermanent" {
		t.Fatalf("calls = %v", got)
	}

	rec = env.do(http.MethodPost, "/v1/zones/public/commit", `{"operation":"reload"}`, jsonHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("reload status = %d body=%s", rec.Code, rec.Body.String())
	}
	if got := env.fw.callList(); len(got) != 2 || got[1] != "reload" {
		t.Fatalf("calls = %v", got)
	}

	rec = env.do(http.MethodPost, "/v1/zones/public/commit", `{}`, jsonHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("empty object status = %d", rec.Code)
	}
	if got := env.fw.callList(); len(got) != 3 || got[2] != "runtimeToPermanent" {
		t.Fatalf("calls = %v", got)
	}
}

func TestFirewallErrorMapping(t *testing.T) {
	cases := []struct {
		kind     firewalld.Kind
		wantCode int
		wantBody string
	}{
		{firewalld.KindDenied, http.StatusForbidden, "polkit_denied"},
		{firewalld.KindInvalid, http.StatusBadRequest, "firewalld_rejected"},
		{firewalld.KindAlreadyEnabled, http.StatusConflict, "already_enabled"},
		{firewalld.KindNotEnabled, http.StatusNotFound, "not_enabled"},
		{firewalld.KindUnavailable, http.StatusServiceUnavailable, "firewalld_unavailable"},
		{firewalld.KindBackend, http.StatusBadGateway, "firewalld_error"},
	}
	for _, tc := range cases {
		t.Run(string(tc.kind), func(t *testing.T) {
			env := newTestEnv(t, nil)
			env.fw.addErr = &firewalld.Error{Kind: tc.kind, Message: "backend failure", Err: errors.New("raw")}
			rec := env.do(http.MethodPost, "/v1/zones/public/ports", `{"port":443,"protocol":"tcp"}`, jsonHeaders())
			if rec.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d body=%s", rec.Code, tc.wantCode, rec.Body.String())
			}
			if code := errorCode(t, rec); code != tc.wantBody {
				t.Fatalf("code = %q, want %q", code, tc.wantBody)
			}
		})
	}

	env := newTestEnv(t, nil)
	env.fw.addErr = errors.New("plain unknown error")
	rec := env.do(http.MethodPost, "/v1/zones/public/ports", `{"port":443,"protocol":"tcp"}`, jsonHeaders())
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("plain error status = %d", rec.Code)
	}
}

func TestRequestIDAndAuditLogRecordsClientIdentity(t *testing.T) {
	env := newTestEnv(t, nil)
	headers := jsonHeaders()
	headers["X-Request-ID"] = "req-abc_123.4"
	rec := env.do(http.MethodPost, "/v1/zones/public/ports", `{"port":9443,"protocol":"tcp","timeout":45}`, headers)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("X-Request-ID"); got != "req-abc_123.4" {
		t.Fatalf("X-Request-ID = %q", got)
	}

	logs := env.logBuf.String()
	for _, want := range []string{
		`"request_id":"req-abc_123.4"`,
		`"remote_addr":"10.64.9.9"`,
		`"client_identity":"` + testClientIdentity + `"`,
		`"client_cert_cn":"` + testClientIdentity + `"`,
		`"zone":"public"`,
		`"port":9443`,
		`"protocol":"tcp"`,
		`"timeout":45`,
		`"outcome":"ok"`,
	} {
		if !strings.Contains(logs, want) {
			t.Fatalf("audit log missing %s:\n%s", want, logs)
		}
	}

	// Invalid incoming request IDs are replaced, not reflected.
	headers["X-Request-ID"] = "bad id with spaces"
	rec = env.do(http.MethodGet, "/v1/zones/public/ports", "", headers)
	got := rec.Header().Get("X-Request-ID")
	if got == "" || strings.Contains(got, " ") || got == "bad id with spaces" {
		t.Fatalf("generated X-Request-ID = %q", got)
	}

	// Missing client certificate: log the rejection without a client identity.
	env.logBuf.Reset()
	rec = env.doNoCert(http.MethodGet, "/v1/zones/public/ports", "", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d", rec.Code)
	}
	logs = env.logBuf.String()
	if !strings.Contains(logs, `"outcome":"unauthorized"`) {
		t.Fatalf("missing unauthorized audit log:\n%s", logs)
	}
	if strings.Contains(logs, `"client_identity"`) {
		t.Fatalf("missing-cert log unexpectedly has client_identity:\n%s", logs)
	}

	// Valid chain but disallowed identity: log the attempted CN only.
	env.logBuf.Reset()
	rec = env.doWithCert(http.MethodGet, "/v1/zones/public/ports", "", nil, testCert("bad-client", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("disallowed identity status = %d", rec.Code)
	}
	logs = env.logBuf.String()
	for _, want := range []string{
		`"outcome":"client_certificate_not_allowed"`,
		`"client_cert_cn":"bad-client"`,
	} {
		if !strings.Contains(logs, want) {
			t.Fatalf("rejection log missing %s:\n%s", want, logs)
		}
	}
	if strings.Contains(logs, `"client_identity"`) {
		t.Fatalf("rejected identity log unexpectedly has client_identity:\n%s", logs)
	}
}
