// Package server implements the HTTP surface and auth boundary for
// firewalld-dbus-rest.
package server

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"runtime/debug"
	"strings"
	"time"

	"homelabb.cc/firewalld-rest/internal/firewalld"
)

var (
	zonePattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	requestIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
)

// Config configures the REST server.
type Config struct {
	// AllowedZones is the allowlist of firewalld zones the API may touch.
	AllowedZones []string
	// ProtectedPorts holds "port/proto" entries that DELETE refuses unless
	// the caller passes ?override=true.
	ProtectedPorts []string
	DefaultTimeout int
	MaxTimeout     int
	// AllowedClients is the required allowlist of mTLS client identities.
	// An identity matches the client certificate CommonName, a DNS SAN, or a
	// URI SAN exactly.
	AllowedClients []string
	DbusTimeout    time.Duration
	Logger         *slog.Logger
}

// Server is the mTLS-authenticated HTTP API.
type Server struct {
	cfg            Config
	zones          map[string]struct{}
	protected      map[string]struct{}
	allowedClients map[string]struct{}
	fw             firewalld.Firewall
	log            *slog.Logger
	handler        http.Handler
}

type ctxKey int

const stateCtxKey ctxKey = iota

type auditState struct {
	requestID string
	outcome   string

	clientIdentity string
	clientCertCN   string

	zone        string
	port        int
	hasPort     bool
	protocol    string
	timeout     int
	hasTimeout  bool
	operation   string
	override    bool
	hasOverride bool
}

func stateFrom(ctx context.Context) *auditState {
	st, _ := ctx.Value(stateCtxKey).(*auditState)
	return st
}

// New validates cfg and builds the HTTP handler.
func New(cfg Config, fw firewalld.Firewall) (*Server, error) {
	if fw == nil {
		return nil, errors.New("firewalld client is required")
	}
	if len(cfg.AllowedZones) == 0 {
		return nil, errors.New("at least one allowed zone is required")
	}
	if len(cfg.AllowedClients) == 0 {
		return nil, errors.New("at least one allowed mTLS client identity is required")
	}
	if cfg.MaxTimeout <= 0 {
		cfg.MaxTimeout = 86400
	}
	if cfg.DefaultTimeout < 0 {
		return nil, errors.New("default timeout must be >= 0")
	}
	if cfg.DefaultTimeout > cfg.MaxTimeout {
		return nil, fmt.Errorf("default timeout %d exceeds max timeout %d", cfg.DefaultTimeout, cfg.MaxTimeout)
	}
	if cfg.DbusTimeout <= 0 {
		cfg.DbusTimeout = 5 * time.Second
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	s := &Server{
		cfg:            cfg,
		zones:          make(map[string]struct{}, len(cfg.AllowedZones)),
		protected:      make(map[string]struct{}, len(cfg.ProtectedPorts)),
		allowedClients: make(map[string]struct{}, len(cfg.AllowedClients)),
		fw:             fw,
		log:            cfg.Logger,
	}

	for _, zone := range cfg.AllowedZones {
		if !zonePattern.MatchString(zone) {
			return nil, fmt.Errorf("invalid allowed zone %q", zone)
		}
		s.zones[zone] = struct{}{}
	}
	for _, entry := range cfg.ProtectedPorts {
		p, proto, err := parseProtectedPort(entry)
		if err != nil {
			return nil, err
		}
		s.protected[protectedKey(p, proto)] = struct{}{}
	}
	for _, identity := range cfg.AllowedClients {
		identity = strings.TrimSpace(identity)
		if identity == "" {
			return nil, errors.New("allowed mTLS client identity must not be empty")
		}
		s.allowedClients[identity] = struct{}{}
	}

	s.handler = s.buildHandler()
	return s, nil
}

// Handler returns the root HTTP handler.
func (s *Server) Handler() http.Handler { return s.handler }

func (s *Server) buildHandler() http.Handler {
	root := http.NewServeMux()
	root.HandleFunc("GET /v1/health", s.handleHealth)
	root.Handle("/v1/", s.requireClientCert(s.apiRoutes()))
	return s.instrument(root)
}

func (s *Server) apiRoutes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/zones/{zone}/ports", s.handleListPorts)
	mux.HandleFunc("POST /v1/zones/{zone}/ports", s.handleAddPort)
	mux.HandleFunc("DELETE /v1/zones/{zone}/ports/{port}/{proto}", s.handleRemovePort)
	mux.HandleFunc("POST /v1/zones/{zone}/commit", s.handleCommit)
	return mux
}

// requireClientCert enforces a verified mTLS client certificate whose
// CommonName, DNS SAN, or URI SAN exactly matches AllowedClients. The TLS
// listener uses VerifyClientCertIfGiven so /v1/health remains usable without
// a client cert; every protected endpoint goes through this middleware.
func (s *Server) requireClientCert(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var leaf *x509.Certificate
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			leaf = r.TLS.PeerCertificates[0]
		}
		if leaf == nil {
			w.Header().Set("WWW-Authenticate", `Mutual realm="firewalld-dbus-rest"`)
			writeError(w, r, http.StatusUnauthorized, "unauthorized", "client certificate required")
			return
		}

		st := stateFrom(r.Context())
		if st != nil {
			st.clientCertCN = leaf.Subject.CommonName
		}
		identity, ok := s.matchClientIdentity(leaf)
		if !ok {
			writeError(w, r, http.StatusForbidden, "client_certificate_not_allowed",
				"client certificate identity is not allowed")
			return
		}
		if st != nil {
			st.clientIdentity = identity
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) matchClientIdentity(leaf *x509.Certificate) (string, bool) {
	candidates := make([]string, 0, 2+len(leaf.DNSNames)+len(leaf.URIs))
	candidates = append(candidates, leaf.Subject.CommonName)
	candidates = append(candidates, leaf.DNSNames...)
	for _, uri := range leaf.URIs {
		if uri != nil {
			candidates = append(candidates, uri.String())
		}
	}
	for _, candidate := range candidates {
		if candidate == "" {
			continue
		}
		if _, ok := s.allowedClients[candidate]; ok {
			return candidate, true
		}
	}
	return "", false
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// instrument adds request IDs, common security headers, access logging and
// panic recovery. Request headers and request bodies are never logged.
func (s *Server) instrument(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestID := sanitizeRequestID(r.Header.Get("X-Request-ID"))
		st := &auditState{requestID: requestID}

		ctx := context.WithValue(r.Context(), stateCtxKey, st)
		r = r.WithContext(ctx)

		rw := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		rw.Header().Set("X-Request-ID", requestID)
		rw.Header().Set("Cache-Control", "no-store")
		rw.Header().Set("X-Content-Type-Options", "nosniff")

		start := time.Now()
		defer func() {
			if rec := recover(); rec != nil {
				s.log.Error("panic while handling request",
					"request_id", requestID,
					"panic", fmt.Sprint(rec),
					"stack", string(debug.Stack()),
				)
				if !rw.wroteHeader {
					writeError(rw, r, http.StatusInternalServerError, "internal_error", "internal server error")
				}
			}

			outcome := st.outcome
			if outcome == "" {
				if rw.status >= 400 {
					outcome = "error"
				} else {
					outcome = "ok"
				}
			}

			attrs := []any{
				"request_id", requestID,
				"remote_addr", clientIP(r.RemoteAddr),
				"method", r.Method,
				"path", r.URL.Path,
				"status", rw.status,
				"outcome", outcome,
				"duration_ms", time.Since(start).Milliseconds(),
			}
			if st.clientIdentity != "" {
				attrs = append(attrs, "client_identity", st.clientIdentity)
			}
			if st.clientCertCN != "" {
				attrs = append(attrs, "client_cert_cn", st.clientCertCN)
			}
			if st.zone != "" {
				attrs = append(attrs, "zone", st.zone)
			}
			if st.hasPort {
				attrs = append(attrs, "port", st.port)
			}
			if st.protocol != "" {
				attrs = append(attrs, "protocol", st.protocol)
			}
			if st.hasTimeout {
				attrs = append(attrs, "timeout", st.timeout)
			}
			if st.operation != "" {
				attrs = append(attrs, "operation", st.operation)
			}
			if st.hasOverride {
				attrs = append(attrs, "override", st.override)
			}
			s.log.Info("request", attrs...)
		}()

		next.ServeHTTP(rw, r)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (r *statusRecorder) WriteHeader(status int) {
	if r.wroteHeader {
		return
	}
	r.status = status
	r.wroteHeader = true
	r.ResponseWriter.WriteHeader(status)
}

func (r *statusRecorder) Write(p []byte) (int, error) {
	if !r.wroteHeader {
		r.WriteHeader(http.StatusOK)
	}
	return r.ResponseWriter.Write(p)
}

func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func sanitizeRequestID(incoming string) string {
	incoming = strings.TrimSpace(incoming)
	if requestIDPattern.MatchString(incoming) {
		return incoming
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("req-%d", time.Now().UnixNano())
	}
	return "req-" + hex.EncodeToString(b[:])
}

func clientIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err == nil {
		return host
	}
	return remoteAddr
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(body)
}

type apiError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type errorEnvelope struct {
	Error     apiError `json:"error"`
	RequestID string   `json:"request_id,omitempty"`
}

func writeError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	requestID := ""
	if st := stateFrom(r.Context()); st != nil {
		st.outcome = code
		requestID = st.requestID
	}
	writeJSON(w, status, errorEnvelope{
		Error:     apiError{Code: code, Message: message},
		RequestID: requestID,
	})
}

func (s *Server) dbusContext(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(r.Context(), s.cfg.DbusTimeout)
}
