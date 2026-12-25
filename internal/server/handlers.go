package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"

	"homelabb.cc/firewalld-rest/internal/firewalld"
)

const maxRequestBodyBytes = 8 << 10

type addPortRequest struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	Timeout  *int   `json:"timeout,omitempty"`
}

type removePortResponse struct {
	Zone     string `json:"zone"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	OK       bool   `json:"ok"`
}

type addPortResponse struct {
	Zone     string `json:"zone"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	Timeout  int    `json:"timeout"`
	OK       bool   `json:"ok"`
}

type listPortsResponse struct {
	Zone  string           `json:"zone"`
	Ports []firewalld.Port `json:"ports"`
}

type commitRequest struct {
	Operation string `json:"operation,omitempty"`
}

type commitResponse struct {
	Zone      string `json:"zone"`
	Operation string `json:"operation"`
	OK        bool   `json:"ok"`
}

func (s *Server) handleListPorts(w http.ResponseWriter, r *http.Request) {
	zone, ok := s.validateZone(w, r)
	if !ok {
		return
	}

	ctx, cancel := s.dbusContext(r)
	defer cancel()
	ports, err := s.fw.GetPorts(ctx, zone)
	if err != nil {
		s.writeFirewallError(w, r, err)
		return
	}
	if ports == nil {
		ports = []firewalld.Port{}
	}
	firewalld.SortPorts(ports)
	writeJSON(w, http.StatusOK, listPortsResponse{Zone: zone, Ports: ports})
}

func (s *Server) handleAddPort(w http.ResponseWriter, r *http.Request) {
	st := stateFrom(r.Context())
	zone, ok := s.validateZone(w, r)
	if !ok {
		return
	}

	var req addPortRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	st.port = req.Port
	st.hasPort = true
	st.protocol = req.Protocol

	if req.Port < 1 || req.Port > 65535 {
		writeError(w, r, http.StatusBadRequest, "invalid_port", "port must be an integer between 1 and 65535")
		return
	}
	if err := validateProtocol(req.Protocol); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_protocol", err.Error())
		return
	}

	timeout := s.cfg.DefaultTimeout
	if req.Timeout != nil {
		timeout = *req.Timeout
	}
	st.timeout = timeout
	st.hasTimeout = true
	if timeout < 0 || timeout > s.cfg.MaxTimeout {
		writeError(w, r, http.StatusBadRequest, "invalid_timeout",
			fmt.Sprintf("timeout must be between 0 and %d seconds", s.cfg.MaxTimeout))
		return
	}

	ctx, cancel := s.dbusContext(r)
	defer cancel()
	if err := s.fw.AddPort(ctx, zone, req.Port, req.Protocol, timeout); err != nil {
		s.writeFirewallError(w, r, err)
		return
	}

	writeJSON(w, http.StatusOK, addPortResponse{
		Zone:     zone,
		Port:     req.Port,
		Protocol: req.Protocol,
		Timeout:  timeout,
		OK:       true,
	})
}

func (s *Server) handleRemovePort(w http.ResponseWriter, r *http.Request) {
	st := stateFrom(r.Context())
	zone, ok := s.validateZone(w, r)
	if !ok {
		return
	}

	proto := r.PathValue("proto")
	st.protocol = proto
	if err := validateProtocol(proto); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_protocol", err.Error())
		return
	}

	port, err := parsePortString(r.PathValue("port"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_port", err.Error())
		return
	}
	st.port = port
	st.hasPort = true

	override, err := parseOverride(r.URL.Query().Get("override"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_override", err.Error())
		return
	}
	st.override = override
	st.hasOverride = true

	if _, protected := s.protected[protectedKey(port, proto)]; protected && !override {
		writeError(w, r, http.StatusForbidden, "protected_port",
			fmt.Sprintf("port %d/%s is protected; pass override=true to remove it explicitly", port, proto))
		return
	}

	ctx, cancel := s.dbusContext(r)
	defer cancel()
	if err := s.fw.RemovePort(ctx, zone, port, proto); err != nil {
		s.writeFirewallError(w, r, err)
		return
	}

	writeJSON(w, http.StatusOK, removePortResponse{
		Zone:     zone,
		Port:     port,
		Protocol: proto,
		OK:       true,
	})
}

func (s *Server) handleCommit(w http.ResponseWriter, r *http.Request) {
	st := stateFrom(r.Context())
	zone, ok := s.validateZone(w, r)
	if !ok {
		return
	}

	req := commitRequest{Operation: "runtimeToPermanent"}
	if r.Body != nil && r.ContentLength != 0 {
		if err := decodeJSONBodyOptional(w, r, &req); err != nil {
			writeError(w, r, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
	}
	if req.Operation == "" {
		req.Operation = "runtimeToPermanent"
	}
	st.operation = req.Operation

	ctx, cancel := s.dbusContext(r)
	defer cancel()

	switch req.Operation {
	case "runtimeToPermanent":
		if err := s.fw.RuntimeToPermanent(ctx); err != nil {
			s.writeFirewallError(w, r, err)
			return
		}
	case "reload":
		if err := s.fw.Reload(ctx); err != nil {
			s.writeFirewallError(w, r, err)
			return
		}
	default:
		writeError(w, r, http.StatusBadRequest, "invalid_operation",
			`operation must be "runtimeToPermanent" or "reload"`)
		return
	}

	writeJSON(w, http.StatusOK, commitResponse{Zone: zone, Operation: req.Operation, OK: true})
}

func (s *Server) validateZone(w http.ResponseWriter, r *http.Request) (string, bool) {
	zone := r.PathValue("zone")
	st := stateFrom(r.Context())
	if !zonePattern.MatchString(zone) {
		writeError(w, r, http.StatusBadRequest, "invalid_zone", "zone name is malformed")
		return "", false
	}
	st.zone = zone
	if _, allowed := s.zones[zone]; !allowed {
		writeError(w, r, http.StatusBadRequest, "invalid_zone", "zone is not in the server allowlist")
		return "", false
	}
	return zone, true
}

func (s *Server) writeFirewallError(w http.ResponseWriter, r *http.Request, err error) {
	requestID := ""
	if st := stateFrom(r.Context()); st != nil {
		requestID = st.requestID
	}

	var ferr *firewalld.Error
	if !errors.As(err, &ferr) {
		s.log.Warn("firewalld call failed", "request_id", requestID, "error", err)
		writeError(w, r, http.StatusBadGateway, "firewalld_error", "firewalld request failed")
		return
	}

	s.log.Warn("firewalld call failed",
		"request_id", requestID,
		"kind", string(ferr.Kind),
		"detail", ferr.Message,
		"error", ferr.Err,
	)

	switch ferr.Kind {
	case firewalld.KindDenied:
		writeError(w, r, http.StatusForbidden, "polkit_denied", "firewalld denied the request via Polkit")
	case firewalld.KindInvalid:
		writeError(w, r, http.StatusBadRequest, "firewalld_rejected", ferr.Message)
	case firewalld.KindAlreadyEnabled:
		writeError(w, r, http.StatusConflict, "already_enabled", ferr.Message)
	case firewalld.KindNotEnabled:
		writeError(w, r, http.StatusNotFound, "not_enabled", ferr.Message)
	case firewalld.KindUnavailable:
		writeError(w, r, http.StatusServiceUnavailable, "firewalld_unavailable", "firewalld is not available")
	default:
		writeError(w, r, http.StatusBadGateway, "firewalld_error", ferr.Message)
	}
}

func validateProtocol(proto string) error {
	if proto != "tcp" && proto != "udp" {
		return errors.New(`protocol must be "tcp" or "udp"`)
	}
	return nil
}

func parsePortString(raw string) (int, error) {
	if raw == "" || len(raw) > 5 || raw[0] == '0' {
		return 0, errors.New("port must be an integer between 1 and 65535 without leading zeros")
	}
	for _, c := range raw {
		if c < '0' || c > '9' {
			return 0, errors.New("port must be an integer between 1 and 65535")
		}
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > 65535 {
		return 0, errors.New("port must be an integer between 1 and 65535")
	}
	return n, nil
}

func parseProtectedPort(entry string) (int, string, error) {
	for i := 0; i < len(entry); i++ {
		if entry[i] == '/' {
			port, err := parsePortString(entry[:i])
			if err != nil {
				return 0, "", fmt.Errorf("invalid protected port %q: %w", entry, err)
			}
			proto := entry[i+1:]
			if err := validateProtocol(proto); err != nil {
				return 0, "", fmt.Errorf("invalid protected port %q: %w", entry, err)
			}
			return port, proto, nil
		}
	}
	return 0, "", fmt.Errorf("invalid protected port %q: expected port/protocol", entry)
}

func protectedKey(port int, proto string) string {
	return strconv.Itoa(port) + "/" + proto
}

func parseOverride(raw string) (bool, error) {
	switch raw {
	case "", "false", "0":
		return false, nil
	case "true", "1":
		return true, nil
	default:
		return false, errors.New("override must be true or false")
	}
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	if err := checkJSONContentType(r); err != nil {
		return err
	}
	return decodeStrictJSON(w, r, dst, false)
}

func decodeJSONBodyOptional(w http.ResponseWriter, r *http.Request, dst any) error {
	if err := checkJSONContentType(r); err != nil {
		return err
	}
	return decodeStrictJSON(w, r, dst, true)
}

func checkJSONContentType(r *http.Request) error {
	ct := r.Header.Get("Content-Type")
	if ct == "" {
		return nil
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil || mt != "application/json" {
		return errors.New("Content-Type must be application/json")
	}
	return nil
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, dst any, allowEmpty bool) error {
	body := http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()

	if err := dec.Decode(dst); err != nil {
		if allowEmpty && errors.Is(err, io.EOF) {
			return nil
		}
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("request body must contain a single JSON object")
	}
	return nil
}
