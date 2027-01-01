// Package firewalld contains the narrow D-Bus surface used by
// firewalld-dbus-rest. Only zone ports and the two explicit commit operations
// are exposed; nothing else on org.fedoraproject.FirewallD1 is reachable
// through this client.
package firewalld

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
)

const (
	// Destination is the well-known system bus name owned by firewalld.
	Destination = "org.fedoraproject.FirewallD1"
	// Interface is firewalld's main D-Bus interface.
	Interface = "org.fedoraproject.FirewallD1"
	// ZoneInterface is the runtime zone interface exposed on the main object.
	ZoneInterface = "org.fedoraproject.FirewallD1.zone"
	// ObjectPath is the main firewalld D-Bus object.
	ObjectPath = dbus.ObjectPath("/org/fedoraproject/FirewallD1")
)

// Port is a port rule enabled in a firewalld zone. Port is the start port and
// PortEnd, when nonzero, is the inclusive end port of a port range.
type Port struct {
	Port     int    `json:"port"`
	PortEnd  int    `json:"port_end,omitempty"`
	Protocol string `json:"protocol"`
}

// Firewall is the minimal set of operations the HTTP layer needs from
// firewalld. Keeping it this small also makes the HTTP layer easy to test
// without touching the real system bus.
type Firewall interface {
	GetPorts(ctx context.Context, zone string) ([]Port, error)
	AddPort(ctx context.Context, zone string, port int, protocol string, timeout int) error
	RemovePort(ctx context.Context, zone string, port int, protocol string) error
	RuntimeToPermanent(ctx context.Context) error
	Reload(ctx context.Context) error
}

// Kind classifies a firewalld/D-Bus failure for HTTP status mapping.
type Kind string

const (
	KindDenied         Kind = "denied"
	KindAlreadyEnabled Kind = "already_enabled"
	KindNotEnabled     Kind = "not_enabled"
	KindInvalid        Kind = "invalid"
	KindUnavailable    Kind = "unavailable"
	KindBackend        Kind = "backend"
)

// Error is a classified firewalld failure. Message is safe to show to an
// authenticated API caller; Err holds the underlying error for server logs.
type Error struct {
	Kind    Kind
	Message string
	Err     error
}

func (e *Error) Error() string {
	if e.Message != "" {
		return e.Message
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return string(e.Kind)
}

func (e *Error) Unwrap() error { return e.Err }

// Client talks to the real firewalld over the system D-Bus. A fresh private
// bus connection is opened for each call so that a dbus-broker restart does
// not permanently wedge the daemon.
type Client struct {
	CallTimeout time.Duration
	// connect is overridable in package tests.
	connect func() (*dbus.Conn, error)
}

// NewClient returns a Client with conservative call timeouts.
func NewClient() *Client {
	return &Client{
		CallTimeout: 5 * time.Second,
		connect: func() (*dbus.Conn, error) {
			return dbus.ConnectSystemBus()
		},
	}
}

func (c *Client) call(ctx context.Context, iface, method string, args ...any) ([]any, error) {
	if c.CallTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.CallTimeout)
		defer cancel()
	}

	connect := c.connect
	if connect == nil {
		connect = func() (*dbus.Conn, error) {
			return dbus.ConnectSystemBus()
		}
	}
	conn, err := connect()
	if err != nil {
		return nil, &Error{
			Kind:    KindUnavailable,
			Message: "could not connect to the system D-Bus",
			Err:     err,
		}
	}
	defer conn.Close()

	obj := conn.Object(Destination, ObjectPath)
	call := obj.CallWithContext(ctx, iface+"."+method, 0, args...)
	if call.Err != nil {
		return nil, classify(call.Err)
	}
	var out []any
	if len(call.Body) > 0 {
		out = call.Body
	}
	return out, nil
}

// GetPorts returns the runtime ports configured in zone, sorted
// deterministically by port then protocol.
func (c *Client) GetPorts(ctx context.Context, zone string) ([]Port, error) {
	body, err := c.call(ctx, ZoneInterface, "getPorts", zone)
	if err != nil {
		return nil, err
	}
	if len(body) == 0 {
		return nil, &Error{Kind: KindBackend, Message: "firewalld returned an empty getPorts reply"}
	}

	raw, ok := body[0].([][]string)
	if !ok {
		// Defensive: D-Bus type aas normally decodes into [][]string.
		return nil, &Error{Kind: KindBackend, Message: fmt.Sprintf("unexpected getPorts reply type %T", body[0])}
	}

	ports := make([]Port, 0, len(raw))
	for _, pair := range raw {
		if len(pair) < 2 {
			return nil, &Error{Kind: KindBackend, Message: "firewalld returned a malformed port entry"}
		}
		entry, err := parsePortValue(pair[0])
		if err != nil {
			return nil, &Error{Kind: KindBackend, Message: fmt.Sprintf("firewalld returned invalid port %q", pair[0])}
		}
		entry.Protocol = pair[1]
		ports = append(ports, entry)
	}
	SortPorts(ports)
	return ports, nil
}

// parsePortValue parses a firewalld getPorts port string, which is either a
// single port ("443") or an inclusive range ("50100-50200").
func parsePortValue(raw string) (Port, error) {
	startRaw, endRaw, isRange := strings.Cut(raw, "-")
	start, err := parsePortNumber(startRaw)
	if err != nil {
		return Port{}, err
	}
	if !isRange {
		return Port{Port: start}, nil
	}
	if strings.Contains(endRaw, "-") {
		return Port{}, fmt.Errorf("multiple range separators in %q", raw)
	}
	end, err := parsePortNumber(endRaw)
	if err != nil {
		return Port{}, err
	}
	if end < start {
		return Port{}, fmt.Errorf("range end %d is before start %d", end, start)
	}
	if end == start {
		return Port{Port: start}, nil
	}
	return Port{Port: start, PortEnd: end}, nil
}

func parsePortNumber(raw string) (int, error) {
	if raw == "" || len(raw) > 5 || raw[0] == '0' {
		return 0, errors.New("invalid port number")
	}
	for _, c := range raw {
		if c < '0' || c > '9' {
			return 0, errors.New("invalid port number")
		}
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > 65535 {
		return 0, errors.New("port out of range")
	}
	return n, nil
}

// AddPort adds a runtime port to zone. timeout is in seconds; 0 means the
// rule lasts until reload/reboot, while a positive value auto-reverts.
func (c *Client) AddPort(ctx context.Context, zone string, port int, protocol string, timeout int) error {
	_, err := c.call(ctx, ZoneInterface, "addPort", zone, strconv.Itoa(port), protocol, int32(timeout))
	return err
}

// RemovePort removes a runtime port from zone.
func (c *Client) RemovePort(ctx context.Context, zone string, port int, protocol string) error {
	_, err := c.call(ctx, ZoneInterface, "removePort", zone, strconv.Itoa(port), protocol)
	return err
}

// RuntimeToPermanent writes the current runtime configuration to permanent
// configuration.
func (c *Client) RuntimeToPermanent(ctx context.Context) error {
	_, err := c.call(ctx, Interface, "runtimeToPermanent")
	return err
}

// Reload reloads firewalld from permanent configuration, discarding
// runtime-only changes.
func (c *Client) Reload(ctx context.Context) error {
	_, err := c.call(ctx, Interface, "reload")
	return err
}

// SortPorts orders ports by number and then protocol.
func SortPorts(ports []Port) {
	for i := 1; i < len(ports); i++ {
		for j := i; j > 0; j-- {
			a, b := ports[j-1], ports[j]
			if a.Port < b.Port ||
				(a.Port == b.Port && a.PortEnd < b.PortEnd) ||
				(a.Port == b.Port && a.PortEnd == b.PortEnd && a.Protocol <= b.Protocol) {
				break
			}
			ports[j-1], ports[j] = b, a
		}
	}
}

func classify(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return &Error{Kind: KindUnavailable, Message: "firewalld D-Bus call timed out", Err: err}
	}

	var name, message string
	switch e := err.(type) {
	case dbus.Error:
		name, message = e.Name, e.Error()
	case *dbus.Error:
		name, message = e.Name, e.Error()
	default:
		// Some callers wrap the error.
		var de dbus.Error
		if errors.As(err, &de) {
			name, message = de.Name, de.Error()
		} else {
			var dep *dbus.Error
			if errors.As(err, &dep) && dep != nil {
				name, message = dep.Name, dep.Error()
			} else {
				return &Error{Kind: KindBackend, Message: "firewalld D-Bus call failed", Err: err}
			}
		}
	}

	lower := strings.ToLower(message + " " + name)

	switch {
	case strings.Contains(lower, "accessdenied") ||
		strings.Contains(lower, "notauthorized") ||
		strings.Contains(lower, "authfailed") ||
		strings.Contains(lower, "polkit") ||
		strings.Contains(lower, "not authorized"):
		return &Error{Kind: KindDenied, Message: "firewalld denied the request via Polkit", Err: err}

	case strings.Contains(message, "ALREADY_ENABLED"):
		return &Error{Kind: KindAlreadyEnabled, Message: "port is already enabled in this zone", Err: err}

	case strings.Contains(message, "NOT_ENABLED"):
		return &Error{Kind: KindNotEnabled, Message: "port is not enabled in this zone", Err: err}

	case strings.Contains(message, "INVALID_ZONE"):
		return &Error{Kind: KindInvalid, Message: "firewalld rejected the zone as invalid", Err: err}

	case strings.Contains(message, "INVALID_PORT") ||
		strings.Contains(message, "INVALID_PROTOCOL") ||
		strings.Contains(message, "INVALID_"):
		return &Error{Kind: KindInvalid, Message: safeMessage(message, "firewalld rejected the request"), Err: err}

	case strings.Contains(lower, "serviceunknown") ||
		strings.Contains(lower, "namehasnoowner") ||
		strings.Contains(lower, "no such name") ||
		strings.Contains(lower, "could not connect") ||
		strings.Contains(lower, "failed to connect") ||
		strings.Contains(lower, "connection refused"):
		return &Error{Kind: KindUnavailable, Message: "firewalld is not available on the system bus", Err: err}

	default:
		return &Error{Kind: KindBackend, Message: safeMessage(message, "firewalld request failed"), Err: err}
	}
}

func safeMessage(message, fallback string) string {
	message = strings.TrimSpace(message)
	if message == "" {
		return fallback
	}
	const maxLen = 240
	if len(message) > maxLen {
		message = message[:maxLen] + "…"
	}
	return message
}
