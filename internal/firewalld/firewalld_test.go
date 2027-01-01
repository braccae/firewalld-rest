package firewalld

import (
	"context"
	"errors"
	"testing"

	"github.com/godbus/dbus/v5"
)

func TestClassify(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want Kind
	}{
		{
			name: "already enabled",
			err:  dbus.Error{Name: "org.fedoraproject.FirewallD1.Exception", Body: []any{"ALREADY_ENABLED: 443/tcp"}},
			want: KindAlreadyEnabled,
		},
		{
			name: "not enabled",
			err:  &dbus.Error{Name: "org.fedoraproject.FirewallD1.Exception", Body: []any{"NOT_ENABLED: 443/tcp"}},
			want: KindNotEnabled,
		},
		{
			name: "invalid zone",
			err:  dbus.Error{Name: "org.fedoraproject.FirewallD1.Exception", Body: []any{"INVALID_ZONE: nope"}},
			want: KindInvalid,
		},
		{
			name: "invalid port",
			err:  dbus.Error{Name: "org.fedoraproject.FirewallD1.Exception", Body: []any{"INVALID_PORT: 0"}},
			want: KindInvalid,
		},
		{
			name: "polkit not authorized",
			err:  dbus.Error{Name: "org.fedoraproject.FirewallD1.NotAuthorizedException", Body: []any{"Not Authorized(polkit): org.fedoraproject.FirewallD1.config"}},
			want: KindDenied,
		},
		{
			name: "dbus access denied",
			err:  dbus.Error{Name: "org.freedesktop.DBus.Error.AccessDenied", Body: []any{"Denied"}},
			want: KindDenied,
		},
		{
			name: "service unknown",
			err:  dbus.Error{Name: "org.freedesktop.DBus.Error.ServiceUnknown", Body: []any{"The name org.fedoraproject.FirewallD1 was not provided"}},
			want: KindUnavailable,
		},
		{
			name: "context deadline",
			err:  context.DeadlineExceeded,
			want: KindUnavailable,
		},
		{
			name: "unknown",
			err:  errors.New("something else"),
			want: KindBackend,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := classify(tc.err)
			var ferr *Error
			if !errors.As(got, &ferr) {
				t.Fatalf("classify returned %T", got)
			}
			if ferr.Kind != tc.want {
				t.Fatalf("kind = %q, want %q (message=%q)", ferr.Kind, tc.want, ferr.Message)
			}
			if ferr.Message == "" {
				t.Fatal("empty safe message")
			}
		})
	}
}

func TestSortPorts(t *testing.T) {
	ports := []Port{
		{Port: 8080, Protocol: "tcp"},
		{Port: 443, Protocol: "udp"},
		{Port: 53, Protocol: "udp"},
		{Port: 443, Protocol: "tcp"},
		{Port: 50100, PortEnd: 50200, Protocol: "tcp"},
		{Port: 50100, Protocol: "tcp"},
	}
	SortPorts(ports)
	want := []Port{
		{Port: 53, Protocol: "udp"},
		{Port: 443, Protocol: "tcp"},
		{Port: 443, Protocol: "udp"},
		{Port: 8080, Protocol: "tcp"},
		{Port: 50100, Protocol: "tcp"},
		{Port: 50100, PortEnd: 50200, Protocol: "tcp"},
	}
	for i := range want {
		if ports[i] != want[i] {
			t.Fatalf("ports = %v, want %v", ports, want)
		}
	}
}

func TestParsePortValue(t *testing.T) {
	cases := []struct {
		in      string
		want    Port
		wantErr bool
	}{
		{in: "443", want: Port{Port: 443}},
		{in: "1", want: Port{Port: 1}},
		{in: "65535", want: Port{Port: 65535}},
		{in: "50100-50200", want: Port{Port: 50100, PortEnd: 50200}},
		{in: "443-443", want: Port{Port: 443}},
		{in: "0", wantErr: true},
		{in: "065535", wantErr: true},
		{in: "70000", wantErr: true},
		{in: "50100-50000", wantErr: true},
		{in: "50100-70000", wantErr: true},
		{in: "50100-", wantErr: true},
		{in: "-50200", wantErr: true},
		{in: "50100-50100-50200", wantErr: true},
		{in: "abc", wantErr: true},
		{in: "443/tcp", wantErr: true},
		{in: "", wantErr: true},
	}
	for _, tc := range cases {
		got, err := parsePortValue(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("parsePortValue(%q) = %+v, want error", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("parsePortValue(%q) error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("parsePortValue(%q) = %+v, want %+v", tc.in, got, tc.want)
		}
	}
}
