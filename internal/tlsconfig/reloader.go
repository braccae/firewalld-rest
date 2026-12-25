// Package tlsconfig loads and atomically reloads the mTLS server
// configuration used by firewalld-dbus-rest.
package tlsconfig

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"sync/atomic"
)

// Reloader owns the active TLS configuration. New connections pick up the
// latest configuration via GetConfigForClient; existing connections continue
// with the config they negotiated.
type Reloader struct {
	certFile     string
	keyFile      string
	clientCAFile string
	current      atomic.Pointer[tls.Config]
}

// New loads certFile/keyFile (server certificate) and clientCAFile (PEM bundle
// used to verify client certificates), then returns a Reloader.
func New(certFile, keyFile, clientCAFile string) (*Reloader, error) {
	if certFile == "" || keyFile == "" {
		return nil, errors.New("TLS certificate and key files are required")
	}
	if clientCAFile == "" {
		return nil, errors.New("TLS client CA file is required for mTLS")
	}
	r := &Reloader{
		certFile:     certFile,
		keyFile:      keyFile,
		clientCAFile: clientCAFile,
	}
	if err := r.Reload(); err != nil {
		return nil, err
	}
	return r, nil
}

// Reload reads the certificate, key and client CA bundle from disk and swaps
// them in atomically. On error the previous configuration remains active.
func (r *Reloader) Reload() error {
	cert, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		return fmt.Errorf("load TLS certificate/key: %w", err)
	}

	caPEM, err := os.ReadFile(r.clientCAFile)
	if err != nil {
		return fmt.Errorf("read TLS client CA bundle: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return fmt.Errorf("TLS client CA bundle %q contains no valid certificates", r.clientCAFile)
	}

	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.VerifyClientCertIfGiven,
		ClientCAs:    pool,
	}
	r.current.Store(cfg)
	return nil
}

// ServerConfig returns the base tls.Config to pass to tls.NewListener. It
// delegates per-connection selection to the current reloaded config.
func (r *Reloader) ServerConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			cfg := r.current.Load()
			if cfg == nil {
				return nil, errors.New("TLS configuration is not loaded")
			}
			return cfg, nil
		},
	}
}
