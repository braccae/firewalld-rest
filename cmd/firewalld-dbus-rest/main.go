package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"homelabb.cc/firewalld-rest/internal/firewalld"
	"homelabb.cc/firewalld-rest/internal/server"
	"homelabb.cc/firewalld-rest/internal/tlsconfig"
)

// version is overridden at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "firewalld-dbus-rest: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		host           = flag.String("host", "127.0.0.1", "address to bind")
		port           = flag.Int("port", 8443, "TCP port to bind")
		tlsCert        = flag.String("tls-cert", "", "PEM server certificate chain file (required)")
		tlsKey         = flag.String("tls-key", "", "PEM server private key file (required)")
		tlsClientCA    = flag.String("tls-client-ca", "", "PEM CA bundle used to verify mTLS client certificates (required)")
		mtlsAllowed    = flag.String("mtls-allowed-clients", "", "comma-separated allowed client cert CommonName/DNS SAN/URI SAN identities (required)")
		allowedZones   = flag.String("allowed-zones", "public,internal,dmz,trusted", "comma-separated firewalld zone allowlist")
		protectedPorts = flag.String("protected-ports", "22/tcp,8443/tcp", "comma-separated port/protocol pairs protected from DELETE")
		defaultTimeout = flag.Int("default-timeout", 300, "default runtime addPort timeout in seconds")
		maxTimeout     = flag.Int("max-timeout", 86400, "maximum accepted timeout in seconds")
		dbusTimeout    = flag.Duration("dbus-timeout", 5*time.Second, "per-call D-Bus timeout")
		logLevelText   = flag.String("log-level", "info", "log level: debug, info, warn, error")
		showVersion    = flag.Bool("version", false, "print version and exit")
	)
	flag.Parse()

	if *showVersion {
		fmt.Printf("firewalld-dbus-rest %s\n", version)
		return nil
	}
	if flag.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments: %v", flag.Args())
	}
	if *host == "" {
		return errors.New("--host must not be empty")
	}
	if *port < 1 || *port > 65535 {
		return fmt.Errorf("--port must be between 1 and 65535, got %d", *port)
	}
	if *tlsCert == "" || *tlsKey == "" || *tlsClientCA == "" {
		return errors.New("--tls-cert, --tls-key, and --tls-client-ca are required; this service is mTLS-only")
	}
	allowedClientList := splitList(*mtlsAllowed)
	if len(allowedClientList) == 0 {
		return errors.New("--mtls-allowed-clients must list at least one allowed client certificate identity")
	}

	var level slog.Level
	if err := level.UnmarshalText([]byte(*logLevelText)); err != nil {
		return fmt.Errorf("invalid --log-level %q: %w", *logLevelText, err)
	}
	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(logger)

	tlsReloader, err := tlsconfig.New(*tlsCert, *tlsKey, *tlsClientCA)
	if err != nil {
		return err
	}

	cfg := server.Config{
		AllowedZones:   splitList(*allowedZones),
		ProtectedPorts: splitList(*protectedPorts),
		DefaultTimeout: *defaultTimeout,
		MaxTimeout:     *maxTimeout,
		AllowedClients: allowedClientList,
		DbusTimeout:    *dbusTimeout,
		Logger:         logger,
	}

	api, err := server.New(cfg, firewalld.NewClient())
	if err != nil {
		return err
	}

	ln, err := net.Listen("tcp", net.JoinHostPort(*host, strconv.Itoa(*port)))
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	ln = tls.NewListener(ln, tlsReloader.ServerConfig())

	httpSrv := &http.Server{
		Handler:           api.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-hup:
				if err := tlsReloader.Reload(); err != nil {
					logger.Error("TLS configuration reload failed; keeping previous certificates", "error", err)
					continue
				}
				logger.Info("TLS configuration reloaded")
			}
		}
	}()

	logger.Info("starting firewalld-dbus-rest",
		"listen", ln.Addr().String(),
		"tls", true,
		"mtls_allowed_clients", cfg.AllowedClients,
		"allowed_zones", cfg.AllowedZones,
		"protected_ports", cfg.ProtectedPorts,
		"default_timeout", cfg.DefaultTimeout,
		"max_timeout", cfg.MaxTimeout,
	)

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- httpSrv.Serve(ln)
	}()

	select {
	case err := <-serveErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("serve: %w", err)
		}
	case <-ctx.Done():
		logger.Info("shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpSrv.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful shutdown failed", "error", err)
			_ = httpSrv.Close()
		}
	}
	return nil
}

func splitList(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}
