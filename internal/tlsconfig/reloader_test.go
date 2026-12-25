package tlsconfig

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeTestCert(t *testing.T, dir, name, cn string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(filepath.Join(dir, name+".crt"), certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name+".key"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestReloaderLoadsReloadsAndKeepsPreviousOnError(t *testing.T) {
	dir := t.TempDir()
	writeTestCert(t, dir, "server", "server.example")
	writeTestCert(t, dir, "clientca", "client-ca.example")

	cert := filepath.Join(dir, "server.crt")
	key := filepath.Join(dir, "server.key")
	ca := filepath.Join(dir, "clientca.crt")

	r, err := New(cert, key, ca)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	cfg, err := r.ServerConfig().GetConfigForClient(nil)
	if err != nil {
		t.Fatalf("GetConfigForClient: %v", err)
	}
	if len(cfg.Certificates) != 1 || cfg.ClientCAs == nil {
		t.Fatalf("unexpected TLS config: %+v", cfg)
	}

	// Reload a fresh cert/key bundle.
	writeTestCert(t, dir, "server", "server-new.example")
	if err := r.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	// A broken key must fail and leave the previous configuration active.
	if err := os.WriteFile(key, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.Reload(); err == nil {
		t.Fatal("expected reload error for invalid key")
	}
	cfg2, err := r.ServerConfig().GetConfigForClient(nil)
	if err != nil {
		t.Fatalf("GetConfigForClient after failed reload: %v", err)
	}
	if cfg2 == nil || len(cfg2.Certificates) != 1 {
		t.Fatalf("expected previous config to remain active: %+v", cfg2)
	}

	if _, err := New(cert, key, ca); err == nil {
		t.Fatal("expected New to fail for invalid key")
	}
	if _, err := New(cert, key, ""); err == nil {
		t.Fatal("expected New to require client CA")
	}
}
