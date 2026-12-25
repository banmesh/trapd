package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"trapd/internal/config"
)

func TestLoadTLSConfigRequiresValidCertificateForLDAPS(t *testing.T) {
	cfg := &config.Config{Services: []config.Service{{Name: "ldaps", Port: 636}}}
	if _, err := loadTLSConfig(cfg); err == nil {
		t.Fatal("loadTLSConfig() accepted missing certificate paths")
	}

	certPath, keyPath, _ := writeTestCertificate(t)
	cfg.TLSCert = certPath
	cfg.TLSKey = keyPath
	tlsConfig, err := loadTLSConfig(cfg)
	if err != nil {
		t.Fatalf("loadTLSConfig() error = %v", err)
	}
	if tlsConfig.MinVersion != tls.VersionTLS12 {
		t.Errorf("MinVersion = %v, want TLS 1.2", tlsConfig.MinVersion)
	}
}

func TestLoadTLSConfigIsOptionalWithoutLDAPS(t *testing.T) {
	tlsConfig, err := loadTLSConfig(&config.Config{Services: []config.Service{{Name: "ldap", Port: 389}}})
	if err != nil {
		t.Fatalf("loadTLSConfig() error = %v", err)
	}
	if tlsConfig != nil {
		t.Fatal("loadTLSConfig() returned TLS config when LDAPS is disabled")
	}
}

func TestPrepareTLSConnCompletesTLSHandshake(t *testing.T) {
	certPath, keyPath, certDER := writeTestCertificate(t)
	serverConfig, err := loadTLSConfig(&config.Config{
		Services: []config.Service{{Name: "ldaps", Port: 636}},
		TLSCert:  certPath,
		TLSKey:   keyPath,
	})
	if err != nil {
		t.Fatalf("loadTLSConfig() error = %v", err)
	}

	serverRaw, clientRaw := net.Pipe()
	defer serverRaw.Close()
	defer clientRaw.Close()
	serverResult := make(chan error, 1)
	go func() {
		_, err := prepareTLSConn(serverRaw, serverConfig)
		serverResult <- err
	}()

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})) {
		t.Fatal("could not add test certificate to root pool")
	}
	client := tls.Client(clientRaw, &tls.Config{
		RootCAs:    roots,
		ServerName: "trapd.test",
		MinVersion: tls.VersionTLS12,
	})
	if err := client.Handshake(); err != nil {
		t.Fatalf("TLS client handshake error = %v", err)
	}
	if got := client.ConnectionState().Version; got < tls.VersionTLS12 {
		t.Errorf("negotiated TLS version = %v, want at least TLS 1.2", got)
	}
	if err := <-serverResult; err != nil {
		t.Fatalf("server TLS handshake error = %v", err)
	}
}

func TestPrepareTLSConnRejectsPlaintext(t *testing.T) {
	certPath, keyPath, _ := writeTestCertificate(t)
	serverConfig, err := loadTLSConfig(&config.Config{
		Services: []config.Service{{Name: "ldaps", Port: 636}},
		TLSCert:  certPath,
		TLSKey:   keyPath,
	})
	if err != nil {
		t.Fatalf("loadTLSConfig() error = %v", err)
	}

	serverRaw, clientRaw := net.Pipe()
	defer clientRaw.Close()
	serverResult := make(chan error, 1)
	go func() {
		secured, err := prepareTLSConn(serverRaw, serverConfig)
		if secured != nil {
			_ = secured.Close()
		}
		serverResult <- err
	}()
	if _, err := clientRaw.Write([]byte("not TLS")); err != nil {
		t.Fatalf("write plaintext probe: %v", err)
	}
	select {
	case err := <-serverResult:
		if err == nil {
			t.Fatal("prepareTLSConn() accepted plaintext")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("TLS handshake did not reject plaintext promptly")
	}
}

func writeTestCertificate(t *testing.T) (string, string, []byte) {
	t.Helper()

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate test key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "trapd.test"},
		DNSNames:              []string{"trapd.test"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatalf("create test certificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatalf("marshal test key: %v", err)
	}

	certPath := filepath.Join(t.TempDir(), "cert.pem")
	keyPath := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), 0o600); err != nil {
		t.Fatalf("write test certificate: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write test key: %v", err)
	}
	return certPath, keyPath, certDER
}
