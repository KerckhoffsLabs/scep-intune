package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// issue writes a certificate for dnsName, signed by ca (self-signed when ca is
// nil), and its key as PEM files in dir; it returns the parsed certificate,
// key and the two paths.
func issue(t *testing.T, dir, name, dnsName string, isCA bool, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey, string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  isCA,
		BasicConstraintsValid: true,
		DNSNames:              []string{dnsName},
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	if isCA {
		tmpl.KeyUsage = x509.KeyUsageCertSign
		tmpl.DNSNames = nil
	}
	if parent == nil {
		parent, parentKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
	for path, block := range map[string]*pem.Block{
		certPath: {Type: "CERTIFICATE", Bytes: der},
		keyPath:  {Type: "EC PRIVATE KEY", Bytes: keyDER},
	} {
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return cert, key, certPath, keyPath
}

// With server.tls.client_ca, /validate and /notify require step-ca's client
// certificate (and one of the allowed DNS names) while /healthz stays open.
func TestRunMutualTLS(t *testing.T) {
	clearEnv(t)
	dir := t.TempDir()
	ca, caKey, caPath, _ := issue(t, dir, "ca", "", true, nil, nil)
	_, _, srvCert, srvKey := issue(t, dir, "server", "localhost", false, ca, caKey)
	stepCA, stepCAKey, _, _ := issue(t, dir, "step-ca", "ca.example", false, ca, caKey)
	other, otherKey, _, _ := issue(t, dir, "other", "other.example", false, ca, caKey)

	cfg, logPath := writeConfig(t, "127.0.0.1:0", "")
	rewrite(t, cfg, "server:\n", fmt.Sprintf("server:\n  tls:\n    enabled: true\n    cert: %q\n    key: %q\n    client_ca: %q\n    client_dns_names: [ca.example]\n",
		srvCert, srvKey, caPath))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	addr, done := startBridge(ctx, t, cfg, logPath)

	pool := x509.NewCertPool()
	pool.AddCert(ca)
	client := func(cert *x509.Certificate, key *ecdsa.PrivateKey) *http.Client {
		tc := &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS13}
		if cert != nil {
			tc.Certificates = []tls.Certificate{{Certificate: [][]byte{cert.Raw}, PrivateKey: key, Leaf: cert}}
		}
		return &http.Client{Transport: &http.Transport{TLSClientConfig: tc}, Timeout: 5 * time.Second}
	}
	status := func(c *http.Client, method, path string) (int, error) {
		body := fmt.Sprintf(`{"timestamp":%q}`, time.Now().UTC().Format(time.RFC3339Nano))
		mac := hmac.New(sha256.New, []byte(validateKey))
		mac.Write([]byte(body))
		req, _ := http.NewRequestWithContext(t.Context(), method, "https://"+addr+path, bytes.NewReader([]byte(body)))
		req.Header.Set("X-Smallstep-Signature", hex.EncodeToString(mac.Sum(nil)))
		resp, err := c.Do(req)
		if err != nil {
			return 0, err
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, nil
	}

	if code, err := status(client(nil, nil), http.MethodGet, "/healthz"); err != nil || code != http.StatusOK {
		t.Errorf("/healthz without a client certificate: %d %v, want 200", code, err)
	}
	if code, err := status(client(nil, nil), http.MethodPost, "/validate"); err != nil || code != http.StatusForbidden {
		t.Errorf("/validate without a client certificate: %d %v, want 403", code, err)
	}
	// Signed, fresh, but no transaction ID: a 400 proves mTLS let it through.
	if code, err := status(client(stepCA, stepCAKey), http.MethodPost, "/validate"); err != nil || code != http.StatusBadRequest {
		t.Errorf("/validate with step-ca's certificate: %d %v, want 400", code, err)
	}
	if _, err := status(client(other, otherKey), http.MethodPost, "/validate"); err == nil {
		t.Error("a client certificate without an allowed DNS name completed the handshake")
	}

	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("exit = %d, want 0; log:\n%s", code, readFile(t, logPath))
	}
	if log := readFile(t, logPath); !strings.Contains(log, `"mtls":true`) {
		t.Errorf("log does not report mTLS:\n%s", log)
	}
}

// workload_identity needs the projected token file at startup: its absence
// means the pod is not set up for it, and the bridge stops there.
func TestRunWorkloadIdentityMissingTokenFile(t *testing.T) {
	clearEnv(t)
	cfg, logPath := writeConfig(t, "127.0.0.1:0", "")
	rewrite(t, cfg, fmt.Sprintf("  client_secret: %q\n", clientSecret),
		fmt.Sprintf("  auth: workload_identity\n  federated_token_file: %q\n", filepath.Join(t.TempDir(), "absent-token")))
	if code := run(t.Context(), []string{"run", "--config", cfg}, io.Discard, io.Discard); code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if log := readFile(t, logPath); !strings.Contains(log, "entra credential") || !strings.Contains(log, "workload_identity") {
		t.Errorf("log lacks the credential failure:\n%s", log)
	}
}

func TestLoopback(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:8080": true,
		"[::1]:8080":     true,
		"localhost:8080": true,
		":8080":          false,
		"0.0.0.0:8080":   false,
		"10.0.0.1:8080":  false,
		"no-port":        false,
	} {
		if got := loopback(addr); got != want {
			t.Errorf("loopback(%q) = %v, want %v", addr, got, want)
		}
	}
}

// TLS without client_ca serves HTTPS and warns that any TLS client may connect.
func TestRunTLSWithoutClientCA(t *testing.T) {
	clearEnv(t)
	dir := t.TempDir()
	ca, caKey, _, _ := issue(t, dir, "ca", "", true, nil, nil)
	_, _, srvCert, srvKey := issue(t, dir, "server", "localhost", false, ca, caKey)
	cfg, logPath := writeConfig(t, "127.0.0.1:0", "")
	rewrite(t, cfg, "server:\n", fmt.Sprintf("server:\n  tls:\n    enabled: true\n    cert: %q\n    key: %q\n    min_version: \"1.2\"\n", srvCert, srvKey))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	_, done := startBridge(ctx, t, cfg, logPath)
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if log := readFile(t, logPath); !strings.Contains(log, "server.tls.client_ca is not set") || !strings.Contains(log, `"mtls":false`) {
		t.Errorf("log lacks the missing client_ca warning:\n%s", log)
	}
}

// With workload identity the bridge starts from the token file alone, with no
// client secret configured.
// wiCase is one workload identity startup: the injected IDs, and whether
// each mismatch warning is expected.
type wiCase struct {
	clientID, tenantID     string
	warnClient, warnTenant bool
}

func TestRunWorkloadIdentityStarts(t *testing.T) {
	// The config holds client_id "client" and tenant_id ...0001. An injected
	// value that differs from the config's is named in a warning; one that
	// differs only in case is the same GUID to Entra and is not.
	for name, tc := range map[string]wiCase{
		"client differs": {"client-from-webhook", "00000000-0000-0000-0000-000000000001", true, false},
		"tenant differs": {"client", "00000000-0000-0000-0000-000000000002", false, true},
		"case only":      {"CLIENT", "00000000-0000-0000-0000-000000000001", false, false},
	} {
		t.Run(name, func(t *testing.T) { checkWorkloadIdentityStart(t, tc) })
	}
}

// checkWorkloadIdentityStart starts the bridge with workload identity and the
// injected IDs of tc, stops it, and checks its log.
func checkWorkloadIdentityStart(t *testing.T, tc wiCase) {
	t.Helper()
	clearEnv(t)
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("projected-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, logPath := writeConfig(t, "127.0.0.1:0", "")
	rewrite(t, cfg, fmt.Sprintf("  client_secret: %q\n", clientSecret), "  auth: workload_identity\n")
	t.Setenv("AZURE_FEDERATED_TOKEN_FILE", token)
	t.Setenv("AZURE_CLIENT_ID", tc.clientID)
	t.Setenv("AZURE_TENANT_ID", tc.tenantID)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	_, done := startBridge(ctx, t, cfg, logPath)
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	log := readFile(t, logPath)
	for _, c := range []struct {
		text string
		want bool
	}{
		{"using workload identity federation", true},
		{`"auth":"workload_identity"`, true},
		{"intune.client_id differs from the injected AZURE_CLIENT_ID", tc.warnClient},
		{"intune.tenant_id differs from the injected AZURE_TENANT_ID", tc.warnTenant},
		{"projected-token", false},
	} {
		if got := strings.Contains(log, c.text); got != c.want {
			t.Errorf("log contains %q = %v, want %v:\n%s", c.text, got, c.want, log)
		}
	}
}

// client_ca alone admits any certificate that CA issued, typically the
// enrolled devices' as well as step-ca's: the bridge warns, and stays quiet
// once client_dns_names pins step-ca's name.
func TestRunClientCAWithoutDNSNamesWarns(t *testing.T) {
	for name, tc := range map[string]struct {
		names string
		warn  bool
	}{
		"without names": {"", true},
		"with names":    {"    client_dns_names: [ca.example]\n", false},
	} {
		t.Run(name, func(t *testing.T) {
			clearEnv(t)
			dir := t.TempDir()
			ca, caKey, caPath, _ := issue(t, dir, "ca", "", true, nil, nil)
			_, _, srvCert, srvKey := issue(t, dir, "server", "localhost", false, ca, caKey)
			cfg, logPath := writeConfig(t, "127.0.0.1:0", "")
			rewrite(t, cfg, "server:\n", fmt.Sprintf("server:\n  tls:\n    enabled: true\n    cert: %q\n    key: %q\n    client_ca: %q\n%s",
				srvCert, srvKey, caPath, tc.names))
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			_, done := startBridge(ctx, t, cfg, logPath)
			cancel()
			if code := <-done; code != 0 {
				t.Fatalf("exit = %d, want 0", code)
			}
			if got := strings.Contains(readFile(t, logPath), "client_dns_names is not set"); got != tc.warn {
				t.Errorf("warning logged = %v, want %v:\n%s", got, tc.warn, readFile(t, logPath))
			}
		})
	}
}

// TLS 1.3 is the default minimum; min_version "1.2" lowers it.
func TestRunTLSMinVersion(t *testing.T) {
	for name, tc := range map[string]struct {
		setting string
		tls12   bool // whether a TLS 1.2-only client connects
	}{
		"default": {"", false},
		"1.2":     {"    min_version: \"1.2\"\n", true},
	} {
		t.Run(name, func(t *testing.T) {
			clearEnv(t)
			dir := t.TempDir()
			ca, caKey, _, _ := issue(t, dir, "ca", "", true, nil, nil)
			_, _, srvCert, srvKey := issue(t, dir, "server", "localhost", false, ca, caKey)
			cfg, logPath := writeConfig(t, "127.0.0.1:0", "")
			rewrite(t, cfg, "server:\n", fmt.Sprintf("server:\n  tls:\n    enabled: true\n    cert: %q\n    key: %q\n%s", srvCert, srvKey, tc.setting))
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			addr, done := startBridge(ctx, t, cfg, logPath)

			pool := x509.NewCertPool()
			pool.AddCert(ca)
			// A TLS 1.2-only client, to check which minimum the bridge enforces.
			d := tls.Dialer{Config: &tls.Config{RootCAs: pool, ServerName: "localhost", MaxVersion: tls.VersionTLS12}} //nolint:gosec // G402: deliberately old client
			conn, err := d.DialContext(t.Context(), "tcp", addr)
			if err == nil {
				_ = conn.Close()
			}
			if (err == nil) != tc.tls12 {
				t.Errorf("TLS 1.2 client: err = %v, want connected = %v", err, tc.tls12)
			}
			cancel()
			if code := <-done; code != 0 {
				t.Fatalf("exit = %d, want 0", code)
			}
		})
	}
}
