package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
)

// revokeFiles writes an encrypted provisioner key, its password and a root,
// and returns a revoke config using them, its log path, and the key path.
func revokeFiles(t *testing.T, extra string) (cfgPath, logPath, keyPath string) {
	t.Helper()
	dir := t.TempDir()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(&jose.JSONWebKey{Key: priv, KeyID: "kid", Algorithm: string(jose.ES256)})
	if err != nil {
		t.Fatal(err)
	}
	enc, err := jose.NewEncrypter(jose.A256GCM, jose.Recipient{Algorithm: jose.PBES2_HS256_A128KW, Key: []byte("pw"), PBES2Count: 4096}, nil)
	if err != nil {
		t.Fatal(err)
	}
	obj, err := enc.Encrypt(b)
	if err != nil {
		t.Fatal(err)
	}
	jwe, _ := obj.CompactSerialize()
	srv := httptest.NewTLSServer(nil) // only for a certificate to trust
	srv.Close()
	root := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	for name, content := range map[string]string{"key": jwe, "password": "pw\n", "root.crt": string(root)} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	logPath = filepath.Join(dir, "revoke.log")
	keyPath = filepath.Join(dir, "key")
	body := fmt.Sprintf(`logging:
  output: %q
intune:
  tenant_id: "00000000-0000-0000-0000-000000000001"
  client_id: "client"
  client_secret: %q
%s
revoke:
  issuer_name: "Example Intermediate CA"
  stepca:
    url: "https://127.0.0.1:1"
    root: %q
    provisioner: "intune-revoke"
    key_file: %q
    password_file: %q
`, logPath, clientSecret, extra, filepath.Join(dir, "root.crt"), keyPath, filepath.Join(dir, "password"))
	cfgPath = filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath, logPath, keyPath
}

func TestRevokeFlags(t *testing.T) {
	clearEnv(t)
	var usage bytes.Buffer
	if code := run(t.Context(), []string{"revoke", "-h"}, io.Discard, &usage); code != 0 {
		t.Errorf("-h exit = %d", code)
	}
	if !strings.Contains(usage.String(), "revoke") {
		t.Errorf("usage = %q", usage.String())
	}
	if code := run(t.Context(), []string{"revoke", "-no-such-flag"}, io.Discard, io.Discard); code != 2 {
		t.Errorf("bad flag exit = %d", code)
	}
}

// The bridge's usage names the revoke command.
func TestUsageNamesRevoke(t *testing.T) {
	clearEnv(t)
	var usage bytes.Buffer
	run(t.Context(), []string{"-h"}, io.Discard, &usage)
	if !strings.Contains(usage.String(), "revoke") {
		t.Errorf("usage = %q", usage.String())
	}
}

func TestRevokeConfigError(t *testing.T) {
	clearEnv(t)
	cfg := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfg, []byte("intune: {tenant_id: t, client_id: c, client_secret: s}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if code := run(t.Context(), []string{"revoke", "-config", cfg}, &out, io.Discard); code != 1 {
		t.Fatalf("exit = %d", code)
	}
	if !strings.Contains(out.String(), "revoke.stepca.url") {
		t.Errorf("log = %s", out.String())
	}
}

func TestRevokeKeyError(t *testing.T) {
	clearEnv(t)
	cfg, logPath, key := revokeFiles(t, "")
	if err := os.WriteFile(key, []byte("not a jwe"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run(t.Context(), []string{"revoke", "-config", cfg}, io.Discard, io.Discard); code != 1 {
		t.Fatalf("exit = %d", code)
	}
	if log := readFile(t, logPath); !strings.Contains(log, "provisioner key") {
		t.Errorf("log = %s", log)
	}
}

// Intune unreachable: nothing is revoked, and the run fails so the CronJob's
// Job shows it.
func TestRevokeIntuneUnreachable(t *testing.T) {
	clearEnv(t)
	cfg, logPath, _ := revokeFiles(t, "  authority_host: \"https://127.0.0.1:1/\"")
	if code := run(t.Context(), []string{"revoke", "-config", cfg}, io.Discard, io.Discard); code != 1 {
		t.Fatalf("exit = %d", code)
	}
	log := readFile(t, logPath)
	if !strings.Contains(log, "download revocation requests") {
		t.Errorf("log = %s", log)
	}
	if strings.Contains(log, clientSecret) {
		t.Error("the client secret is in the log")
	}
}
