package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const revokeYAML = `
intune:
  tenant_id: "t"
  client_id: "c"
  client_secret: "s"
revoke:
  issuer_name: "Example Intermediate CA"
  stepca:
    url: "https://step-ca.step-ca.svc"
    root: "/etc/step-intune/stepca/root_ca.crt"
    provisioner: "intune-revoke"
    key_file: "/etc/step-intune/revoke/key"
    password_file: "/etc/step-intune/revoke/password"
`

// writeRevokeConfig writes body without supplying webhook secrets: the revoke
// command has no webhooks.
func writeRevokeConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadRevoke(t *testing.T) {
	cfg, err := LoadRevoke(writeRevokeConfig(t, revokeYAML))
	if err != nil {
		t.Fatal(err)
	}
	r := cfg.Revoke
	if r.IssuerName != "Example Intermediate CA" || r.MaxRequests != DefaultMaxRevocationRequests {
		t.Errorf("revoke = %+v", r)
	}
	s := r.StepCA
	if s.URL != "https://step-ca.step-ca.svc" || s.Root != "/etc/step-intune/stepca/root_ca.crt" || s.Provisioner != "intune-revoke" ||
		s.KeyFile != "/etc/step-intune/revoke/key" || s.PasswordFile != "/etc/step-intune/revoke/password" {
		t.Errorf("stepca = %+v", s)
	}
	// The shared settings get their defaults as for the bridge.
	if cfg.Intune.GraphURL != DefaultGraphURL || cfg.Logging.Format != "json" {
		t.Errorf("intune = %+v, logging = %+v", cfg.Intune, cfg.Logging)
	}
}

func TestLoadRevokeRequiresItsSettings(t *testing.T) {
	_, err := LoadRevoke(writeRevokeConfig(t, "intune: {tenant_id: t, client_id: c, client_secret: s}\n"))
	if err == nil {
		t.Fatal("no error")
	}
	for _, f := range []string{
		"revoke.issuer_name", "revoke.stepca.url", "revoke.stepca.root", "revoke.stepca.provisioner",
		"revoke.stepca.key_file", "revoke.stepca.password_file",
	} {
		if !strings.Contains(err.Error(), f) {
			t.Errorf("error %q doesn't name %s", err, f)
		}
	}
	if strings.Contains(err.Error(), "webhook") {
		t.Errorf("error %q names webhook settings the revoke command doesn't use", err)
	}
}

func TestLoadRevokeStillRequiresIntune(t *testing.T) {
	body := strings.Replace(revokeYAML, `  client_secret: "s"`+"\n", "", 1)
	if _, err := LoadRevoke(writeRevokeConfig(t, body)); err == nil || !strings.Contains(err.Error(), "intune.client_secret") {
		t.Fatalf("err = %v", err)
	}
}

func TestLoadRevokeMaxRequests(t *testing.T) {
	for v, ok := range map[string]bool{"1": true, "500": true, "0": true /* the default */, "501": false, "-3": false} {
		body := strings.Replace(revokeYAML, "revoke:\n", "revoke:\n  max_requests: "+v+"\n", 1)
		_, err := LoadRevoke(writeRevokeConfig(t, body))
		if ok != (err == nil) {
			t.Errorf("max_requests %s: err = %v", v, err)
		}
	}
}

func TestLoadRevokeStepCAURL(t *testing.T) {
	for _, u := range []string{"http://step-ca", "step-ca:443", "https://u:p@step-ca", "https://step-ca/?x=1"} {
		body := strings.Replace(revokeYAML, "https://step-ca.step-ca.svc", u, 1)
		if _, err := LoadRevoke(writeRevokeConfig(t, body)); err == nil || !strings.Contains(err.Error(), "revoke.stepca.url") {
			t.Errorf("%s: err = %v", u, err)
		}
	}
}

// One file may configure both the bridge and the revoke command.
func TestBridgeAcceptsARevokeSection(t *testing.T) {
	setSecrets(t)
	if _, err := Load(writeRevokeConfig(t, revokeYAML)); err != nil {
		t.Fatal(err)
	}
}

func TestBridgeDoesNotRequireARevokeSection(t *testing.T) {
	setSecrets(t)
	if _, err := Load(writeRevokeConfig(t, "intune: {tenant_id: t, client_id: c, client_secret: s}\n")); err != nil {
		t.Fatal(err)
	}
}
