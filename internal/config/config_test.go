package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// writeConfig writes body to a temp config file. Loading it needs webhook
// secrets, so it supplies placeholders through the environment when a test
// hasn't set its own: tests about the secrets clear them after calling it.
func writeConfig(t *testing.T, body string) string {
	t.Helper()
	for _, k := range []string{"SCEP_VALIDATE_SECRET", "SCEP_NOTIFY_SECRET"} {
		if os.Getenv(k) == "" {
			t.Setenv(k, "c2VjcmV0")
		}
	}
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadValidWithDefaults(t *testing.T) {
	p := writeConfig(t, `
server:
  listen: ":9090"
webhook:
  secret: "c2VjcmV0"
intune:
  tenant_id: "t"
  client_id: "c"
  client_secret: "s"
`)
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Listen != ":9090" {
		t.Errorf("listen = %q", cfg.Server.Listen)
	}
	if cfg.Intune.CallerInfo != "step-ca-scep" {
		t.Errorf("callerInfo default = %q", cfg.Intune.CallerInfo)
	}
	if cfg.Logging.Format != "json" {
		t.Errorf("logging format default = %q", cfg.Logging.Format)
	}
}

func TestEnvOverrides(t *testing.T) {
	t.Setenv("INTUNE_CLIENT_SECRET", "env-secret")
	t.Setenv("SCEP_VALIDATE_SECRET", "env-validate")
	t.Setenv("SCEP_NOTIFY_SECRET", "env-notify")
	p := writeConfig(t, `
intune:
  tenant_id: "t"
  client_id: "c"
`)
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Intune.ClientSecret != "env-secret" {
		t.Errorf("client secret = %q", cfg.Intune.ClientSecret)
	}
	if cfg.Webhook.ValidateSecret != "env-validate" {
		t.Errorf("validate secret = %q", cfg.Webhook.ValidateSecret)
	}
	if cfg.Webhook.NotifySecret != "env-notify" {
		t.Errorf("notify secret = %q", cfg.Webhook.NotifySecret)
	}
}

func TestValidateMissingRequired(t *testing.T) {
	p := writeConfig(t, "server:\n  listen: \":8080\"\n")
	_, err := Load(p)
	if err == nil {
		t.Fatal("expected error for missing required fields")
	}
	for _, want := range []string{"intune.tenant_id", "intune.client_id"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q missing %q", err, want)
		}
	}
}

func TestTLSRequiresCertKey(t *testing.T) {
	p := writeConfig(t, `
webhook:
  secret: "c2VjcmV0"
intune:
  tenant_id: "t"
  client_id: "c"
  client_secret: "s"
server:
  tls:
    enabled: true
`)
	_, err := Load(p)
	if err == nil || !strings.Contains(err.Error(), "server.tls.cert") {
		t.Fatalf("err = %v, want tls.cert required", err)
	}
}

const minimalIntune = `
intune:
  tenant_id: "t"
  client_id: "c"
  client_secret: "s"
`

func TestEndpointDefaults(t *testing.T) {
	cfg, err := Load(writeConfig(t, minimalIntune))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"authority_host": "https://login.microsoftonline.com/",
		"graph_url":      "https://graph.microsoft.com/",
		"resource_url":   "https://api.manage.microsoft.com/",
		"app_id":         "0000000a-0000-0000-c000-000000000000",
	}
	got := map[string]string{
		"authority_host": cfg.Intune.AuthorityHost,
		"graph_url":      cfg.Intune.GraphURL,
		"resource_url":   cfg.Intune.ResourceURL,
		"app_id":         cfg.Intune.AppID,
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s = %q, want %q", k, got[k], w)
		}
	}
}

func TestEndpointFromFileAndEnv(t *testing.T) {
	t.Setenv("INTUNE_RESOURCE_URL", "https://api.manage.microsoft.us/")
	t.Setenv("INTUNE_APP_ID", "11111111-2222-3333-4444-555555555555")
	cfg, err := Load(writeConfig(t, minimalIntune+"  graph_url: https://graph.microsoft.us/\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Intune.GraphURL != "https://graph.microsoft.us/" {
		t.Errorf("graph_url = %q", cfg.Intune.GraphURL)
	}
	if cfg.Intune.ResourceURL != "https://api.manage.microsoft.us/" {
		t.Errorf("resource_url = %q", cfg.Intune.ResourceURL)
	}
	if cfg.Intune.AppID != "11111111-2222-3333-4444-555555555555" {
		t.Errorf("app_id = %q", cfg.Intune.AppID)
	}
}

func TestEndpointTrailingSlashNormalised(t *testing.T) {
	cfg, err := Load(writeConfig(t, minimalIntune+
		"  authority_host: https://login.microsoftonline.us\n"+
		"  graph_url: https://graph.microsoft.us//\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Intune.AuthorityHost != "https://login.microsoftonline.us/" {
		t.Errorf("authority_host = %q", cfg.Intune.AuthorityHost)
	}
	if cfg.Intune.GraphURL != "https://graph.microsoft.us/" {
		t.Errorf("graph_url = %q", cfg.Intune.GraphURL)
	}
}

func TestEndpointRejectsNonHTTPS(t *testing.T) {
	for _, key := range []string{"authority_host", "graph_url", "resource_url"} {
		for _, val := range []string{"http://x/", "graph.microsoft.com", "https://"} {
			t.Run(key+"="+val, func(t *testing.T) {
				_, err := Load(writeConfig(t, minimalIntune+"  "+key+": \""+val+"\"\n"))
				if err == nil || !strings.Contains(err.Error(), "intune."+key) {
					t.Fatalf("want error naming intune.%s, got %v", key, err)
				}
			})
		}
	}
}

func TestEndpointEmptyEnvKeepsFile(t *testing.T) {
	t.Setenv("INTUNE_GRAPH_URL", "")
	cfg, err := Load(writeConfig(t, minimalIntune+"  graph_url: https://g.example/\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Intune.GraphURL != "https://g.example/" {
		t.Errorf("graph_url = %q", cfg.Intune.GraphURL)
	}
}

// The documented example must stay loadable (its secrets come from the env).
func TestExampleConfigLoads(t *testing.T) {
	t.Setenv("INTUNE_TENANT_ID", "t")
	t.Setenv("INTUNE_CLIENT_ID", "c")
	t.Setenv("INTUNE_CLIENT_SECRET", "s")
	t.Setenv("SCEP_VALIDATE_SECRET", "c2VjcmV0")
	t.Setenv("SCEP_NOTIFY_SECRET", "c2VjcmV0")
	cfg, err := Load("../../config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Intune.GraphURL != DefaultGraphURL {
		t.Errorf("graph_url = %q", cfg.Intune.GraphURL)
	}
}

// Hosts are case-insensitive: an upper-case default must still count as the
// default (so instance discovery stays on) and derive the same scopes.
func TestEndpointHostLowercased(t *testing.T) {
	cfg, err := Load(writeConfig(t, minimalIntune+
		"  authority_host: HTTPS://LOGIN.microsoftonline.com\n"+
		"  graph_url: https://Graph.Microsoft.com/Path/\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Intune.AuthorityHost != DefaultAuthorityHost {
		t.Errorf("authority_host = %q, want %q", cfg.Intune.AuthorityHost, DefaultAuthorityHost)
	}
	// Only scheme and host are case-insensitive; the path is kept as written.
	if cfg.Intune.GraphURL != "https://graph.microsoft.com/Path/" {
		t.Errorf("graph_url = %q", cfg.Intune.GraphURL)
	}
}

func TestEndpointRejectsQueryAndFragment(t *testing.T) {
	for _, val := range []string{"https://graph.microsoft.us/?x=1", "https://graph.microsoft.us/#frag"} {
		_, err := Load(writeConfig(t, minimalIntune+"  graph_url: \""+val+"\"\n"))
		if err == nil || !strings.Contains(err.Error(), "intune.graph_url") {
			t.Errorf("%s: want error naming intune.graph_url, got %v", val, err)
		}
	}
}

// The value may come from the environment, so the error names both sources.
func TestEndpointErrorNamesEnvVar(t *testing.T) {
	t.Setenv("INTUNE_GRAPH_URL", "http://insecure/")
	_, err := Load(writeConfig(t, minimalIntune))
	if err == nil || !strings.Contains(err.Error(), "INTUNE_GRAPH_URL") {
		t.Fatalf("want error naming INTUNE_GRAPH_URL, got %v", err)
	}
}

func TestAppIDMustBeGUID(t *testing.T) {
	for val, ok := range map[string]bool{
		"0000000a-0000-0000-c000-000000000000":  true,
		"0000000A-0000-0000-C000-000000000000":  true,
		"0000000a-0000-0000-c000-000000000000/": false,
		"x?y":                                   false,
		"abc":                                   false,
	} {
		_, err := Load(writeConfig(t, minimalIntune+"  app_id: \""+val+"\"\n"))
		if (err == nil) != ok {
			t.Errorf("app_id %q: err = %v, want ok=%v", val, err, ok)
		}
		if err != nil && !strings.Contains(err.Error(), "INTUNE_APP_ID") {
			t.Errorf("app_id %q: error %q should name INTUNE_APP_ID", val, err)
		}
	}
}

// Credentials in a URL would end up in logs and token scopes.
func TestEndpointRejectsUserinfo(t *testing.T) {
	_, err := Load(writeConfig(t, minimalIntune+"  graph_url: \"https://user:pass@graph.example/\"\n"))
	if err == nil || !strings.Contains(err.Error(), "intune.graph_url") {
		t.Fatalf("want error naming intune.graph_url, got %v", err)
	}
	if strings.Contains(err.Error(), "pass") {
		t.Fatalf("error leaks the password: %v", err)
	}
}

func TestLoadErrors(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Error("missing file: want an error")
	}
	if _, err := Load(writeConfig(t, "intune: [not, a, mapping]\n")); err == nil {
		t.Error("invalid YAML: want an error")
	}
}

// clearEnv blanks every variable Load reads, so the environment of the
// machine running the tests cannot change their outcome.
func clearEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"INTUNE_CLIENT_SECRET", "INTUNE_TENANT_ID", "INTUNE_CLIENT_ID",
		"SCEP_VALIDATE_SECRET", "SCEP_NOTIFY_SECRET",
		"INTUNE_AUTHORITY_HOST", "INTUNE_GRAPH_URL", "INTUNE_RESOURCE_URL", "INTUNE_APP_ID",
		"SCEP_ALLOW_UNSIGNED",
	} {
		t.Setenv(k, "")
	}
}

func TestEndpointRejectsUnparsableURL(t *testing.T) {
	clearEnv(t)
	t.Setenv("INTUNE_GRAPH_URL", "https://[::1")
	_, err := Load(writeConfig(t, "intune:\n  tenant_id: t\n  client_id: c\n  client_secret: s\n"))
	if err == nil || !strings.Contains(err.Error(), "intune.graph_url") {
		t.Fatalf("err = %v, want an error naming intune.graph_url", err)
	}
}

// logLines builds a logger from l writing to a temp file, logs one line at
// each of debug, info and warn, and returns the file's content.
func logLines(t *testing.T, l Logging) string {
	t.Helper()
	l.Output = filepath.Join(t.TempDir(), "bridge.log")
	log, closer, err := (&Config{Logging: l}).Logger()
	if err != nil {
		t.Fatalf("%+v: %v", l, err)
	}
	log.Debug("debug-line")
	log.Info("info-line")
	log.Warn("warn-line")
	if err := closer.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(l.Output)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Each level filters what it should and each format writes what it should.
func TestLoggerLevelsAndFormats(t *testing.T) {
	for _, tc := range []struct {
		level, format     string
		debug, info, warn bool
	}{
		{level: "debug", format: "json", debug: true, info: true, warn: true},
		{level: "", format: "", info: true, warn: true},
		{level: "INFO", format: "text", info: true, warn: true},
		{level: "warn", format: "json", warn: true},
		{level: "warning", format: "text", warn: true},
		{level: "error", format: "json"},
	} {
		out := logLines(t, Logging{Level: tc.level, Format: tc.format})
		got := []bool{strings.Contains(out, "debug-line"), strings.Contains(out, "info-line"), strings.Contains(out, "warn-line")}
		if want := []bool{tc.debug, tc.info, tc.warn}; !slices.Equal(got, want) {
			t.Errorf("level %q: logged debug/info/warn = %v, want %v", tc.level, got, want)
		}
		if isJSON := strings.HasPrefix(out, "{"); out != "" && isJSON != (tc.format != "text") {
			t.Errorf("format %q: output %q", tc.format, out)
		}
	}
}

// stdout and stderr need no closing, so Logger returns no closer for them.
func TestLoggerConsoleOutputs(t *testing.T) {
	for _, output := range []string{"stdout", "", "stderr"} {
		c := &Config{Logging: Logging{Output: output}}
		if log, closer, err := c.Logger(); err != nil || log == nil || closer != nil {
			t.Errorf("output %q: logger=%v closer=%v err=%v, want a logger and no closer", output, log, closer, err)
		}
	}
}

// The log file is appended to, not truncated, so a restart keeps earlier logs.
func TestLoggerAppends(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bridge.log")
	if err := os.WriteFile(path, []byte("earlier\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	log, closer, err := (&Config{Logging: Logging{Output: path}}).Logger()
	if err != nil {
		t.Fatal(err)
	}
	log.Info("later")
	_ = closer.Close()
	b, _ := os.ReadFile(path) //nolint:gosec // G304: the test's own temp file
	if !strings.HasPrefix(string(b), "earlier\n") || !strings.Contains(string(b), "later") {
		t.Fatalf("log file = %q, want the earlier line kept", b)
	}
}

func TestLoggerErrors(t *testing.T) {
	for name, l := range map[string]Logging{
		"unwritable output": {Output: filepath.Join(t.TempDir(), "no-such-dir", "bridge.log")},
		"invalid level":     {Output: "stdout", Level: "loud"},
		"invalid format":    {Output: "stdout", Format: "xml"},
	} {
		if _, _, err := (&Config{Logging: l}).Logger(); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

// An invalid level or format is reported before the log file is opened, so the
// error never leaves a file handle open (or creates an empty file).
func TestLoggerInvalidOptionsDoNotOpenFile(t *testing.T) {
	for _, l := range []Logging{{Level: "loud"}, {Format: "xml"}} {
		l.Output = filepath.Join(t.TempDir(), "bridge.log")
		if _, closer, err := (&Config{Logging: l}).Logger(); err == nil || closer != nil {
			t.Fatalf("%+v: closer=%v err=%v, want an error and no closer", l, closer, err)
		}
		if _, err := os.Stat(l.Output); !os.IsNotExist(err) {
			t.Errorf("%+v: log file created despite the error (stat err = %v)", l, err)
		}
	}
}

// INTUNE_AUTHORITY_HOST overrides the file, as the other endpoint variables do.
func TestAuthorityHostFromEnv(t *testing.T) {
	clearEnv(t)
	t.Setenv("INTUNE_AUTHORITY_HOST", "https://login.microsoftonline.us")
	cfg, err := Load(writeConfig(t, "intune:\n  tenant_id: t\n  client_id: c\n  client_secret: s\n  authority_host: https://file.example/\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Intune.AuthorityHost != "https://login.microsoftonline.us/" {
		t.Errorf("authority host = %q, want the env value, normalised", cfg.Intune.AuthorityHost)
	}
}

const intuneOnly = "intune:\n  tenant_id: t\n  client_id: c\n  client_secret: s\n"

// An empty webhook secret is anyone's signature, so it is refused unless the
// operator opts in, and the error says how.
func TestEmptyWebhookSecretRefused(t *testing.T) {
	for _, tc := range []struct {
		name, validate, notify string
		want                   []string
	}{
		{name: "both empty", want: []string{"webhook.notify_secret", "webhook.validate_secret"}},
		{name: "validate empty", notify: "c2VjcmV0", want: []string{"webhook.validate_secret"}},
		{name: "notify empty", validate: "c2VjcmV0", want: []string{"webhook.notify_secret"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearEnv(t)
			p := writeConfig(t, intuneOnly)
			t.Setenv("SCEP_VALIDATE_SECRET", tc.validate)
			t.Setenv("SCEP_NOTIFY_SECRET", tc.notify)
			_, err := Load(p)
			if err == nil {
				t.Fatal("want an error for an empty webhook secret")
			}
			for _, w := range append(tc.want, "webhook.allow_unsigned", "SCEP_ALLOW_UNSIGNED") {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("err = %v, want it to name %s", err, w)
				}
			}
		})
	}
}

// With the opt-in, from the file or the environment, empty secrets load.
func TestAllowUnsigned(t *testing.T) {
	for name, tc := range map[string]struct{ body, env string }{
		"file": {body: intuneOnly + "webhook:\n  allow_unsigned: true\n"},
		"env":  {body: intuneOnly, env: "true"},
	} {
		t.Run(name, func(t *testing.T) {
			clearEnv(t)
			p := writeConfig(t, tc.body)
			t.Setenv("SCEP_VALIDATE_SECRET", "")
			t.Setenv("SCEP_NOTIFY_SECRET", "")
			t.Setenv("SCEP_ALLOW_UNSIGNED", tc.env)
			cfg, err := Load(p)
			if err != nil {
				t.Fatal(err)
			}
			if !cfg.Webhook.AllowUnsigned {
				t.Error("AllowUnsigned = false, want true")
			}
		})
	}
}

// SCEP_ALLOW_UNSIGNED=false turns off an opt-in from the file, and a value that
// isn't a boolean is an error rather than a silent default.
func TestAllowUnsignedEnv(t *testing.T) {
	clearEnv(t)
	p := writeConfig(t, intuneOnly+"webhook:\n  allow_unsigned: true\n")
	t.Setenv("SCEP_VALIDATE_SECRET", "")
	t.Setenv("SCEP_NOTIFY_SECRET", "")
	t.Setenv("SCEP_ALLOW_UNSIGNED", "false")
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "webhook.validate_secret") {
		t.Errorf("SCEP_ALLOW_UNSIGNED=false: err = %v, want the empty secrets refused", err)
	}
	t.Setenv("SCEP_ALLOW_UNSIGNED", "yes please")
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "SCEP_ALLOW_UNSIGNED must be true or false") {
		t.Errorf("invalid SCEP_ALLOW_UNSIGNED: err = %v", err)
	}
}

// The allow_unsigned hint appears only when a webhook secret is what's
// missing, so it never suggests weakening authentication for another field.
func TestAllowUnsignedHintOnlyForSecrets(t *testing.T) {
	clearEnv(t)
	_, err := Load(writeConfig(t, "intune:\n  client_id: c\n  client_secret: s\n"))
	if err == nil || !strings.Contains(err.Error(), "intune.tenant_id") || strings.Contains(err.Error(), "allow_unsigned") {
		t.Fatalf("err = %v, want intune.tenant_id named without the allow_unsigned hint", err)
	}
}

// Defaults fill only what the file leaves empty: an explicit logging output
// and level are kept.
func TestLoggingDefaults(t *testing.T) {
	clearEnv(t)
	base := `
intune:
  tenant_id: "t"
  client_id: "c"
  client_secret: "s"
`
	cfg, err := Load(writeConfig(t, base))
	if err != nil {
		t.Fatal(err)
	}
	if l := cfg.Logging; l.Output != "stdout" || l.Format != "json" || l.Level != "info" {
		t.Errorf("defaults = %+v, want stdout/json/info", l)
	}
	cfg, err = Load(writeConfig(t, base+`
logging:
  output: stderr
  format: text
  level: debug
`))
	if err != nil {
		t.Fatal(err)
	}
	if l := cfg.Logging; l.Output != "stderr" || l.Format != "text" || l.Level != "debug" {
		t.Errorf("explicit = %+v, want stderr/text/debug", l)
	}
}
