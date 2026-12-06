// Package config defines the webhook-bridge configuration and its validation.
package config

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/KerckhoffsLabs/scep-intune/internal/intune"
	"github.com/KerckhoffsLabs/scep-intune/internal/webhook"
)

// Logging configures where and how the server emits logs.
type Logging struct {
	// Output is "stdout", "stderr", or a file path. A file is opened for
	// append and created if absent.
	Output string `yaml:"output"`
	// Format is "json" (default) or "text".
	Format string `yaml:"format"`
	// Level is "debug", "info" (default), "warn", or "error".
	Level string `yaml:"level"`
}

// TLS configures the optional HTTPS listener.
type TLS struct {
	Enabled bool   `yaml:"enabled"`
	Cert    string `yaml:"cert"`
	Key     string `yaml:"key"`
	// ClientCA is a PEM bundle of the CA(s) that issue step-ca's own TLS
	// certificate (normally the step-ca root). When set, every connection must
	// present a client certificate chaining to it (mutual TLS). step-ca sends
	// its TLS certificate to webhook servers unless the webhook was created
	// with --disable-tls-client-auth.
	ClientCA string `yaml:"client_ca"`
	// ClientDNSNames, when set, additionally requires the client certificate
	// to carry at least one of these DNS SANs (step-ca's "dnsNames").
	ClientDNSNames []string `yaml:"client_dns_names"`
	// MinVersion is "1.3" (default) or "1.2". step-ca is a Go client and
	// always negotiates TLS 1.3; lower it only for a TLS-terminating proxy
	// that cannot.
	MinVersion string `yaml:"min_version"`
}

// Server configures the HTTP(S) listener.
type Server struct {
	Listen string `yaml:"listen"`
	TLS    TLS    `yaml:"tls"`
}

// Webhook holds the secrets used to verify step-ca's signed webhook requests
// (X-Smallstep-Signature). step-ca generates a distinct secret per webhook,
// so the SCEPCHALLENGE (/validate) and NOTIFYING (/notify) endpoints each
// have their own.
type Webhook struct {
	// base64 HMAC-SHA256 keys. Prefer the *_file variants or the env vars
	// SCEP_VALIDATE_SECRET(_FILE) / SCEP_NOTIFY_SECRET(_FILE).
	ValidateSecret     string `yaml:"validate_secret"`
	ValidateSecretFile string `yaml:"validate_secret_file"`
	NotifySecret       string `yaml:"notify_secret"`
	NotifySecretFile   string `yaml:"notify_secret_file"`
	// MaxRequestAge bounds how far step-ca's signed request timestamp may be
	// from the bridge's clock, in either direction, limiting the replay window
	// of a captured request. Default 5m.
	MaxRequestAge time.Duration `yaml:"max_request_age"`
	// AllowUnsigned lets a secret be empty. step-ca then signs with an
	// empty key, which anyone can reproduce, so that endpoint is not
	// authenticated at all. It exists for ca.json-managed provisioners,
	// which cannot store a webhook secret, on a trusted network only.
	// Env SCEP_ALLOW_UNSIGNED.
	AllowUnsigned bool `yaml:"allow_unsigned"`

	validateKey, notifyKey []byte
}

// Intune authentication methods (intune.auth).
const (
	// AuthClientSecret authenticates with an Entra app client secret.
	AuthClientSecret = "client_secret"
	// AuthWorkloadIdentity exchanges a Kubernetes service account token (or
	// any OIDC token in a file) for an Entra token via a federated identity
	// credential: no long-lived secret is stored.
	AuthWorkloadIdentity = "workload_identity"
)

// Intune configures the Entra identity and the Microsoft endpoints.
type Intune struct {
	// Auth is "client_secret" (default) or "workload_identity".
	Auth string `yaml:"auth"`

	TenantID         string `yaml:"tenant_id"`
	ClientID         string `yaml:"client_id"`
	ClientSecret     string `yaml:"client_secret"`
	ClientSecretFile string `yaml:"client_secret_file"`
	// FederatedTokenFile is the projected service account token used with
	// auth: workload_identity. Defaults to AZURE_FEDERATED_TOKEN_FILE, which
	// the Azure workload identity webhook sets.
	FederatedTokenFile string `yaml:"federated_token_file"`
	CallerInfo         string `yaml:"caller_info"`

	// Microsoft endpoints, mirroring the values Microsoft's reference SCEP
	// validation library makes configurable. The defaults target the
	// commercial cloud; override them for another Microsoft cloud or a mock.
	AuthorityHost string `yaml:"authority_host"` // Entra sign-in host
	GraphURL      string `yaml:"graph_url"`      // Graph base URL and scope base
	ResourceURL   string `yaml:"resource_url"`   // Intune token scope base
	AppID         string `yaml:"app_id"`         // Intune service principal app ID
}

// StepCA is how the revoke command reaches step-ca and proves itself to it:
// with a one-time token signed by a JWK provisioner's key.
type StepCA struct {
	// URL is step-ca's base URL (https). Its host must be one of step-ca's
	// dnsNames: the token is for <url>/1.0/revoke.
	URL string `yaml:"url"`
	// Root is the PEM root step-ca's TLS certificate chains to.
	Root string `yaml:"root"`
	// Provisioner is the JWK provisioner's name.
	Provisioner string `yaml:"provisioner"`
	// KeyFile holds the provisioner's encrypted private key (a JWE, as
	// ca.json's encryptedKey), and PasswordFile the password that decrypts it.
	KeyFile      string `yaml:"key_file"`
	PasswordFile string `yaml:"password_file"`
}

// Revoke configures `step-intune revoke`, which carries out Intune's
// certificate revocation requests on step-ca. The bridge ignores it.
type Revoke struct {
	// IssuerName is the issuing CA's common name, as the bridge reports it to
	// Intune: only requests for this CA's certificates are downloaded.
	IssuerName string `yaml:"issuer_name"`
	// MaxRequests is the most requests one run handles (1 to 500, default 100).
	MaxRequests int    `yaml:"max_requests"`
	StepCA      StepCA `yaml:"stepca"`
}

// Config is the bridge configuration, loaded from YAML with env overrides.
// The revoke command reads the same format (LoadRevoke).
type Config struct {
	Server  Server  `yaml:"server"`
	Webhook Webhook `yaml:"webhook"`
	Logging Logging `yaml:"logging"`
	Intune  Intune  `yaml:"intune"`
	Revoke  Revoke  `yaml:"revoke"`

	// forRevoke selects the revoke command's checks: its own settings are
	// required, the bridge's server and webhook settings are not.
	forRevoke bool
}

// DefaultMaxRevocationRequests is the default revoke.max_requests.
const DefaultMaxRevocationRequests = 100

// Default Microsoft endpoints (commercial cloud).
const (
	DefaultAuthorityHost = "https://login.microsoftonline.com/"
	DefaultGraphURL      = "https://graph.microsoft.com/"
	DefaultResourceURL   = "https://api.manage.microsoft.com/"
	DefaultAppID         = "0000000a-0000-0000-c000-000000000000"
)

// Config keys of the webhook secrets, as errors name them.
const (
	keyValidateSecret = "webhook.validate_secret"
	keyNotifySecret   = "webhook.notify_secret" //nolint:gosec // G101: a config key name, not a credential
)

// DefaultMaxRequestAge is the default webhook.max_request_age.
const DefaultMaxRequestAge = webhook.DefaultMaxRequestAge

// maxSecretFileBytes caps a secret file read: secrets are a few hundred bytes.
const maxSecretFileBytes = 64 << 10

// Load reads and validates a YAML config file, applying defaults and env
// overrides. Unknown keys are an error, so a misspelt setting (for example a
// secret's key) cannot be silently ignored.
func Load(path string) (*Config, error) {
	return load(path, false)
}

// LoadRevoke reads and validates a config file for the revoke command: the
// intune, logging and revoke sections. Server and webhook settings are not
// required.
func LoadRevoke(path string) (*Config, error) {
	return load(path, true)
}

func load(path string, forRevoke bool) (*Config, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: the path is the operator's own --config flag
	if err != nil {
		return nil, err
	}
	cfg := &Config{forRevoke: forRevoke}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("config: %w", err)
	}
	if err := noFurtherDocuments(dec); err != nil {
		return nil, fmt.Errorf("config: %s must hold exactly one YAML document (remove any later \"---\" section)", path)
	}
	if err := cfg.applyEnv(); err != nil {
		return nil, err
	}
	cfg.applyDefaults()
	if err := cfg.resolveSecretFiles(); err != nil {
		return nil, err
	}
	cfg.normaliseEndpoints()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// noFurtherDocuments reports an error if dec holds another document with any
// content: it would be silently ignored. Empty documents (a bare trailing
// "---", as templating often leaves) hold nothing and are allowed; an explicit
// "null" or "~" is content.
func noFurtherDocuments(dec *yaml.Decoder) error {
	for {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if len(doc.Content) != 1 || doc.Content[0].Tag != "!!null" || doc.Content[0].Value != "" {
			return errors.New("config: more than one YAML document")
		}
	}
}

func (c *Config) applyDefaults() {
	for _, d := range []struct {
		dst *string
		val string
	}{
		{&c.Server.Listen, ":8080"},
		{&c.Server.TLS.MinVersion, "1.3"},
		{&c.Intune.CallerInfo, "step-ca-scep"},
		{&c.Intune.Auth, AuthClientSecret},
		{&c.Intune.AuthorityHost, DefaultAuthorityHost},
		{&c.Intune.GraphURL, DefaultGraphURL},
		{&c.Intune.ResourceURL, DefaultResourceURL},
		{&c.Intune.AppID, DefaultAppID},
		{&c.Logging.Output, "stdout"},
		{&c.Logging.Format, "json"},
		{&c.Logging.Level, "info"},
	} {
		if *d.dst == "" {
			*d.dst = d.val
		}
	}
	if c.Revoke.MaxRequests == 0 {
		c.Revoke.MaxRequests = DefaultMaxRevocationRequests
	}
	if c.Webhook.MaxRequestAge == 0 {
		c.Webhook.MaxRequestAge = DefaultMaxRequestAge
	}
	if c.Intune.Auth == AuthWorkloadIdentity {
		c.applyWorkloadIdentityEnv()
	}
}

// applyWorkloadIdentityEnv fills the workload identity settings the bridge's
// own config leaves unset from the variables the Azure workload identity
// webhook injects into the pod.
func (c *Config) applyWorkloadIdentityEnv() {
	for _, d := range []struct {
		dst *string
		env string
	}{
		{&c.Intune.TenantID, "AZURE_TENANT_ID"},
		{&c.Intune.ClientID, "AZURE_CLIENT_ID"},
		{&c.Intune.FederatedTokenFile, "AZURE_FEDERATED_TOKEN_FILE"},
	} {
		if *d.dst == "" {
			*d.dst = os.Getenv(d.env)
		}
	}
}

// normaliseEndpoints lower-cases each endpoint URL's scheme and host (both are
// case-insensitive) and makes it end with exactly one slash, so derived values
// ("<url>.default", "<url>v1.0/...") and comparisons with the defaults are
// correct however the URL was written. Values that don't parse as absolute URLs
// are left for Validate to reject.
func (c *Config) normaliseEndpoints() {
	for _, p := range []*string{&c.Intune.AuthorityHost, &c.Intune.GraphURL, &c.Intune.ResourceURL} {
		if u, err := url.Parse(*p); err == nil && u.Scheme != "" && u.Host != "" {
			u.Scheme = strings.ToLower(u.Scheme)
			u.Host = strings.ToLower(u.Host)
			*p = u.String()
		}
		*p = strings.TrimRight(*p, "/") + "/"
	}
}

// envOverrides maps each environment variable to the field it overrides. A
// variable overrides the file only when it is non-empty.
func (c *Config) envOverrides() []struct {
	env string
	dst *string
} {
	return []struct {
		env string
		dst *string
	}{
		{"INTUNE_AUTH", &c.Intune.Auth},
		{"INTUNE_TENANT_ID", &c.Intune.TenantID},
		{"INTUNE_CLIENT_ID", &c.Intune.ClientID},
		{"INTUNE_CLIENT_SECRET", &c.Intune.ClientSecret},
		{"INTUNE_CLIENT_SECRET_FILE", &c.Intune.ClientSecretFile},
		{"INTUNE_FEDERATED_TOKEN_FILE", &c.Intune.FederatedTokenFile},
		{"SCEP_VALIDATE_SECRET", &c.Webhook.ValidateSecret},
		{"SCEP_VALIDATE_SECRET_FILE", &c.Webhook.ValidateSecretFile},
		{"SCEP_NOTIFY_SECRET", &c.Webhook.NotifySecret},
		{"SCEP_NOTIFY_SECRET_FILE", &c.Webhook.NotifySecretFile},
		{"INTUNE_AUTHORITY_HOST", &c.Intune.AuthorityHost},
		{"INTUNE_GRAPH_URL", &c.Intune.GraphURL},
		{"INTUNE_RESOURCE_URL", &c.Intune.ResourceURL},
		{"INTUNE_APP_ID", &c.Intune.AppID},
	}
}

func (c *Config) applyEnv() error {
	if v := os.Getenv("SCEP_ALLOW_UNSIGNED"); v != "" {
		allow, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("config: SCEP_ALLOW_UNSIGNED must be true or false: %q", v)
		}
		c.Webhook.AllowUnsigned = allow
	}
	for _, o := range c.envOverrides() {
		if v := os.Getenv(o.env); v != "" {
			*o.dst = v
		}
	}
	return nil
}

// resolveSecretFiles reads each secret given as a file (for example a mounted
// Kubernetes Secret or a Secrets Store CSI volume). A secret set both inline
// and as a file is ambiguous and refused. Surrounding whitespace, such as the
// trailing newline most tools write, is trimmed.
func (c *Config) resolveSecretFiles() error {
	for _, s := range []struct {
		key        string
		value      *string
		file       string
		envs, envf string
	}{
		{keyValidateSecret, &c.Webhook.ValidateSecret, c.Webhook.ValidateSecretFile, "SCEP_VALIDATE_SECRET", "SCEP_VALIDATE_SECRET_FILE"},
		{keyNotifySecret, &c.Webhook.NotifySecret, c.Webhook.NotifySecretFile, "SCEP_NOTIFY_SECRET", "SCEP_NOTIFY_SECRET_FILE"},
		{"intune.client_secret", &c.Intune.ClientSecret, c.Intune.ClientSecretFile, "INTUNE_CLIENT_SECRET", "INTUNE_CLIENT_SECRET_FILE"},
	} {
		if s.file == "" {
			continue
		}
		if *s.value != "" {
			return fmt.Errorf("config: %s is set both inline (%s or env %s) and as a file (%s_file or env %s); set one",
				s.key, s.key, s.envs, s.key, s.envf)
		}
		v, err := readSecretFile(s.file)
		if err != nil {
			return fmt.Errorf("config: %s_file: %w", s.key, err)
		}
		*s.value = v
	}
	return nil
}

func readSecretFile(path string) (string, error) {
	f, err := os.Open(path) //nolint:gosec // G304: operator-supplied secret path
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxSecretFileBytes+1))
	if err != nil {
		return "", err
	}
	if len(b) > maxSecretFileBytes {
		return "", fmt.Errorf("%s is larger than %d bytes", path, maxSecretFileBytes)
	}
	v := strings.TrimSpace(string(b))
	if v == "" {
		return "", fmt.Errorf("%s is empty", path)
	}
	return v, nil
}

// Validate returns an error describing the first class of problem found:
// missing required fields (all listed), then invalid values.
func (c *Config) Validate() error {
	if c.Intune.Auth != AuthClientSecret && c.Intune.Auth != AuthWorkloadIdentity {
		return fmt.Errorf("config: intune.auth (env INTUNE_AUTH) must be %q or %q: %q",
			AuthClientSecret, AuthWorkloadIdentity, c.Intune.Auth)
	}
	if missing := c.missingFields(); len(missing) > 0 {
		err := fmt.Errorf("config: missing required fields: %v", missing)
		if slices.ContainsFunc(missing, func(f string) bool { return strings.HasPrefix(f, "webhook.") }) {
			err = fmt.Errorf("%w (an empty webhook secret disables authentication: "+
				"set webhook.allow_unsigned (env SCEP_ALLOW_UNSIGNED) to accept that on a trusted network)", err)
		}
		return err
	}

	checks := []func() error{c.validateAuth, c.validateTLS, c.validateWebhook, c.validateEndpoints}
	if c.forRevoke {
		checks = []func() error{c.validateAuth, c.validateEndpoints, c.validateRevoke}
	}
	for _, check := range checks {
		if err := check(); err != nil {
			return err
		}
	}
	return nil
}

// validateAuth refuses a credential that the chosen intune.auth would ignore.
func (c *Config) validateAuth() error {
	if c.Intune.Auth == AuthWorkloadIdentity && c.Intune.ClientSecret != "" {
		return errors.New("config: intune.client_secret must be empty with intune.auth: workload_identity " +
			"(remove it, and INTUNE_CLIENT_SECRET, from the deployment)")
	}
	if c.Intune.Auth == AuthClientSecret && c.Intune.FederatedTokenFile != "" {
		return errors.New("config: intune.federated_token_file is set but intune.auth is client_secret; " +
			"set intune.auth: workload_identity to use it")
	}
	return nil
}

func (c *Config) validateTLS() error {
	t := c.Server.TLS
	if !t.Enabled && (t.ClientCA != "" || len(t.ClientDNSNames) > 0) {
		return errors.New("config: server.tls.client_ca and client_dns_names require server.tls.enabled")
	}
	if len(t.ClientDNSNames) > 0 && t.ClientCA == "" {
		return errors.New("config: server.tls.client_dns_names requires server.tls.client_ca")
	}
	if t.MinVersion != "1.2" && t.MinVersion != "1.3" {
		return fmt.Errorf("config: server.tls.min_version must be \"1.2\" or \"1.3\": %q", t.MinVersion)
	}
	return nil
}

func (c *Config) validateWebhook() error {
	if err := c.decodeWebhookKeys(); err != nil {
		return err
	}
	if c.Webhook.MaxRequestAge < 30*time.Second || c.Webhook.MaxRequestAge > time.Hour {
		return fmt.Errorf("config: webhook.max_request_age must be between 30s and 1h: %s", c.Webhook.MaxRequestAge)
	}
	return nil
}

func (c *Config) validateEndpoints() error {
	for _, e := range []struct{ key, env, val string }{
		{"intune.authority_host", "INTUNE_AUTHORITY_HOST", c.Intune.AuthorityHost},
		{"intune.graph_url", "INTUNE_GRAPH_URL", c.Intune.GraphURL},
		{"intune.resource_url", "INTUNE_RESOURCE_URL", c.Intune.ResourceURL},
	} {
		if err := checkHTTPSURL(e.key, e.env, e.val); err != nil {
			return err
		}
	}
	// app_id goes into the discovery URL path; a typo or stray character would
	// silently query another Graph resource.
	if !guidPattern.MatchString(c.Intune.AppID) {
		return fmt.Errorf("config: intune.app_id (env INTUNE_APP_ID) must be a GUID: %q", c.Intune.AppID)
	}
	return nil
}

func (c *Config) validateRevoke() error {
	if n := c.Revoke.MaxRequests; n < 1 || n > intune.MaxRevocationRequests {
		return fmt.Errorf("config: revoke.max_requests must be between 1 and %d: %d", intune.MaxRevocationRequests, n)
	}
	u, err := url.Parse(c.Revoke.StepCA.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return errors.New("config: revoke.stepca.url must be an absolute https URL without credentials, query or fragment")
	}
	return nil
}

// missingFields returns the required fields that are empty, sorted.
func (c *Config) missingFields() []string {
	// An admin-managed step-ca provisioner has a real per-webhook secret. A
	// ca.json-managed one cannot store a secret (the field is json:"-") and
	// signs with an empty key, which anyone can reproduce: allowed only when
	// the operator says so explicitly, and main warns about it.
	secretsRequired := !c.Webhook.AllowUnsigned && !c.forRevoke
	r := c.Revoke
	var missing []string
	for _, f := range []struct {
		name, val string
		required  bool
	}{
		{"intune.tenant_id", c.Intune.TenantID, true},
		{"intune.client_id", c.Intune.ClientID, true},
		{"intune.client_secret", c.Intune.ClientSecret, c.Intune.Auth == AuthClientSecret},
		{"intune.federated_token_file", c.Intune.FederatedTokenFile, c.Intune.Auth == AuthWorkloadIdentity},
		{"server.tls.cert", c.Server.TLS.Cert, c.Server.TLS.Enabled},
		{"server.tls.key", c.Server.TLS.Key, c.Server.TLS.Enabled},
		{keyValidateSecret, c.Webhook.ValidateSecret, secretsRequired},
		{keyNotifySecret, c.Webhook.NotifySecret, secretsRequired},
		{"revoke.issuer_name", r.IssuerName, c.forRevoke},
		{"revoke.stepca.url", r.StepCA.URL, c.forRevoke},
		{"revoke.stepca.root", r.StepCA.Root, c.forRevoke},
		{"revoke.stepca.provisioner", r.StepCA.Provisioner, c.forRevoke},
		{"revoke.stepca.key_file", r.StepCA.KeyFile, c.forRevoke},
		{"revoke.stepca.password_file", r.StepCA.PasswordFile, c.forRevoke},
	} {
		if f.required && f.val == "" {
			missing = append(missing, f.name)
		}
	}
	slices.Sort(missing)
	return missing
}

// decodeWebhookKeys decodes both webhook secrets; startup fails on one that is
// not base64. Whether a secret may be empty is decided by missingFields
// (webhook.allow_unsigned).
func (c *Config) decodeWebhookKeys() error {
	keys := make([][]byte, 2)
	for i, s := range []struct{ key, env, val string }{
		{keyValidateSecret, "SCEP_VALIDATE_SECRET", c.Webhook.ValidateSecret},
		{keyNotifySecret, "SCEP_NOTIFY_SECRET", c.Webhook.NotifySecret},
	} {
		k, err := base64.StdEncoding.DecodeString(s.val)
		if err != nil {
			return fmt.Errorf("config: %s (env %s) must be base64, as printed by `step ca provisioner webhook add`", s.key, s.env)
		}
		keys[i] = k
	}
	c.Webhook.validateKey, c.Webhook.notifyKey = keys[0], keys[1]
	return nil
}

// WebhookKeys returns the decoded HMAC keys for /validate and /notify. They
// are set by a successful Validate (and so Load).
func (c *Config) WebhookKeys() (validate, notify []byte) {
	return c.Webhook.validateKey, c.Webhook.notifyKey
}

var guidPattern = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)

// checkHTTPSURL reports an error unless val is an absolute https URL with a
// host and no credentials, query or fragment (scopes and paths are appended to
// it, and it is logged). The error names both the YAML key and the env var,
// since either may have set it, and never repeats a password.
func checkHTTPSURL(key, env, val string) error {
	u, err := url.Parse(val)
	if err != nil {
		return fmt.Errorf("config: %s (env %s) must be an absolute https URL", key, env)
	}
	if u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return fmt.Errorf("config: %s (env %s) must be an absolute https URL without credentials, query or fragment: %q",
			key, env, u.Redacted())
	}
	return nil
}

// Logger builds an *slog.Logger from the logging config. When Output is a file
// path, the file is opened for append (created if absent) and returned so the
// caller controls its lifetime; for stdout/stderr the returned closer is nil.
func (c *Config) Logger() (*slog.Logger, io.Closer, error) {
	var level slog.Level
	switch strings.ToLower(c.Logging.Level) {
	case "debug":
		level = slog.LevelDebug
	case "info", "":
		level = slog.LevelInfo
	case "warn", "warning":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		return nil, nil, fmt.Errorf("config: invalid logging.level %q", c.Logging.Level)
	}
	opts := &slog.HandlerOptions{Level: level}

	var newHandler func(io.Writer, *slog.HandlerOptions) slog.Handler
	switch strings.ToLower(c.Logging.Format) {
	case "json", "":
		newHandler = func(w io.Writer, o *slog.HandlerOptions) slog.Handler { return slog.NewJSONHandler(w, o) }
	case "text":
		newHandler = func(w io.Writer, o *slog.HandlerOptions) slog.Handler { return slog.NewTextHandler(w, o) }
	default:
		return nil, nil, fmt.Errorf("config: invalid logging.format %q", c.Logging.Format)
	}

	// Open the file last, once the options are known to be valid, so an error
	// never leaves it open.
	var w io.Writer
	var closer io.Closer
	switch c.Logging.Output {
	case "stdout", "":
		w = os.Stdout
	case "stderr":
		w = os.Stderr
	default:
		f, err := os.OpenFile(c.Logging.Output, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640) //nolint:gosec // G302: group-readable for log shippers
		if err != nil {
			return nil, nil, fmt.Errorf("config: open log file %q: %w", c.Logging.Output, err)
		}
		w, closer = f, f
	}
	return slog.New(newHandler(w, opts)), closer, nil
}
