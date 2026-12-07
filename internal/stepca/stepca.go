// Package stepca revokes certificates on step-ca with a JWK provisioner's
// one-time token, as `step ca revoke` does.
//
// step-ca accepts a revocation token from any of its provisioners; give the
// revoke command a provisioner of its own whose certificate template always
// fails, so its key can revoke but never issue (docs/revocation.md).
package stepca

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	// tokenLifetime is how long a revocation token is valid: long enough for a
	// clock a little behind step-ca's (it allows one minute), short enough to be
	// of no use once the request is done.
	tokenLifetime = 5 * time.Minute
	httpTimeout   = 30 * time.Second
	// maxFileBytes caps the key, password and root files.
	maxFileBytes = 64 << 10
	// maxResponseBytes caps step-ca's reply, a small JSON object.
	maxResponseBytes = 64 << 10
)

// Options configure a Client.
type Options struct {
	URL         string // step-ca's base URL, https; its host must be one of step-ca's dnsNames
	RootFile    string // PEM root(s) step-ca's TLS certificate chains to
	Provisioner string // the JWK provisioner's name, the token's issuer
	Key         *jose.JSONWebKey
}

// Client revokes certificates on one step-ca.
type Client struct {
	http        *http.Client
	revokeURL   string
	provisioner string
	signer      jose.Signer
}

// New checks opts and returns a Client trusting only opts.RootFile.
func New(opts Options) (*Client, error) {
	u, err := url.Parse(opts.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("stepca: the CA URL must be an absolute https URL without credentials, query or fragment: %q", opts.URL)
	}
	if opts.Provisioner == "" {
		return nil, errors.New("stepca: no provisioner name")
	}
	if opts.Key == nil {
		return nil, errors.New("stepca: no provisioner key")
	}
	pem, err := readFile(opts.RootFile)
	if err != nil {
		return nil, fmt.Errorf("stepca: root: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("stepca: root: no PEM certificate in %s", opts.RootFile)
	}
	alg := jose.SignatureAlgorithm(opts.Key.Algorithm)
	if alg == "" {
		alg = jose.ES256 // what `step ca provisioner add --create` makes
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: opts.Key},
		(&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		return nil, fmt.Errorf("stepca: provisioner key: %w", err)
	}
	return &Client{
		http: &http.Client{
			Timeout: httpTimeout,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			},
			// The token is in the body: never resend it to another address.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		revokeURL:   strings.TrimRight(opts.URL, "/") + "/1.0/revoke",
		provisioner: opts.Provisioner,
		signer:      signer,
	}, nil
}

// LoadKey decrypts a JWK provisioner's private key: the JWE (compact, as
// ca.json's encryptedKey holds it, or JSON, as `step crypto jwk create`
// writes it) in keyFile, with the password in passwordFile (surrounding
// whitespace trimmed).
func LoadKey(keyFile, passwordFile string) (*jose.JSONWebKey, error) {
	enc, err := readFile(keyFile)
	if err != nil {
		return nil, fmt.Errorf("stepca: key: %w", err)
	}
	// Nothing read from or about the password file goes into an error, which
	// is logged: only what went wrong.
	pw, err := readFile(passwordFile)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, errors.New("stepca: the password file doesn't exist")
	case errors.Is(err, fs.ErrPermission):
		return nil, errors.New("stepca: the password file can't be read: permission denied")
	case err != nil:
		return nil, errors.New("stepca: the password file can't be read")
	}
	pw = bytes.TrimSpace(pw)
	if len(pw) == 0 {
		return nil, errors.New("stepca: the password file is empty")
	}
	keyAlgs := []jose.KeyAlgorithm{jose.PBES2_HS256_A128KW, jose.PBES2_HS384_A192KW, jose.PBES2_HS512_A256KW}
	encs := []jose.ContentEncryption{jose.A128GCM, jose.A192GCM, jose.A256GCM}
	parse := jose.ParseEncryptedCompact
	if enc = bytes.TrimSpace(enc); bytes.HasPrefix(enc, []byte("{")) {
		parse = jose.ParseEncryptedJSON
	}
	obj, err := parse(string(enc), keyAlgs, encs)
	if err != nil {
		return nil, fmt.Errorf("stepca: key: %s is not a password-encrypted JWE: %w", keyFile, err)
	}
	// The errors below never wrap the cause: it comes from the password and
	// the decrypted private key, and errors are logged.
	plain, err := obj.Decrypt(pw)
	if err != nil {
		return nil, fmt.Errorf("stepca: key: can't decrypt %s: wrong password, or not a provisioner key", keyFile)
	}
	var key jose.JSONWebKey
	if json.Unmarshal(plain, &key) != nil {
		return nil, fmt.Errorf("stepca: key: %s doesn't decrypt to a JWK", keyFile)
	}
	if key.IsPublic() {
		return nil, fmt.Errorf("stepca: key: %s holds a public key, not the provisioner's private key", keyFile)
	}
	if key.KeyID == "" {
		// step-ca finds a JWK provisioner by "<name>:<kid>".
		return nil, fmt.Errorf("stepca: key: %s has no key ID (kid)", keyFile)
	}
	return &key, nil
}

func readFile(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: operator-supplied path
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxFileBytes {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxFileBytes)
	}
	return b, nil
}

// revokeRequest is step-ca's /1.0/revoke body.
type revokeRequest struct {
	Serial     string `json:"serial"`
	OTT        string `json:"ott"`
	ReasonCode int    `json:"reasonCode"`
	Reason     string `json:"reason"`
	Passive    bool   `json:"passive"`
}

// Error is step-ca's refusal of a revocation.
type Error struct {
	Status  int
	Message string
}

func (e *Error) Error() string {
	return fmt.Sprintf("stepca: revoke: HTTP %d: %s", e.Status, e.Message)
}

// AlreadyRevoked reports whether step-ca refused because the certificate is
// already revoked.
func (e *Error) AlreadyRevoked() bool {
	return e.Status == http.StatusBadRequest && strings.Contains(e.Message, "already revoked")
}

// Revoke revokes the certificate with serial (decimal, as step-ca stores it),
// with reason code 0 (unspecified) and reason as its text. A refusal from
// step-ca is an *Error; any other error means the request may not have
// reached it.
func (c *Client) Revoke(ctx context.Context, serial, reason string) error {
	ott, err := c.token(serial)
	if err != nil {
		return err
	}
	body, err := json.Marshal(revokeRequest{Serial: serial, OTT: ott, Reason: reason, Passive: true})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.revokeURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("stepca: revoke: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	rb, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return fmt.Errorf("stepca: revoke: %w", err)
	}
	if resp.StatusCode == http.StatusOK {
		return nil
	}
	var reply struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(rb, &reply) != nil || reply.Message == "" {
		reply.Message = strings.TrimSpace(string(rb))
	}
	return &Error{Status: resp.StatusCode, Message: reply.Message}
}

// token returns a one-time token authorizing the revocation of serial: issued
// by the provisioner, for step-ca's revoke endpoint, with the serial as
// subject. The key ID header comes from the key.
func (c *Client) token(serial string) (string, error) {
	id := make([]byte, 32)
	if _, err := rand.Read(id); err != nil {
		return "", err
	}
	now := time.Now()
	tok, err := jwt.Signed(c.signer).Claims(jwt.Claims{
		Issuer:    c.provisioner,
		Subject:   serial,
		Audience:  jwt.Audience{c.revokeURL},
		ID:        hex.EncodeToString(id),
		IssuedAt:  jwt.NewNumericDate(now),
		NotBefore: jwt.NewNumericDate(now),
		Expiry:    jwt.NewNumericDate(now.Add(tokenLifetime)),
	}).Serialize()
	if err != nil {
		return "", fmt.Errorf("stepca: sign token: %w", err)
	}
	return tok, nil
}
