package stepca

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const cryptoSHA256 = crypto.SHA256

var base64URL = base64.RawURLEncoding.EncodeToString

const testPassword = "correct horse battery staple"

// newKey returns a P-256 JWK with a key ID, as `step ca provisioner add --create`
// makes, and writes it encrypted with testPassword (compact JWE, as ca.json's
// encryptedKey holds it) to a file whose path it returns.
func newKey(t *testing.T) (*jose.JSONWebKey, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk := &jose.JSONWebKey{Key: priv, Algorithm: string(jose.ES256), Use: "sig"}
	tp, err := jwk.Thumbprint(cryptoSHA256)
	if err != nil {
		t.Fatal(err)
	}
	jwk.KeyID = base64URL(tp)
	b, err := json.Marshal(jwk)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := jose.NewEncrypter(jose.A256GCM, jose.Recipient{Algorithm: jose.PBES2_HS256_A128KW, Key: []byte(testPassword), PBES2Count: 4096},
		(&jose.EncrypterOptions{}).WithContentType("jwk+json"))
	if err != nil {
		t.Fatal(err)
	}
	obj, err := enc.Encrypt(b)
	if err != nil {
		t.Fatal(err)
	}
	compact, err := obj.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return jwk, writeFile(t, "key.jwe", compact)
}

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// fakeCA is a TLS server answering /1.0/revoke like step-ca: it checks the token
// with the provisioner's public key, then answers with status and message.
type fakeCA struct {
	*httptest.Server
	rootFile string
	pub      jose.JSONWebKey
	status   int
	message  string

	body   revokeRequest
	claims jwt.Claims
	kid    string
	typ    string
}

func newFakeCA(t *testing.T, pub jose.JSONWebKey) *fakeCA {
	t.Helper()
	ca := &fakeCA{pub: pub, status: http.StatusOK}
	ca.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/1.0/revoke" || r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "unexpected request", http.StatusTeapot)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&ca.body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		tok, err := jwt.ParseSigned(ca.body.OTT, []jose.SignatureAlgorithm{jose.ES256})
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		ca.kid = tok.Headers[0].KeyID
		ca.typ, _ = tok.Headers[0].ExtraHeaders[jose.HeaderType].(string)
		if err := tok.Claims(ca.pub.Key, &ca.claims); err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(ca.status)
		if ca.status == http.StatusOK {
			_, _ = w.Write([]byte(`{"status":"ok"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": ca.status, "message": ca.message})
	}))
	t.Cleanup(ca.Close)
	ca.rootFile = writeFile(t, "root_ca.crt",
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Certificate().Raw})))
	return ca
}

func newClient(t *testing.T, ca *fakeCA, keyFile string) *Client {
	t.Helper()
	key, err := LoadKey(keyFile, writeFile(t, "password", testPassword+"\n"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(Options{URL: ca.URL, RootFile: ca.rootFile, Provisioner: "intune-revoke", Key: key})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestRevokeSendsAProvisionerToken(t *testing.T) {
	jwk, keyFile := newKey(t)
	ca := newFakeCA(t, jwk.Public())
	c := newClient(t, ca, keyFile)

	before := time.Now()
	if err := c.Revoke(context.Background(), "123456789", "revoked at Intune's request"); err != nil {
		t.Fatal(err)
	}
	if ca.body.Serial != "123456789" || !ca.body.Passive || ca.body.ReasonCode != 0 || ca.body.Reason != "revoked at Intune's request" {
		t.Errorf("body = %+v", ca.body)
	}
	cl := ca.claims
	if cl.Issuer != "intune-revoke" {
		t.Errorf("iss = %q, want the provisioner's name", cl.Issuer)
	}
	if cl.Subject != "123456789" {
		t.Errorf("sub = %q, want the serial", cl.Subject)
	}
	if want := (jwt.Audience{ca.URL + "/1.0/revoke"}); len(cl.Audience) != 1 || cl.Audience[0] != want[0] {
		t.Errorf("aud = %v, want %v", cl.Audience, want)
	}
	if cl.ID == "" {
		t.Error("no jti: step-ca uses it to refuse a replayed token")
	}
	if ca.kid != jwk.KeyID {
		t.Errorf("kid = %q, want %q: step-ca finds the provisioner by <iss>:<kid>", ca.kid, jwk.KeyID)
	}
	if ca.typ != "JWT" {
		t.Errorf("typ = %q", ca.typ)
	}
	// Short-lived, valid now, and within step-ca's one-minute leeway.
	if cl.NotBefore == nil || cl.Expiry == nil || cl.IssuedAt == nil {
		t.Fatalf("nbf/exp/iat missing: %+v", cl)
	}
	if exp := cl.Expiry.Time(); exp.Before(before) || exp.After(before.Add(6*time.Minute)) {
		t.Errorf("exp = %v", exp)
	}
}

func TestEachTokenIsUnique(t *testing.T) {
	jwk, keyFile := newKey(t)
	ca := newFakeCA(t, jwk.Public())
	c := newClient(t, ca, keyFile)
	ids := map[string]bool{}
	for range 3 {
		if err := c.Revoke(context.Background(), "1", ""); err != nil {
			t.Fatal(err)
		}
		ids[ca.claims.ID] = true
	}
	if len(ids) != 3 {
		t.Fatalf("token IDs repeat: %v", ids)
	}
}

func TestURLTrailingSlash(t *testing.T) {
	jwk, keyFile := newKey(t)
	ca := newFakeCA(t, jwk.Public())
	key, err := LoadKey(keyFile, writeFile(t, "password", testPassword))
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(Options{URL: ca.URL + "/", RootFile: ca.rootFile, Provisioner: "p", Key: key})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Revoke(context.Background(), "1", ""); err != nil {
		t.Fatal(err)
	}
	if ca.claims.Audience[0] != ca.URL+"/1.0/revoke" {
		t.Errorf("aud = %v", ca.claims.Audience)
	}
}

func TestRevokeErrorCarriesStatusAndMessage(t *testing.T) {
	jwk, keyFile := newKey(t)
	ca := newFakeCA(t, jwk.Public())
	ca.status, ca.message = http.StatusBadRequest, "certificate with serial number '1' is already revoked"
	c := newClient(t, ca, keyFile)

	err := c.Revoke(context.Background(), "1", "")
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("err = %v, want *Error", err)
	}
	if e.Status != http.StatusBadRequest || e.Message != ca.message {
		t.Errorf("error = %+v", e)
	}
	if !e.AlreadyRevoked() {
		t.Error("AlreadyRevoked() = false")
	}
	if !strings.Contains(err.Error(), "already revoked") {
		t.Errorf("message = %q", err)
	}

	ca.status, ca.message = http.StatusUnauthorized, "unauthorized"
	err = c.Revoke(context.Background(), "1", "")
	if !errors.As(err, &e) || e.Status != http.StatusUnauthorized || e.AlreadyRevoked() {
		t.Errorf("err = %v", err)
	}
}

// The CA's certificate must chain to the configured root: another root is
// refused before any token is sent.
func TestRevokeRefusesAnUntrustedCA(t *testing.T) {
	jwk, keyFile := newKey(t)
	ca := newFakeCA(t, jwk.Public())
	key, err := LoadKey(keyFile, writeFile(t, "password", testPassword))
	if err != nil {
		t.Fatal(err)
	}
	// Every httptest TLS server shares one certificate: make another root.
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Other Root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	other := writeFile(t, "other.crt", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	c, err := New(Options{URL: ca.URL, RootFile: other, Provisioner: "p", Key: key})
	if err != nil {
		t.Fatal(err)
	}
	err = c.Revoke(context.Background(), "1", "")
	var e *Error
	if err == nil || errors.As(err, &e) {
		t.Fatalf("err = %v, want a TLS error", err)
	}
	if ca.body.OTT != "" {
		t.Fatal("a token reached the untrusted server")
	}
}

func TestLoadKeyWrongPassword(t *testing.T) {
	_, keyFile := newKey(t)
	if _, err := LoadKey(keyFile, writeFile(t, "password", "wrong")); err == nil {
		t.Fatal("no error")
	}
}

func TestLoadKeyRefusesAPublicKey(t *testing.T) {
	jwk, _ := newKey(t)
	pub := jwk.Public()
	b, _ := json.Marshal(pub)
	enc, _ := jose.NewEncrypter(jose.A256GCM, jose.Recipient{Algorithm: jose.PBES2_HS256_A128KW, Key: []byte(testPassword), PBES2Count: 4096}, nil)
	obj, _ := enc.Encrypt(b)
	s, _ := obj.CompactSerialize()
	if _, err := LoadKey(writeFile(t, "pub.jwe", s), writeFile(t, "password", testPassword)); err == nil {
		t.Fatal("a public key was accepted")
	}
}

func TestLoadKeyFiles(t *testing.T) {
	_, keyFile := newKey(t)
	pw := writeFile(t, "password", testPassword)
	for name, args := range map[string][2]string{
		"no key file":      {filepath.Join(t.TempDir(), "missing"), pw},
		"no password file": {keyFile, filepath.Join(t.TempDir(), "missing")},
		"empty password":   {keyFile, writeFile(t, "empty", "\n")},
		"not a JWE":        {writeFile(t, "key", "not a jwe"), pw},
	} {
		if _, err := LoadKey(args[0], args[1]); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestNewChecksOptions(t *testing.T) {
	jwk, keyFile := newKey(t)
	ca := newFakeCA(t, jwk.Public())
	key, err := LoadKey(keyFile, writeFile(t, "password", testPassword))
	if err != nil {
		t.Fatal(err)
	}
	for name, o := range map[string]Options{
		"http URL":       {URL: "http://ca.example", RootFile: ca.rootFile, Provisioner: "p", Key: key},
		"no provisioner": {URL: ca.URL, RootFile: ca.rootFile, Key: key},
		"no key":         {URL: ca.URL, RootFile: ca.rootFile, Provisioner: "p"},
		"no root":        {URL: ca.URL, RootFile: filepath.Join(t.TempDir(), "missing"), Provisioner: "p", Key: key},
		"root not PEM":   {URL: ca.URL, RootFile: writeFile(t, "root", "nope"), Provisioner: "p", Key: key},
	} {
		if _, err := New(o); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

// `step crypto jwk create` writes the encrypted key in JWE JSON serialization.
func TestLoadKeyJSONSerialization(t *testing.T) {
	jwk, _ := newKey(t)
	b, err := json.Marshal(jwk)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := jose.NewEncrypter(jose.A256GCM, jose.Recipient{Algorithm: jose.PBES2_HS256_A128KW, Key: []byte(testPassword), PBES2Count: 4096}, nil)
	if err != nil {
		t.Fatal(err)
	}
	obj, err := enc.Encrypt(b)
	if err != nil {
		t.Fatal(err)
	}
	key, err := LoadKey(writeFile(t, "key.json", "\n"+obj.FullSerialize()+"\n"), writeFile(t, "password", testPassword))
	if err != nil {
		t.Fatal(err)
	}
	if key.KeyID != jwk.KeyID || key.IsPublic() {
		t.Fatalf("key = %+v", key)
	}
}

// Errors are logged: they never carry the password or the decrypted key.
func TestLoadKeyErrorsCarryNoSecret(t *testing.T) {
	_, keyFile := newKey(t)
	if _, err := LoadKey(keyFile, writeFile(t, "password", "hunter2-wrong")); err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("wrong password: err = %v", err)
	}
	// Encrypted with the right password, but not a JWK: the plaintext must not leak.
	enc, _ := jose.NewEncrypter(jose.A256GCM, jose.Recipient{Algorithm: jose.PBES2_HS256_A128KW, Key: []byte(testPassword), PBES2Count: 4096}, nil)
	obj, _ := enc.Encrypt([]byte(`{"kty":"EC","d":"secret-d-value"`))
	s, _ := obj.CompactSerialize()
	_, err := LoadKey(writeFile(t, "key", s), writeFile(t, "password", testPassword))
	if err == nil || strings.Contains(err.Error(), "secret-d-value") || strings.Contains(err.Error(), testPassword) {
		t.Fatalf("not a JWK: err = %v", err)
	}
}
