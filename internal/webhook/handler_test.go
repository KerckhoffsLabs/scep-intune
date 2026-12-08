package webhook

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/KerckhoffsLabs/step-intune/internal/intune"
)

type fakeIntune struct {
	validateErr error
	notifyErr   error
	lastCert    *x509.Certificate
	calls       []string
	lastTxn     string
	lastCSR     []byte
	lastHResult int32
	lastDesc    string
}

func (f *fakeIntune) Validate(_ context.Context, txn string, csr []byte) error {
	f.calls = append(f.calls, "validate")
	f.lastTxn, f.lastCSR = txn, csr
	return f.validateErr
}

func (f *fakeIntune) NotifySuccess(_ context.Context, txn string, csr []byte, cert *x509.Certificate) error {
	f.calls = append(f.calls, "success")
	f.lastTxn, f.lastCSR, f.lastCert = txn, csr, cert
	return f.notifyErr
}

func (f *fakeIntune) NotifyFailure(_ context.Context, txn string, csr []byte, hResult int32, desc string) error {
	f.calls = append(f.calls, "failure")
	f.lastTxn, f.lastCSR, f.lastHResult, f.lastDesc = txn, csr, hResult, desc
	return f.notifyErr
}

var (
	validateSecret = bytes.Repeat([]byte{'v'}, 64)
	notifySecret   = bytes.Repeat([]byte{'n'}, 64)
	testNow        = time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
)

// newHandlerWith builds a handler from opts, filling in the test secrets and a
// fixed clock where opts leaves them unset.
func newHandlerWith(t *testing.T, v Validator, opts Options) http.Handler {
	t.Helper()
	if opts.ValidateSecret == nil && !opts.AllowUnsigned {
		opts.ValidateSecret = validateSecret
	}
	if opts.NotifySecret == nil && !opts.AllowUnsigned {
		opts.NotifySecret = notifySecret
	}
	if opts.Now == nil {
		opts.Now = func() time.Time { return testNow }
	}
	h, err := New(v, opts)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// newHandler builds a handler with the test secrets and a fixed clock.
func newHandler(t *testing.T, v Validator) http.Handler {
	t.Helper()
	return newHandlerWith(t, v, Options{})
}

// testCSR is a real DER PKCS#10 request.
var testCSR = func() []byte {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "dev"}}, key)
	if err != nil {
		panic(err)
	}
	return der
}()

// signRaw signs body with secret, as step-ca does, for a POST to path.
func signRaw(secret []byte, path string, body []byte) *http.Request {
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, path, bytes.NewReader(body))
	req.Header.Set("X-Smallstep-Signature", hex.EncodeToString(mac.Sum(nil)))
	return req
}

// signedWith signs body (with a timestamp added unless it has one) for path.
func signedWith(secret []byte, path string, body map[string]any) *http.Request {
	if _, ok := body["timestamp"]; !ok {
		body["timestamp"] = testNow
	}
	b, _ := json.Marshal(body)
	return signRaw(secret, path, b)
}

// signed signs body with the secret step-ca would use for path.
func signed(path string, body map[string]any) *http.Request {
	secret := validateSecret
	if path == "/notify" {
		secret = notifySecret
	}
	return signedWith(secret, path, body)
}

// allowed decodes a {"allow": ...} reply, failing the test on any other body.
func allowed(t *testing.T, rec *httptest.ResponseRecorder) bool {
	t.Helper()
	var resp response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("body %q is not a webhook response: %v", rec.Body.String(), err)
	}
	return resp.Allow
}

func do(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

func TestValidateAllow(t *testing.T) {
	fi := &fakeIntune{}
	rec := do(newHandler(t, fi), signed("/validate", map[string]any{
		"x509CertificateRequest": map[string]any{"raw": testCSR},
		"scepTransactionID":      "txn-1",
	}))
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d", rec.Code)
	}
	var resp response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.Allow {
		t.Error("allow = false, want true")
	}
	if fi.lastTxn != "txn-1" || !bytes.Equal(fi.lastCSR, testCSR) {
		t.Errorf("txn=%q csr=%q", fi.lastTxn, fi.lastCSR)
	}
}

func TestValidateRejectedDenies(t *testing.T) {
	fi := &fakeIntune{validateErr: fmt.Errorf("%w: ChallengeExpired", intune.ErrRejected)}
	rec := do(newHandler(t, fi), signed("/validate", map[string]any{
		"x509CertificateRequest": map[string]any{"raw": testCSR},
		"scepTransactionID":      "txn-2",
	}))
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d, want 200 with allow=false", rec.Code)
	}
	var resp response
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.Allow {
		t.Error("allow = true, want false on rejection")
	}
}

func TestValidateTransientErrorIs502(t *testing.T) {
	fi := &fakeIntune{validateErr: fmt.Errorf("intune: returned HTTP 503")}
	rec := do(newHandler(t, fi), signed("/validate", map[string]any{
		"x509CertificateRequest": map[string]any{"raw": testCSR},
		"scepTransactionID":      "txn-3",
	}))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("code = %d, want 502 on transient error", rec.Code)
	}
}

func TestInvalidSignatureRejected(t *testing.T) {
	fi := &fakeIntune{}
	req := signed("/validate", map[string]any{"scepTransactionID": "x"})
	req.Header.Set("X-Smallstep-Signature", "deadbeef") // tamper
	rec := do(newHandler(t, fi), req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("code = %d, want 401", rec.Code)
	}
	if len(fi.calls) != 0 {
		t.Errorf("intune called despite bad signature: %v", fi.calls)
	}
}

func TestNotifyFailureWhenNoCert(t *testing.T) {
	fi := &fakeIntune{}
	rec := do(newHandler(t, fi), signed("/notify", map[string]any{
		"x509CertificateRequest": map[string]any{"raw": []byte("csr")},
		"scepTransactionID":      "txn-4",
		"scepErrorCode":          -2147024809,
		"scepErrorDescription":   "boom",
	}))
	if rec.Code != http.StatusOK || !allowed(t, rec) {
		t.Fatalf("code = %d body %q, want 200 with allow=true", rec.Code, rec.Body.String())
	}
	if got := strings.Join(fi.calls, ","); got != "failure" {
		t.Fatalf("calls = %s, want failure", got)
	}
	if fi.lastTxn != "txn-4" || string(fi.lastCSR) != "csr" || fi.lastHResult != -2147024809 || fi.lastDesc != "boom" {
		t.Errorf("txn=%q csr=%q hResult=%d desc=%q, want txn-4, csr, -2147024809, boom", fi.lastTxn, fi.lastCSR, fi.lastHResult, fi.lastDesc)
	}
}

// An empty certificate is no certificate: step-ca reports a failure.
func TestNotifyEmptyCertIsFailure(t *testing.T) {
	fi := &fakeIntune{}
	rec := do(newHandler(t, fi), signed("/notify", map[string]any{
		"x509Certificate":   map[string]any{"raw": []byte{}},
		"scepTransactionID": "txn-12",
		"scepErrorCode":     2,
	}))
	if rec.Code != http.StatusOK || !allowed(t, rec) {
		t.Fatalf("code = %d body %q, want 200 with allow=true", rec.Code, rec.Body.String())
	}
	if got := strings.Join(fi.calls, ","); got != "failure" {
		t.Errorf("calls = %s, want failure", got)
	}
}

// step-ca's SCEP error code is an int (0 on every failure step-ca v0.30 reports); Intune's hResult is an int32. A value
// out of range must not wrap around into an unrelated code.
func TestHResult(t *testing.T) {
	for in, want := range map[int]int32{
		// 0 and positive values are success codes in the HRESULT convention
		// (0 is S_OK): a failure is never reported with one.
		0:                 hResultFail,
		2:                 hResultFail,
		math.MaxInt32:     hResultFail,
		-2147024809:       -2147024809, // E_INVALIDARG, a failure code, kept
		-1:                -1,
		math.MinInt32:     math.MinInt32,
		math.MaxInt32 + 1: hResultFail,
		math.MinInt32 - 1: hResultFail,
	} {
		if got := hResult(in); got != want {
			t.Errorf("hResult(%d) = %d, want %d", in, got, want)
		}
	}
}

// testCertDER returns a self-signed certificate, as step-ca's NOTIFYING webhook
// carries the issued one.
func testCertDER(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "device"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestNotifySuccessWithCert(t *testing.T) {
	fi := &fakeIntune{}
	rec := do(newHandler(t, fi), signed("/notify", map[string]any{
		"x509CertificateRequest": map[string]any{"raw": []byte("csr")},
		"x509Certificate":        map[string]any{"raw": testCertDER(t)},
		"scepTransactionID":      "txn-5",
	}))
	if rec.Code != http.StatusOK || !allowed(t, rec) {
		t.Fatalf("code = %d body %q, want 200 with allow=true", rec.Code, rec.Body.String())
	}
	if got := strings.Join(fi.calls, ","); got != "success" {
		t.Fatalf("calls = %s, want success", got)
	}
	if fi.lastTxn != "txn-5" || string(fi.lastCSR) != "csr" || fi.lastCert == nil || fi.lastCert.SerialNumber.Int64() != 42 {
		t.Errorf("txn=%q csr=%q cert=%v", fi.lastTxn, fi.lastCSR, fi.lastCert)
	}
}

// A certificate step-ca sends must parse; Intune is not told anything otherwise.
func TestNotifyInvalidCertificate(t *testing.T) {
	fi := &fakeIntune{}
	rec := do(newHandler(t, fi), signed("/notify", map[string]any{
		"x509Certificate":   map[string]any{"raw": []byte("not a certificate")},
		"scepTransactionID": "txn-6",
	}))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("code = %d, want 400", rec.Code)
	}
	if len(fi.calls) != 0 {
		t.Errorf("intune called for an invalid certificate: %v", fi.calls)
	}
}

// An Intune failure while notifying is a 502, so step-ca records the failure.
func TestNotifyUpstreamErrorIs502(t *testing.T) {
	for name, body := range map[string]map[string]any{
		"success": {"x509Certificate": map[string]any{"raw": testCertDER(t)}, "scepTransactionID": "txn-7"},
		"failure": {"scepTransactionID": "txn-8", "scepErrorCode": 2},
	} {
		t.Run(name, func(t *testing.T) {
			fi := &fakeIntune{notifyErr: errors.New("intune: returned HTTP 503")}
			if rec := do(newHandler(t, fi), signed("/notify", body)); rec.Code != http.StatusBadGateway {
				t.Fatalf("code = %d, want 502", rec.Code)
			}
		})
	}
}

// /notify is verified with its own secret: a request signed with the
// /validate secret is refused.
func TestNotifyUsesItsOwnSecret(t *testing.T) {
	fi := &fakeIntune{}
	rec := do(newHandler(t, fi), signedWith(validateSecret, "/notify", map[string]any{"scepTransactionID": "txn-9"}))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("code = %d, want 401", rec.Code)
	}
	if len(fi.calls) != 0 {
		t.Errorf("intune called despite the wrong secret: %v", fi.calls)
	}
}

func TestValidateMissingCSR(t *testing.T) {
	fi := &fakeIntune{}
	for name, body := range map[string]map[string]any{
		"absent": {"scepTransactionID": "txn-10"},
		"empty":  {"scepTransactionID": "txn-11", "x509CertificateRequest": map[string]any{"raw": []byte{}}},
	} {
		t.Run(name, func(t *testing.T) {
			if rec := do(newHandler(t, fi), signed("/validate", body)); rec.Code != http.StatusBadRequest {
				t.Fatalf("code = %d, want 400", rec.Code)
			}
		})
	}
	if len(fi.calls) != 0 {
		t.Errorf("intune called without a CSR: %v", fi.calls)
	}
}

func TestOnlyPOST(t *testing.T) {
	for _, path := range []string{"/validate", "/notify"} {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, path, nil)
		if rec := do(newHandler(t, &fakeIntune{}), req); rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("GET %s: code = %d, want 405", path, rec.Code)
		}
	}
}

// A correctly signed body that isn't JSON is a 400, not a crash or an allow.
func TestInvalidJSONBody(t *testing.T) {
	req := signRaw(validateSecret, "/validate", []byte("{not json"))
	fi := &fakeIntune{}
	if rec := do(newHandler(t, fi), req); rec.Code != http.StatusBadRequest {
		t.Fatalf("code = %d, want 400", rec.Code)
	}
	if len(fi.calls) != 0 {
		t.Errorf("intune called for an invalid body: %v", fi.calls)
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("connection reset") }

func TestBodyReadError(t *testing.T) {
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/validate", failingReader{})
	if rec := do(newHandler(t, &fakeIntune{}), req); rec.Code != http.StatusBadRequest {
		t.Fatalf("code = %d, want 400", rec.Code)
	}
}

func TestMissingSignatureRejected(t *testing.T) {
	req := signed("/validate", map[string]any{"scepTransactionID": "x"})
	req.Header.Del("X-Smallstep-Signature")
	if rec := do(newHandler(t, &fakeIntune{}), req); rec.Code != http.StatusUnauthorized {
		t.Fatalf("code = %d, want 401", rec.Code)
	}
}

func TestHealthz(t *testing.T) {
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/healthz", nil)
	if rec := do(newHandler(t, &fakeIntune{}), req); rec.Code != http.StatusOK {
		t.Fatalf("code = %d, want 200", rec.Code)
	}
}

// /validate is verified with its own secret: a request signed with the
// /notify secret is refused, so holding the NOTIFYING secret cannot forge an
// allow.
func TestValidateUsesItsOwnSecret(t *testing.T) {
	fi := &fakeIntune{}
	rec := do(newHandler(t, fi), signedWith(notifySecret, "/validate", map[string]any{
		"x509CertificateRequest": map[string]any{"raw": testCSR},
		"scepTransactionID":      "txn-13",
	}))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("code = %d, want 401", rec.Code)
	}
	if len(fi.calls) != 0 {
		t.Errorf("intune called despite the wrong secret: %v", fi.calls)
	}
}

// Every refusal is fail-closed: no error response, whatever its cause, carries
// "allow": true.
func TestErrorResponsesNeverAllow(t *testing.T) {
	badSig := signed("/validate", map[string]any{"scepTransactionID": "x"})
	badSig.Header.Set("X-Smallstep-Signature", "deadbeef")
	noSig := signed("/validate", map[string]any{"scepTransactionID": "x"})
	noSig.Header.Del("X-Smallstep-Signature")
	csr := func() map[string]any {
		return map[string]any{"x509CertificateRequest": map[string]any{"raw": testCSR}, "scepTransactionID": "txn"}
	}
	upstream := errors.New("intune: returned HTTP 503")

	for _, tc := range []struct {
		name string
		fake *fakeIntune
		req  *http.Request
		code int
	}{
		{"bad signature", &fakeIntune{}, badSig, http.StatusUnauthorized},
		{"stale", &fakeIntune{}, signed("/validate", map[string]any{"timestamp": testNow.Add(-time.Hour), "scepTransactionID": "x"}), http.StatusUnauthorized},
		{"unparseable CSR", &fakeIntune{}, signed("/validate", map[string]any{"x509CertificateRequest": map[string]any{"raw": []byte("csr")}, "scepTransactionID": "x"}), http.StatusBadRequest},
		{"too large", &fakeIntune{}, httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/validate", bytes.NewReader(make([]byte, maxBody+1))), http.StatusRequestEntityTooLarge},
		{"no signature", &fakeIntune{}, noSig, http.StatusUnauthorized},
		{"GET", &fakeIntune{}, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/validate", nil), http.StatusMethodNotAllowed},
		{"invalid JSON", &fakeIntune{}, signRaw(validateSecret, "/validate", []byte("{")), http.StatusBadRequest},
		{"body read error", &fakeIntune{}, httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/validate", failingReader{}), http.StatusBadRequest},
		{"missing CSR", &fakeIntune{}, signed("/validate", map[string]any{"scepTransactionID": "txn"}), http.StatusBadRequest},
		{"validate upstream error", &fakeIntune{validateErr: upstream}, signed("/validate", csr()), http.StatusBadGateway},
		{"invalid certificate", &fakeIntune{}, signed("/notify", map[string]any{"x509Certificate": map[string]any{"raw": []byte("x")}, "scepTransactionID": "txn"}), http.StatusBadRequest},
		{"notify upstream error", &fakeIntune{notifyErr: upstream}, signed("/notify", csr()), http.StatusBadGateway},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := do(newHandler(t, tc.fake), tc.req)
			if rec.Code != tc.code {
				t.Fatalf("code = %d, want %d", rec.Code, tc.code)
			}
			if body := rec.Body.String(); strings.Contains(strings.ReplaceAll(body, " ", ""), `"allow":true`) {
				t.Errorf("error response allows: %q", body)
			}
		})
	}
}

// The log reports the outcome Intune was actually told: an empty certificate is
// a failure there, so it must not be logged as a success.
func TestNotifyLogsOutcome(t *testing.T) {
	for name, tc := range map[string]struct {
		cert any
		want string
	}{
		"certificate":       {cert: map[string]any{"raw": testCertDER(t)}, want: `"success":true`},
		"empty certificate": {cert: map[string]any{"raw": []byte{}}, want: `"success":false`},
		"no certificate":    {want: `"success":false`},
	} {
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			body := map[string]any{"scepTransactionID": "txn-13"}
			if tc.cert != nil {
				body["x509Certificate"] = tc.cert
			}
			rec := do(newHandlerWith(t, &fakeIntune{}, Options{Log: slog.New(slog.NewJSONHandler(&buf, nil))}), signed("/notify", body))
			if rec.Code != http.StatusOK {
				t.Fatalf("code = %d body %q", rec.Code, rec.Body.String())
			}
			if !strings.Contains(buf.String(), tc.want) {
				t.Errorf("log lacks %s:\n%s", tc.want, buf.String())
			}
		})
	}
}

// An empty secret leaves its endpoint unauthenticated, so New refuses it unless
// the operator opted in with AllowUnsigned.
func TestNewRefusesEmptySecrets(t *testing.T) {
	for name, opts := range map[string]Options{
		"empty validate": {ValidateSecret: nil, NotifySecret: notifySecret},
		"empty notify":   {ValidateSecret: validateSecret, NotifySecret: []byte{}},
	} {
		if _, err := New(&fakeIntune{}, opts); err == nil {
			t.Errorf("%s: New accepted an empty secret", name)
		}
		opts.AllowUnsigned = true
		if _, err := New(&fakeIntune{}, opts); err != nil {
			t.Errorf("%s with AllowUnsigned: %v", name, err)
		}
	}
}

// An empty key must never verify, even if a caller bypassed New, unless the
// empty key was explicitly allowed.
func TestVerifySignatureEmptySecret(t *testing.T) {
	body := []byte(`{}`)
	mac := hmac.New(sha256.New, nil)
	mac.Write(body)
	sig := hex.EncodeToString(mac.Sum(nil))
	if verifySignature(nil, body, sig, false) {
		t.Fatal("signature with an empty key verified")
	}
	if !verifySignature(nil, body, sig, true) {
		t.Fatal("empty-key signature refused although allowed")
	}
}

// Under AllowUnsigned, an endpoint with an empty secret accepts step-ca's
// empty-key signature, while the endpoint that has a secret still requires it.
func TestAllowUnsignedEndpoint(t *testing.T) {
	fi := &fakeIntune{}
	h := newHandlerWith(t, fi, Options{ValidateSecret: validateSecret, NotifySecret: nil, AllowUnsigned: true})
	if rec := do(h, signedWith(nil, "/notify", map[string]any{"scepTransactionID": "txn"})); rec.Code != http.StatusOK {
		t.Fatalf("unsigned /notify: code = %d, want 200", rec.Code)
	}
	rec := do(h, signedWith(nil, "/validate", map[string]any{
		"x509CertificateRequest": map[string]any{"raw": testCSR}, "scepTransactionID": "txn",
	}))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("empty-key /validate with a secret configured: code = %d, want 401", rec.Code)
	}
	if got := strings.Join(fi.calls, ","); got != "failure" {
		t.Errorf("calls = %s, want failure", got)
	}
}

// A signature must be a full HMAC-SHA256: a truncated one never verifies.
func TestTruncatedSignatureRejected(t *testing.T) {
	req := signed("/validate", map[string]any{"x509CertificateRequest": map[string]any{"raw": testCSR}, "scepTransactionID": "x"})
	req.Header.Set("X-Smallstep-Signature", req.Header.Get("X-Smallstep-Signature")[:32])
	if rec := do(newHandler(t, &fakeIntune{}), req); rec.Code != http.StatusUnauthorized {
		t.Fatalf("code = %d, want 401", rec.Code)
	}
}

func TestStaleOrMissingTimestampRejected(t *testing.T) {
	for name, ts := range map[string]any{
		"too old":    testNow.Add(-DefaultMaxRequestAge - time.Second),
		"in future":  testNow.Add(DefaultMaxRequestAge + time.Second),
		"missing":    nil,
		"zero value": time.Time{},
	} {
		t.Run(name, func(t *testing.T) {
			fi := &fakeIntune{}
			rec := do(newHandler(t, fi), signed("/validate", map[string]any{
				"timestamp":              ts,
				"x509CertificateRequest": map[string]any{"raw": testCSR},
				"scepTransactionID":      "txn",
			}))
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("code = %d, want 401", rec.Code)
			}
			if len(fi.calls) != 0 {
				t.Errorf("intune called: %v", fi.calls)
			}
		})
	}
}

func TestTimestampWindowBoundaries(t *testing.T) {
	for name, tc := range map[string]struct {
		maxAge time.Duration
		ts     time.Time
		want   int
	}{
		"default, just inside past":   {0, testNow.Add(-DefaultMaxRequestAge + time.Second), http.StatusOK},
		"default, just inside future": {0, testNow.Add(DefaultMaxRequestAge - time.Second), http.StatusOK},
		"default, exactly at limit":   {0, testNow.Add(-DefaultMaxRequestAge), http.StatusOK},
		"custom, outside":             {time.Minute, testNow.Add(-time.Minute - time.Second), http.StatusUnauthorized},
		"custom, inside":              {time.Minute, testNow.Add(-time.Minute + time.Second), http.StatusOK},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHandlerWith(t, &fakeIntune{}, Options{MaxRequestAge: tc.maxAge})
			rec := do(h, signed("/validate", map[string]any{
				"timestamp":              tc.ts,
				"x509CertificateRequest": map[string]any{"raw": testCSR},
				"scepTransactionID":      "txn",
			}))
			if rec.Code != tc.want {
				t.Fatalf("code = %d, want %d", rec.Code, tc.want)
			}
		})
	}
}

func TestMethodAndPathRestricted(t *testing.T) {
	h := newHandler(t, &fakeIntune{})
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/validate", http.StatusMethodNotAllowed},
		{http.MethodPost, "/healthz", http.StatusMethodNotAllowed},
		{http.MethodPost, "/validate/", http.StatusNotFound},
		{http.MethodGet, "/healthz", http.StatusOK},
	} {
		rec := do(h, httptest.NewRequestWithContext(context.Background(), tc.method, tc.path, nil))
		if rec.Code != tc.want {
			t.Errorf("%s %s = %d, want %d", tc.method, tc.path, rec.Code, tc.want)
		}
		if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s %s: missing Cache-Control: no-store or X-Content-Type-Options: nosniff", tc.method, tc.path)
		}
	}
}

func TestOversizedBodyRejected(t *testing.T) {
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/validate",
		bytes.NewReader(make([]byte, maxBody+1)))
	rec := do(newHandler(t, &fakeIntune{}), req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("code = %d, want 413", rec.Code)
	}
}

// Both endpoints require a transaction ID: Intune can't match a notification
// without one.
func TestNotifyRequiresTransactionID(t *testing.T) {
	for name, body := range map[string]map[string]any{
		"success": {"x509Certificate": map[string]any{"raw": testCertDER(t)}},
		"failure": {"scepErrorCode": 2},
	} {
		fi := &fakeIntune{}
		rec := do(newHandler(t, fi), signed("/notify", body))
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "scepTransactionID") {
			t.Errorf("%s: code = %d body %q, want 400 naming scepTransactionID", name, rec.Code, rec.Body.String())
		}
		if len(fi.calls) != 0 {
			t.Errorf("%s: intune called: %v", name, fi.calls)
		}
	}
}

func TestValidateRequiresParseableCSRAndTransactionID(t *testing.T) {
	for name, body := range map[string]map[string]any{
		"garbage csr":    {"x509CertificateRequest": map[string]any{"raw": []byte("csr")}, "scepTransactionID": "t"},
		"no transaction": {"x509CertificateRequest": map[string]any{"raw": testCSR}},
	} {
		fi := &fakeIntune{}
		rec := do(newHandler(t, fi), signed("/validate", body))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: code = %d, want 400", name, rec.Code)
		}
		if len(fi.calls) != 0 {
			t.Errorf("%s: intune called: %v", name, fi.calls)
		}
	}
}

// step-ca reports every SCEP failure with error code 0, which is S_OK, a success
// code, in the HRESULT convention: Intune is sent E_FAIL instead.
func TestNotifyFailureWithoutErrorCodeIsEFail(t *testing.T) {
	fi := &fakeIntune{}
	rec := do(newHandler(t, fi), signed("/notify", map[string]any{
		"scepTransactionID":    "txn-14",
		"scepErrorDescription": "signing failed",
	}))
	if rec.Code != http.StatusOK || strings.Join(fi.calls, ",") != "failure" {
		t.Fatalf("code = %d calls = %v, want 200 and a failure notification", rec.Code, fi.calls)
	}
	if fi.lastHResult != hResultFail {
		t.Errorf("hResult = %d, want E_FAIL (%d)", fi.lastHResult, hResultFail)
	}
}

// logsOf runs req through a handler with v and returns its JSON log lines.
func logsOf(t *testing.T, v Validator, req *http.Request) []map[string]any {
	t.Helper()
	var buf bytes.Buffer
	do(newHandlerWith(t, v, Options{Log: slog.New(slog.NewJSONHandler(&buf, nil))}), req)
	var lines []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("log line %q: %v", l, err)
		}
		lines = append(lines, m)
	}
	return lines
}

// lineWith returns the log line whose msg is msg.
func lineWith(t *testing.T, lines []map[string]any, msg string) map[string]any {
	t.Helper()
	for _, l := range lines {
		if l["msg"] == msg {
			return l
		}
	}
	t.Fatalf("no %q log line in %v", msg, lines)
	return nil
}

// Every validate outcome names the device (the CSR's subject) and how long
// Intune took, so a slow or refusing Intune shows in the logs.
func TestValidateLogsDeviceAndDuration(t *testing.T) {
	for msg, v := range map[string]*fakeIntune{
		"intune validated challenge": {},
		"intune rejected challenge":  {validateErr: fmt.Errorf("%w: bad", intune.ErrRejected)},
		"intune validate error":      {validateErr: errors.New("HTTP 500")},
	} {
		t.Run(msg, func(t *testing.T) {
			l := lineWith(t, logsOf(t, v, signed("/validate", map[string]any{
				"scepTransactionID":      "txn-20",
				"x509CertificateRequest": map[string]any{"raw": testCSR},
			})), msg)
			if l["subject"] != "CN=dev" {
				t.Errorf("subject = %v", l["subject"])
			}
			if _, ok := l["duration_ms"].(float64); !ok {
				t.Errorf("duration_ms = %v", l["duration_ms"])
			}
		})
	}
}

// A success notification logs the certificate as Intune receives it: decimal
// serial (as the revocation logs print it), thumbprint, subject, expiry.
func TestNotifySuccessLogsCertificate(t *testing.T) {
	for msg, v := range map[string]*fakeIntune{
		"intune notified":     {},
		"intune notify error": {notifyErr: errors.New("HTTP 400")},
	} {
		t.Run(msg, func(t *testing.T) {
			der := testCertDER(t)
			cert, _ := x509.ParseCertificate(der)
			l := lineWith(t, logsOf(t, v, signed("/notify", map[string]any{
				"scepTransactionID": "txn-21",
				"x509Certificate":   map[string]any{"raw": der},
			})), msg)
			sum := sha1.Sum(der) //nolint:gosec // the thumbprint Intune uses
			want := map[string]any{
				"serial":     "42",
				"thumbprint": strings.ToUpper(strings.Join(hexBytes(sum[:]), ":")),
				"subject":    "CN=device",
				"not_after":  cert.NotAfter.UTC().Format(time.RFC3339),
			}
			for k, w := range want {
				if l[k] != w {
					t.Errorf("%s = %v, want %v", k, l[k], w)
				}
			}
			if _, ok := l["duration_ms"].(float64); !ok {
				t.Errorf("duration_ms = %v", l["duration_ms"])
			}
		})
	}
}

// A failure notification logs step-ca's reason and the device it was for.
func TestNotifyFailureLogsReason(t *testing.T) {
	l := lineWith(t, logsOf(t, &fakeIntune{}, signed("/notify", map[string]any{
		"scepTransactionID":      "txn-22",
		"x509CertificateRequest": map[string]any{"raw": testCSR},
		"scepErrorCode":          2,
		"scepErrorDescription":   "error when signing new certificate: key is disabled",
	})), "intune notified")
	if l["success"] != false || l["subject"] != "CN=dev" ||
		l["scep_error_description"] != "error when signing new certificate: key is disabled" || l["scep_error_code"] != float64(2) {
		t.Errorf("log = %v", l)
	}
}

func hexBytes(b []byte) []string {
	out := make([]string, len(b))
	for i, x := range b {
		out[i] = fmt.Sprintf("%02x", x)
	}
	return out
}
