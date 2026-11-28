package webhook

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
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

	"github.com/KerckhoffsLabs/scep-intune/internal/intune"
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

var testSecret = []byte("test-secret")

func signed(path string, body any) *http.Request {
	b, _ := json.Marshal(body)
	mac := hmac.New(sha256.New, testSecret)
	mac.Write(b)
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, path, bytes.NewReader(b))
	req.Header.Set("X-Smallstep-Signature", hex.EncodeToString(mac.Sum(nil)))
	return req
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
	rec := do(New(fi, testSecret, testSecret, nil), signed("/validate", map[string]any{
		"x509CertificateRequest": map[string]any{"raw": []byte("csr")},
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
	if fi.lastTxn != "txn-1" || string(fi.lastCSR) != "csr" {
		t.Errorf("txn=%q csr=%q", fi.lastTxn, fi.lastCSR)
	}
}

func TestValidateRejectedDenies(t *testing.T) {
	fi := &fakeIntune{validateErr: fmt.Errorf("%w: ChallengeExpired", intune.ErrRejected)}
	rec := do(New(fi, testSecret, testSecret, nil), signed("/validate", map[string]any{
		"x509CertificateRequest": map[string]any{"raw": []byte("csr")},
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
	rec := do(New(fi, testSecret, testSecret, nil), signed("/validate", map[string]any{
		"x509CertificateRequest": map[string]any{"raw": []byte("csr")},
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
	rec := do(New(fi, testSecret, testSecret, nil), req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("code = %d, want 401", rec.Code)
	}
	if len(fi.calls) != 0 {
		t.Errorf("intune called despite bad signature: %v", fi.calls)
	}
}

func TestNotifyFailureWhenNoCert(t *testing.T) {
	fi := &fakeIntune{}
	rec := do(New(fi, testSecret, testSecret, nil), signed("/notify", map[string]any{
		"x509CertificateRequest": map[string]any{"raw": []byte("csr")},
		"scepTransactionID":      "txn-4",
		"scepErrorCode":          5,
		"scepErrorDescription":   "boom",
	}))
	if rec.Code != http.StatusOK || !allowed(t, rec) {
		t.Fatalf("code = %d body %q, want 200 with allow=true", rec.Code, rec.Body.String())
	}
	if got := strings.Join(fi.calls, ","); got != "failure" {
		t.Fatalf("calls = %s, want failure", got)
	}
	if fi.lastTxn != "txn-4" || string(fi.lastCSR) != "csr" || fi.lastHResult != 5 || fi.lastDesc != "boom" {
		t.Errorf("txn=%q csr=%q hResult=%d desc=%q, want txn-4, csr, 5, boom", fi.lastTxn, fi.lastCSR, fi.lastHResult, fi.lastDesc)
	}
}

// An empty certificate is no certificate: step-ca reports a failure.
func TestNotifyEmptyCertIsFailure(t *testing.T) {
	fi := &fakeIntune{}
	rec := do(New(fi, testSecret, testSecret, nil), signed("/notify", map[string]any{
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

// step-ca's SCEP error code is an int; Intune's hResult is an int32. A value
// out of range must not wrap around into an unrelated code.
func TestHResult(t *testing.T) {
	for in, want := range map[int]int32{
		0:                 0,
		2:                 2,
		-2147024809:       -2147024809,
		math.MaxInt32:     math.MaxInt32,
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
	rec := do(New(fi, testSecret, testSecret, nil), signed("/notify", map[string]any{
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
	rec := do(New(fi, testSecret, testSecret, nil), signed("/notify", map[string]any{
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
			if rec := do(New(fi, testSecret, testSecret, nil), signed("/notify", body)); rec.Code != http.StatusBadGateway {
				t.Fatalf("code = %d, want 502", rec.Code)
			}
		})
	}
}

// /notify is verified with its own secret: a request signed with the
// /validate secret is refused.
func TestNotifyUsesItsOwnSecret(t *testing.T) {
	fi := &fakeIntune{}
	rec := do(New(fi, testSecret, []byte("other-secret"), nil), signed("/notify", map[string]any{"scepTransactionID": "txn-9"}))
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
			if rec := do(New(fi, testSecret, testSecret, nil), signed("/validate", body)); rec.Code != http.StatusBadRequest {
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
		if rec := do(New(&fakeIntune{}, testSecret, testSecret, nil), req); rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("GET %s: code = %d, want 405", path, rec.Code)
		}
	}
}

// A correctly signed body that isn't JSON is a 400, not a crash or an allow.
func TestInvalidJSONBody(t *testing.T) {
	body := []byte("{not json")
	mac := hmac.New(sha256.New, testSecret)
	mac.Write(body)
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/validate", bytes.NewReader(body))
	req.Header.Set("X-Smallstep-Signature", hex.EncodeToString(mac.Sum(nil)))
	fi := &fakeIntune{}
	if rec := do(New(fi, testSecret, testSecret, nil), req); rec.Code != http.StatusBadRequest {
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
	if rec := do(New(&fakeIntune{}, testSecret, testSecret, nil), req); rec.Code != http.StatusBadRequest {
		t.Fatalf("code = %d, want 400", rec.Code)
	}
}

func TestMissingSignatureRejected(t *testing.T) {
	req := signed("/validate", map[string]any{"scepTransactionID": "x"})
	req.Header.Del("X-Smallstep-Signature")
	if rec := do(New(&fakeIntune{}, testSecret, testSecret, nil), req); rec.Code != http.StatusUnauthorized {
		t.Fatalf("code = %d, want 401", rec.Code)
	}
}

func TestHealthz(t *testing.T) {
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/healthz", nil)
	if rec := do(New(&fakeIntune{}, testSecret, testSecret, nil), req); rec.Code != http.StatusOK {
		t.Fatalf("code = %d, want 200", rec.Code)
	}
}

// /validate is verified with its own secret: a request signed with the
// /notify secret is refused, so holding the NOTIFYING secret cannot forge an
// allow.
func TestValidateUsesItsOwnSecret(t *testing.T) {
	fi := &fakeIntune{}
	rec := do(New(fi, []byte("other-secret"), testSecret, nil), signed("/validate", map[string]any{
		"x509CertificateRequest": map[string]any{"raw": []byte("csr")},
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
	sign := func(path string, body []byte) *http.Request {
		mac := hmac.New(sha256.New, testSecret)
		mac.Write(body)
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, path, bytes.NewReader(body))
		req.Header.Set("X-Smallstep-Signature", hex.EncodeToString(mac.Sum(nil)))
		return req
	}
	badSig := signed("/validate", map[string]any{"scepTransactionID": "x"})
	badSig.Header.Set("X-Smallstep-Signature", "deadbeef")
	noSig := signed("/validate", map[string]any{"scepTransactionID": "x"})
	noSig.Header.Del("X-Smallstep-Signature")
	csr := map[string]any{"x509CertificateRequest": map[string]any{"raw": []byte("csr")}}
	upstream := errors.New("intune: returned HTTP 503")

	for _, tc := range []struct {
		name string
		fake *fakeIntune
		req  *http.Request
		code int
	}{
		{"bad signature", &fakeIntune{}, badSig, http.StatusUnauthorized},
		{"no signature", &fakeIntune{}, noSig, http.StatusUnauthorized},
		{"GET", &fakeIntune{}, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/validate", nil), http.StatusMethodNotAllowed},
		{"invalid JSON", &fakeIntune{}, sign("/validate", []byte("{")), http.StatusBadRequest},
		{"body read error", &fakeIntune{}, httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/validate", failingReader{}), http.StatusBadRequest},
		{"missing CSR", &fakeIntune{}, signed("/validate", map[string]any{}), http.StatusBadRequest},
		{"validate upstream error", &fakeIntune{validateErr: upstream}, signed("/validate", csr), http.StatusBadGateway},
		{"invalid certificate", &fakeIntune{}, signed("/notify", map[string]any{"x509Certificate": map[string]any{"raw": []byte("x")}}), http.StatusBadRequest},
		{"notify upstream error", &fakeIntune{notifyErr: upstream}, signed("/notify", csr), http.StatusBadGateway},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := do(New(tc.fake, testSecret, testSecret, nil), tc.req)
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
			rec := do(New(&fakeIntune{}, testSecret, testSecret, slog.New(slog.NewJSONHandler(&buf, nil))), signed("/notify", body))
			if rec.Code != http.StatusOK {
				t.Fatalf("code = %d body %q", rec.Code, rec.Body.String())
			}
			if !strings.Contains(buf.String(), tc.want) {
				t.Errorf("log lacks %s:\n%s", tc.want, buf.String())
			}
		})
	}
}
