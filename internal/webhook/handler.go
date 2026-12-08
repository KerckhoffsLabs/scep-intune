// Package webhook implements the HTTP bridge that lets a vanilla step-ca
// SCEP provisioner validate enrollments against Microsoft Intune and report
// issuance results, using step-ca's webhook extension point.
//
// step-ca is configured with two webhooks on the SCEP provisioner:
//
//	SCEPCHALLENGE -> POST /validate  (validate the dynamic challenge with Intune)
//	NOTIFYING     -> POST /notify    (report issuance success/failure to Intune)
//
// Each request carries step-ca's webhook payload and an HMAC-SHA256 signature in
// X-Smallstep-Signature; the handler verifies it, then calls the Intune client.
package webhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"time"

	"github.com/KerckhoffsLabs/step-intune/internal/intune"
)

// maxBody caps a webhook request body. step-ca webhook payloads are small.
const maxBody = 1 << 20

// DefaultMaxRequestAge is used when Options.MaxRequestAge is zero.
const DefaultMaxRequestAge = 5 * time.Minute

// Validator is the Intune-facing behavior the handler needs. *intune.Client
// satisfies it.
type Validator interface {
	Validate(ctx context.Context, txnID string, csrDER []byte) error
	NotifySuccess(ctx context.Context, txnID string, csrDER []byte, cert *x509.Certificate) error
	NotifyFailure(ctx context.Context, txnID string, csrDER []byte, hResult int32, desc string) error
}

// request is the subset of step-ca's webhook.RequestBody this bridge consumes.
type request struct {
	// Timestamp is set by step-ca when it signs the request; it is covered by
	// the signature, so it bounds how long a captured request can be replayed.
	Timestamp              time.Time `json:"timestamp"`
	X509CertificateRequest *rawCert  `json:"x509CertificateRequest"`
	X509Certificate        *rawCert  `json:"x509Certificate"`
	SCEPTransactionID      string    `json:"scepTransactionID"`
	SCEPErrorCode          int       `json:"scepErrorCode"`
	SCEPErrorDescription   string    `json:"scepErrorDescription"`
}

// rawCert holds the DER bytes step-ca includes for a CSR or certificate.
type rawCert struct {
	Raw []byte `json:"raw"`
}

// response is step-ca's webhook.ResponseBody (the fields this bridge sets).
type response struct {
	Allow bool `json:"allow"`
}

// Options configure the handler.
type Options struct {
	// ValidateSecret and NotifySecret are the raw (decoded) HMAC keys for the
	// SCEPCHALLENGE and NOTIFYING webhooks respectively. step-ca generates a
	// distinct secret per webhook, so each endpoint is verified with its own.
	// Both are required unless AllowUnsigned is set.
	ValidateSecret, NotifySecret []byte
	// AllowUnsigned lets a secret be empty: that endpoint then accepts
	// requests signed with an empty key, which anyone can compute, so it is
	// not authenticated. For ca.json-managed provisioners on a trusted network
	// only (config webhook.allow_unsigned).
	AllowUnsigned bool
	// MaxRequestAge bounds the difference between step-ca's signed request
	// timestamp and the local clock, in either direction. Default 5m.
	MaxRequestAge time.Duration
	// Log receives request logs; default slog.Default().
	Log *slog.Logger
	// Now returns the current time; default time.Now. For tests.
	Now func() time.Time
}

type handler struct {
	intune         Validator
	validateSecret []byte
	notifySecret   []byte
	allowUnsigned  bool
	maxAge         time.Duration
	now            func() time.Time
	log            *slog.Logger
}

// New returns an http.Handler serving POST /validate, POST /notify and
// GET /healthz. It refuses an empty secret, which would not authenticate
// requests, unless opts.AllowUnsigned is set.
func New(v Validator, opts Options) (http.Handler, error) {
	for name, k := range map[string][]byte{"validate": opts.ValidateSecret, "notify": opts.NotifySecret} {
		if len(k) == 0 && !opts.AllowUnsigned {
			return nil, fmt.Errorf("webhook: the %s secret is empty and AllowUnsigned is not set", name)
		}
	}
	h := &handler{
		intune:         v,
		validateSecret: opts.ValidateSecret,
		notifySecret:   opts.NotifySecret,
		allowUnsigned:  opts.AllowUnsigned,
		maxAge:         opts.MaxRequestAge,
		now:            opts.Now,
		log:            opts.Log,
	}
	if h.maxAge <= 0 {
		h.maxAge = DefaultMaxRequestAge
	}
	if h.now == nil {
		h.now = time.Now
	}
	if h.log == nil {
		h.log = slog.Default()
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /validate", h.handleValidate)
	mux.HandleFunc("POST /notify", h.handleNotify)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	return securityHeaders(mux), nil
}

// securityHeaders marks every response as uncacheable and not to be sniffed.
// Responses carry issuance decisions; no intermediary should store them.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, r)
	})
}

// handleValidate bridges a SCEPCHALLENGE webhook to Intune challenge validation.
func (h *handler) handleValidate(w http.ResponseWriter, r *http.Request) {
	req, ok := h.read(w, r, h.validateSecret)
	if !ok {
		return
	}
	if req.X509CertificateRequest == nil || len(req.X509CertificateRequest.Raw) == 0 {
		http.Error(w, "missing certificate request", http.StatusBadRequest)
		return
	}
	// The CSR must at least parse: Intune matches its challenge against it,
	// and step-ca will sign what it describes.
	csr, err := x509.ParseCertificateRequest(req.X509CertificateRequest.Raw)
	if err != nil {
		h.log.Warn("unparseable certificate request", "transactionID", req.SCEPTransactionID, "err", err)
		http.Error(w, "invalid certificate request", http.StatusBadRequest)
		return
	}
	start := time.Now()
	err = h.intune.Validate(r.Context(), req.SCEPTransactionID, req.X509CertificateRequest.Raw)
	log := h.log.With("transactionID", req.SCEPTransactionID, "subject", csr.Subject.String(), "duration_ms", time.Since(start).Milliseconds())
	switch {
	case err == nil:
		log.Info("intune validated challenge")
		writeAllow(w, true)
	case errors.Is(err, intune.ErrRejected):
		// Definitive rejection (bad/expired challenge): tell step-ca to deny.
		log.Warn("intune rejected challenge", "err", err)
		writeAllow(w, false)
	default:
		// Transient/transport failure: 5xx so step-ca fails the request and the
		// device retries, rather than treating it as a permanent rejection.
		log.Error("intune validate error", "err", err)
		http.Error(w, "intune upstream error", http.StatusBadGateway)
	}
}

// handleNotify bridges a NOTIFYING webhook to Intune success/failure reporting.
// A request carrying an issued certificate is a success; otherwise it's a failure.
func (h *handler) handleNotify(w http.ResponseWriter, r *http.Request) {
	req, ok := h.read(w, r, h.notifySecret)
	if !ok {
		return
	}
	var csrDER []byte
	if req.X509CertificateRequest != nil {
		csrDER = req.X509CertificateRequest.Raw
	}

	var err error
	start := time.Now()
	success := req.X509Certificate != nil && len(req.X509Certificate.Raw) > 0
	attrs := []any{"transactionID", req.SCEPTransactionID, "success", success}
	if success {
		var cert *x509.Certificate
		if cert, err = x509.ParseCertificate(req.X509Certificate.Raw); err != nil {
			http.Error(w, "invalid certificate", http.StatusBadRequest)
			return
		}
		// The certificate as Intune receives it; the serial in decimal, as the
		// revocation command logs it.
		attrs = append(attrs, "subject", cert.Subject.String(), "serial", cert.SerialNumber.String(),
			"thumbprint", intune.Thumbprint(cert), "not_after", cert.NotAfter.UTC().Format(time.RFC3339))
		err = h.intune.NotifySuccess(r.Context(), req.SCEPTransactionID, csrDER, cert)
	} else {
		if csr, perr := x509.ParseCertificateRequest(csrDER); perr == nil {
			attrs = append(attrs, "subject", csr.Subject.String())
		}
		attrs = append(attrs, "scep_error_code", req.SCEPErrorCode, "scep_error_description", req.SCEPErrorDescription)
		err = h.intune.NotifyFailure(r.Context(), req.SCEPTransactionID, csrDER, hResult(req.SCEPErrorCode), req.SCEPErrorDescription)
	}
	log := h.log.With(append(attrs, "duration_ms", time.Since(start).Milliseconds())...)
	if err != nil {
		log.Error("intune notify error", "err", err)
		http.Error(w, "intune upstream error", http.StatusBadGateway)
		return
	}
	log.Info("intune notified")
	writeAllow(w, true)
}

// read verifies the step-ca webhook signature and the request's freshness,
// and decodes the body. It writes the error response and returns ok=false on
// any failure. Nothing from the body is trusted, or logged, before the
// signature has been verified.
func (h *handler) read(w http.ResponseWriter, r *http.Request, secret []byte) (*request, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return nil, false
		}
		http.Error(w, "read error", http.StatusBadRequest)
		return nil, false
	}
	if !verifySignature(secret, body, r.Header.Get("X-Smallstep-Signature"), h.allowUnsigned) {
		h.log.Warn("invalid webhook signature", "remote", r.RemoteAddr, "path", r.URL.Path)
		http.Error(w, "invalid signature", http.StatusUnauthorized)
		return nil, false
	}
	var req request
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return nil, false
	}
	// The signature covers the timestamp, so an old request replayed verbatim
	// is refused here. step-ca's one retry re-sends the same body a second
	// later, well inside the window.
	if age := h.now().Sub(req.Timestamp); req.Timestamp.IsZero() || age > h.maxAge || age < -h.maxAge {
		h.log.Warn("stale or missing webhook timestamp", "remote", r.RemoteAddr, "path", r.URL.Path,
			"timestamp", req.Timestamp, "maxAge", h.maxAge)
		http.Error(w, "stale request", http.StatusUnauthorized)
		return nil, false
	}
	if req.SCEPTransactionID == "" {
		http.Error(w, "missing scepTransactionID", http.StatusBadRequest)
		return nil, false
	}
	h.log.Info("webhook request", "path", r.URL.Path, "transactionID", req.SCEPTransactionID,
		"webhookID", r.Header.Get("X-Smallstep-Webhook-ID"), "requestID", r.Header.Get("X-Request-Id"))
	return &req, true
}

// verifySignature checks step-ca's X-Smallstep-Signature: hex(HMAC-SHA256(secret, body)).
// An empty secret never verifies, since HMAC with an empty key is computable by
// anyone, unless allowEmpty says the operator accepted that (allow_unsigned).
func verifySignature(secret, body []byte, sigHex string, allowEmpty bool) bool {
	if len(secret) == 0 && !allowEmpty {
		return false
	}
	got, err := hex.DecodeString(sigHex)
	if err != nil || len(got) != sha256.Size {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	return hmac.Equal(mac.Sum(nil), got)
}

func writeAllow(w http.ResponseWriter, allow bool) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(response{Allow: allow})
}

// hResultFail is E_FAIL (0x80004005), reported when step-ca's error code
// can't stand for a failure in Intune's 32-bit hResult.
const hResultFail int32 = -2147467259

// hResult converts step-ca's SCEP error code to Intune's int32 hResult for a
// failure notification. Only a negative value, a failure code in the HRESULT
// convention, is passed through. 0 and positive values are success codes
// there (0 is S_OK), so they become E_FAIL: step-ca (v0.30.2) reports every
// SCEP failure with code 0 (scep/api/api.go, the NotifyFailure call after
// SignCSR fails). How Intune treats a failure notification carrying a success
// code is not documented; E_FAIL makes the failure unambiguous. A value below
// the int32 range becomes E_FAIL too, rather than wrapping into an unrelated
// code.
func hResult(code int) int32 {
	if code >= 0 || code < math.MinInt32 {
		return hResultFail
	}
	return int32(code)
}
