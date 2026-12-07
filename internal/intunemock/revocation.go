package intunemock

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// The CA revocation API (PkiConnectorFEService). Tests queue revocation
// requests with QueueRevocation or POST /_mock/revocations; the revoke command
// downloads them and uploads one result each. A request stays queued until it
// gets a final result (succeeded, or an error code below 4100), as Intune
// sends again a request without one.
const (
	revocationProviderName = "PkiConnectorFEService"
	revocationAPIVersion   = "5019-05-05"
	maxRevocationRequests  = 500
)

// revocationErrorCodes maps the members of Intune's CARequestErrorCode enum,
// the only errorCode values an upload may carry, to their numbers.
var revocationErrorCodes = map[string]int{
	"None": 0, "NonRetryableServiceException": 4000, "DataSerializationError": 4001,
	"ParameterDataInvalidError": 4002, "CryptographyError": 4003, "CertificateNotFoundError": 4004,
	"ConflictError": 4005, "NotSupportedError": 4006, "PayloadTooLargeError": 4007,
	"RetryableServiceException": 4100, "ServiceUnavailableException": 4101,
	"ServiceTooBusyException": 4102, "AuthenticationException": 4103,
}

// revocationErrorCode is an uploaded errorCode. Like Intune, it decodes only
// from a member's name: a number fails, and the upload gets a 400.
type revocationErrorCode int

func (c *revocationErrorCode) UnmarshalJSON(b []byte) error {
	var name string
	if err := json.Unmarshal(b, &name); err != nil {
		return fmt.Errorf("mock: errorCode must be a CARequestErrorCode member's name, not %s", b)
	}
	code, ok := revocationErrorCodes[name]
	if !ok {
		return fmt.Errorf("mock: unknown errorCode %q", name)
	}
	*c = revocationErrorCode(code)
	return nil
}

// PendingRevocation is a queued revocation request.
type PendingRevocation struct {
	RequestContext string `json:"requestContext"`
	SerialNumber   string `json:"serialNumber"`
	IssuerName     string `json:"issuerName,omitempty"`
}

// QueueRevocation queues a request to revoke the certificate with serial,
// issued by issuer, and returns its request context.
func (m *Mock) QueueRevocation(serial, issuer string) string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	rc := hex.EncodeToString(b)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.revocations = append(m.revocations, PendingRevocation{RequestContext: rc, SerialNumber: serial, IssuerName: issuer})
	return rc
}

// PendingRevocations returns a copy of the queued revocation requests.
func (m *Mock) PendingRevocations() []PendingRevocation {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]PendingRevocation, len(m.revocations)) // never nil: encodes as []
	copy(out, m.revocations)
	return out
}

// revocationAuthorized checks the Intune token and the API version, answering
// 401 or 400 when either is wrong.
func (m *Mock) revocationAuthorized(w http.ResponseWriter, r *http.Request) bool {
	if !authorized(w, r, m.opts.IntuneScope) {
		return false
	}
	if v := r.Header.Get("Api-Version"); v != revocationAPIVersion {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "mock: Api-Version must be " + revocationAPIVersion + ", got " + v})
		return false
	}
	return true
}

func (m *Mock) handleDownloadRevocations(w http.ResponseWriter, r *http.Request) {
	if !m.revocationAuthorized(w, r) {
		return
	}
	var body struct {
		DownloadParameters *struct {
			MaxRequests int    `json:"maxRequests"`
			IssuerName  string `json:"issuerName"`
		} `json:"downloadParameters"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	p := body.DownloadParameters
	if p == nil || p.MaxRequests < 1 || p.MaxRequests > maxRevocationRequests {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "mock: downloadParameters.maxRequests must be between 1 and 500"})
		return
	}
	out := []PendingRevocation{}
	for _, pr := range m.PendingRevocations() {
		if len(out) == p.MaxRequests {
			break
		}
		if p.IssuerName == "" || strings.EqualFold(p.IssuerName, pr.IssuerName) {
			out = append(out, pr)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"value": out})
}

func (m *Mock) handleUploadRevocations(w http.ResponseWriter, r *http.Request) {
	if !m.revocationAuthorized(w, r) {
		return
	}
	var body struct {
		Results []struct {
			RequestContext string              `json:"requestContext"`
			Succeeded      bool                `json:"succeeded"`
			ErrorCode      revocationErrorCode `json:"errorCode"`
			ErrorMessage   string              `json:"errorMessage"`
		} `json:"results"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if len(body.Results) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "mock: no results"})
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	// Check every context first, so a bad upload changes nothing.
	index := map[string]int{}
	for i, p := range m.revocations {
		index[p.RequestContext] = i
	}
	for _, res := range body.Results {
		if _, ok := index[res.RequestContext]; !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "mock: unknown requestContext " + res.RequestContext})
			return
		}
	}
	done := map[string]bool{}
	for _, res := range body.Results {
		succeeded := res.Succeeded
		m.recordLocked(Record{
			Kind: "revocation", RequestContext: res.RequestContext, SerialNumber: m.revocations[index[res.RequestContext]].SerialNumber,
			Succeeded: &succeeded, ErrorCode: int(res.ErrorCode), ErrorMessage: res.ErrorMessage,
		})
		if res.Succeeded || res.ErrorCode < 4100 {
			done[res.RequestContext] = true
		}
	}
	kept := m.revocations[:0:0]
	for _, p := range m.revocations {
		if !done[p.RequestContext] {
			kept = append(kept, p)
		}
	}
	m.revocations = kept
	writeJSON(w, http.StatusOK, map[string]bool{"value": true})
}

func (m *Mock) handleQueueRevocation(w http.ResponseWriter, r *http.Request) {
	var body struct {
		SerialNumber string `json:"serialNumber"`
		IssuerName   string `json:"issuerName"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if body.SerialNumber == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "mock: serialNumber is required"})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"requestContext": m.QueueRevocation(body.SerialNumber, body.IssuerName)})
}

func (m *Mock) handleListRevocations(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, m.PendingRevocations())
}

func (m *Mock) handleResetRevocations(w http.ResponseWriter, _ *http.Request) {
	m.mu.Lock()
	m.revocations = nil
	m.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}
