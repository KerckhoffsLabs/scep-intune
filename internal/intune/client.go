package intune

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/google/uuid"
)

// ErrRejected indicates Intune explicitly rejected the request (for example an
// expired or invalid challenge), as opposed to a transport/transient failure.
// Callers use errors.Is to distinguish a definitive rejection (do not retry)
// from a retryable error.
var ErrRejected = errors.New("intune: validation rejected")

// intuneHTTPTimeout bounds each Graph/Intune HTTP call. Without it a hung
// upstream would block the SCEP request goroutine indefinitely (the per-request
// context has no deadline of its own), so a slow Intune endpoint could exhaust
// server goroutines under load.
const intuneHTTPTimeout = 15 * time.Second

// maxResponseBytes caps a Graph or Intune response body. Real responses are a
// few hundred bytes; the cap keeps a misbehaving upstream from exhausting
// memory.
const maxResponseBytes = 1 << 20

// errRedirect refuses redirects: every request carries a bearer token, which
// must only ever reach the configured Graph URL or the discovered Intune
// service, never a host a 3xx points to.
var errRedirect = errors.New("intune: refusing to follow a redirect with a bearer token")

// tokenSource provides OAuth2 bearer tokens for a given scope. The name mirrors
// the standard library's oauth2.TokenSource, which is the idiomatic name for this
// abstraction, so the -er-suffix convention (sonar godre:S8196) does not apply.
type tokenSource interface { // nosonar S8196 -- mirrors stdlib oauth2.TokenSource
	Token(ctx context.Context, scope string) (string, error)
}

// Endpoints are the Microsoft addresses the client uses. Each URL must end
// with "/": scopes are derived as "<url>.default" and discovery is fetched from
// "<GraphURL>v1.0/servicePrincipals/appId=<AppID>/endpoints". The Intune
// ScepActions address itself comes from discovery.
type Endpoints struct {
	GraphURL    string // Graph base URL, also the base of the Graph token scope
	ResourceURL string // base of the Intune token scope
	AppID       string // Intune service principal app ID
}

// Client calls Microsoft Graph (service discovery) and the Intune services: the
// SCEP validation API for the webhook handler, and the CA revocation API for
// the revoke command.
type Client struct {
	http       *http.Client
	tokens     tokenSource
	callerInfo string
	ep         Endpoints

	mu       sync.Mutex
	services map[string]string // discovered service URI, by provider name
}

// New returns a Client that authenticates with tokens, identifies itself to
// Intune as callerInfo, and talks to the Microsoft endpoints in ep.
func New(tokens tokenSource, callerInfo string, ep Endpoints) *Client {
	return &Client{
		http: &http.Client{
			Timeout:       intuneHTTPTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return errRedirect },
		},
		tokens:     tokens,
		callerInfo: callerInfo,
		ep:         ep,
		services:   map[string]string{},
	}
}

// discover returns the URI of the Intune service named service (a Graph
// endpoint providerName), looking it up once and caching it.
func (c *Client) discover(ctx context.Context, service string) (string, error) {
	c.mu.Lock()
	if uri := c.services[service]; uri != "" {
		c.mu.Unlock()
		return uri, nil
	}
	c.mu.Unlock()

	tok, err := c.tokens.Token(ctx, c.ep.GraphURL+".default")
	if err != nil {
		return "", err
	}
	url := fmt.Sprintf("%sv1.0/servicePrincipals/appId=%s/endpoints", c.ep.GraphURL, c.ep.AppID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Api-Version", graphAPIVersion)
	req.Header.Set("client-request-id", uuid.NewString())
	resp, err := c.http.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
		return "", fmt.Errorf("intune: discovery returned HTTP %d%s", resp.StatusCode, errorReason(body))
	}
	var disc discoveryResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&disc); err != nil {
		return "", err
	}
	for _, e := range disc.Value {
		if e.ProviderName == service {
			if err := c.checkServiceURI(service, e.URI); err != nil {
				return "", err
			}
			c.mu.Lock()
			// Re-check under the lock: a concurrent discover may have
			// already stored a URI while we were doing the HTTP call.
			if c.services[service] == "" {
				c.services[service] = e.URI
			}
			uri := c.services[service]
			c.mu.Unlock()
			return uri, nil
		}
	}
	return "", fmt.Errorf("intune: %s endpoint not found in discovery", service)
}

// checkServiceURI refuses a discovered service address the bridge must not send
// its Intune token to: it must be an absolute URL without credentials, query or
// fragment (paths are appended to it), and https whenever the Graph URL is
// (always in production, where config only accepts https; tests may run Graph
// over plain http).
func (c *Client) checkServiceURI(service, uri string) error {
	u, err := url.Parse(uri)
	if err != nil {
		return fmt.Errorf("intune: discovery returned an invalid %s URI", service)
	}
	// A bare "?" or "#" leaves Query and Fragment empty but would still turn
	// the appended path into a query or fragment: refuse the characters.
	if u.Host == "" || u.User != nil || strings.ContainsAny(uri, "?#") {
		// Name only scheme, host and path: userinfo, query and fragment may
		// carry credentials (url.Redacted hides only a password).
		safe := url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}
		return fmt.Errorf("intune: discovery returned an invalid %s URI %q", service, safe.String())
	}
	if strings.HasPrefix(c.ep.GraphURL, "https://") && u.Scheme != "https" {
		return fmt.Errorf("intune: discovery returned a non-https %s URI %q", service, uri)
	}
	return nil
}

// post sends payload to path on the SCEP validation service.
func (c *Client) post(ctx context.Context, path string, payload any) ([]byte, int, error) {
	return c.postTo(ctx, validationServiceName, apiVersion, path, payload)
}

// postTo sends payload to path on the Intune service named service, with the
// Intune token and that service's API version. A non-2xx reply is an error.
func (c *Client) postTo(ctx context.Context, service, version, path string, payload any) ([]byte, int, error) {
	base, err := c.discover(ctx, service)
	if err != nil {
		return nil, 0, err
	}
	tok, err := c.tokens.Token(ctx, c.ep.ResourceURL+".default")
	if err != nil {
		return nil, 0, err
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/"+path, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Api-Version", version)
	req.Header.Set("client-request-id", uuid.NewString())
	req.Header.Set("User-Agent", c.callerInfo)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	rb, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if len(rb) > maxResponseBytes {
		return nil, resp.StatusCode, fmt.Errorf("intune: %s response exceeds %d bytes", path, maxResponseBytes)
	}
	// A non-2xx is a transport/auth/throttling failure, distinct from a
	// validation rejection (which Intune returns as HTTP 200 with a code).
	// Surfacing it as an error keeps callers from misparsing an error body.
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return rb, resp.StatusCode, fmt.Errorf("intune: %s returned HTTP %d%s", path, resp.StatusCode, errorReason(rb))
	}
	return rb, resp.StatusCode, nil
}

// Validate returns nil iff Intune replies code == "Success".
func (c *Client) Validate(ctx context.Context, txnID string, csrDER []byte) error {
	rb, _, err := c.post(ctx, pathValidate, validateBody{Request: reqInfo{
		TransactionID:      txnID,
		CertificateRequest: csrDER,
		CallerInfo:         c.callerInfo,
	}})
	if err != nil {
		return err
	}
	return checkCode("validate", rb)
}

// checkCode returns nil iff an Intune reply body carries code "Success".
// Another code is Intune's refusal (ErrRejected). A reply without a code, or
// without JSON, is not an answer from Intune (a proxy's 200, say): a plain
// error step-ca retries, never a rejection that would deny the device for good.
func checkCode(what string, rb []byte) error {
	var cr codeResponse
	if err := json.Unmarshal(rb, &cr); err != nil {
		return fmt.Errorf("intune: decode %s response: %w", what, err)
	}
	switch cr.Code {
	case "Success":
		return nil
	case "":
		return fmt.Errorf("intune: %s response has no code", what)
	}
	return fmt.Errorf("%w: %s: %s", ErrRejected, cr.Code, cr.ErrorDescription)
}

// NotifySuccess reports a successful issuance to Intune. Like Validate, it
// returns nil only for code "Success".
func (c *Client) NotifySuccess(ctx context.Context, txnID string, csrDER []byte, cert *x509.Certificate) error {
	rb, _, err := c.post(ctx, pathNotifySuccess, notifyBody{Notification: notifyInfo{
		TransactionID:                txnID,
		CertificateRequest:           csrDER,
		CertificateThumbprint:        thumbprintSHA1(cert),
		CertificateSerialNumber:      serialNumber(cert),
		CertificateExpirationDateUtc: expiryUTC(cert),
		IssuingCertificateAuthority:  cert.Issuer.CommonName,
		CallerInfo:                   c.callerInfo,
	}})
	if err != nil {
		return err
	}
	return checkCode("success notification", rb)
}

// NotifyFailure reports a failed issuance to Intune. hResult is a 32-bit
// HRESULT-style code; desc is truncated to 255 chars.
func (c *Client) NotifyFailure(ctx context.Context, txnID string, csrDER []byte, hResult int32, desc string) error {
	if len(desc) > 255 {
		desc = desc[:255]
	}
	rb, _, err := c.post(ctx, pathNotifyFailure, notifyBody{Notification: notifyInfo{
		TransactionID:      txnID,
		CertificateRequest: csrDER,
		HResult:            hResult,
		ErrorDescription:   desc,
		CallerInfo:         c.callerInfo,
	}})
	if err != nil {
		return err
	}
	return checkCode("failure notification", rb)
}

// maxReasonLen bounds the reason errorReason quotes from a body.
const maxReasonLen = 300

// errorReason returns ": <reason>" for a non-2xx body, or "" when it has none:
// an OData error's "code: message" (Intune's format, with or without the
// "error" wrapper), otherwise the body itself, flattened to one line and cut to
// maxReasonLen runes. Intune's messages may quote the request after "Error
// found near:"; for validateRequest that holds the CSR and so the challenge, so
// the quote is dropped.
func errorReason(body []byte) string {
	var odata struct {
		Error *struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	reason := ""
	if json.Unmarshal(body, &odata) == nil {
		code, msg := odata.Code, odata.Message
		if odata.Error != nil {
			code, msg = odata.Error.Code, odata.Error.Message
		}
		if i := strings.Index(msg, "Error found near:"); i >= 0 {
			msg = msg[:i]
		}
		reason = strings.TrimSpace(strings.TrimSpace(code) + ": " + strings.TrimSpace(msg))
		reason = strings.TrimSuffix(strings.TrimPrefix(reason, ": "), ":")
	} else {
		reason = string(body)
	}
	reason = strings.Join(strings.FieldsFunc(reason, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}), " ")
	if reason == "" {
		return ""
	}
	if r := []rune(reason); len(r) > maxReasonLen {
		reason = string(r[:maxReasonLen]) + "…"
	}
	return ": " + reason
}
