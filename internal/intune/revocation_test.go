package intune

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

// newRevocationServer serves Graph discovery (both services, at different
// paths) and the PkiConnectorFEService revocation endpoints. download answers
// downloadRevocationRequests; upload answers uploadRevocationResults. The last
// request bodies and headers are kept for the test to inspect.
type revocationServer struct {
	*httptest.Server
	downloadBody, uploadBody []byte
	header                   http.Header
}

func newRevocationServer(t *testing.T, download, upload string) *revocationServer {
	t.Helper()
	rs := &revocationServer{}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1.0/servicePrincipals/", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(discoveryResponse{Value: []endpoint{
			{ProviderName: validationServiceName, URI: rs.URL + "/scep"},
			{ProviderName: revocationServiceName, URI: rs.URL + "/pki"},
		}})
	})
	mux.HandleFunc("/pki/"+pathDownloadRevocations, func(w http.ResponseWriter, r *http.Request) {
		rs.downloadBody, _ = io.ReadAll(r.Body)
		rs.header = r.Header.Clone()
		_, _ = io.WriteString(w, download)
	})
	mux.HandleFunc("/pki/"+pathUploadRevocations, func(w http.ResponseWriter, r *http.Request) {
		rs.uploadBody, _ = io.ReadAll(r.Body)
		rs.header = r.Header.Clone()
		_, _ = io.WriteString(w, upload)
	})
	rs.Server = httptest.NewServer(mux)
	t.Cleanup(rs.Close)
	return rs
}

func TestDownloadRevocationRequests(t *testing.T) {
	srv := newRevocationServer(t, `{"value":[
		{"requestContext":"ctx-1","serialNumber":"1234","issuerName":"Example Intermediate CA","caConfiguration":"step-ca"},
		{"requestContext":"ctx-2","serialNumber":"5678"}]}`, "")
	c, tok := newRecordingClient(srv.Server)

	got, err := c.DownloadRevocationRequests(context.Background(), 100, "Example Intermediate CA")
	if err != nil {
		t.Fatal(err)
	}
	want := []RevocationRequest{
		{RequestContext: "ctx-1", SerialNumber: "1234", IssuerName: "Example Intermediate CA", CAConfiguration: "step-ca"},
		{RequestContext: "ctx-2", SerialNumber: "5678"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("requests = %+v, want %+v", got, want)
	}
	if string(srv.downloadBody) != `{"downloadParameters":{"maxRequests":100,"issuerName":"Example Intermediate CA"}}` {
		t.Errorf("body = %s", srv.downloadBody)
	}
	if v := srv.header.Get("Api-Version"); v != revocationAPIVersion {
		t.Errorf("Api-Version = %q, want %q", v, revocationAPIVersion)
	}
	if v := srv.header.Get("Authorization"); v != "Bearer tok" {
		t.Errorf("Authorization = %q", v)
	}
	// The revocation service uses the same Intune token as validation.
	if last := tok.scopes[len(tok.scopes)-1]; last != testResourceURL+".default" {
		t.Errorf("scope = %q", last)
	}
}

func TestDownloadRevocationRequestsWithoutIssuer(t *testing.T) {
	srv := newRevocationServer(t, `{"value":[]}`, "")
	c := newTestClient(srv.Server)
	got, err := c.DownloadRevocationRequests(context.Background(), 5, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("requests = %+v", got)
	}
	if string(srv.downloadBody) != `{"downloadParameters":{"maxRequests":5}}` {
		t.Errorf("body = %s", srv.downloadBody)
	}
}

func TestDownloadRevocationRequestsBounds(t *testing.T) {
	c := newTestClient(newRevocationServer(t, `{"value":[]}`, "").Server)
	for _, n := range []int{0, -1, MaxRevocationRequests + 1} {
		if _, err := c.DownloadRevocationRequests(context.Background(), n, ""); err == nil {
			t.Errorf("max %d: no error", n)
		}
	}
}

func TestDownloadRevocationRequestsBadReply(t *testing.T) {
	for name, reply := range map[string]string{
		"not JSON":           `<html>`,
		"no value":           `{}`,
		"no request context": `{"value":[{"serialNumber":"1"}]}`,
		"no serial":          `{"value":[{"requestContext":"ctx"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			c := newTestClient(newRevocationServer(t, reply, "").Server)
			if _, err := c.DownloadRevocationRequests(context.Background(), 1, ""); err == nil {
				t.Fatal("no error")
			}
		})
	}
}

func TestUploadRevocationResults(t *testing.T) {
	for _, reply := range []string{`{"value":true}`, `{"value":"true"}`, `{"value":"True"}`} {
		srv := newRevocationServer(t, "", reply)
		c := newTestClient(srv.Server)
		err := c.UploadRevocationResults(context.Background(), []RevocationResult{
			{RequestContext: "ctx-1", Succeeded: true},
			{RequestContext: "ctx-2", ErrorCode: ErrorCodeParameterDataInvalid, ErrorMessage: "bad serial"},
		})
		if err != nil {
			t.Fatalf("reply %s: %v", reply, err)
		}
		// Intune reads errorCode as an enum member's name: a number gets HTTP 400.
		want := `{"results":[{"requestContext":"ctx-1","succeeded":true,"errorCode":"None","errorMessage":""},` +
			`{"requestContext":"ctx-2","succeeded":false,"errorCode":"ParameterDataInvalidError","errorMessage":"bad serial"}]}`
		if string(srv.uploadBody) != want {
			t.Errorf("body = %s\nwant   %s", srv.uploadBody, want)
		}
	}
}

func TestErrorCodeJSON(t *testing.T) {
	for code, want := range map[ErrorCode]string{
		ErrorCodeNone:                 `"None"`,
		ErrorCodeNonRetryable:         `"NonRetryableServiceException"`,
		ErrorCodeParameterDataInvalid: `"ParameterDataInvalidError"`,
		ErrorCodeCertificateNotFound:  `"CertificateNotFoundError"`,
		ErrorCodeNotSupported:         `"NotSupportedError"`,
		ErrorCodeRetryable:            `"RetryableServiceException"`,
		ErrorCodeServiceUnavailable:   `"ServiceUnavailableException"`,
		ErrorCodeAuthentication:       `"AuthenticationException"`,
	} {
		b, err := json.Marshal(code)
		if err != nil || string(b) != want {
			t.Errorf("%d = %s, %v; want %s", int(code), b, err, want)
		}
	}
	if b, err := json.Marshal(ErrorCode(1234)); err == nil {
		t.Errorf("unknown code = %s, want an error", b)
	}
}

func TestUploadRevocationResultsUnknownErrorCode(t *testing.T) {
	srv := newRevocationServer(t, "", `{"value":true}`)
	c := newTestClient(srv.Server)
	err := c.UploadRevocationResults(context.Background(), []RevocationResult{{RequestContext: "ctx", ErrorCode: 1234}})
	if err == nil {
		t.Fatal("no error")
	}
	if srv.uploadBody != nil {
		t.Errorf("uploaded %s", srv.uploadBody)
	}
}

func TestUploadRevocationResultsNotRecorded(t *testing.T) {
	for _, reply := range []string{`{"value":false}`, `{"value":"no"}`, `{}`, `oops`} {
		c := newTestClient(newRevocationServer(t, "", reply).Server)
		err := c.UploadRevocationResults(context.Background(), []RevocationResult{{RequestContext: "ctx", Succeeded: true}})
		if err == nil {
			t.Errorf("reply %s: no error", reply)
		}
	}
}

func TestUploadRevocationResultsNothingToSend(t *testing.T) {
	c := newTestClient(newRevocationServer(t, "", `{"value":true}`).Server)
	if err := c.UploadRevocationResults(context.Background(), nil); err == nil {
		t.Fatal("no error for an empty upload")
	}
}

func TestRevocationHTTPError(t *testing.T) {
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/v1.0/servicePrincipals/", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(discoveryResponse{Value: []endpoint{{ProviderName: revocationServiceName, URI: srv.URL}}})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	c := newTestClient(srv)
	_, err := c.DownloadRevocationRequests(context.Background(), 1, "")
	if err == nil || !strings.Contains(err.Error(), "HTTP 503") {
		t.Fatalf("err = %v", err)
	}
}

// Each service is discovered under its own name: the revocation calls never go
// to the validation service's address, and the reverse.
func TestDiscoveryPerService(t *testing.T) {
	srv := newRevocationServer(t, `{"value":[]}`, "")
	c := newTestClient(srv.Server)
	if _, err := c.DownloadRevocationRequests(context.Background(), 1, ""); err != nil {
		t.Fatal(err)
	}
	// /scep/ScepActions/validateRequest isn't served: a validation sent there
	// gets a 404, proving the client used the validation service's address.
	err := c.Validate(context.Background(), "txn", []byte("csr"))
	if err == nil || !strings.Contains(err.Error(), "HTTP 404") {
		t.Fatalf("validate err = %v, want HTTP 404 from the validation service's address", err)
	}
}

func TestRevocationServiceMissingFromDiscovery(t *testing.T) {
	srv, _ := newTestServer(t, "Success") // discovery lists the validation service only
	c := newTestClient(srv)
	_, err := c.DownloadRevocationRequests(context.Background(), 1, "")
	if err == nil || !strings.Contains(err.Error(), revocationServiceName) {
		t.Fatalf("err = %v", err)
	}
	if errors.Is(err, ErrRejected) {
		t.Fatal("a discovery failure is not a rejection")
	}
}
