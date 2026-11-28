package intune

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// fakeTokens returns a fixed token and records the scopes it was asked for.
type fakeTokens struct {
	mu     sync.Mutex
	scopes []string
}

func (f *fakeTokens) Token(_ context.Context, scope string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.scopes = append(f.scopes, scope)
	return "tok", nil
}

const testResourceURL = "https://res.example/"

// newTestServer serves both the Graph discovery endpoint and the ScepActions
// endpoints, recording the last validate/notify bodies.
func newTestServer(t *testing.T, validateCode string) (*httptest.Server, *[]byte) {
	t.Helper()
	var lastBody []byte
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/v1.0/servicePrincipals/", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(discoveryResponse{Value: []endpoint{
			{ProviderName: "Other", URI: "https://wrong"},
			{ProviderName: validationServiceName, URI: srv.URL},
		}})
	})
	mux.HandleFunc("/"+pathValidate, func(w http.ResponseWriter, r *http.Request) {
		lastBody, _ = io.ReadAll(r.Body)
		if r.Header.Get("Api-Version") != apiVersion {
			t.Errorf("Api-Version = %q", r.Header.Get("Api-Version"))
		}
		_ = json.NewEncoder(w).Encode(codeResponse{Code: validateCode})
	})
	mux.HandleFunc("/"+pathNotifySuccess, func(w http.ResponseWriter, r *http.Request) {
		lastBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/"+pathNotifyFailure, func(w http.ResponseWriter, r *http.Request) {
		lastBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &lastBody
}

func newTestClient(srv *httptest.Server) *Client {
	c, _ := newRecordingClient(srv)
	return c
}

// newRecordingClient points the client's Graph base at the test server and
// returns the token source so tests can inspect the requested scopes.
func newRecordingClient(srv *httptest.Server) (*Client, *fakeTokens) {
	tok := &fakeTokens{}
	c := New(tok, "scep-step-ca/test", Endpoints{
		GraphURL:    srv.URL + "/",
		ResourceURL: testResourceURL,
		AppID:       "app-123",
	})
	c.http = srv.Client()
	return c, tok
}

func TestDiscoveryUsesAppID(t *testing.T) {
	var gotPath string
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/v1.0/servicePrincipals/", func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_ = json.NewEncoder(w).Encode(discoveryResponse{Value: []endpoint{{ProviderName: validationServiceName, URI: srv.URL}}})
	})
	mux.HandleFunc("/"+pathValidate, func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(codeResponse{Code: "Success"})
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	if err := newTestClient(srv).Validate(context.Background(), "txn", []byte("der")); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/v1.0/servicePrincipals/appId=app-123/endpoints" {
		t.Fatalf("discovery path = %q", gotPath)
	}
}

func TestScopesDerivedFromEndpoints(t *testing.T) {
	srv, _ := newTestServer(t, "Success")
	c, tok := newRecordingClient(srv)
	if err := c.Validate(context.Background(), "txn", []byte("der")); err != nil {
		t.Fatal(err)
	}
	want := []string{srv.URL + "/.default", testResourceURL + ".default"}
	if !reflect.DeepEqual(tok.scopes, want) {
		t.Fatalf("scopes = %v, want %v", tok.scopes, want)
	}
}

func TestValidateSuccess(t *testing.T) {
	srv, body := newTestServer(t, "Success")
	c := newTestClient(srv)
	if err := c.Validate(context.Background(), "txn-1", []byte("der")); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(*body), `"transactionId":"txn-1"`) {
		t.Fatalf("body = %s", *body)
	}
	if !strings.Contains(string(*body), `"certificateRequest":"ZGVy"`) { // base64("der")
		t.Fatalf("csr not base64: %s", *body)
	}
}

func TestValidateRejected(t *testing.T) {
	srv, _ := newTestServer(t, "ChallengeExpired")
	c := newTestClient(srv)
	err := c.Validate(context.Background(), "txn-2", []byte("der"))
	if !errors.Is(err, ErrRejected) || !strings.Contains(err.Error(), "ChallengeExpired") {
		t.Fatalf("err = %v, want ErrRejected naming ChallengeExpired", err)
	}
}

// serveValidate answers discovery with the server itself and every
// validateRequest with status and body.
func serveValidate(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/v1.0/servicePrincipals/", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(discoveryResponse{Value: []endpoint{{ProviderName: validationServiceName, URI: srv.URL}}})
	})
	mux.HandleFunc("/"+pathValidate, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// Only an exact "Success" allows: a 200 without that code is a rejection,
// never an allow.
func TestValidateWithoutSuccessCodeIsRejected(t *testing.T) {
	for _, body := range []string{`{}`, `null`, `{"code":""}`, `{"code":"success"}`, `{"errorDescription":"Success"}`} {
		err := newTestClient(serveValidate(t, http.StatusOK, body)).Validate(context.Background(), "txn", []byte("der"))
		if !errors.Is(err, ErrRejected) {
			t.Errorf("body %s: err = %v, want ErrRejected", body, err)
		}
	}
}

func TestNotifySuccessBody(t *testing.T) {
	srv, body := newTestServer(t, "Success")
	c := newTestClient(srv)
	cert := testCert(t)
	if err := c.NotifySuccess(context.Background(), "txn-3", []byte("der"), cert); err != nil {
		t.Fatal(err)
	}
	s := string(*body)
	for _, want := range []string{`"transactionId":"txn-3"`, `"certificateSerialNumber":"255"`, `"certificateExpirationDateUtc":"2027-03-04T05:06:07.123Z"`} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %s in %s", want, s)
		}
	}
}

func TestNotifyFailureTruncates(t *testing.T) {
	srv, body := newTestServer(t, "Success")
	c := newTestClient(srv)
	long := strings.Repeat("x", 300)
	if err := c.NotifyFailure(context.Background(), "txn-4", []byte("der"), -2147467259, long); err != nil {
		t.Fatal(err)
	}
	var nb notifyBody
	if err := json.Unmarshal(*body, &nb); err != nil {
		t.Fatal(err)
	}
	if got := len(nb.Notification.ErrorDescription); got != 255 {
		t.Fatalf("errorDescription length = %d, want 255", got)
	}
}

func TestNotifyFailureNon200(t *testing.T) {
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/v1.0/servicePrincipals/", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(discoveryResponse{Value: []endpoint{
			{ProviderName: validationServiceName, URI: srv.URL},
		}})
	})
	mux.HandleFunc("/"+pathNotifyFailure, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	c := newTestClient(srv)
	err := c.NotifyFailure(context.Background(), "txn-5", []byte("der"), -2147467259, "boom")
	if err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("err = %v, want HTTP 500 error", err)
	}
}

// A non-2xx reply is a transport, auth or throttling failure: an error the
// device retries, never a rejection (which would deny it) nor an allow. The
// body is ignored even when it looks like a success.
func TestValidateHTTPErrorIsNotRejection(t *testing.T) {
	// 300 and 400 are the first codes past each boundary; Go's client does not
	// follow a 300, so its body reaches the bridge.
	for _, status := range []int{http.StatusMultipleChoices, http.StatusBadRequest, http.StatusUnauthorized, http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusServiceUnavailable} {
		err := newTestClient(serveValidate(t, status, `{"code":"Success"}`)).Validate(context.Background(), "txn", []byte("der"))
		if err == nil || errors.Is(err, ErrRejected) || !strings.Contains(err.Error(), strconv.Itoa(status)) {
			t.Errorf("HTTP %d: err = %v, want a non-rejection error naming the status", status, err)
		}
	}
}

// With an https Graph URL (always the case in production: config rejects
// anything else), the bridge must not send its Intune token to a non-https
// address returned by discovery.
func TestDiscoveryRejectsNonHTTPSServiceURI(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1.0/servicePrincipals/", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(discoveryResponse{Value: []endpoint{{ProviderName: validationServiceName, URI: "http://plaintext.example/intune"}}})
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	c := New(&fakeTokens{}, "test", Endpoints{GraphURL: srv.URL + "/", ResourceURL: testResourceURL, AppID: "app"})
	c.http = srv.Client()
	err := c.Validate(context.Background(), "txn", []byte("der"))
	if err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("err = %v, want a refusal of the non-https service URI", err)
	}
}

// failingTokens fails for the scope it is told to, and hands out "tok" otherwise.
type failingTokens struct{ failScope string }

func (f failingTokens) Token(_ context.Context, scope string) (string, error) {
	if scope == f.failScope {
		return "", errors.New("entra: invalid_client")
	}
	return "tok", nil
}

// Discovery runs once: later calls reuse the discovered address.
func TestDiscoveryIsCached(t *testing.T) {
	var discoveries atomic.Int32
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/v1.0/servicePrincipals/", func(w http.ResponseWriter, _ *http.Request) {
		discoveries.Add(1)
		_ = json.NewEncoder(w).Encode(discoveryResponse{Value: []endpoint{{ProviderName: validationServiceName, URI: srv.URL}}})
	})
	mux.HandleFunc("/"+pathValidate, func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(codeResponse{Code: "Success"})
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	c := newTestClient(srv)
	for range 3 {
		if err := c.Validate(context.Background(), "txn", []byte("der")); err != nil {
			t.Fatal(err)
		}
	}
	if n := discoveries.Load(); n != 1 {
		t.Fatalf("discovery called %d times, want 1", n)
	}
}

// Every discovery failure is an error, never a rejection: the device retries.
func TestDiscoveryFailures(t *testing.T) {
	for name, tc := range map[string]struct {
		handler http.HandlerFunc
		want    string
	}{
		"http error": {
			handler: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) },
			want:    "discovery returned HTTP 403",
		},
		"http 400": {
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(discoveryResponse{Value: []endpoint{{ProviderName: validationServiceName, URI: "https://intune.example"}}})
			},
			want: "discovery returned HTTP 400",
		},
		"invalid json": {
			handler: func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "{") },
			want:    "unexpected EOF",
		},
		"service missing": {
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(discoveryResponse{Value: []endpoint{{ProviderName: "Other", URI: "https://other.example"}}})
			},
			want: "endpoint not found",
		},
		"invalid service uri": {
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(discoveryResponse{Value: []endpoint{{ProviderName: validationServiceName, URI: "not-a-url"}}})
			},
			want: "invalid " + validationServiceName + " URI",
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			t.Cleanup(srv.Close)
			err := newTestClient(srv).Validate(context.Background(), "txn", []byte("der"))
			if err == nil || errors.Is(err, ErrRejected) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want a non-rejection error containing %q", err, tc.want)
			}
		})
	}
}

func TestDiscoveryUnreachable(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	c := newTestClient(srv)
	srv.Close()
	if err := c.Validate(context.Background(), "txn", []byte("der")); err == nil || errors.Is(err, ErrRejected) {
		t.Fatalf("err = %v, want a transport error", err)
	}
}

func TestDiscoveryInvalidGraphURL(t *testing.T) {
	c := New(&fakeTokens{}, "test", Endpoints{GraphURL: "https://[::1/", ResourceURL: testResourceURL, AppID: "app"})
	if err := c.Validate(context.Background(), "txn", []byte("der")); err == nil {
		t.Fatal("want an error for an unparsable Graph URL")
	}
}

// A token failure for either scope stops the call before anything is sent.
func TestTokenFailures(t *testing.T) {
	srv, _ := newTestServer(t, "Success")
	for _, scope := range []string{srv.URL + "/.default", testResourceURL + ".default"} {
		c := New(failingTokens{failScope: scope}, "test", Endpoints{GraphURL: srv.URL + "/", ResourceURL: testResourceURL, AppID: "app"})
		c.http = srv.Client()
		if err := c.Validate(context.Background(), "txn", []byte("der")); err == nil || !strings.Contains(err.Error(), "invalid_client") {
			t.Errorf("failing scope %s: err = %v, want the token error", scope, err)
		}
	}
}

// The ScepActions host going away after discovery is a transport error.
func TestServiceUnreachable(t *testing.T) {
	gone := httptest.NewServer(http.NotFoundHandler())
	goneURL := gone.URL
	gone.Close()
	graph := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(discoveryResponse{Value: []endpoint{{ProviderName: validationServiceName, URI: goneURL}}})
	}))
	t.Cleanup(graph.Close)
	if err := newTestClient(graph).Validate(context.Background(), "txn", []byte("der")); err == nil || errors.Is(err, ErrRejected) {
		t.Fatalf("err = %v, want a transport error", err)
	}
}

// A 200 that isn't the expected JSON is an error, not a silent allow or deny.
func TestValidateUndecodableResponse(t *testing.T) {
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/v1.0/servicePrincipals/", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(discoveryResponse{Value: []endpoint{{ProviderName: validationServiceName, URI: srv.URL}}})
	})
	mux.HandleFunc("/"+pathValidate, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "<html>") })
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	err := newTestClient(srv).Validate(context.Background(), "txn", []byte("der"))
	if err == nil || errors.Is(err, ErrRejected) || !strings.Contains(err.Error(), "decode validate response") {
		t.Fatalf("err = %v, want a decode error that is not a rejection", err)
	}
}
