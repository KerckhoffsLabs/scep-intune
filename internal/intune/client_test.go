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
		_ = json.NewEncoder(w).Encode(codeResponse{Code: "Success"})
	})
	mux.HandleFunc("/"+pathNotifyFailure, func(w http.ResponseWriter, r *http.Request) {
		lastBody, _ = io.ReadAll(r.Body)
		_ = json.NewEncoder(w).Encode(codeResponse{Code: "Success"})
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

// Only an exact "Success" allows. Another code is Intune's rejection; a 200
// with no code at all isn't Intune's answer (a proxy's, say), so it is an
// error step-ca retries rather than a rejection: neither ever allows.
func TestValidateWithoutSuccessCodeIsNotAllowed(t *testing.T) {
	for body, rejected := range map[string]bool{
		`{}`:                             false,
		`null`:                           false,
		`{"code":""}`:                    false,
		`{"errorDescription":"Success"}`: false,
		`{"code":"success"}`:             true,
		`{"code":"ChallengeExpired"}`:    true,
	} {
		err := newTestClient(serveValidate(t, http.StatusOK, body)).Validate(context.Background(), "txn", []byte("der"))
		if err == nil || errors.Is(err, ErrRejected) != rejected {
			t.Errorf("body %s: err = %v, want an error with rejection = %v", body, err, rejected)
		}
		if !rejected && (err == nil || !strings.Contains(err.Error(), "no code")) {
			t.Errorf("body %s: err = %v, want it to say the response has no code", body, err)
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

// A notification is acknowledged only by code "Success". Any other code is
// Intune refusing it; a 200 without a code, or without JSON, is not an answer
// from Intune. Either way it is an error, so it is logged and step-ca sees 502.
func TestNotifyChecksResponseCode(t *testing.T) {
	cert := testCert(t)
	for name, tc := range map[string]struct {
		reply    string
		wantErr  string // "" for no error
		rejected bool
	}{
		"success":  {`{"code":"Success"}`, "", false},
		"refused":  {`{"code":"ChallengeDecryptionError","errorDescription":"bad"}`, "ChallengeDecryptionError: bad", true},
		"no code":  {`{}`, "has no code", false},
		"not json": {`<html>`, "decode", false},
	} {
		for _, kind := range []string{"success", "failure"} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				mux := http.NewServeMux()
				var srv *httptest.Server
				mux.HandleFunc("/v1.0/servicePrincipals/", func(w http.ResponseWriter, _ *http.Request) {
					_ = json.NewEncoder(w).Encode(discoveryResponse{Value: []endpoint{
						{ProviderName: validationServiceName, URI: srv.URL},
					}})
				})
				reply := func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, tc.reply) }
				mux.HandleFunc("/"+pathNotifySuccess, reply)
				mux.HandleFunc("/"+pathNotifyFailure, reply)
				srv = httptest.NewServer(mux)
				t.Cleanup(srv.Close)
				c := newTestClient(srv)

				var err error
				if kind == "success" {
					err = c.NotifySuccess(context.Background(), "txn", []byte("der"), cert)
				} else {
					err = c.NotifyFailure(context.Background(), "txn", []byte("der"), -2147467259, "boom")
				}
				switch {
				case tc.wantErr == "" && err != nil:
					t.Fatalf("err = %v, want nil", err)
				case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
					t.Fatalf("err = %v, want one containing %q", err, tc.wantErr)
				case errors.Is(err, ErrRejected) != tc.rejected:
					t.Fatalf("errors.Is(err, ErrRejected) = %v, want %v", errors.Is(err, ErrRejected), tc.rejected)
				}
			})
		}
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
		"graph error": {
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, `{"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges to complete the operation."}}`)
			},
			want: "discovery returned HTTP 403: Authorization_RequestDenied: Insufficient privileges to complete the operation.",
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

// A bearer token must never follow a redirect.
func TestClientRefusesRedirects(t *testing.T) {
	var followed bool
	mux := http.NewServeMux()
	mux.HandleFunc("/elsewhere", func(http.ResponseWriter, *http.Request) { followed = true })
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	c := New(&fakeTokens{}, "test", Endpoints{GraphURL: srv.URL + "/", ResourceURL: testResourceURL, AppID: "a"})
	if _, err := c.discover(context.Background(), validationServiceName); err == nil {
		t.Fatal("discovery followed or accepted a redirect")
	}
	if followed {
		t.Fatal("the redirect was followed")
	}
}

func TestClientBoundsResponseSize(t *testing.T) {
	srv, _ := newTestServer(t, "Success")
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"code":"` + strings.Repeat("x", maxResponseBytes) + `"}`))
	}))
	t.Cleanup(big.Close)
	c := newTestClient(srv)
	c.services[validationServiceName] = big.URL
	if err := c.Validate(context.Background(), "t", []byte("csr")); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("err = %v, want size error", err)
	}
}

func TestCheckServiceURIRejectsUserinfoQueryFragment(t *testing.T) {
	c := New(&fakeTokens{}, "test", Endpoints{GraphURL: "https://graph.example/"})
	for _, u := range []string{
		"https://u:p@svc.example/", "https://svc.example/?q=1", "https://svc.example/#f", "http://svc.example/",
		"https://svc.example#", "https://svc.example?", "https://svc.example/path?",
	} {
		if err := c.checkServiceURI(validationServiceName, u); err == nil {
			t.Errorf("%s accepted", u)
		}
	}
	if err := c.checkServiceURI(validationServiceName, "https://fef.msua06.manage.microsoft.com/TrafficGateway/Service"); err != nil {
		t.Errorf("valid URI refused: %v", err)
	}
}

// The error names the refused URI's scheme, host and path, never its
// userinfo, query or fragment, which may carry credentials.
func TestCheckServiceURIErrorNamesRedactedURI(t *testing.T) {
	c := New(&fakeTokens{}, "test", Endpoints{GraphURL: "https://graph.example/"})
	for _, uri := range []string{
		"https://user:hunter2@svc.example/p",
		"https://hunter2@svc.example/p",
		"https://svc.example/p?sig=hunter2",
		"https://svc.example/p#hunter2",
	} {
		err := c.checkServiceURI(validationServiceName, uri)
		if err == nil || !strings.Contains(err.Error(), "https://svc.example/p") || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: err = %v, want https://svc.example/p named without the secret", uri, err)
		}
	}
}

// A non-2xx error carries Intune's reason: its OData error's code and message,
// or a short excerpt of another body. Without it, an HTTP 400 can't be
// diagnosed from the bridge's logs.
func TestHTTPErrorCarriesIntuneReason(t *testing.T) {
	long := strings.Repeat("x", 1000)
	for name, tc := range map[string]struct {
		body string
		want []string
		not  []string
	}{
		"odata error": {
			body: `{"error":{"code":"ModelValidationFailure","message":"Cannot read the value '0' as a quoted JSON string value.","innererror":{"stacktrace":"at Microsoft.OData"}}}`,
			want: []string{"HTTP 400", "ModelValidationFailure: Cannot read the value '0' as a quoted JSON string value."},
			not:  []string{"stacktrace", "Microsoft.OData"},
		},
		// Intune's OData messages may quote the request, which holds the CSR
		// and so the device's challenge: keep only what comes before.
		"request quoted": {
			body: `{"error":{"code":"BadRequest","message":"Invalid payload. Error found near: \"csr\":\"MIIB-the-challenge\"} <---"}}`,
			want: []string{"BadRequest: Invalid payload."},
			not:  []string{"MIIB", "the-challenge", "Error found near"},
		},
		"flat code and message": {
			body: `{"code":"ChallengeExpired","message":"too late"}`,
			want: []string{"ChallengeExpired: too late"},
		},
		"plain text": {
			body: "upstream\n\tconnect error\x00",
			want: []string{"HTTP 400: upstream connect error"},
		},
		"long": {
			body: long,
			want: []string{strings.Repeat("x", 300) + "…"},
			not:  []string{strings.Repeat("x", 301)},
		},
		"empty": {
			body: "",
			want: []string{"returned HTTP 400"},
			not:  []string{"HTTP 400:"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			err := newTestClient(serveValidate(t, http.StatusBadRequest, tc.body)).Validate(context.Background(), "txn", []byte("der"))
			if err == nil || errors.Is(err, ErrRejected) {
				t.Fatalf("err = %v", err)
			}
			checkContains(t, err.Error(), tc.want, tc.not)
			if strings.HasSuffix(err.Error(), "HTTP 400:") {
				t.Errorf("err = %q ends with an empty reason", err)
			}
		})
	}
}

// checkContains reports each of want missing from s, and each of not in it.
func checkContains(t *testing.T, s string, want, not []string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(s, w) {
			t.Errorf("%q: want it to contain %q", s, w)
		}
	}
	for _, n := range not {
		if strings.Contains(s, n) {
			t.Errorf("%q: must not contain %q", s, n)
		}
	}
}
