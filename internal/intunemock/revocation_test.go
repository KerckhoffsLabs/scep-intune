package intunemock

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/KerckhoffsLabs/step-intune/internal/intune"
)

const intuneToken = "mock.https://api.manage.microsoft.com/.default" //nolint:gosec // G101: the mock's fake token format, not a credential

func realClient(srvURL string) *intune.Client {
	return intune.New(scopeTokens{}, "test", intune.Endpoints{
		GraphURL:    srvURL + "/",
		ResourceURL: "https://api.manage.microsoft.com/",
		AppID:       intuneAppID,
	})
}

// TestRealClientRevocationAgainstMock proves the mock speaks the revoke
// command's wire format, filters by issuer, and keeps a request until it gets
// a final result.
func TestRealClientRevocationAgainstMock(t *testing.T) {
	srv, m := newTestMock(t, Options{})
	ctxA := m.QueueRevocation("1001", "Example Intermediate CA")
	ctxB := m.QueueRevocation("1002", "Example Intermediate CA")
	ctxC := m.QueueRevocation("1003", "example intermediate ca")
	m.QueueRevocation("2001", "Contoso Issuing CA")
	c := realClient(srv.URL)
	ctx := context.Background()

	got, err := c.DownloadRevocationRequests(ctx, 2, "Example Intermediate CA")
	if err != nil {
		t.Fatal(err)
	}
	want := []intune.RevocationRequest{
		{RequestContext: ctxA, SerialNumber: "1001", IssuerName: "Example Intermediate CA"},
		{RequestContext: ctxB, SerialNumber: "1002", IssuerName: "Example Intermediate CA"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("download = %+v, want %+v", got, want)
	}

	err = c.UploadRevocationResults(ctx, []intune.RevocationResult{
		{RequestContext: ctxA, Succeeded: true},
		{RequestContext: ctxB, ErrorCode: intune.ErrorCodeServiceUnavailable, ErrorMessage: "step-ca down"},
	})
	if err != nil {
		t.Fatal(err)
	}
	// A succeeded, B is retryable and stays queued; C, same issuer in another
	// case, comes next.
	got, err = c.DownloadRevocationRequests(ctx, 500, "Example Intermediate CA")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].RequestContext != ctxB || got[1].RequestContext != ctxC {
		t.Fatalf("second download = %+v", got)
	}
	// Without a filter, every pending request.
	if got, _ = c.DownloadRevocationRequests(ctx, 500, ""); len(got) != 3 {
		t.Fatalf("unfiltered download = %+v", got)
	}

	recs := m.Records()
	if len(recs) != 2 {
		t.Fatalf("records = %+v", recs)
	}
	r := recs[0]
	if r.Kind != "revocation" || r.SerialNumber != "1001" || r.Succeeded == nil || !*r.Succeeded || r.ErrorCode != 0 {
		t.Errorf("record A = %+v", r)
	}
	r = recs[1]
	if r.SerialNumber != "1002" || r.Succeeded == nil || *r.Succeeded || r.ErrorCode != 4101 || r.ErrorMessage != "step-ca down" {
		t.Errorf("record B = %+v", r)
	}
}

// A final failure (4000 to 4099) leaves the queue, as Intune doesn't resend it.
func TestFinalFailureLeavesTheQueue(t *testing.T) {
	srv, m := newTestMock(t, Options{})
	rc := m.QueueRevocation("1", "")
	c := realClient(srv.URL)
	err := c.UploadRevocationResults(context.Background(), []intune.RevocationResult{
		{RequestContext: rc, ErrorCode: intune.ErrorCodeParameterDataInvalid, ErrorMessage: "bad"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := c.DownloadRevocationRequests(context.Background(), 1, ""); len(got) != 0 {
		t.Fatalf("still queued: %+v", got)
	}
}

func TestQueueRevocationOverHTTP(t *testing.T) {
	srv, _ := newTestMock(t, Options{})
	code, b := do(t, http.MethodPost, srv.URL+"/_mock/revocations", "",
		strings.NewReader(`{"serialNumber":"77","issuerName":"Example Intermediate CA"}`), "application/json")
	if code != http.StatusCreated {
		t.Fatalf("status = %d: %s", code, b)
	}
	var queued struct {
		RequestContext string `json:"requestContext"`
	}
	if err := json.Unmarshal(b, &queued); err != nil || queued.RequestContext == "" {
		t.Fatalf("reply = %s", b)
	}
	code, b = do(t, http.MethodGet, srv.URL+"/_mock/revocations", "", nil, "")
	if code != http.StatusOK || !strings.Contains(string(b), queued.RequestContext) || !strings.Contains(string(b), `"serialNumber":"77"`) {
		t.Fatalf("pending = %d %s", code, b)
	}
	for _, bad := range []string{`{}`, `{"serialNumber":""}`, `nope`} {
		if code, _ := do(t, http.MethodPost, srv.URL+"/_mock/revocations", "", strings.NewReader(bad), "application/json"); code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", bad, code)
		}
	}
	if code, _ := do(t, http.MethodDelete, srv.URL+"/_mock/revocations", "", nil, ""); code != http.StatusNoContent {
		t.Errorf("delete = %d", code)
	}
	if _, b = do(t, http.MethodGet, srv.URL+"/_mock/revocations", "", nil, ""); strings.TrimSpace(string(b)) != "[]" {
		t.Errorf("after delete: %s", b)
	}
}

// The revocation endpoints check what Intune does: the Intune token, the API
// version, and maxRequests.
func TestRevocationEndpointsCheckRequests(t *testing.T) {
	srv, m := newTestMock(t, Options{})
	download := srv.URL + "/pki/CertificateAuthorityRequests/downloadRevocationRequests"
	post := func(url, token, version, body string) int {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, url, bytes.NewReader([]byte(body)))
		req.Header.Set("Authorization", "Bearer "+token)
		if version != "" {
			req.Header.Set("Api-Version", version)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	ok := `{"downloadParameters":{"maxRequests":1}}`
	if code := post(download, intuneToken, "5019-05-05", ok); code != http.StatusOK {
		t.Errorf("valid = %d", code)
	}
	if code := post(download, "mock."+srv.URL+"/.default", "5019-05-05", ok); code != http.StatusUnauthorized {
		t.Errorf("Graph token = %d, want 401", code)
	}
	if code := post(download, intuneToken, "2018-02-20", ok); code != http.StatusBadRequest {
		t.Errorf("wrong API version = %d, want 400", code)
	}
	for _, body := range []string{`{"downloadParameters":{"maxRequests":0}}`, `{"downloadParameters":{"maxRequests":501}}`, `{}`} {
		if code := post(download, intuneToken, "5019-05-05", body); code != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", body, code)
		}
	}
	upload := srv.URL + "/pki/CertificateAuthorityRequests/uploadRevocationResults"
	if code := post(upload, intuneToken, "5019-05-05", `{"results":[]}`); code != http.StatusBadRequest {
		t.Errorf("empty upload = %d, want 400", code)
	}
	if code := post(upload, intuneToken, "5019-05-05", `{"results":[{"requestContext":"unknown","succeeded":true}]}`); code != http.StatusBadRequest {
		t.Errorf("unknown request context = %d, want 400", code)
	}
	// Intune reads errorCode as the name of a CARequestErrorCode member.
	rc := m.QueueRevocation("9", "")
	for _, code := range []string{`0`, `4002`, `"Bogus"`} {
		body := `{"results":[{"requestContext":"` + rc + `","succeeded":false,"errorCode":` + code + `}]}`
		if got := post(upload, intuneToken, "5019-05-05", body); got != http.StatusBadRequest {
			t.Errorf("errorCode %s = %d, want 400", code, got)
		}
	}
	if code := post(upload, intuneToken, "5019-05-05", `{"results":[{"requestContext":"`+rc+`","succeeded":true,"errorCode":"None"}]}`); code != http.StatusOK {
		t.Errorf("errorCode \"None\" = %d, want 200", code)
	}
}
