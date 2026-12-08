package revoke

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/KerckhoffsLabs/step-intune/internal/intune"
	"github.com/KerckhoffsLabs/step-intune/internal/stepca"
)

type fakeIntune struct {
	requests    []intune.RevocationRequest
	downloadErr error
	uploadErr   error

	max      int
	issuer   string
	uploaded []intune.RevocationResult
	uploads  int
	// uploadCtxErr is the upload context's Err() when the upload was made.
	uploadCtxErr error
}

func (f *fakeIntune) DownloadRevocationRequests(_ context.Context, maxRequests int, issuer string) ([]intune.RevocationRequest, error) {
	f.max, f.issuer = maxRequests, issuer
	return f.requests, f.downloadErr
}

func (f *fakeIntune) UploadRevocationResults(ctx context.Context, r []intune.RevocationResult) error {
	f.uploadCtxErr = ctx.Err()
	f.uploads++
	f.uploaded = r
	return f.uploadErr
}

// fakeCA answers each serial with the error in errs (nil when absent) and
// records the serials it was asked to revoke.
type fakeCA struct {
	errs    map[string]error
	revoked []string
	// onRevoke, when set, runs on every call, before the answer.
	onRevoke func()
}

func (f *fakeCA) Revoke(ctx context.Context, serial, _ string) error {
	f.revoked = append(f.revoked, serial)
	if f.onRevoke != nil {
		f.onRevoke()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return f.errs[serial]
}

var opts = Options{MaxRequests: 50, IssuerName: "Example Intermediate CA", Log: slog.New(slog.NewTextHandler(io.Discard, nil))}

func req(ctx, serial string) intune.RevocationRequest {
	return intune.RevocationRequest{RequestContext: ctx, SerialNumber: serial, IssuerName: "Example Intermediate CA"}
}

func TestRevokesEachRequestAndReportsIt(t *testing.T) {
	in := &fakeIntune{requests: []intune.RevocationRequest{req("a", "1234"), req("b", "5678")}}
	ca := &fakeCA{}
	sum, err := Run(context.Background(), in, ca, opts)
	if err != nil {
		t.Fatal(err)
	}
	if in.max != 50 || in.issuer != "Example Intermediate CA" {
		t.Errorf("download(max %d, issuer %q)", in.max, in.issuer)
	}
	if !reflect.DeepEqual(ca.revoked, []string{"1234", "5678"}) {
		t.Errorf("revoked %v", ca.revoked)
	}
	want := []intune.RevocationResult{{RequestContext: "a", Succeeded: true}, {RequestContext: "b", Succeeded: true}}
	if !reflect.DeepEqual(in.uploaded, want) {
		t.Errorf("uploaded %+v", in.uploaded)
	}
	if sum != (Summary{Requests: 2, Revoked: 2}) {
		t.Errorf("summary %+v", sum)
	}
}

func TestNothingQueuedUploadsNothing(t *testing.T) {
	in := &fakeIntune{}
	sum, err := Run(context.Background(), in, &fakeCA{}, opts)
	if err != nil || sum != (Summary{}) || in.uploads != 0 {
		t.Fatalf("sum %+v, err %v, uploads %d", sum, err, in.uploads)
	}
}

// step-ca stores serials in decimal (the bridge reports them so to Intune);
// a hexadecimal serial, with or without separators, is converted.
func TestSerialFormats(t *testing.T) {
	for in, want := range map[string]string{
		"1234":               "1234",
		"0001234":            "1234",
		"0x4d2":              "1234",
		"04:D2":              "1234",
		"04 d2":              "1234",
		"4d2":                "1234",
		"340282366920938463": "340282366920938463",
	} {
		got, err := DecimalSerial(in)
		if err != nil || got != want {
			t.Errorf("DecimalSerial(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "0", "00", "-5", "xyz", "12 g4", "0x"} {
		if got, err := DecimalSerial(bad); err == nil {
			t.Errorf("DecimalSerial(%q) = %q, want an error", bad, got)
		}
	}
}

func TestResultCodes(t *testing.T) {
	cases := []struct {
		name      string
		err       error
		succeeded bool
		code      intune.ErrorCode
	}{
		{"revoked", nil, true, intune.ErrorCodeNone},
		{"already revoked", &stepca.Error{Status: http.StatusBadRequest, Message: "certificate with serial number '1' is already revoked"}, true, intune.ErrorCodeNone},
		{"token refused", &stepca.Error{Status: http.StatusUnauthorized, Message: "unauthorized"}, false, intune.ErrorCodeAuthentication},
		{"forbidden", &stepca.Error{Status: http.StatusForbidden, Message: "forbidden"}, false, intune.ErrorCodeAuthentication},
		{"bad request", &stepca.Error{Status: http.StatusBadRequest, Message: "bad"}, false, intune.ErrorCodeNonRetryable},
		{"throttled", &stepca.Error{Status: http.StatusTooManyRequests, Message: "slow down"}, false, intune.ErrorCodeServiceUnavailable},
		{"CA error", &stepca.Error{Status: http.StatusInternalServerError, Message: "db down"}, false, intune.ErrorCodeServiceUnavailable},
		{"unreachable", errors.New("connection refused"), false, intune.ErrorCodeServiceUnavailable},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := &fakeIntune{requests: []intune.RevocationRequest{req("ctx", "1")}}
			sum, err := Run(context.Background(), in, &fakeCA{errs: map[string]error{"1": c.err}}, opts)
			if err != nil {
				t.Fatal(err)
			}
			r := in.uploaded[0]
			if r.RequestContext != "ctx" || r.Succeeded != c.succeeded || r.ErrorCode != c.code {
				t.Errorf("result %+v, want succeeded %v code %d", r, c.succeeded, c.code)
			}
			if !c.succeeded && r.ErrorMessage == "" {
				t.Error("a failure has no message")
			}
			if c.succeeded != (sum.Failed == 0) {
				t.Errorf("summary %+v", sum)
			}
		})
	}
}

func TestAlreadyRevokedIsCounted(t *testing.T) {
	in := &fakeIntune{requests: []intune.RevocationRequest{req("ctx", "1")}}
	ca := &fakeCA{errs: map[string]error{"1": &stepca.Error{Status: 400, Message: "already revoked"}}}
	sum, _ := Run(context.Background(), in, ca, opts)
	if sum != (Summary{Requests: 1, AlreadyRevoked: 1}) {
		t.Fatalf("summary %+v", sum)
	}
}

func TestBadSerialIsNotSentToTheCA(t *testing.T) {
	in := &fakeIntune{requests: []intune.RevocationRequest{req("ctx", "not-a-serial")}}
	ca := &fakeCA{}
	sum, _ := Run(context.Background(), in, ca, opts)
	if len(ca.revoked) != 0 {
		t.Fatalf("revoked %v", ca.revoked)
	}
	if r := in.uploaded[0]; r.Succeeded || r.ErrorCode != intune.ErrorCodeParameterDataInvalid {
		t.Errorf("result %+v", r)
	}
	if sum.Failed != 1 {
		t.Errorf("summary %+v", sum)
	}
}

// A request for another CA's certificate is refused, not revoked: a serial
// alone doesn't say which CA issued it, and step-ca records the revocation of
// any serial, so another CA's certificate would be reported revoked while it
// still works.
func TestOtherIssuerIsNotRevoked(t *testing.T) {
	other := intune.RevocationRequest{RequestContext: "ctx", SerialNumber: "1", IssuerName: "Contoso Issuing CA"}
	in := &fakeIntune{requests: []intune.RevocationRequest{other}}
	ca := &fakeCA{}
	sum, _ := Run(context.Background(), in, ca, opts)
	if len(ca.revoked) != 0 {
		t.Fatalf("revoked %v", ca.revoked)
	}
	if r := in.uploaded[0]; r.Succeeded || r.ErrorCode != intune.ErrorCodeNotSupported {
		t.Errorf("result %+v", r)
	}
	if sum.Failed != 1 {
		t.Errorf("summary %+v", sum)
	}
}

func TestIssuerMatchIgnoresCase(t *testing.T) {
	r := req("ctx", "1")
	r.IssuerName = "EXAMPLE intermediate ca"
	in := &fakeIntune{requests: []intune.RevocationRequest{r}}
	ca := &fakeCA{}
	if _, err := Run(context.Background(), in, ca, opts); err != nil || len(ca.revoked) != 1 {
		t.Fatalf("revoked %v, err %v", ca.revoked, err)
	}
}

func TestDownloadFailure(t *testing.T) {
	in := &fakeIntune{downloadErr: errors.New("HTTP 503")}
	if _, err := Run(context.Background(), in, &fakeCA{}, opts); err == nil {
		t.Fatal("no error")
	}
}

// When the upload fails the certificates are already revoked: the error is
// returned with the summary of what was done. Intune sends the requests again
// and step-ca then answers "already revoked", which is reported as success.
func TestUploadFailure(t *testing.T) {
	in := &fakeIntune{requests: []intune.RevocationRequest{req("a", "1")}, uploadErr: errors.New("HTTP 500")}
	sum, err := Run(context.Background(), in, &fakeCA{}, opts)
	if err == nil {
		t.Fatal("no error")
	}
	if sum.Revoked != 1 {
		t.Errorf("summary %+v", sum)
	}
}

// When step-ca gives no answer (unreachable, timeout), the next requests would
// each wait as long: they aren't tried, and are reported retryable, so a run
// during an outage ends in seconds and still tells Intune.
func TestStopsCallingTheCAAfterNoAnswer(t *testing.T) {
	in := &fakeIntune{requests: []intune.RevocationRequest{req("c1", "1"), req("c2", "2"), req("c3", "3")}}
	ca := &fakeCA{errs: map[string]error{"1": errors.New(`Post "https://ca/1.0/revoke": context deadline exceeded`)}}
	sum, err := Run(context.Background(), in, ca, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(ca.revoked) != 1 {
		t.Errorf("step-ca was asked %v, want only the first", ca.revoked)
	}
	if sum.Failed != 3 || len(in.uploaded) != 3 {
		t.Fatalf("summary %+v, uploaded %d results", sum, len(in.uploaded))
	}
	for i, r := range in.uploaded {
		if r.Succeeded || r.ErrorCode != intune.ErrorCodeServiceUnavailable {
			t.Errorf("result %d = %+v, want a retryable failure", i, r)
		}
	}
	for _, r := range in.uploaded[1:] {
		if !strings.Contains(r.ErrorMessage, "not tried") || !strings.Contains(r.ErrorMessage, "context deadline exceeded") {
			t.Errorf("message %q should say it wasn't tried, and why", r.ErrorMessage)
		}
	}
}

// An HTTP error from step-ca is an answer: step-ca is up, so the run goes on.
func TestCAErrorAnswersDoNotStopTheRun(t *testing.T) {
	in := &fakeIntune{requests: []intune.RevocationRequest{req("c1", "1"), req("c2", "2")}}
	ca := &fakeCA{errs: map[string]error{"1": &stepca.Error{Status: http.StatusServiceUnavailable, Message: "busy"}}}
	if _, err := Run(context.Background(), in, ca, opts); err != nil {
		t.Fatal(err)
	}
	if len(ca.revoked) != 2 {
		t.Errorf("step-ca was asked %v, want both", ca.revoked)
	}
	if !in.uploaded[1].Succeeded {
		t.Errorf("second result = %+v", in.uploaded[1])
	}
}

// When the run is cancelled (SIGTERM: the job's deadline), the requests left
// aren't tried, and the results are still uploaded, on a context of their own.
func TestUploadsAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	in := &fakeIntune{requests: []intune.RevocationRequest{req("c1", "1"), req("c2", "2"), req("c3", "3")}}
	ca := &fakeCA{onRevoke: cancel}
	sum, err := Run(ctx, in, ca, opts)
	if err != nil {
		t.Fatal(err)
	}
	if in.uploads != 1 || in.uploadCtxErr != nil {
		t.Fatalf("uploads = %d, upload context err = %v; want one upload on a live context", in.uploads, in.uploadCtxErr)
	}
	if len(ca.revoked) != 1 || sum.Failed != 3 {
		t.Errorf("step-ca was asked %v, summary %+v", ca.revoked, sum)
	}
}
