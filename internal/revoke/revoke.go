// Package revoke carries out Intune's certificate revocation requests on
// step-ca: it downloads the pending requests, revokes each certificate, and
// reports one result per request back to Intune.
package revoke

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/KerckhoffsLabs/step-intune/internal/intune"
	"github.com/KerckhoffsLabs/step-intune/internal/stepca"
)

// reason is the revocation's text in step-ca's database and logs.
const reason = "revoked at Intune's request"

// Intune is the revocation API of internal/intune's Client.
type Intune interface {
	DownloadRevocationRequests(ctx context.Context, maxRequests int, issuerName string) ([]intune.RevocationRequest, error)
	UploadRevocationResults(ctx context.Context, results []intune.RevocationResult) error
}

// CA revokes a certificate by its decimal serial: internal/stepca's Client.
type CA interface {
	Revoke(ctx context.Context, serial, reason string) error
}

// Options configure a run.
type Options struct {
	MaxRequests int    // the most requests one run handles, 1 to intune.MaxRevocationRequests
	IssuerName  string // the issuing CA's common name, as the bridge reports it to Intune
	Log         *slog.Logger
}

// Summary counts what one run did.
type Summary struct {
	Requests       int // downloaded
	Revoked        int // revoked now
	AlreadyRevoked int // revoked before, reported as success
	Failed         int // reported as failed
}

// Run handles one batch of at most opts.MaxRequests requests. It returns an
// error when the requests can't be downloaded or the results can't be uploaded;
// a request that fails is reported to Intune and counted in Summary.Failed.
func Run(ctx context.Context, in Intune, ca CA, opts Options) (Summary, error) {
	var sum Summary
	reqs, err := in.DownloadRevocationRequests(ctx, opts.MaxRequests, opts.IssuerName)
	if err != nil {
		return sum, fmt.Errorf("download revocation requests: %w", err)
	}
	sum.Requests = len(reqs)
	if len(reqs) == 0 {
		opts.Log.Info("no revocation requests")
		return sum, nil
	}
	results := make([]intune.RevocationResult, 0, len(reqs))
	// noAnswer is why step-ca last gave no answer (unreachable, timeout, run
	// cancelled). Each further call would wait as long, possibly past the
	// job's deadline, so the requests left aren't tried: they're reported
	// retryable, and Intune sends them again.
	var noAnswer error
	for _, r := range reqs {
		var res intune.RevocationResult
		var already bool
		if noAnswer != nil {
			res = notTried(r, noAnswer)
		} else {
			res, already, noAnswer = revokeOne(ctx, ca, opts.IssuerName, r)
		}
		log := opts.Log.With("request_context", r.RequestContext, "serial", r.SerialNumber, "issuer", r.IssuerName)
		switch {
		case !res.Succeeded:
			sum.Failed++
			log.Error("revocation failed", "error_code", int(res.ErrorCode), "retryable", res.ErrorCode.Retryable(), "err", res.ErrorMessage)
		case already:
			sum.AlreadyRevoked++
			log.Info("certificate already revoked")
		default:
			sum.Revoked++
			log.Info("certificate revoked")
		}
		results = append(results, res)
	}
	// The run may have been cancelled (SIGTERM at the job's deadline): the
	// results still go to Intune, within the grace period before SIGKILL.
	uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), uploadTimeout)
	defer cancel()
	if err := in.UploadRevocationResults(uctx, results); err != nil {
		return sum, fmt.Errorf("upload revocation results: %w", err)
	}
	return sum, nil
}

// uploadTimeout bounds the upload of the results. Kubernetes waits 30 s by
// default between SIGTERM and SIGKILL.
const uploadTimeout = 20 * time.Second

// notTried is the result of a request left untried because step-ca gave no
// answer to an earlier one.
func notTried(r intune.RevocationRequest, why error) intune.RevocationResult {
	return intune.RevocationResult{
		RequestContext: r.RequestContext, ErrorCode: intune.ErrorCodeServiceUnavailable,
		ErrorMessage: fmt.Sprintf("not tried: step-ca gave no answer to an earlier request: %v", why),
	}
}

// revokeOne carries out one request. already reports a success that found the
// certificate revoked before; noAnswer is set when step-ca gave no answer.
func revokeOne(ctx context.Context, ca CA, issuer string, r intune.RevocationRequest) (res intune.RevocationResult, already bool, noAnswer error) {
	fail := func(code intune.ErrorCode, format string, args ...any) (intune.RevocationResult, bool, error) {
		return intune.RevocationResult{RequestContext: r.RequestContext, ErrorCode: code, ErrorMessage: fmt.Sprintf(format, args...)}, false, nil
	}
	ok := intune.RevocationResult{RequestContext: r.RequestContext, Succeeded: true}
	// Intune filters by issuer on download; a request that still names another
	// CA must not be revoked here: step-ca records the revocation of any serial,
	// so another CA's certificate would be reported revoked and keep working.
	if r.IssuerName != "" && !strings.EqualFold(r.IssuerName, issuer) {
		return fail(intune.ErrorCodeNotSupported, "issued by %q, not by this CA (%q)", r.IssuerName, issuer)
	}
	serial, err := DecimalSerial(r.SerialNumber)
	if err != nil {
		return fail(intune.ErrorCodeParameterDataInvalid, "%v", err)
	}
	err = ca.Revoke(ctx, serial, reason)
	var ce *stepca.Error
	switch {
	case err == nil:
		return ok, false, nil
	case errors.As(err, &ce) && ce.AlreadyRevoked():
		return ok, true, nil
	case errors.As(err, &ce) && (ce.Status == http.StatusUnauthorized || ce.Status == http.StatusForbidden):
		// The provisioner's token was refused: a setup problem, retried once fixed.
		return fail(intune.ErrorCodeAuthentication, "step-ca refused the revocation token: %s", ce.Message)
	case errors.As(err, &ce) && ce.Status != http.StatusTooManyRequests && ce.Status < http.StatusInternalServerError:
		return fail(intune.ErrorCodeNonRetryable, "step-ca refused the revocation: HTTP %d: %s", ce.Status, ce.Message)
	case errors.As(err, &ce):
		// 429 or 5xx: step-ca may succeed later.
		return fail(intune.ErrorCodeServiceUnavailable, "%v", err)
	default:
		// No answer: unreachable, timed out, or the run was cancelled.
		res, _, _ = fail(intune.ErrorCodeServiceUnavailable, "%v", err)
		return res, false, err
	}
}

// DecimalSerial returns serial in decimal, as step-ca stores serials. The
// bridge reports serials to Intune in decimal; a serial with hexadecimal
// letters, a 0x prefix, or ':' or ' ' separators is read as hexadecimal.
func DecimalSerial(serial string) (string, error) {
	s := strings.TrimSpace(serial)
	base := 10
	if h, ok := strings.CutPrefix(strings.ToLower(s), "0x"); ok {
		s, base = h, 16
	}
	if strings.ContainsAny(s, ": ") || strings.ContainsAny(strings.ToLower(s), "abcdef") {
		s, base = strings.NewReplacer(":", "", " ", "").Replace(s), 16
	}
	n, ok := new(big.Int).SetString(s, base)
	if !ok || s == "" || strings.ContainsAny(s, "+-") || n.Sign() <= 0 {
		return "", fmt.Errorf("invalid certificate serial number %q", serial)
	}
	return n.String(), nil
}
