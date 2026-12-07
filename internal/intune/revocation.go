package intune

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
)

// The Intune CA revocation API (Microsoft's IntuneRevocationClient): a CA
// connector downloads the revocation requests Intune has queued for it (a
// device retired or wiped, a profile removed), revokes each certificate, and
// uploads one result per request.
const (
	revocationServiceName   = "PkiConnectorFEService"
	revocationAPIVersion    = "5019-05-05"
	pathDownloadRevocations = "CertificateAuthorityRequests/downloadRevocationRequests"
	pathUploadRevocations   = "CertificateAuthorityRequests/uploadRevocationResults"
)

// MaxRevocationRequests is the most requests one download may ask for.
const MaxRevocationRequests = 500

// ErrorCode is the result code of one revocation request (Microsoft's
// CARequestErrorCode). Codes from 4000 to 4099 are final; Intune sends a
// request with a code from 4100 again later.
type ErrorCode int

// Result codes.
const (
	ErrorCodeNone                 ErrorCode = 0
	ErrorCodeNonRetryable         ErrorCode = 4000
	ErrorCodeParameterDataInvalid ErrorCode = 4002
	ErrorCodeCertificateNotFound  ErrorCode = 4004
	ErrorCodeNotSupported         ErrorCode = 4006
	ErrorCodeRetryable            ErrorCode = 4100
	ErrorCodeServiceUnavailable   ErrorCode = 4101
	ErrorCodeAuthentication       ErrorCode = 4103
)

// Retryable reports whether Intune sends a request with this code again.
func (c ErrorCode) Retryable() bool { return c >= ErrorCodeRetryable }

// errorCodeNames are the members of Microsoft's CARequestErrorCode enum.
var errorCodeNames = map[ErrorCode]string{
	ErrorCodeNone:                 "None",
	ErrorCodeNonRetryable:         "NonRetryableServiceException",
	4001:                          "DataSerializationError",
	ErrorCodeParameterDataInvalid: "ParameterDataInvalidError",
	4003:                          "CryptographyError",
	ErrorCodeCertificateNotFound:  "CertificateNotFoundError",
	4005:                          "ConflictError",
	ErrorCodeNotSupported:         "NotSupportedError",
	4007:                          "PayloadTooLargeError",
	ErrorCodeRetryable:            "RetryableServiceException",
	ErrorCodeServiceUnavailable:   "ServiceUnavailableException",
	4102:                          "ServiceTooBusyException",
	ErrorCodeAuthentication:       "AuthenticationException",
}

// MarshalJSON writes the code as its enum member's name, as Microsoft's C#
// client does: Intune refuses a number with HTTP 400 ("Cannot read the value
// '0' as a quoted JSON string value").
func (c ErrorCode) MarshalJSON() ([]byte, error) {
	name, ok := errorCodeNames[c]
	if !ok {
		return nil, fmt.Errorf("intune: unknown revocation error code %d", int(c))
	}
	return json.Marshal(name)
}

// RevocationRequest is one certificate Intune asks the CA to revoke.
type RevocationRequest struct {
	RequestContext  string `json:"requestContext"`
	SerialNumber    string `json:"serialNumber"`
	IssuerName      string `json:"issuerName,omitempty"`
	CAConfiguration string `json:"caConfiguration,omitempty"`
}

// RevocationResult is the outcome of one RevocationRequest. All fields are
// always sent, as Microsoft's client does.
type RevocationResult struct {
	RequestContext string    `json:"requestContext"`
	Succeeded      bool      `json:"succeeded"`
	ErrorCode      ErrorCode `json:"errorCode"`
	ErrorMessage   string    `json:"errorMessage"`
}

type downloadParameters struct {
	MaxRequests int    `json:"maxRequests"`
	IssuerName  string `json:"issuerName,omitempty"`
}

// DownloadRevocationRequests fetches at most maxRequests (1 to
// MaxRevocationRequests) pending revocation requests, only those for
// issuerName when it is set.
func (c *Client) DownloadRevocationRequests(ctx context.Context, maxRequests int, issuerName string) ([]RevocationRequest, error) {
	if maxRequests < 1 || maxRequests > MaxRevocationRequests {
		return nil, fmt.Errorf("intune: maxRequests must be between 1 and %d: %d", MaxRevocationRequests, maxRequests)
	}
	rb, _, err := c.postTo(ctx, revocationServiceName, revocationAPIVersion, pathDownloadRevocations,
		map[string]downloadParameters{"downloadParameters": {MaxRequests: maxRequests, IssuerName: issuerName}})
	if err != nil {
		return nil, err
	}
	var reply struct {
		Value *[]RevocationRequest `json:"value"`
	}
	if err := json.Unmarshal(rb, &reply); err != nil {
		return nil, fmt.Errorf("intune: decode revocation requests: %w", err)
	}
	if reply.Value == nil {
		return nil, errors.New("intune: revocation requests reply has no value")
	}
	for i, r := range *reply.Value {
		// Without its context a request can't be answered; without a serial
		// there is nothing to revoke. Either is not a reply from Intune.
		if r.RequestContext == "" || r.SerialNumber == "" {
			return nil, fmt.Errorf("intune: revocation request %d has no requestContext or serialNumber", i)
		}
	}
	return *reply.Value, nil
}

// UploadRevocationResults reports results to Intune. It returns nil only when
// Intune answers that it recorded them.
func (c *Client) UploadRevocationResults(ctx context.Context, results []RevocationResult) error {
	if len(results) == 0 {
		return errors.New("intune: no revocation results to upload")
	}
	rb, _, err := c.postTo(ctx, revocationServiceName, revocationAPIVersion, pathUploadRevocations,
		map[string][]RevocationResult{"results": results})
	if err != nil {
		return err
	}
	var reply struct {
		Value json.RawMessage `json:"value"`
	}
	if err := json.Unmarshal(rb, &reply); err != nil {
		return fmt.Errorf("intune: decode revocation upload reply: %w", err)
	}
	// Microsoft's client reads value as a string and parses it as a boolean,
	// so both true and "true" mean recorded.
	v := string(reply.Value)
	if s, err := strconv.Unquote(v); err == nil {
		v = s
	}
	if ok, err := strconv.ParseBool(v); err != nil || !ok {
		return fmt.Errorf("intune: revocation results not recorded: value %s", reply.Value)
	}
	return nil
}
