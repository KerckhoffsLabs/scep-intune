# Security model

**Threat model.** The bridge decides whether step-ca issues a certificate to
an Intune device: a `/validate` answer of `allow: true` is, in effect, an
issuance authorisation. It holds the credential that lets it validate any
Intune SCEP challenge for the tenant. Its compromise, or a way around its
checks, means certificates for devices that should not get them. Availability
matters too (enrolment stops), but integrity of the allow decision comes first.

## What the bridge enforces

### Request authentication

- Every `/validate` and `/notify` request must carry step-ca's
  `X-Smallstep-Signature`, an HMAC-SHA256 over the raw body, checked in
  constant time before anything in the body is parsed or logged.
- Each endpoint is verified with its own secret. step-ca generates a distinct
  one per webhook, so a request signed for `/validate` doesn't verify at
  `/notify` or the other way round. The bridge doesn't check that the two
  configured secrets differ: give each endpoint the secret step-ca printed for
  its webhook. Both are required: the bridge refuses
  to start with an empty one, and an empty key never verifies, unless
  `webhook.allow_unsigned` is set. That option exists only for `ca.json`-managed
  provisioners, which cannot store a secret, on a trusted network: it leaves
  the endpoint unauthenticated, and the bridge warns about it at startup.
- Unknown config keys are an error, so a misspelt secret key can't leave a
  secret unset.
- step-ca signs a `timestamp` into every webhook body. Requests whose
  timestamp is missing or further than `webhook.max_request_age` (default
  5 min, 30 s–1 h) from the bridge's clock are refused with 401, which bounds
  replay of a captured request. step-ca's single retry re-sends the same body
  after one second, inside the window. There is no nonce cache: it would break
  that retry and wouldn't work across replicas.
- Optional mutual TLS (`server.tls.client_ca`, `client_dns_names`) requires
  step-ca's own TLS client certificate for `/validate` and `/notify`; other
  clients get 403 before their body is read. `/healthz` stays open for probes.
  Without `client_dns_names`, any certificate from `client_ca` passes, which
  usually includes enrolled devices' certificates; the bridge warns about it.

### Decisions

- Only an Intune reply with `code == "Success"` allows; any other code is
  `allow: false`. Transport, auth and non-2xx failures, and a 200 without a
  code, return HTTP 502, which step-ca treats as a refusal (after one retry).
- A notification counts as delivered only when Intune answers
  `code == "Success"`. Anything else is logged as an error and returns 502 to
  step-ca, which has already issued or refused the certificate: only the
  report to Intune is affected.
- Both endpoints require a `scepTransactionID`; `/validate` also requires a
  CSR that parses, and `/notify` a certificate that parses when it reports a
  success.

### Credentials

- `intune.auth: workload_identity` exchanges a projected Kubernetes service
  account token for an Entra app token through a federated identity
  credential, so no Entra secret exists. `client_secret` must be empty in this
  mode. See [kubernetes.md](kubernetes.md).
- Every secret can come from a file (`*_file` keys, `*_FILE` env vars);
  setting one both inline and as a file is refused.
- The Entra authority host is pinned by `intune.authority_host`;
  `AZURE_AUTHORITY_HOST` can't redirect the credential.
- `scep-intune revoke` holds a step-ca JWK provisioner's encrypted key and its
  password. Use a provisioner of its own whose X.509 template always fails, so
  the key can revoke any of the CA's certificates but get none issued
  ([revocation.md](revocation.md)). It refuses a request naming another CA, and
  trusts only `revoke.stepca.root` for step-ca's TLS certificate.

### Outbound

- Redirects are never followed: every request carries a bearer token.
- Graph and Intune responses are capped at 1 MiB; discovery must answer 2xx.
- The Intune address from Graph discovery must be `https` with no userinfo,
  query or fragment.

### Inbound and TLS

- Request bodies over 1 MiB get 413; headers are capped at 32 KiB; method and
  path are matched by the router (`POST /validate`, `POST /notify`,
  `GET /healthz`).
- Every response carries `Cache-Control: no-store` and
  `X-Content-Type-Options: nosniff`.
- TLS 1.3 is the minimum by default (`server.tls.min_version: "1.2"` is
  available). The certificate and key are re-read when they change; a pair
  that fails to load keeps the previous one, and a warning is logged near
  expiry.
- Plain HTTP on a non-loopback address logs a warning: webhook bodies carry
  the device's SCEP challenge.

### Logging

The challenge, CSR, certificate, tokens and secrets are never logged.
`X-Smallstep-Webhook-ID` and `X-Request-Id` are logged for correlation.

## Deployment requirements outside the bridge

In step-ca's SCEP provisioner, if no `SCEPCHALLENGE` webhook applies **and** no
static challenge is set, **no challenge is checked at all**, and any
`SCEPCHALLENGE` webhook answering `allow: true` is sufficient on its own. The
bridge can't detect either situation. Follow the
[provisioner checklist](step-ca-setup.md#provisioner-checklist).

step-ca is the most exposed component of the issuing path. Keep it on a
current release, or rebuild its release tag with a patched Go toolchain when
its latest release lags behind Go security fixes.

## Residual risks

- **Discovered Intune host not allow-listed.** The bridge trusts Graph (over
  TLS) to name the Intune endpoint, which receives an Intune-scoped token. An
  allow-list (such as `*.manage.microsoft.com` for the commercial cloud) would
  need per-cloud values and would break the mock.
- **No rate limit.** Unauthenticated requests cost one HMAC; authenticated
  ones fan out to Intune but only step-ca can produce them. Use mutual TLS and
  the NetworkPolicy in [kubernetes.md](kubernetes.md).
- **Clock dependence.** The replay window needs NTP on step-ca and the bridge.
