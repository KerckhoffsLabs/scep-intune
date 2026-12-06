# scep-intune

[![GitHub release](https://img.shields.io/github/release/KerckhoffsLabs/scep-intune.svg)](https://github.com/KerckhoffsLabs/scep-intune/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Go](https://img.shields.io/github/go-mod/go-version/KerckhoffsLabs/scep-intune)](go.mod)
[![codecov](https://codecov.io/gh/KerckhoffsLabs/scep-intune/graph/badge.svg)](https://codecov.io/gh/KerckhoffsLabs/scep-intune)
[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=KerckhoffsLabs_scep-intune&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=KerckhoffsLabs_scep-intune)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/KerckhoffsLabs/scep-intune/badge)](https://scorecard.dev/viewer/?uri=github.com/KerckhoffsLabs/scep-intune)

A small, stateless webhook bridge that lets a **vanilla
[step-ca](https://github.com/smallstep/certificates)** issue certificates to
**Microsoft Intune**-managed devices over SCEP.

step-ca is the SCEP server and does all the PKI. This bridge plugs into step-ca's
webhook extension point to **validate** each enrollment's dynamic challenge
against Intune and **notify** Intune of the issuance result. It holds no private
keys and terminates no SCEP.

```
device ──SCEP──▶ step-ca (SCEP provisioner)
                    │  SCEPCHALLENGE webhook ─▶ POST /validate ┐
                    │  NOTIFYING    webhook ─▶ POST /notify    ┤ this bridge ─▶ Microsoft Intune
                    ▼                                          ┘
                 issues cert
```

See [docs/architecture.md](docs/architecture.md) for the full design.

## Endpoints

| Endpoint | Wire to | Purpose |
|----------|---------|---------|
| `POST /validate` | a `SCEPCHALLENGE` webhook | validate the device's Intune challenge → `{"allow": true\|false}` |
| `POST /notify` | a `NOTIFYING` webhook | report issuance success (with cert) or failure to Intune |
| `GET /healthz` | — | liveness |

Every request is authenticated with step-ca's `X-Smallstep-Signature`
(`hex(HMAC-SHA256(secret, body))`) using the per-webhook secret; requests without
a valid signature are rejected.

## Quick start

```bash
go build -o bin/step-intune ./cmd/step-intune

INTUNE_TENANT_ID=… INTUNE_CLIENT_ID=… INTUNE_CLIENT_SECRET=… \
SCEP_VALIDATE_SECRET=… SCEP_NOTIFY_SECRET=… \
  ./bin/step-intune run --config config.example.yaml
```

Both webhook secrets are required: the bridge refuses to start without them
unless `webhook.allow_unsigned` is set. Secrets can also come from files
(`*_file` keys or `*_FILE` variables), for example a mounted Kubernetes Secret.
On Kubernetes, the Entra client secret can be replaced by **workload identity
federation**, so the bridge holds no long-lived Entra credential: see
[docs/kubernetes.md](docs/kubernetes.md).

To run the bridge in a container, build it with `CGO_ENABLED=0`. That gives a
statically linked binary, which runs in minimal images without a C library
(`scratch`, distroless or Chainguard `static`). With cgo enabled, the default
wherever a C compiler is installed, Go's `net` package links against libc and
the binary fails to start in such images.

step-ca requires the webhook URL to be **HTTPS** — enable `server.tls` or put a
TLS-terminating reverse proxy in front of the bridge.

## Revocation

When Intune asks for a certificate to be revoked (a device retired or wiped, a
profile removed), `step-intune revoke` carries it out on step-ca and reports the
result to Intune. It is the same binary, run on a schedule (a CronJob), and it
uses a step-ca JWK provisioner that can revoke but not issue:
[docs/revocation.md](docs/revocation.md).

## Configuration

Copy [`config.example.yaml`](config.example.yaml); provide secrets via the
environment. Full reference: [docs/configuration.md](docs/configuration.md).

## Testing without Microsoft

A mock of the Microsoft side (`cmd/intune-mock`) and a full SCEP end-to-end test
(`make e2e`: step-ca → bridge → mock, no tenant, revocation included) are described in
[docs/testing.md](docs/testing.md).

## Wiring step-ca + Intune

The integration lives entirely in step-ca's configuration (an SCEP provisioner +
two webhooks) plus an Entra app and Intune profiles — step-ca itself is
vanilla. Step-by-step guide, including the non-obvious gotchas:
[docs/step-ca-setup.md](docs/step-ca-setup.md).

## Security

- Requests are rejected unless the HMAC-SHA256 signature matches the per-endpoint
  secret (`SCEP_VALIDATE_SECRET` for `/validate`, `SCEP_NOTIFY_SECRET` for `/notify`).
  Both are required: the bridge refuses to start with an empty one unless
  `webhook.allow_unsigned` is set (see [docs/configuration.md](docs/configuration.md#webhook-secrets)).
- The signed request timestamp must be within `webhook.max_request_age` (5 min),
  limiting replay of a captured request.
- Optional mutual TLS (`server.tls.client_ca`) restricts the webhook endpoints to
  step-ca's own client certificate; TLS 1.3 by default; the serving certificate is
  reloaded when renewed.
- Bearer tokens are never sent across redirects, and the Intune address from Graph
  discovery must be `https` with no credentials, query or fragment.
- The bridge can only refuse what step-ca asks it: follow the
  [provisioner checklist](docs/step-ca-setup.md#provisioner-checklist).
- Threat model, what the bridge enforces and residual risks: [docs/security.md](docs/security.md).
- A definitive Intune rejection returns `allow:false`; a transient/upstream error
  returns HTTP 502 so step-ca fails the request and the device retries.
- The bridge stores **no** private keys or certificates and is safe to scale
  horizontally.

## License

[MIT](LICENSE) © KerckhoffsLabs and contributors
