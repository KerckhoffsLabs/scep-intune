# Revocation: `step-intune revoke`

When a device is retired, wiped or removed from Intune, Intune asks the CA to
revoke the certificates it issued the device. It queues a
**revocation request** that the CA's connector must download, carry out, and
answer. `step-intune revoke` is that connector for step-ca. Each run handles one
batch and exits:

```
step-intune revoke ──▶ Intune   downloadRevocationRequests (only this CA's: revoke.issuer_name)
        │
        ├────────────▶ step-ca  POST /1.0/revoke, one per request (a JWK provisioner's one-time token)
        │
        └────────────▶ Intune   uploadRevocationResults (one result per request)
```

Run it on a schedule: a Kubernetes CronJob every 15 minutes is enough. Intune
sends again any request it has no result for, so a run that fails loses
nothing.

The bridge itself plays no part: `step-intune revoke` is the same binary and
reads the same config format, plus a `revoke:` section.

## The Intune API

These are the calls of Microsoft's own client
([`IntuneRevocationClient`](https://github.com/microsoft/Intune-Resource-Access/blob/develop/src/CsrValidation/csharp/ScepValidation/IntuneRevocationClient.cs)):

- **Service:** `PkiConnectorFEService`, found through the same Graph discovery
  as the SCEP validation service, with the same Entra app and token. Microsoft
  documents no permission beyond the one the bridge already has
  (`scep_challenge_provider`).
- **API version:** `5019-05-05`.

| Call | Body | Reply |
| --- | --- | --- |
| `CertificateAuthorityRequests/downloadRevocationRequests` | `{"downloadParameters": {"maxRequests": 1-500, "issuerName": "..."}}` | `{"value": [{"requestContext", "serialNumber", "issuerName", "caConfiguration"}]}` |
| `CertificateAuthorityRequests/uploadRevocationResults` | `{"results": [{"requestContext", "succeeded", "errorCode", "errorMessage"}]}` | `{"value": true}` |

`errorCode` is the name of a member of Microsoft's `CARequestErrorCode` enum
(`"None"`, `"ParameterDataInvalidError"`, ...), as their C# client sends it:
Intune refuses a number with HTTP 400 (`Cannot read the value '0' as a quoted
JSON string value`).

After each download, Intune sends no revocation request for 60 minutes
(Microsoft's [API reference](https://learn.microsoft.com/en-us/intune/intune-service/protect/scep-libraries-apis)):
a request one run downloads but fails to answer comes back an hour later.

Tested against a real tenant with a Windows device: retiring it in Intune
queued, within two minutes, a request for every certificate Intune had issued
it, including those of SCEP profiles deleted since, expired ones and renewed
ones. Microsoft lists removing the SCEP profile among the triggers too, but
deleting a profile or removing its assignment queued none (we waited up to 33
minutes), and Windows kept the certificates.

## What it reports

| step-ca's answer | Result sent to Intune | Intune |
| --- | --- | --- |
| Revoked | succeeded | done |
| Already revoked (a request sent again after a lost upload) | succeeded | done |
| Serial number unreadable | failed, `4002` ParameterDataInvalid | final |
| Request names another CA (`issuerName` ≠ `revoke.issuer_name`) | failed, `4006` NotSupported, nothing revoked | final |
| Token refused (HTTP 401 or 403): wrong key, provisioner removed, clock skew | failed, `4103` Authentication | retried |
| Other 4xx | failed, `4000` NonRetryable | final |
| 429, 5xx, or step-ca unreachable | failed, `4101` ServiceUnavailable | retried |
| Not tried: step-ca gave no answer to an earlier request of the run | failed, `4101` ServiceUnavailable | retried |

**When step-ca doesn't answer.** A request step-ca gives no answer to (unreachable,
or no response within 30 seconds) ends the run's calls to step-ca: the requests
left aren't tried, and are reported retryable. A run during an outage so takes
seconds rather than 30 seconds per request, and still reports to Intune. An HTTP
error from step-ca is an answer, and the run goes on.

**When the run is stopped.** On SIGTERM, as Kubernetes sends at
`activeDeadlineSeconds`, the requests left aren't tried either, and the results
are uploaded within 20 seconds, before the default 30-second grace period ends.

The run exits `1` if any request failed or Intune couldn't be reached, so the
Job shows the failure; otherwise it exits `0`.

**Serial numbers.** step-ca stores serials in decimal, and the bridge reports
them to Intune in decimal (`certificateSerialNumber`), so Intune sends them back
that way. A serial with hexadecimal letters, a `0x` prefix, or `:` or space
separators is read as hexadecimal.

**Why the issuer check.** step-ca records the revocation of any serial, even one
it never issued. A request for another CA's certificate, revoked here, would be
reported to Intune as done while that certificate kept working. Intune filters
the download by `issuerName`; the command also refuses any request that still
names another CA.

## 1. A provisioner that can only revoke

step-ca accepts a revocation token from any provisioner, but a JWK provisioner's
key can also get certificates issued. Give the command a provisioner of its own,
whose X.509 template always fails, so that its key is useless for anything but
revocation:

```sh
echo '{{ fail "intune-revoke only revokes certificates" }}' > revoke-deny.tpl
step ca provisioner add intune-revoke --type JWK --create \
  --password-file revoke.pass --x509-template revoke-deny.tpl \
  --admin-provisioner <admin> --admin-subject <subject>

# The command's key: the provisioner's encrypted private key.
step ca provisioner list | jq -r '.[] | select(.name == "intune-revoke") | .encryptedKey' > revoke.key
```

Check it can't issue. This must fail with "intune-revoke only revokes
certificates":

```sh
step ca certificate test test.crt test.key --provisioner intune-revoke --provisioner-password-file revoke.pass
```

Store `revoke.key` and `revoke.pass` as a Secret mounted into the CronJob's pod.
Anyone holding both can revoke any certificate from this CA, but nothing more.
Neither file belongs in Git. Leave SSH off on this provisioner (no `--ssh`), so
its key can't sign SSH certificates either.

## 2. Configuration

```yaml
intune:                      # the bridge's settings (configuration.md)
  tenant_id: ""
  client_id: ""
  client_secret_file: /etc/step-intune/entra/client-secret   # or auth: workload_identity
logging:
  format: json
revoke:
  # The issuing CA's common name: the bridge reports it to Intune as
  # issuingCertificateAuthority. Only this CA's requests are downloaded.
  issuer_name: "Example Intermediate CA"
  max_requests: 100          # per run, 1 to 500
  stepca:
    url: "https://step-ca.step-ca.svc"         # its host must be one of step-ca's dnsNames
    root: /etc/step-intune/stepca/root_ca.crt   # the root step-ca's TLS certificate chains to
    provisioner: intune-revoke
    key_file: /etc/step-intune/revoke/key           # ca.json's encryptedKey (a JWE)
    password_file: /etc/step-intune/revoke/password
```

The bridge accepts the same file and ignores `revoke:`; the revoke command needs
no `server:` or `webhook:` settings. Every key is described in
[configuration.md](configuration.md).

The token's audience is `<url>/1.0/revoke`. step-ca accepts it only if the URL's
host is one of its `dnsNames` (any port), so use the name step-ca's TLS
certificate carries.

## 3. Running it

```sh
step-intune revoke --config /etc/step-intune/revoke.yaml
```

As a Kubernetes CronJob, next to the bridge, with the same Entra credential
(a client secret, or workload identity as in [kubernetes.md](kubernetes.md)):

```yaml
apiVersion: batch/v1
kind: CronJob
metadata:
  name: step-intune-revoke
spec:
  schedule: "*/15 * * * *"
  concurrencyPolicy: Forbid     # one batch at a time
  jobTemplate:
    spec:
      backoffLimit: 0           # the next run retries
      activeDeadlineSeconds: 600
      template:
        spec:
          restartPolicy: Never
          automountServiceAccountToken: false
          securityContext: {runAsNonRoot: true, seccompProfile: {type: RuntimeDefault}}
          containers:
            - name: revoke
              image: <your-registry>/step-intune:<version>@sha256:<digest>   # the bridge's image
              args: [revoke, --config, /etc/step-intune/revoke.yaml]
              securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
              volumeMounts:
                - {name: config, mountPath: /etc/step-intune/revoke.yaml, subPath: revoke.yaml, readOnly: true}
                - {name: entra, mountPath: /etc/step-intune/entra, readOnly: true}
                - {name: revoke-key, mountPath: /etc/step-intune/revoke, readOnly: true}
                - {name: stepca-root, mountPath: /etc/step-intune/stepca, readOnly: true}
          volumes:
            - {name: config, configMap: {name: step-intune-revoke}}
            - {name: entra, secret: {secretName: step-intune-entra}}
            - {name: revoke-key, secret: {secretName: step-intune-revoke-key}}   # key, password
            - {name: stepca-root, configMap: {name: step-ca-root}}               # root_ca.crt
```

The pod needs egress to Entra and Intune (as the bridge does) and to step-ca's
HTTPS port.

## Checking it works

Every run logs one line per request, and a summary:

```
level=INFO msg="certificate revoked" request_context=... serial=2802306... issuer="Example Intermediate CA"
level=INFO msg="revocation run done" requests=1 revoked=1 already_revoked=0 failed=0
```

On step-ca, a revoked certificate can no longer be renewed, and it appears in
the CRL when the CRL is enabled.

| Symptom | Cause |
| --- | --- |
| `requests=0` while Intune shows revocations pending | `revoke.issuer_name` differs from the CN the bridge reports (the issuing intermediate's) |
| `4103`: `step-ca refused the revocation token` | Wrong key or password, provisioner renamed or removed, the URL's host isn't one of step-ca's `dnsNames`, or the clocks differ by more than a minute |
| `provisioner key: ... can't decrypt ...: wrong password, or not a provisioner key` | `password_file` doesn't decrypt `key_file` |
| `provisioner key: the password file doesn't exist` (or is empty, or can't be read) | `password_file` is wrong or not mounted; errors never name that file, so check the config |
| `PkiConnectorFEService endpoint not found in discovery` | Graph doesn't list the revocation service for this tenant or cloud |
