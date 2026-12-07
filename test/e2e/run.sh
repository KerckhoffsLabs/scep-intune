#!/usr/bin/env bash
# End-to-end test: a real SCEP enrollment through step-ca, the bridge and the
# Intune mock, with no Microsoft tenant. See test/e2e/README.md.
#
#   SCEP client ──HTTP──▶ step-ca (SCEP provisioner "intune")
#                            │ SCEPCHALLENGE / NOTIFYING webhooks (HTTPS)
#                            ▼
#                         bridge ──HTTPS──▶ intune-mock (Entra, Graph, Intune)
#
#   step-intune revoke ──HTTPS──▶ intune-mock (revocation requests)
#            └──────────HTTPS──▶ step-ca /1.0/revoke (JWK provisioner "intune-revoke")
#
# Everything runs as local processes on 127.0.0.1; all state lives in
# test/e2e/.work and is recreated on each run.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="$ROOT/test/e2e/.work"
BIN="$WORK/bin"
STATE="$WORK/state"
export STEPPATH="$STATE/step"

CA_HTTPS=127.0.0.1:9000
CA_HTTP=127.0.0.1:9080     # step-ca's insecureAddress: SCEP over HTTP, as devices use it
BRIDGE=127.0.0.1:8443
MOCK=127.0.0.1:8444

PIDS=()
LOGS=("$STATE/step-ca.log" "$STATE/bridge.log" "$STATE/mock.log")

log() { printf '\n== %s\n' "$*"; }
fail() {
  printf '\nE2E FAIL: %s\n' "$*" >&2
  exit 1
}

cleanup() {
  local status=$?
  for pid in "${PIDS[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
  if [[ "$status" -ne 0 ]]; then
    for f in "${LOGS[@]}"; do
      # step-ca logs whole certificates and tokens; keep only the informative lines.
      [[ -f "$f" ]] && { printf '\n----- %s\n' "$f"; grep -v -E 'path=/(sign|provisioners|health)|badger' "$f" | tail -n 25 | cut -c1-400; }
    done
  fi
}
trap cleanup EXIT

# wait_for <url> [curl options...]: polls until the URL answers.
wait_for() {
  local url=$1; shift
  for _ in $(seq 1 50); do
    curl -fsS -o /dev/null "$@" "$url" 2>/dev/null && return 0
    sleep 0.2
  done
  fail "timed out waiting for $url"
}

# ----------------------------------------------------------------- tools/build
log "Tools and binaries"
BIN="$BIN" bash "$ROOT/test/e2e/tools.sh"
export PATH="$BIN:$PATH"
(cd "$ROOT" && go build -o "$BIN/step-intune" ./cmd/step-intune && go build -o "$BIN/intune-mock" ./cmd/intune-mock)
step version | head -1
step-ca version | head -1

rm -rf "$STATE"
mkdir -p "$STATE"
cd "$STATE"
printf 'e2e-ca-password' >ca.pass
printf 'e2e-admin-password' >admin.pass

# ------------------------------------------------------------------- the CA
# RSA root and intermediate: Windows and Intune can't verify ECDSA CA
# signatures, and `step ca init` has no key-type option, so create them first.
log "CA with RSA keys and remote management"
step certificate create "E2E Root CA" root_ca.crt root_ca.key \
  --profile root-ca --kty RSA --size 2048 --password-file ca.pass >/dev/null
step ca init --deployment-type standalone --name "E2E CA" \
  --dns 127.0.0.1 --dns localhost --address "$CA_HTTPS" \
  --provisioner admin --password-file ca.pass --provisioner-password-file admin.pass \
  --root root_ca.crt --key root_ca.key --key-password-file ca.pass \
  --remote-management --admin-subject step >/dev/null
CFG="$STEPPATH/config/ca.json"
# Replace the generated intermediate with an RSA one at the same paths.
step certificate create "E2E Intermediate CA" "$STEPPATH/certs/intermediate_ca.crt" "$STEPPATH/secrets/intermediate_ca_key" \
  --profile intermediate-ca --kty RSA --size 2048 \
  --ca root_ca.crt --ca-key root_ca.key --ca-password-file ca.pass \
  --password-file ca.pass --force >/dev/null
jq --arg http "$CA_HTTP" '.insecureAddress = $http' "$CFG" >"$CFG.tmp" && mv "$CFG.tmp" "$CFG"

start_ca() {
  step-ca "$CFG" --password-file ca.pass >>"$STATE/step-ca.log" 2>&1 &
  CA_PID=$!
  PIDS+=("$CA_PID")
  wait_for "https://$CA_HTTPS/health" --cacert root_ca.crt
}
start_ca

# ------------------------------------------------- TLS for the bridge and mock
log "TLS certificates and the SCEP RA certificate"
leaf() { # leaf <name> <file prefix>
  local name=$1 prefix=$2
  step certificate create "$name" "$prefix.crt" "$prefix.key" --san 127.0.0.1 --san localhost \
    --ca "$STEPPATH/certs/intermediate_ca.crt" --ca-key "$STEPPATH/secrets/intermediate_ca_key" \
    --ca-password-file ca.pass --no-password --insecure --not-after 24h >/dev/null
  cat "$STEPPATH/certs/intermediate_ca.crt" >>"$prefix.crt"
}
leaf bridge bridge
leaf intune-mock mock
# The RA (decrypter) certificate must be an RSA leaf issued by the intermediate
# (docs/step-ca-setup.md).
step certificate create "Intune SCEP RA" ra.crt ra.key \
  --ca "$STEPPATH/certs/intermediate_ca.crt" --ca-key "$STEPPATH/secrets/intermediate_ca_key" \
  --ca-password-file ca.pass --kty RSA --size 2048 --no-password --insecure \
  --template <(echo '{"subject":{"commonName":"Intune SCEP RA"},"keyUsage":["digitalSignature","keyEncipherment"],"basicConstraints":{"isCA":false}}') >/dev/null

# ----------------------------------------------------------------- the mock
log "Intune mock"
start_mock() { # start_mock [extra flags...]
  intune-mock -listen "$MOCK" -cert mock.crt -key mock.key -base-url "https://$MOCK" "$@" >>"$STATE/mock.log" 2>&1 &
  MOCK_PID=$!
  PIDS+=("$MOCK_PID")
  wait_for "https://$MOCK/healthz" --cacert root_ca.crt
}
restart_mock() {
  kill "$MOCK_PID"
  wait "$MOCK_PID" 2>/dev/null || true
  start_mock "$@"
}
start_mock
MOCK_API="https://$MOCK/_mock/requests"
records() { curl -fsS --cacert root_ca.crt "$MOCK_API"; }
reset_records() { curl -fsS --cacert root_ca.crt -X DELETE "$MOCK_API"; }

# ------------------------------------------------- SCEP provisioner + webhooks
log "SCEP provisioner and webhooks"
step ca bootstrap --ca-url "https://$CA_HTTPS" --fingerprint "$(step certificate fingerprint root_ca.crt)" --force >/dev/null
ADMIN=(--admin-provisioner admin --admin-subject step --admin-password-file admin.pass)
step ca provisioner add intune --type SCEP \
  --include-root --encryption-algorithm-identifier 2 \
  --scep-decrypter-certificate-file ra.crt --scep-decrypter-key-file ra.key \
  "${ADMIN[@]}" >/dev/null
webhook_secret() { # webhook_secret <name> <kind> <url>: prints the generated secret
  local name=$1 kind=$2 url=$3
  step ca provisioner webhook add intune "$name" --kind "$kind" --cert-type X509 --url "$url" "${ADMIN[@]}" 2>&1 |
    sed -n 's/^Secret: *//p'
}
VALIDATE_SECRET="$(webhook_secret intune-challenge SCEPCHALLENGE "https://$BRIDGE/validate")"
NOTIFY_SECRET="$(webhook_secret intune-notify NOTIFYING "https://$BRIDGE/notify")"
[[ -n "$VALIDATE_SECRET" && -n "$NOTIFY_SECRET" ]] || fail "could not capture the webhook secrets"

log "Restart step-ca (it wires /scep/<provisioner> only at boot)"
kill "$CA_PID"
wait "$CA_PID" 2>/dev/null || true
start_ca

# --------------------------------------------------------------- the bridge
# Mutual TLS: step-ca presents its own TLS certificate (issued by its
# intermediate, DNS SAN "localhost" here) to webhook servers.
server_yaml() {
  cat <<YAML
server:
  listen: "$BRIDGE"
  tls:
    enabled: true
    cert: "$STATE/bridge.crt"
    key: "$STATE/bridge.key"
    client_ca: "$STATE/root_ca.crt"
    client_dns_names: [localhost]
logging: {format: text, level: debug}
YAML
}
{ server_yaml; echo 'intune: {tenant_id: e2e-tenant, client_id: e2e-client, client_secret: e2e-secret}'; } >bridge.yaml
# Workload identity: no client secret anywhere, a projected-token file instead.
{ server_yaml; echo 'intune: {auth: workload_identity}'; } >bridge-wi.yaml

BRIDGE_CONFIG=bridge.yaml
BRIDGE_WRAP=() # command prefix for the bridge, e.g. (timeout 10)
bridge_cmd() { # bridge_cmd [extra env assignments...]: execs the bridge; call it in a subshell or with &
  exec env SSL_CERT_FILE="$STATE/root_ca.crt" \
    SCEP_VALIDATE_SECRET="$VALIDATE_SECRET" SCEP_NOTIFY_SECRET="$NOTIFY_SECRET" \
    INTUNE_AUTHORITY_HOST="https://$MOCK/" INTUNE_GRAPH_URL="https://$MOCK/" \
    "$@" "${BRIDGE_WRAP[@]}" step-intune run --config "$BRIDGE_CONFIG"
}
start_bridge() { # start_bridge [extra env assignments...]
  bridge_cmd "$@" >>"$STATE/bridge.log" 2>&1 &
  BRIDGE_PID=$!
  PIDS+=("$BRIDGE_PID")
  wait_for "https://$BRIDGE/healthz" --cacert root_ca.crt
}
stop_bridge() {
  kill "$BRIDGE_PID"
  wait "$BRIDGE_PID" 2>/dev/null || true
}

log "Case 0: the bridge refuses to start without valid webhook secrets"
# Empty (without webhook.allow_unsigned) and not base64.
BRIDGE_WRAP=(timeout 10)
for bad in "SCEP_NOTIFY_SECRET=" "SCEP_VALIDATE_SECRET=not-base64!"; do
  if out="$(bridge_cmd "$bad" 2>&1)"; then fail "the bridge started with $bad"; fi
  grep -q '"msg":"config"' <<<"$out" || fail "the bridge didn't report a config error for $bad: $out"
done
BRIDGE_WRAP=()
echo "refused to start"

log "Bridge pointed at the mock"
start_bridge

log "Mutual TLS: webhook paths require step-ca's client certificate"
code="$(curl -s -o /dev/null -w '%{http_code}' --cacert root_ca.crt -X POST "https://$BRIDGE/validate" -d '{}')"
[[ "$code" == 403 ]] || fail "POST /validate without a client certificate answered $code, want 403"
echo "refused without a client certificate"

# ---------------------------------------------------------------- enrollment
# enroll <challenge> <name>: returns scepclient's exit status. Each enrollment
# runs in its own directory: scepclient writes csr.pem to the working directory
# and reuses it if present, which would resend an earlier request.
enroll() {
  local challenge=$1 name=$2
  mkdir -p "$STATE/$name"
  (cd "$STATE/$name" && scepclient -server-url "http://$CA_HTTP/scep/intune" -challenge "$challenge" \
    -private-key "$name.key" -certificate "$STATE/$name.crt" -cn "$name" -key-encipherment-selector \
    >"$STATE/$name.scepclient.log" 2>&1)
}
# bridge_log_since <line>: the bridge log lines written after line <line>.
bridge_log_since() { local line=$1; tail -n "+$((line + 1))" "$STATE/bridge.log"; }
bridge_log_lines() { wc -l <"$STATE/bridge.log"; }
rand() { head -c 4 /dev/urandom | od -An -tx1 | tr -d ' \n'; }

log "Case 1: valid challenge → certificate issued and reported to Intune"
reset_records
c="ok-$(rand)"
enroll "$c" ok || { cat ok.scepclient.log; fail "enrollment with $c failed"; }
# scepclient saves the leaf alone; the intermediate completes the chain.
openssl verify -CAfile root_ca.crt -untrusted "$STEPPATH/certs/intermediate_ca.crt" ok.crt >/dev/null ||
  fail "issued certificate doesn't chain to the root"
thumb="$(openssl x509 -in ok.crt -noout -fingerprint -sha1 | sed 's/.*=//')"
for _ in $(seq 1 25); do records | jq -e 'map(select(.kind=="success")) | length == 1' >/dev/null && break; sleep 0.2; done
got="$(records)"
echo "$got" | jq -e --arg c "$c" --arg t "$thumb" '
  length == 2 and
  .[0].kind == "validate" and .[0].challenge == $c and
  .[1].kind == "success" and .[1].thumbprint == $t' >/dev/null ||
  fail "unexpected mock records for $c: $got (expected thumbprint $thumb)"
echo "issued $(step certificate inspect ok.crt --short | head -2 | tail -1 | sed 's/^ *//'), reported to Intune"

log "Case 2: rejected challenge → no certificate"
reset_records
mark="$(bridge_log_lines)"
c="reject-$(rand)"
if enroll "$c" reject && [[ -s reject.crt ]]; then fail "enrollment with $c should have been refused"; fi
got="$(records)"
echo "$got" | jq -e --arg c "$c" 'map(select(.kind=="validate" and .challenge==$c)) | length >= 1' >/dev/null ||
  fail "mock didn't see the validation for $c: $got"
# A definitive rejection, not an upstream error that also yields no certificate.
grep -q "intune rejected challenge" <<<"$(bridge_log_since "$mark")" || fail "the bridge didn't report a rejection for $c"
grep -q "intune validate error" <<<"$(bridge_log_since "$mark")" && fail "the bridge treated the rejection of $c as an upstream error"
echo "$got" | jq -e 'map(select(.kind=="success")) | length == 0' >/dev/null || fail "a success was reported for $c: $got"
echo "refused"

log "Case 3: Intune temporarily unavailable → no certificate, upstream error logged"
reset_records
mark="$(bridge_log_lines)"
c="error-$(rand)"
if enroll "$c" error && [[ -s error.crt ]]; then fail "enrollment with $c should have failed"; fi
grep -q "HTTP 503" <<<"$(bridge_log_since "$mark")" || fail "the bridge didn't log Intune's 503"
echo "failed as expected"

log "Case 4: wrong Intune scope configured → sign-in fails, as with Entra"
stop_bridge
mark="$(bridge_log_lines)"
start_bridge INTUNE_RESOURCE_URL="https://wrong.example/"
reset_records
c="ok-$(rand)"
if enroll "$c" wrongscope && [[ -s wrongscope.crt ]]; then fail "enrollment should fail with a wrong resource_url"; fi
# Like Entra, the mock refuses a token for an unknown resource (invalid_resource).
grep -q "invalid_resource" <<<"$(bridge_log_since "$mark")" ||
  fail "the bridge didn't log the sign-in failure (invalid_resource)"
echo "refused"

log "Case 5: workload identity federation → certificate issued with no client secret"
stop_bridge
# Stand-in for the kubelet-projected service account token. The mock accepts
# only this exact assertion, so success proves the file's token was presented.
sa_token="e2e-projected-sa-token-$(rand)"
printf '%s' "$sa_token" >sa-token
restart_mock -client-assertion "$sa_token"
BRIDGE_CONFIG=bridge-wi.yaml
mark="$(bridge_log_lines)"
# The variables the Azure workload identity webhook injects into the pod.
start_bridge AZURE_TENANT_ID=e2e-tenant AZURE_CLIENT_ID=e2e-client \
  AZURE_FEDERATED_TOKEN_FILE="$STATE/sa-token" AZURE_AUTHORITY_HOST=https://login.microsoftonline.com/
grep -q "using workload identity federation" <<<"$(bridge_log_since "$mark")" ||
  fail "the bridge didn't use workload identity"
reset_records
c="ok-$(rand)"
enroll "$c" wi || { cat wi.scepclient.log; fail "enrollment with workload identity failed"; }
for _ in $(seq 1 25); do records | jq -e 'map(select(.kind=="success")) | length == 1' >/dev/null && break; sleep 0.2; done
records | jq -e --arg c "$c" '.[0].kind == "validate" and .[0].challenge == $c and .[1].kind == "success"' >/dev/null ||
  fail "unexpected mock records with workload identity: $(records)"
echo "issued and reported using the federated token"

log "Case 6: Intune revocation requests → revoked on step-ca by \`step-intune revoke\`"
# A JWK provisioner of its own, whose certificate template always fails: its
# key can sign revocation tokens but never get a certificate issued.
printf 'e2e-revoke-password' >revoke.pass
echo '{{ fail "intune-revoke only revokes certificates" }}' >revoke-deny.tpl
step ca provisioner add intune-revoke --type JWK --create --password-file revoke.pass \
  --x509-template revoke-deny.tpl "${ADMIN[@]}" >/dev/null
step ca provisioner list | jq -r '.[] | select(.name == "intune-revoke") | .encryptedKey' >revoke.key
[[ -s revoke.key && "$(cat revoke.key)" != null ]] || fail "could not read intune-revoke's encrypted key"
if step ca certificate denied denied.crt denied.key --provisioner intune-revoke \
  --provisioner-password-file revoke.pass --force >deny.log 2>&1; then
  fail "the intune-revoke provisioner issued a certificate"
fi
grep -q "only revokes certificates" deny.log || fail "issuance failed, but not by the template: $(cat deny.log)"
echo "intune-revoke can't issue: its template fails"

cat >revoke.yaml <<YAML
logging: {format: text, level: debug}
intune: {tenant_id: e2e-tenant, client_id: e2e-client, client_secret: e2e-secret}
revoke:
  issuer_name: "E2E Intermediate CA"
  stepca:
    url: "https://$CA_HTTPS"
    root: "$STATE/root_ca.crt"
    provisioner: intune-revoke
    key_file: "$STATE/revoke.key"
    password_file: "$STATE/revoke.pass"
YAML
REVOCATIONS="https://$MOCK/_mock/revocations"
queue_revocation() { # queue_revocation <serial> <issuer>: prints the request context
  local serial=$1 issuer=$2
  jq -cn --arg s "$serial" --arg i "$issuer" '{serialNumber: $s, issuerName: $i}' |
    curl -fsS --cacert root_ca.crt -X POST -H 'Content-Type: application/json' --data-binary @- "$REVOCATIONS" |
    jq -r .requestContext
}
run_revoke() { # run_revoke: runs one batch; returns its exit status, log in revoke.log
  env SSL_CERT_FILE="$STATE/root_ca.crt" INTUNE_AUTHORITY_HOST="https://$MOCK/" INTUNE_GRAPH_URL="https://$MOCK/" \
    timeout 60 step-intune revoke --config revoke.yaml >revoke.log 2>&1
}

restart_mock # back to client secrets (Case 5 pinned a federated assertion)
reset_records
serial="$(step certificate inspect ok.crt --format json | jq -r .serial_number)"
other="$(queue_revocation 1234567 "Contoso Issuing CA")"
ctx="$(queue_revocation "$serial" "E2E Intermediate CA")"
run_revoke || { cat revoke.log; fail "step-intune revoke failed"; }
records | jq -e --arg c "$ctx" --arg s "$serial" '
  length == 1 and .[0].kind == "revocation" and .[0].requestContext == $c and
  .[0].serialNumber == $s and .[0].succeeded == true' >/dev/null ||
  fail "unexpected revocation records: $(records)"
# Another CA's request is not downloaded (issuer filter) and stays queued.
curl -fsS --cacert root_ca.crt "$REVOCATIONS" | jq -e --arg o "$other" 'length == 1 and .[0].requestContext == $o' >/dev/null ||
  fail "unexpected pending revocations: $(curl -fsS --cacert root_ca.crt "$REVOCATIONS")"
# step-ca now refuses to renew the certificate; it tells the client only
# "unauthorized", and its own log why.
ca_mark="$(wc -l <"$STATE/step-ca.log")"
if step ca renew ok.crt ok/ok.key --force >renew.log 2>&1; then fail "step-ca renewed the revoked certificate"; fi
tail -n "+$((ca_mark + 1))" "$STATE/step-ca.log" | grep -q "certificate has been revoked" ||
  fail "renewal failed, but not as revoked: $(cat renew.log)"
echo "revoked serial $serial and reported it to Intune; step-ca refuses to renew it"

# Intune sends a request again after a lost upload: step-ca answers "already
# revoked", reported as success. A serial that isn't one is a final failure,
# and the run exits 1.
reset_records
again="$(queue_revocation "$serial" "E2E Intermediate CA")"
bad="$(queue_revocation "not-a-serial" "E2E Intermediate CA")"
if run_revoke; then cat revoke.log; fail "step-intune revoke exited 0 with a failed request"; fi
records | jq -e --arg a "$again" --arg b "$bad" '
  length == 2 and
  (map(select(.requestContext == $a))[0] | .succeeded == true) and
  (map(select(.requestContext == $b))[0] | .succeeded == false and .errorCode == 4002)' >/dev/null ||
  fail "unexpected revocation records: $(records)"
grep -q "certificate already revoked" revoke.log || fail "the second revocation wasn't seen as already revoked: $(cat revoke.log)"
echo "already revoked: reported as success; invalid serial: reported as failed (4002), exit 1"

printf '\nE2E PASS\n'
