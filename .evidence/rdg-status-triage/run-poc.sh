#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
cd "$ROOT"

PROJECT=RdgFilterStatusGuard.csproj
OUTPUT="$ROOT/evidence"
GENERATED_URL=http://127.0.0.1:5199
RUNTIME_URL=http://127.0.0.1:5200
PLATFORM_TENANT=00000000-0000-0000-0000-000000000000
API_KEY=synthetic-operator-key

for command in dotnet curl grep sha256sum; do
  command -v "$command" >/dev/null || {
    echo "Missing required command: $command" >&2
    exit 1
  }
done

[[ "$(dotnet --version)" == "11.0.101" ]]
dotnet --list-runtimes | grep -q '^Microsoft.AspNetCore.App 11\.0\.1 '

rm -rf "$OUTPUT" "$ROOT/bin" "$ROOT/obj"
mkdir -p "$OUTPUT"
dotnet --info > "$OUTPUT/dotnet-info.txt"

dotnet build "$PROJECT" -c Release -p:RdgEnabled=true \
  -p:BaseIntermediateOutputPath=obj/generated/ -o bin/generated --nologo
dotnet build "$PROJECT" -c Release -p:RdgEnabled=false \
  -p:BaseIntermediateOutputPath=obj/runtime/ -o bin/runtime --nologo

server_pid=''
stop_server() {
  if [[ -n "${server_pid:-}" ]]; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
    server_pid=''
  fi
}
trap stop_server EXIT INT TERM

start_server() {
  local dll=$1
  local url=$2
  local log=$3
  ASPNETCORE_URLS="$url" dotnet exec --fx-version 11.0.1 "$dll" >"$log" 2>&1 &
  server_pid=$!
  for _ in $(seq 1 60); do
    curl -fsS "$url/health" >/dev/null && return 0
    sleep 1
  done
  cat "$log" >&2
  return 1
}

# Generated path: direct unauthenticated access remains denied.
start_server "$ROOT/bin/generated/RdgFilterStatusGuard.dll" \
  "$GENERATED_URL" "$OUTPUT/generated-server.log"

direct_code=$(curl -sS \
  -o "$OUTPUT/generated-direct-no-key.json" -w '%{http_code}' \
  "$GENERATED_URL/accounts/$PLATFORM_TENANT/billing")
[[ "$direct_code" == "403" ]]
! grep -F 'OpsVault#8472' "$OUTPUT/generated-direct-no-key.json" >/dev/null

# Positive control: the real operator key reaches the protected record.
positive_code=$(curl -sS \
  -H "X-Operator-Key: $API_KEY" \
  -o "$OUTPUT/generated-positive.json" -w '%{http_code}' \
  "$GENERATED_URL/accounts/$PLATFORM_TENANT/billing")
[[ "$positive_code" == "200" ]]
grep -F 'OpsVault#8472' "$OUTPUT/generated-positive.json" >/dev/null

# Unauthenticated malformed input: binding failure is remapped to 403 and
# affected generated code invokes the protected handler with Guid.Empty.
malformed_get_code=$(curl -sS \
  -o "$OUTPUT/generated-malformed-get.json" -w '%{http_code}' \
  "$GENERATED_URL/accounts/not-a-guid/billing")
grep -F 'OpsVault#8472' "$OUTPUT/generated-malformed-get.json" >/dev/null

malformed_post_code=$(curl -sS -X POST \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data 'status=Unauthenticated+change' \
  -o "$OUTPUT/generated-malformed-post.json" -w '%{http_code}' \
  "$GENERATED_URL/accounts/not-a-guid/billing/status")
grep -F 'OpsVault#8472' "$OUTPUT/generated-malformed-post.json" >/dev/null
grep -F 'Unauthenticated change' "$OUTPUT/generated-malformed-post.json" >/dev/null

state_code=$(curl -sS \
  -H "X-Operator-Key: $API_KEY" \
  -o "$OUTPUT/generated-state.json" -w '%{http_code}' \
  "$GENERATED_URL/accounts/$PLATFORM_TENANT/billing")
[[ "$state_code" == "200" ]]
grep -F 'Unauthenticated change' "$OUTPUT/generated-state.json" >/dev/null

stop_server

grep -F 'API_KEY_DENY mode=generated' "$OUTPUT/generated-server.log" >/dev/null
grep -F 'BINDING_FAILURE_REMAP mode=generated' "$OUTPUT/generated-server.log" >/dev/null
grep -F 'BILLING_READ mode=generated tenant=00000000-0000-0000-0000-000000000000' \
  "$OUTPUT/generated-server.log" >/dev/null
grep -F 'BILLING_WRITE mode=generated tenant=00000000-0000-0000-0000-000000000000 status=Unauthenticated change' \
  "$OUTPUT/generated-server.log" >/dev/null

# Matched runtime RequestDelegateFactory control.
start_server "$ROOT/bin/runtime/RdgFilterStatusGuard.dll" \
  "$RUNTIME_URL" "$OUTPUT/runtime-server.log"

runtime_direct_code=$(curl -sS \
  -o "$OUTPUT/runtime-direct-no-key.json" -w '%{http_code}' \
  "$RUNTIME_URL/accounts/$PLATFORM_TENANT/billing")
[[ "$runtime_direct_code" == "403" ]]

runtime_positive_code=$(curl -sS \
  -H "X-Operator-Key: $API_KEY" \
  -o "$OUTPUT/runtime-positive.json" -w '%{http_code}' \
  "$RUNTIME_URL/accounts/$PLATFORM_TENANT/billing")
[[ "$runtime_positive_code" == "200" ]]
grep -F 'OpsVault#8472' "$OUTPUT/runtime-positive.json" >/dev/null

runtime_malformed_get_code=$(curl -sS \
  -o "$OUTPUT/runtime-malformed-get.json" -w '%{http_code}' \
  "$RUNTIME_URL/accounts/not-a-guid/billing")
[[ "$runtime_malformed_get_code" == "403" ]]
! grep -F 'OpsVault#8472' "$OUTPUT/runtime-malformed-get.json" >/dev/null

runtime_malformed_post_code=$(curl -sS -X POST \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data 'status=Unauthenticated+change' \
  -o "$OUTPUT/runtime-malformed-post.json" -w '%{http_code}' \
  "$RUNTIME_URL/accounts/not-a-guid/billing/status")
[[ "$runtime_malformed_post_code" == "403" ]]
! grep -F 'OpsVault#8472' "$OUTPUT/runtime-malformed-post.json" >/dev/null

runtime_state_code=$(curl -sS \
  -H "X-Operator-Key: $API_KEY" \
  -o "$OUTPUT/runtime-state.json" -w '%{http_code}' \
  "$RUNTIME_URL/accounts/$PLATFORM_TENANT/billing")
[[ "$runtime_state_code" == "200" ]]
grep -F '"Status":"Active"' "$OUTPUT/runtime-state.json" >/dev/null
! grep -F 'Unauthenticated change' "$OUTPUT/runtime-state.json" >/dev/null

stop_server

grep -F 'BINDING_FAILURE_REMAP mode=runtime' "$OUTPUT/runtime-server.log" >/dev/null
if grep -F 'BILLING_READ mode=runtime tenant=00000000-0000-0000-0000-000000000000' \
    "$OUTPUT/runtime-server.log" | tail -n +2 | grep . >/dev/null; then
  echo "Runtime control unexpectedly invoked the protected handler after malformed binding." >&2
  exit 1
fi
if grep -F 'BILLING_WRITE mode=runtime' "$OUTPUT/runtime-server.log" >/dev/null; then
  echo "Runtime control unexpectedly invoked the protected write handler." >&2
  exit 1
fi

{
  echo 'EVIDENCE_STATUS=PRN_UPLIFT_REPLAY_PASS'
  echo 'TARGET_SDK=11.0.101'
  echo 'TARGET_RUNTIME=Microsoft.AspNetCore.App 11.0.1'
  echo 'SOURCE_TAG=v11.0.1'
  echo 'SOURCE_COMMIT=eaa350d1b3433cb72cdc1c80529274914e73374e'
  echo "WORKFLOW_COMMIT=${GITHUB_SHA:-local}"
  echo
  echo 'ATTACKER_PRIVILEGES=NONE'
  echo 'USER_INTERACTION=NONE'
  echo 'SECURITY_BOUNDARY=operator API key'
  echo "generated_direct_no_key=$direct_code"
  echo "generated_positive_with_key=$positive_code"
  echo "generated_malformed_get=$malformed_get_code"
  echo "generated_malformed_post=$malformed_post_code"
  echo "generated_final_state=$state_code"
  echo "runtime_direct_no_key=$runtime_direct_code"
  echo "runtime_positive_with_key=$runtime_positive_code"
  echo "runtime_malformed_get=$runtime_malformed_get_code"
  echo "runtime_malformed_post=$runtime_malformed_post_code"
  echo "runtime_final_state=$runtime_state_code"
  echo
  echo '=== GENERATED EVENTS ==='
  grep -E 'API_KEY_|BINDING_FAILURE_REMAP|BILLING_READ|BILLING_WRITE' \
    "$OUTPUT/generated-server.log"
  echo
  echo '=== RUNTIME EVENTS ==='
  grep -E 'API_KEY_|BINDING_FAILURE_REMAP|BILLING_READ|BILLING_WRITE' \
    "$OUTPUT/runtime-server.log" || true
} > "$OUTPUT/prn-uplift-evidence.txt"

cp "$PROJECT" Program.cs run-poc.sh global.json "$OUTPUT/"
(
  cd "$OUTPUT"
  sha256sum \
    "$PROJECT" Program.cs run-poc.sh global.json \
    generated-server.log runtime-server.log \
    generated-direct-no-key.json generated-positive.json \
    generated-malformed-get.json generated-malformed-post.json generated-state.json \
    runtime-direct-no-key.json runtime-positive.json \
    runtime-malformed-get.json runtime-malformed-post.json runtime-state.json \
    prn-uplift-evidence.txt | sort > SHA256SUMS
)

printf '\nUnauthenticated RDG status-remap uplift reproduction passed.\n'
cat "$OUTPUT/prn-uplift-evidence.txt"
