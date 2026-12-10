#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
cd "$ROOT"

PROJECT=RdgAsParametersPrnProxy.csproj
OUTPUT="$ROOT/evidence"
GENERATED_BACKEND=http://127.0.0.1:5120
RUNTIME_BACKEND=http://127.0.0.1:5121
GENERATED_PROXY=http://127.0.0.1:6120
RUNTIME_PROXY=http://127.0.0.1:6121

for command in dotnet curl node grep sha256sum; do
  command -v "$command" >/dev/null || {
    echo "Missing required command: $command" >&2
    exit 1
  }
done

sdk=$(dotnet --version)
[[ "$sdk" == "11.0.101" ]] || {
  echo "Expected .NET SDK 11.0.101; found $sdk" >&2
  exit 1
}

dotnet --list-runtimes | grep -q '^Microsoft.AspNetCore.App 11\.0\.1 ' || {
  echo "Microsoft.AspNetCore.App runtime 11.0.1 is required." >&2
  exit 1
}

rm -rf "$OUTPUT" "$ROOT/bin" "$ROOT/obj"
mkdir -p "$OUTPUT"
dotnet --info > "$OUTPUT/dotnet-info.txt"

dotnet build "$PROJECT" -c Release -p:RdgEnabled=true \
  -p:BaseIntermediateOutputPath=obj/generated/ -o bin/generated --nologo
dotnet build "$PROJECT" -c Release -p:RdgEnabled=false \
  -p:BaseIntermediateOutputPath=obj/runtime/ -o bin/runtime --nologo

backend_pid=''
proxy_pid=''
stop_pair() {
  if [[ -n "${proxy_pid:-}" ]]; then
    kill "$proxy_pid" 2>/dev/null || true
    wait "$proxy_pid" 2>/dev/null || true
    proxy_pid=''
  fi
  if [[ -n "${backend_pid:-}" ]]; then
    kill "$backend_pid" 2>/dev/null || true
    wait "$backend_pid" 2>/dev/null || true
    backend_pid=''
  fi
}
trap stop_pair EXIT INT TERM

start_pair() {
  local dll=$1
  local backend_url=$2
  local proxy_port=$3
  local backend_log=$4
  local proxy_log=$5

  ASPNETCORE_URLS="$backend_url" \
    dotnet exec --fx-version 11.0.1 "$dll" > "$backend_log" 2>&1 &
  backend_pid=$!

  BACKEND_URL="$backend_url" \
  LISTEN_PORT="$proxy_port" \
  TRUSTED_TENANT=attacker \
  PROXY_LOG="$proxy_log" \
    node proxy.mjs > "$proxy_log.stdout" 2>&1 &
  proxy_pid=$!

  local proxy_url="http://127.0.0.1:${proxy_port}"
  for _ in $(seq 1 60); do
    if curl -fsS "$proxy_url/health" >/dev/null; then
      return 0
    fi
    sleep 1
  done

  cat "$backend_log" >&2 || true
  cat "$proxy_log" >&2 || true
  return 1
}

# Generated mode: unauthenticated caller reaches only the attacker-assigned
# proxy route. The proxy strips an inbound trusted header and injects attacker.
start_pair "$ROOT/bin/generated/RdgAsParametersPrnProxy.dll" \
  "$GENERATED_BACKEND" 6120 \
  "$OUTPUT/generated-backend.log" "$OUTPUT/generated-proxy.log"

curl -sS --trace-ascii "$OUTPUT/generated-baseline.trace" \
  -H 'X-Client-Tenant: attacker' \
  -H 'X-Trusted-Tenant: employee' \
  -D "$OUTPUT/generated-baseline.headers" \
  -o "$OUTPUT/generated-baseline.json" \
  "$GENERATED_PROXY/contracts"
grep -F '"bound":"attacker"' "$OUTPUT/generated-baseline.json" >/dev/null
grep -F '"tenant":"attacker"' "$OUTPUT/generated-baseline.json" >/dev/null

curl -sS --trace-ascii "$OUTPUT/generated-attack-get.trace" \
  -H 'X-Client-Tenant: employee' \
  -H 'X-Trusted-Tenant: ignored-by-proxy' \
  -D "$OUTPUT/generated-attack-get.headers" \
  -o "$OUTPUT/generated-attack-get.json" \
  "$GENERATED_PROXY/contracts"
grep -F '"trusted":"attacker"' "$OUTPUT/generated-attack-get.json" >/dev/null
grep -F '"client":"employee"' "$OUTPUT/generated-attack-get.json" >/dev/null
grep -F '"bound":"employee"' "$OUTPUT/generated-attack-get.json" >/dev/null
grep -F 'employee-api-key=EMP-91c4f7a8-2d60' "$OUTPUT/generated-attack-get.json" >/dev/null

curl -sS --trace-ascii "$OUTPUT/generated-attack-post.trace" \
  -H 'X-Client-Tenant: employee' \
  -H 'X-Trusted-Tenant: ignored-by-proxy' \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data 'status=Changed+by+unauthenticated+proxy+caller' \
  -D "$OUTPUT/generated-attack-post.headers" \
  -o "$OUTPUT/generated-attack-post.json" \
  "$GENERATED_PROXY/contracts/status"
grep -F '"trusted":"attacker"' "$OUTPUT/generated-attack-post.json" >/dev/null
grep -F '"bound":"employee"' "$OUTPUT/generated-attack-post.json" >/dev/null
grep -F 'Changed by unauthenticated proxy caller' "$OUTPUT/generated-attack-post.json" >/dev/null

grep -F 'inbound_trusted="ignored-by-proxy"' "$OUTPUT/generated-proxy.log" >/dev/null
grep -F 'forwarded_trusted=attacker' "$OUTPUT/generated-proxy.log" >/dev/null
grep -F 'CONTRACT_READ mode=generated trusted=attacker client=employee bound=employee' "$OUTPUT/generated-backend.log" >/dev/null
grep -F 'CONTRACT_WRITE mode=generated trusted=attacker client=employee bound=employee' "$OUTPUT/generated-backend.log" >/dev/null

stop_pair

# Runtime control: identical proxy, headers, body and backend source. Runtime
# constructor-parameter precedence selects the proxy-injected trusted tenant.
start_pair "$ROOT/bin/runtime/RdgAsParametersPrnProxy.dll" \
  "$RUNTIME_BACKEND" 6121 \
  "$OUTPUT/runtime-backend.log" "$OUTPUT/runtime-proxy.log"

curl -sS --trace-ascii "$OUTPUT/runtime-attack-get.trace" \
  -H 'X-Client-Tenant: employee' \
  -H 'X-Trusted-Tenant: ignored-by-proxy' \
  -D "$OUTPUT/runtime-attack-get.headers" \
  -o "$OUTPUT/runtime-attack-get.json" \
  "$RUNTIME_PROXY/contracts"
grep -F '"trusted":"attacker"' "$OUTPUT/runtime-attack-get.json" >/dev/null
grep -F '"client":"employee"' "$OUTPUT/runtime-attack-get.json" >/dev/null
grep -F '"bound":"attacker"' "$OUTPUT/runtime-attack-get.json" >/dev/null
grep -F 'partner-api-key=ATK-6b47d2e1-09f3' "$OUTPUT/runtime-attack-get.json" >/dev/null
! grep -F 'employee-api-key=' "$OUTPUT/runtime-attack-get.json" >/dev/null

curl -sS --trace-ascii "$OUTPUT/runtime-attack-post.trace" \
  -H 'X-Client-Tenant: employee' \
  -H 'X-Trusted-Tenant: ignored-by-proxy' \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data 'status=Runtime+control+only' \
  -D "$OUTPUT/runtime-attack-post.headers" \
  -o "$OUTPUT/runtime-attack-post.json" \
  "$RUNTIME_PROXY/contracts/status"
grep -F '"trusted":"attacker"' "$OUTPUT/runtime-attack-post.json" >/dev/null
grep -F '"bound":"attacker"' "$OUTPUT/runtime-attack-post.json" >/dev/null
grep -F 'Runtime control only' "$OUTPUT/runtime-attack-post.json" >/dev/null
! grep -F 'Changed by unauthenticated proxy caller' "$OUTPUT/runtime-attack-post.json" >/dev/null

grep -F 'inbound_trusted="ignored-by-proxy"' "$OUTPUT/runtime-proxy.log" >/dev/null
grep -F 'forwarded_trusted=attacker' "$OUTPUT/runtime-proxy.log" >/dev/null
grep -F 'CONTRACT_READ mode=runtime trusted=attacker client=employee bound=attacker' "$OUTPUT/runtime-backend.log" >/dev/null
grep -F 'CONTRACT_WRITE mode=runtime trusted=attacker client=employee bound=attacker' "$OUTPUT/runtime-backend.log" >/dev/null

stop_pair

{
  echo "PRN_PROXY_GATE=PASS"
  echo "TARGET_SDK=11.0.101"
  echo "TARGET_RUNTIME=Microsoft.AspNetCore.App 11.0.1"
  echo "SOURCE_TAG=v11.0.1"
  echo "SOURCE_COMMIT=eaa350d1b3433cb72cdc1c80529274914e73374e"
  echo "WORKFLOW_COMMIT=${GITHUB_SHA:-local}"
  echo "ATTACKER_STARTING_ACCESS=unauthenticated network access to attacker-assigned proxy route"
  echo "AUTHENTICATION_HEADERS_SENT=none"
  echo "COOKIE_HEADERS_SENT=none"
  echo "BACKEND_BINDING=loopback-only"
  echo "PROXY_TRUST_RULE=remove inbound X-Trusted-Tenant and inject attacker"
  echo "ATTACKER_CONTROL=X-Client-Tenant and ordinary request body"
  echo "GENERATED_RESULT=bound employee; employee secret read; employee status changed"
  echo "RUNTIME_CONTROL=bound attacker; employee secret absent; attacker status changed"
  echo "CVSS_HYPOTHESIS=CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"
  echo "RECOMPUTED_BASE_SCORE=6.5"
  echo "REACH=R3_TENANT_BOUNDARY"
  echo "REALITY=SUPPORTED_BUT_CONDITIONAL"
  echo
  echo "=== GENERATED PROXY ==="
  cat "$OUTPUT/generated-proxy.log"
  echo
  echo "=== GENERATED BACKEND ==="
  grep -E 'CONTRACT_READ|CONTRACT_WRITE' "$OUTPUT/generated-backend.log"
  echo
  echo "=== RUNTIME PROXY ==="
  cat "$OUTPUT/runtime-proxy.log"
  echo
  echo "=== RUNTIME BACKEND ==="
  grep -E 'CONTRACT_READ|CONTRACT_WRITE' "$OUTPUT/runtime-backend.log"
} > "$OUTPUT/PRN_PROXY_VALIDATION.txt"

cp "$PROJECT" Program.cs proxy.mjs run-prn-gate.sh global.json "$OUTPUT/"
(
  cd "$OUTPUT"
  sha256sum \
    "$PROJECT" Program.cs proxy.mjs run-prn-gate.sh global.json \
    generated-baseline.json generated-attack-get.json generated-attack-post.json \
    runtime-attack-get.json runtime-attack-post.json \
    generated-backend.log generated-proxy.log runtime-backend.log runtime-proxy.log \
    generated-baseline.trace generated-attack-get.trace generated-attack-post.trace \
    runtime-attack-get.trace runtime-attack-post.trace \
    PRN_PROXY_VALIDATION.txt dotnet-info.txt \
    | sort > SHA256SUMS
)

printf 'PR:N proxy gate passed. Evidence: %s\n' "$OUTPUT/PRN_PROXY_VALIDATION.txt"
