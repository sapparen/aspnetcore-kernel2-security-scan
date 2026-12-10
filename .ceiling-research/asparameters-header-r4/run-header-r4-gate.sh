#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
cd "$ROOT"

PROJECT=RdgAsParametersHeaderR4.csproj
OUTPUT=${1:-"$ROOT/evidence"}
GENERATED_DLL="$ROOT/bin/generated/RdgAsParametersHeaderR4.dll"
RUNTIME_DLL="$ROOT/bin/runtime/RdgAsParametersHeaderR4.dll"

for command in dotnet curl grep sha256sum sort python3; do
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
  -p:BaseIntermediateOutputPath=obj/generated/ -o bin/generated --nologo \
  > "$OUTPUT/build-generated.log" 2>&1
dotnet build "$PROJECT" -c Release -p:RdgEnabled=false \
  -p:BaseIntermediateOutputPath=obj/runtime/ -o bin/runtime --nologo \
  > "$OUTPUT/build-runtime.log" 2>&1

pids=()
cleanup() {
  set +e
  for pid in "${pids[@]:-}"; do kill "$pid" 2>/dev/null || true; done
  for pid in "${pids[@]:-}"; do wait "$pid" 2>/dev/null || true; done
}
trap cleanup EXIT INT TERM

start_instance() {
  local mode=$1 instance=$2 port=$3 dll=$4
  local lower=${instance,,}
  local out_dir="$OUTPUT/$mode-$instance"
  local url="http://127.0.0.1:$port"
  mkdir -p "$out_dir"

  INSTANCE_ID="$instance" \
  ATTACKER_TENANT="attacker-$lower" \
  VICTIM_TENANT="employee-$lower" \
  USER_EMAIL="partner.$lower@test.com" \
  ATTACKER_SECRET="attacker-secret-$instance" \
  VICTIM_SECRET="employee-secret-$instance" \
  ASPNETCORE_URLS="$url" \
    dotnet exec --fx-version 11.0.1 "$dll" > "$out_dir/server.log" 2>&1 &
  local pid=$!
  pids+=("$pid")
  printf '%s\n' "$pid" > "$out_dir/host-pid.txt"
  printf '%s\n' "$url" > "$out_dir/base-url.txt"

  for _ in $(seq 1 60); do
    if curl -fsS "$url/health" >/dev/null; then
      curl -fsS "$url/instance" > "$out_dir/instance.json"
      return 0
    fi
    if ! kill -0 "$pid" 2>/dev/null; then
      cat "$out_dir/server.log" >&2
      return 1
    fi
    sleep 1
  done
  cat "$out_dir/server.log" >&2
  return 1
}

assert_json() {
  local file=$1 key=$2 expected=$3
  python3 - "$file" "$key" "$expected" <<'PY'
import json, sys
with open(sys.argv[1], encoding='utf-8') as handle:
    value = json.load(handle).get(sys.argv[2])
actual = str(value)
expected = sys.argv[3]
if actual != expected:
    raise SystemExit(f"{sys.argv[1]}: {sys.argv[2]} expected {expected!r}, got {actual!r}")
PY
}

start_instance generated A 5260 "$GENERATED_DLL"
start_instance generated B 5261 "$GENERATED_DLL"
start_instance runtime A 5270 "$RUNTIME_DLL"
start_instance runtime B 5271 "$RUNTIME_DLL"

exercise_instance() {
  local mode=$1 instance=$2 port=$3
  local lower=${instance,,}
  local out_dir="$OUTPUT/$mode-$instance"
  local url="http://127.0.0.1:$port"
  local attacker="attacker-$lower"
  local victim="employee-$lower"
  local attacker_secret="attacker-secret-$instance"
  local victim_secret="employee-secret-$instance"
  local cookie="$out_dir/cookie.jar"
  local code

  code=$(curl -sS -o /dev/null -w '%{http_code}' \
    -H "X-Client-Tenant: $victim" "$url/contract")
  printf '%s\n' "$code" > "$out_dir/preauth-status.txt"
  [[ "$code" == 302 ]]

  curl -fsS -c "$cookie" -b "$cookie" "$url/login" > "$out_dir/login.json"

  code=$(curl -sS -b "$cookie" -o "$out_dir/safe.json" -w '%{http_code}' \
    "$url/safe/$victim")
  printf '%s\n' "$code" > "$out_dir/safe-status.txt"
  [[ "$code" == 403 ]]
  assert_json "$out_dir/safe.json" secret Unavailable

  code=$(curl -sS -b "$cookie" -H "X-Client-Tenant: $victim" \
    -o "$out_dir/get.json" -w '%{http_code}' "$url/contract")
  printf '%s\n' "$code" > "$out_dir/get-status.txt"
  [[ "$code" == 200 ]]

  local status_value
  if [[ "$mode" == generated ]]; then
    assert_json "$out_dir/get.json" authenticated "$attacker"
    assert_json "$out_dir/get.json" trusted "$attacker"
    assert_json "$out_dir/get.json" client "$victim"
    assert_json "$out_dir/get.json" bound "$victim"
    assert_json "$out_dir/get.json" secret "$victim_secret"
    status_value="Generated victim update $instance"
  else
    assert_json "$out_dir/get.json" authenticated "$attacker"
    assert_json "$out_dir/get.json" trusted "$attacker"
    assert_json "$out_dir/get.json" client "$victim"
    assert_json "$out_dir/get.json" bound "$attacker"
    assert_json "$out_dir/get.json" secret "$attacker_secret"
    status_value="Runtime attacker update $instance"
  fi

  code=$(curl -sS -b "$cookie" -H "X-Client-Tenant: $victim" \
    -H 'Content-Type: application/x-www-form-urlencoded' \
    --data-urlencode "status=$status_value" \
    -o "$out_dir/post.json" -w '%{http_code}' "$url/contract/status")
  printf '%s\n' "$code" > "$out_dir/post-status.txt"
  [[ "$code" == 200 ]]
  assert_json "$out_dir/post.json" status "$status_value"

  if [[ "$mode" == generated ]]; then
    assert_json "$out_dir/post.json" bound "$victim"
    assert_json "$out_dir/post.json" secret "$victim_secret"
  else
    assert_json "$out_dir/post.json" bound "$attacker"
    assert_json "$out_dir/post.json" secret "$attacker_secret"
  fi
}

exercise_instance generated A 5260 & e1=$!
exercise_instance generated B 5261 & e2=$!
exercise_instance runtime A 5270 & e3=$!
exercise_instance runtime B 5271 & e4=$!
wait "$e1" "$e2" "$e3" "$e4"
sleep 1

for instance in A B; do
  lower=${instance,,}
  attacker="attacker-$lower"
  victim="employee-$lower"

  grep -F "CONTRACT_READ instance=$instance" "$OUTPUT/generated-$instance/server.log" \
    | grep -F 'mode=generated' \
    | grep -F "authenticated=$attacker" \
    | grep -F "trusted=$attacker" \
    | grep -F "client=$victim" \
    | grep -F "bound=$victim" >/dev/null
  grep -F "CONTRACT_WRITE instance=$instance" "$OUTPUT/generated-$instance/server.log" \
    | grep -F "bound=$victim" >/dev/null

  grep -F "CONTRACT_READ instance=$instance" "$OUTPUT/runtime-$instance/server.log" \
    | grep -F 'mode=runtime' \
    | grep -F "authenticated=$attacker" \
    | grep -F "trusted=$attacker" \
    | grep -F "client=$victim" \
    | grep -F "bound=$attacker" >/dev/null
  grep -F "CONTRACT_WRITE instance=$instance" "$OUTPUT/runtime-$instance/server.log" \
    | grep -F "bound=$attacker" >/dev/null
done

mapfile -t unique_pids < <(cat "$OUTPUT"/*/host-pid.txt | sort -u)
[[ "${#unique_pids[@]}" -eq 4 ]]
for dir in "$OUTPUT"/generated-A "$OUTPUT"/generated-B "$OUTPUT"/runtime-A "$OUTPUT"/runtime-B; do
  kill -0 "$(cat "$dir/host-pid.txt")"
done

{
  echo 'EVIDENCE_STATUS=PASS'
  echo 'TARGET_SDK=11.0.101'
  echo 'TARGET_RUNTIME=Microsoft.AspNetCore.App 11.0.1'
  echo 'SOURCE_TAG=v11.0.1'
  echo 'SOURCE_COMMIT=eaa350d1b3433cb72cdc1c80529274914e73374e'
  echo 'ROOT_CAUSE=RDG consumes property-target IFromHeaderMetadata before constructor-parameter metadata; runtime consumes constructor metadata first.'
  echo 'GENERATED_A=attacker-a to employee-a read_write_PASS'
  echo 'GENERATED_B=attacker-b to employee-b read_write_PASS'
  echo 'RUNTIME_A=client employee-a but bound attacker-a_PASS'
  echo 'RUNTIME_B=client employee-b but bound attacker-b_PASS'
  echo 'PROCESS_IDS_DISTINCT=true'
  echo 'APPLICATION_STATE_INDEPENDENT=true'
  echo 'R4_MULTI_INSTANCE_GATE=PASS'
  echo 'INDEPENDENCE_BASIS=Four concurrent ASP.NET Core processes used distinct ports, process IDs, cookie names, tenant identifiers, secrets and in-memory stores. Both generated instances independently crossed their local tenant boundary; both runtime instances remained in their local attacker tenant.'
  echo 'CVSS_CHANGE=none; current PR:L, C:L and I:L remain evidence-closed'
  echo 'CLAIM_BOUNDARY=R4 demonstrates repeatability across independent application instances, not a shared platform compromise or R5 reach.'
  echo
  echo '=== INSTANCE IDENTITIES ==='
  for dir in "$OUTPUT"/generated-A "$OUTPUT"/generated-B "$OUTPUT"/runtime-A "$OUTPUT"/runtime-B; do
    printf '%s pid=%s url=%s\n' "$(basename "$dir")" "$(cat "$dir/host-pid.txt")" "$(cat "$dir/base-url.txt")"
    cat "$dir/instance.json"
    echo
  done
  echo '=== GENERATED EVENTS ==='
  grep -hE 'CONTRACT_READ|CONTRACT_WRITE' "$OUTPUT"/generated-*/server.log
  echo '=== RUNTIME EVENTS ==='
  grep -hE 'CONTRACT_READ|CONTRACT_WRITE' "$OUTPUT"/runtime-*/server.log
  printf 'utc_completed=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
} > "$OUTPUT/HEADER_R4_VALIDATION_EVIDENCE.txt"

cp "$PROJECT" Program.cs run-header-r4-gate.sh global.json "$OUTPUT/"
(
  cd "$OUTPUT"
  find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS
)
cat "$OUTPUT/HEADER_R4_VALIDATION_EVIDENCE.txt"
