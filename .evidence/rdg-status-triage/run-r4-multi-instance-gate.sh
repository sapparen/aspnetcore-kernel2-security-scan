#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
PROJECT="$ROOT/RdgFilterStatusGuard.csproj"
EVIDENCE_DIR=${1:-"$ROOT/evidence-r4"}
IMAGE=${RDG_RUNTIME_IMAGE:-mcr.microsoft.com/dotnet/aspnet:11.0.1}
API_KEY=synthetic-operator-key
TENANT=00000000-0000-0000-0000-000000000000

for command in dotnet docker curl grep sha256sum; do
  command -v "$command" >/dev/null || {
    echo "Missing required command: $command" >&2
    exit 1
  }
done

[[ "$(dotnet --version)" == "11.0.101" ]]
dotnet --list-runtimes | grep -q '^Microsoft.AspNetCore.App 11\.0\.1 '

rm -rf "$EVIDENCE_DIR" "$ROOT/bin-r4" "$ROOT/obj-r4"
mkdir -p "$EVIDENCE_DIR"

dotnet --info > "$EVIDENCE_DIR/dotnet-info.txt"
docker version > "$EVIDENCE_DIR/docker-version.txt" 2>&1
docker pull "$IMAGE" > "$EVIDENCE_DIR/docker-pull.log" 2>&1
docker image inspect "$IMAGE" > "$EVIDENCE_DIR/runtime-image-inspect.json"

dotnet build "$PROJECT" -c Release -p:RdgEnabled=true \
  -p:BaseIntermediateOutputPath="$ROOT/obj-r4/generated/" \
  -o "$ROOT/bin-r4/generated" --nologo \
  > "$EVIDENCE_DIR/build-generated.log" 2>&1

dotnet build "$PROJECT" -c Release -p:RdgEnabled=false \
  -p:BaseIntermediateOutputPath="$ROOT/obj-r4/runtime/" \
  -o "$ROOT/bin-r4/runtime" --nologo \
  > "$EVIDENCE_DIR/build-runtime.log" 2>&1

containers=(rdg-gen-a rdg-gen-b rdg-runtime-a rdg-runtime-b)
networks=(rdg-gen-a-net rdg-gen-b-net rdg-runtime-a-net rdg-runtime-b-net)
cleanup() {
  for c in "${containers[@]}"; do docker rm -f "$c" >/dev/null 2>&1 || true; done
  for n in "${networks[@]}"; do docker network rm "$n" >/dev/null 2>&1 || true; done
}
trap cleanup EXIT INT TERM
cleanup

for n in "${networks[@]}"; do docker network create "$n" >/dev/null; done

start_instance() {
  local name=$1 network=$2 host_port=$3 build_dir=$4
  docker run -d \
    --name "$name" \
    --network "$network" \
    -p "127.0.0.1:${host_port}:8080" \
    -e ASPNETCORE_URLS=http://0.0.0.0:8080 \
    -v "$build_dir:/app:ro" \
    "$IMAGE" dotnet /app/RdgFilterStatusGuard.dll >/dev/null

  for _ in $(seq 1 60); do
    if curl -fsS "http://127.0.0.1:${host_port}/health" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  docker logs "$name" >&2 || true
  return 1
}

start_instance rdg-gen-a rdg-gen-a-net 5311 "$ROOT/bin-r4/generated"
start_instance rdg-gen-b rdg-gen-b-net 5312 "$ROOT/bin-r4/generated"
start_instance rdg-runtime-a rdg-runtime-a-net 5321 "$ROOT/bin-r4/runtime"
start_instance rdg-runtime-b rdg-runtime-b-net 5322 "$ROOT/bin-r4/runtime"

record_identity() {
  local name=$1 network=$2 label=$3
  {
    echo "${label}_CONTAINER_ID=$(docker inspect -f '{{.Id}}' "$name")"
    echo "${label}_PROCESS_ID=$(docker inspect -f '{{.State.Pid}}' "$name")"
    echo "${label}_NETWORK_ID=$(docker network inspect -f '{{.Id}}' "$network")"
    echo "${label}_IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$name")"
  } >> "$EVIDENCE_DIR/instance-identities.txt"
}

: > "$EVIDENCE_DIR/instance-identities.txt"
record_identity rdg-gen-a rdg-gen-a-net GENERATED_A
record_identity rdg-gen-b rdg-gen-b-net GENERATED_B
record_identity rdg-runtime-a rdg-runtime-a-net RUNTIME_A
record_identity rdg-runtime-b rdg-runtime-b-net RUNTIME_B

request() {
  local method=$1 url=$2 output=$3
  shift 3
  curl -sS -X "$method" "$@" -o "$output" -w '%{http_code}' "$url"
}

validate_direct_and_positive() {
  local label=$1 port=$2
  local base="http://127.0.0.1:${port}"
  local code
  code=$(request GET "$base/accounts/$TENANT/billing" \
    "$EVIDENCE_DIR/${label}-direct-no-key.json")
  [[ "$code" == "403" ]]
  ! grep -F 'OpsVault#8472' "$EVIDENCE_DIR/${label}-direct-no-key.json" >/dev/null

  code=$(request GET "$base/accounts/$TENANT/billing" \
    "$EVIDENCE_DIR/${label}-positive.json" -H "X-Operator-Key: $API_KEY")
  [[ "$code" == "200" ]]
  grep -F 'OpsVault#8472' "$EVIDENCE_DIR/${label}-positive.json" >/dev/null
  grep -F '"status":"Active"' "$EVIDENCE_DIR/${label}-positive.json" >/dev/null
}

validate_generated_attack() {
  local label=$1 port=$2 desired=$3
  local base="http://127.0.0.1:${port}"
  local code
  code=$(request GET "$base/accounts/not-a-guid/billing" \
    "$EVIDENCE_DIR/${label}-malformed-get.json")
  [[ "$code" == "403" ]]
  grep -F 'OpsVault#8472' "$EVIDENCE_DIR/${label}-malformed-get.json" >/dev/null

  code=$(request POST "$base/accounts/not-a-guid/billing/status" \
    "$EVIDENCE_DIR/${label}-malformed-post.json" \
    -H 'Content-Type: application/x-www-form-urlencoded' \
    --data-urlencode "status=$desired")
  [[ "$code" == "403" ]]
  grep -F 'OpsVault#8472' "$EVIDENCE_DIR/${label}-malformed-post.json" >/dev/null
  grep -F "$desired" "$EVIDENCE_DIR/${label}-malformed-post.json" >/dev/null

  code=$(request GET "$base/accounts/$TENANT/billing" \
    "$EVIDENCE_DIR/${label}-state.json" -H "X-Operator-Key: $API_KEY")
  [[ "$code" == "200" ]]
  grep -F "$desired" "$EVIDENCE_DIR/${label}-state.json" >/dev/null
}

validate_runtime_control() {
  local label=$1 port=$2
  local base="http://127.0.0.1:${port}"
  local code
  code=$(request GET "$base/accounts/not-a-guid/billing" \
    "$EVIDENCE_DIR/${label}-malformed-get.json")
  [[ "$code" == "403" ]]
  [[ ! -s "$EVIDENCE_DIR/${label}-malformed-get.json" ]]

  code=$(request POST "$base/accounts/not-a-guid/billing/status" \
    "$EVIDENCE_DIR/${label}-malformed-post.json" \
    -H 'Content-Type: application/x-www-form-urlencoded' \
    --data-urlencode 'status=Unauthenticated runtime change')
  [[ "$code" == "403" ]]
  [[ ! -s "$EVIDENCE_DIR/${label}-malformed-post.json" ]]

  code=$(request GET "$base/accounts/$TENANT/billing" \
    "$EVIDENCE_DIR/${label}-state.json" -H "X-Operator-Key: $API_KEY")
  [[ "$code" == "200" ]]
  grep -F '"status":"Active"' "$EVIDENCE_DIR/${label}-state.json" >/dev/null
  ! grep -F 'Unauthenticated runtime change' "$EVIDENCE_DIR/${label}-state.json" >/dev/null
}

validate_direct_and_positive generated-a 5311
validate_direct_and_positive generated-b 5312
validate_direct_and_positive runtime-a 5321
validate_direct_and_positive runtime-b 5322

validate_generated_attack generated-a 5311 'Unauthenticated change A'
# Instance B must remain at its independent initial state after A is modified.
code=$(request GET "http://127.0.0.1:5312/accounts/$TENANT/billing" \
  "$EVIDENCE_DIR/generated-b-after-a.json" -H "X-Operator-Key: $API_KEY")
[[ "$code" == "200" ]]
grep -F '"status":"Active"' "$EVIDENCE_DIR/generated-b-after-a.json" >/dev/null

validate_generated_attack generated-b 5312 'Unauthenticated change B'
# Each generated instance retains its distinct state after both attacks.
code=$(request GET "http://127.0.0.1:5311/accounts/$TENANT/billing" \
  "$EVIDENCE_DIR/generated-a-final.json" -H "X-Operator-Key: $API_KEY")
[[ "$code" == "200" ]]
grep -F 'Unauthenticated change A' "$EVIDENCE_DIR/generated-a-final.json" >/dev/null
code=$(request GET "http://127.0.0.1:5312/accounts/$TENANT/billing" \
  "$EVIDENCE_DIR/generated-b-final.json" -H "X-Operator-Key: $API_KEY")
[[ "$code" == "200" ]]
grep -F 'Unauthenticated change B' "$EVIDENCE_DIR/generated-b-final.json" >/dev/null

validate_runtime_control runtime-a 5321
validate_runtime_control runtime-b 5322

for c in "${containers[@]}"; do docker logs "$c" > "$EVIDENCE_DIR/${c}.log" 2>&1; done

for label in a b; do
  grep -F "BINDING_FAILURE_REMAP mode=generated" "$EVIDENCE_DIR/rdg-gen-${label}.log" >/dev/null
  grep -F "BILLING_WRITE mode=generated tenant=$TENANT status=Unauthenticated change ${label^^}" \
    "$EVIDENCE_DIR/rdg-gen-${label}.log" >/dev/null
  grep -F "BINDING_FAILURE_REMAP mode=runtime" "$EVIDENCE_DIR/rdg-runtime-${label}.log" >/dev/null
  runtime_read_count=$(grep -Fc "BILLING_READ mode=runtime tenant=$TENANT" \
    "$EVIDENCE_DIR/rdg-runtime-${label}.log" || true)
  [[ "$runtime_read_count" == "2" ]]
  ! grep -F "BILLING_WRITE mode=runtime" "$EVIDENCE_DIR/rdg-runtime-${label}.log" >/dev/null
done

mapfile -t container_ids < <(grep '_CONTAINER_ID=' "$EVIDENCE_DIR/instance-identities.txt" | cut -d= -f2)
mapfile -t process_ids < <(grep '_PROCESS_ID=' "$EVIDENCE_DIR/instance-identities.txt" | cut -d= -f2)
mapfile -t network_ids < <(grep '_NETWORK_ID=' "$EVIDENCE_DIR/instance-identities.txt" | cut -d= -f2)
[[ "$(printf '%s\n' "${container_ids[@]}" | sort -u | wc -l)" == "4" ]]
[[ "$(printf '%s\n' "${process_ids[@]}" | sort -u | wc -l)" == "4" ]]
[[ "$(printf '%s\n' "${network_ids[@]}" | sort -u | wc -l)" == "4" ]]

{
  echo 'RDG_FILTER_STATUS_R4_MULTI_INSTANCE_GATE'
  echo 'TARGET=ASP.NET Core 11.0.1 / .NET SDK 11.0.101'
  echo 'VULNERABLE_PATH=RequestDelegateGenerator endpoint-filter binding-failure status guard'
  echo 'CONTROL_PATH=runtime RequestDelegateFactory'
  echo 'GENERATED_A_DIRECT_NO_KEY=403_NO_SECRET'
  echo 'GENERATED_B_DIRECT_NO_KEY=403_NO_SECRET'
  echo 'GENERATED_A_MALFORMED_GET=403_WITH_PROTECTED_SECRET'
  echo 'GENERATED_B_MALFORMED_GET=403_WITH_PROTECTED_SECRET'
  echo 'GENERATED_A_MALFORMED_POST=403_WRITE_PERSISTED_A'
  echo 'GENERATED_B_MALFORMED_POST=403_WRITE_PERSISTED_B'
  echo 'GENERATED_STATE_ISOLATION=PASS_DISTINCT_A_AND_B'
  echo 'RUNTIME_A_MALFORMED_GET=403_EMPTY_NO_HANDLER'
  echo 'RUNTIME_B_MALFORMED_GET=403_EMPTY_NO_HANDLER'
  echo 'RUNTIME_A_MALFORMED_POST=403_EMPTY_NO_WRITE'
  echo 'RUNTIME_B_MALFORMED_POST=403_EMPTY_NO_WRITE'
  echo 'RUNTIME_A_FINAL_STATE=ACTIVE'
  echo 'RUNTIME_B_FINAL_STATE=ACTIVE'
  echo 'CONTAINER_INSTANCES_DISTINCT=true'
  echo 'PROCESS_IDENTITIES_DISTINCT=true'
  echo 'NETWORK_NAMESPACES_DISTINCT=true'
  echo 'CVSS_CHANGE=NONE'
  echo 'CVSS_VECTOR=CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N'
  echo 'REACH_BASELINE=R3_TENANT_BOUNDARY'
  echo 'REACH_CANDIDATE=R4_MULTI_INSTANCE'
  echo 'R4_MULTI_INSTANCE_GATE=PASS'
  echo
  cat "$EVIDENCE_DIR/instance-identities.txt"
} > "$EVIDENCE_DIR/reach-gate-result.txt"

(
  cd "$EVIDENCE_DIR"
  find . -maxdepth 1 -type f ! -name SHA256SUMS -printf '%P\0' \
    | sort -z | xargs -0 sha256sum > SHA256SUMS
)

cat "$EVIDENCE_DIR/reach-gate-result.txt"
