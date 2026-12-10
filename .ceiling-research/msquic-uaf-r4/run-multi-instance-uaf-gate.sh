#!/usr/bin/env bash
set -euo pipefail

msquic_dir=${1:?usage: run-multi-instance-uaf-gate.sh MSQUIC_DIR EVIDENCE_DIR}
evidence_dir=${2:?}
openssl_root=${OPENSSL_ROOT_DIR:-/opt/openssl-3.5.10}
openssl_lib="$openssl_root/lib"
binary="$msquic_dir/build-release-tests/bin/Release/msquictest"
binary_lib_dir="$msquic_dir/build-release-tests/bin/Release"
image_name="msquic-uaf-r4:${GITHUB_RUN_ID:-local}"
prefix="msquic-uaf-r4-${GITHUB_RUN_ID:-local}"
network_a="${prefix}-net-a"
network_b="${prefix}-net-b"
delay_ms=${SCREENSHOT_DELAY_MS:-750}

test_filter='Basic.AutoAcceptLastConnectionAfterPeerShutdown'
all_names=(
  "${prefix}-before-a" "${prefix}-before-b"
  "${prefix}-clear-a" "${prefix}-clear-b"
  "${prefix}-attack-a" "${prefix}-attack-b"
)

mkdir -p \
  "$evidence_dir/control-before/a" "$evidence_dir/control-before/b" \
  "$evidence_dir/control-clear/a" "$evidence_dir/control-clear/b" \
  "$evidence_dir/attack/a" "$evidence_dir/attack/b"

for required in docker grep ldd sha256sum; do
  command -v "$required" >/dev/null || {
    echo "missing required command: $required" >&2
    exit 1
  }
done

[[ -x "$binary" ]] || { echo "missing executable: $binary" >&2; exit 1; }
[[ -d "$openssl_root" ]] || { echo "missing OpenSSL root: $openssl_root" >&2; exit 1; }

{
  printf 'utc_started=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf 'msquic_dir=%s\n' "$msquic_dir"
  printf 'binary=%s\n' "$binary"
  printf 'test_filter=%s\n' "$test_filter"
  printf 'delay_ms=%s\n' "$delay_ms"
  uname -a
  docker version
  docker info
} > "$evidence_dir/environment.txt" 2>&1

LD_LIBRARY_PATH="$binary_lib_dir:$openssl_lib" ldd "$binary" \
  > "$evidence_dir/msquictest-ldd.txt"
sha256sum "$binary" > "$evidence_dir/msquictest.sha256"

cat > "$evidence_dir/Dockerfile" <<'DOCKERFILE'
FROM ubuntu:24.04
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates libnuma1 \
 && rm -rf /var/lib/apt/lists/*
ENV LD_LIBRARY_PATH=/work/build-release-tests/bin/Release:/opt/openssl-3.5.10/lib
ENTRYPOINT ["/work/build-release-tests/bin/Release/msquictest"]
DOCKERFILE

cleanup() {
  set +e
  docker rm -f "${all_names[@]}" >/dev/null 2>&1 || true
  docker network rm "$network_a" "$network_b" >/dev/null 2>&1 || true
  docker image rm -f "$image_name" >/dev/null 2>&1 || true
}
cleanup
docker build -t "$image_name" -f "$evidence_dir/Dockerfile" "$evidence_dir" \
  > "$evidence_dir/docker-build.log" 2>&1
trap cleanup EXIT INT TERM

docker network create "$network_a" > "$evidence_dir/network-a-create.txt"
docker network create "$network_b" > "$evidence_dir/network-b-create.txt"
docker network inspect "$network_a" > "$evidence_dir/network-a-inspect.json"
docker network inspect "$network_b" > "$evidence_dir/network-b-inspect.json"

start_instance() {
  local name=$1
  local network=$2
  local mode=$3
  local out_dir=$4
  local env_args=()

  case "$mode" in
    before)
      env_args+=( -e MSQUIC_RESEARCH_ACCESS_BEFORE_SHUTDOWN=1 )
      ;;
    clear)
      env_args+=( -e MSQUIC_RESEARCH_CLEAR_LAST_CONNECTION=1 )
      ;;
    attack)
      ;;
    *)
      echo "unknown mode: $mode" >&2
      exit 1
      ;;
  esac

  docker rm -f "$name" >/dev/null 2>&1 || true
  docker run -d \
    --name "$name" \
    --network "$network" \
    -e MSQUIC_RESEARCH_SCREENSHOT_DELAY_MS="$delay_ms" \
    "${env_args[@]}" \
    -v "$msquic_dir:/work:ro" \
    -v "$openssl_root:/opt/openssl-3.5.10:ro" \
    "$image_name" \
      --gtest_filter="$test_filter" \
      --gtest_color=no \
    > "$out_dir/container-start-id.txt"

  docker inspect "$name" > "$out_dir/container-inspect-start.json"
  docker inspect -f '{{.Id}}' "$name" > "$out_dir/container-id.txt"
  docker inspect -f '{{.State.Pid}}' "$name" > "$out_dir/host-pid.txt"
  docker inspect -f '{{range .NetworkSettings.Networks}}{{.NetworkID}} {{.IPAddress}}{{end}}' "$name" \
    > "$out_dir/network-identity.txt"
}

wait_instance() {
  local name=$1
  local out_dir=$2
  docker wait "$name" > "$out_dir/exit-code.txt"
  docker logs "$name" > "$out_dir/process.log" 2>&1 || true
  docker inspect "$name" > "$out_dir/container-inspect-final.json"
  docker inspect -f '{{.State.OOMKilled}}' "$name" > "$out_dir/oom-killed.txt"
  docker inspect -f '{{.State.Error}}' "$name" > "$out_dir/state-error.txt"
}

run_pair() {
  local mode=$1
  local name_a=$2
  local name_b=$3
  local base_dir=$4

  start_instance "$name_a" "$network_a" "$mode" "$base_dir/a"
  start_instance "$name_b" "$network_b" "$mode" "$base_dir/b"

  wait_instance "$name_a" "$base_dir/a" &
  local wait_a=$!
  wait_instance "$name_b" "$base_dir/b" &
  local wait_b=$!
  wait "$wait_a"
  wait "$wait_b"
}

run_pair before "${prefix}-before-a" "${prefix}-before-b" "$evidence_dir/control-before"
run_pair clear "${prefix}-clear-a" "${prefix}-clear-b" "$evidence_dir/control-clear"
run_pair attack "${prefix}-attack-a" "${prefix}-attack-b" "$evidence_dir/attack"

before_a=$(cat "$evidence_dir/control-before/a/exit-code.txt")
before_b=$(cat "$evidence_dir/control-before/b/exit-code.txt")
clear_a=$(cat "$evidence_dir/control-clear/a/exit-code.txt")
clear_b=$(cat "$evidence_dir/control-clear/b/exit-code.txt")
attack_a=$(cat "$evidence_dir/attack/a/exit-code.txt")
attack_b=$(cat "$evidence_dir/attack/b/exit-code.txt")

before_a_id=$(cat "$evidence_dir/control-before/a/container-id.txt")
before_b_id=$(cat "$evidence_dir/control-before/b/container-id.txt")
clear_a_id=$(cat "$evidence_dir/control-clear/a/container-id.txt")
clear_b_id=$(cat "$evidence_dir/control-clear/b/container-id.txt")
attack_a_id=$(cat "$evidence_dir/attack/a/container-id.txt")
attack_b_id=$(cat "$evidence_dir/attack/b/container-id.txt")

network_a_id=$(awk '{print $1}' "$evidence_dir/attack/a/network-identity.txt")
network_b_id=$(awk '{print $1}' "$evidence_dir/attack/b/network-identity.txt")

before_logs_ok=false
clear_logs_ok=false
attack_logs_ok=false
instances_distinct=false
networks_distinct=false

if grep -Fq '[START]' "$evidence_dir/control-before/a/process.log" \
   && grep -Fq '[START]' "$evidence_dir/control-before/b/process.log" \
   && ! grep -Fq '[IMPACT]' "$evidence_dir/control-before/a/process.log" \
   && ! grep -Fq '[IMPACT]' "$evidence_dir/control-before/b/process.log"; then
  before_logs_ok=true
fi

if grep -Fq '[EXPLOIT]' "$evidence_dir/control-clear/a/process.log" \
   && grep -Fq '[EXPLOIT]' "$evidence_dir/control-clear/b/process.log" \
   && ! grep -Fq '[IMPACT]' "$evidence_dir/control-clear/a/process.log" \
   && ! grep -Fq '[IMPACT]' "$evidence_dir/control-clear/b/process.log"; then
  clear_logs_ok=true
fi

if grep -Fq '[IMPACT]' "$evidence_dir/attack/a/process.log" \
   && grep -Fq '[IMPACT]' "$evidence_dir/attack/b/process.log"; then
  attack_logs_ok=true
fi

unique_instance_count=$(printf '%s\n' \
  "$before_a_id" "$before_b_id" "$clear_a_id" "$clear_b_id" \
  "$attack_a_id" "$attack_b_id" | sort -u | wc -l)
if [[ "$unique_instance_count" -eq 6 ]]; then
  instances_distinct=true
fi

if [[ -n "$network_a_id" && -n "$network_b_id" && "$network_a_id" != "$network_b_id" ]]; then
  networks_distinct=true
fi

result=FAIL
if [[ "$before_a" == 0 && "$before_b" == 0 \
   && "$clear_a" == 0 && "$clear_b" == 0 \
   && "$attack_a" == 139 && "$attack_b" == 139 \
   && "$before_logs_ok" == true \
   && "$clear_logs_ok" == true \
   && "$attack_logs_ok" == true \
   && "$instances_distinct" == true \
   && "$networks_distinct" == true ]]; then
  result=PASS
fi

{
  printf 'CONTROL_BEFORE_A_EXIT=%s\n' "$before_a"
  printf 'CONTROL_BEFORE_B_EXIT=%s\n' "$before_b"
  printf 'CONTROL_CLEAR_A_EXIT=%s\n' "$clear_a"
  printf 'CONTROL_CLEAR_B_EXIT=%s\n' "$clear_b"
  printf 'ATTACK_A_EXIT=%s\n' "$attack_a"
  printf 'ATTACK_B_EXIT=%s\n' "$attack_b"
  printf 'CONTROL_BEFORE_LOGS_OK=%s\n' "$before_logs_ok"
  printf 'CONTROL_CLEAR_LOGS_OK=%s\n' "$clear_logs_ok"
  printf 'ATTACK_LOGS_OK=%s\n' "$attack_logs_ok"
  printf 'CONTAINER_INSTANCES_DISTINCT=%s\n' "$instances_distinct"
  printf 'NETWORK_NAMESPACES_DISTINCT=%s\n' "$networks_distinct"
  printf 'R4_MULTI_INSTANCE_GATE=%s\n' "$result"
  printf 'CLAIM_BOUNDARY=Peer shutdown creates the stale pointer; the demonstrated application stats read triggers each process crash. Disconnect alone is not claimed to dereference LastConnection.\n'
  printf 'utc_completed=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
} | tee "$evidence_dir/reach-gate-result.txt"

(
  cd "$evidence_dir"
  find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS
)

[[ "$result" == PASS ]]
