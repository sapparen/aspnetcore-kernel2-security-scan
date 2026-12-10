#!/usr/bin/env bash
set -euo pipefail

server_dir=${1:?usage: run-availability-gate.sh SERVER_DIR ATTACKER_DIR EVIDENCE_DIR}
attacker_dir=${2:?}
evidence_dir=${3:?}
client_count=${CLIENT_COUNT:-20}
control_seconds=${CONTROL_SECONDS:-45}
attack_seconds=${ATTACK_SECONDS:-120}
openssl_root=${OPENSSL_ROOT_DIR:-/opt/openssl-3.5.10}
openssl_bin="$openssl_root/bin/openssl"
openssl_lib="$openssl_root/lib"
cert_openssl=/usr/bin/openssl

server_bin="$server_dir/build-release/bin/Release/quicsample"
probe_bin="$server_bin"
attacker_bin="$attacker_dir/build-release/bin/Release/quicsample"
server_lib_dir="$server_dir/build-release/bin/Release"
attacker_lib_dir="$attacker_dir/build-release/bin/Release"
image_name="msquic-ceiling-server:${GITHUB_RUN_ID:-local}"

mkdir -p "$evidence_dir/control" "$evidence_dir/attack"

for required in docker timeout awk sed grep ldd; do
  command -v "$required" >/dev/null || { echo "missing $required" >&2; exit 1; }
done
[[ -x "$openssl_bin" ]] || { echo "missing $openssl_bin" >&2; exit 1; }
[[ -x "$cert_openssl" ]] || { echo "missing $cert_openssl" >&2; exit 1; }
for file in "$server_bin" "$probe_bin" "$attacker_bin"; do
  [[ -x "$file" ]] || { echo "missing executable $file" >&2; exit 1; }
done

"$openssl_bin" version -a > "$evidence_dir/msquic-openssl-version.txt"
"$cert_openssl" version -a > "$evidence_dir/certificate-tool-version.txt"
"$cert_openssl" req -x509 -newkey rsa:2048 -nodes \
  -keyout "$evidence_dir/server.key" -out "$evidence_dir/server.crt" -days 1 \
  -subj '/CN=localhost' \
  -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' \
  >"$evidence_dir/certificate-generation.log" 2>&1

LD_LIBRARY_PATH="$server_lib_dir:$openssl_lib" ldd "$server_bin" > "$evidence_dir/server-ldd.txt"
LD_LIBRARY_PATH="$attacker_lib_dir:$openssl_lib" ldd "$attacker_bin" > "$evidence_dir/attacker-ldd.txt"
grep -F "$openssl_lib/libssl.so.3" "$evidence_dir/server-ldd.txt"
grep -F "$openssl_lib/libcrypto.so.3" "$evidence_dir/server-ldd.txt"

cat > "$evidence_dir/Dockerfile" <<'DOCKERFILE'
FROM ubuntu:24.04
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates libnuma1 \
 && rm -rf /var/lib/apt/lists/*
ENV LD_LIBRARY_PATH=/work/build-release/bin/Release:/opt/openssl-3.5.10/lib
ENTRYPOINT ["/work/build-release/bin/Release/quicsample"]
DOCKERFILE

docker build -t "$image_name" -f "$evidence_dir/Dockerfile" "$evidence_dir" \
  > "$evidence_dir/docker-build.log" 2>&1

# quicsample exits with status 0 for some transport-level connection failures.
# A probe therefore succeeds only when its output confirms an established
# connection. The raw process status is retained beside every probe log.
run_probe() {
  local log=$1
  set +e
  timeout 12s env LD_LIBRARY_PATH="$server_lib_dir:$openssl_lib" \
    "$probe_bin" -client -unsecure -target:localhost >"$log" 2>&1
  local process_rc=$?
  set -e
  printf '%s\n' "$process_rc" > "${log}.process-rc"
  if grep -Fq '] Connected' "$log"; then
    printf '0'
  else
    printf '1'
  fi
}

start_server() {
  local name=$1
  local limit_mb=$2
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker run -dit \
    --name "$name" \
    --network host \
    --memory "${limit_mb}m" \
    --memory-swap "${limit_mb}m" \
    -v "$server_dir:/work:ro" \
    -v "$evidence_dir:/evidence:ro" \
    -v "$openssl_root:/opt/openssl-3.5.10:ro" \
    "$image_name" \
    -server -cert_file:/evidence/server.crt -key_file:/evidence/server.key \
    >/dev/null
}

wait_for_server() {
  local name=$1
  local log_dir=$2
  for attempt in $(seq 1 30); do
    if [[ "$(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null || echo false)" != true ]]; then
      return 1
    fi
    local rc
    rc=$(run_probe "$log_dir/startup-probe-${attempt}.log")
    if [[ "$rc" == 0 ]]; then
      return 0
    fi
    sleep 1
  done
  return 1
}

cleanup() {
  set +e
  for pid in ${attack_pids:-}; do kill "$pid" 2>/dev/null || true; done
  docker rm -f msquic-ceiling-selection msquic-ceiling-control msquic-ceiling-attack >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

selected_limit=''
for candidate in 64 80 96 128; do
  start_server msquic-ceiling-selection "$candidate"
  if wait_for_server msquic-ceiling-selection "$evidence_dir"; then
    selected_limit=$candidate
    docker logs msquic-ceiling-selection > "$evidence_dir/selection-server.log" 2>&1 || true
    docker rm -f msquic-ceiling-selection >/dev/null 2>&1 || true
    break
  fi
  docker inspect msquic-ceiling-selection > "$evidence_dir/selection-${candidate}-inspect.json" 2>/dev/null || true
  docker logs msquic-ceiling-selection > "$evidence_dir/selection-${candidate}-server.log" 2>&1 || true
  docker rm -f msquic-ceiling-selection >/dev/null 2>&1 || true
done
[[ -n "$selected_limit" ]] || { echo 'No safe memory limit allowed clean startup' >&2; exit 1; }
printf 'SELECTED_MEMORY_LIMIT_MB=%s\n' "$selected_limit" > "$evidence_dir/gate-result.txt"

start_server msquic-ceiling-control "$selected_limit"
wait_for_server msquic-ceiling-control "$evidence_dir/control"
printf 'elapsed_s\tmemory_usage\tprobe_rc\tcontainer_running\n' > "$evidence_dir/control/timeline.tsv"
control_start=$(date +%s)
control_probe_failures=0
while :; do
  now=$(date +%s)
  elapsed=$((now - control_start))
  memory=$(docker stats --no-stream --format '{{.MemUsage}}' msquic-ceiling-control 2>/dev/null || echo unavailable)
  running=$(docker inspect -f '{{.State.Running}}' msquic-ceiling-control 2>/dev/null || echo false)
  rc=$(run_probe "$evidence_dir/control/probe-${elapsed}.log")
  [[ "$rc" == 0 ]] || control_probe_failures=$((control_probe_failures + 1))
  printf '%s\t%s\t%s\t%s\n' "$elapsed" "$memory" "$rc" "$running" >> "$evidence_dir/control/timeline.tsv"
  [[ "$running" == true ]] || { echo 'control server stopped' >&2; exit 1; }
  [[ "$elapsed" -ge "$control_seconds" ]] && break
  sleep 5
done

docker inspect msquic-ceiling-control > "$evidence_dir/control/container-inspect.json"
docker logs msquic-ceiling-control > "$evidence_dir/control/server.log" 2>&1 || true
docker rm -f msquic-ceiling-control >/dev/null 2>&1 || true
[[ "$control_probe_failures" -eq 0 ]] || { echo "control probe failures=$control_probe_failures" >&2; exit 1; }
printf 'CONTROL_PROBE_FAILURES=0\nCONTROL_SURVIVED=true\n' >> "$evidence_dir/gate-result.txt"

start_server msquic-ceiling-attack "$selected_limit"
wait_for_server msquic-ceiling-attack "$evidence_dir/attack"
printf 'elapsed_s\tmemory_usage\tprobe_rc\tcontainer_running\toom_killed\texit_code\n' > "$evidence_dir/attack/timeline.tsv"

attack_pids=''
for index in $(seq 1 "$client_count"); do
  log=/dev/null
  [[ "$index" -eq 1 ]] && log="$evidence_dir/attack/attacker-client-1.log"
  MSQUIC_RESEARCH_SUPPRESS_ACKS=1 \
    timeout "${attack_seconds}s" \
    env LD_LIBRARY_PATH="$attacker_lib_dir:$openssl_lib" \
    "$attacker_bin" -client -unsecure -target:localhost -keep_alive_ms:1 \
    >"$log" 2>&1 &
  attack_pids="$attack_pids $!"
done

attack_start=$(date +%s)
process_loss=false
service_loss=false
post_loss_probe_rc=0
while :; do
  now=$(date +%s)
  elapsed=$((now - attack_start))
  memory=$(docker stats --no-stream --format '{{.MemUsage}}' msquic-ceiling-attack 2>/dev/null || echo unavailable)
  running=$(docker inspect -f '{{.State.Running}}' msquic-ceiling-attack 2>/dev/null || echo false)
  oom=$(docker inspect -f '{{.State.OOMKilled}}' msquic-ceiling-attack 2>/dev/null || echo unknown)
  exit_code=$(docker inspect -f '{{.State.ExitCode}}' msquic-ceiling-attack 2>/dev/null || echo unknown)

  if [[ "$running" == true ]]; then
    rc=$(run_probe "$evidence_dir/attack/probe-${elapsed}.log")
  else
    process_loss=true
    rc=$(run_probe "$evidence_dir/attack/post-loss-probe-${elapsed}.log")
    post_loss_probe_rc=$rc
    [[ "$rc" != 0 ]] && service_loss=true
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$elapsed" "$memory" "$rc" "$running" "$oom" "$exit_code" >> "$evidence_dir/attack/timeline.tsv"

  [[ "$process_loss" == true ]] && break
  [[ "$elapsed" -ge "$attack_seconds" ]] && break
  sleep 3
done

for pid in $attack_pids; do wait "$pid" 2>/dev/null || true; done
attack_pids=''
docker inspect msquic-ceiling-attack > "$evidence_dir/attack/container-inspect.json" 2>/dev/null || true
docker logs msquic-ceiling-attack > "$evidence_dir/attack/server.log" 2>&1 || true

final_running=$(docker inspect -f '{{.State.Running}}' msquic-ceiling-attack 2>/dev/null || echo false)
final_oom=$(docker inspect -f '{{.State.OOMKilled}}' msquic-ceiling-attack 2>/dev/null || echo unknown)
final_exit=$(docker inspect -f '{{.State.ExitCode}}' msquic-ceiling-attack 2>/dev/null || echo unknown)

{
  printf 'ATTACK_CLIENTS=%s\n' "$client_count"
  printf 'ATTACK_MAX_SECONDS=%s\n' "$attack_seconds"
  printf 'ATTACK_SERVER_RUNNING=%s\n' "$final_running"
  printf 'ATTACK_SERVER_OOM_KILLED=%s\n' "$final_oom"
  printf 'ATTACK_SERVER_EXIT_CODE=%s\n' "$final_exit"
  printf 'POST_LOSS_PROBE_RC=%s\n' "$post_loss_probe_rc"
  printf 'PROCESS_LOSS_OBSERVED=%s\n' "$process_loss"
  printf 'SERVICE_LOSS_OBSERVED=%s\n' "$service_loss"
} >> "$evidence_dir/gate-result.txt"

[[ "$process_loss" == true ]] || { echo 'No process loss within bounded attack window' >&2; exit 1; }
[[ "$service_loss" == true ]] || { echo 'Legitimate probe still established a connection after process loss' >&2; exit 1; }
[[ "$post_loss_probe_rc" != 0 ]] || { echo 'Probe unexpectedly established a connection after process loss' >&2; exit 1; }
[[ "$final_running" == false ]] || { echo 'Server still running' >&2; exit 1; }
[[ "$final_oom" == true ]] || { echo 'Process stopped without an OOM kill' >&2; exit 1; }

printf 'AVAILABILITY_GATE=PASS\n' >> "$evidence_dir/gate-result.txt"
docker rm -f msquic-ceiling-attack >/dev/null 2>&1 || true
trap - EXIT INT TERM

git -C "$server_dir" rev-parse HEAD > "$evidence_dir/server-commit.txt"
git -C "$server_dir" status --short > "$evidence_dir/server-status.txt"
git -C "$attacker_dir" status --short > "$evidence_dir/attacker-status.txt"
(cd "$evidence_dir" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
