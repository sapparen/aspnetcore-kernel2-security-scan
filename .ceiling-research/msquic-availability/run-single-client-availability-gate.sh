#!/usr/bin/env bash
set -euo pipefail

server_dir=${1:?usage: run-single-client-availability-gate.sh SERVER_DIR ATTACKER_DIR EVIDENCE_DIR}
attacker_dir=${2:?}
evidence_dir=${3:?}

control_seconds=${CONTROL_SECONDS:-300}
attack_seconds=${ATTACK_SECONDS:-600}
memory_limit_mb=${MEMORY_LIMIT_MB:-24}
keep_alive_ms=${KEEP_ALIVE_MS:-1}
openssl_root=${OPENSSL_ROOT_DIR:-/opt/openssl-3.5.10}
openssl_lib="$openssl_root/lib"
openssl_bin="$openssl_root/bin/openssl"

server_bin="$server_dir/build-release/bin/Release/quicsample"
client_bin="$attacker_dir/build-release/bin/Release/quicsample"
server_lib_dir="$server_dir/build-release/bin/Release"
client_lib_dir="$attacker_dir/build-release/bin/Release"
image_name="msquic-single-client:${GITHUB_RUN_ID:-local}"
prefix="msquic-single-${GITHUB_RUN_ID:-local}"
control_name="${prefix}-control"
attack_name="${prefix}-attack"

mkdir -p "$evidence_dir/control" "$evidence_dir/attack"
for required in docker timeout grep ldd sha256sum awk; do
  command -v "$required" >/dev/null || {
    echo "missing required command: $required" >&2
    exit 1
  }
done
for file in "$server_bin" "$client_bin" "$openssl_bin"; do
  [[ -x "$file" ]] || { echo "missing executable: $file" >&2; exit 1; }
done

{
  printf 'utc_started=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf 'memory_limit_mb=%s\n' "$memory_limit_mb"
  printf 'control_seconds=%s\n' "$control_seconds"
  printf 'attack_seconds=%s\n' "$attack_seconds"
  printf 'clients=1\n'
  printf 'keep_alive_ms=%s\n' "$keep_alive_ms"
  uname -a
  docker version
  docker info
} > "$evidence_dir/environment.txt" 2>&1

"$openssl_bin" version -a > "$evidence_dir/openssl-version.txt"
"$openssl_bin" req -x509 -newkey rsa:2048 -nodes \
  -keyout "$evidence_dir/server.key" \
  -out "$evidence_dir/server.crt" \
  -days 1 \
  -subj '/CN=localhost' \
  -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' \
  > "$evidence_dir/certificate-generation.log" 2>&1

LD_LIBRARY_PATH="$server_lib_dir:$openssl_lib" ldd "$server_bin" \
  > "$evidence_dir/server-ldd.txt"
LD_LIBRARY_PATH="$client_lib_dir:$openssl_lib" ldd "$client_bin" \
  > "$evidence_dir/client-ldd.txt"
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

control_pid=""
attack_pid=""
cleanup() {
  set +e
  [[ -n "$control_pid" ]] && kill "$control_pid" 2>/dev/null || true
  [[ -n "$attack_pid" ]] && kill "$attack_pid" 2>/dev/null || true
  docker rm -f "$control_name" "$attack_name" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

probe() {
  local log=$1
  set +e
  timeout 12s env LD_LIBRARY_PATH="$server_lib_dir:$openssl_lib" \
    "$server_bin" -client -unsecure -target:localhost >"$log" 2>&1
  local process_rc=$?
  set -e
  printf '%s\n' "$process_rc" > "${log}.process-rc"
  grep -Fq '] Connected' "$log"
}

start_server() {
  local name=$1
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker run -dit \
    --name "$name" \
    --network host \
    --memory "${memory_limit_mb}m" \
    --memory-swap "${memory_limit_mb}m" \
    -v "$server_dir:/work:ro" \
    -v "$evidence_dir:/evidence:ro" \
    -v "$openssl_root:/opt/openssl-3.5.10:ro" \
    "$image_name" \
    -server -cert_file:/evidence/server.crt -key_file:/evidence/server.key \
    >/dev/null
  for attempt in $(seq 1 30); do
    [[ "$(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null || echo false)" == true ]] || return 1
    if probe "$evidence_dir/${name}-startup-${attempt}.log"; then
      return 0
    fi
    sleep 1
  done
  return 1
}

record_container_identity() {
  local name=$1
  local directory=$2
  docker inspect "$name" > "$directory/container-inspect-start.json"
  docker inspect -f '{{.Id}}' "$name" > "$directory/container-id.txt"
  docker inspect -f '{{.HostConfig.Memory}}' "$name" > "$directory/memory-limit-bytes.txt"
}

# Matched control: one client, same 1 ms keepalive, normal ACK behavior.
start_server "$control_name"
record_container_identity "$control_name" "$evidence_dir/control"

timeout "${control_seconds}s" env \
  LD_LIBRARY_PATH="$client_lib_dir:$openssl_lib" \
  "$client_bin" -client -unsecure -target:localhost \
  -keep_alive_ms:"$keep_alive_ms" \
  > "$evidence_dir/control/client.log" 2>&1 &
control_pid=$!

printf 'elapsed_s\tmemory_usage\tprobe_result\trunning\toom_killed\texit_code\n' \
  > "$evidence_dir/control/timeline.tsv"
control_start=$(date +%s)
control_probe_failures=0
while :; do
  elapsed=$(($(date +%s) - control_start))
  memory=$(docker stats --no-stream --format '{{.MemUsage}}' "$control_name" 2>/dev/null || echo unavailable)
  running=$(docker inspect -f '{{.State.Running}}' "$control_name" 2>/dev/null || echo false)
  oom=$(docker inspect -f '{{.State.OOMKilled}}' "$control_name" 2>/dev/null || echo unknown)
  exit_code=$(docker inspect -f '{{.State.ExitCode}}' "$control_name" 2>/dev/null || echo unknown)
  if probe "$evidence_dir/control/probe-${elapsed}.log"; then
    probe_result=connected
  else
    probe_result=failed
    control_probe_failures=$((control_probe_failures + 1))
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$elapsed" "$memory" "$probe_result" "$running" "$oom" "$exit_code" \
    >> "$evidence_dir/control/timeline.tsv"
  [[ "$running" == true && "$oom" == false ]] || {
    echo "matched normal-ACK control stopped unexpectedly" >&2
    exit 1
  }
  [[ "$elapsed" -ge "$control_seconds" ]] && break
  sleep 5
done

kill "$control_pid" 2>/dev/null || true
wait "$control_pid" 2>/dev/null || true
control_pid=""
docker inspect "$control_name" > "$evidence_dir/control/container-inspect-final.json"
docker logs "$control_name" > "$evidence_dir/control/server.log" 2>&1 || true
control_running=$(docker inspect -f '{{.State.Running}}' "$control_name")
control_oom=$(docker inspect -f '{{.State.OOMKilled}}' "$control_name")
[[ "$control_running" == true && "$control_oom" == false && "$control_probe_failures" -eq 0 ]]
docker rm -f "$control_name" >/dev/null

# Attack: one otherwise identical client suppresses ACK frames after three seconds.
start_server "$attack_name"
record_container_identity "$attack_name" "$evidence_dir/attack"

MSQUIC_RESEARCH_SUPPRESS_ACKS=1 \
  timeout "${attack_seconds}s" env \
  LD_LIBRARY_PATH="$client_lib_dir:$openssl_lib" \
  "$client_bin" -client -unsecure -target:localhost \
  -keep_alive_ms:"$keep_alive_ms" \
  > "$evidence_dir/attack/client.log" 2>&1 &
attack_pid=$!

printf 'elapsed_s\tmemory_usage\tprobe_result\trunning\toom_killed\texit_code\n' \
  > "$evidence_dir/attack/timeline.tsv"
attack_start=$(date +%s)
process_loss=false
service_loss=false
post_loss_probe_rc=0
while :; do
  elapsed=$(($(date +%s) - attack_start))
  memory=$(docker stats --no-stream --format '{{.MemUsage}}' "$attack_name" 2>/dev/null || echo unavailable)
  running=$(docker inspect -f '{{.State.Running}}' "$attack_name" 2>/dev/null || echo false)
  oom=$(docker inspect -f '{{.State.OOMKilled}}' "$attack_name" 2>/dev/null || echo unknown)
  exit_code=$(docker inspect -f '{{.State.ExitCode}}' "$attack_name" 2>/dev/null || echo unknown)
  if probe "$evidence_dir/attack/probe-${elapsed}.log"; then
    probe_result=connected
  else
    probe_result=failed
  fi
  if [[ "$running" != true ]]; then
    process_loss=true
    post_loss_probe_rc=1
    [[ "$probe_result" == failed ]] && service_loss=true
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$elapsed" "$memory" "$probe_result" "$running" "$oom" "$exit_code" \
    >> "$evidence_dir/attack/timeline.tsv"
  [[ "$process_loss" == true || "$elapsed" -ge "$attack_seconds" ]] && break
  sleep 3
done

kill "$attack_pid" 2>/dev/null || true
wait "$attack_pid" 2>/dev/null || true
attack_pid=""
docker inspect "$attack_name" > "$evidence_dir/attack/container-inspect-final.json" 2>/dev/null || true
docker logs "$attack_name" > "$evidence_dir/attack/server.log" 2>&1 || true
attack_running=$(docker inspect -f '{{.State.Running}}' "$attack_name")
attack_oom=$(docker inspect -f '{{.State.OOMKilled}}' "$attack_name")
attack_exit=$(docker inspect -f '{{.State.ExitCode}}' "$attack_name")

result=FAIL
if [[ "$control_running" == true \
   && "$control_oom" == false \
   && "$control_probe_failures" -eq 0 \
   && "$process_loss" == true \
   && "$service_loss" == true \
   && "$attack_running" == false \
   && "$attack_oom" == true \
   && "$attack_exit" == 137 ]]; then
  result=PASS
fi

{
  printf 'CLIENTS=1\n'
  printf 'KEEP_ALIVE_MS=%s\n' "$keep_alive_ms"
  printf 'MEMORY_LIMIT_MB=%s\n' "$memory_limit_mb"
  printf 'CONTROL_SECONDS=%s\n' "$control_seconds"
  printf 'CONTROL_NORMAL_ACKS=true\n'
  printf 'CONTROL_PROBE_FAILURES=%s\n' "$control_probe_failures"
  printf 'CONTROL_SERVER_RUNNING=%s\n' "$control_running"
  printf 'CONTROL_SERVER_OOM_KILLED=%s\n' "$control_oom"
  printf 'ATTACK_MAX_SECONDS=%s\n' "$attack_seconds"
  printf 'ATTACK_ACK_SUPPRESSION_AFTER_SECONDS=3\n'
  printf 'ATTACK_SERVER_RUNNING=%s\n' "$attack_running"
  printf 'ATTACK_SERVER_OOM_KILLED=%s\n' "$attack_oom"
  printf 'ATTACK_SERVER_EXIT_CODE=%s\n' "$attack_exit"
  printf 'POST_LOSS_PROBE_RC=%s\n' "$post_loss_probe_rc"
  printf 'PROCESS_LOSS_OBSERVED=%s\n' "$process_loss"
  printf 'SERVICE_LOSS_OBSERVED=%s\n' "$service_loss"
  printf 'SINGLE_CLIENT_AVAILABILITY_GATE=%s\n' "$result"
  printf 'CLAIM_BOUNDARY=One protocol-valid connection is tested. The only phase difference is ACK suppression; no CVSS or Reach uplift is implied.\n'
  printf 'utc_completed=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
} | tee "$evidence_dir/single-client-gate-result.txt"

(
  cd "$evidence_dir"
  find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS
)

[[ "$result" == PASS ]]
