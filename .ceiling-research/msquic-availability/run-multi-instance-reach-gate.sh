#!/usr/bin/env bash
set -euo pipefail

server_dir=${1:?usage: run-multi-instance-reach-gate.sh SERVER_DIR ATTACKER_DIR EVIDENCE_DIR}
attacker_dir=${2:?}
evidence_dir=${3:?}

clients_per_instance=${CLIENTS_PER_INSTANCE:-20}
control_seconds=${CONTROL_SECONDS:-30}
attack_seconds=${ATTACK_SECONDS:-150}
memory_limit_mb=${MEMORY_LIMIT_MB:-64}
openssl_root=${OPENSSL_ROOT_DIR:-/opt/openssl-3.5.10}
openssl_bin="$openssl_root/bin/openssl"
openssl_lib="$openssl_root/lib"
cert_openssl=/usr/bin/openssl

server_bin="$server_dir/build-release/bin/Release/quicsample"
probe_bin="$server_bin"
attacker_bin="$attacker_dir/build-release/bin/Release/quicsample"
server_lib_dir="$server_dir/build-release/bin/Release"
attacker_lib_dir="$attacker_dir/build-release/bin/Release"
image_name="msquic-r4-server:${GITHUB_RUN_ID:-local}"

prefix="msquic-r4-${GITHUB_RUN_ID:-local}"
network_a="${prefix}-net-a"
network_b="${prefix}-net-b"
control_a="${prefix}-control-a"
control_b="${prefix}-control-b"
attack_a="${prefix}-attack-a"
attack_b="${prefix}-attack-b"

mkdir -p "$evidence_dir/control/a" "$evidence_dir/control/b" \
  "$evidence_dir/attack/a" "$evidence_dir/attack/b"

for required in docker timeout grep ldd sha256sum; do
  command -v "$required" >/dev/null || {
    echo "missing required command: $required" >&2
    exit 1
  }
done

[[ -x "$openssl_bin" ]] || { echo "missing $openssl_bin" >&2; exit 1; }
[[ -x "$cert_openssl" ]] || { echo "missing $cert_openssl" >&2; exit 1; }
for file in "$server_bin" "$probe_bin" "$attacker_bin"; do
  [[ -x "$file" ]] || { echo "missing executable $file" >&2; exit 1; }
done

"$openssl_bin" version -a > "$evidence_dir/msquic-openssl-version.txt"
"$cert_openssl" version -a > "$evidence_dir/certificate-tool-version.txt"
"$cert_openssl" req -x509 -newkey rsa:2048 -nodes \
  -keyout "$evidence_dir/server.key" \
  -out "$evidence_dir/server.crt" \
  -days 1 \
  -subj '/CN=localhost' \
  -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' \
  >"$evidence_dir/certificate-generation.log" 2>&1

LD_LIBRARY_PATH="$server_lib_dir:$openssl_lib" ldd "$server_bin" \
  > "$evidence_dir/server-ldd.txt"
LD_LIBRARY_PATH="$attacker_lib_dir:$openssl_lib" ldd "$attacker_bin" \
  > "$evidence_dir/attacker-ldd.txt"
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

attack_pids=""

cleanup() {
  set +e
  for pid in $attack_pids; do
    kill "$pid" 2>/dev/null || true
  done
  docker rm -f "$control_a" "$control_b" "$attack_a" "$attack_b" \
    >/dev/null 2>&1 || true
  docker network rm "$network_a" "$network_b" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

docker network create "$network_a" > "$evidence_dir/network-a-create.txt"
docker network create "$network_b" > "$evidence_dir/network-b-create.txt"

run_probe() {
  local target=$1
  local log=$2
  set +e
  timeout 12s env LD_LIBRARY_PATH="$server_lib_dir:$openssl_lib" \
    "$probe_bin" -client -unsecure -target:"$target" >"$log" 2>&1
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
  local network=$2
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker run -dit \
    --name "$name" \
    --network "$network" \
    --memory "${memory_limit_mb}m" \
    --memory-swap "${memory_limit_mb}m" \
    -v "$server_dir:/work:ro" \
    -v "$evidence_dir:/evidence:ro" \
    -v "$openssl_root:/opt/openssl-3.5.10:ro" \
    "$image_name" \
    -server -cert_file:/evidence/server.crt -key_file:/evidence/server.key \
    >/dev/null
}

container_ip() {
  docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1"
}

wait_for_server() {
  local name=$1
  local target=$2
  local log_dir=$3
  for attempt in $(seq 1 30); do
    if [[ "$(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null || echo false)" != true ]]; then
      return 1
    fi
    local rc
    rc=$(run_probe "$target" "$log_dir/startup-probe-${attempt}.log")
    if [[ "$rc" == 0 ]]; then
      return 0
    fi
    sleep 1
  done
  return 1
}

record_identity() {
  local name=$1
  local label=$2
  docker inspect "$name" > "$evidence_dir/${label}-container-inspect-start.json"
  docker inspect -f '{{.Id}}' "$name" > "$evidence_dir/${label}-container-id.txt"
  docker inspect -f '{{.HostConfig.Memory}}' "$name" > "$evidence_dir/${label}-memory-limit-bytes.txt"
  docker inspect -f '{{range .NetworkSettings.Networks}}{{.NetworkID}} {{.IPAddress}}{{end}}' "$name" \
    > "$evidence_dir/${label}-network-identity.txt"
}

start_server "$control_a" "$network_a"
start_server "$control_b" "$network_b"
control_ip_a=$(container_ip "$control_a")
control_ip_b=$(container_ip "$control_b")
[[ -n "$control_ip_a" && -n "$control_ip_b" && "$control_ip_a" != "$control_ip_b" ]]

record_identity "$control_a" "control-a"
record_identity "$control_b" "control-b"
wait_for_server "$control_a" "$control_ip_a" "$evidence_dir/control/a"
wait_for_server "$control_b" "$control_ip_b" "$evidence_dir/control/b"

printf 'elapsed_s\tinstance_a_memory\tinstance_a_probe\tinstance_a_running\tinstance_b_memory\tinstance_b_probe\tinstance_b_running\n' \
  > "$evidence_dir/control/timeline.tsv"

control_start=$(date +%s)
control_failures=0
while :; do
  now=$(date +%s)
  elapsed=$((now - control_start))
  mem_a=$(docker stats --no-stream --format '{{.MemUsage}}' "$control_a" 2>/dev/null || echo unavailable)
  mem_b=$(docker stats --no-stream --format '{{.MemUsage}}' "$control_b" 2>/dev/null || echo unavailable)
  running_a=$(docker inspect -f '{{.State.Running}}' "$control_a" 2>/dev/null || echo false)
  running_b=$(docker inspect -f '{{.State.Running}}' "$control_b" 2>/dev/null || echo false)
  rc_a=$(run_probe "$control_ip_a" "$evidence_dir/control/a/probe-${elapsed}.log")
  rc_b=$(run_probe "$control_ip_b" "$evidence_dir/control/b/probe-${elapsed}.log")
  [[ "$rc_a" == 0 ]] || control_failures=$((control_failures + 1))
  [[ "$rc_b" == 0 ]] || control_failures=$((control_failures + 1))
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$elapsed" "$mem_a" "$rc_a" "$running_a" "$mem_b" "$rc_b" "$running_b" \
    >> "$evidence_dir/control/timeline.tsv"
  [[ "$running_a" == true && "$running_b" == true ]] || {
    echo "control instance stopped unexpectedly" >&2
    exit 1
  }
  [[ "$elapsed" -ge "$control_seconds" ]] && break
  sleep 5
done

docker logs "$control_a" > "$evidence_dir/control/a/server.log" 2>&1 || true
docker logs "$control_b" > "$evidence_dir/control/b/server.log" 2>&1 || true
docker inspect "$control_a" > "$evidence_dir/control/a/container-inspect-final.json"
docker inspect "$control_b" > "$evidence_dir/control/b/container-inspect-final.json"
[[ "$control_failures" -eq 0 ]] || {
  echo "control probe failures=$control_failures" >&2
  exit 1
}
docker rm -f "$control_a" "$control_b" >/dev/null

start_server "$attack_a" "$network_a"
start_server "$attack_b" "$network_b"
attack_ip_a=$(container_ip "$attack_a")
attack_ip_b=$(container_ip "$attack_b")
[[ -n "$attack_ip_a" && -n "$attack_ip_b" && "$attack_ip_a" != "$attack_ip_b" ]]

record_identity "$attack_a" "attack-a"
record_identity "$attack_b" "attack-b"
wait_for_server "$attack_a" "$attack_ip_a" "$evidence_dir/attack/a"
wait_for_server "$attack_b" "$attack_ip_b" "$evidence_dir/attack/b"

for instance in a b; do
  if [[ "$instance" == a ]]; then
    target=$attack_ip_a
  else
    target=$attack_ip_b
  fi
  for index in $(seq 1 "$clients_per_instance"); do
    log=/dev/null
    [[ "$index" -eq 1 ]] && log="$evidence_dir/attack/${instance}/attacker-client-1.log"
    MSQUIC_RESEARCH_SUPPRESS_ACKS=1 \
      timeout "${attack_seconds}s" \
      env LD_LIBRARY_PATH="$attacker_lib_dir:$openssl_lib" \
      "$attacker_bin" -client -unsecure -target:"$target" -keep_alive_ms:1 \
      >"$log" 2>&1 &
    attack_pids="$attack_pids $!"
  done
done

printf 'elapsed_s\ta_memory\ta_running\ta_oom\ta_exit\tb_memory\tb_running\tb_oom\tb_exit\n' \
  > "$evidence_dir/attack/timeline.tsv"

loss_a=false
loss_b=false
service_loss_a=false
service_loss_b=false
post_loss_probe_a=0
post_loss_probe_b=0
attack_start=$(date +%s)

while :; do
  now=$(date +%s)
  elapsed=$((now - attack_start))

  mem_a=$(docker stats --no-stream --format '{{.MemUsage}}' "$attack_a" 2>/dev/null || echo unavailable)
  mem_b=$(docker stats --no-stream --format '{{.MemUsage}}' "$attack_b" 2>/dev/null || echo unavailable)
  running_a=$(docker inspect -f '{{.State.Running}}' "$attack_a" 2>/dev/null || echo false)
  running_b=$(docker inspect -f '{{.State.Running}}' "$attack_b" 2>/dev/null || echo false)
  oom_a=$(docker inspect -f '{{.State.OOMKilled}}' "$attack_a" 2>/dev/null || echo unknown)
  oom_b=$(docker inspect -f '{{.State.OOMKilled}}' "$attack_b" 2>/dev/null || echo unknown)
  exit_a=$(docker inspect -f '{{.State.ExitCode}}' "$attack_a" 2>/dev/null || echo unknown)
  exit_b=$(docker inspect -f '{{.State.ExitCode}}' "$attack_b" 2>/dev/null || echo unknown)

  if [[ "$running_a" != true && "$loss_a" != true ]]; then
    loss_a=true
    post_loss_probe_a=$(run_probe "$attack_ip_a" "$evidence_dir/attack/a/post-loss-probe-${elapsed}.log")
    [[ "$post_loss_probe_a" != 0 ]] && service_loss_a=true
  fi
  if [[ "$running_b" != true && "$loss_b" != true ]]; then
    loss_b=true
    post_loss_probe_b=$(run_probe "$attack_ip_b" "$evidence_dir/attack/b/post-loss-probe-${elapsed}.log")
    [[ "$post_loss_probe_b" != 0 ]] && service_loss_b=true
  fi

  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$elapsed" "$mem_a" "$running_a" "$oom_a" "$exit_a" \
    "$mem_b" "$running_b" "$oom_b" "$exit_b" \
    >> "$evidence_dir/attack/timeline.tsv"

  [[ "$loss_a" == true && "$loss_b" == true ]] && break
  [[ "$elapsed" -ge "$attack_seconds" ]] && break
  sleep 3
done

for pid in $attack_pids; do wait "$pid" 2>/dev/null || true; done
attack_pids=""

docker inspect "$attack_a" > "$evidence_dir/attack/a/container-inspect-final.json" 2>/dev/null || true
docker inspect "$attack_b" > "$evidence_dir/attack/b/container-inspect-final.json" 2>/dev/null || true
docker logs "$attack_a" > "$evidence_dir/attack/a/server.log" 2>&1 || true
docker logs "$attack_b" > "$evidence_dir/attack/b/server.log" 2>&1 || true

final_running_a=$(docker inspect -f '{{.State.Running}}' "$attack_a" 2>/dev/null || echo false)
final_running_b=$(docker inspect -f '{{.State.Running}}' "$attack_b" 2>/dev/null || echo false)
final_oom_a=$(docker inspect -f '{{.State.OOMKilled}}' "$attack_a" 2>/dev/null || echo unknown)
final_oom_b=$(docker inspect -f '{{.State.OOMKilled}}' "$attack_b" 2>/dev/null || echo unknown)
final_exit_a=$(docker inspect -f '{{.State.ExitCode}}' "$attack_a" 2>/dev/null || echo unknown)
final_exit_b=$(docker inspect -f '{{.State.ExitCode}}' "$attack_b" 2>/dev/null || echo unknown)

{
  printf 'INSTANCES=2\n'
  printf 'INDEPENDENT_CONTAINER_IDS=true\n'
  printf 'INDEPENDENT_NETWORKS=true\n'
  printf 'MEMORY_LIMIT_MB=%s\n' "$memory_limit_mb"
  printf 'CLIENTS_PER_INSTANCE=%s\n' "$clients_per_instance"
  printf 'CONTROL_PROBE_FAILURES=%s\n' "$control_failures"
  printf 'CONTROL_BOTH_SURVIVED=true\n'
  printf 'ATTACK_A_RUNNING=%s\n' "$final_running_a"
  printf 'ATTACK_B_RUNNING=%s\n' "$final_running_b"
  printf 'ATTACK_A_OOM_KILLED=%s\n' "$final_oom_a"
  printf 'ATTACK_B_OOM_KILLED=%s\n' "$final_oom_b"
  printf 'ATTACK_A_EXIT_CODE=%s\n' "$final_exit_a"
  printf 'ATTACK_B_EXIT_CODE=%s\n' "$final_exit_b"
  printf 'ATTACK_A_POST_LOSS_PROBE_RC=%s\n' "$post_loss_probe_a"
  printf 'ATTACK_B_POST_LOSS_PROBE_RC=%s\n' "$post_loss_probe_b"
  printf 'ATTACK_A_SERVICE_LOSS=%s\n' "$service_loss_a"
  printf 'ATTACK_B_SERVICE_LOSS=%s\n' "$service_loss_b"
} > "$evidence_dir/reach-gate-result.txt"

[[ "$loss_a" == true && "$loss_b" == true ]]
[[ "$service_loss_a" == true && "$service_loss_b" == true ]]
[[ "$post_loss_probe_a" != 0 && "$post_loss_probe_b" != 0 ]]
[[ "$final_running_a" == false && "$final_running_b" == false ]]
[[ "$final_oom_a" == true && "$final_oom_b" == true ]]
[[ "$final_exit_a" == 137 && "$final_exit_b" == 137 ]]

printf 'R4_MULTI_INSTANCE_GATE=PASS\n' >> "$evidence_dir/reach-gate-result.txt"

docker rm -f "$attack_a" "$attack_b" >/dev/null 2>&1 || true
docker network rm "$network_a" "$network_b" >/dev/null 2>&1 || true
trap - EXIT INT TERM

git -C "$server_dir" rev-parse HEAD > "$evidence_dir/server-commit.txt"
git -C "$server_dir" status --short > "$evidence_dir/server-status.txt"
git -C "$attacker_dir" status --short > "$evidence_dir/attacker-status.txt"
(
  cd "$evidence_dir"
  find . -type f ! -name SHA256SUMS -print0 |
    sort -z |
    xargs -0 sha256sum > SHA256SUMS
)
