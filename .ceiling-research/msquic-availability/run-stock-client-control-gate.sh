#!/usr/bin/env bash
set -euo pipefail

server_dir=${1:?usage: run-stock-client-control-gate.sh SERVER_DIR CONTROL_DIR ATTACKER_DIR EVIDENCE_DIR}
control_dir=${2:?}
attacker_dir=${3:?}
evidence_dir=${4:?}

clients=${CLIENTS:-20}
keep_alive_ms=${KEEP_ALIVE_MS:-1}
idle_seconds=${IDLE_SECONDS:-30}
stock_seconds=${STOCK_SECONDS:-120}
suppressed_seconds=${SUPPRESSED_SECONDS:-120}
memory_limit_mb=${MEMORY_LIMIT_MB:-64}
openssl_root=${OPENSSL_ROOT_DIR:-/opt/openssl-3.5.10}
openssl_bin="$openssl_root/bin/openssl"
openssl_lib="$openssl_root/lib"
cert_openssl=/usr/bin/openssl

server_bin="$server_dir/build-release/bin/Release/quicsample"
control_bin="$control_dir/build-release/bin/Release/quicsample"
attacker_bin="$attacker_dir/build-release/bin/Release/quicsample"
server_lib_dir="$server_dir/build-release/bin/Release"
control_lib_dir="$control_dir/build-release/bin/Release"
attacker_lib_dir="$attacker_dir/build-release/bin/Release"

run_id=${GITHUB_RUN_ID:-local}
prefix="msquic-stock-control-${run_id}"
network="${prefix}-net"
idle_name="${prefix}-idle"
stock_name="${prefix}-stock"
suppressed_name="${prefix}-suppressed"
image_name="msquic-stock-control-server:${run_id}"

mkdir -p \
  "$evidence_dir/idle" \
  "$evidence_dir/stock/clients" \
  "$evidence_dir/suppressed/clients"

for required in docker timeout grep awk sed sha256sum; do
  command -v "$required" >/dev/null || {
    echo "missing required command: $required" >&2
    exit 1
  }
done

[[ -x "$openssl_bin" ]] || { echo "missing $openssl_bin" >&2; exit 1; }
[[ -x "$cert_openssl" ]] || { echo "missing $cert_openssl" >&2; exit 1; }
for file in "$server_bin" "$control_bin" "$attacker_bin"; do
  [[ -x "$file" ]] || { echo "missing executable $file" >&2; exit 1; }
done

{
  printf 'CLIENTS=%s\n' "$clients"
  printf 'KEEP_ALIVE_MS=%s\n' "$keep_alive_ms"
  printf 'IDLE_SECONDS=%s\n' "$idle_seconds"
  printf 'STOCK_SECONDS=%s\n' "$stock_seconds"
  printf 'SUPPRESSED_SECONDS=%s\n' "$suppressed_seconds"
  printf 'MEMORY_LIMIT_MB=%s\n' "$memory_limit_mb"
  printf 'SERVER_DIR=%s\n' "$server_dir"
  printf 'CONTROL_DIR=%s\n' "$control_dir"
  printf 'ATTACKER_DIR=%s\n' "$attacker_dir"
} > "$evidence_dir/test-parameters.env"

"$openssl_bin" version -a > "$evidence_dir/msquic-openssl-version.txt"
"$cert_openssl" version -a > "$evidence_dir/certificate-tool-version.txt"
"$cert_openssl" req -x509 -newkey rsa:2048 -nodes \
  -keyout "$evidence_dir/server.key" \
  -out "$evidence_dir/server.crt" \
  -days 1 \
  -subj '/CN=localhost' \
  -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' \
  >"$evidence_dir/certificate-generation.log" 2>&1

for tuple in \
  "server:$server_bin:$server_lib_dir" \
  "control:$control_bin:$control_lib_dir" \
  "attacker:$attacker_bin:$attacker_lib_dir"; do
  label=${tuple%%:*}
  rest=${tuple#*:}
  bin=${rest%%:*}
  libdir=${rest#*:}
  LD_LIBRARY_PATH="$libdir:$openssl_lib" ldd "$bin" \
    > "$evidence_dir/${label}-ldd.txt"
  sha256sum "$bin" > "$evidence_dir/${label}-binary.sha256"
done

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

all_client_pids=()

cleanup() {
  set +e
  for pid in "${all_client_pids[@]:-}"; do
    kill "$pid" 2>/dev/null || true
  done
  docker rm -f "$idle_name" "$stock_name" "$suppressed_name" \
    >/dev/null 2>&1 || true
  docker network rm "$network" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

docker network create "$network" > "$evidence_dir/network-create.txt"

run_probe() {
  local target=$1
  local log=$2
  set +e
  timeout 4s env LD_LIBRARY_PATH="$server_lib_dir:$openssl_lib" \
    "$server_bin" -client -unsecure -target:"$target" >"$log" 2>&1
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
  local phase_dir=$3
  local attempt
  for attempt in $(seq 1 30); do
    if [[ "$(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null || echo false)" != true ]]; then
      return 1
    fi
    local rc
    rc=$(run_probe "$target" "$phase_dir/startup-probe-${attempt}.log")
    if [[ "$rc" == 0 ]]; then
      return 0
    fi
    sleep 1
  done
  return 1
}

record_identity() {
  local name=$1
  local phase_dir=$2
  docker inspect "$name" > "$phase_dir/container-inspect-start.json"
  docker inspect -f '{{.Id}}' "$name" > "$phase_dir/container-id.txt"
  docker inspect -f '{{.HostConfig.Memory}}' "$name" > "$phase_dir/memory-limit-bytes.txt"
  docker inspect -f '{{range .NetworkSettings.Networks}}{{.NetworkID}} {{.IPAddress}}{{end}}' "$name" \
    > "$phase_dir/network-identity.txt"
}

launch_clients() {
  local phase=$1
  local mode=$2
  local target=$3
  local duration=$4
  local bin=$5
  local libdir=$6
  local phase_dir=$7

  phase_client_pids=()
  local index
  for index in $(seq 1 "$clients"); do
    local log=/dev/null
    if [[ "$index" -le 2 ]]; then
      log="$phase_dir/clients/client-${index}.log"
    fi

    if [[ "$mode" == "suppressed" ]]; then
      env MSQUIC_RESEARCH_SUPPRESS_ACKS=1 \
        LD_LIBRARY_PATH="$libdir:$openssl_lib" \
        timeout "${duration}s" \
        "$bin" -client -unsecure -target:"$target" -keep_alive_ms:"$keep_alive_ms" \
        >"$log" 2>&1 &
    else
      env -u MSQUIC_RESEARCH_SUPPRESS_ACKS \
        LD_LIBRARY_PATH="$libdir:$openssl_lib" \
        timeout "${duration}s" \
        "$bin" -client -unsecure -target:"$target" -keep_alive_ms:"$keep_alive_ms" \
        >"$log" 2>&1 &
    fi

    phase_client_pids+=("$!")
    all_client_pids+=("$!")
  done

  printf '%s\n' "${phase_client_pids[@]}" > "$phase_dir/client-pids.txt"
  sleep 8

  local alive=0
  local pid
  for pid in "${phase_client_pids[@]}"; do
    if kill -0 "$pid" 2>/dev/null; then
      alive=$((alive + 1))
    fi
  done
  printf '%s\n' "$alive" > "$phase_dir/live-clients-after-warmup.txt"
}

stop_phase_clients() {
  local pid
  for pid in "${phase_client_pids[@]:-}"; do
    kill "$pid" 2>/dev/null || true
  done
  for pid in "${phase_client_pids[@]:-}"; do
    wait "$pid" 2>/dev/null || true
  done
  phase_client_pids=()
}

record_timeline_row() {
  local name=$1
  local elapsed=$2
  local timeline=$3

  local running
  local oom
  local exit_code
  running=$(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null || echo false)
  oom=$(docker inspect -f '{{.State.OOMKilled}}' "$name" 2>/dev/null || echo unknown)
  exit_code=$(docker inspect -f '{{.State.ExitCode}}' "$name" 2>/dev/null || echo unknown)

  local rss_kb=NA
  local vmdata_kb=NA
  local docker_memory=unavailable
  if [[ "$running" == true ]]; then
    local host_pid
    host_pid=$(docker inspect -f '{{.State.Pid}}' "$name")
    if [[ -r "/proc/${host_pid}/status" ]]; then
      read -r rss_kb vmdata_kb < <(
        awk '
          /^VmRSS:/ {rss=$2}
          /^VmData:/ {data=$2}
          END {
            if (rss == "") rss="NA";
            if (data == "") data="NA";
            print rss, data
          }
        ' "/proc/${host_pid}/status"
      )
    fi
    docker_memory=$(docker stats --no-stream --format '{{.MemUsage}}' "$name" 2>/dev/null || echo unavailable)
  fi

  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$elapsed" "$rss_kb" "$vmdata_kb" "$docker_memory" \
    "$running" "$oom" "$exit_code" >> "$timeline"
}

write_rss_metrics() {
  local timeline=$1
  local output=$2
  awk -F '\t' '
    NR > 1 && $2 ~ /^[0-9]+$/ {
      if (first == "") first=$2;
      last=$2;
      if (max == "" || $2 > max) max=$2;
    }
    END {
      if (first == "") first="NA";
      if (last == "") last="NA";
      if (max == "") max="NA";
      delta="NA";
      if (first != "NA" && last != "NA") delta=last-first;
      printf "FIRST_RSS_KB=%s\nLAST_RSS_KB=%s\nMAX_RSS_KB=%s\nRSS_DELTA_KB=%s\n",
        first, last, max, delta;
    }
  ' "$timeline" > "$output"
}

run_phase() {
  local phase=$1
  local name=$2
  local mode=$3
  local duration=$4
  local client_bin=$5
  local client_lib_dir=$6
  local phase_dir="$evidence_dir/$phase"

  start_server "$name"
  local target
  target=$(container_ip "$name")
  [[ -n "$target" ]]
  record_identity "$name" "$phase_dir"
  wait_for_server "$name" "$target" "$phase_dir"

  phase_client_pids=()
  local live_clients=0
  if [[ "$mode" != "idle" ]]; then
    launch_clients "$phase" "$mode" "$target" "$duration" \
      "$client_bin" "$client_lib_dir" "$phase_dir"
    live_clients=$(cat "$phase_dir/live-clients-after-warmup.txt")
  fi

  local timeline="$phase_dir/timeline.tsv"
  printf 'elapsed_s\trss_kb\tvmdata_kb\tdocker_memory\trunning\toom_killed\texit_code\n' \
    > "$timeline"

  local start
  local elapsed=0
  start=$(date +%s)
  while :; do
    elapsed=$(( $(date +%s) - start ))
    record_timeline_row "$name" "$elapsed" "$timeline"

    local running
    running=$(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null || echo false)
    [[ "$running" == true ]] || break
    [[ "$elapsed" -ge "$duration" ]] && break
    sleep 3
  done

  stop_phase_clients

  local final_running
  local final_oom
  local final_exit
  final_running=$(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null || echo false)
  final_oom=$(docker inspect -f '{{.State.OOMKilled}}' "$name" 2>/dev/null || echo unknown)
  final_exit=$(docker inspect -f '{{.State.ExitCode}}' "$name" 2>/dev/null || echo unknown)

  local service_probe_rc
  service_probe_rc=$(run_probe "$target" "$phase_dir/final-service-probe.log")
  local service_available=false
  [[ "$service_probe_rc" == 0 ]] && service_available=true

  docker logs "$name" > "$phase_dir/server.log" 2>&1 || true
  docker inspect "$name" > "$phase_dir/container-inspect-final.json" 2>/dev/null || true
  write_rss_metrics "$timeline" "$phase_dir/rss-metrics.env"

  {
    printf 'PHASE=%s\n' "$phase"
    printf 'MODE=%s\n' "$mode"
    printf 'TARGET=%s\n' "$target"
    printf 'DURATION_REQUESTED_SECONDS=%s\n' "$duration"
    printf 'DURATION_OBSERVED_SECONDS=%s\n' "$elapsed"
    printf 'REQUESTED_CLIENTS=%s\n' "$([[ "$mode" == idle ]] && echo 0 || echo "$clients")"
    printf 'LIVE_CLIENTS_AFTER_WARMUP=%s\n' "$live_clients"
    printf 'KEEP_ALIVE_MS=%s\n' "$([[ "$mode" == idle ]] && echo 0 || echo "$keep_alive_ms")"
    printf 'SERVER_RUNNING_FINAL=%s\n' "$final_running"
    printf 'OOM_KILLED=%s\n' "$final_oom"
    printf 'EXIT_CODE=%s\n' "$final_exit"
    printf 'SERVICE_PROBE_RC=%s\n' "$service_probe_rc"
    printf 'SERVICE_AVAILABLE=%s\n' "$service_available"
  } > "$phase_dir/summary.env"
  cat "$phase_dir/rss-metrics.env" >> "$phase_dir/summary.env"

  docker rm -f "$name" >/dev/null 2>&1 || true
}

read_value() {
  local file=$1
  local key=$2
  grep -E "^${key}=" "$file" | tail -n1 | cut -d= -f2-
}

run_phase idle "$idle_name" idle "$idle_seconds" "$control_bin" "$control_lib_dir"
run_phase stock "$stock_name" stock "$stock_seconds" "$control_bin" "$control_lib_dir"
run_phase suppressed "$suppressed_name" suppressed "$suppressed_seconds" "$attacker_bin" "$attacker_lib_dir"

idle_summary="$evidence_dir/idle/summary.env"
stock_summary="$evidence_dir/stock/summary.env"
suppressed_summary="$evidence_dir/suppressed/summary.env"

idle_running=$(read_value "$idle_summary" SERVER_RUNNING_FINAL)
idle_oom=$(read_value "$idle_summary" OOM_KILLED)
idle_service=$(read_value "$idle_summary" SERVICE_AVAILABLE)
stock_running=$(read_value "$stock_summary" SERVER_RUNNING_FINAL)
stock_oom=$(read_value "$stock_summary" OOM_KILLED)
stock_exit=$(read_value "$stock_summary" EXIT_CODE)
stock_service=$(read_value "$stock_summary" SERVICE_AVAILABLE)
stock_live=$(read_value "$stock_summary" LIVE_CLIENTS_AFTER_WARMUP)
suppressed_running=$(read_value "$suppressed_summary" SERVER_RUNNING_FINAL)
suppressed_oom=$(read_value "$suppressed_summary" OOM_KILLED)
suppressed_exit=$(read_value "$suppressed_summary" EXIT_CODE)
suppressed_service=$(read_value "$suppressed_summary" SERVICE_AVAILABLE)
suppressed_live=$(read_value "$suppressed_summary" LIVE_CLIENTS_AFTER_WARMUP)

classification=INCONCLUSIVE
ack_suppression_required=UNKNOWN
gate_pass=false

if [[ "$idle_running" == true && "$idle_oom" == false && "$idle_service" == true && \
      "$stock_live" == "$clients" && "$suppressed_live" == "$clients" && \
      "$suppressed_oom" == true && "$suppressed_running" == false && \
      "$suppressed_service" == false ]]; then
  if [[ "$stock_oom" == true && "$stock_running" == false && "$stock_service" == false ]]; then
    classification=STOCK_API_CLIENT_REPRODUCES_OOM
    ack_suppression_required=false
    gate_pass=true
  elif [[ "$stock_oom" == false && "$stock_running" == true && "$stock_service" == true ]]; then
    classification=ACK_SUPPRESSION_REQUIRED_FOR_OOM
    ack_suppression_required=true
    gate_pass=true
  fi
fi

{
  printf 'IDLE_RUNNING=%s\n' "$idle_running"
  printf 'IDLE_OOM_KILLED=%s\n' "$idle_oom"
  printf 'IDLE_SERVICE_AVAILABLE=%s\n' "$idle_service"
  printf 'STOCK_CLIENTS_LIVE=%s\n' "$stock_live"
  printf 'STOCK_RUNNING=%s\n' "$stock_running"
  printf 'STOCK_OOM_KILLED=%s\n' "$stock_oom"
  printf 'STOCK_EXIT_CODE=%s\n' "$stock_exit"
  printf 'STOCK_SERVICE_AVAILABLE=%s\n' "$stock_service"
  printf 'SUPPRESSED_CLIENTS_LIVE=%s\n' "$suppressed_live"
  printf 'SUPPRESSED_RUNNING=%s\n' "$suppressed_running"
  printf 'SUPPRESSED_OOM_KILLED=%s\n' "$suppressed_oom"
  printf 'SUPPRESSED_EXIT_CODE=%s\n' "$suppressed_exit"
  printf 'SUPPRESSED_SERVICE_AVAILABLE=%s\n' "$suppressed_service"
  printf 'ACK_SUPPRESSION_REQUIRED=%s\n' "$ack_suppression_required"
  printf 'CLASSIFICATION=%s\n' "$classification"
  printf 'MATCHED_STOCK_CLIENT_CONTROL_GATE=%s\n' "$([[ "$gate_pass" == true ]] && echo PASS || echo FAIL)"
} > "$evidence_dir/stock-client-control-result.txt"

cat "$evidence_dir/stock-client-control-result.txt"

[[ "$gate_pass" == true ]]
