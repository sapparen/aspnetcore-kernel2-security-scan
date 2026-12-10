#!/usr/bin/env bash
set -euo pipefail

server_dir=${1:?usage: run-rate-matrix.sh SERVER_DIR ATTACKER_DIR EVIDENCE_DIR}
attacker_dir=${2:?}
evidence_dir=${3:?}

client_count=${CLIENT_COUNT:-20}
case_seconds=${CASE_SECONDS:-150}
sample_interval=${SAMPLE_INTERVAL_SECONDS:-10}
probe_interval=${PROBE_INTERVAL_SECONDS:-30}
rates_ms=${RATES_MS:-"10 25 50 100"}
openssl_root=${OPENSSL_ROOT_DIR:-/opt/openssl-3.5.10}
openssl_lib="$openssl_root/lib"
cert_openssl=/usr/bin/openssl

server_bin="$server_dir/build-release/bin/Release/quicsample"
attacker_bin="$attacker_dir/build-release/bin/Release/quicsample"
server_lib_dir="$server_dir/build-release/bin/Release"
attacker_lib_dir="$attacker_dir/build-release/bin/Release"

mkdir -p "$evidence_dir/cases"
for required in timeout awk grep sha256sum; do
  command -v "$required" >/dev/null || { echo "missing required command: $required" >&2; exit 1; }
done
[[ -x "$server_bin" ]] || { echo "missing server binary: $server_bin" >&2; exit 1; }
[[ -x "$attacker_bin" ]] || { echo "missing attacker binary: $attacker_bin" >&2; exit 1; }
[[ -x "$cert_openssl" ]] || { echo "missing openssl: $cert_openssl" >&2; exit 1; }

"$cert_openssl" req -x509 -newkey rsa:2048 -nodes \
  -keyout "$evidence_dir/server.key" \
  -out "$evidence_dir/server.crt" \
  -days 1 \
  -subj '/CN=localhost' \
  -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' \
  >"$evidence_dir/certificate-generation.log" 2>&1

server_pid=''
client_pids=''
cleanup_case() {
  set +e
  for pid in $client_pids; do
    kill "$pid" 2>/dev/null || true
  done
  for pid in $client_pids; do
    wait "$pid" 2>/dev/null || true
  done
  client_pids=''
  if [[ -n "${server_pid:-}" ]]; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
  server_pid=''
  sleep 1
  set -e
}
trap cleanup_case EXIT INT TERM

run_probe() {
  local log=$1
  set +e
  timeout 12s env LD_LIBRARY_PATH="$server_lib_dir:$openssl_lib" \
    "$server_bin" -client -unsecure -target:localhost >"$log" 2>&1
  local process_rc=$?
  set -e
  printf '%s\n' "$process_rc" >"${log}.process-rc"
  if grep -Fq '] Connected' "$log"; then
    printf '0'
  else
    printf '1'
  fi
}

start_server() {
  local case_dir=$1
  env LD_LIBRARY_PATH="$server_lib_dir:$openssl_lib" \
    "$server_bin" -server \
      -cert_file:"$evidence_dir/server.crt" \
      -key_file:"$evidence_dir/server.key" \
      >"$case_dir/server.log" 2>&1 &
  server_pid=$!
  printf '%s\n' "$server_pid" >"$case_dir/server.pid"

  local attempt rc
  for attempt in $(seq 1 30); do
    kill -0 "$server_pid" 2>/dev/null || return 1
    rc=$(run_probe "$case_dir/startup-probe-${attempt}.log")
    if [[ "$rc" == 0 ]]; then
      return 0
    fi
    sleep 1
  done
  return 1
}

read_memory_kb() {
  local pid=$1
  awk '
    /^VmRSS:/ { rss=$2 }
    /^VmData:/ { data=$2 }
    END {
      if (rss == "") rss=0;
      if (data == "") data=0;
      printf "%s\t%s", rss, data;
    }
  ' "/proc/$pid/status"
}

start_clients() {
  local case_dir=$1
  local suppress=$2
  local rate_ms=$3
  local duration=$4
  local index log
  client_pids=''
  for index in $(seq 1 "$client_count"); do
    log=/dev/null
    [[ "$index" -eq 1 ]] && log="$case_dir/client-1.log"
    if [[ "$suppress" == true ]]; then
      timeout "$((duration + 30))s" \
        env MSQUIC_RESEARCH_SUPPRESS_ACKS=1 \
        LD_LIBRARY_PATH="$attacker_lib_dir:$openssl_lib" \
        "$attacker_bin" -client -unsecure -target:localhost \
          -keep_alive_ms:"$rate_ms" >"$log" 2>&1 &
    else
      timeout "$((duration + 30))s" \
        env LD_LIBRARY_PATH="$attacker_lib_dir:$openssl_lib" \
        "$attacker_bin" -client -unsecure -target:localhost \
          -keep_alive_ms:"$rate_ms" >"$log" 2>&1 &
    fi
    client_pids="$client_pids $!"
  done
}

printf 'case\tsuppress_acks\tkeep_alive_ms\tclients\trequested_seconds\tobserved_seconds\tstart_rss_kb\tend_rss_kb\tdelta_rss_kb\trss_slope_kb_s\tstart_vmdata_kb\tend_vmdata_kb\tdelta_vmdata_kb\tvmdata_slope_kb_s\tprobe_failures\tserver_alive_end\n' \
  >"$evidence_dir/summary.tsv"

run_case() {
  local label=$1
  local suppress=$2
  local rate_ms=$3
  local clients=$4
  local duration=$5
  local case_dir="$evidence_dir/cases/$label"
  mkdir -p "$case_dir"
  cleanup_case
  start_server "$case_dir"

  local original_client_count=$client_count
  client_count=$clients
  if [[ "$clients" -gt 0 ]]; then
    start_clients "$case_dir" "$suppress" "$rate_ms" "$duration"
  fi
  client_count=$original_client_count

  printf 'elapsed_s\trss_kb\tvmdata_kb\tprobe_rc\tserver_alive\n' >"$case_dir/timeline.tsv"
  local started now elapsed rss vmdata probe_rc next_probe probe_failures alive
  started=$(date +%s)
  next_probe=0
  probe_failures=0
  alive=true

  while :; do
    now=$(date +%s)
    elapsed=$((now - started))
    if ! kill -0 "$server_pid" 2>/dev/null; then
      alive=false
      printf '%s\t0\t0\t1\tfalse\n' "$elapsed" >>"$case_dir/timeline.tsv"
      break
    fi
    IFS=$'\t' read -r rss vmdata <<<"$(read_memory_kb "$server_pid")"
    probe_rc='-'
    if [[ "$elapsed" -ge "$next_probe" ]]; then
      probe_rc=$(run_probe "$case_dir/probe-${elapsed}.log")
      [[ "$probe_rc" == 0 ]] || probe_failures=$((probe_failures + 1))
      next_probe=$((elapsed + probe_interval))
    fi
    printf '%s\t%s\t%s\t%s\ttrue\n' \
      "$elapsed" "$rss" "$vmdata" "$probe_rc" >>"$case_dir/timeline.tsv"
    [[ "$elapsed" -ge "$duration" ]] && break
    sleep "$sample_interval"
  done

  local first last observed start_rss end_rss delta_rss start_vm end_vm delta_vm rss_slope vm_slope
  first=$(awk 'NR==2 {print; exit}' "$case_dir/timeline.tsv")
  last=$(awk 'NR>1 {line=$0} END {print line}' "$case_dir/timeline.tsv")
  IFS=$'\t' read -r _ start_rss start_vm _ _ <<<"$first"
  IFS=$'\t' read -r observed end_rss end_vm _ alive <<<"$last"
  delta_rss=$((end_rss - start_rss))
  delta_vm=$((end_vm - start_vm))
  if [[ "$observed" -gt 0 ]]; then
    rss_slope=$(awk -v d="$delta_rss" -v s="$observed" 'BEGIN { printf "%.3f", d/s }')
    vm_slope=$(awk -v d="$delta_vm" -v s="$observed" 'BEGIN { printf "%.3f", d/s }')
  else
    rss_slope='0.000'
    vm_slope='0.000'
  fi

  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$label" "$suppress" "$rate_ms" "$clients" "$duration" "$observed" \
    "$start_rss" "$end_rss" "$delta_rss" "$rss_slope" \
    "$start_vm" "$end_vm" "$delta_vm" "$vm_slope" \
    "$probe_failures" "$alive" >>"$evidence_dir/summary.tsv"

  cleanup_case
}

# Matched baselines: an idle server and the same keepalive load with normal ACKs.
run_case idle-control false 0 0 "$case_seconds"
run_case ack-enabled-10ms false 10 "$client_count" "$case_seconds"

for rate in $rates_ms; do
  run_case "ack-suppressed-${rate}ms" true "$rate" "$client_count" "$case_seconds"
done

idle_slope=$(awk -F '\t' '$1=="idle-control" {print $10}' "$evidence_dir/summary.tsv")
ack_slope=$(awk -F '\t' '$1=="ack-enabled-10ms" {print $10}' "$evidence_dir/summary.tsv")
suppressed_count=$(awk -F '\t' '$1 ~ /^ack-suppressed-/ {n++} END {print n+0}' "$evidence_dir/summary.tsv")
positive_count=$(awk -F '\t' '$1 ~ /^ack-suppressed-/ && $9 > 1024 && $10 > 0 {n++} END {print n+0}' "$evidence_dir/summary.tsv")
rate10_slope=$(awk -F '\t' '$1=="ack-suppressed-10ms" {print $10}' "$evidence_dir/summary.tsv")
rate100_delta=$(awk -F '\t' '$1=="ack-suppressed-100ms" {print $9}' "$evidence_dir/summary.tsv")
probe_failures=$(awk -F '\t' 'NR>1 {n += $15} END {print n+0}' "$evidence_dir/summary.tsv")

status=INCONCLUSIVE
if awk -v s="$rate10_slope" -v c="$ack_slope" 'BEGIN { exit !(s > c + 5.0) }' \
  && [[ "$positive_count" -ge 3 ]] \
  && [[ "$probe_failures" -eq 0 ]]; then
  status=STRENGTHENING_PASS
fi

{
  printf 'KERNEL=3.1.5\n'
  printf 'PURPOSE=Realism strengthening only; preserve validated 7.5/R4 fallback\n'
  printf 'MATRIX_STATUS=%s\n' "$status"
  printf 'CLIENTS_PER_ACTIVE_CASE=%s\n' "$client_count"
  printf 'CASE_SECONDS=%s\n' "$case_seconds"
  printf 'RATES_MS=%s\n' "$rates_ms"
  printf 'IDLE_RSS_SLOPE_KB_S=%s\n' "$idle_slope"
  printf 'ACK_ENABLED_10MS_RSS_SLOPE_KB_S=%s\n' "$ack_slope"
  printf 'ACK_SUPPRESSED_10MS_RSS_SLOPE_KB_S=%s\n' "$rate10_slope"
  printf 'ACK_SUPPRESSED_100MS_DELTA_RSS_KB=%s\n' "$rate100_delta"
  printf 'SUPPRESSED_CASES=%s\n' "$suppressed_count"
  printf 'SUPPRESSED_POSITIVE_CASES=%s\n' "$positive_count"
  printf 'TOTAL_PROBE_FAILURES=%s\n' "$probe_failures"
  printf 'CVSS_CHANGE=NONE\n'
  printf 'REACH_CHANGE=NONE\n'
} >"$evidence_dir/matrix-verdict.txt"

{
  uname -a
  "$cert_openssl" version -a
  printf 'server_commit='; git -C "$server_dir" rev-parse HEAD
  printf 'attacker_commit='; git -C "$attacker_dir" rev-parse HEAD
  printf 'server_status_begin\n'; git -C "$server_dir" status --short; printf 'server_status_end\n'
  printf 'attacker_status_begin\n'; git -C "$attacker_dir" status --short; printf 'attacker_status_end\n'
} >"$evidence_dir/provenance.txt" 2>&1

(cd "$evidence_dir" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum >SHA256SUMS)
trap - EXIT INT TERM
