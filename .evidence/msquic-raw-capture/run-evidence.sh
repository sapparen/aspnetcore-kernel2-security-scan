#!/usr/bin/env bash
set -euo pipefail

server_bin=${1:?server binary required}
client_bin=${2:?client binary required}
support_dir=${3:?support directory required}
evidence_dir=${4:?evidence directory required}

client_count=${CLIENT_COUNT:-32}
headroom_kb=${HEADROOM_KB:-98304}
control_seconds=${CONTROL_SECONDS:-24}
attack_client_timeout=${ATTACK_CLIENT_TIMEOUT:-240}
probe_attempts=${PROBE_ATTEMPTS:-60}

mkdir -p "$evidence_dir"
rm -f "$evidence_dir"/stage-{1,2,3}

server_pid=""
server_fifo=""
monitor_pid=""
xvfb_pid=""
terminal_pid=""
control_pids=""

cleanup() {
    set +e
    if [[ -n "$terminal_pid" ]]; then kill "$terminal_pid" 2>/dev/null; fi
    if [[ -n "$monitor_pid" ]]; then kill "$monitor_pid" 2>/dev/null; fi
    if [[ -n "$xvfb_pid" ]]; then kill "$xvfb_pid" 2>/dev/null; fi
    for pid in $control_pids; do kill "$pid" 2>/dev/null; done
    if [[ -n "$server_pid" ]]; then
        kill "$server_pid" 2>/dev/null
        wait "$server_pid" 2>/dev/null
    fi
    exec 3>&- 2>/dev/null || true
    [[ -n "$server_fifo" ]] && rm -f "$server_fifo"
}
trap cleanup EXIT INT TERM

openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$evidence_dir/server.key" \
    -out "$evidence_dir/server.crt" \
    -days 1 -subj '/CN=localhost' \
    -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' \
    >"$evidence_dir/openssl.log" 2>&1

run_probe() {
    local log_file=$1
    local rc_file=$2
    local connected_file=$3
    local rc connected

    set +e
    timeout 12s stdbuf -oL -eL \
        "$client_bin" -client -unsecure -target:localhost \
        >"$log_file" 2>&1
    rc=$?
    set -e

    if grep -Eq '\[conn\]\[[^]]+\] Connected' "$log_file"; then
        connected=1
    else
        connected=0
    fi
    printf '%s\n' "$rc" > "$rc_file"
    printf '%s\n' "$connected" > "$connected_file"
}

start_server() {
    local log_file=$1
    local limit_bytes=${2:-}

    server_fifo="$evidence_dir/server.stdin"
    rm -f "$server_fifo"
    mkfifo "$server_fifo"
    exec 3<>"$server_fifo"

    if [[ -n "$limit_bytes" ]]; then
        prlimit --as="$limit_bytes" -- \
            "$server_bin" -server \
            -cert_file:"$evidence_dir/server.crt" \
            -key_file:"$evidence_dir/server.key" \
            <&3 >"$log_file" 2>&1 &
    else
        "$server_bin" -server \
            -cert_file:"$evidence_dir/server.crt" \
            -key_file:"$evidence_dir/server.key" \
            <&3 >"$log_file" 2>&1 &
    fi
    server_pid=$!

    for _ in $(seq 1 30); do
        if kill -0 "$server_pid" 2>/dev/null; then
            sleep 1
            return 0
        fi
        sleep 1
    done
    cat "$log_file" >&2 || true
    return 1
}

stop_server() {
    local exit_file=$1
    local rc=0

    set +e
    printf '\n' >&3
    for _ in $(seq 1 10); do
        state=$(awk '{print $3}' "/proc/$server_pid/stat" 2>/dev/null || echo X)
        if [[ "$state" == X || "$state" == Z ]]; then
            break
        fi
        sleep 1
    done
    if kill -0 "$server_pid" 2>/dev/null; then
        kill "$server_pid" 2>/dev/null
    fi
    wait "$server_pid"
    rc=$?
    set -e

    printf '%s\n' "$rc" > "$exit_file"
    exec 3>&-
    rm -f "$server_fifo"
    server_pid=""
    server_fifo=""
}

read_status_value() {
    local key=$1
    local pid=$2
    awk -v key="$key" '$1 == key ":" {print $2}' "/proc/$pid/status" 2>/dev/null || true
}

# Calibrate against the exact clean server after one successful connection.
start_server "$evidence_dir/calibration-server.log"
run_probe \
    "$evidence_dir/calibration-probe.log" \
    "$evidence_dir/calibration-probe-exit.txt" \
    "$evidence_dir/calibration-probe-connected.txt"
[[ "$(cat "$evidence_dir/calibration-probe-connected.txt")" == 1 ]]
cp "/proc/$server_pid/status" "$evidence_dir/calibration-status.txt"
baseline_vmsize_kb=$(read_status_value VmSize "$server_pid")
[[ "$baseline_vmsize_kb" =~ ^[0-9]+$ ]]
limit_kb=$((baseline_vmsize_kb + headroom_kb))
limit_bytes=$((limit_kb * 1024))
{
    printf 'revision=%s\n' "52cd4a7521c767edb4f94407e45c4f8db59e017d"
    printf 'baseline_vmsize_kb=%s\n' "$baseline_vmsize_kb"
    printf 'headroom_kb=%s\n' "$headroom_kb"
    printf 'rlimit_as_kb=%s\n' "$limit_kb"
    printf 'clients=%s\n' "$client_count"
} > "$evidence_dir/limit-info.txt"
stop_server "$evidence_dir/calibration-server-exit.txt"

# Matched control: same limit, same connection count and 1 ms PING cadence,
# but normal ACK behavior. New connections must remain possible.
start_server "$evidence_dir/control-server.log" "$limit_bytes"
run_probe \
    "$evidence_dir/control-start-probe.log" \
    "$evidence_dir/control-start-probe-exit.txt" \
    "$evidence_dir/control-start-probe-connected.txt"
[[ "$(cat "$evidence_dir/control-start-probe-connected.txt")" == 1 ]]

control_pids=""
for i in $(seq 1 "$client_count"); do
    timeout "$((control_seconds + 30))s" \
        "$client_bin" -client -unsecure -target:localhost -keep_alive_ms:1 \
        >"$evidence_dir/control-client-$i.log" 2>&1 &
    control_pids="$control_pids $!"
done

printf 'elapsed_s\trss_kb\tvmdata_kb\tvmsize_kb\tprocess_state\n' \
    > "$evidence_dir/control-memory.tsv"
control_start=$(date +%s)
for _ in $(seq 0 "$control_seconds"); do
    now=$(date +%s)
    state=$(awk '{print $3}' "/proc/$server_pid/stat" 2>/dev/null || echo X)
    rss=$(read_status_value VmRSS "$server_pid")
    vmdata=$(read_status_value VmData "$server_pid")
    vmsize=$(read_status_value VmSize "$server_pid")
    printf '%s\t%s\t%s\t%s\t%s\n' \
        "$((now-control_start))" "${rss:-0}" "${vmdata:-0}" "${vmsize:-0}" "$state" \
        >> "$evidence_dir/control-memory.tsv"
    [[ "$state" != X && "$state" != Z ]]
    sleep 1
done

run_probe \
    "$evidence_dir/control-final-probe.log" \
    "$evidence_dir/control-final-probe-exit.txt" \
    "$evidence_dir/control-final-probe-connected.txt"
[[ "$(cat "$evidence_dir/control-final-probe-connected.txt")" == 1 ]]

for pid in $control_pids; do kill "$pid" 2>/dev/null || true; done
for pid in $control_pids; do wait "$pid" 2>/dev/null || true; done
control_pids=""
stop_server "$evidence_dir/control-server-exit.txt"

# Vulnerable replay under the identical address-space ceiling.
start_server "$evidence_dir/server.log" "$limit_bytes"

(
    printf 'elapsed_s\trss_kb\tvmdata_kb\tvmsize_kb\tprocess_state\n' \
        > "$evidence_dir/memory.tsv"
    start=$(date +%s)
    while true; do
        now=$(date +%s)
        state=$(awk '{print $3}' "/proc/$server_pid/stat" 2>/dev/null || echo X)
        rss=$(read_status_value VmRSS "$server_pid")
        vmdata=$(read_status_value VmData "$server_pid")
        vmsize=$(read_status_value VmSize "$server_pid")
        printf '%s\t%s\t%s\t%s\t%s\n' \
            "$((now-start))" "${rss:-0}" "${vmdata:-0}" "${vmsize:-0}" "$state" \
            >> "$evidence_dir/memory.tsv"
        if [[ "$state" == X || "$state" == Z ]]; then
            break
        fi
        sleep 1
    done
) &
monitor_pid=$!

export DISPLAY=:99
Xvfb :99 -screen 0 1440x900x24 >"$evidence_dir/xvfb.log" 2>&1 &
xvfb_pid=$!
sleep 2

CLIENT_COUNT="$client_count" \
CLIENT_TIMEOUT="$attack_client_timeout" \
PROBE_ATTEMPTS="$probe_attempts" \
xterm -display :99 -geometry 170x45+0+0 \
    -fa 'DejaVu Sans Mono' -fs 13 -bg black -fg white -title 'bash' \
    -e bash "$support_dir/attacker-terminal.sh" \
        "$server_bin" "$client_bin" "$evidence_dir" &
terminal_pid=$!

for stage in 1 2 3; do
    for _ in $(seq 1 360); do
        [[ -f "$evidence_dir/stage-$stage" ]] && break
        sleep 1
    done
    [[ -f "$evidence_dir/stage-$stage" ]]
    case "$stage" in
        1) name=start ;;
        2) name=exploit ;;
        3) name=result ;;
    esac
    import -display :99 -window root "$evidence_dir/0${stage}-${name}.png"
done

set +e
wait "$terminal_pid"
terminal_rc=$?
set -e
printf '%s\n' "$terminal_rc" > "$evidence_dir/attacker-terminal-exit.txt"
terminal_pid=""

kill "$monitor_pid" 2>/dev/null || true
wait "$monitor_pid" 2>/dev/null || true
monitor_pid=""

cp "/proc/$server_pid/status" "$evidence_dir/final-server-status.txt" 2>/dev/null || true
state=$(awk '{print $3}' "/proc/$server_pid/stat" 2>/dev/null || echo X)
printf '%s\n' "$state" > "$evidence_dir/final-server-state.txt"
stop_server "$evidence_dir/server-exit.txt"

kill "$xvfb_pid" 2>/dev/null || true
wait "$xvfb_pid" 2>/dev/null || true
xvfb_pid=""

[[ "$(cat "$evidence_dir/baseline-probe-connected.txt")" == 1 ]]
[[ "$(cat "$evidence_dir/final-probe-connected.txt")" == 0 ]]
[[ "$terminal_rc" -eq 0 ]]

cp "$support_dir/client.patch" "$evidence_dir/attacker.patch"
cp "$support_dir/attacker-terminal.sh" "$evidence_dir/attacker-terminal.sh"
cp "$support_dir/run-evidence.sh" "$evidence_dir/run-evidence.sh"
{
    uname -a
    printf 'server_binary_sha256='
    sha256sum "$server_bin" | awk '{print $1}'
    printf 'client_binary_sha256='
    sha256sum "$client_bin" | awk '{print $1}'
    printf 'prlimit_version='
    prlimit --version | head -n1
} > "$evidence_dir/environment.txt"

(
    cd "$evidence_dir"
    find . -maxdepth 1 -type f ! -name SHA256SUMS -printf '%P\0' \
        | sort -z \
        | xargs -0 sha256sum
) > "$evidence_dir/SHA256SUMS"
cat "$evidence_dir/limit-info.txt"
tail -n 20 "$evidence_dir/control-memory.tsv"
tail -n 30 "$evidence_dir/memory.tsv"
cat "$evidence_dir/final-probe-connected.txt"

trap - EXIT INT TERM
cleanup
