#!/usr/bin/env bash
set -u

probe_bin=$1
client_bin=$2
evidence_dir=$3
client_count=${CLIENT_COUNT:-32}
client_timeout=${CLIENT_TIMEOUT:-210}
probe_attempts=${PROBE_ATTEMPTS:-90}
mkdir -p "$evidence_dir"

export PS4='+ '

clear
set +e
set -x
timeout 12s stdbuf -oL -eL \
  "$probe_bin" -client -unsecure -target:localhost \
  2>&1 | tee "$evidence_dir/baseline-probe.log"
baseline_rc=${PIPESTATUS[0]}
set +x
set -e
if grep -Eq '\[conn\]\[[^]]+\] Connected' "$evidence_dir/baseline-probe.log"; then
  baseline_connected=1
else
  baseline_connected=0
fi
printf '%s\n' "$baseline_rc" > "$evidence_dir/baseline-probe-exit.txt"
printf '%s\n' "$baseline_connected" > "$evidence_dir/baseline-probe-connected.txt"
[[ "$baseline_connected" -eq 1 ]] || exit 10

touch "$evidence_dir/stage-1"
sleep 8

clear
client_pids=""
set -x
for i in $(seq 1 "$client_count"); do
  MSQUIC_RESEARCH_SUPPRESS_ACKS=1 \
    timeout "${client_timeout}s" \
    "$client_bin" -client -unsecure -target:localhost -keep_alive_ms:1 \
    >"$evidence_dir/client-$i.log" 2>&1 &
  client_pids="$client_pids $!"
done
sleep 6
jobs -l
tail -n 18 "$evidence_dir/client-1.log"
set +x

touch "$evidence_dir/stage-2"
sleep 8

clear
final_connected=1
final_rc=0
for attempt in $(seq 1 "$probe_attempts"); do
  set +e
  set -x
  timeout 8s stdbuf -oL -eL \
    "$probe_bin" -client -unsecure -target:localhost \
    2>&1 | tee "$evidence_dir/probe-$attempt.log"
  final_rc=${PIPESTATUS[0]}
  set +x
  set -e

  if grep -Eq '\[conn\]\[[^]]+\] Connected' "$evidence_dir/probe-$attempt.log"; then
    sleep 2
  else
    final_connected=0
    break
  fi
done

printf '%s\n' "$final_rc" > "$evidence_dir/final-probe-exit.txt"
printf '%s\n' "$final_connected" > "$evidence_dir/final-probe-connected.txt"
touch "$evidence_dir/stage-3"
sleep 12

for pid in $client_pids; do
  kill "$pid" 2>/dev/null || true
done
wait 2>/dev/null || true

[[ "$final_connected" -eq 0 ]]
