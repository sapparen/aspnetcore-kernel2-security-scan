#!/usr/bin/env bash
set -u

probe_bin=$1
client_bin=$2
evidence_dir=$3
mkdir -p "$evidence_dir"

export PS4='+ '

clear
set -x
timeout 8s "$probe_bin" -client -unsecure -target:localhost
baseline_rc=$?
set +x
printf 'exit=%s\n' "$baseline_rc"
touch "$evidence_dir/stage-1"
sleep 8

clear
client_pids=""
set -x
for i in $(seq 1 20); do
  MSQUIC_RESEARCH_SUPPRESS_ACKS=1 \
    timeout 75s "$client_bin" -client -unsecure -target:localhost -keep_alive_ms:1 \
    >"$evidence_dir/client-$i.log" 2>&1 &
  client_pids="$client_pids $!"
done
sleep 5
jobs -l
tail -n 16 "$evidence_dir/client-1.log"
set +x
touch "$evidence_dir/stage-2"
sleep 8

clear
final_rc=0
for attempt in $(seq 1 24); do
  set -x
  timeout 5s "$probe_bin" -client -unsecure -target:localhost \
    >"$evidence_dir/probe-$attempt.log" 2>&1
  final_rc=$?
  set +x
  cat "$evidence_dir/probe-$attempt.log"
  printf 'exit=%s\n' "$final_rc"
  if [[ "$final_rc" -ne 0 ]]; then
    break
  fi
  sleep 2
done

printf '%s\n' "$final_rc" > "$evidence_dir/final-probe-exit.txt"
touch "$evidence_dir/stage-3"
sleep 12

for pid in $client_pids; do
  kill "$pid" 2>/dev/null || true
done
wait 2>/dev/null || true
