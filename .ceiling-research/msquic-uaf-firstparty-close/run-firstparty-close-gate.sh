#!/usr/bin/env bash
set -euo pipefail

msquic_dir=${1:?usage: run-firstparty-close-gate.sh MSQUIC_DIR EVIDENCE_DIR}
evidence_dir=${2:?}
openssl_root=${OPENSSL_ROOT_DIR:-/opt/openssl-3.5.10}
openssl_lib="$openssl_root/lib"
asan_binary="$msquic_dir/build-asan-tests/bin/Debug/msquictest"
release_binary="$msquic_dir/build-release-tests/bin/Release/msquictest"
test_filter='Basic.AutoAcceptLastConnectionFirstPartyClose'

mkdir -p "$evidence_dir/live-control" "$evidence_dir/clear-control" \
  "$evidence_dir/asan-attack" "$evidence_dir/release-observation"

for required in grep ldd sha256sum timeout; do
  command -v "$required" >/dev/null || {
    echo "missing required command: $required" >&2
    exit 1
  }
done

[[ -x "$asan_binary" ]] || { echo "missing ASan executable: $asan_binary" >&2; exit 1; }
[[ -x "$release_binary" ]] || { echo "missing release executable: $release_binary" >&2; exit 1; }
[[ -d "$openssl_root" ]] || { echo "missing OpenSSL root: $openssl_root" >&2; exit 1; }

{
  printf 'utc_started=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf 'msquic_dir=%s\n' "$msquic_dir"
  printf 'asan_binary=%s\n' "$asan_binary"
  printf 'release_binary=%s\n' "$release_binary"
  printf 'test_filter=%s\n' "$test_filter"
  uname -a
} > "$evidence_dir/environment.txt" 2>&1

LD_LIBRARY_PATH="$msquic_dir/build-asan-tests/bin/Debug:$openssl_lib" ldd "$asan_binary" \
  > "$evidence_dir/asan-msquictest-ldd.txt"
LD_LIBRARY_PATH="$msquic_dir/build-release-tests/bin/Release:$openssl_lib" ldd "$release_binary" \
  > "$evidence_dir/release-msquictest-ldd.txt"
sha256sum "$asan_binary" "$release_binary" > "$evidence_dir/msquictest.sha256"

run_asan_case() {
  local out_dir=$1
  shift
  set +e
  timeout 90 env \
    LD_LIBRARY_PATH="$msquic_dir/build-asan-tests/bin/Debug:$openssl_lib" \
    ASAN_OPTIONS='abort_on_error=1:halt_on_error=1:detect_leaks=0:symbolize=1' \
    UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1' \
    MSQUIC_RESEARCH_SCREENSHOT_DELAY_MS=1 \
    "$@" \
    "$asan_binary" \
      --gtest_filter="$test_filter" \
      --gtest_color=no \
    > "$out_dir/process.log" 2>&1
  local code=$?
  set -e
  printf '%s\n' "$code" > "$out_dir/exit-code.txt"
}

run_release_case() {
  local out_dir=$1
  set +e
  (
    ulimit -c 0
    timeout 90 env \
      LD_LIBRARY_PATH="$msquic_dir/build-release-tests/bin/Release:$openssl_lib" \
      MSQUIC_RESEARCH_SCREENSHOT_DELAY_MS=1 \
      "$release_binary" \
        --gtest_filter="$test_filter" \
        --gtest_color=no
  ) > "$out_dir/process.log" 2>&1
  local code=$?
  set -e
  printf '%s\n' "$code" > "$out_dir/exit-code.txt"
}

run_asan_case "$evidence_dir/live-control" \
  MSQUIC_RESEARCH_CLOSE_BEFORE_SHUTDOWN=1
run_asan_case "$evidence_dir/clear-control" \
  MSQUIC_RESEARCH_CLEAR_LAST_CONNECTION=1
run_asan_case "$evidence_dir/asan-attack"
run_release_case "$evidence_dir/release-observation"

live_exit=$(cat "$evidence_dir/live-control/exit-code.txt")
clear_exit=$(cat "$evidence_dir/clear-control/exit-code.txt")
asan_attack_exit=$(cat "$evidence_dir/asan-attack/exit-code.txt")
release_exit=$(cat "$evidence_dir/release-observation/exit-code.txt")

live_ok=false
clear_ok=false
asan_uaf=false
close_frame=false
free_frame=false
allocation_frame=false

if [[ "$live_exit" == 0 ]] \
   && grep -Fq '[CONTROL_LIVE_PASS]' "$evidence_dir/live-control/process.log" \
   && ! grep -Fq 'AddressSanitizer:' "$evidence_dir/live-control/process.log"; then
  live_ok=true
fi

if [[ "$clear_exit" == 0 ]] \
   && grep -Fq '[EXPLOIT]' "$evidence_dir/clear-control/process.log" \
   && ! grep -Fq '[IMPACT]' "$evidence_dir/clear-control/process.log" \
   && ! grep -Fq 'AddressSanitizer:' "$evidence_dir/clear-control/process.log"; then
  clear_ok=true
fi

if [[ "$asan_attack_exit" != 0 ]] \
   && grep -Fq 'AddressSanitizer: heap-use-after-free' "$evidence_dir/asan-attack/process.log"; then
  asan_uaf=true
fi
if grep -Fq 'MsQuicConnection::Close' "$evidence_dir/asan-attack/process.log"; then
  close_frame=true
fi
if grep -Fq 'MsQuicConnection::MsQuicCallback' "$evidence_dir/asan-attack/process.log"; then
  free_frame=true
fi
if grep -Fq 'MsQuicAutoAcceptListener::ListenerCallback' "$evidence_dir/asan-attack/process.log"; then
  allocation_frame=true
fi

result=FAIL
if [[ "$live_ok" == true \
   && "$clear_ok" == true \
   && "$asan_uaf" == true \
   && "$close_frame" == true \
   && "$free_frame" == true \
   && "$allocation_frame" == true ]]; then
  result=PASS
fi

{
  printf 'LIVE_CLOSE_CONTROL_EXIT=%s\n' "$live_exit"
  printf 'POINTER_CLEAR_CONTROL_EXIT=%s\n' "$clear_exit"
  printf 'ASAN_ATTACK_EXIT=%s\n' "$asan_attack_exit"
  printf 'RELEASE_CLOSE_OBSERVATION_EXIT=%s\n' "$release_exit"
  printf 'LIVE_CLOSE_CONTROL_OK=%s\n' "$live_ok"
  printf 'POINTER_CLEAR_CONTROL_OK=%s\n' "$clear_ok"
  printf 'ASAN_HEAP_USE_AFTER_FREE=%s\n' "$asan_uaf"
  printf 'FIRST_PARTY_CLOSE_FRAME=%s\n' "$close_frame"
  printf 'AUTO_DELETE_FREE_FRAME=%s\n' "$free_frame"
  printf 'AUTO_ACCEPT_ALLOCATION_FRAME=%s\n' "$allocation_frame"
  printf 'FIRST_PARTY_CLOSE_REALISM_GATE=%s\n' "$result"
  printf 'CLAIM_BOUNDARY=Peer shutdown creates the stale pointer. The demonstrated post-free operation is the same Close() cleanup used by first-party DataTest code; disconnect alone is not claimed to dereference LastConnection.\n'
  printf 'utc_completed=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
} | tee "$evidence_dir/firstparty-close-gate-result.txt"

(
  cd "$evidence_dir"
  find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS
)

[[ "$result" == PASS ]]
