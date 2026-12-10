#!/usr/bin/env bash
set -euo pipefail

UPSTREAM_REV="64c702ff2738026440eb6a8ad3360f5a374e000e"
ROOT="${GITHUB_WORKSPACE:-$PWD}/.research-work/oauth-simplel7proxy"
EVIDENCE="${GITHUB_WORKSPACE:-$PWD}/.research-output/oauth-simplel7proxy"
MOCK_SCRIPT="${GITHUB_WORKSPACE:-$PWD}/.research/severity-uplift/oauth-simplel7proxy/mock_oauth.py"

rm -rf "$ROOT" "$EVIDENCE"
mkdir -p "$ROOT" "$EVIDENCE"
exec > >(tee "$EVIDENCE/workflow.log") 2>&1

app_pid=''
provider_pid=''
cleanup() {
  if [[ -n "${app_pid:-}" ]]; then kill "$app_pid" 2>/dev/null || true; wait "$app_pid" 2>/dev/null || true; fi
  if [[ -n "${provider_pid:-}" ]]; then kill "$provider_pid" 2>/dev/null || true; wait "$provider_pid" 2>/dev/null || true; fi
}
trap cleanup EXIT INT TERM

cd "$ROOT"
git clone --filter=blob:none --no-checkout https://github.com/microsoft/SimpleL7Proxy.git vulnerable
git -C vulnerable fetch --depth=1 origin "$UPSTREAM_REV"
git -C vulnerable checkout --detach "$UPSTREAM_REV"
git -C vulnerable submodule update --init --recursive --depth=1
cp -a vulnerable control

patch_local_transport() {
  local tree=$1
  python3 - "$tree/src/CompanionApp/Program.cs" <<'PY'
from pathlib import Path
import sys
path = Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
replacements = {
    'options.Cookie.SecurePolicy = CookieSecurePolicy.Always;': 'options.Cookie.SecurePolicy = CookieSecurePolicy.None; // local research transport only',
    'options.AuthorizationEndpoint = "https://github.com/login/oauth/authorize";': 'options.AuthorizationEndpoint = "http://127.0.0.1:5200/authorize"; // local research provider',
    'options.TokenEndpoint = "https://github.com/login/oauth/access_token";': 'options.TokenEndpoint = "http://127.0.0.1:5200/token"; // local research provider',
    'options.UserInformationEndpoint = "https://api.github.com/user";': 'options.UserInformationEndpoint = "http://127.0.0.1:5200/user"; // local research provider',
    'new HttpRequestMessage(HttpMethod.Get, "https://api.github.com/user/orgs?per_page=100")': 'new HttpRequestMessage(HttpMethod.Get, "http://127.0.0.1:5200/user/orgs?per_page=100")',
    'new HttpRequestMessage(HttpMethod.Get, "https://api.github.com/user/teams?per_page=100")': 'new HttpRequestMessage(HttpMethod.Get, "http://127.0.0.1:5200/user/teams?per_page=100")',
}
for old, new in replacements.items():
    if old not in text:
        raise SystemExit(f"expected source text missing: {old}")
    text = text.replace(old, new)
needle = '''                        options.SaveTokens = false;\n                        var scopes ='''
replacement = '''                        options.SaveTokens = false;\n                        options.CorrelationCookie.SecurePolicy = CookieSecurePolicy.None; // local research transport only\n                        var scopes ='''
if needle not in text:
    raise SystemExit("GitHub OAuth insertion point missing")
text = text.replace(needle, replacement, 1)
path.write_text(text, encoding="utf-8")
PY
}

patch_local_transport vulnerable
patch_local_transport control

python3 - "$ROOT/control/src/CompanionApp/Program.cs" <<'PY'
from pathlib import Path
import sys
path = Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
old = '''                                context.Fail("The GitHub account is not authorized for Companion App.");\n                                return;'''
new = '''                                throw new AuthenticationFailureException("The GitHub account is not authorized for Companion App.");'''
if old not in text:
    raise SystemExit("rejection branch not found")
text = text.replace(old, new, 1)
path.write_text(text, encoding="utf-8")
PY

for tree in vulnerable control; do
  git -C "$tree" diff -- src/CompanionApp/Program.cs > "$EVIDENCE/${tree}-test-only.diff"
  dotnet restore "$tree/src/CompanionApp/CompanionApp.csproj"
  dotnet build "$tree/src/CompanionApp/CompanionApp.csproj" -c Release --no-restore --nologo
  test -f "$tree/src/CompanionApp/bin/Release/net10.0/CompanionApp.dll"
done

git -C vulnerable show "$UPSTREAM_REV:src/CompanionApp/Program.cs" > "$EVIDENCE/upstream-Program.cs"
git -C vulnerable show "$UPSTREAM_REV:src/CompanionApp/Components/Pages/AdminConfigurationPage.razor" > "$EVIDENCE/upstream-AdminConfigurationPage.razor"
git -C vulnerable show "$UPSTREAM_REV:src/CompanionApp/Components/Shared/Infrastructure/ContainerAppManagementService.cs" > "$EVIDENCE/upstream-ContainerAppManagementService.cs"
{
  echo '=== OAuth rejection boundary ==='
  grep -n -A8 -B8 'context.Fail("The GitHub account is not authorized' "$EVIDENCE/upstream-Program.cs"
  echo '=== Downstream global authorization policy ==='
  grep -n -A14 -B4 'AddPolicy("CompanionApp"' "$EVIDENCE/upstream-Program.cs"
  grep -n -A8 -B4 'components.RequireAuthorization("CompanionApp")' "$EVIDENCE/upstream-Program.cs"
  echo '=== Administrative write surface ==='
  grep -n -A30 -B8 'private async Task UpdateSettingsAsync' "$EVIDENCE/upstream-AdminConfigurationPage.razor"
  grep -n -E 'WritePendingProfileBlobAsync|AppConfiguration.UpdateAsync|Backend Routing|Identity & Access|Header Policy|Proxy Runtime' "$EVIDENCE/upstream-AdminConfigurationPage.razor" | head -80
  echo '=== Container management surface ==='
  grep -n -E 'RestartRevisionAsync|ReadConsoleLogsAsync|ListAppsAsync|GetAppAsync' "$EVIDENCE/upstream-ContainerAppManagementService.cs"
} > "$EVIDENCE/source-reachability-chain.txt"

start_provider() {
  local mode=$1
  local log=$2
  MOCK_MODE="$mode" MOCK_LOG="$log" MOCK_PORT=5200 python3 "$MOCK_SCRIPT" &
  provider_pid=$!
  for _ in $(seq 1 40); do
    if curl -fsS http://127.0.0.1:5200/user >/dev/null 2>&1; then return 0; fi
    sleep 0.25
  done
  return 1
}

stop_provider() {
  if [[ -n "${provider_pid:-}" ]]; then kill "$provider_pid" 2>/dev/null || true; wait "$provider_pid" 2>/dev/null || true; provider_pid=''; fi
}

start_app() {
  local tree=$1
  local port=$2
  local log=$3
  env \
    ASPNETCORE_ENVIRONMENT=Development \
    ASPNETCORE_URLS="http://127.0.0.1:${port}" \
    CompanionApp__Authentication__Enabled=true \
    CompanionApp__Authentication__Provider=GitHub \
    CompanionApp__Authentication__GitHub__ClientId=research-client \
    CompanionApp__Authentication__GitHub__ClientSecret=research-secret \
    CompanionApp__Authentication__GitHub__AllowedOrganizations__0=allowed-org \
    dotnet "$ROOT/$tree/src/CompanionApp/bin/Release/net10.0/CompanionApp.dll" --uionly \
    >"$log" 2>&1 &
  app_pid=$!
  for _ in $(seq 1 120); do
    if curl -sS -o /dev/null "http://127.0.0.1:${port}/login"; then return 0; fi
    if ! kill -0 "$app_pid" 2>/dev/null; then cat "$log"; return 1; fi
    sleep 0.5
  done
  cat "$log"
  return 1
}

stop_app() {
  if [[ -n "${app_pid:-}" ]]; then kill "$app_pid" 2>/dev/null || true; wait "$app_pid" 2>/dev/null || true; app_pid=''; fi
}

run_flow() {
  local label=$1
  local tree=$2
  local port=$3
  local mode=$4
  local dir="$EVIDENCE/$label"
  mkdir -p "$dir"
  start_provider "$mode" "$dir/mock-provider.log"
  start_app "$tree" "$port" "$dir/app.log"
  set +e
  curl -sS -L --max-redirs 15 \
    -c "$dir/cookies.txt" -b "$dir/cookies.txt" \
    -D "$dir/redirect-headers.txt" \
    -w '%{url_effective}\n%{http_code}\n' \
    "http://127.0.0.1:${port}/login?returnUrl=%2Fadmin%2Fconfiguration" \
    -o "$dir/final-page.html" > "$dir/final-url-status.txt"
  curl_rc=$?
  set -e
  if [[ -f "$dir/cookies.txt" ]]; then cp "$dir/cookies.txt" "$dir/cookies-preserved.txt"; fi
  set +e
  curl -sS -b "$dir/cookies.txt" -D "$dir/admin-recheck-headers.txt" \
    "http://127.0.0.1:${port}/admin/configuration" -o "$dir/admin-recheck.html"
  recheck_rc=$?
  set -e
  admin_visible=0
  cookie_issued=0
  if grep -q 'Proxy Configuration' "$dir/final-page.html" 2>/dev/null && grep -q 'Proxy Configuration' "$dir/admin-recheck.html" 2>/dev/null; then admin_visible=1; fi
  if grep -q 'CompanionAppCookie' "$dir/cookies.txt" 2>/dev/null; then cookie_issued=1; fi
  printf 'curl_rc=%s\nrecheck_rc=%s\nadmin_visible=%s\ncookie_issued=%s\nmode=%s\ntree=%s\n' \
    "$curl_rc" "$recheck_rc" "$admin_visible" "$cookie_issued" "$mode" "$tree" > "$dir/result.txt"
  stop_app
  stop_provider
}

run_flow rejected-vulnerable vulnerable 5100 attacker
run_flow approved-vulnerable vulnerable 5101 approved
run_flow rejected-exception-control control 5102 attacker

rejected_admin=$(awk -F= '$1=="admin_visible"{print $2}' "$EVIDENCE/rejected-vulnerable/result.txt")
rejected_cookie=$(awk -F= '$1=="cookie_issued"{print $2}' "$EVIDENCE/rejected-vulnerable/result.txt")
approved_admin=$(awk -F= '$1=="admin_visible"{print $2}' "$EVIDENCE/approved-vulnerable/result.txt")
control_admin=$(awk -F= '$1=="admin_visible"{print $2}' "$EVIDENCE/rejected-exception-control/result.txt")
control_cookie=$(awk -F= '$1=="cookie_issued"{print $2}' "$EVIDENCE/rejected-exception-control/result.txt")

if [[ "$rejected_admin" == 1 && "$rejected_cookie" == 1 && "$approved_admin" == 1 && "$control_admin" == 0 && "$control_cookie" == 0 ]]; then
  runtime_verdict='FIRST_PARTY_REACHABILITY_PASS'
else
  runtime_verdict='FIRST_PARTY_REACHABILITY_NOT_CLOSED'
fi

cat > "$EVIDENCE/VERDICT.txt" <<EOF
verdict=$runtime_verdict
upstream_repository=microsoft/SimpleL7Proxy
upstream_commit=$UPSTREAM_REV
rejected_external_account_reached_actual_admin_page=$rejected_admin
rejected_external_account_received_application_cookie=$rejected_cookie
approved_account_reached_admin_page=$approved_admin
exception_control_reached_admin_page=$control_admin
exception_control_received_cookie=$control_cookie
source_confirmed_admin_write_surface=Azure App Configuration and profile blob update methods are reachable behind the same global policy
source_confirmed_management_surface=Container App listing, log read, and revision restart methods exist in the protected application
cvss_9_1_status=CANDIDATE_NOT_CLOSED
remaining_gate=Execute and verify broad confidential reads and high-impact writes against an isolated authorized backing resource without test-only service substitution
EOF

sha256sum $(find "$EVIDENCE" -type f -print | sort) > "$EVIDENCE/SHA256SUMS" 2>/dev/null || true
cat "$EVIDENCE/VERDICT.txt"
