#!/usr/bin/env bash
# owctl install smoke test — proves a running owctl (docker or bare metal)
# responds correctly end to end: health, auth enforcement, first-boot setup,
# login, and an authenticated read.
#
# Usage:
#   OWCTL_SMOKE_PW=<min-8-char-admin-secret> bash scripts/smoke_docker.sh [base-url]
#   (default base-url: https://localhost:8090 ; self-signed TLS is accepted)
#
# On a FRESH install the first-boot setup screen is driven automatically:
# the script sees needs_setup, seeds the admin account with the value of
# OWCTL_SMOKE_PW (server-enforced minimum length), then logs in. On an already-set-up install
# it just logs in as OWCTL_SMOKE_USER (default: admin) using OWCTL_SMOKE_PW.
set -u

BASE="${1:-https://localhost:8090}"
USER_NAME="${OWCTL_SMOKE_USER:-admin}"
PW="${OWCTL_SMOKE_PW:-}"
if [ -z "$PW" ]; then
    echo "set OWCTL_SMOKE_PW to the admin secret; on a first boot this" >&2
    echo "script seeds it via /api/auth/setup (server-enforced minimum length)" >&2
    exit 2
fi

CURL="curl -sk --max-time 10"
passed=0; failed=0
check() { # name cond...
    local name="$1"; shift
    if "$@"; then passed=$((passed+1)); echo "PASS $name"
    else failed=$((failed+1)); echo "FAIL $name"; fi
}
jget() { # stdin json, key -> value (stdlib python, no jq dependency)
    python3 -c 'import json,sys; d=json.loads(sys.stdin.read()); v=d.get(sys.argv[1]); print("" if v is None else v)' "$1"
}

# 1) health endpoint is public and returns 200
code=$($CURL -o /dev/null -w '%{http_code}' "$BASE/api/health")
check "GET /api/health public 200" test "$code" = "200"

# 2) a protected endpoint without auth must be 401 (auth is enforced)
code=$($CURL -o /dev/null -w '%{http_code}' "$BASE/api/devices")
check "GET /api/devices unauth 401" test "$code" = "401"

# 3) first-boot state
status_json=$($CURL "$BASE/api/auth/status")
needs_setup=$(printf '%s' "$status_json" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("needs_setup"))')

sv=""
if [ "$needs_setup" = "True" ]; then
    # fresh volume: seed the admin account (payload: {"password": X, "confirm": X})
    setup_json=$($CURL -X POST -H 'Content-Type: application/json' \
        -d "{\"password\":\"$PW\",\"confirm\":\"$PW\"}" "$BASE/api/auth/setup")
    sv=$(printf '%s' "$setup_json" | jget session)
    check "POST /api/auth/setup seeds admin, returns session" test -n "$sv"
else
    check "GET /api/auth/status reports needs_setup False" test "$needs_setup" = "False"
fi

# 4) login (also the fallback path when setup did not hand us a session)
if [ -z "$sv" ]; then
    login_json=$($CURL -X POST -H 'Content-Type: application/json' \
        -d "{\"username\":\"$USER_NAME\",\"password\":\"$PW\"}" "$BASE/api/auth/login")
    sv=$(printf '%s' "$login_json" | jget session)
fi
check "login returns a session bearer value" test -n "$sv"

# 5) authenticated read works
code=$($CURL -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $sv" "$BASE/api/devices")
check "GET /api/devices with bearer 200" test "$code" = "200"

echo
echo "=== smoke: $passed passed, $failed failed (base $BASE) ==="
[ "$failed" -eq 0 ]
