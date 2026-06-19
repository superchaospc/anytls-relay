#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
source "$ROOT/tests/test_helpers.sh"

export ANYTLS_RELAY_LIB_ONLY=1
[ -f "$ROOT/anytls_deploy.sh" ] || fail "missing anytls_deploy.sh"
source "$ROOT/anytls_deploy.sh"

assert_eq "1.0.0" "$VERSION" "version"
assert_eq "/etc/anytls-relay/state.json" "$STATE_FILE" "state path"
assert_eq "anytls-relay-managed" "$FW_COMMENT" "firewall marker"
assert_command_fails preflight_check </dev/null
