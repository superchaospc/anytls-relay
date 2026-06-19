#!/usr/bin/env bash
set -euo pipefail

fail() { echo "FAIL: $*" >&2; exit 1; }
assert_eq() { [ "$1" = "$2" ] || fail "$3: expected [$1], got [$2]"; }
assert_contains() { case "$1" in *"$2"*) ;; *) fail "$3: [$2] not found";; esac; }
assert_file_mode() { assert_eq "$2" "$(stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1")" "$3"; }
assert_command_fails() { if "$@"; then fail "command unexpectedly passed: $*"; fi; }

make_test_root() {
  TEST_ROOT=$(mktemp -d)
  export TEST_ROOT STATE_FILE="$TEST_ROOT/state.json" CONFIG_FILE="$TEST_ROOT/config.json"
  export BACKUP_DIR="$TEST_ROOT/backups" TLS_DIR="$TEST_ROOT/tls"
  export INFO_FILE="$TEST_ROOT/nodes.txt" SUB_FILE="$TEST_ROOT/subscription.txt"
  export SYSTEMD_DIR="$TEST_ROOT/systemd" BIN_DIR="$TEST_ROOT/bin"
  mkdir -p "$BACKUP_DIR" "$TLS_DIR" "$SYSTEMD_DIR" "$BIN_DIR"
}

cleanup_test_root() { [ -z "${TEST_ROOT:-}" ] || rm -rf "$TEST_ROOT"; }
trap 'rc=$?; cleanup_test_root; exit "$rc"' EXIT
