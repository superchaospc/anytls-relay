#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
source "$ROOT/tests/test_helpers.sh"
make_test_root
export ANYTLS_RELAY_LIB_ONLY=1 ANYTLS_SKIP_LISTEN_CHECK=1
export SYSTEMCTL_BIN="$BIN_DIR/systemctl" JOURNALCTL_BIN="$BIN_DIR/journalctl"
export SING_BOX_BIN="$BIN_DIR/sing-box" ACME_INSTALL_DIR="$TEST_ROOT/acme-install"
export ACME_HOME="$TEST_ROOT/acme-home" LIBEXEC_DIR="$TEST_ROOT/libexec"
source "$ROOT/anytls_deploy.sh"

cat >"$SYSTEMCTL_BIN" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$TEST_ROOT/systemctl.log"
if [ "$1" = show ]; then echo 'Fri 2026-06-19 10:00:00 CST'; fi
exit 0
SH
cat >"$JOURNALCTL_BIN" <<'SH'
#!/usr/bin/env bash
cat <<'EOF'
accepted tcp:errortracking.example:443
[error] dial failed: connection refused
EOF
SH
cat >"$SING_BOX_BIN" <<'SH'
#!/usr/bin/env bash
if [ "$1" = version ]; then echo 'sing-box version 1.13.13'; fi
exit 0
SH
chmod +x "$SYSTEMCTL_BIN" "$JOURNALCTL_BIN" "$SING_BOX_BIN"

cat >"$STATE_FILE" <<'JSON'
{"schema_version":1,"domain":"edge.example.com","lines":[{"id":"a1b2c3d4e5f6","name":"Initial","port":443,"password":"super-secret-value","outbound":{"type":"direct"}}]}
JSON
render_config "$STATE_FILE" "$CONFIG_FILE"
chmod 600 "$STATE_FILE" "$CONFIG_FILE"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj '/CN=edge.example.com' \
  -keyout "$TLS_DIR/private.key" -out "$TLS_DIR/fullchain.pem" >/dev/null 2>&1

filtered=$(printf '%s\n' 'accepted tcp:errortracking.example:443' '[error] dial failed: connection refused' | filter_recent_errors)
assert_contains "$filtered" '[error] dial failed' 'real error retained'
case "$filtered" in *errortracking*) fail 'successful access line misclassified';; esac
assert_eq 'Fri 2026-06-19 10:00:00 CST' "$(service_journal_since)" 'journal window'

domain_points_here() { return 0; }
firewall_port_is_open() { return 0; }
status=$(run_diagnostics || true)
assert_contains "$status" 'sing-box version 1.13.13' 'binary diagnostic'
assert_contains "$status" '证书' 'certificate diagnostic'
case "$status" in *super-secret-value*) fail 'diagnostics leaked password';; esac

apply_firewall_port() { :; }
revoke_firewall_port() { echo "revoke:$1" >>"$TEST_ROOT/revoke.log"; }
mkdir -p "$ACME_INSTALL_DIR" "$ACME_HOME" "$LIBEXEC_DIR"
touch "$INFO_FILE" "$SUB_FILE" "$LIBEXEC_DIR/anytls-relay-cert-reload"
touch "$TEST_ROOT/unrelated"
ANYTLS_UNINSTALL_CONFIRM=UNINSTALL uninstall_relay
[ ! -e "$STATE_FILE" ] || fail 'state remained after uninstall'
[ ! -e "$CONFIG_FILE" ] || fail 'config remained after uninstall'
[ -e "$TEST_ROOT/unrelated" ] || fail 'uninstall removed unrelated file'
assert_contains "$(cat "$TEST_ROOT/revoke.log")" 'revoke:443' 'managed port revoked'
