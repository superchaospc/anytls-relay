#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
source "$ROOT/tests/test_helpers.sh"
make_test_root
export ANYTLS_RELAY_LIB_ONLY=1 ANYTLS_RELAY_TESTING=1
export ACME_HOME="$TEST_ROOT/acme-home" ACME_INSTALL_DIR="$TEST_ROOT/acme-install"
export LIBEXEC_DIR="$TEST_ROOT/libexec" ACME_BIN="$BIN_DIR/acme.sh"
export SS_BIN="$BIN_DIR/ss"
export SING_BOX_BIN="$BIN_DIR/sing-box" SYSTEMCTL_BIN="$BIN_DIR/systemctl"
source "$ROOT/anytls_deploy.sh"

cat >"$SS_BIN" <<'SH'
#!/usr/bin/env bash
printf '%s' "${FAKE_SS_OUTPUT:-}"
SH
chmod +x "$SS_BIN"
cat >"$SING_BOX_BIN" <<'SH'
#!/usr/bin/env bash
exit "${FAKE_CERT_CHECK_RC:-0}"
SH
cat >"$SYSTEMCTL_BIN" <<'SH'
#!/usr/bin/env bash
exit 0
SH
chmod +x "$SING_BOX_BIN" "$SYSTEMCTL_BIN"
port_80_available
FAKE_SS_OUTPUT='LISTEN 0 128 *:80 *:*' assert_command_fails port_80_available

resolved_ips() { printf '%s\n' 203.0.113.10 2001:db8::10; }
public_ips() { printf '%s\n' 198.51.100.8 2001:db8::10; }
domain_points_here edge.example.com
public_ips() { printf '%s\n' 198.51.100.8; }
assert_command_fails domain_points_here edge.example.com

printf corrupt >"$TEST_ROOT/acme.tar.gz"
assert_command_fails install_acme_from_archive "$TEST_ROOT/acme.tar.gz" deadbeef

cat >"$ACME_BIN" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$TEST_ROOT/acme.log"
key=
cert=
while [ "$#" -gt 0 ]; do
  case "$1" in
    --key-file) key=$2; shift 2 ;;
    --fullchain-file) cert=$2; shift 2 ;;
    *) shift ;;
  esac
done
if [ -n "$key" ] && [ -n "$cert" ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj '/CN=edge.example.com' \
    -keyout "$key" -out "$cert" >/dev/null 2>&1
fi
SH
chmod +x "$ACME_BIN"
domain_points_here() { return 0; }
port_80_available() { return 0; }
open_http01_firewall() { return 0; }
close_http01_firewall() { return 0; }

issue_certificate edge.example.com admin@example.com
assert_file_mode "$TLS_DIR/private.key" 600 'TLS key mode'
assert_file_mode "$TLS_DIR/fullchain.pem" 600 'TLS cert mode'
log=$(cat "$TEST_ROOT/acme.log")
assert_contains "$log" '--issue --standalone --domain edge.example.com --keylength ec-256 --server letsencrypt' 'issue command'
assert_contains "$log" '--install-cert --domain edge.example.com --ecc' 'install command'

generate_acme_units
timer=$(cat "$SYSTEMD_DIR/anytls-relay-cert-renew.timer")
assert_contains "$timer" 'OnCalendar=daily' 'daily renewal'
assert_contains "$timer" 'RandomizedDelaySec=1h' 'renewal jitter'
assert_contains "$timer" 'Persistent=true' 'persistent renewal'

openssl req -x509 -newkey rsa:2048 -nodes -days 3 -subj '/CN=edge.example.com' \
  -keyout "$TLS_DIR/.private.key.new" -out "$TLS_DIR/.fullchain.pem.new" >/dev/null 2>&1
old_fingerprint=$(openssl x509 -in "$TLS_DIR/fullchain.pem" -noout -fingerprint)
"$LIBEXEC_DIR/anytls-relay-cert-reload"
new_fingerprint=$(openssl x509 -in "$TLS_DIR/fullchain.pem" -noout -fingerprint)
[ "$old_fingerprint" != "$new_fingerprint" ] || fail 'renewal helper did not atomically install new certificate'
[ ! -e "$TLS_DIR/.private.key.new" ] || fail 'renewal helper left temporary key'

stable_fingerprint=$new_fingerprint
openssl req -x509 -newkey rsa:2048 -nodes -days 4 -subj '/CN=edge.example.com' \
  -keyout "$TLS_DIR/.private.key.new" -out "$TLS_DIR/.fullchain.pem.new" >/dev/null 2>&1
printf '{}\n' >"$CONFIG_FILE"
FAKE_CERT_CHECK_RC=1 assert_command_fails "$LIBEXEC_DIR/anytls-relay-cert-reload"
after_failed_reload=$(openssl x509 -in "$TLS_DIR/fullchain.pem" -noout -fingerprint)
assert_eq "$stable_fingerprint" "$after_failed_reload" 'failed reload restored prior certificate'
