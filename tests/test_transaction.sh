#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
source "$ROOT/tests/test_helpers.sh"
make_test_root

cat >"$BIN_DIR/sing-box" <<'SH'
#!/usr/bin/env bash
if [ "${FAKE_CHECK_RC:-0}" -ne 0 ]; then exit "$FAKE_CHECK_RC"; fi
exit 0
SH
cat >"$BIN_DIR/systemctl" <<'SH'
#!/usr/bin/env bash
case "$1" in
  restart) exit "${FAKE_SYSTEMCTL_RESTART_RC:-0}" ;;
  is-active) exit "${FAKE_SYSTEMCTL_ACTIVE_RC:-0}" ;;
esac
exit 0
SH
chmod +x "$BIN_DIR/sing-box" "$BIN_DIR/systemctl"

export ANYTLS_RELAY_LIB_ONLY=1
export SING_BOX_BIN="$BIN_DIR/sing-box" SYSTEMCTL_BIN="$BIN_DIR/systemctl"
export ANYTLS_SKIP_LISTEN_CHECK=1
source "$ROOT/anytls_deploy.sh"

write_state() {
  local path=$1 name=$2 password=$3
  cat >"$path" <<JSON
{"schema_version":1,"domain":"edge.example.com","lines":[{"id":"a1b2c3d4e5f6","name":"$name","port":443,"password":"$password","outbound":{"type":"direct"}}]}
JSON
}

write_state "$STATE_FILE" old old-secret
render_config "$STATE_FILE" "$CONFIG_FILE"
chmod 600 "$STATE_FILE" "$CONFIG_FILE"
old_state=$(shasum -a 256 "$STATE_FILE" | awk '{print $1}')
old_config=$(shasum -a 256 "$CONFIG_FILE" | awk '{print $1}')

write_state "$TEST_ROOT/candidate.json" bad bad-secret
FAKE_CHECK_RC=1 assert_command_fails install_candidate_state "$TEST_ROOT/candidate.json"
assert_eq "$old_state" "$(shasum -a 256 "$STATE_FILE" | awk '{print $1}')" 'invalid state preserved'
assert_eq "$old_config" "$(shasum -a 256 "$CONFIG_FILE" | awk '{print $1}')" 'invalid config preserved'

write_state "$TEST_ROOT/candidate.json" new new-secret
install_candidate_state "$TEST_ROOT/candidate.json"
assert_contains "$(cat "$STATE_FILE")" '"name":"new"' 'candidate installed'
assert_file_mode "$STATE_FILE" 600 'state mode'
assert_file_mode "$CONFIG_FILE" 600 'config mode'

write_state "$TEST_ROOT/failing.json" failing failing-secret
before_state=$(shasum -a 256 "$STATE_FILE" | awk '{print $1}')
before_config=$(shasum -a 256 "$CONFIG_FILE" | awk '{print $1}')
FAKE_SYSTEMCTL_RESTART_RC=1 assert_command_fails install_candidate_state "$TEST_ROOT/failing.json"
assert_eq "$before_state" "$(shasum -a 256 "$STATE_FILE" | awk '{print $1}')" 'state rolled back'
assert_eq "$before_config" "$(shasum -a 256 "$CONFIG_FILE" | awk '{print $1}')" 'config rolled back'

for n in 1 2 3 4 5 6 7; do
  write_state "$TEST_ROOT/candidate.json" "name-$n" "secret-$n"
  install_candidate_state "$TEST_ROOT/candidate.json"
done
[ "$(find "$BACKUP_DIR" -mindepth 1 -maxdepth 1 -type d | wc -l | tr -d ' ')" -le 5 ] || fail 'backup pruning failed'
