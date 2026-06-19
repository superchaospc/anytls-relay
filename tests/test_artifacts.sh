#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
source "$ROOT/tests/test_helpers.sh"
make_test_root
export ANYTLS_RELAY_LIB_ONLY=1 QRENCODE_BIN="$BIN_DIR/qrencode"
source "$ROOT/anytls_deploy.sh"

cat >"$STATE_FILE" <<'JSON'
{"schema_version":1,"domain":"edge.example.com","lines":[
 {"id":"a1b2c3d4e5f6","name":"VPS Direct","port":443,"password":"secret-direct","outbound":{"type":"direct"}},
 {"id":"b1c2d3e4f5a6","name":"Residential JP","port":8443,"password":"secret-socks","outbound":{"type":"socks5","server":"res.example.net","server_port":1080,"username":"user","password":"pass"}}
]}
JSON

cat >"$QRENCODE_BIN" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$TEST_ROOT/qr.log"
SH
chmod +x "$QRENCODE_BIN"

refresh_client_artifacts
assert_file_mode "$INFO_FILE" 600 'inventory mode'
assert_file_mode "$SUB_FILE" 600 'subscription mode'
inventory=$(cat "$INFO_FILE")
assert_contains "$inventory" 'VPS Direct' 'direct name'
assert_contains "$inventory" 'SOCKS5 res.example.net:1080' 'SOCKS summary'
decoded=$(python3 - "$SUB_FILE" <<'PY'
import base64, sys
print(base64.b64decode(open(sys.argv[1], 'rb').read()).decode(), end='')
PY
)
assert_eq 2 "$(printf '%s\n' "$decoded" | grep -c '^anytls://')" 'subscription URI count'

listed=$(list_lines)
assert_contains "$listed" 'secr…rect' 'redacted direct password'
case "$listed" in *secret-direct*) fail 'list leaked full password';; esac

shown=$(show_line_credentials a1b2c3d4e5f6)
assert_contains "$shown" 'anytls://secret-direct@edge.example.com:443/' 'revealed URI'
assert_contains "$(cat "$TEST_ROOT/qr.log")" '-t ANSIUTF8' 'QR invocation'
