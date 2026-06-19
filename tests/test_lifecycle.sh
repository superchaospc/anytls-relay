#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
source "$ROOT/tests/test_helpers.sh"
make_test_root
export ANYTLS_RELAY_LIB_ONLY=1 ANYTLS_SKIP_LISTEN_CHECK=1

cat >"$BIN_DIR/sing-box" <<'SH'
#!/usr/bin/env bash
exit 0
SH
cat >"$BIN_DIR/systemctl" <<'SH'
#!/usr/bin/env bash
exit 0
SH
chmod +x "$BIN_DIR/sing-box" "$BIN_DIR/systemctl"
export SING_BOX_BIN="$BIN_DIR/sing-box" SYSTEMCTL_BIN="$BIN_DIR/systemctl"
source "$ROOT/anytls_deploy.sh"

cat >"$STATE_FILE" <<'JSON'
{"schema_version":1,"domain":"edge.example.com","lines":[{"id":"a1b2c3d4e5f6","name":"Initial","port":443,"password":"initial-secret","outbound":{"type":"direct"}}]}
JSON
render_config "$STATE_FILE" "$CONFIG_FILE"
chmod 600 "$STATE_FILE" "$CONFIG_FILE"

apply_firewall_port() { echo "add:$1" >>"$TEST_ROOT/fw.log"; }
revoke_firewall_port() { echo "del:$1" >>"$TEST_ROOT/fw.log"; }

add_direct_line 'Direct Two' 8443 'second-secret'
python3 - "$STATE_FILE" <<'PY'
import json, re, sys
s=json.load(open(sys.argv[1]))
assert len(s['lines']) == 2
line=s['lines'][1]
assert re.fullmatch(r'[a-f0-9]{12}', line['id'])
assert line['name'] == 'Direct Two' and line['port'] == 8443
assert line['outbound'] == {'type':'direct'}
PY

add_socks_line 'Residential' 9443 'socks-secret' 'socks5://user:p%40ss@res.example.net:1080'
python3 - "$STATE_FILE" <<'PY'
import json, sys
s=json.load(open(sys.argv[1]))
o=s['lines'][2]['outbound']
assert o == {'type':'socks5','server':'res.example.net','server_port':1080,'username':'user','password':'p@ss'}
PY

second_id=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["lines"][1]["id"])' "$STATE_FILE")
edit_line_name "$second_id" 'Renamed'
assert_contains "$(cat "$STATE_FILE")" '"name": "Renamed"' 'renamed line'
edit_line_port "$second_id" 10443
assert_contains "$(cat "$TEST_ROOT/fw.log")" 'add:10443' 'new port added'
assert_contains "$(cat "$TEST_ROOT/fw.log")" 'del:8443' 'old port removed'
rotate_line_password "$second_id" 'rotated-secret'
assert_contains "$(cat "$STATE_FILE")" 'rotated-secret' 'password rotated'

delete_line "$second_id"
residential_id=$(python3 -c 'import json,sys; print(next(x["id"] for x in json.load(open(sys.argv[1]))["lines"] if x["name"]=="Residential"))' "$STATE_FILE")
delete_line "$residential_id"
assert_command_fails delete_line a1b2c3d4e5f6

menu=$(menu_text)
assert_contains "$menu" '1) 全新安装' 'install menu'
assert_contains "$menu" '11) 卸载' 'uninstall menu'
interactive=$(main_menu <<<'0')
assert_contains "$interactive" 'AnyTLS Relay v1.0.0' 'menu banner'
assert_contains "$interactive" '1) 全新安装' 'interactive choices'
