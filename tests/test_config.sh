#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
source "$ROOT/tests/test_helpers.sh"
make_test_root
export ANYTLS_RELAY_LIB_ONLY=1
source "$ROOT/anytls_deploy.sh"

cat >"$STATE_FILE" <<'JSON'
{
  "schema_version": 1,
  "domain": "edge.example.com",
  "lines": [
    {
      "id": "a1b2c3d4e5f6", "name": "VPS-Direct", "port": 443,
      "password": "generated-secret", "outbound": {"type": "direct"}
    },
    {
      "id": "b1c2d3e4f5a6", "name": "Residential-JP", "port": 8443,
      "password": "generated-secret-2",
      "outbound": {
        "type": "socks5", "server": "res.example.net", "server_port": 1080,
        "username": "user", "password": "pass"
      }
    }
  ]
}
JSON

validate_state "$STATE_FILE"
render_config "$STATE_FILE" "$CONFIG_FILE"

python3 - "$CONFIG_FILE" "$TLS_DIR" <<'PY'
import json
import os
import sys

c = json.load(open(sys.argv[1], encoding="utf-8"))
tls_dir = sys.argv[2]
assert c["inbounds"][0]["type"] == "anytls"
assert c["inbounds"][0]["listen"] == "::"
assert c["inbounds"][0]["listen_port"] == 443
assert c["inbounds"][0]["tls"]["certificate_path"] == os.path.join(tls_dir, "fullchain.pem")
assert c["inbounds"][1]["listen_port"] == 8443
assert c["outbounds"][0] == {"type": "direct", "tag": "out-a1b2c3d4e5f6"}
assert c["outbounds"][1]["type"] == "socks"
assert c["outbounds"][1]["server"] == "res.example.net"
assert c["route"]["rules"][0] == {
    "inbound": ["in-a1b2c3d4e5f6"],
    "action": "route",
    "outbound": "out-a1b2c3d4e5f6",
}
assert c["route"]["final"] == "direct-fallback"
PY

python3 - "$STATE_FILE" "$TEST_ROOT/duplicate.json" <<'PY'
import json
import sys
s = json.load(open(sys.argv[1], encoding="utf-8"))
s["lines"][1]["port"] = 443
json.dump(s, open(sys.argv[2], "w", encoding="utf-8"))
PY
assert_command_fails validate_state "$TEST_ROOT/duplicate.json"

python3 - "$STATE_FILE" "$TEST_ROOT/unknown.json" <<'PY'
import json
import sys
s = json.load(open(sys.argv[1], encoding="utf-8"))
s["unexpected"] = True
json.dump(s, open(sys.argv[2], "w", encoding="utf-8"))
PY
assert_command_fails validate_state "$TEST_ROOT/unknown.json"

python3 - "$STATE_FILE" "$TEST_ROOT/bad-schema.json" <<'PY'
import json
import sys
s = json.load(open(sys.argv[1], encoding="utf-8"))
s["schema_version"] = 2
json.dump(s, open(sys.argv[2], "w", encoding="utf-8"))
PY
assert_command_fails validate_state "$TEST_ROOT/bad-schema.json"

if [ "${1:-}" = "--real-check" ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -subj '/CN=edge.example.com' \
    -keyout "$TLS_DIR/private.key" -out "$TLS_DIR/fullchain.pem" >/dev/null 2>&1
  "${SING_BOX_BIN:?}" check -c "$CONFIG_FILE"
fi
