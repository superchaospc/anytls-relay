#!/usr/bin/env bash
set -euo pipefail
umask 077

VERSION="1.0.0"
STATE_FILE="${STATE_FILE:-/etc/anytls-relay/state.json}"
CONFIG_FILE="${CONFIG_FILE:-/etc/sing-box/config.json}"
BACKUP_DIR="${BACKUP_DIR:-/var/backups/anytls-relay}"
TLS_DIR="${TLS_DIR:-/etc/anytls-relay/tls}"
INFO_FILE="${INFO_FILE:-/root/anytls_nodes.txt}"
SUB_FILE="${SUB_FILE:-/root/anytls_subscription.txt}"
SYSTEMD_DIR="${SYSTEMD_DIR:-/etc/systemd/system}"
BIN_DIR="${BIN_DIR:-/usr/local/bin}"
FW_COMMENT="anytls-relay-managed"
SING_BOX_BIN="${SING_BOX_BIN:-/usr/local/bin/sing-box}"

validate_domain() {
  python3 - "$1" <<'PY'
import re
import sys

value = sys.argv[1]
if value != value.strip() or len(value) > 253 or "." not in value:
    raise SystemExit(1)
labels = value.lower().rstrip(".").split(".")
if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels):
    raise SystemExit(1)
PY
}

validate_port() {
  [[ "$1" =~ ^[1-9][0-9]{0,4}$ ]] || return 1
  [ "$1" -le 65535 ]
}

validate_password() {
  python3 - "$1" <<'PY'
import sys
value = sys.argv[1]
if not value or any(ord(char) < 32 or ord(char) == 127 for char in value):
    raise SystemExit(1)
PY
}

generate_password() {
  python3 -c 'import secrets; print(secrets.token_urlsafe(24))'
}

parse_socks5_url() {
  python3 - "$1" <<'PY'
import sys
import urllib.parse

try:
    parsed = urllib.parse.urlsplit(sys.argv[1])
    if parsed.scheme.lower() != "socks5" or not parsed.hostname or parsed.port is None:
        raise ValueError
    username = urllib.parse.unquote(parsed.username or "")
    password = urllib.parse.unquote(parsed.password or "")
    values = (parsed.hostname, str(parsed.port), username, password)
    if not username or not password or any(any(ord(c) < 32 or ord(c) == 127 for c in value) for value in values):
        raise ValueError
except (ValueError, UnicodeError):
    raise SystemExit(1)
print("\t".join(values))
PY
}

build_anytls_uri() {
  python3 - "$1" "$2" "$3" "$4" "$5" <<'PY'
import ipaddress
import sys
import urllib.parse

password, host, port, sni, name = sys.argv[1:]
try:
    address = ipaddress.ip_address(host)
    rendered_host = f"[{host}]" if address.version == 6 else host
except ValueError:
    rendered_host = host
auth = urllib.parse.quote(password, safe="-._~")
query_sni = urllib.parse.quote(sni, safe=".-_")
fragment = urllib.parse.quote(name, safe="-._~")
print(f"anytls://{auth}@{rendered_host}:{port}/?sni={query_sni}#{fragment}")
PY
}

_state_python() {
  local mode=$1
  local input=$2
  local output=${3:-}
  python3 - "$mode" "$input" "$output" "$TLS_DIR" <<'PY'
import ipaddress
import json
import os
import re
import sys

mode, input_path, output_path, tls_dir = sys.argv[1:]

def reject(message):
    print(f"状态文件无效: {message}", file=sys.stderr)
    raise SystemExit(1)

def no_controls(value):
    return isinstance(value, str) and value and not any(ord(c) < 32 or ord(c) == 127 for c in value)

def valid_domain(value):
    if not no_controls(value) or len(value) > 253 or "." not in value:
        return False
    labels = value.lower().rstrip(".").split(".")
    return all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x) for x in labels)

def validate(data):
    if not isinstance(data, dict) or set(data) != {"schema_version", "domain", "lines"}:
        reject("顶层字段不匹配")
    if data["schema_version"] != 1:
        reject("schema_version 必须为 1")
    if not valid_domain(data["domain"]):
        reject("domain 无效")
    if not isinstance(data["lines"], list) or not data["lines"]:
        reject("至少需要一条线路")
    ids, ports = set(), set()
    for line in data["lines"]:
        if not isinstance(line, dict) or set(line) != {"id", "name", "port", "password", "outbound"}:
            reject("线路字段不匹配")
        if not isinstance(line["id"], str) or not re.fullmatch(r"[a-f0-9]{12}", line["id"]):
            reject("线路 id 无效")
        if line["id"] in ids:
            reject("线路 id 重复")
        ids.add(line["id"])
        if not no_controls(line["name"]) or not no_controls(line["password"]):
            reject("线路名称或密码无效")
        if isinstance(line["port"], bool) or not isinstance(line["port"], int) or not 1 <= line["port"] <= 65535:
            reject("线路端口无效")
        if line["port"] in ports:
            reject("线路端口重复")
        ports.add(line["port"])
        outbound = line["outbound"]
        if not isinstance(outbound, dict) or outbound.get("type") not in {"direct", "socks5"}:
            reject("出口类型无效")
        if outbound["type"] == "direct":
            if set(outbound) != {"type"}:
                reject("直连出口字段不匹配")
        else:
            expected = {"type", "server", "server_port", "username", "password"}
            if set(outbound) != expected:
                reject("SOCKS5 出口字段不匹配")
            if not all(no_controls(outbound[k]) for k in ("server", "username", "password")):
                reject("SOCKS5 凭据无效")
            if isinstance(outbound["server_port"], bool) or not isinstance(outbound["server_port"], int) or not 1 <= outbound["server_port"] <= 65535:
                reject("SOCKS5 端口无效")
    return data

with open(input_path, encoding="utf-8") as handle:
    state = validate(json.load(handle))

if mode == "validate":
    raise SystemExit(0)
if mode != "render":
    reject("未知操作")

inbounds, outbounds, rules = [], [], []
for line in state["lines"]:
    line_id = line["id"]
    inbound_tag = f"in-{line_id}"
    outbound_tag = f"out-{line_id}"
    inbounds.append({
        "type": "anytls",
        "tag": inbound_tag,
        "listen": "::",
        "listen_port": line["port"],
        "users": [{"name": f"line-{line_id}", "password": line["password"]}],
        "tls": {
            "enabled": True,
            "server_name": state["domain"],
            "certificate_path": os.path.join(tls_dir, "fullchain.pem"),
            "key_path": os.path.join(tls_dir, "private.key"),
        },
    })
    outbound = line["outbound"]
    if outbound["type"] == "direct":
        outbounds.append({"type": "direct", "tag": outbound_tag})
    else:
        outbounds.append({
            "type": "socks", "tag": outbound_tag, "server": outbound["server"],
            "server_port": outbound["server_port"], "version": "5",
            "username": outbound["username"], "password": outbound["password"],
        })
    rules.append({"inbound": [inbound_tag], "action": "route", "outbound": outbound_tag})
outbounds.append({"type": "direct", "tag": "direct-fallback"})
config = {
    "log": {"level": "info", "timestamp": True},
    "inbounds": inbounds,
    "outbounds": outbounds,
    "route": {"rules": rules, "final": "direct-fallback"},
}
with open(output_path, "w", encoding="utf-8") as handle:
    json.dump(config, handle, ensure_ascii=False, indent=2)
    handle.write("\n")
PY
}

validate_state() { _state_python validate "$1"; }
render_config() { _state_python render "$1" "$2"; }

preflight_check() {
  [ "${EUID:-$(id -u)}" -eq 0 ] || { echo "必须使用 root 运行" >&2; return 1; }
  command -v python3 >/dev/null || { echo "缺少 python3" >&2; return 1; }
  [ -d /run/systemd/system ] || { echo "需要 systemd" >&2; return 1; }
}

main_menu() { echo "AnyTLS Relay v$VERSION"; }

if [ "${ANYTLS_RELAY_LIB_ONLY:-0}" != "1" ]; then
  preflight_check
  main_menu
fi
