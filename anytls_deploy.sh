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
