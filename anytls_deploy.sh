#!/usr/bin/env bash
set -euo pipefail
umask 077

VERSION="1.0.1"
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
SYSTEMCTL_BIN="${SYSTEMCTL_BIN:-systemctl}"
SING_BOX_VERSION="1.13.13"
SING_BOX_SHA_AMD64="bb99cabf47694625db421ee17898f36cdc1f9c2cb5decf65b12bac8d8437e842"
SING_BOX_SHA_ARM64="d7fab87b921933eb281d8ee7bd5377cdd8228089f1f7c807c9363a6a2329286c"
OS_RELEASE_FILE="${OS_RELEASE_FILE:-/etc/os-release}"
SS_BIN="${SS_BIN:-ss}"
ACME_VERSION="3.1.3"
ACME_SHA256="efd12b265252f8875269960b6b31830731ccce2b3e6ff8e7ecfbee21fde35ab4"
ACME_INSTALL_DIR="${ACME_INSTALL_DIR:-/opt/anytls-relay/acme.sh}"
ACME_HOME="${ACME_HOME:-/etc/anytls-relay/acme}"
ACME_BIN="${ACME_BIN:-$ACME_INSTALL_DIR/acme.sh}"
LIBEXEC_DIR="${LIBEXEC_DIR:-/usr/local/libexec}"
FW_STATE_FILE="${FW_STATE_FILE:-/etc/anytls-relay/firewall.tsv}"
UFW_BIN="${UFW_BIN:-ufw}"
FIREWALL_CMD_BIN="${FIREWALL_CMD_BIN:-firewall-cmd}"
NFT_BIN="${NFT_BIN:-nft}"
IPTABLES_BIN="${IPTABLES_BIN:-iptables}"
QRENCODE_BIN="${QRENCODE_BIN:-qrencode}"
JOURNALCTL_BIN="${JOURNALCTL_BIN:-journalctl}"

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

atomic_install_file() {
  local source=$1 destination=$2
  local directory temporary
  directory=$(dirname "$destination")
  mkdir -p "$directory"
  temporary=$(mktemp "$directory/.anytls-relay.XXXXXX")
  if ! cp "$source" "$temporary" || ! chmod 600 "$temporary" || ! mv -f "$temporary" "$destination"; then
    rm -f "$temporary"
    return 1
  fi
}

prune_config_backups() {
  [ -d "$BACKUP_DIR" ] || return 0
  local -a backups
  while IFS= read -r path; do backups+=("$path"); done < <(find "$BACKUP_DIR" -mindepth 1 -maxdepth 1 -type d -print | sort -r)
  local index
  for ((index=5; index<${#backups[@]}; index++)); do
    rm -rf "${backups[$index]}"
  done
}

backup_active_files() {
  mkdir -p "$BACKUP_DIR"
  local backup
  backup=$(mktemp -d "$BACKUP_DIR/$(date +%Y%m%d%H%M%S).XXXXXX")
  if [ -f "$STATE_FILE" ]; then cp -p "$STATE_FILE" "$backup/state.json"; else : >"$backup/state.absent"; fi
  if [ -f "$CONFIG_FILE" ]; then cp -p "$CONFIG_FILE" "$backup/config.json"; else : >"$backup/config.absent"; fi
  prune_config_backups
  printf '%s\n' "$backup"
}

restore_backup() {
  local backup=$1
  if [ -f "$backup/state.absent" ]; then rm -f "$STATE_FILE"; else atomic_install_file "$backup/state.json" "$STATE_FILE"; fi
  if [ -f "$backup/config.absent" ]; then rm -f "$CONFIG_FILE"; else atomic_install_file "$backup/config.json" "$CONFIG_FILE"; fi
  "$SYSTEMCTL_BIN" restart sing-box >/dev/null 2>&1 || true
}

restart_and_healthcheck() {
  "$SYSTEMCTL_BIN" restart sing-box || return 1
  "$SYSTEMCTL_BIN" is-active --quiet sing-box || return 1
  if [ "${ANYTLS_SKIP_LISTEN_CHECK:-0}" != "1" ]; then
    local port
    while IFS= read -r port; do
      ss -H -ltn "sport = :$port" | grep -q . || return 1
    done < <(python3 - "$STATE_FILE" <<'PY'
import json, sys
for line in json.load(open(sys.argv[1], encoding="utf-8"))["lines"]:
    print(line["port"])
PY
)
  fi
}

install_candidate_state() {
  local candidate=$1
  validate_state "$candidate" || return 1
  mkdir -p "$(dirname "$STATE_FILE")" "$(dirname "$CONFIG_FILE")"
  local candidate_config
  candidate_config=$(mktemp "$(dirname "$CONFIG_FILE")/.config.candidate.XXXXXX")
  if ! render_config "$candidate" "$candidate_config" || ! "$SING_BOX_BIN" check -c "$candidate_config"; then
    rm -f "$candidate_config"
    return 1
  fi
  local backup
  backup=$(backup_active_files) || { rm -f "$candidate_config"; return 1; }
  if ! atomic_install_file "$candidate" "$STATE_FILE" || ! atomic_install_file "$candidate_config" "$CONFIG_FILE"; then
    rm -f "$candidate_config"
    restore_backup "$backup"
    return 1
  fi
  rm -f "$candidate_config"
  if ! restart_and_healthcheck; then
    restore_backup "$backup"
    return 1
  fi
}

map_arch() {
  case "$1" in
    x86_64|amd64) echo amd64 ;;
    aarch64|arm64) echo arm64 ;;
    *) echo "不支持的架构: $1" >&2; return 1 ;;
  esac
}

sing_box_archive_info() {
  local arch=$1 archive expected
  case "$arch" in
    amd64) expected=$SING_BOX_SHA_AMD64 ;;
    arm64) expected=$SING_BOX_SHA_ARM64 ;;
    *) return 1 ;;
  esac
  archive="sing-box-${SING_BOX_VERSION}-linux-${arch}.tar.gz"
  printf '%s\t%s\thttps://github.com/SagerNet/sing-box/releases/download/v%s/%s\n' \
    "$archive" "$expected" "$SING_BOX_VERSION" "$archive"
}

verify_sha256() {
  local file=$1 expected=$2 actual
  if command -v sha256sum >/dev/null 2>&1; then
    actual=$(sha256sum "$file" | awk '{print $1}')
  else
    actual=$(shasum -a 256 "$file" | awk '{print $1}')
  fi
  [ "$actual" = "$expected" ]
}

detect_supported_os() {
  [ -r "$OS_RELEASE_FILE" ] || return 1
  local ID= VERSION_ID=
  # shellcheck disable=SC1090
  source "$OS_RELEASE_FILE"
  case "$ID" in
    debian) [[ "$VERSION_ID" =~ ^12([.]|$) ]] || return 1; echo apt ;;
    ubuntu) [[ "$VERSION_ID" =~ ^(22[.]04|24[.]04) ]] || return 1; echo apt ;;
    almalinux|rocky) [[ "$VERSION_ID" =~ ^9([.]|$) ]] || return 1; echo dnf ;;
    *) return 1 ;;
  esac
}

install_dependencies() {
  local family
  family=$(detect_supported_os) || { echo "不支持的 Linux 发行版" >&2; return 1; }
  if [ "$family" = apt ]; then
    local apt_get=${APT_GET_BIN:-apt-get}
    "$apt_get" update
    "$apt_get" install --no-install-recommends ca-certificates curl python3 openssl tar iproute2 socat qrencode
  else
    local dnf=${DNF_BIN:-dnf}
    "$dnf" install -y ca-certificates curl python3 openssl tar iproute socat qrencode
  fi
}

generate_systemd_unit() {
  local destination=$1
  mkdir -p "$(dirname "$destination")"
  cat >"$destination" <<'UNIT'
[Unit]
Description=AnyTLS Relay (sing-box)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
ExecStart=/usr/local/bin/sing-box run -c /etc/sing-box/config.json
Restart=on-failure
RestartSec=3s
LimitNOFILE=1048576
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true

[Install]
WantedBy=multi-user.target
UNIT
}

install_sing_box_from_archive() {
  local archive=$1 expected=$2 arch=$3
  verify_sha256 "$archive" "$expected" || { echo "sing-box 校验和不匹配" >&2; return 1; }
  local temporary binary
  temporary=$(mktemp -d)
  if ! tar -xzf "$archive" -C "$temporary"; then rm -rf "$temporary"; return 1; fi
  binary=$(find "$temporary" -type f -path "*/sing-box-${SING_BOX_VERSION}-linux-${arch}/sing-box" -print -quit)
  [ -n "$binary" ] || { rm -rf "$temporary"; return 1; }
  chmod 0755 "$binary"
  "$binary" version | grep -q "sing-box version $SING_BOX_VERSION" || { rm -rf "$temporary"; return 1; }
  mkdir -p "$BIN_DIR"
  install -m 0755 "$binary" "$BIN_DIR/sing-box"
  rm -rf "$temporary"
}

install_sing_box() {
  local arch archive expected url temporary
  arch=$(map_arch "$(uname -m)") || return 1
  IFS=$'\t' read -r archive expected url < <(sing_box_archive_info "$arch")
  temporary=$(mktemp -d)
  if ! curl -fL --retry 3 --connect-timeout 10 --max-time 300 -o "$temporary/$archive" "$url"; then
    rm -rf "$temporary"
    return 1
  fi
  install_sing_box_from_archive "$temporary/$archive" "$expected" "$arch" || { rm -rf "$temporary"; return 1; }
  rm -rf "$temporary"
  generate_systemd_unit "$SYSTEMD_DIR/sing-box.service"
  "$SYSTEMCTL_BIN" daemon-reload
  "$SYSTEMCTL_BIN" enable sing-box
}

port_80_available() {
  [ -z "$("$SS_BIN" -H -ltn 'sport = :80' 2>/dev/null)" ]
}

resolved_ips() {
  local domain=$1
  { getent ahostsv4 "$domain" 2>/dev/null || true; getent ahostsv6 "$domain" 2>/dev/null || true; } \
    | awk '{print $1}' | sort -u
}

public_ips() {
  local value
  value=$(curl -fsS4 --connect-timeout 5 --max-time 10 https://api.ipify.org 2>/dev/null || true)
  [ -z "$value" ] || printf '%s\n' "$value"
  value=$(curl -fsS6 --connect-timeout 5 --max-time 10 https://api64.ipify.org 2>/dev/null || true)
  [ -z "$value" ] || printf '%s\n' "$value"
}

domain_points_here() {
  local domain=$1 resolved public address
  resolved=$(resolved_ips "$domain")
  public=$(public_ips)
  [ -n "$resolved" ] && [ -n "$public" ] || return 1
  while IFS= read -r address; do
    grep -Fxq "$address" <<<"$public" && return 0
  done <<<"$resolved"
  return 1
}

install_acme_from_archive() {
  local archive=$1 expected=${2:-$ACME_SHA256}
  verify_sha256 "$archive" "$expected" || { echo "acme.sh 校验和不匹配" >&2; return 1; }
  local temporary source_dir
  temporary=$(mktemp -d)
  if ! tar -xzf "$archive" -C "$temporary"; then rm -rf "$temporary"; return 1; fi
  source_dir="$temporary/acme.sh-$ACME_VERSION"
  [ -x "$source_dir/acme.sh" ] || { rm -rf "$temporary"; return 1; }
  mkdir -p "$(dirname "$ACME_INSTALL_DIR")"
  rm -rf "$ACME_INSTALL_DIR.new"
  cp -R "$source_dir" "$ACME_INSTALL_DIR.new"
  rm -rf "$ACME_INSTALL_DIR"
  mv "$ACME_INSTALL_DIR.new" "$ACME_INSTALL_DIR"
  chmod 0755 "$ACME_INSTALL_DIR/acme.sh"
  rm -rf "$temporary"
}

install_acme_client() {
  local temporary archive
  temporary=$(mktemp -d)
  archive="$temporary/acme.sh-$ACME_VERSION.tar.gz"
  if ! curl -fL --retry 3 --connect-timeout 10 --max-time 120 \
    -o "$archive" "https://github.com/acmesh-official/acme.sh/archive/refs/tags/$ACME_VERSION.tar.gz"; then
    rm -rf "$temporary"
    return 1
  fi
  install_acme_from_archive "$archive" "$ACME_SHA256"
  local rc=$?
  rm -rf "$temporary"
  return "$rc"
}

open_http01_firewall() {
  HTTP01_FIREWALL_ADDED=0
  if declare -F firewall_port_is_open >/dev/null && firewall_port_is_open 80; then return 0; fi
  if declare -F apply_firewall_port >/dev/null; then
    apply_firewall_port 80 || return 1
    HTTP01_FIREWALL_ADDED=1
  fi
}

close_http01_firewall() {
  if [ "${HTTP01_FIREWALL_ADDED:-0}" = 1 ] && declare -F revoke_firewall_port >/dev/null; then
    revoke_firewall_port 80
  fi
  HTTP01_FIREWALL_ADDED=0
}

generate_cert_reload_helper() {
  mkdir -p "$LIBEXEC_DIR"
  cat >"$LIBEXEC_DIR/anytls-relay-cert-reload" <<EOF
#!/usr/bin/env bash
set -euo pipefail
new_cert='$TLS_DIR/.fullchain.pem.new'
new_key='$TLS_DIR/.private.key.new'
cert='$TLS_DIR/fullchain.pem'
key='$TLS_DIR/private.key'
backup_dir=
had_cert=0
had_key=0
if [ -f "\$new_cert" ] && [ -f "\$new_key" ]; then
  openssl x509 -checkend 86400 -noout -in "\$new_cert"
  backup_dir=\$(mktemp -d)
  if [ -f "\$cert" ]; then cp -p "\$cert" "\$backup_dir/fullchain.pem"; had_cert=1; fi
  if [ -f "\$key" ]; then cp -p "\$key" "\$backup_dir/private.key"; had_key=1; fi
  chmod 600 "\$new_cert" "\$new_key"
  mv -f "\$new_key" "\$key"
  mv -f "\$new_cert" "\$cert"
fi
openssl x509 -checkend 86400 -noout -in "\$cert"
chmod 600 "\$cert" "\$key"
if [ -f '$CONFIG_FILE' ] && [ -x '$SING_BOX_BIN' ]; then
  if ! '$SING_BOX_BIN' check -c '$CONFIG_FILE' || ! '$SYSTEMCTL_BIN' try-restart sing-box; then
    if [ -n "\$backup_dir" ]; then
      if [ "\$had_cert" = 1 ]; then mv -f "\$backup_dir/fullchain.pem" "\$cert"; else rm -f "\$cert"; fi
      if [ "\$had_key" = 1 ]; then mv -f "\$backup_dir/private.key" "\$key"; else rm -f "\$key"; fi
      '$SYSTEMCTL_BIN' try-restart sing-box >/dev/null 2>&1 || true
    fi
    if [ -n "\$backup_dir" ]; then rm -rf "\$backup_dir"; fi
    exit 1
  fi
fi
if [ -n "\$backup_dir" ]; then rm -rf "\$backup_dir"; fi
EOF
  chmod 0755 "$LIBEXEC_DIR/anytls-relay-cert-reload"
}

issue_certificate() {
  local domain=$1 email=$2
  validate_domain "$domain" || { echo "域名格式无效" >&2; return 1; }
  [[ "$email" =~ ^[^[:space:]@]+@[^[:space:]@]+[.][^[:space:]@]+$ ]] || { echo "邮箱格式无效" >&2; return 1; }
  domain_points_here "$domain" || { echo "域名尚未解析到本机" >&2; return 1; }
  port_80_available || { echo "TCP 80 已被占用，HTTP-01 无法启动" >&2; return 1; }
  mkdir -p "$ACME_HOME" "$TLS_DIR"
  generate_cert_reload_helper
  open_http01_firewall || return 1
  local new_key="$TLS_DIR/.private.key.new" new_cert="$TLS_DIR/.fullchain.pem.new"
  rm -f "$new_key" "$new_cert"
  if ! "$ACME_BIN" --register-account --home "$ACME_HOME" --config-home "$ACME_HOME" \
      --accountemail "$email" --server letsencrypt ||
     ! "$ACME_BIN" --issue --standalone --domain "$domain" --keylength ec-256 --server letsencrypt ||
     ! "$ACME_BIN" --install-cert --domain "$domain" --ecc --key-file "$new_key" \
      --fullchain-file "$new_cert" --reloadcmd "$LIBEXEC_DIR/anytls-relay-cert-reload"; then
    rm -f "$new_key" "$new_cert"
    close_http01_firewall
    return 1
  fi
  if [ -f "$new_cert" ] && [ -f "$new_key" ]; then
    if ! "$LIBEXEC_DIR/anytls-relay-cert-reload" >/dev/null 2>&1; then
      rm -f "$new_key" "$new_cert"
      close_http01_firewall
      return 1
    fi
  elif ! openssl x509 -checkend 86400 -noout -in "$TLS_DIR/fullchain.pem" >/dev/null 2>&1; then
    close_http01_firewall
    return 1
  fi
  close_http01_firewall
}

generate_acme_units() {
  mkdir -p "$SYSTEMD_DIR"
  cat >"$SYSTEMD_DIR/anytls-relay-cert-renew.service" <<EOF
[Unit]
Description=Renew AnyTLS Relay certificate

[Service]
Type=oneshot
ExecStart=$ACME_BIN --cron --home $ACME_HOME --config-home $ACME_HOME
EOF
  cat >"$SYSTEMD_DIR/anytls-relay-cert-renew.timer" <<'EOF'
[Unit]
Description=Daily AnyTLS Relay certificate renewal

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
EOF
}

detect_firewall_backend() {
  if command -v "$UFW_BIN" >/dev/null 2>&1 && "$UFW_BIN" status 2>/dev/null | head -1 | grep -qi active; then echo ufw; return; fi
  if command -v "$FIREWALL_CMD_BIN" >/dev/null 2>&1 && "$FIREWALL_CMD_BIN" --state >/dev/null 2>&1; then echo firewalld; return; fi
  if command -v "$NFT_BIN" >/dev/null 2>&1 && "$NFT_BIN" -j list ruleset >/dev/null 2>&1; then echo nftables; return; fi
  if command -v "$IPTABLES_BIN" >/dev/null 2>&1; then echo iptables; return; fi
  echo none
}

managed_firewall_port() {
  local backend=$1 port=$2
  [ -f "$FW_STATE_FILE" ] && awk -F '\t' -v b="$backend" -v p="$port" '$1==b && $2==p {found=1} END {exit !found}' "$FW_STATE_FILE"
}

record_firewall_port() {
  local backend=$1 port=$2
  managed_firewall_port "$backend" "$port" && return 0
  mkdir -p "$(dirname "$FW_STATE_FILE")"
  printf '%s\t%s\n' "$backend" "$port" >>"$FW_STATE_FILE"
  chmod 600 "$FW_STATE_FILE"
}

forget_firewall_port() {
  local backend=$1 port=$2 temporary
  [ -f "$FW_STATE_FILE" ] || return 0
  temporary=$(mktemp "$(dirname "$FW_STATE_FILE")/.firewall.XXXXXX")
  awk -F '\t' -v b="$backend" -v p="$port" '!( $1==b && $2==p )' "$FW_STATE_FILE" >"$temporary"
  chmod 600 "$temporary"
  mv -f "$temporary" "$FW_STATE_FILE"
}

nft_input_chain() {
  "$NFT_BIN" -j list ruleset | python3 -c '
import json, sys
data=json.load(sys.stdin)
for item in data.get("nftables", []):
    chain=item.get("chain", {})
    if chain.get("hook") == "input":
        print(chain.get("family"), chain.get("table"), chain.get("name"), chain.get("policy", "accept"), sep="\t")
        raise SystemExit(0)
raise SystemExit(1)
'
}

firewall_port_is_open() {
  local port=$1 backend=${FIREWALL_BACKEND:-$(detect_firewall_backend)}
  case "$backend" in
    none) return 0 ;;
    ufw) "$UFW_BIN" status | grep -E "^[[:space:]]*$port/tcp[[:space:]]+ALLOW" >/dev/null ;;
    firewalld) "$FIREWALL_CMD_BIN" --query-port="$port/tcp" >/dev/null ;;
    iptables) "$IPTABLES_BIN" -C INPUT -p tcp --dport "$port" -j ACCEPT >/dev/null 2>&1 ;;
    nftables)
      local family table chain policy
      IFS=$'\t' read -r family table chain policy < <(nft_input_chain) || return 1
      [ "$policy" = accept ] || managed_firewall_port nftables "$port"
      ;;
    *) return 1 ;;
  esac
}

apply_firewall_port() {
  local port=$1 backend=${FIREWALL_BACKEND:-$(detect_firewall_backend)}
  validate_port "$port" || return 1
  firewall_port_is_open "$port" && return 0
  case "$backend" in
    none) return 0 ;;
    ufw) "$UFW_BIN" allow "$port/tcp" comment "$FW_COMMENT" ;;
    firewalld)
      "$FIREWALL_CMD_BIN" --add-port="$port/tcp"
      "$FIREWALL_CMD_BIN" --runtime-to-permanent
      ;;
    iptables)
      "$IPTABLES_BIN" -I INPUT -p tcp --dport "$port" -m comment --comment "$FW_COMMENT" -j ACCEPT
      command -v netfilter-persistent >/dev/null 2>&1 && netfilter-persistent save >/dev/null 2>&1 || true
      ;;
    nftables)
      local family table chain policy
      IFS=$'\t' read -r family table chain policy < <(nft_input_chain) || return 1
      [ "$policy" = accept ] && return 0
      "$NFT_BIN" add rule "$family" "$table" "$chain" tcp dport "$port" accept comment "$FW_COMMENT"
      ;;
    *) return 1 ;;
  esac
  record_firewall_port "$backend" "$port"
}

revoke_firewall_port() {
  local port=$1 backend=${FIREWALL_BACKEND:-$(detect_firewall_backend)}
  managed_firewall_port "$backend" "$port" || return 0
  case "$backend" in
    ufw) "$UFW_BIN" --force delete allow "$port/tcp" ;;
    firewalld)
      "$FIREWALL_CMD_BIN" --remove-port="$port/tcp"
      "$FIREWALL_CMD_BIN" --runtime-to-permanent
      ;;
    iptables)
      "$IPTABLES_BIN" -D INPUT -p tcp --dport "$port" -m comment --comment "$FW_COMMENT" -j ACCEPT
      command -v netfilter-persistent >/dev/null 2>&1 && netfilter-persistent save >/dev/null 2>&1 || true
      ;;
    nftables)
      local family table chain policy handles handle
      IFS=$'\t' read -r family table chain policy < <(nft_input_chain) || return 1
      handles=$("$NFT_BIN" -a list chain "$family" "$table" "$chain" | awk -v p="$port" -v c="$FW_COMMENT" '$0 ~ "tcp dport "p && $0 ~ c {for(i=1;i<=NF;i++) if($i=="handle") print $(i+1)}')
      while IFS= read -r handle; do [ -z "$handle" ] || "$NFT_BIN" delete rule "$family" "$table" "$chain" handle "$handle"; done <<<"$handles"
      ;;
    none) ;;
    *) return 1 ;;
  esac
  forget_firewall_port "$backend" "$port"
}

reconcile_firewall() {
  local old_state=$1 new_state=$2 operation port changes
  changes=$(python3 - "$old_state" "$new_state" <<'PY'
import json, os, sys
def ports(path):
    if not path or not os.path.exists(path): return set()
    return {line["port"] for line in json.load(open(path, encoding="utf-8"))["lines"]}
old, new = ports(sys.argv[1]), ports(sys.argv[2])
for port in sorted(new-old): print("add", port, sep="\t")
for port in sorted(old-new): print("del", port, sep="\t")
PY
) || return 1
  while IFS=$'\t' read -r operation port; do
    case "$operation" in
      add) apply_firewall_port "$port" ;;
      del) revoke_firewall_port "$port" ;;
    esac
  done <<<"$changes"
}

redact_secret() {
  local value=$1
  if [ ${#value} -lt 10 ]; then printf '***\n'; else printf '%s…%s\n' "${value:0:4}" "${value: -4}"; fi
}

refresh_client_artifacts() {
  validate_state "$STATE_FILE" || return 1
  mkdir -p "$(dirname "$INFO_FILE")" "$(dirname "$SUB_FILE")"
  local info_tmp sub_tmp
  info_tmp=$(mktemp "$(dirname "$INFO_FILE")/.nodes.XXXXXX")
  sub_tmp=$(mktemp "$(dirname "$SUB_FILE")/.subscription.XXXXXX")
  if ! python3 - "$STATE_FILE" "$info_tmp" "$sub_tmp" <<'PY'
import base64, ipaddress, json, sys, urllib.parse
state_path, info_path, sub_path = sys.argv[1:]
state=json.load(open(state_path, encoding="utf-8"))
uris=[]
rows=[]
for line in state["lines"]:
    password=urllib.parse.quote(line["password"], safe="-._~")
    name=urllib.parse.quote(line["name"], safe="-._~")
    sni=urllib.parse.quote(state["domain"], safe=".-_")
    uri=f"anytls://{password}@{state['domain']}:{line['port']}/?sni={sni}#{name}"
    uris.append(uri)
    outbound=line["outbound"]
    summary="DIRECT" if outbound["type"] == "direct" else f"SOCKS5 {outbound['server']}:{outbound['server_port']}"
    rows.append(f"{line['name']} | {line['port']} | {summary}\n{uri}")
open(info_path, "w", encoding="utf-8").write("\n\n".join(rows)+"\n")
payload=("\n".join(uris)+"\n").encode()
open(sub_path, "wb").write(base64.b64encode(payload))
PY
  then
    rm -f "$info_tmp" "$sub_tmp"
    return 1
  fi
  chmod 600 "$info_tmp" "$sub_tmp"
  mv -f "$info_tmp" "$INFO_FILE"
  mv -f "$sub_tmp" "$SUB_FILE"
}

list_lines() {
  validate_state "$STATE_FILE" || return 1
  python3 - "$STATE_FILE" <<'PY'
import json, sys
state=json.load(open(sys.argv[1], encoding="utf-8"))
for line in state["lines"]:
    secret=line["password"]
    masked="***" if len(secret)<10 else f"{secret[:4]}…{secret[-4:]}"
    outbound=line["outbound"]
    summary="DIRECT" if outbound["type"]=="direct" else f"SOCKS5 {outbound['server']}:{outbound['server_port']}"
    print(f"{line['id']}  {line['name']}  :{line['port']}  {summary}  {masked}")
PY
}

ensure_qrencode() { command -v "$QRENCODE_BIN" >/dev/null 2>&1; }

show_line_credentials() {
  local line_id=$1 domain port password name uri
  IFS=$'\t' read -r domain port password name < <(python3 - "$STATE_FILE" "$line_id" <<'PY'
import json, sys
state=json.load(open(sys.argv[1], encoding="utf-8"))
for line in state["lines"]:
    if line["id"] == sys.argv[2]:
        print(state["domain"], line["port"], line["password"], line["name"], sep="\t")
        raise SystemExit(0)
raise SystemExit(1)
PY
) || return 1
  [ -n "$domain" ] || return 1
  uri=$(build_anytls_uri "$password" "$domain" "$port" "$domain" "$name")
  printf '%s\n' "$uri"
  ensure_qrencode && "$QRENCODE_BIN" -t ANSIUTF8 "$uri" || true
}

generate_line_id() { python3 -c 'import secrets; print(secrets.token_hex(6))'; }

port_in_use() {
  local port=$1
  if command -v "$SS_BIN" >/dev/null 2>&1 && [ -n "$("$SS_BIN" -H -ltn "sport = :$port" 2>/dev/null)" ]; then return 0; fi
  [ -f "$STATE_FILE" ] && python3 - "$STATE_FILE" "$port" <<'PY'
import json, sys
port=int(sys.argv[2])
raise SystemExit(0 if any(line["port"] == port for line in json.load(open(sys.argv[1]))["lines"]) else 1)
PY
}

state_mutate() {
  local input=$1 output=$2 operation=$3
  shift 3
  python3 - "$input" "$output" "$operation" "$@" <<'PY'
import json, sys
source, destination, operation, *args = sys.argv[1:]
state=json.load(open(source, encoding="utf-8"))
def find(line_id):
    for line in state["lines"]:
        if line["id"] == line_id: return line
    raise SystemExit("线路不存在")
if operation == "add-direct":
    line_id, name, port, password = args
    state["lines"].append({"id":line_id,"name":name,"port":int(port),"password":password,"outbound":{"type":"direct"}})
elif operation == "add-socks":
    line_id,name,port,password,server,server_port,username,socks_password=args
    state["lines"].append({"id":line_id,"name":name,"port":int(port),"password":password,"outbound":{"type":"socks5","server":server,"server_port":int(server_port),"username":username,"password":socks_password}})
elif operation == "name": find(args[0])["name"] = args[1]
elif operation == "port": find(args[0])["port"] = int(args[1])
elif operation == "password": find(args[0])["password"] = args[1]
elif operation == "delete":
    if len(state["lines"]) <= 1: raise SystemExit("不能删除最后一条线路，请使用卸载")
    before=len(state["lines"])
    state["lines"]=[line for line in state["lines"] if line["id"] != args[0]]
    if len(state["lines"]) == before: raise SystemExit("线路不存在")
else: raise SystemExit("未知状态操作")
json.dump(state, open(destination, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
open(destination, "a", encoding="utf-8").write("\n")
PY
}

mutate_state() {
  local operation=$1
  shift
  local old candidate
  old=$(mktemp)
  candidate=$(mktemp "$(dirname "$STATE_FILE")/.state.mutation.XXXXXX")
  cp "$STATE_FILE" "$old"
  if ! state_mutate "$STATE_FILE" "$candidate" "$operation" "$@" || ! validate_state "$candidate"; then
    rm -f "$old" "$candidate"
    return 1
  fi
  if ! install_candidate_state "$candidate"; then
    rm -f "$old" "$candidate"
    return 1
  fi
  reconcile_firewall "$old" "$STATE_FILE"
  refresh_client_artifacts
  rm -f "$old" "$candidate"
}

add_direct_line() {
  local name=$1 port=$2 password=${3:-}
  validate_password "$name" && validate_port "$port" || return 1
  port_in_use "$port" && { echo "端口已占用: $port" >&2; return 1; }
  [ -n "$password" ] || password=$(generate_password)
  validate_password "$password" || return 1
  mutate_state add-direct "$(generate_line_id)" "$name" "$port" "$password"
}

add_socks_line() {
  local name=$1 port=$2 password=$3 socks_url=$4
  local server server_port username socks_password
  validate_password "$name" && validate_port "$port" && validate_password "$password" || return 1
  port_in_use "$port" && { echo "端口已占用: $port" >&2; return 1; }
  IFS=$'\t' read -r server server_port username socks_password < <(parse_socks5_url "$socks_url") || return 1
  [ -n "$server" ] || return 1
  mutate_state add-socks "$(generate_line_id)" "$name" "$port" "$password" "$server" "$server_port" "$username" "$socks_password"
}

edit_line_name() { validate_password "$2" && mutate_state name "$1" "$2"; }

edit_line_port() {
  local line_id=$1 port=$2 current
  validate_port "$port" || return 1
  current=$(python3 -c 'import json,sys; print(next(x["port"] for x in json.load(open(sys.argv[1]))["lines"] if x["id"]==sys.argv[2]))' "$STATE_FILE" "$line_id") || return 1
  if [ "$port" != "$current" ] && port_in_use "$port"; then echo "端口已占用: $port" >&2; return 1; fi
  mutate_state port "$line_id" "$port"
}

rotate_line_password() { validate_password "$2" && mutate_state password "$1" "$2"; }
delete_line() { mutate_state delete "$1"; }

prompt_read() {
  local variable=$1 prompt=$2 value
  if ! IFS= read -r -p "$prompt" value; then echo "输入流已结束，操作取消" >&2; return 1; fi
  printf -v "$variable" '%s' "$value"
}

menu_text() {
  cat <<'EOF'
1) 全新安装
2) 添加 VPS 直连线路
3) 添加 SOCKS5 中转线路
4) 查看线路
5) 修改线路
6) 删除线路
7) 查看状态
8) 排错诊断
9) 更新 sing-box
10) 测试证书续期
11) 卸载
0) 退出
EOF
}

install_fresh() {
  local domain email name port kind socks_url password candidate line_id
  prompt_read domain 'AnyTLS 域名: ' || return 0
  prompt_read email 'ACME 邮箱: ' || return 0
  prompt_read name '首条线路名称: ' || return 0
  prompt_read port '监听端口 [443]: ' || return 0
  port=${port:-443}
  prompt_read kind '出口类型 direct/socks5 [direct]: ' || return 0
  kind=${kind:-direct}
  validate_domain "$domain" && validate_port "$port" && validate_password "$name" || return 1
  preflight_check
  install_dependencies || return 1
  install_sing_box || return 1
  install_acme_client || return 1
  issue_certificate "$domain" "$email" || return 1
  password=$(generate_password)
  line_id=$(generate_line_id)
  candidate=$(mktemp)
  if [ "$kind" = socks5 ]; then
    prompt_read socks_url 'SOCKS5 URL: ' || { rm -f "$candidate"; return 0; }
    local server server_port username socks_password
    IFS=$'\t' read -r server server_port username socks_password < <(parse_socks5_url "$socks_url") || { rm -f "$candidate"; return 1; }
    python3 - "$candidate" "$domain" "$line_id" "$name" "$port" "$password" "$server" "$server_port" "$username" "$socks_password" <<'PY'
import json,sys
p,d,i,n,port,pw,server,sp,user,socks_pw=sys.argv[1:]
json.dump({"schema_version":1,"domain":d,"lines":[{"id":i,"name":n,"port":int(port),"password":pw,"outbound":{"type":"socks5","server":server,"server_port":int(sp),"username":user,"password":socks_pw}}]},open(p,"w"),indent=2,ensure_ascii=False)
PY
  else
    [ "$kind" = direct ] || { rm -f "$candidate"; return 1; }
    python3 - "$candidate" "$domain" "$line_id" "$name" "$port" "$password" <<'PY'
import json,sys
p,d,i,n,port,pw=sys.argv[1:]
json.dump({"schema_version":1,"domain":d,"lines":[{"id":i,"name":n,"port":int(port),"password":pw,"outbound":{"type":"direct"}}]},open(p,"w"),indent=2,ensure_ascii=False)
PY
  fi
  install_candidate_state "$candidate"
  rm -f "$candidate"
  apply_firewall_port "$port"
  refresh_client_artifacts
  generate_acme_units
  "$SYSTEMCTL_BIN" daemon-reload
  "$SYSTEMCTL_BIN" enable --now anytls-relay-cert-renew.timer
  show_line_credentials "$line_id"
}

main_menu_once() {
  local choice=$1
  case "$choice" in
    1) install_fresh ;;
    2) interactive_add_direct ;;
    3) interactive_add_socks ;;
    4) list_lines ;;
    5) interactive_edit_line ;;
    6) interactive_delete_line ;;
    7) show_status ;;
    8) run_diagnostics ;;
    9) update_sing_box ;;
    10) "$ACME_BIN" --cron --home "$ACME_HOME" --config-home "$ACME_HOME" --force ;;
    11) uninstall_relay ;;
    0) return 2 ;;
    *) echo "请通过对应子菜单完成线路操作" ;;
  esac
}

interactive_add_direct() {
  local name port password
  prompt_read name '线路名称: ' || return 0
  prompt_read port '监听端口: ' || return 0
  password=$(generate_password)
  add_direct_line "$name" "$port" "$password"
  echo "线路已添加；密码: $(redact_secret "$password")"
}

interactive_add_socks() {
  local name port url password
  prompt_read name '线路名称: ' || return 0
  prompt_read port '监听端口: ' || return 0
  prompt_read url 'SOCKS5 URL: ' || return 0
  password=$(generate_password)
  add_socks_line "$name" "$port" "$password" "$url"
  echo "线路已添加；密码: $(redact_secret "$password")"
}

interactive_edit_line() {
  local line_id field value
  list_lines
  prompt_read line_id '线路 ID: ' || return 0
  prompt_read field '修改 name/port/password: ' || return 0
  case "$field" in
    name) prompt_read value '新名称: ' || return 0; edit_line_name "$line_id" "$value" ;;
    port) prompt_read value '新端口: ' || return 0; edit_line_port "$line_id" "$value" ;;
    password)
      prompt_read value '新密码（留空自动生成）: ' || return 0
      value=${value:-$(generate_password)}
      rotate_line_password "$line_id" "$value"
      ;;
    *) echo "未知修改项" >&2; return 1 ;;
  esac
}

interactive_delete_line() {
  local line_id
  list_lines
  prompt_read line_id '删除线路 ID: ' || return 0
  delete_line "$line_id"
}

service_journal_since() {
  local since
  since=$("$SYSTEMCTL_BIN" show sing-box -p ActiveEnterTimestamp --value 2>/dev/null || true)
  [ -n "$since" ] && printf '%s\n' "$since" || printf '%s\n' '1 hour ago'
}

filter_recent_errors() {
  grep -Eiv 'accepted (tcp|udp):' | grep -Ei '\[error\]|failed|rejected|refused|no route to host|deadline exceeded|i/o timeout|panic'
}

run_diagnostics() {
  local errors=0 domain port since recent
  echo '[1/8] sing-box'
  "$SING_BOX_BIN" version || errors=$((errors + 1))
  echo '[2/8] 配置'
  "$SING_BOX_BIN" check -c "$CONFIG_FILE" >/dev/null && echo '配置有效' || errors=$((errors + 1))
  echo '[3/8] 服务'
  "$SYSTEMCTL_BIN" is-active --quiet sing-box && echo '服务运行中' || errors=$((errors + 1))
  echo '[4/8] 监听端口'
  while IFS= read -r port; do
    if command -v "$SS_BIN" >/dev/null 2>&1; then
      "$SS_BIN" -H -ltn "sport = :$port" | grep -q . && echo "端口 $port 已监听" || errors=$((errors + 1))
    else
      echo "端口 ${port}（当前环境无 ss，跳过监听检查）"
    fi
  done < <(python3 -c 'import json,sys; [print(x["port"]) for x in json.load(open(sys.argv[1]))["lines"]]' "$STATE_FILE")
  echo '[5/8] 证书'
  if openssl x509 -in "$TLS_DIR/fullchain.pem" -noout -subject -issuer -dates; then
    openssl x509 -checkend 86400 -noout -in "$TLS_DIR/fullchain.pem" >/dev/null || errors=$((errors + 1))
  else errors=$((errors + 1)); fi
  echo '[6/8] 域名与防火墙'
  domain=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["domain"])' "$STATE_FILE")
  domain_points_here "$domain" && echo '域名解析匹配' || errors=$((errors + 1))
  while IFS= read -r port; do firewall_port_is_open "$port" && echo "防火墙端口 $port 可用" || errors=$((errors + 1)); done \
    < <(python3 -c 'import json,sys; [print(x["port"]) for x in json.load(open(sys.argv[1]))["lines"]]' "$STATE_FILE")
  echo '[7/8] 系统资源'
  df -h / | tail -1
  if command -v free >/dev/null 2>&1; then free -h | head -2; else vm_stat 2>/dev/null | head -3 || true; fi
  echo '[8/8] 最近错误日志'
  since=$(service_journal_since)
  recent=$("$JOURNALCTL_BIN" -u sing-box --since "$since" --no-pager 2>/dev/null | filter_recent_errors || true)
  if [ -n "$recent" ]; then printf '%s\n' "$recent"; errors=$((errors + 1)); else echo '未发现错误'; fi
  [ "$errors" -eq 0 ]
}

show_status() {
  "$SYSTEMCTL_BIN" status sing-box --no-pager || true
  list_lines
  openssl x509 -in "$TLS_DIR/fullchain.pem" -noout -subject -issuer -enddate
}

update_sing_box() {
  local backup
  backup=$(mktemp)
  [ -x "$SING_BOX_BIN" ] && cp "$SING_BOX_BIN" "$backup" || : >"$backup"
  if ! install_sing_box || ! "$BIN_DIR/sing-box" check -c "$CONFIG_FILE" || ! "$SYSTEMCTL_BIN" restart sing-box; then
    if [ -s "$backup" ]; then install -m 0755 "$backup" "$BIN_DIR/sing-box"; "$SYSTEMCTL_BIN" restart sing-box || true; fi
    rm -f "$backup"
    return 1
  fi
  rm -f "$backup"
}

uninstall_relay() {
  local confirmation=${ANYTLS_UNINSTALL_CONFIRM:-}
  if [ -z "$confirmation" ]; then prompt_read confirmation '输入 UNINSTALL 确认卸载: ' || return 0; fi
  [ "$confirmation" = UNINSTALL ] || { echo '卸载已取消'; return 1; }
  local ports=
  if [ -f "$STATE_FILE" ]; then
    ports=$(python3 -c 'import json,sys; [print(x["port"]) for x in json.load(open(sys.argv[1]))["lines"]]' "$STATE_FILE")
  fi
  "$SYSTEMCTL_BIN" disable --now anytls-relay-cert-renew.timer >/dev/null 2>&1 || true
  "$SYSTEMCTL_BIN" disable --now sing-box >/dev/null 2>&1 || true
  local port
  while IFS= read -r port; do [ -z "$port" ] || revoke_firewall_port "$port" || true; done <<<"$ports"
  rm -f "$STATE_FILE" "$CONFIG_FILE" "$FW_STATE_FILE" "$INFO_FILE" "$SUB_FILE"
  rm -f "$SYSTEMD_DIR/sing-box.service" "$SYSTEMD_DIR/anytls-relay-cert-renew.service" "$SYSTEMD_DIR/anytls-relay-cert-renew.timer"
  rm -f "$LIBEXEC_DIR/anytls-relay-cert-reload" "$BIN_DIR/sing-box"
  rm -rf "$TLS_DIR" "$ACME_HOME" "$ACME_INSTALL_DIR" "$BACKUP_DIR"
  "$SYSTEMCTL_BIN" daemon-reload >/dev/null 2>&1 || true
  echo 'AnyTLS Relay 已卸载'
}

preflight_check() {
  [ "${EUID:-$(id -u)}" -eq 0 ] || { echo "必须使用 root 运行" >&2; return 1; }
  command -v python3 >/dev/null || { echo "缺少 python3" >&2; return 1; }
  [ -d /run/systemd/system ] || { echo "需要 systemd" >&2; return 1; }
}

main_menu() {
  local choice rc
  while true; do
    echo "AnyTLS Relay v$VERSION"
    menu_text
    prompt_read choice '请选择: ' || return 0
    if main_menu_once "$choice"; then
      :
    else
      rc=$?
      [ "$rc" -eq 2 ] && return 0
      echo "操作失败" >&2
    fi
  done
}

if [ "${ANYTLS_RELAY_LIB_ONLY:-0}" != "1" ]; then
  preflight_check
  main_menu
fi
