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
