#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
source "$ROOT/tests/test_helpers.sh"
make_test_root
export ANYTLS_RELAY_LIB_ONLY=1 FW_STATE_FILE="$TEST_ROOT/firewall.tsv"
export UFW_BIN="$BIN_DIR/ufw" FIREWALL_CMD_BIN="$BIN_DIR/firewall-cmd"
export NFT_BIN="$BIN_DIR/nft" IPTABLES_BIN="$BIN_DIR/iptables"
source "$ROOT/anytls_deploy.sh"

make_logger() {
  local path=$1
  cat >"$path" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$TEST_ROOT/fw.log"
case "$(basename "$0"):$1" in
  iptables:-C) exit "${FAKE_RULE_EXISTS:-1}" ;;
  firewall-cmd:--query-port=*) exit "${FAKE_RULE_EXISTS:-1}" ;;
esac
exit 0
SH
  chmod +x "$path"
}
make_logger "$UFW_BIN"
make_logger "$FIREWALL_CMD_BIN"
make_logger "$IPTABLES_BIN"

: >"$TEST_ROOT/fw.log"
FIREWALL_BACKEND=iptables apply_firewall_port 8443
assert_contains "$(cat "$TEST_ROOT/fw.log")" '-I INPUT -p tcp --dport 8443 -m comment --comment anytls-relay-managed -j ACCEPT' 'iptables add'
managed_firewall_port iptables 8443
FIREWALL_BACKEND=iptables revoke_firewall_port 8443
assert_contains "$(cat "$TEST_ROOT/fw.log")" '-D INPUT -p tcp --dport 8443 -m comment --comment anytls-relay-managed -j ACCEPT' 'iptables delete'
assert_command_fails managed_firewall_port iptables 8443

: >"$TEST_ROOT/fw.log"
FIREWALL_BACKEND=ufw apply_firewall_port 9443
assert_contains "$(cat "$TEST_ROOT/fw.log")" 'allow 9443/tcp comment anytls-relay-managed' 'ufw add'

: >"$TEST_ROOT/fw.log"
FIREWALL_BACKEND=firewalld apply_firewall_port 10443
assert_contains "$(cat "$TEST_ROOT/fw.log")" '--add-port=10443/tcp' 'firewalld add'
assert_contains "$(cat "$TEST_ROOT/fw.log")" '--runtime-to-permanent' 'firewalld persist'

cat >"$NFT_BIN" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$TEST_ROOT/fw.log"
if [ "$1 $2 $3" = '-j list ruleset' ]; then
  cat <<'JSON'
{"nftables":[{"chain":{"family":"inet","table":"filter","name":"input","type":"filter","hook":"input","policy":"drop"}}]}
JSON
fi
SH
chmod +x "$NFT_BIN"
: >"$TEST_ROOT/fw.log"
FIREWALL_BACKEND=nftables apply_firewall_port 11443
assert_contains "$(cat "$TEST_ROOT/fw.log")" 'add rule inet filter input tcp dport 11443 accept comment anytls-relay-managed' 'nft add'

cat >"$TEST_ROOT/old.json" <<'JSON'
{"schema_version":1,"domain":"edge.example.com","lines":[{"id":"a1b2c3d4e5f6","name":"old","port":443,"password":"secret","outbound":{"type":"direct"}}]}
JSON
cat >"$TEST_ROOT/new.json" <<'JSON'
{"schema_version":1,"domain":"edge.example.com","lines":[{"id":"a1b2c3d4e5f6","name":"new","port":8443,"password":"secret","outbound":{"type":"direct"}}]}
JSON
apply_firewall_port() { echo "add:$1" >>"$TEST_ROOT/reconcile.log"; }
revoke_firewall_port() { echo "del:$1" >>"$TEST_ROOT/reconcile.log"; }
reconcile_firewall "$TEST_ROOT/old.json" "$TEST_ROOT/new.json"
assert_contains "$(cat "$TEST_ROOT/reconcile.log")" 'add:8443' 'reconcile add'
assert_contains "$(cat "$TEST_ROOT/reconcile.log")" 'del:443' 'reconcile delete'
