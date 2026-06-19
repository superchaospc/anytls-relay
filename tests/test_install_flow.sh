#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
source "$ROOT/tests/test_helpers.sh"
make_test_root
export ANYTLS_RELAY_LIB_ONLY=1 ANYTLS_SKIP_LISTEN_CHECK=1
source "$ROOT/anytls_deploy.sh"

install_dependencies() { return 1; }
install_sing_box() { touch "$TEST_ROOT/install-sing-box-called"; }
install_acme_client() { :; }
issue_certificate() { :; }
preflight_check() { :; }
install_candidate_state() { :; }
apply_firewall_port() { :; }
refresh_client_artifacts() { :; }
generate_acme_units() { :; }
show_line_credentials() { :; }
SYSTEMCTL_BIN=true

if install_fresh <<'EOF'
edge.example.com
admin@example.com
Primary
443
direct
EOF
then
  rc=0
else
  rc=$?
fi

[ "$rc" -ne 0 ] || fail 'install_fresh should return failure when dependency installation fails'
[ ! -e "$TEST_ROOT/install-sing-box-called" ] || fail 'install_fresh continued after dependency installation failed'
