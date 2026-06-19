#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
source "$ROOT/tests/test_helpers.sh"
make_test_root
export ANYTLS_RELAY_LIB_ONLY=1 ANYTLS_RELAY_TESTING=1
source "$ROOT/anytls_deploy.sh"

assert_eq amd64 "$(map_arch x86_64)" 'x86 mapping'
assert_eq arm64 "$(map_arch aarch64)" 'arm mapping'
assert_command_fails map_arch armv7l

IFS=$'\t' read -r archive expected url < <(sing_box_archive_info amd64)
assert_eq 'sing-box-1.13.13-linux-amd64.tar.gz' "$archive" 'amd64 archive'
assert_eq 'bb99cabf47694625db421ee17898f36cdc1f9c2cb5decf65b12bac8d8437e842' "$expected" 'amd64 checksum'
assert_contains "$url" '/v1.13.13/' 'pinned URL'

generate_systemd_unit "$TEST_ROOT/sing-box.service"
unit=$(cat "$TEST_ROOT/sing-box.service")
assert_contains "$unit" 'User=root' 'unit user'
assert_contains "$unit" 'ExecStart=/usr/local/bin/sing-box run -c /etc/sing-box/config.json' 'unit exec'
assert_contains "$unit" 'NoNewPrivileges=true' 'unit hardening'

cat >"$TEST_ROOT/os-release" <<'EOF'
ID=debian
VERSION_ID="12"
EOF
cat >"$BIN_DIR/apt-get" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$TEST_ROOT/pkg.log"
SH
chmod +x "$BIN_DIR/apt-get"
OS_RELEASE_FILE="$TEST_ROOT/os-release" APT_GET_BIN="$BIN_DIR/apt-get" install_dependencies
pkg=$(cat "$TEST_ROOT/pkg.log")
assert_contains "$pkg" 'update' 'apt update'
assert_contains "$pkg" 'install --no-install-recommends' 'minimal apt install'
case "$pkg" in *upgrade*|*dist-upgrade*) fail 'full upgrade must not run';; esac

printf 'corrupt' >"$TEST_ROOT/corrupt.tar.gz"
assert_command_fails install_sing_box_from_archive "$TEST_ROOT/corrupt.tar.gz" deadbeef amd64
[ ! -e "$BIN_DIR/sing-box" ] || fail 'corrupt archive installed a binary'
