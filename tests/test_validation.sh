#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
source "$ROOT/tests/test_helpers.sh"
export ANYTLS_RELAY_LIB_ONLY=1
source "$ROOT/anytls_deploy.sh"

validate_domain 'edge.example.com'
assert_command_fails validate_domain '-bad.example.com'
assert_command_fails validate_domain 'bad..example.com'
assert_command_fails validate_domain $'bad\nexample.com'
validate_port 443
validate_port 65535
assert_command_fails validate_port 0
assert_command_fails validate_port 65536
assert_command_fails validate_port 0443
validate_password 'A9_b-7.x~safe'
assert_command_fails validate_password ''
assert_command_fails validate_password $'bad\rpass'

IFS=$'\t' read -r host port user pass < <(parse_socks5_url 'socks5://u%40ser:p%3Aass@[2001:db8::1]:1080')
assert_eq '2001:db8::1' "$host" 'IPv6 host'
assert_eq '1080' "$port" 'SOCKS port'
assert_eq 'u@ser' "$user" 'decoded user'
assert_eq 'p:ass' "$pass" 'decoded password'
assert_command_fails parse_socks5_url 'socks5://user@host:1080'

p=$(generate_password)
[ ${#p} -ge 24 ] || fail 'generated password too short'
validate_password "$p"
