#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
source "$ROOT/tests/test_helpers.sh"
export ANYTLS_RELAY_LIB_ONLY=1
source "$ROOT/anytls_deploy.sh"

got=$(build_anytls_uri 'p@ss:word' 'edge.example.com' 443 'edge.example.com' '住宅 日本')
assert_eq 'anytls://p%40ss%3Aword@edge.example.com:443/?sni=edge.example.com#%E4%BD%8F%E5%AE%85%20%E6%97%A5%E6%9C%AC' "$got" 'domain URI'
got=$(build_anytls_uri 'secret' '2001:db8::1' 9443 'edge.example.com' 'IPv6')
assert_eq 'anytls://secret@[2001:db8::1]:9443/?sni=edge.example.com#IPv6' "$got" 'IPv6 URI'
case "$got" in *insecure*) fail 'ACME URI must not contain insecure';; esac
