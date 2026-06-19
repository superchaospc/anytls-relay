#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
source "$ROOT/tests/test_helpers.sh"

[ -f "$ROOT/README.md" ] || fail 'README missing'
[ -f "$ROOT/LICENSE" ] || fail 'LICENSE missing'
[ -f "$ROOT/docs/architecture.md" ] || fail 'architecture doc missing'

readme=$(cat "$ROOT/README.md")
for term in '系统要求' 'DNS' 'A/AAAA' 'TCP 80' '快速开始' 'v1.0.1' \
  'Shadowrocket' 'NekoBox' 'v2rayN' 'v2rayNG' 'VPS 直连' 'SOCKS5' \
  '安全组' '证书' '菜单' '更新' '卸载' '故障排查' '安全' '免责声明' 'MIT'; do
  assert_contains "$readme" "$term" "README section $term"
done
assert_contains "$readme" 'superchaospc/anytls-relay/main/anytls_deploy.sh' 'main install URL'
assert_contains "$readme" 'superchaospc/anytls-relay/v1.0.1/anytls_deploy.sh' 'tagged install URL'
assert_contains "$(cat "$ROOT/LICENSE")" 'MIT License' 'MIT text'
