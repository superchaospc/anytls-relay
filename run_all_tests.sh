#!/usr/bin/env bash
set -uo pipefail

ROOT=$(cd "$(dirname "$0")" && pwd)
cd "$ROOT"

pass=0
fail=0
skip=0

run_check() {
  local name=$1
  shift
  local output
  output=$(mktemp)
  if "$@" >"$output" 2>&1; then
    printf '  ✓ %s\n' "$name"
    pass=$((pass + 1))
  else
    printf '  ✗ %s\n' "$name"
    sed 's/^/      /' "$output"
    fail=$((fail + 1))
  fi
  rm -f "$output"
}

echo '=== 静态检查 ==='
run_check 'bash -n anytls_deploy.sh' bash -n anytls_deploy.sh
if command -v shellcheck >/dev/null 2>&1; then
  run_check 'shellcheck (error)' shellcheck -S error anytls_deploy.sh run_all_tests.sh
else
  echo '  - shellcheck (跳过: 未安装)'
  skip=$((skip + 1))
fi

echo '=== 测试 ==='
for test_file in tests/test_*.sh; do
  [ "$(basename "$test_file")" = 'test_helpers.sh' ] && continue
  run_check "$(basename "$test_file")" bash "$test_file"
done

printf '=== 总结 ===\n  通过: %s  失败: %s  跳过: %s\n' "$pass" "$fail" "$skip"
[ "$fail" -eq 0 ]
