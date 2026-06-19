#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
VERSION=${1:-1.13.13}
[ "$VERSION" = "1.13.13" ] || { echo "unsupported test version" >&2; exit 1; }

os=$(uname -s)
arch=$(uname -m)
case "$os/$arch" in
  Linux/x86_64) platform=linux-amd64; expected=bb99cabf47694625db421ee17898f36cdc1f9c2cb5decf65b12bac8d8437e842 ;;
  Linux/aarch64|Linux/arm64) platform=linux-arm64; expected=d7fab87b921933eb281d8ee7bd5377cdd8228089f1f7c807c9363a6a2329286c ;;
  Darwin/x86_64) platform=darwin-amd64; expected=477afd64ad7751214f01338ba244265ecc223966ddb58214963f526dca7f424e ;;
  Darwin/arm64) platform=darwin-arm64; expected=4ac414d4ede9ec21bc79d8ccf40b4679429203b9e06ad96d2d8d34c0fe940558 ;;
  *) echo "unsupported test platform: $os/$arch" >&2; exit 1 ;;
esac

cache="$ROOT/.tmp/sing-box-$VERSION-$platform"
mkdir -p "$ROOT/.tmp"
if [ -x "$cache" ] && "$cache" version 2>/dev/null | grep -q "sing-box version $VERSION"; then
  printf '%s\n' "$cache"
  exit 0
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
archive="$tmp/sing-box.tar.gz"
url="https://github.com/SagerNet/sing-box/releases/download/v$VERSION/sing-box-$VERSION-$platform.tar.gz"
curl -fL --retry 3 --connect-timeout 10 --max-time 300 -o "$archive" "$url"
actual=$(shasum -a 256 "$archive" | awk '{print $1}')
[ "$actual" = "$expected" ] || { echo "sing-box checksum mismatch" >&2; exit 1; }
tar -xzf "$archive" -C "$tmp"
binary=$(find "$tmp" -type f -name sing-box | head -1)
[ -n "$binary" ] || { echo "sing-box binary missing" >&2; exit 1; }
install -m 0755 "$binary" "$cache"
"$cache" version | grep -q "sing-box version $VERSION"
printf '%s\n' "$cache"
