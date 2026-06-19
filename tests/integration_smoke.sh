#!/usr/bin/env bash
set -euo pipefail

[ "${RUN_INTEGRATION:-0}" = 1 ] || { echo 'integration skipped (set RUN_INTEGRATION=1)'; exit 0; }
ROOT=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
pids=()
cleanup() {
  local pid
  for pid in "${pids[@]:-}"; do kill "$pid" >/dev/null 2>&1 || true; done
  for pid in "${pids[@]:-}"; do wait "$pid" >/dev/null 2>&1 || true; done
  rm -rf "$tmp"
}
trap cleanup EXIT

[ -f "$ROOT/tests/helpers/local_tls.sh" ] || { echo 'missing local TLS helper' >&2; exit 1; }
source "$ROOT/tests/helpers/local_tls.sh"
generate_local_tls "$tmp/tls" edge.example.test
sing_box=$("$ROOT/tests/helpers/get_sing_box.sh" 1.13.13)

free_port() {
  python3 - <<'PY'
import socket
s=socket.socket(); s.bind(('127.0.0.1',0)); print(s.getsockname()[1]); s.close()
PY
}
server_port=$(free_port)
socks_port=$(free_port)
http_port=$(free_port)

cat >"$tmp/server.json" <<JSON
{"inbounds":[{"type":"anytls","tag":"in","listen":"127.0.0.1","listen_port":$server_port,"users":[{"name":"smoke","password":"smoke-secret"}],"tls":{"enabled":true,"server_name":"edge.example.test","certificate_path":"$tmp/tls/server.pem","key_path":"$tmp/tls/server.key"}}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}
JSON
cat >"$tmp/client.json" <<JSON
{"inbounds":[{"type":"mixed","tag":"mixed","listen":"127.0.0.1","listen_port":$socks_port}],"outbounds":[{"type":"anytls","tag":"proxy","server":"127.0.0.1","server_port":$server_port,"password":"smoke-secret","tls":{"enabled":true,"server_name":"edge.example.test","certificate_path":"$tmp/tls/ca.pem"}}],"route":{"final":"proxy"}}
JSON

"$sing_box" check -c "$tmp/server.json"
"$sing_box" check -c "$tmp/client.json"
python3 -m http.server "$http_port" --bind 127.0.0.1 --directory "$tmp" >"$tmp/http.log" 2>&1 & pids+=("$!")
"$sing_box" run -c "$tmp/server.json" >"$tmp/server.log" 2>&1 & pids+=("$!")
"$sing_box" run -c "$tmp/client.json" >"$tmp/client.log" 2>&1 & pids+=("$!")

for _ in 1 2 3 4 5 6 7 8 9 10; do
  if curl -fsS --max-time 2 --socks5-hostname "127.0.0.1:$socks_port" "http://127.0.0.1:$http_port/server.json" >"$tmp/result" 2>/dev/null; then break; fi
  sleep 0.5
done
grep -q '"type":"anytls"' "$tmp/result" || {
  cat "$tmp/server.log" "$tmp/client.log" >&2
  exit 1
}
echo 'integration: AnyTLS proxied HTTP request passed'
