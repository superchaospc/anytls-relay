#!/usr/bin/env bash
set -euo pipefail

generate_local_tls() {
  local directory=$1 domain=$2
  mkdir -p "$directory"
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj '/CN=AnyTLS Test CA' \
    -keyout "$directory/ca.key" -out "$directory/ca.pem" >/dev/null 2>&1
  openssl req -newkey rsa:2048 -nodes -subj "/CN=$domain" \
    -keyout "$directory/server.key" -out "$directory/server.csr" >/dev/null 2>&1
  printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$domain" >"$directory/server.ext"
  openssl x509 -req -days 2 -in "$directory/server.csr" -CA "$directory/ca.pem" \
    -CAkey "$directory/ca.key" -CAcreateserial -extfile "$directory/server.ext" \
    -out "$directory/server.pem" >/dev/null 2>&1
  chmod 600 "$directory/ca.key" "$directory/server.key"
}
