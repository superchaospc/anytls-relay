# AnyTLS Relay One-Click Deployment Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build, test, document, and publish `superchaospc/anytls-relay` v1.0.0 as a one-click AnyTLS direct/SOCKS5 relay manager with one fixed egress per inbound port.

**Architecture:** One root-run sing-box v1.13.13 systemd service owns multiple AnyTLS inbounds that share one ACME certificate. A root-only JSON state file is rendered into a candidate sing-box config; every mutation validates, atomically installs, health-checks, and rolls back before reconciling project-owned firewall rules and client artifacts.

**Tech Stack:** Bash 4+, Python 3 standard library for safe JSON/URI helpers, sing-box v1.13.13, acme.sh 3.1.3, systemd, UFW/firewalld/nftables/iptables, ShellCheck, Git, GitHub CLI.

---

## Locked Constants and Interfaces

- Repository: `superchaospc/anytls-relay`, public, default branch `main`, MIT.
- Release: annotated tag and non-draft release `v1.0.0`.
- Main executable: `anytls_deploy.sh`; test sourcing uses `ANYTLS_RELAY_LIB_ONLY=1`.
- sing-box archives:
  - amd64: `sing-box-1.13.13-linux-amd64.tar.gz`, SHA-256 `bb99cabf47694625db421ee17898f36cdc1f9c2cb5decf65b12bac8d8437e842`
  - arm64: `sing-box-1.13.13-linux-arm64.tar.gz`, SHA-256 `d7fab87b921933eb281d8ee7bd5377cdd8228089f1f7c807c9363a6a2329286c`
  - Darwin test helper amd64: SHA-256 `477afd64ad7751214f01338ba244265ecc223966ddb58214963f526dca7f424e`
  - Darwin test helper arm64: SHA-256 `4ac414d4ede9ec21bc79d8ccf40b4679429203b9e06ad96d2d8d34c0fe940558`
- acme.sh archive: `3.1.3.tar.gz`, SHA-256 `efd12b265252f8875269960b6b31830731ccce2b3e6ff8e7ecfbee21fde35ab4`.
- State schema version: `1`; immutable line IDs match `^[a-f0-9]{12}$`.
- Service: `sing-box.service`; config: `/etc/sing-box/config.json`.
- State: `/etc/anytls-relay/state.json`; backups: `/var/backups/anytls-relay`.
- TLS: `/etc/anytls-relay/tls/fullchain.pem` and `/etc/anytls-relay/tls/private.key`.
- Client files: `/root/anytls_nodes.txt` and `/root/anytls_subscription.txt`.
- ACME timer: `anytls-relay-cert-renew.timer`.
- Managed firewall comment: `anytls-relay-managed`.
- URI format: `anytls://<percent-encoded-password>@<host>:<port>/?sni=<percent-encoded-domain>#<percent-encoded-name>`; `insecure` is never emitted for ACME certificates.

## File Responsibility Map

- `anytls_deploy.sh`: constants, validation, state/config generation, transactional install, dependency/core/ACME/firewall operations, artifacts, diagnostics, menu.
- `run_all_tests.sh`: one stable local/CI entry point for syntax, ShellCheck, and all test files.
- `tests/test_helpers.sh`: isolated temp environment, assertions, fake executables, teardown.
- `tests/helpers/get_sing_box.sh`: download the pinned host-compatible test binary with a locked checksum.
- `tests/test_validation.sh`: domain/port/password/SOCKS input and secure password generation.
- `tests/test_uri.sh`: standards-compliant AnyTLS URI generation.
- `tests/test_config.sh`: state validation and sing-box config rendering/routing.
- `tests/test_transaction.sh`: atomic write, backup bounds, restart health, rollback permissions.
- `tests/test_install_core.sh`: OS/arch mapping, pinned URL/checksum, verified extraction and unit generation.
- `tests/test_acme.sh`: DNS ownership, port 80 refusal, issue/install/renew hook and cleanup.
- `tests/test_firewall.sh`: exact add/remove semantics for every supported backend.
- `tests/test_artifacts.sh`: inventory, subscription, QR redaction/reveal behavior.
- `tests/test_lifecycle.sh`: add/edit/delete/menu flows and zero-line protection.
- `tests/test_diagnostics.sh`: status checks, current-start log filtering, secret redaction, update/uninstall.
- `tests/integration_smoke.sh`: Linux-only local-CA AnyTLS client/server data-path and uninstall smoke test.
- `.github/workflows/test.yml`: Ubuntu ShellCheck and offline suite.
- `README.md`: Chinese-first user documentation with English summary.
- `docs/architecture.md`: state schema, transaction and recovery internals.
- `LICENSE`: MIT text.

### Task 1: Establish the executable and test harness

**Files:**
- Create: `anytls_deploy.sh`
- Create: `run_all_tests.sh`
- Create: `tests/test_helpers.sh`
- Create: `tests/test_bootstrap.sh`

- [ ] **Step 1: Write the failing bootstrap test**

```bash
#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
source "$ROOT/tests/test_helpers.sh"

export ANYTLS_RELAY_LIB_ONLY=1
source "$ROOT/anytls_deploy.sh"

assert_eq "1.0.0" "$VERSION" "version"
assert_eq "/etc/anytls-relay/state.json" "$STATE_FILE" "state path"
assert_eq "anytls-relay-managed" "$FW_COMMENT" "firewall marker"
assert_command_fails preflight_check </dev/null
```

Create `tests/test_helpers.sh` with these complete primitives:

```bash
#!/usr/bin/env bash
set -euo pipefail

fail() { echo "FAIL: $*" >&2; exit 1; }
assert_eq() { [ "$1" = "$2" ] || fail "$3: expected [$1], got [$2]"; }
assert_contains() { case "$1" in *"$2"*) ;; *) fail "$3: [$2] not found";; esac; }
assert_file_mode() { assert_eq "$2" "$(stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1")" "$3"; }
assert_command_fails() { if "$@"; then fail "command unexpectedly passed: $*"; fi; }
make_test_root() {
  TEST_ROOT=$(mktemp -d)
  export TEST_ROOT STATE_FILE="$TEST_ROOT/state.json" CONFIG_FILE="$TEST_ROOT/config.json"
  export BACKUP_DIR="$TEST_ROOT/backups" TLS_DIR="$TEST_ROOT/tls"
  export INFO_FILE="$TEST_ROOT/nodes.txt" SUB_FILE="$TEST_ROOT/subscription.txt"
  export SYSTEMD_DIR="$TEST_ROOT/systemd" BIN_DIR="$TEST_ROOT/bin"
  mkdir -p "$BACKUP_DIR" "$TLS_DIR" "$SYSTEMD_DIR" "$BIN_DIR"
}
cleanup_test_root() { [ -z "${TEST_ROOT:-}" ] || rm -rf "$TEST_ROOT"; }
trap cleanup_test_root EXIT
```

- [ ] **Step 2: Run the test and verify RED**

Run: `bash tests/test_bootstrap.sh`

Expected: failure while sourcing missing `anytls_deploy.sh`.

- [ ] **Step 3: Implement the minimal guarded executable and runner**

`anytls_deploy.sh` begins with:

```bash
#!/usr/bin/env bash
set -euo pipefail
umask 077

VERSION="1.0.0"
STATE_FILE="${STATE_FILE:-/etc/anytls-relay/state.json}"
CONFIG_FILE="${CONFIG_FILE:-/etc/sing-box/config.json}"
BACKUP_DIR="${BACKUP_DIR:-/var/backups/anytls-relay}"
TLS_DIR="${TLS_DIR:-/etc/anytls-relay/tls}"
INFO_FILE="${INFO_FILE:-/root/anytls_nodes.txt}"
SUB_FILE="${SUB_FILE:-/root/anytls_subscription.txt}"
SYSTEMD_DIR="${SYSTEMD_DIR:-/etc/systemd/system}"
BIN_DIR="${BIN_DIR:-/usr/local/bin}"
FW_COMMENT="anytls-relay-managed"
SING_BOX_BIN="${SING_BOX_BIN:-/usr/local/bin/sing-box}"

preflight_check() {
  [ "${EUID:-$(id -u)}" -eq 0 ] || { echo "必须使用 root 运行" >&2; return 1; }
  command -v python3 >/dev/null || { echo "缺少 python3" >&2; return 1; }
  [ -d /run/systemd/system ] || { echo "需要 systemd" >&2; return 1; }
}

main_menu() { echo "AnyTLS Relay v$VERSION"; }

if [ "${ANYTLS_RELAY_LIB_ONLY:-0}" != "1" ]; then
  preflight_check
  main_menu
fi
```

`run_all_tests.sh` discovers `tests/test_*.sh` in lexical order, runs `bash -n anytls_deploy.sh`, runs `shellcheck -S error` when installed, counts pass/fail, and exits non-zero on any failure.

- [ ] **Step 4: Verify GREEN**

Run: `bash tests/test_bootstrap.sh && bash run_all_tests.sh`

Expected: bootstrap passes; runner reports zero failures.

- [ ] **Step 5: Commit**

```bash
git add anytls_deploy.sh run_all_tests.sh tests/test_helpers.sh tests/test_bootstrap.sh
git commit -m "test: establish AnyTLS relay harness"
```

### Task 2: Validate user input and generate credentials

**Files:**
- Modify: `anytls_deploy.sh`
- Create: `tests/test_validation.sh`

- [ ] **Step 1: Write failing validation tests**

Test these exact cases in `tests/test_validation.sh`:

```bash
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
```

- [ ] **Step 2: Verify RED**

Run: `bash tests/test_validation.sh`

Expected: `validate_domain: command not found`.

- [ ] **Step 3: Implement strict validators and parser**

Add Bash `validate_port`, `validate_password`, and `generate_password` functions. Use Python standard-library `urllib.parse.urlsplit` in `parse_socks5_url`; require scheme `socks5`, hostname, port, username, and password, reject decoded control characters, and print four tab-separated fields. Use `python3 -c 'import secrets; print(secrets.token_urlsafe(24))'` for passwords. Domain validation lowercases input, enforces total length 253, label length 1–63, alphanumeric label edges, and at least one dot.

- [ ] **Step 4: Verify GREEN**

Run: `bash tests/test_validation.sh && bash run_all_tests.sh`

Expected: all tests pass.

- [ ] **Step 5: Commit**

```bash
git add anytls_deploy.sh tests/test_validation.sh
git commit -m "feat: validate relay inputs"
```

### Task 3: Generate interoperable AnyTLS URIs

**Files:**
- Modify: `anytls_deploy.sh`
- Create: `tests/test_uri.sh`

- [ ] **Step 1: Write the failing URI test**

```bash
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
```

- [ ] **Step 2: Verify RED**

Run: `bash tests/test_uri.sh`

Expected: `build_anytls_uri: command not found`.

- [ ] **Step 3: Implement the URI builder**

Use one Python `urllib.parse.quote` helper with `safe='-._~'` for password and fragment, `safe='.-_'` for SNI, and `ipaddress.ip_address` to bracket IPv6. Always include the explicit port and slash before `?`, matching the official AnyTLS URI specification.

- [ ] **Step 4: Verify GREEN and commit**

Run: `bash tests/test_uri.sh && bash run_all_tests.sh`

```bash
git add anytls_deploy.sh tests/test_uri.sh
git commit -m "feat: generate AnyTLS share links"
```

### Task 4: Define state and render sing-box configuration

**Files:**
- Modify: `anytls_deploy.sh`
- Create: `tests/test_config.sh`

- [ ] **Step 1: Write a failing state-to-config test**

Create a state fixture with one direct and one SOCKS5 line, invoke `render_config "$state" "$config"`, then assert with Python:

```python
import json, os
c = json.load(open(os.environ['CONFIG_FILE']))
assert c['inbounds'][0]['type'] == 'anytls'
assert c['inbounds'][0]['listen'] == '::'
assert c['inbounds'][0]['listen_port'] == 443
assert c['inbounds'][0]['tls']['certificate_path'].endswith('/fullchain.pem')
assert c['inbounds'][1]['listen_port'] == 8443
assert c['outbounds'][0] == {'type': 'direct', 'tag': 'out-a1b2c3d4e5f6'}
assert c['outbounds'][1]['type'] == 'socks'
assert c['outbounds'][1]['server'] == 'res.example.net'
assert c['route']['rules'][0] == {
    'inbound': ['in-a1b2c3d4e5f6'], 'action': 'route',
    'outbound': 'out-a1b2c3d4e5f6'
}
assert c['route']['final'] == 'direct-fallback'
```

Also assert rejection of schema versions other than `1`, duplicate IDs, duplicate ports, invalid outbound type, missing SOCKS5 credentials, and unknown top-level keys.

- [ ] **Step 2: Verify RED**

Run: `bash tests/test_config.sh`

Expected: missing `render_config`.

- [ ] **Step 3: Implement state validation and rendering**

Implement `validate_state` and `render_config` with an embedded Python program. The canonical state is:

```json
{
  "schema_version": 1,
  "domain": "edge.example.com",
  "lines": [
    {
      "id": "a1b2c3d4e5f6",
      "name": "VPS-Direct",
      "port": 443,
      "password": "generated-secret",
      "outbound": {"type": "direct"}
    },
    {
      "id": "b1c2d3e4f5a6",
      "name": "Residential-JP",
      "port": 8443,
      "password": "generated-secret-2",
      "outbound": {
        "type": "socks5", "server": "res.example.net", "server_port": 1080,
        "username": "user", "password": "pass"
      }
    }
  ]
}
```

Render `log`, `inbounds`, `outbounds`, and `route`. Every line creates `in-<id>` and `out-<id>` tags. Add one `{"type":"direct","tag":"direct-fallback"}` outbound. Each AnyTLS inbound has one user named `line-<id>`, its line password, and TLS with `enabled`, `server_name`, `certificate_path`, and `key_path`. Each route rule uses `action: route` and the line's exact outbound tag.

- [ ] **Step 4: Validate against a real pinned sing-box binary**

Run:

```bash
bash tests/test_config.sh
./tests/helpers/get_sing_box.sh 1.13.13
SING_BOX_BIN="$PWD/.tmp/sing-box" bash tests/test_config.sh --real-check
bash run_all_tests.sh
```

Expected: Python assertions pass and `sing-box check -c <candidate>` exits 0.

`tests/helpers/get_sing_box.sh` maps `Linux/Darwin` plus `x86_64/amd64/arm64/aarch64` to the four locked archives, rejects all other platforms, downloads to `.tmp`, verifies the matching locked SHA-256, extracts the single `sing-box` executable, and refuses to replace an existing cached binary whose `sing-box version` is not `1.13.13`.

- [ ] **Step 5: Commit**

```bash
git add anytls_deploy.sh tests/test_config.sh tests/helpers/get_sing_box.sh
git commit -m "feat: render sing-box AnyTLS routes"
```

### Task 5: Implement transactional state/config installation

**Files:**
- Modify: `anytls_deploy.sh`
- Create: `tests/test_transaction.sh`

- [ ] **Step 1: Write failing rollback tests**

Use fake `sing-box` and `systemctl` commands to assert:

1. Invalid candidate config leaves active state/config byte-identical.
2. Successful validation installs both files with mode `600`.
3. Restart failure restores both prior files and permissions.
4. At most five timestamped backup generations remain.
5. An interrupt before atomic rename removes temporary files.

The test fake accepts `check -c`, and fake systemctl behavior is selected through `FAKE_SYSTEMCTL_RESTART_RC` and `FAKE_SYSTEMCTL_ACTIVE_RC`.

- [ ] **Step 2: Verify RED**

Run: `bash tests/test_transaction.sh`

Expected: missing `install_candidate_state`.

- [ ] **Step 3: Implement the transaction**

Add these functions with explicit return codes:

```bash
create_candidate_state   # copies supplied JSON into same-filesystem temp file
validate_candidate      # validate_state, render_config, sing-box check
backup_active_files     # timestamp + random suffix; preserve mode; prune to five
atomic_install_file     # chmod 600 then mv on same filesystem
restart_and_healthcheck # restart, is-active, listening-port verification
restore_backup          # restore state/config, chmod 600, restart old service
install_candidate_state # orchestrates all of the above under cleanup trap
```

Do not alter firewall or artifacts inside this transaction. Return success only after service health passes.

- [ ] **Step 4: Verify GREEN and commit**

Run: `bash tests/test_transaction.sh && bash run_all_tests.sh`

```bash
git add anytls_deploy.sh tests/test_transaction.sh
git commit -m "feat: install configs atomically with rollback"
```

### Task 6: Install dependencies and the pinned sing-box core safely

**Files:**
- Modify: `anytls_deploy.sh`
- Create: `tests/test_install_core.sh`

- [ ] **Step 1: Write failing installer tests**

Assert `map_arch x86_64` returns `amd64`, `map_arch aarch64` returns `arm64`, and unsupported `armv7l` fails. Assert exact URLs and hashes from “Locked Constants.” Feed a corrupt archive and confirm no binary replacement. Feed a valid fixture archive and confirm the binary is executable and the generated unit contains:

```ini
[Unit]
Description=AnyTLS Relay (sing-box)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
ExecStart=/usr/local/bin/sing-box run -c /etc/sing-box/config.json
Restart=on-failure
RestartSec=3s
LimitNOFILE=1048576
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true

[Install]
WantedBy=multi-user.target
```

Also fake `/etc/os-release` and package managers. Assert Debian/Ubuntu runs `apt-get update` plus `apt-get install --no-install-recommends ca-certificates curl python3 openssl tar iproute2 socat qrencode`, AlmaLinux/Rocky runs `dnf install -y ca-certificates curl python3 openssl tar iproute socat qrencode`, and no supported path runs `upgrade`, `dist-upgrade`, or `groupinstall`. Missing optional `qrencode` prints a warning while missing `python3`, `curl`, `openssl`, `tar`, `ss`, or `socat` fails preflight.

- [ ] **Step 2: Verify RED**

Run: `bash tests/test_install_core.sh`

Expected: missing `install_sing_box`.

- [ ] **Step 3: Implement verified download and installation**

Implement `detect_supported_os`, `install_dependencies`, and `map_arch` before the core installer. Use `curl -fL --retry 3 --connect-timeout 10 --max-time 300`, download to a temp directory, verify with `sha256sum` or `shasum -a 256`, extract only the expected binary path, run `sing-box version`, then atomically replace the installed binary. Generate the unit exactly as tested, call `systemctl daemon-reload`, and enable without starting until a valid config exists.

- [ ] **Step 4: Verify GREEN and commit**

Run: `bash tests/test_install_core.sh && bash run_all_tests.sh`

```bash
git add anytls_deploy.sh tests/test_install_core.sh
git commit -m "feat: install verified sing-box core"
```

### Task 7: Issue and renew ACME certificates through HTTP-01

**Files:**
- Modify: `anytls_deploy.sh`
- Create: `tests/test_acme.sh`

- [ ] **Step 1: Write failing ACME tests**

Cover:

- `domain_points_here` succeeds when a resolved A or AAAA address intersects validated public server addresses.
- DNS mismatch fails before ACME invocation.
- `port_80_available` fails when `ss -H -ltn sport = :80` returns a listener and never calls `systemctl stop`.
- Corrupt acme.sh archive is rejected.
- A restrictive local firewall opens TCP 80 with the project marker only for issuance and removes that temporary rule on both success and failure; a pre-existing port-80 rule remains.
- Issue command includes `--issue --standalone --domain edge.example.com --keylength ec-256 --server letsencrypt`.
- Install command includes `--install-cert --domain edge.example.com --ecc`, exact key/fullchain paths, and reload command `/usr/local/libexec/anytls-relay-cert-reload`.
- A failed issue leaves both TLS destination files absent or unchanged.
- Timer unit uses `OnCalendar=daily`, `RandomizedDelaySec=1h`, and `Persistent=true`.

- [ ] **Step 2: Verify RED**

Run: `bash tests/test_acme.sh`

Expected: missing `issue_certificate`.

- [ ] **Step 3: Implement pinned acme.sh and controlled renewal**

Install verified acme.sh 3.1.3 under `/opt/anytls-relay/acme.sh`. Keep its home at `/etc/anytls-relay/acme`. Register the account with the prompted email, issue the ECC certificate, and install it to temporary TLS paths before atomic replacement. Add narrowly scoped `open_http01_firewall` / `close_http01_firewall` helpers that record whether this invocation added an exact marked TCP-80 rule and remove only that rule in a trap; Task 8 refactors their backend primitives into the general port reconciler. Create `/usr/local/libexec/anytls-relay-cert-reload` that runs `openssl x509 -checkend 86400 -noout`, sets TLS files to `600`, runs `sing-box check`, and `systemctl try-restart sing-box`.

Create `anytls-relay-cert-renew.service` with:

```ini
[Service]
Type=oneshot
ExecStart=/opt/anytls-relay/acme.sh/acme.sh --cron --home /etc/anytls-relay/acme --config-home /etc/anytls-relay/acme
```

Create the tested timer and enable it with `systemctl enable --now anytls-relay-cert-renew.timer` only after initial issuance succeeds.

- [ ] **Step 4: Verify GREEN and commit**

Run: `bash tests/test_acme.sh && bash run_all_tests.sh`

```bash
git add anytls_deploy.sh tests/test_acme.sh
git commit -m "feat: manage HTTP-01 ACME certificates"
```

### Task 8: Manage exact project-owned firewall rules

**Files:**
- Modify: `anytls_deploy.sh`
- Create: `tests/test_firewall.sh`

- [ ] **Step 1: Write failing backend tests**

For each backend, fake command output and assert idempotent add/remove:

- UFW: `ufw allow 8443/tcp comment anytls-relay-managed`; delete only the exact matching numbered rule.
- firewalld: add/remove `8443/tcp` in the active default zone and call `--runtime-to-permanent` only after a change.
- nftables: parse `nft -j -a list ruleset`, select an input base chain with hook `input`, respect accept policy, and add `tcp dport 8443 accept comment "anytls-relay-managed"`; remove only the matching handle/comment/port.
- iptables: `-C/-I/-D INPUT -p tcp --dport 8443 -m comment --comment anytls-relay-managed -j ACCEPT`; never flush or rewrite unrelated rules.
- No active firewall: report that the OS firewall needs no change.

Explicitly test that port 8443 is not confused with ranges, sets, or port 84430.

- [ ] **Step 2: Verify RED**

Run: `bash tests/test_firewall.sh`

Expected: missing `apply_firewall_port`.

- [ ] **Step 3: Implement detection and exact reconciliation**

Add `detect_firewall_backend`, `apply_firewall_port`, `revoke_firewall_port`, and `reconcile_firewall old_state new_state`. Reconciliation computes port set differences with Python and runs only after a successful config transaction. Persistence must not overwrite `/etc/nftables.conf`; if safe persistence is unavailable, print the exact manual persistence command and retain runtime success.

- [ ] **Step 4: Verify GREEN and commit**

Run: `bash tests/test_firewall.sh && bash run_all_tests.sh`

```bash
git add anytls_deploy.sh tests/test_firewall.sh
git commit -m "feat: reconcile managed firewall ports"
```

### Task 9: Generate root-only client artifacts and QR output

**Files:**
- Modify: `anytls_deploy.sh`
- Create: `tests/test_artifacts.sh`

- [ ] **Step 1: Write failing artifact tests**

Given two state lines, assert inventory contains names, ports, outbound summaries, and complete URIs; subscription decodes to exactly two newline-separated URIs; both files are mode `600`; the default list command shows `secr…cret` rather than the complete secret; `show_line_credentials <id>` prints the full URI and invokes fake `qrencode -t ANSIUTF8` once.

- [ ] **Step 2: Verify RED**

Run: `bash tests/test_artifacts.sh`

Expected: missing `refresh_client_artifacts`.

- [ ] **Step 3: Implement artifacts and reveal behavior**

Add `redact_secret`, `refresh_client_artifacts`, `list_lines`, `ensure_qrencode`, and `show_line_credentials`. Write inventory and subscription through temp files plus atomic rename. Support GNU `base64 -w0` and BSD `base64` through a Python base64 fallback so output is cross-platform in tests.

- [ ] **Step 4: Verify GREEN and commit**

Run: `bash tests/test_artifacts.sh && bash run_all_tests.sh`

```bash
git add anytls_deploy.sh tests/test_artifacts.sh
git commit -m "feat: publish AnyTLS client artifacts"
```

### Task 10: Implement line lifecycle operations and interactive menu

**Files:**
- Modify: `anytls_deploy.sh`
- Create: `tests/test_lifecycle.sh`

- [ ] **Step 1: Write failing lifecycle tests**

Use a temp state and fake transaction/firewall/artifact functions to assert:

- `add_direct_line` creates a 12-hex ID, generated password, unique port, and direct outbound.
- `add_socks_line` preserves percent-decoded authenticated SOCKS5 fields.
- Editing a name does not change the immutable ID or tags.
- Editing a port rejects OS listeners and state duplicates.
- Rotating a password changes only that line and refreshes artifacts.
- Deleting one of two lines removes its firewall port after transaction success.
- Deleting the only line fails and points to uninstall.
- EOF at every `prompt_read` exits cleanly without mutation.
- Menu choices 1–11 dispatch to the documented operation.

- [ ] **Step 2: Verify RED**

Run: `bash tests/test_lifecycle.sh`

Expected: missing `add_direct_line`.

- [ ] **Step 3: Implement one shared mutation pipeline**

Add `mutate_state <python-operation>`, which copies current state to a candidate, applies exactly one Python mutation, calls `install_candidate_state`, then `reconcile_firewall` and `refresh_client_artifacts`. Implement install, add, edit, rotate, delete, and menu functions on top of it. All prompts use `prompt_read`; EOF prints “输入流已结束，操作取消” and exits 0.

Fresh install order is dependencies → verified sing-box → verified ACME → initial candidate state → config check/start → firewall → artifacts → timer. A failure invokes cleanup for only resources created during that attempt.

- [ ] **Step 4: Verify GREEN and commit**

Run: `bash tests/test_lifecycle.sh && bash run_all_tests.sh`

```bash
git add anytls_deploy.sh tests/test_lifecycle.sh
git commit -m "feat: manage AnyTLS relay lines"
```

### Task 11: Add diagnostics, core update, and safe uninstall

**Files:**
- Modify: `anytls_deploy.sh`
- Create: `tests/test_diagnostics.sh`

- [ ] **Step 1: Write failing operational tests**

Assert diagnostics check binary/version, config, systemd state, every listen port, certificate SAN/issuer/expiry, DNS intersection, firewall ports, SOCKS TCP reachability, disk/memory, and journal errors since the current service `ActiveEnterTimestamp`. Filter successful access lines before matching `[error]`, `failed`, `rejected`, `refused`, `no route to host`, `deadline exceeded`, `i/o timeout`, or `panic`.

Assert update rejects unverified versions, preserves the old binary on `version` or config-check failure, and restores it if restart fails. Assert uninstall removes only listed project files, units/timer, project-owned ports, and the sing-box service; it does not remove Python, curl, qrencode, firewall packages, unrelated rules, or acme.sh account data outside `/etc/anytls-relay` and `/opt/anytls-relay`.

- [ ] **Step 2: Verify RED**

Run: `bash tests/test_diagnostics.sh`

Expected: missing `run_diagnostics`.

- [ ] **Step 3: Implement operational functions**

Add `service_journal_since`, `filter_recent_errors`, `run_diagnostics`, `update_sing_box`, and `uninstall_relay`. Require typed confirmation `UNINSTALL` before deletion. Stop/disable project units before removing files, revoke exact firewall ports from saved state, run daemon-reload, and print any paths that could not be removed.

- [ ] **Step 4: Verify GREEN and commit**

Run: `bash tests/test_diagnostics.sh && bash run_all_tests.sh`

```bash
git add anytls_deploy.sh tests/test_diagnostics.sh
git commit -m "feat: diagnose update and uninstall relay"
```

### Task 12: Add CI and Linux integration smoke coverage

**Files:**
- Create: `.github/workflows/test.yml`
- Create: `tests/integration_smoke.sh`
- Create: `tests/helpers/local_tls.sh`
- Modify: `run_all_tests.sh`

- [ ] **Step 1: Write the integration test and observe the initial failure**

`tests/integration_smoke.sh` must:

1. Skip with exit 0 unless `RUN_INTEGRATION=1` and Linux/systemd or a privileged systemd container is available.
2. Generate a local CA and `edge.example.test` certificate with SAN through OpenSSL.
3. Install the pinned sing-box into an isolated prefix.
4. Start a local HTTP echo target.
5. Render and start one AnyTLS inbound with direct outbound.
6. Start a second sing-box AnyTLS outbound as local SOCKS client, trusting the local CA.
7. Fetch the echo target through that local SOCKS port and assert the response body.
8. Execute the renewal reload helper against the local certificate.
9. Execute uninstall in the isolated prefix and assert service/config/state removal.

Run: `RUN_INTEGRATION=1 bash tests/integration_smoke.sh`

Expected RED: failure because integration hooks/prefix overrides are not complete.

- [ ] **Step 2: Add isolated-prefix hooks without weakening production defaults**

Ensure every owned path already accepts an environment override and every privileged system command accepts a fake/wrapper path. Do not add a production “skip certificate verification” option; only the test client trusts the generated CA.

- [ ] **Step 3: Add GitHub Actions**

Create `.github/workflows/test.yml` triggered on push and pull request, using `ubuntu-24.04`, installing `shellcheck qrencode openssl curl`, running `bash run_all_tests.sh`, downloading sing-box through the repository helper, then running the integration smoke test in a privileged `ubuntu:24.04` systemd container or a root-controlled process harness.

- [ ] **Step 4: Verify GREEN and commit**

Run:

```bash
bash run_all_tests.sh
RUN_INTEGRATION=1 bash tests/integration_smoke.sh
```

Expected: zero offline failures and a successful AnyTLS-proxied echo request.

```bash
git add .github/workflows/test.yml run_all_tests.sh tests/integration_smoke.sh tests/helpers/local_tls.sh anytls_deploy.sh
git commit -m "test: exercise AnyTLS data path"
```

### Task 13: Write user and maintainer documentation

**Files:**
- Create: `README.md`
- Create: `docs/architecture.md`
- Create: `LICENSE`

- [ ] **Step 1: Write documentation acceptance checks**

Add `tests/test_docs.sh` that requires README sections for prerequisites, DNS A/AAAA, TCP 80, installation, fixed-version install, supported clients, v2rayNG incompatibility, direct line, SOCKS5 line, ports/security groups, certificates, menu, update, uninstall, troubleshooting, security, legal disclaimer, and MIT license. Assert install URLs point to `superchaospc/anytls-relay` and both `main` and `v1.0.0` examples exist.

- [ ] **Step 2: Verify RED**

Run: `bash tests/test_docs.sh`

Expected: README missing.

- [ ] **Step 3: Write complete docs**

README is Chinese-first with a concise English summary. The quick start is:

```bash
curl -fsSL https://raw.githubusercontent.com/superchaospc/anytls-relay/main/anytls_deploy.sh -o /root/anytls_deploy.sh
chmod +x /root/anytls_deploy.sh
/root/anytls_deploy.sh
```

The reproducible release example replaces `main` with `v1.0.0`. Document Shadowrocket ≥2.2.64, current NekoBox for Android, and v2rayN with sing-box ≥1.12; explicitly state v2rayNG/Xray-core unsupported. Explain that the domain must already resolve to the VPS and TCP 80 must be free during HTTP-01 issuance. Include the generated file paths and a post-install checklist using `systemctl`, `ss`, `openssl s_client`, and a real client.

`docs/architecture.md` reproduces the state schema, tag mapping, transaction order, rollback sequence, firewall ownership rules, certificate renewal flow, and recovery commands. Add the canonical MIT License text for 2026 Wayne Shen.

- [ ] **Step 4: Verify GREEN and commit**

Run: `bash tests/test_docs.sh && bash run_all_tests.sh`

```bash
git add README.md docs/architecture.md LICENSE tests/test_docs.sh
git commit -m "docs: document AnyTLS relay deployment"
```

### Task 14: Perform release verification and security review

**Files:**
- Modify only if verification finds a defect: files implicated by the failing check

- [ ] **Step 1: Run static and automated verification fresh**

```bash
bash -n anytls_deploy.sh
shellcheck -S error anytls_deploy.sh run_all_tests.sh tests/*.sh tests/helpers/*.sh
bash run_all_tests.sh
RUN_INTEGRATION=1 bash tests/integration_smoke.sh
```

Expected: every command exits 0; runner prints zero failures; integration prints the proxied echo success.

- [ ] **Step 2: Audit the full diff and secrets**

```bash
git diff dfde1c6..HEAD --check
rg -n 'curl[^\n]*\|[^\n]*(bash|sh)|chmod 777|set \+e|insecure.?[=:].?(1|true)|password.?[=:].?(test|admin|123)' . --glob '!docs/superpowers/**'
git status -sb
```

Expected: no whitespace errors, no unsafe download execution, no world-writable permissions, no production insecure TLS, no default credentials, and a clean tree.

- [ ] **Step 3: Validate the release metadata**

Confirm script banner, `VERSION`, README latest version, fixed install URL, planned tag, and release title all say `v1.0.0`. Confirm pinned hashes by re-downloading all three archives and hashing them.

- [ ] **Step 4: Commit verification-only fixes if required**

If and only if a check required a code/doc correction, rerun all Step 1 commands and commit the exact corrected files with `fix: address release verification findings`.

### Task 15: Create and publish the GitHub repository and v1.0.0 release

**Files:**
- No new source files; Git and GitHub state changes only

- [ ] **Step 1: Confirm publish scope and authentication**

```bash
git status -sb
git log --oneline --decorate --reverse
gh auth status
gh repo view superchaospc/anytls-relay
```

Expected: clean `main`, all intended commits visible, authenticated as `superchaospc`, and the final command reports repository not found. If it already exists, stop rather than overwrite it.

- [ ] **Step 2: Create the public repository and push main**

```bash
gh repo create superchaospc/anytls-relay --public --source=. --remote=origin --description "AnyTLS one-click direct and SOCKS5 relay deployment with ACME, rollback, firewall management, subscriptions and QR codes"
git push -u origin main
```

Expected: repository URL is `https://github.com/superchaospc/anytls-relay` and remote main matches local HEAD.

- [ ] **Step 3: Create and push the annotated tag**

```bash
git tag -a v1.0.0 -m "AnyTLS Relay v1.0.0"
git push origin v1.0.0
```

Expected: `git ls-remote --tags origin v1.0.0` returns the tag.

- [ ] **Step 4: Publish the non-draft GitHub Release**

Write release notes to a temporary file covering capabilities, supported clients/systems, DNS/port prerequisites, pinned dependencies, validation results, install command, and known exclusions. Then run:

```bash
gh release create v1.0.0 --repo superchaospc/anytls-relay --title "v1.0.0 - AnyTLS Relay 首个稳定版" --notes-file "$release_notes_file" --verify-tag
```

Expected: release is published, not draft or prerelease.

- [ ] **Step 5: Verify remote deliverables**

```bash
gh repo view superchaospc/anytls-relay --json url,visibility,defaultBranchRef,licenseInfo
gh release view v1.0.0 --repo superchaospc/anytls-relay --json url,isDraft,isPrerelease,tagName
curl -fsSL https://raw.githubusercontent.com/superchaospc/anytls-relay/v1.0.0/anytls_deploy.sh | bash -n
```

Expected: public repository, default `main`, MIT license, `isDraft=false`, `isPrerelease=false`, tag `v1.0.0`, and the released raw script passes Bash syntax validation.

---

## Completion Checklist

- [ ] All fifteen tasks have their commits or documented no-change verification.
- [ ] Offline suite and Linux integration smoke test pass on the release commit.
- [ ] README statements match actual client/core compatibility and script behavior.
- [ ] Repository is public with `main`, MIT License, `v1.0.0` annotated tag, and published Release.
- [ ] Final handoff includes repository URL, release URL, verification evidence, supported clients, and the exact install command.
