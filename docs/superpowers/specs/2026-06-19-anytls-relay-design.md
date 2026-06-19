# AnyTLS Relay One-Click Deployment Design

## Objective

Create a public `superchaospc/anytls-relay` repository containing a production-oriented Bash deployment and management tool for AnyTLS. The tool uses a valid ACME certificate, supports VPS-direct and authenticated SOCKS5 egress, assigns one AnyTLS listening port to each fixed egress line, and publishes a tested `v1.0.0` release.

The first release targets users of Shadowrocket, NekoBox for Android, and v2rayN with its sing-box core. It does not claim compatibility with v2rayNG or Xray-core, because those cores do not currently implement AnyTLS.

## Scope

Version `v1.0.0` includes:

- Interactive installation, update, status, diagnostics, and uninstall workflows.
- Domain validation and HTTP-01 ACME certificate issuance.
- A single sing-box service with multiple AnyTLS inbounds.
- One dedicated inbound port and password per line.
- VPS-direct and authenticated SOCKS5 outbounds.
- Add, list, edit, and delete line operations.
- Atomic configuration installation and service-start rollback.
- Managed firewall rules for UFW, firewalld, nftables, and iptables.
- AnyTLS share links, terminal QR codes, and a Base64 subscription file.
- Certificate renewal hooks that reload sing-box.
- Offline automated tests and static checks.

Version `v1.0.0` excludes traffic-history accounting, SMTP alerts, batch node operations, CDN operation, DNS-01 validation, and AnyTLS over REALITY. These can be considered after the production core is stable.

Supported release targets are Debian 12, Ubuntu 22.04/24.04, AlmaLinux 9, and Rocky Linux 9 on `x86_64` and `aarch64`. Other systemd-based distributions may work but are not advertised as verified targets.

## Architecture

The service runs one sing-box process. Each line has its own AnyTLS inbound, port, password, inbound tag, and fixed outbound tag. All inbounds share the same ACME-issued certificate and domain name.

```text
Client
  |-- domain:443  -- AnyTLS password A --> inbound-direct  --> direct Internet
  |-- domain:8443 -- AnyTLS password B --> inbound-socks-a --> SOCKS5 A
  `-- domain:9443 -- AnyTLS password C --> inbound-socks-b --> SOCKS5 B

                         one sing-box process
```

Routing uses the inbound tag, not user identity. This makes the selected port the stable, explicit mapping to an egress line and avoids accidental load balancing.

## Repository Layout

```text
anytls-relay/
  anytls_deploy.sh
  run_all_tests.sh
  README.md
  LICENSE
  docs/
    architecture.md
    superpowers/
      specs/
        2026-06-19-anytls-relay-design.md
      plans/
        2026-06-19-anytls-relay.md
  tests/
    helpers/
    test_*.sh
    test_*.py
```

`anytls_deploy.sh` is the sole user-facing executable. Focused test files source a guarded library portion of that script and replace system commands with fakes. `run_all_tests.sh` runs syntax checks, ShellCheck when present, and every offline test.

## Server State and Files

The script owns these paths:

- `/etc/anytls-relay/state.json`: canonical line metadata and non-generated settings.
- `/etc/anytls-relay/tls/fullchain.pem`: installed ACME certificate chain.
- `/etc/anytls-relay/tls/private.key`: installed ACME private key.
- `/etc/sing-box/config.json`: generated runtime configuration.
- `/root/anytls_nodes.txt`: human-readable line inventory and share links.
- `/root/anytls_subscription.txt`: Base64-encoded share-link subscription.
- `/var/backups/anytls-relay/`: bounded state and configuration backups.

State, configuration, SOCKS5 credentials, AnyTLS passwords, and private keys use mode `600`. Public link output is also mode `600` because it contains authentication material. The script uses a restrictive umask throughout.

The state schema records the domain, certificate paths, and a line array. Each line contains an immutable internal ID, display name, inbound port, AnyTLS password, outbound type, and either direct settings or a SOCKS5 endpoint with credentials. Generated tags derive from the immutable ID so renaming or changing a port does not break references.

## Installation Flow

1. Require root and a supported Linux distribution, systemd, and CPU architecture.
2. Install minimal dependencies without performing an unconditional full system upgrade.
3. Ask for a domain and verify that at least one public A or AAAA record points to the server. A mismatch blocks issuance with a precise correction message.
4. Check TCP port 80. If another service owns it, stop without altering that service and explain that HTTP-01 requires port 80 to be available.
5. Download the default pinned sing-box `v1.13.13` release and its official checksum material, verify it, and install the binary and systemd unit.
6. Download the default pinned acme.sh `3.1.3` source archive and verify its repository-maintained SHA-256 before execution.
7. Issue an ECC certificate through HTTP-01 standalone validation and install it into the project TLS directory.
8. Create the first direct or authenticated SOCKS5 line.
9. Render state into a temporary sing-box configuration and run `sing-box check` against it.
10. Back up the active state and configuration, atomically replace them, and start or restart sing-box.
11. If service health fails, restore the backup and restart the previously working configuration.
12. Only after service success, add managed firewall rules for the new AnyTLS port.
13. Generate share links, the subscription file, and terminal QR codes.

The ACME client installs a renewal schedule. Its deploy hook copies renewed certificate material with restrictive permissions and restarts sing-box only after the renewed certificate is valid.

## Management Operations

The interactive menu provides:

1. Fresh installation
2. Add VPS-direct line
3. Add SOCKS5 relay line
4. List lines
5. Edit line name, port, password, or outbound settings
6. Delete line
7. Show service and certificate status
8. Run diagnostics
9. Update sing-box
10. Test certificate renewal
11. Uninstall

Every mutating line operation follows the same transaction: validate input, prepare candidate state, generate a candidate config, run `sing-box check`, save bounded backups, atomically install files, restart and health-check the service, roll back on failure, then reconcile managed firewall rules and regenerate client artifacts.

Deleting a line refuses to leave the installation with zero inbounds unless the user confirms full uninstall. Changing a port verifies both operating-system listeners and ports already reserved in state.

## Input and Link Handling

AnyTLS passwords are generated from a cryptographically secure source and cannot be empty. The script accepts authenticated SOCKS5 endpoints in structured prompts and standard URL form. It rejects control characters, invalid ports, missing credentials, malformed IPv4/IPv6 literals, and ambiguous unbracketed IPv6 endpoint syntax.

Share links follow the AnyTLS URI format supported by the target clients. Query values, display names, passwords, domains, and IPv6 hosts are percent-encoded or bracketed as required. The README documents importing links in Shadowrocket, NekoBox, and v2rayN/sing-box and explicitly notes that v2rayNG is unsupported.

Secrets are redacted in routine terminal output. A deliberate reveal action is required to print a complete link or QR code again.

## Firewall Behavior

The script detects UFW, firewalld, nftables, or iptables in that order. Rules are added only when the active policy requires them. nftables and iptables entries receive an `anytls-relay-managed` marker where supported; exact rule parsing prevents confusing a single port with a range or set.

Port rules are applied only after the candidate service starts successfully. Port edits and deletions remove only exact rules created by this project. Uninstall enumerates managed ports from state and does not flush tables, overwrite unrelated nftables configuration, or disable the host firewall.

The README warns that cloud-provider security groups must also permit TCP 80 during issuance and each selected AnyTLS TCP port.

## Supply-Chain and Upgrade Policy

Default downloads are pinned to sing-box `v1.13.13` and acme.sh `3.1.3`. Every executable archive or installer is verified against an upstream checksum or a repository-maintained SHA-256 value. The script never pipes a network response directly into a shell. Version overrides are advanced options and require a matching explicit checksum; an unverified override is rejected.

The update action fetches release metadata with timeouts, shows the current and candidate versions, verifies the new artifact, and preserves the installed version for rollback. Updating sing-box does not mutate line state or certificate configuration.

## Diagnostics and Error Handling

Diagnostics report:

- sing-box binary and version
- configuration validation
- systemd service state
- listening AnyTLS ports
- certificate subject, SAN, issuer, and remaining validity
- domain A/AAAA resolution compared with local public addresses
- firewall status for each managed port
- TCP connectivity to configured SOCKS5 servers without exposing credentials
- disk, memory, and recent service errors from the current service start window

Expected user errors produce actionable messages and leave active state unchanged. Temporary files use cleanup traps. Interrupted operations do not replace the active configuration. Network calls have bounded timeouts. A failed certificate issuance does not install a partial certificate, and a failed restart restores the last known-good files with their original permissions.

## Testing Strategy

Implementation follows test-driven development. Each behavior begins with a focused failing test, followed by the minimum implementation and a green full suite.

Offline tests use fake `sing-box`, `systemctl`, firewall, DNS, curl, and ACME commands. Coverage includes:

- domain, port, password, SOCKS5 URL, and control-character validation
- IPv4, IPv6, domain, special-character, and display-name URI encoding
- deterministic inbound-tag to outbound-tag mapping
- multiple dedicated ports and duplicate-port rejection
- state-to-config rendering for direct and SOCKS5 lines
- temporary validation, atomic replacement, bounded backups, restart failure, and rollback permissions
- exact firewall add/remove behavior across supported backends
- port 80 ownership refusal and ACME issuance failure cleanup
- certificate installation and renewal reload hooks
- EOF and interrupted-input behavior
- add, edit, delete, artifact refresh, and zero-line protection
- diagnostic filtering and secret redaction

Release verification requires a clean `bash -n`, zero error-severity ShellCheck findings, all offline tests passing, and a generated configuration accepted by sing-box `v1.13.13`. A disposable Linux integration test uses a temporary local CA certificate and a local AnyTLS client/server pair to verify installation, service health, a direct proxy connection, the renewal deploy hook, and clean uninstall without requiring control of a public test domain. HTTP-01 behavior is covered with deterministic fake ACME and DNS commands; the README also provides a post-install production verification checklist.

## Documentation and Release

The Chinese-first README includes an English summary, features, supported systems and clients, DNS prerequisites, installation command, fixed-version installation, menu guide, direct and SOCKS5 examples, client import instructions, troubleshooting, upgrade/uninstall guidance, security notes, architecture overview, license, and legal disclaimer.

The project uses the MIT License. After verification, create the public `superchaospc/anytls-relay` repository with default branch `main`, push the verified commit history, create annotated tag `v1.0.0`, and publish a non-draft GitHub Release. Release notes summarize functionality, compatibility, prerequisites, verification performed, known exclusions, and the exact pinned install command.

## Acceptance Criteria

- A supported clean VPS with a correctly resolved domain can install a working AnyTLS direct line through one command and interactive prompts.
- Additional ports can be mapped deterministically to independent authenticated SOCKS5 exits.
- Shadowrocket, NekoBox for Android, and v2rayN using sing-box can import the generated links.
- Invalid input, failed validation, failed service restart, and failed ACME issuance preserve the last working installation.
- Managed firewall and certificate renewal behavior survives reboot without changing unrelated host configuration.
- The complete automated suite and Linux smoke test pass for the released commit.
- The public GitHub repository, README, MIT License, `v1.0.0` tag, and non-draft Release are present and mutually consistent.
