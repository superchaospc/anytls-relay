# Architecture

## State model

`/etc/anytls-relay/state.json` is the source of truth. Schema version 1 contains one domain and a non-empty `lines` array. Each line has an immutable 12-hex ID, display name, unique port, AnyTLS password, and either a direct outbound or a fully authenticated SOCKS5 outbound.

Tags are deterministic:

- inbound: `in-<line-id>`
- outbound: `out-<line-id>`
- AnyTLS username: `line-<line-id>`

Renaming, changing a port, or rotating a password therefore cannot break routing references.

## Rendered configuration

Every line produces one AnyTLS inbound bound to `::` and one dedicated outbound. Route rules match the inbound tag and select exactly that line's outbound. A final direct outbound exists only as a safe sing-box default; all managed inbound tags have explicit rules.

All inbounds share the ACME certificate and domain. Client links always carry the certificate domain as SNI and never enable insecure TLS.

## Transaction

Every state mutation follows this order:

1. Copy active state to a same-filesystem candidate.
2. Apply one mutation and validate the complete schema.
3. Render a candidate sing-box configuration.
4. Run `sing-box check` on the candidate.
5. Save a bounded last-known-good backup.
6. Atomically replace state and configuration with mode `600`.
7. Restart sing-box, verify active state and listeners.
8. Restore both old files and restart the old service on failure.
9. Reconcile firewall port set differences.
10. Atomically regenerate client inventory and subscription.

Only five backup generations are retained under `/var/backups/anytls-relay`.

## Firewall ownership

The project records only rules it actually created in `/etc/anytls-relay/firewall.tsv`. A pre-existing allowed port is not recorded and is never removed. Port changes compute old/new set differences. nftables rules carry `anytls-relay-managed`; iptables rules use the comment module. The project never flushes tables or overwrites an existing nftables configuration.

TCP 80 is opened temporarily only when HTTP-01 needs it and only removed when this invocation created the rule. Cloud-provider security groups remain the operator's responsibility.

## Certificate lifecycle

acme.sh 3.1.3 is installed from a pinned, hashed archive. It writes renewed material to `.new` paths. The deploy helper verifies at least one day of remaining validity, applies mode `600`, moves the key and certificate into place, checks the active sing-box configuration, and then restarts the service. Failed validation leaves the active certificate untouched.

## Recovery

```bash
sing-box check -c /etc/sing-box/config.json
systemctl restart sing-box
ls -la /var/backups/anytls-relay
journalctl -u sing-box --since "$(systemctl show sing-box -p ActiveEnterTimestamp --value)"
```

To recover manually, copy both `state.json` and `config.json` from the same backup generation, set mode `600`, validate the configuration, and restart sing-box.
