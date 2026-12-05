# Changelog

## v0.3.0 (2026-12-05)

- `records` takes SRV records: `priority`, `weight` and `port` (all required), the target in `value`, relative to the zone like other targets; `.` for a service not offered (RFC 2782). Rendered as DNSControl `SRV()`. Output for declarations without SRV is unchanged.

## v0.2.0 (2026-12-05)

- `lib.render` resolves wildcards (RFC 4592) when placing CAA pins: a name without records of its own is answered from `*.<closest encloser>` among the generated records, and its pin goes to the wildcard CNAME's target (following the chain) or to the wildcard itself. Exact names and empty non-terminals shadow it; no wildcard further up applies. Output for declarations without wildcards is unchanged.
- New errors: a dns-01 name answered by a wildcard, a wildcard with names below it but no records.
- `lib.render` returns `assumptions`: what the placement takes for granted about records written by hand.
- `lib.mkDnsconfigCheck`: a check that runs `dnscontrol print-ir` on `dnsconfig.js` (offline) and fails on hand-written records that break those assumptions.

## v0.1.0 (2026-12-05)

First release.

- `services.dnscontrol` (NixOS and nix-darwin): `address`, `records` and `caa.clients` (RFC 8657 `accounturi` + `validationmethods`, names listed or taken from `security.acme.certs`). Declarations only.
- `lib.render`: collects the declarations of a set of configurations plus `extra`, checks them and renders DNSControl `D_EXTEND` calls; CAA pins placed at the end of each name's CNAME chain and merged per target.
- `packages.dnscontrol-sops`: dnscontrol with sops-encrypted provider credentials.
- Checks: eval tests, `dnscontrol check` of a rendered file, formatting, deadnix.
