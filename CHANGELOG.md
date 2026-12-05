# Changelog

## v0.1.0 (unreleased)

First release.

- `services.dnscontrol` (NixOS and nix-darwin): `address`, `records` and `caa.clients` (RFC 8657 `accounturi` + `validationmethods`, names listed or taken from `security.acme.certs`). Declarations only.
- `lib.render`: collects the declarations of a set of configurations plus `extra`, checks them and renders DNSControl `D_EXTEND` calls; CAA pins placed at the end of each name's CNAME chain and merged per target.
- `packages.dnscontrol-sops`: dnscontrol with sops-encrypted provider credentials.
- Checks: eval tests, `dnscontrol check` of a rendered file, formatting, deadnix.
