# nixos-dnscontrol

DNS records declared where they come from – in the NixOS and nix-darwin configurations of a flake – and rendered for [DNSControl](https://dnscontrol.org).

A host knows its public address, the names its services answer for and the names its ACME client gets certificates for. Written down a second time in a hand-kept `dnsconfig.js`, these drift apart. This flake lets each configuration declare its records next to the services that need them; `lib.render` collects them from all configurations, checks them and writes a file of DNSControl `D_EXTEND` calls. Your `dnsconfig.js` stays the entry point: it declares the zones, providers and everything that belongs to no host (mail, verification records, delegations) and loads the generated file with `require`.

- **Declarations only.** The module adds nothing to a system – no package, no unit, no file – so it can be imported into every configuration, NixOS and nix-darwin alike.
- **Host addresses** in one line (`address`), any other record in `records` (A, AAAA, CNAME, TXT, MX, NS, CAA).
- **CAA pins that follow CNAMEs.** Each ACME client on a host declares its account and validation method (RFC 8657); its names come from a list or straight from `security.acme.certs`. A CA reads CAA at a name and its resolver follows a CNAME, so the RRset that applies to a name behind a CNAME is the one at the CNAME's final target. `lib.render` puts the pin there and merges every client whose names end at that target into one RRset – the case of several services behind one reverse proxy.
- **Checked before anything is pushed.** A record outside your zones, two hosts claiming one name, a CNAME next to other data, an RRset with different TTLs, a CAA name whose CNAME leaves your zones, a CNAME loop, a hand-written CAA record where pins are generated: each is an evaluation error naming the hosts involved.
- **`dnscontrol-sops`**: dnscontrol with its provider credentials kept sops-encrypted; they are decrypted into dnscontrol's pipe and never written to disk.

## Usage

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";
    dnscontrol.url = "github:tioan/nixos-dnscontrol/v0.1.0";
    dnscontrol.inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs =
    { self, nixpkgs, dnscontrol, ... }:
    {
      nixosConfigurations.web1 = nixpkgs.lib.nixosSystem {
        system = "x86_64-linux";
        modules = [
          dnscontrol.nixosModules.default
          ./web1.nix
        ];
      };

      # The file to commit next to dnsconfig.js.
      lib.dnsRecords = dnscontrol.lib.render {
        inherit (nixpkgs) lib;
        zones = [ "example.org" ];
        configurations = self.nixosConfigurations;
      };
    };
}
```

In a host's configuration:

```nix
{
  services.dnscontrol = {
    address = {
      zone = "example.org";
      name = "web1";
      ipv4 = "192.0.2.10";
      ipv6 = "2001:db8::10";
    };

    records = [
      # app.example.org -> web1.example.org.
      { zone = "example.org"; name = "app"; type = "CNAME"; value = "web1"; }
    ];

    caa = {
      ttl = 900;
      clients.lego = {
        accountUri = "https://acme-v02.api.letsencrypt.org/acme/acct/123456789";
        method = "dns-01";
        fromAcmeCerts = true; # every name in security.acme.certs
      };
    };
  };
}
```

Write the file and commit it:

```sh
nix eval --raw .#lib.dnsRecords.js > dns/generated.js
```

and load it at the end of `dnsconfig.js`, after the `D()` calls that declare the zones:

```js
D("example.org", REG_X, DnsProvider(DSP_Y),
  // mail, verification records, delegations ...
);

require("./generated.js");
```

`dnscontrol preview` then shows hand-written and generated records together as one zone. A check in your flake keeps the committed file current:

```nix
checks.x86_64-linux.dns-records-fresh =
  assert builtins.readFile ./dns/generated.js == self.lib.dnsRecords.js;
  nixpkgs.legacyPackages.x86_64-linux.emptyFile;
```

### Records that belong to no host

`extra` takes the same shape as the module's declarations, for devices outside the flake:

```nix
dnscontrol.lib.render {
  inherit (nixpkgs) lib;
  zones = [ "example.org" ];
  configurations = self.nixosConfigurations // self.darwinConfigurations;
  extra = {
    records = [ { zone = "example.org"; name = "printer"; type = "A"; value = "192.0.2.50"; } ];
    caaClients.router = {
      accountUri = "https://acme-v02.api.letsencrypt.org/acme/acct/987654321";
      method = "dns-01";
      issuer = "letsencrypt.org";
      names = [ "router.example.org" ];
    };
    caaTtl = 900;
  };
}
```

### Result of `lib.render`

| Attribute | Content |
| --- | --- |
| `js` | The `D_EXTEND` calls, sorted, one block per zone |
| `records` | Every record, normalized: `zone`, `name` (label, `@` for the apex), `fqdn`, `type`, `value` (target names absolute), `priority`, `tag`, `ttl`, `source` (the configuration that declared it) |
| `caa` | Per name the CA reads CAA at: the names pinned there, the clients (`<configuration>/<client>`), the `issue` values and the TTL |

## CAA placement

For every name of every client, `lib.render` follows the CNAMEs among the generated records to the end of the chain and pins the name there. With

```
app.example.org   CNAME  web1.example.org.
web1.example.org  A      192.0.2.10
```

a client on web1 with `web1.example.org` and a proxy client with `app.example.org` both end at `web1.example.org`, which gets one `issue` record per account and method and `issuewild ";"` (no wildcard certificates). A name without any record of its own – a certificate for a name that only resolves inside a private network – gets its pin at the name itself; without it the CA would climb to the zone apex.

A CNAME to a name outside the zones is an error for a pinned name: the pin would have to sit in a zone this flake does not render. Pin such a name in the other zone by hand and leave it out of the client's names.

A new ACME account (lost state, changed email) can no longer renew once its names are pinned. Change `accountUri` and push the zone before the client registers.

## dnscontrol-sops

```sh
nix run github:tioan/nixos-dnscontrol#dnscontrol-sops -- preview
```

For the commands that talk to providers (`preview`, `push`, `ppreview`, `ppush`, `check-creds`, `get-zones`, `get-certs`) it adds `--creds "!sops -d creds.sops.json --output-type json"`; every other command, and every call that names `--creds` itself, goes to dnscontrol unchanged. `DNSCONTROL_SOPS_CREDS` names another file.

## Checks

`nix flake check` runs, on Linux and macOS:

- `eval`: module and renderer – records, CAA placement and merging, the rendered file character for character, and every error;
- `dnscontrol-check`: a rendered file through `dnscontrol check` and `print-ir`, loaded with `require` from a `dnsconfig.js` with the NONE provider;
- `dnscontrol-sops`, `formatting` (nixfmt), `deadnix`.

## License

MIT
