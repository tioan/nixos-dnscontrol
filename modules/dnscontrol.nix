# services.dnscontrol: the DNS records a host needs, declared next to the
# services that need them.
#
# Nothing here acts on the host - no package, no unit, no file. The options
# only describe records; lib.render (lib/render.nix) collects them from all
# configurations of a flake and renders DNSControl `D_EXTEND` calls that a
# hand-written dnsconfig.js loads with `require`. That keeps the module
# usable on NixOS and nix-darwin alike.
#
# Three ways to declare records:
#   address   the host's own A/AAAA records, the common case
#   records   any record, for names a service on the host answers for
#   caa       CAA pins (RFC 8657 accounturi + validationmethods) for the
#             names this host's ACME client gets certificates for; where a
#             name lives behind a CNAME, lib.render moves the pin to the
#             CNAME's target and merges the clients of every name there.
{ config, lib, ... }:
let
  inherit (lib) mkOption types;
  cfg = config.services.dnscontrol;

  recordTypes = [
    "A"
    "AAAA"
    "CNAME"
    "TXT"
    "MX"
    "NS"
    "SRV"
    "CAA"
  ];

  record = types.submodule {
    options = {
      zone = mkOption {
        type = types.str;
        example = "example.org";
        description = "The zone the record belongs to; dnsconfig.js has to declare it with `D()`.";
      };
      name = mkOption {
        type = types.str;
        example = "www";
        description = "Label relative to the zone; `@` for the apex.";
      };
      type = mkOption {
        type = types.enum recordTypes;
        description = "Record type.";
      };
      value = mkOption {
        type = types.str;
        example = "192.0.2.10";
        description = ''
          The record's data: an address, a target name, a text. A target
          name without a trailing dot is relative to the zone (`web1` in
          `example.org` is `web1.example.org.`), as in DNSControl. For
          SRV, `.` says the service is not offered at this name (RFC 2782).
        '';
      };
      priority = mkOption {
        type = types.nullOr types.ints.u16;
        default = null;
        description = "Preference of an MX record or priority of an SRV record; required for both, ignored otherwise.";
      };
      weight = mkOption {
        type = types.nullOr types.ints.u16;
        default = null;
        description = "Weight of an SRV record; required for SRV, ignored otherwise.";
      };
      port = mkOption {
        type = types.nullOr types.ints.u16;
        default = null;
        description = "Port of an SRV record; required for SRV, ignored otherwise.";
      };
      tag = mkOption {
        type = types.nullOr (
          types.enum [
            "issue"
            "issuewild"
            "iodef"
          ]
        );
        default = null;
        description = "Property of a CAA record; required for CAA, ignored otherwise.";
      };
      ttl = mkOption {
        type = types.nullOr types.ints.positive;
        default = null;
        description = "TTL in seconds; null keeps the zone's `DefaultTTL`.";
      };
    };
  };

  caaClient = types.submodule (
    { config, ... }:
    {
      options = {
        accountUri = mkOption {
          type = types.str;
          example = "https://acme-v02.api.letsencrypt.org/acme/acct/123456789";
          description = ''
            The ACME account the client orders with. A new account (lost
            state, changed email) needs this changed and pushed first, or
            its names stop renewing.
          '';
        };
        method = mkOption {
          type = types.enum [
            "dns-01"
            "http-01"
            "tls-alpn-01"
          ];
          example = "dns-01";
          description = "The only validation method the CA may use for this client.";
        };
        issuer = mkOption {
          type = types.str;
          default = "letsencrypt.org";
          description = "The CA's issuer domain name.";
        };
        names = mkOption {
          type = types.listOf types.str;
          default = [ ];
          example = [ "app.example.org" ];
          description = "Fully qualified names (no trailing dot) this client gets certificates for.";
        };
        fromAcmeCerts = mkOption {
          type = types.bool;
          default = false;
          description = ''
            Add every name of `security.acme.certs` (domain and
            extraDomainNames) to `names`: for the host's own lego client.
            Ignored where `security.acme` does not exist (nix-darwin).
          '';
        };
        allNames = mkOption {
          type = types.listOf types.str;
          readOnly = true;
          internal = true;
          default = lib.unique (
            config.names
            ++ lib.optionals config.fromAcmeCerts (
              lib.concatMap (c: [ c.domain ] ++ (c.extraDomainNames or [ ])) (lib.attrValues (cfg.acmeCerts))
            )
          );
        };
      };
    }
  );
in
{
  options.services.dnscontrol = {
    address = mkOption {
      type = types.nullOr (
        types.submodule {
          options = {
            zone = mkOption {
              type = types.str;
              example = "example.org";
              description = "Zone of the host's name.";
            };
            name = mkOption {
              type = types.str;
              example = "web1";
              description = "The host's label in the zone.";
            };
            ipv4 = mkOption {
              type = types.nullOr types.str;
              default = null;
              example = "192.0.2.10";
              description = "Public IPv4 address for an A record; null for none.";
            };
            ipv6 = mkOption {
              type = types.nullOr types.str;
              default = null;
              example = "2001:db8::10";
              description = "Public IPv6 address for an AAAA record; null for none.";
            };
            ttl = mkOption {
              type = types.nullOr types.ints.positive;
              default = null;
              description = "TTL in seconds; null keeps the zone's `DefaultTTL`.";
            };
          };
        }
      );
      default = null;
      description = ''
        The host's own A/AAAA records. Two hosts claiming the same name
        are an error in lib.render.
      '';
    };

    records = mkOption {
      type = types.listOf record;
      default = [ ];
      example = [
        {
          zone = "example.org";
          name = "app";
          type = "CNAME";
          value = "web1";
        }
      ];
      description = "Further records this host needs.";
    };

    caa = {
      clients = mkOption {
        type = types.attrsOf caaClient;
        default = { };
        description = ''
          The ACME clients on this host, by a name of your choice. Every
          name of a client gets a CAA pin to its account and method;
          lib.render places it where the CA looks for it.
        '';
      };
      ttl = mkOption {
        type = types.nullOr types.ints.positive;
        default = null;
        example = 900;
        description = "TTL of the generated CAA records; a short one makes a wrong pin quick to undo.";
      };
    };

    acmeCerts = mkOption {
      type = types.attrsOf types.anything;
      internal = true;
      readOnly = true;
      default = config.security.acme.certs or { };
      defaultText = lib.literalExpression "config.security.acme.certs";
      description = "security.acme.certs where it exists, for `fromAcmeCerts`.";
    };

    # What lib.render reads: the declarations, flattened.
    declared = mkOption {
      type = types.attrsOf types.anything;
      internal = true;
      readOnly = true;
      default = {
        inherit (cfg) address records;
        caaTtl = cfg.caa.ttl;
        caaClients = lib.mapAttrs (_: c: {
          inherit (c) accountUri method issuer;
          names = c.allNames;
        }) cfg.caa.clients;
      };
    };
  };
}
