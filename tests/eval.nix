# The module and lib.render without a VM or a network (runs on Linux and
# macOS): configurations are plain module evaluations, nothing is built.
#
# - address, records and CAA clients end up as records in their zones,
#   target names made absolute, CAA moved along CNAMEs and merged.
# - fromAcmeCerts reads security.acme.certs (a stand-in option here).
# - The rendered file for a small case, character for character.
# - Every documented error is thrown.
{
  lib,
  module,
  render,
}:
let
  # security.acme.certs as NixOS has it, reduced to what fromAcmeCerts reads.
  acmeStub = {
    options.security.acme.certs = lib.mkOption {
      type = lib.types.attrsOf lib.types.anything;
      default = { };
    };
  };
  host = modules: {
    config =
      (lib.evalModules {
        modules = [
          module
          acmeStub
        ]
        ++ modules;
      }).config;
  };
  # A configuration without the module, e.g. a host that declares nothing.
  bare = {
    config = { };
  };

  zones = [
    "example.org"
    "example.net"
  ];
  acct = n: "https://acme.example/acct/${n}";

  web1 = host [
    {
      services.dnscontrol = {
        address = {
          zone = "example.org";
          name = "web1";
          ipv4 = "192.0.2.10";
          ipv6 = "2001:db8::10";
        };
        records = [
          {
            zone = "example.org";
            name = "app";
            type = "CNAME";
            value = "web1";
          }
          {
            zone = "example.org";
            name = "@";
            type = "MX";
            priority = 10;
            value = "mail.example.net.";
          }
        ];
        caa = {
          ttl = 900;
          clients.lego = {
            accountUri = acct "1";
            method = "dns-01";
            fromAcmeCerts = true;
          };
        };
      };
      security.acme.certs."web1.example.org".domain = "web1.example.org";
      security.acme.certs."app.example.org" = {
        domain = "app.example.org";
        extraDomainNames = [ "internal.example.org" ];
      };
    }
  ];

  web2 = host [
    {
      services.dnscontrol = {
        address = {
          zone = "example.net";
          name = "@";
          ipv4 = "192.0.2.20";
        };
        records = [
          {
            zone = "example.org";
            name = "app";
            type = "CNAME";
            value = "web1.example.org.";
          }
          {
            zone = "example.net";
            name = "@";
            type = "TXT";
            value = "v=spf1 -all";
          }
        ];
        # A proxy on web2 answers for app too (tls-alpn-01).
        caa.clients.proxy = {
          accountUri = acct "2";
          method = "tls-alpn-01";
          names = [ "app.example.org" ];
        };
      };
    }
  ];

  good = render {
    inherit lib zones;
    configurations = {
      inherit web1 web2;
      inherit bare;
    };
    extra.records = [
      {
        zone = "example.net";
        name = "www";
        type = "CNAME";
        value = "@";
        ttl = 300;
      }
    ];
  };

  find = fqdn: type: map (r: r.value) (lib.filter (r: r.fqdn == fqdn && r.type == type) good.records);

  small = render {
    inherit lib;
    zones = [ "example.org" ];
    configurations.one = host [
      {
        services.dnscontrol = {
          address = {
            zone = "example.org";
            name = "one";
            ipv4 = "192.0.2.1";
          };
          caa.clients.lego = {
            accountUri = acct "9";
            method = "dns-01";
            names = [ "one.example.org" ];
          };
        };
      }
    ];
  };

  fails =
    args:
    !(builtins.tryEval (builtins.deepSeq (render ({ inherit lib zones; } // args)).js true)).success;
  one = modules: { configurations.x = host modules; };

  cases = {
    "A and AAAA from address" =
      find "web1.example.org" "A" == [ "192.0.2.10" ]
      && find "web1.example.org" "AAAA" == [ "2001:db8::10" ];
    "apex address" = find "example.net" "A" == [ "192.0.2.20" ];
    "relative CNAME made absolute" = find "app.example.org" "CNAME" == [ "web1.example.org." ];
    "same CNAME from two hosts kept once" = builtins.length (find "app.example.org" "CNAME") == 1;
    "CNAME to the apex" = find "www.example.net" "CNAME" == [ "example.net." ];
    "MX target kept absolute" = find "example.org" "MX" == [ "mail.example.net." ];
    "a configuration without the module is skipped" = !(lib.any (r: r.source == "bare") good.records);
    "CAA moved to the CNAME target, clients merged" =
      find "web1.example.org" "CAA" == [
        "letsencrypt.org; accounturi=https://acme.example/acct/1; validationmethods=dns-01"
        "letsencrypt.org; accounturi=https://acme.example/acct/2; validationmethods=tls-alpn-01"
        ";"
      ];
    "no CAA at a CNAME" = find "app.example.org" "CAA" == [ ];
    "name without records gets its own pin (fromAcmeCerts)" =
      find "internal.example.org" "CAA" == [
        "letsencrypt.org; accounturi=https://acme.example/acct/1; validationmethods=dns-01"
        ";"
      ];
    "CAA node lists its names" =
      good.caa."web1.example.org".names == [
        "app.example.org"
        "web1.example.org"
      ];
    "CAA TTL: the smallest declared" = good.caa."web1.example.org".ttl == 900;

    "rendered file" =
      small.js == ''
        // Generated by nixos-dnscontrol (lib.render) from the flake's
        // services.dnscontrol declarations - do not edit, regenerate instead.
        // Loaded by dnsconfig.js with require() after its D() calls.
        D_EXTEND("example.org",
          A("one", "192.0.2.1"),
          CAA("one", "issue", "letsencrypt.org; accounturi=https://acme.example/acct/9; validationmethods=dns-01"),
          CAA("one", "issuewild", ";")
        );
      '';

    "error: record outside the zones" = fails (one [
      {
        services.dnscontrol.records = [
          {
            zone = "example.com";
            name = "a";
            type = "A";
            value = "192.0.2.1";
          }
        ];
      }
    ]);
    # a.sub.example.org lives in the delegated zone sub.example.org.
    "error: record in a subzone given the parent zone" = fails (
      one [
        {
          services.dnscontrol.records = [
            {
              zone = "example.org";
              name = "a.sub";
              type = "TXT";
              value = "x";
            }
          ];
        }
      ]
      // {
        zones = zones ++ [ "sub.example.org" ];
      }
    );
    "error: two hosts, one address name" = fails {
      configurations = {
        a = host [
          {
            services.dnscontrol.address = {
              zone = "example.org";
              name = "same";
              ipv4 = "192.0.2.1";
            };
          }
        ];
        b = host [
          {
            services.dnscontrol.address = {
              zone = "example.org";
              name = "same";
              ipv4 = "192.0.2.2";
            };
          }
        ];
      };
    };
    "error: CNAME next to an A record" = fails (one [
      {
        services.dnscontrol.records = [
          {
            zone = "example.org";
            name = "a";
            type = "CNAME";
            value = "b";
          }
          {
            zone = "example.org";
            name = "a";
            type = "A";
            value = "192.0.2.1";
          }
        ];
      }
    ]);
    "error: two CNAME targets" = fails (one [
      {
        services.dnscontrol.records = [
          {
            zone = "example.org";
            name = "a";
            type = "CNAME";
            value = "b";
          }
          {
            zone = "example.org";
            name = "a";
            type = "CNAME";
            value = "c";
          }
        ];
      }
    ]);
    "error: one RRset, two TTLs" = fails (one [
      {
        services.dnscontrol.records = [
          {
            zone = "example.org";
            name = "a";
            type = "TXT";
            value = "x";
            ttl = 300;
          }
          {
            zone = "example.org";
            name = "a";
            type = "TXT";
            value = "y";
          }
        ];
      }
    ]);
    "error: MX without priority" = fails (one [
      {
        services.dnscontrol.records = [
          {
            zone = "example.org";
            name = "@";
            type = "MX";
            value = "mx.example.net.";
          }
        ];
      }
    ]);
    "error: CAA name outside the zones" = fails (one [
      {
        services.dnscontrol.caa.clients.c = {
          accountUri = acct "1";
          method = "dns-01";
          names = [ "a.example.com" ];
        };
      }
    ]);
    "error: CAA name behind a CNAME out of the zones" = fails (one [
      {
        services.dnscontrol = {
          records = [
            {
              zone = "example.org";
              name = "a";
              type = "CNAME";
              value = "elsewhere.example.com.";
            }
          ];
          caa.clients.c = {
            accountUri = acct "1";
            method = "dns-01";
            names = [ "a.example.org" ];
          };
        };
      }
    ]);
    "error: CNAME loop" = fails (one [
      {
        services.dnscontrol = {
          records = [
            {
              zone = "example.org";
              name = "a";
              type = "CNAME";
              value = "b";
            }
            {
              zone = "example.org";
              name = "b";
              type = "CNAME";
              value = "a";
            }
          ];
          caa.clients.c = {
            accountUri = acct "1";
            method = "dns-01";
            names = [ "a.example.org" ];
          };
        };
      }
    ]);
    "error: hand-written CAA where pins are generated" = fails (one [
      {
        services.dnscontrol = {
          records = [
            {
              zone = "example.org";
              name = "a";
              type = "CAA";
              tag = "issue";
              value = "letsencrypt.org";
            }
          ];
          caa.clients.c = {
            accountUri = acct "1";
            method = "dns-01";
            names = [ "a.example.org" ];
          };
        };
      }
    ]);
  };

  failures = lib.attrNames (lib.filterAttrs (_: ok: !ok) cases);
in
{
  inherit failures good;
  count = builtins.length (lib.attrNames cases);
}
