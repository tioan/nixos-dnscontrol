{
  description = "DNS records declared in NixOS and nix-darwin configurations, rendered for DNSControl: host addresses, service names and CAA pins that follow CNAMEs";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";

  outputs =
    { nixpkgs, ... }:
    let
      inherit (nixpkgs) lib;
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forSystems = f: lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      module = ./modules/dnscontrol.nix;
      render = import ./lib/render.nix;
      evalTests = import ./tests/eval.nix { inherit lib module render; };
    in
    {
      # Declarations only - the module adds nothing to the system. Works in
      # nixosSystem and darwinSystem alike.
      nixosModules = {
        default = module;
        dnscontrol = module;
      };
      darwinModules = {
        default = module;
        dnscontrol = module;
      };

      lib = {
        # { zones, configurations ? {}, extra ? {} } -> { records, caa, js }
        # - see lib/render.nix. Pass your own lib with `lib = ...` to use
        # your nixpkgs' instead of this flake's.
        render = args: render ({ inherit lib; } // args);
        # { pkgs, rendered, dnsconfig, config ? "dnsconfig.js",
        #   generatedFile ? "generated.js" } -> a check derivation that
        # holds the hand-written records of dnsconfig.js against
        # rendered.assumptions - see lib/dnsconfig-check.nix.
        mkDnsconfigCheck = import ./lib/dnsconfig-check.nix;
      };

      packages = forSystems (pkgs: {
        dnscontrol-sops = pkgs.callPackage ./pkgs/dnscontrol-sops.nix { };
      });

      checks = forSystems (pkgs: {
        # Module and renderer: records, CAA placement, the rendered file,
        # every error.
        eval =
          if evalTests.failures == [ ] then
            pkgs.runCommand "dnscontrol-eval-pass" { } "touch $out"
          else
            throw "eval tests failed (${toString (builtins.length evalTests.failures)} of ${toString evalTests.count}):\n${lib.concatStringsSep "\n" evalTests.failures}";
        # The rendered file through `dnscontrol check`.
        dnscontrol-check = import ./tests/dnscontrol-check.nix {
          inherit pkgs;
          inherit (evalTests.good) js;
          zones = [
            "example.org"
            "example.net"
          ];
        };
        # Hand-written records against the assumptions: a clean
        # dnsconfig.js passes, one that shadows a wildcard fails.
        dnsconfig-check = import ./tests/dnsconfig-check.nix {
          inherit pkgs;
          inherit (evalTests) wild;
          mkDnsconfigCheck = import ./lib/dnsconfig-check.nix;
        };
        dnscontrol-sops = pkgs.callPackage ./pkgs/dnscontrol-sops.nix { };
        formatting = pkgs.runCommand "formatting" { nativeBuildInputs = [ pkgs.nixfmt ]; } ''
          cd ${./.}
          nixfmt --check $(find . -name '*.nix')
          touch $out
        '';
        deadnix = pkgs.runCommand "deadnix" { nativeBuildInputs = [ pkgs.deadnix ]; } ''
          deadnix --fail ${./.}
          touch $out
        '';
      });

      formatter = forSystems (pkgs: pkgs.nixfmt-tree);
    };
}
