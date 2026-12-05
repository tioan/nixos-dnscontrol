# lib.mkDnsconfigCheck on the wildcard case of tests/eval.nix:
# - a dnsconfig.js whose hand-written records leave the assumptions intact
#   passes (and the rendered file, wildcards and all, passes
#   `dnscontrol check`);
# - one with a record by hand below a name the wildcard answers for, and one
#   with a hand-written CAA at a pin, fail, naming the record.
{
  pkgs,
  wild,
  mkDnsconfigCheck,
}:
let
  dnsconfig =
    handWritten:
    pkgs.writeTextDir "dnsconfig.js" ''
      var REG_NONE = NewRegistrar("none");
      var DSP_NONE = NewDnsProvider("none");
      D("example.org", REG_NONE, DnsProvider(DSP_NONE),
        MX("@", 10, "mail.example.net."),
        TXT("@", "v=spf1 -all")${handWritten}
      );
      require("./generated.js");
    '';
  check =
    handWritten:
    mkDnsconfigCheck {
      inherit pkgs;
      rendered = wild;
      dnsconfig = dnsconfig handWritten;
    };
  mustFail =
    handWritten: expect:
    let
      failed = pkgs.testers.testBuildFailure (check handWritten);
    in
    ''
      grep -qF ${pkgs.lib.escapeShellArg expect} ${failed}/testBuildFailure.log
    '';
in
pkgs.runCommand "dnsconfig-check-tests" { } ''
  test -e ${check ""}
  ${mustFail ",\n  A(\"x.svc.proxy\", \"192.0.2.99\")" "x.svc.proxy.example.org A"}
  ${mustFail ",\n  CAA(\"web1\", \"issue\", \"ca.example\")" "web1.example.org CAA"}
  ${mustFail ",\n  CNAME(\"*.exact.proxy\", \"web1\")" "*.exact.proxy.example.org CNAME"}
  touch $out
''
