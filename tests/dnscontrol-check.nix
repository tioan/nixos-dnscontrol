# The rendered file as DNSControl reads it: `dnscontrol check` (offline, no
# credentials) on a dnsconfig.js that declares the test zones with the NONE
# provider and loads the file with require(), the way a real config does.
{
  pkgs,
  js,
  zones,
}:
let
  dnsconfig = ''
    var REG_NONE = NewRegistrar("none");
    var DSP_NONE = NewDnsProvider("none");
    ${pkgs.lib.concatMapStrings (z: ''
      D(${builtins.toJSON z}, REG_NONE, DnsProvider(DSP_NONE));
    '') zones}
    require("./generated.js");
  '';
in
pkgs.runCommand "dnscontrol-check"
  {
    nativeBuildInputs = [ pkgs.dnscontrol ];
    passAsFile = [
      "dnsconfig"
      "js"
    ];
    inherit dnsconfig js;
  }
  ''
    export HOME=$TMPDIR
    mkdir work && cd work
    cp "$dnsconfigPath" dnsconfig.js
    cp "$jsPath" generated.js
    dnscontrol check
    dnscontrol print-ir --pretty > ir.json
    # The records really arrived (D_EXTEND into the declared zones).
    grep -q '"type": "CAA"' ir.json
    grep -q '"type": "CNAME"' ir.json
    grep -q '"type": "SRV"' ir.json
    touch $out
  ''
