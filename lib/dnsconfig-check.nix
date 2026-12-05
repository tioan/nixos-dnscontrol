# lib.mkDnsconfigCheck: a check that holds the hand-written part of
# dnsconfig.js against what lib.render assumed about it.
#
# lib.render only sees the declared records. Where a CAA pin lands depends
# on the records along the way, so a record written by hand at the wrong
# name moves the place the CA reads CAA at, or shadows a wildcard. This
# derivation runs offline (no credentials):
#
#   1. `dnscontrol print-ir` of dnsconfig.js with the generated file
#      replaced by an empty one: the hand-written records alone;
#   2. every one of them against `rendered.assumptions` (lib/check-ir.py);
#   3. `dnscontrol check` of dnsconfig.js with the current rendered file.
#
# Arguments:
#   pkgs           nixpkgs for the build platform
#   rendered       the result of lib.render
#   dnsconfig      the directory with dnsconfig.js (it is copied to the
#                  store - leave secrets in plain text out of it)
#   config         dnsconfig.js's file name in that directory
#   generatedFile  the path dnsconfig.js require()s the rendered file from,
#                  relative to that directory
{
  pkgs,
  rendered,
  dnsconfig,
  config ? "dnsconfig.js",
  generatedFile ? "generated.js",
}:
pkgs.runCommand "dnsconfig-check"
  {
    nativeBuildInputs = [
      pkgs.dnscontrol
      pkgs.python3
    ];
    passAsFile = [
      "js"
      "assumptions"
    ];
    inherit (rendered) js;
    assumptions = builtins.toJSON rendered.assumptions;
  }
  ''
    export HOME=$TMPDIR
    cp -r ${dnsconfig} work
    chmod -R u+w work
    cd work
    mkdir -p "$(dirname ${pkgs.lib.escapeShellArg generatedFile})"

    echo "// stand-in: the hand-written records alone" > ${pkgs.lib.escapeShellArg generatedFile}
    dnscontrol print-ir --config ${pkgs.lib.escapeShellArg config} --out $TMPDIR/hand.json
    python3 ${./check-ir.py} "$assumptionsPath" $TMPDIR/hand.json

    cp "$jsPath" ${pkgs.lib.escapeShellArg generatedFile}
    dnscontrol check --config ${pkgs.lib.escapeShellArg config}
    touch $out
  ''
