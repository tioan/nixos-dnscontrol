# dnscontrol with its provider credentials kept sops-encrypted.
#
# For the commands that talk to providers it adds
#   --creds "!sops -d <file> --output-type json"
# so dnscontrol reads the decrypted JSON from sops's stdout and the
# credentials never touch the disk. Every other command, and every call that
# already names --creds, goes to dnscontrol unchanged.
#
# The file is $DNSCONTROL_SOPS_CREDS, by default creds.sops.json in the
# current directory (next to dnsconfig.js). `--output-type json` comes last
# on purpose: dnscontrol takes a --creds value ending in .json for a file
# name, even after the `!`.
{
  writeShellApplication,
  dnscontrol,
  sops,
}:
writeShellApplication {
  name = "dnscontrol-sops";
  runtimeInputs = [
    dnscontrol
    sops
  ];
  text = ''
    creds=''${DNSCONTROL_SOPS_CREDS:-creds.sops.json}

    case "''${1:-}" in
      preview | push | ppreview | ppush | check-creds | get-zones | get-certs) ;;
      *) exec dnscontrol "$@" ;;
    esac

    for arg in "$@"; do
      case "$arg" in
        --creds | --creds=*) exec dnscontrol "$@" ;;
      esac
    done

    [ -f "$creds" ] || {
      echo "dnscontrol-sops: $creds not found (set DNSCONTROL_SOPS_CREDS)" >&2
      exit 1
    }

    cmd=$1
    shift
    exec dnscontrol "$cmd" --creds "!sops -d $(printf '%q' "$creds") --output-type json" "$@"
  '';
  meta = {
    description = "dnscontrol with sops-encrypted provider credentials";
    mainProgram = "dnscontrol-sops";
  };
}
