"""Hold the records written by hand in dnsconfig.js against lib.render's
assumptions.

Usage: check-ir.py <assumptions.json> <ir.json>

<ir.json> is `dnscontrol print-ir` of dnsconfig.js with the generated file
replaced by an empty one, so every record in it was written by hand. Each
assumption names a fully qualified name, a scope ("name": that name only,
"subtree": it and every name below) and the record types it forbids (null:
all). Every record that breaks one is reported; the exit code is 1 if any
does.
"""

import json
import sys


def fqdn(zone, label):
    # print-ir gives labels relative to the zone, "@" for the apex.
    label = label.lower()
    return zone if label == "@" else label + "." + zone


def main(assumptions_path, ir_path):
    with open(assumptions_path) as f:
        rules = json.load(f)
    with open(ir_path) as f:
        ir = json.load(f)

    broken = []
    for domain in ir.get("domains") or []:
        zone = domain["name"].rstrip(".").lower()
        for record in domain.get("records") or []:
            name = fqdn(zone, record["name"])
            for rule in rules:
                at = rule["name"]
                hit = name == at or (rule["scope"] == "subtree" and name.endswith("." + at))
                if hit and (rule["types"] is None or record["type"] in rule["types"]):
                    broken.append(
                        "  %s %s %s: %s - assumed for CAA of %s"
                        % (name, record["type"], record.get("filepos") or "", rule["reason"], rule["for"])
                    )

    if broken:
        print("nixos-dnscontrol: records written by hand break the CAA placement:")
        print("\n".join(sorted(set(broken))))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
