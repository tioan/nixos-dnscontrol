# lib.render: the records declared by services.dnscontrol in a set of
# configurations, checked and rendered as DNSControl `D_EXTEND` calls.
#
# Arguments:
#   lib             nixpkgs' lib
#   zones           the zones dnsconfig.js declares with D(); every record
#                   and every CAA name has to fall into one of them
#   configurations  attrset of evaluated configurations (nixosSystem,
#                   darwinSystem: anything with a .config); those without
#                   the module are skipped
#   extra           declarations that belong to no host, in the shape of
#                   services.dnscontrol: { records, caaClients, caaTtl }
#                   (all optional), e.g. a service on a device outside the
#                   flake
#
# Result: { records, caa, js }
#   records  every record, normalized and sorted - CAA pins included
#   caa      per node (the name the CA reads CAA at): the clients pinned
#   js       the file to commit next to dnsconfig.js and load with
#            require("./<file>.js") after the D() calls
#
# Errors (thrown, so a flake check fails before anything is pushed):
#   - a record or CAA name outside `zones`
#   - two hosts claiming the same name with `address`
#   - a CNAME next to another record at the same name, or two targets
#   - one RRset with different TTLs
#   - a CAA name whose CNAME leads out of `zones` (the pin could not be
#     placed where the CA reads it), or a CNAME loop
#   - a CAA record declared by hand at a name that gets generated pins
#
# CAA placement follows RFC 8659: the CA asks for CAA at the name and its
# resolver follows a CNAME, so the record set that applies to a name behind
# a CNAME is the one at the CNAME's final target. All clients of all names
# that end at one target are merged into one RRset there: one `issue` per
# account and method, and `issuewild ";"` (no wildcard certificates).
{
  lib,
  zones,
  configurations ? { },
  extra ? { },
}:
let
  inherit (lib)
    concatMap
    concatStringsSep
    filter
    hasSuffix
    removeSuffix
    sort
    unique
    ;

  # --- names ------------------------------------------------------------

  sortedZones = sort (a: b: builtins.stringLength a > builtins.stringLength b) zones;

  zoneOf =
    fqdn:
    let
      m = filter (z: fqdn == z || hasSuffix ".${z}" fqdn) sortedZones;
    in
    if m == [ ] then null else builtins.head m;

  requireZone =
    what: fqdn:
    let
      z = zoneOf fqdn;
    in
    if z == null then
      throw "nixos-dnscontrol: ${what}: ${fqdn} is in none of the zones (${concatStringsSep ", " zones})"
    else
      z;

  fqdnOf = zone: name: if name == "@" then zone else "${name}.${zone}";
  labelOf = zone: fqdn: if fqdn == zone then "@" else removeSuffix ".${zone}" fqdn;

  # A target name as DNSControl reads it: absolute with a trailing dot,
  # otherwise relative to the zone.
  absTarget =
    zone: v:
    if hasSuffix "." v then
      v
    else if v == "@" then
      "${zone}."
    else
      "${v}.${zone}.";

  hasTarget = t: t == "CNAME" || t == "MX" || t == "NS";

  # --- declarations -----------------------------------------------------

  sources =
    lib.mapAttrs (_: c: c.config.services.dnscontrol.declared) (
      lib.filterAttrs (
        _: c: c ? config && c.config ? services && c.config.services ? dnscontrol
      ) configurations
    )
    // lib.optionalAttrs (extra != { }) {
      "<extra>" = {
        address = null;
        records = extra.records or [ ];
        caaClients = extra.caaClients or { };
        caaTtl = extra.caaTtl or null;
      };
    };

  normalize =
    source: r:
    let
      fqdn = fqdnOf r.zone r.name;
      zone = requireZone "record ${r.type} ${r.name} (${source})" fqdn;
    in
    assert lib.assertMsg (
      r.zone == zone
    ) "nixos-dnscontrol: ${source}: ${fqdn} belongs to zone ${zone}, not ${r.zone}";
    assert lib.assertMsg (
      r.type != "MX" || (r.priority or null) != null
    ) "nixos-dnscontrol: ${source}: MX ${fqdn} needs a priority";
    assert lib.assertMsg (
      r.type != "CAA" || (r.tag or null) != null
    ) "nixos-dnscontrol: ${source}: CAA ${fqdn} needs a tag";
    {
      inherit source zone fqdn;
      inherit (r) type;
      name = labelOf zone fqdn;
      value = if hasTarget r.type then absTarget zone r.value else r.value;
      priority = if r.type == "MX" then r.priority else null;
      tag = if r.type == "CAA" then r.tag else null;
      ttl = r.ttl or null;
    };

  addressRecords =
    a:
    lib.optionals (a != null) (
      lib.optional (a.ipv4 != null) {
        inherit (a) zone name ttl;
        type = "A";
        value = a.ipv4;
      }
      ++ lib.optional (a.ipv6 != null) {
        inherit (a) zone name ttl;
        type = "AAAA";
        value = a.ipv6;
      }
    );

  declaredRecords = concatMap (
    source:
    let
      s = sources.${source};
    in
    map (normalize source) (addressRecords (s.address or null) ++ (s.records or [ ]))
  ) (lib.attrNames sources);

  # --- checks on the declared records ------------------------------------

  # Two hosts with the same name in `address`.
  addressOwners = lib.foldl' (
    acc: source:
    let
      a = sources.${source}.address or null;
    in
    if a == null then
      acc
    else
      let
        fqdn = fqdnOf a.zone a.name;
      in
      acc // { ${fqdn} = (acc.${fqdn} or [ ]) ++ [ source ]; }
  ) { } (lib.attrNames sources);
  addressClashes = lib.filterAttrs (_: s: builtins.length s > 1) addressOwners;

  key = r: "${r.zone}|${r.name}|${r.type}|${toString r.priority}|${toString r.tag}|${r.value}";
  rrsetKey = r: "${r.fqdn}|${r.type}";

  # One record per key; the source of the first one is kept.
  dedup =
    rs:
    lib.attrValues (
      lib.foldl' (acc: r: if acc ? ${key r} then acc else acc // { ${key r} = r; }) { } rs
    );

  byName = lib.groupBy (r: r.fqdn);
  byRrset = lib.groupBy rrsetKey;

  checkRecords =
    rs:
    let
      cnameClashes = lib.filterAttrs (
        _: g:
        lib.any (r: r.type == "CNAME") g
        && (lib.any (r: r.type != "CNAME") g || builtins.length (unique (map (r: r.value) g)) > 1)
      ) (byName rs);
      ttlClashes = lib.filterAttrs (_: g: builtins.length (unique (map (r: r.ttl) g)) > 1) (byRrset rs);
      describe = g: concatStringsSep ", " (map (r: "${r.type} ${r.value} (${r.source})") g);
    in
    if addressClashes != { } then
      throw "nixos-dnscontrol: address claimed by more than one host: ${
        concatStringsSep "; " (
          lib.mapAttrsToList (n: s: "${n} by ${concatStringsSep ", " s}") addressClashes
        )
      }"
    else if cnameClashes != { } then
      throw "nixos-dnscontrol: a CNAME must be the only record at its name: ${
        concatStringsSep "; " (lib.mapAttrsToList (n: g: "${n}: ${describe g}") cnameClashes)
      }"
    else if ttlClashes != { } then
      throw "nixos-dnscontrol: one RRset, different TTLs: ${concatStringsSep "; " (lib.attrNames ttlClashes)}"
    else
      rs;

  plainRecords = checkRecords (dedup declaredRecords);

  # --- CAA ----------------------------------------------------------------

  cnames = lib.listToAttrs (
    map (r: lib.nameValuePair r.fqdn (removeSuffix "." r.value)) (
      filter (r: r.type == "CNAME") plainRecords
    )
  );

  # The name whose CAA RRset applies to `fqdn`: the end of its CNAME chain.
  nodeOf =
    origin: fqdn: hops:
    if hops > 16 then
      throw "nixos-dnscontrol: CNAME loop behind ${origin}"
    else if cnames ? ${fqdn} then
      let
        t = cnames.${fqdn};
      in
      if zoneOf t == null then
        throw "nixos-dnscontrol: CAA for ${origin} would be read at ${t}, outside the zones - pin it there yourself or leave it out"
      else
        nodeOf origin t (hops + 1)
    else
      fqdn;

  clients = concatMap (
    source:
    let
      s = sources.${source};
    in
    lib.mapAttrsToList (client: c: {
      inherit source client;
      inherit (c) accountUri method issuer;
      names = unique c.names;
      ttl = s.caaTtl or null;
    }) (s.caaClients or { })
  ) (lib.attrNames sources);

  pins = concatMap (
    c:
    map (
      n:
      let
        node = nodeOf n n 0;
      in
      builtins.seq (requireZone "CAA name ${n} (${c.source}/${c.client})" n) {
        inherit node;
        name = n;
        entry = {
          inherit (c) source client;
          value = "${c.issuer}; accounturi=${c.accountUri}; validationmethods=${c.method}";
        };
        inherit (c) ttl;
      }
    ) c.names
  ) clients;

  caa = lib.mapAttrs (_: ps: {
    names = sort builtins.lessThan (unique (map (p: p.name) ps));
    clients = sort builtins.lessThan (unique (map (p: "${p.entry.source}/${p.entry.client}") ps));
    values = sort builtins.lessThan (unique (map (p: p.entry.value) ps));
    ttl =
      let
        ts = filter (t: t != null) (map (p: p.ttl) ps);
      in
      if ts == [ ] then null else lib.foldl' lib.min (builtins.head ts) ts;
  }) (lib.groupBy (p: p.node) pins);

  handCaa = filter (r: r.type == "CAA" && caa ? ${r.fqdn}) plainRecords;

  caaRecords =
    if handCaa != [ ] then
      throw "nixos-dnscontrol: CAA declared by hand where pins are generated: ${
        concatStringsSep ", " (unique (map (r: "${r.fqdn} (${r.source})") handCaa))
      }"
    else
      concatMap (
        node:
        let
          n = caa.${node};
          zone = zoneOf node;
          mk = tag: value: {
            source = "<caa>";
            inherit
              zone
              tag
              value
              ;
            inherit (n) ttl;
            fqdn = node;
            name = labelOf zone node;
            type = "CAA";
            priority = null;
          };
        in
        map (mk "issue") n.values ++ [ (mk "issuewild" ";") ]
      ) (lib.attrNames caa);

  # --- output -------------------------------------------------------------

  typeOrder = {
    NS = "0";
    A = "1";
    AAAA = "2";
    CNAME = "3";
    MX = "4";
    TXT = "5";
    CAA = "6";
  };
  # issue before issuewild, as people write them.
  tagOrder = t: if t == "issuewild" then "1" else "0";
  sortKey = r: "${r.zone}|${r.name}|${typeOrder.${r.type}}|${tagOrder r.tag}|${r.value}";
  records = sort (a: b: sortKey a < sortKey b) (plainRecords ++ caaRecords);

  str = builtins.toJSON;
  ttlArg = r: lib.optionalString (r.ttl != null) ", TTL(${toString r.ttl})";
  call =
    r:
    if r.type == "MX" then
      "MX(${str r.name}, ${toString r.priority}, ${str r.value}${ttlArg r})"
    else if r.type == "CAA" then
      "CAA(${str r.name}, ${str r.tag}, ${str r.value}${ttlArg r})"
    else
      "${r.type}(${str r.name}, ${str r.value}${ttlArg r})";

  zoneBlock =
    zone:
    let
      rs = filter (r: r.zone == zone) records;
    in
    lib.optionalString (rs != [ ]) ''
      D_EXTEND(${str zone},
      ${concatStringsSep ",\n" (map (r: "  ${call r}") rs)}
      );
    '';

  js = ''
    // Generated by nixos-dnscontrol (lib.render) from the flake's
    // services.dnscontrol declarations - do not edit, regenerate instead.
    // Loaded by dnsconfig.js with require() after its D() calls.
  ''
  + concatStringsSep "\n" (filter (b: b != "") (map zoneBlock (sort builtins.lessThan zones)));
in
{
  inherit records caa js;
}
