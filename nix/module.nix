# NixOS module `services.fleet-status`: the fleet reporter's units, timer and tmpfiles rule.
#
# Evidence marks used beside each hardening setting:
#   [spike]  recorded as working in the transient-unit experiment on the real machine (specification, section 4)
#   [spec]   the design of the specification (section 6); not exercised on a real machine yet
#   [test]   exercised by this repository's checks (tests/test_hardening.py)
#   [owner]  waits for the real machine (README, "Rehearsal on the real machine")
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.fleet-status;
  inherit (lib)
    mkOption
    mkEnableOption
    mkIf
    types
    ;

  reporter = pkgs.callPackage ./package.nix { };
  python = "${pkgs.python3}/bin/python3";
  main = "${reporter}/libexec/fleet-reporter/main.py";
  systemctl = "${config.systemd.package}/bin/systemctl";

  idType = types.strMatching "[a-z0-9-]{1,32}";
  labelType = types.strMatching "[A-Za-z0-9 ._:@+-]{1,48}";
  unitType = types.strMatching "[A-Za-z0-9:_.@\\-]{1,200}";

  # The Tern host whose collector reads the user units (the assertions allow at most one).
  carrierId =
    let
      ids = lib.attrNames (lib.filterAttrs (_: h: h.readsUserUnits) cfg.ternHosts);
    in
    if ids == [ ] then null else lib.head ids;

  # In rehearsal nothing is sent and the key is a throwaway one made by the sender in its runtime directory.
  rehearsing = cfg.rehearsal;
  rehearsalDirectory = "fleet-status-rehearsal"; # under /run: the sender's runtime directory, shared with the leak check
  rehearsalPath = "/run/${rehearsalDirectory}";
  leakService = "fleet-status-leak-check.service";

  # The directory that holds the signing key: masked from the sender, which receives the key as a credential.
  keyDir = builtins.dirOf cfg.signingKeyFile;
  # The first two components of the key's path (`/run/secrets/fleet/key` is under `/run/secrets`), and the
  # conventional secrets directory, are masked as well, without repeats.
  keyTop =
    "/"
    + lib.concatStringsSep "/" (
      lib.take 2 (lib.splitString "/" (lib.removePrefix "/" cfg.signingKeyFile))
    );
  maskedPaths =
    if cfg.signingKeyFile == null then
      [ "/run/secrets" ]
    else
      lib.unique [
        keyDir
        keyTop
        "/run/secrets"
      ];

  # The id a unit gets in the snapshot: its name without `.service`, normalised to the label set and cut to 48.
  emittedId =
    name:
    builtins.substring 0 48 (
      builtins.replaceStrings [ "\\" ] [ "_" ] (lib.removeSuffix ".service" name)
    );
  hasRepeats = ids: lib.length ids != lib.length (lib.unique ids);

  fragmentDir = "/run/fleet-status";
  keyDirsTheSenderNeeds = [
    "/run/systemd"
    "/run/dbus"
    "/run/fleet-status"
    "/run/user"
    "/run/current-system"
    "/run/wrappers"
  ];
  group = "fleet-status";

  allInterfaces = lib.attrNames cfg.peerTable.wireguard;
  peerNames = lib.unique (
    lib.concatMap (peers: map (peer: peer.name) (lib.attrValues peers)) (
      lib.attrValues cfg.peerTable.wireguard
    )
    ++ lib.attrValues cfg.peerTable.overlay
  );

  config' = name: value: pkgs.writeText "fleet-status-${name}.json" (builtins.toJSON value);

  senderConfig = config' "sender" {
    inherit (cfg) host keyId endpoint;
    inherit (cfg) sessionNames;
    fragmentDir = fragmentDir;
    # Names only. The keys and addresses of the peer table are read by the units that need them.
    inventoryNames = peerNames;
    wireguardInterfaces = allInterfaces;
    ternHosts = lib.attrNames cfg.ternHosts;
    systemUnits = cfg.systemUnits;
    userUnits = cfg.userUnits;
    credential = "signing-key";
    openssl = "${pkgs.openssl.bin}/bin/openssl";
    curl = "${pkgs.curl.bin}/bin/curl";
    rehearsal = rehearsing;
    runtimeDirectory = if rehearsing then rehearsalPath else null;
  };

  # What the leak check is told: names and ranges the module itself knows must never appear in a snapshot. The
  # tunnel's own keys, endpoints and allowed addresses are read by the unit from the tunnel at run time.
  homeOf = user: (config.users.users.${user} or { }).home or null;
  endpointHost =
    let
      m =
        if cfg.endpoint == null then
          null
        else
          builtins.match "https://([A-Za-z0-9.-]+)(:[0-9]+)?/.*" cfg.endpoint;
    in
    if m == null then [ ] else [ (lib.head m) ];
  leakConfig = config' "leak-check" {
    wg = "${pkgs.wireguard-tools}/bin/wg";
    snapshot = "${rehearsalPath}/snapshot.json";
    keys = lib.unique (lib.concatMap lib.attrNames (lib.attrValues cfg.peerTable.wireguard));
    addresses = lib.attrNames cfg.peerTable.overlay;
    endpointHosts = endpointHost;
    accounts = lib.unique (lib.mapAttrsToList (_: h: h.user) cfg.ternHosts);
    homes = lib.unique (
      lib.filter (h: h != null && h != "/var/empty" && h != "/") (
        lib.mapAttrsToList (_: h: homeOf h.user) cfg.ternHosts
      )
    );
  };
  # The timer's interval, in seconds: the result command trusts a rehearsal line for a few of them, no more.
  intervalS = 60;
  maxAgeIntervals = 5;
  resultConfig = config' "rehearsal-result" {
    journalctl = "${config.systemd.package}/bin/journalctl";
    systemctl = "${config.systemd.package}/bin/systemctl";
    maxAgeS = intervalS * maxAgeIntervals;
    senderUnit = "fleet-status-send.service";
    leakUnit = leakService;
    userUnitsDeclared = cfg.userUnits != [ ];
  };
  resultCommand = pkgs.writeShellScriptBin "fleet-status-rehearsal-result" ''
    exec ${python} -B -s -E ${main} rehearsal-result ${resultConfig}
  '';

  wireguardConfig = config' "wireguard" {
    wg = "${pkgs.wireguard-tools}/bin/wg";
    interfaces = lib.mapAttrs (
      _: peers: lib.mapAttrs (_: peer: { inherit (peer) name alwaysOn; }) peers
    ) cfg.peerTable.wireguard;
  };

  ternConfig =
    id: host:
    config' "tern-${id}" {
      binary = host.binary;
      inherit (cfg) sessionNames;
      overlay = cfg.peerTable.overlay;
    };

  # The unit that reads the system units' states and the recorded result of each collector unit: the sender does not
  # talk to the service manager (nor to anything on the system bus), this unit does, and hands over what it read.
  systemUnitsConfig = config' "system-units" {
    inherit systemctl;
    systemUnits = cfg.systemUnits;
    collectors = collectorUnits;
  };
  systemUnitsService = hardeningFor // {
    description = "Fleet status: read the states of the system units and the collectors' results";
    # After the collectors, so that their recorded results are the ones of this run.
    after = [ "systemd-tmpfiles-setup.service" ] ++ collectorUnits;
    serviceConfig =
      common
      // collectorOutput "system-units"
      // {
        ExecStart = "${python} -B -s -E ${main} collect-system-units ${systemUnitsConfig}";
        # [spike] a dynamic user with no capability read unit states over the system bus.
        DynamicUser = true;
        IPAddressDeny = "any";
        RestrictAddressFamilies = [ "AF_UNIX" ]; # the system bus
        ProtectHome = true;
      };
  };

  # The unit that reads the user units: this repository's own code and `systemctl --user show`, nothing else.
  userUnitsConfig = config' "user-units" {
    inherit systemctl;
    userUnits = cfg.userUnits;
  };
  carrierHost = if carrierId == null then null else cfg.ternHosts.${carrierId};
  userUnitsService =
    let
      runtime = carrierHost.environment.XDG_RUNTIME_DIR or "/run/user/invalid"; # an assertion refuses a missing one
    in
    hardeningFor
    // {
      description = "Fleet status: read the user units of the account that runs them";
      after = [ "systemd-tmpfiles-setup.service" ];
      environment.XDG_RUNTIME_DIR = runtime;
      serviceConfig =
        common
        // collectorOutput "user-units"
        // {
          ExecStart = "${python} -B -s -E ${main} collect-user-units ${userUnitsConfig}";
          User = carrierHost.user;
          IPAddressDeny = "any";
          RestrictAddressFamilies = [ "AF_UNIX" ];
          # [test] The user manager answers on `systemd/private` in the account's runtime directory. That one socket is
          # all this unit gets of it: the home directories are hidden (an empty tmpfs over /home, /root and /run/user)
          # and nothing else of the directory is there. The unit can talk to its account's user manager through it, and
          # that is all it does; it runs no workspace program. The leading `-` ignores a socket that does not exist yet
          # (an account that has not logged in): the units are then reported `unknown`.
          ProtectHome = "tmpfs";
          BindReadOnlyPaths = [ "-${runtime}/systemd/private" ];
        };
    };

  # What every unit has. All settings of this block are [spec] except where the unit says otherwise.
  common = {
    Type = "oneshot";
    NoNewPrivileges = true; # [spec] [test: no privilege change is attempted]
    ProtectSystem = "strict"; # [spike] collectors and sender wrote nothing outside their output
    PrivateTmp = true; # [spec]
    ProtectKernelTunables = true; # [spec]
    ProtectControlGroups = true; # [spec]
    RestrictSUIDSGID = true; # [spec]
    RestrictNamespaces = true; # [spec]
    LockPersonality = true; # [spec]
    # [spec] [test] the program, openssl, curl and the stand-ins run with the kernel's write-xor-execute rule on
    # (tests/test_hardening.py). [owner] the real Tern binary has not been run under it.
    MemoryDenyWriteExecute = true;
    # [spec] [test] the system calls of those same runs are all in @system-service. [owner] same limit as above.
    SystemCallFilter = [ "@system-service" ];
    # [spec] A hung child must not leave a collector activating for ever: the timeout turns a hang into a
    # classified failure the sender reads from the unit's recorded result.
    TimeoutStartSec = 30;
    CapabilityBoundingSet = ""; # [spec] no capability; the wireguard unit overrides it
  };

  # A collector does not write files: systemd opens the fragment before dropping privileges, so the
  # collector cannot create, replace or link any other path in the directory (directory is root:fleet-status 0750).
  # [spike] StandardOutput=truncate: into a root 0750 directory; LimitFSIZE=65536 cut an oversized writer and failed it.
  collectorOutput = section: {
    StandardOutput = "truncate:${fragmentDir}/${section}.json";
    LimitFSIZE = 65536;
  };

  hardeningFor = {
    restartIfChanged = false;
    stopIfChanged = false;
  };

  wireguardService = hardeningFor // {
    description = "Fleet status: read WireGuard state";
    after = [ "systemd-tmpfiles-setup.service" ];
    serviceConfig =
      common
      // collectorOutput "wireguard"
      // {
        ExecStart = "${python} -B -s -E ${main} collect-wireguard ${wireguardConfig}";
        # [spike] a dynamic non-root user with only an ambient CAP_NET_ADMIN read both interfaces.
        DynamicUser = true;
        AmbientCapabilities = [ "CAP_NET_ADMIN" ];
        CapabilityBoundingSet = [ "CAP_NET_ADMIN" ];
        # [spike] with these two the unit could not open a TCP connection and could not read /run/secrets.
        IPAddressDeny = "any";
        RestrictAddressFamilies = [
          "AF_NETLINK"
          "AF_UNIX"
        ];
        ProtectHome = true; # [spec]
      };
  };

  ternService =
    id: host:
    hardeningFor
    // {
      description = "Fleet status: read Tern host ${id}";
      after = [ "systemd-tmpfiles-setup.service" ];
      environment = host.environment;
      serviceConfig =
        common
        // collectorOutput "tern-${id}"
        // {
          ExecStart = "${python} -B -s -E ${main} collect-tern ${ternConfig id host}";
          User = host.user;
          # [spike] tern inspect worked as the daemon's own account and as the primary user with no IP network.
          IPAddressDeny = "any";
          RestrictAddressFamilies = [ "AF_UNIX" ];
          # [spec] the Tern binary of a host may live under the home profile, which must stay readable. The account's
          # runtime directory (its user manager's sockets, an agent's) is never visible to this unit: the user units
          # are read by their own unit, which runs no workspace program.
          ProtectHome = if host.readsHome then "read-only" else true;
          # [test] Whatever `ProtectHome` leaves, `/run/user` (the user manager's and agents' sockets, which a
          # process of the account could use to start an unsandboxed process) is not there for the workspace program.
          InaccessiblePaths = [ "-/run/user" ];
          # [test] A network namespace of its own: the unit has no network, and with it no abstract socket of the
          # account's (they belong to a network namespace). Filesystem sockets (the daemon's) are not affected.
          PrivateNetwork = true;
        };
    };

  # What differs between normal operation and rehearsal is only here: the credential and the network.
  senderCredential = {
    LoadCredential = "signing-key:${cfg.signingKeyFile}"; # [spec] the key reaches the unit as a credential only
    # [owner] An empty default of the same credential: when the key file is missing the manager can still start the
    # unit, the sender sees an empty credential and reports `sign/key-missing`, and it never signs with a fallback
    # (an empty file is refused). LoadCredential takes priority over SetCredential (systemd.exec). Confirmed by the
    # by-hand run of this unit with a missing key (README, "Rehearsal on the real machine").
    SetCredential = "signing-key:";
  };
  senderNetwork = {
    # [spec] No AF_NETLINK: the sender holds no capability and has no business with interfaces. [owner] Name
    # resolution of the real endpoint under this filter is exercised by the first normal run (README, "Rehearsal on the real machine").
    RestrictAddressFamilies = [
      "AF_INET"
      "AF_INET6"
      "AF_UNIX" # the name-service daemon's socket (the bus socket is masked)
    ];
    # [spec] the sender cannot reach link-local addresses nor the overlay networks; [owner] ranges are the machine's.
    IPAddressDeny = [
      "link-local"
      "multicast"
    ]
    ++ cfg.denyAddresses;
  };
  # The sender reads no unit state: it never needs the system bus, so its socket is masked in both modes (a path that
  # does not exist is ignored).
  # The Nix daemon's socket is masked too, in both modes: the daemon fetches addresses, so a requested address could
  # carry data out, and the sender has no use for it.
  busPaths = [
    "/run/dbus"
    "/run/systemd/private"
    "/nix/var/nix/daemon-socket"
  ];
  nameServicePaths = [
    "/run/nscd"
    "/run/systemd/resolve"
    "/var/lib/sss"
  ];
  rehearsalUser = "fleet-status-rehearsal";
  # The sender and the leak check name the same runtime directory and must agree on everything that decides whether
  # systemd keeps it private (a dynamic user's directory lives under /run/private): the user, `DynamicUser` and, because
  # a dynamic user's runtime directory is private unless it is removed when the unit stops, `RuntimeDirectoryPreserve`.
  # With one definition for both there is no migration of the directory between them at each run. The leak check
  # removes the snapshot itself, as soon as it has read it.
  sharedRuntime = {
    DynamicUser = true;
    User = rehearsalUser;
    RuntimeDirectory = rehearsalDirectory;
    RuntimeDirectoryMode = "0700";
    RuntimeDirectoryPreserve = "yes";
  };

  # [test] In rehearsal sending is impossible, not skipped: no address family but the local sockets,
  # and no address at all.
  senderNoNetwork = {
    RestrictAddressFamilies = [ "AF_UNIX" ];
    IPAddressDeny = "any";
    # A network namespace of its own, with no interface: also cuts every abstract socket (they belong to a network
    # namespace). Filesystem sockets (the journal's) are not affected.
    PrivateNetwork = true;
    # A name lookup from the sandbox would make the system's name-service daemon (or the resolver) send a DNS query,
    # which can carry data out. The sender never resolves a name; the sockets of those services are masked (a path
    # that does not exist is ignored). What stays reachable: the journal (README).
    InaccessiblePaths = map (p: "-${p}") (maskedPaths ++ busPaths ++ nameServicePaths);
    # The sender and the leak check share one dynamic user and one runtime directory (`sharedRuntime`), so that the
    # snapshot can stay mode 0600. It is kept there for the leak check; the key of the run is made there and deleted
    # at once.
    StandardError = "null"; # nothing but the one line, which the program itself writes, reaches the journal
  }
  // sharedRuntime;

  sendService = hardeningFor // {
    description =
      if rehearsing then
        "Fleet status: assemble, sign and verify the snapshot (rehearsal: nothing is sent)"
      else
        "Fleet status: assemble, sign and send the snapshot";
    after = [
      "systemd-tmpfiles-setup.service"
    ]
    ++ lib.optional (!rehearsing) "network-online.target"
    ++ collectorUnits
    ++ [ systemUnitsUnit ];
    wants = lib.optional (!rehearsing) "network-online.target" ++ collectorUnits ++ [ systemUnitsUnit ];
    # The leak check runs after a sender that finished; a sender that failed leaves no snapshot to search, and the
    # result command says so.
    onSuccess = lib.optional rehearsing leakService;
    serviceConfig =
      common
      // {
        ExecStart = "${python} -B -s -E ${main} send ${senderConfig}";
        # [spike] a dynamic user with no capability could reach an HTTPS endpoint (it read unit states then; the system-units
        # unit does that now, and the bus socket is masked here).
        DynamicUser = true;
        SupplementaryGroups = [ group ]; # [spike] only with the directory's group can the fragments be read
        # [spec] The directory that holds the key, the top of the tree it sits in, and the conventional secrets
        # directory are not visible to the sender; only the credential the manager hands over is. The leading `-`
        # ignores a path that does not exist, so an absent directory cannot fail namespace setup before the program
        # reports a missing key. [owner] Confirmed by the owner's run (README, "Rehearsal on the real machine").
        InaccessiblePaths = map (p: "-${p}") (maskedPaths ++ busPaths);
        ProtectHome = true; # [spec]
        # [test] A crash of the sender or of a tool it runs must not leave the throwaway key in a core dump.
        LimitCORE = 0;
      }
      // (if rehearsing then senderNoNetwork else senderCredential // senderNetwork);
  };

  # [test] The leak check of a rehearsal: the sender's dynamic user (so that it can read the snapshot, mode 0600) with
  # the one capability that reads the tunnel's state, like the tunnel collector; no network, no write access outside
  # its runtime directory, nothing it does not need, and nothing on its standard error (an exception could carry a value).
  leakCheckService = hardeningFor // {
    description = "Fleet status: search the rehearsal snapshot for what must never appear";
    after = [ "fleet-status-send.service" ];
    serviceConfig =
      common
      // sharedRuntime
      // {
        ExecStart = "${python} -B -s -E ${main} leak-check ${leakConfig}";
        AmbientCapabilities = [ "CAP_NET_ADMIN" ]; # `wg show` of the tunnel
        CapabilityBoundingSet = [ "CAP_NET_ADMIN" ];
        IPAddressDeny = "any";
        RestrictAddressFamilies = [
          "AF_NETLINK"
          "AF_UNIX"
        ];
        ProtectHome = true;
        PrivateDevices = true;
        ProtectProc = "invisible";
        ProcSubset = "pid";
        StandardError = "null";
        InaccessiblePaths = [
          "-/run/secrets"
          "-/run/user"
          "-${fragmentDir}"
        ];
      };
  };

  systemUnitsUnit = "fleet-status-system-units.service";
  collectorUnits = [
    "fleet-status-wireguard.service"
  ]
  ++ map (id: "fleet-status-tern-${id}.service") (lib.attrNames cfg.ternHosts)
  ++ lib.optional (carrierId != null) "fleet-status-user-units.service";

  unitSuffixes = [
    ".service"
    ".socket"
    ".timer"
    ".target"
    ".mount"
    ".path"
  ];
  normalise =
    name: if lib.any (s: lib.hasSuffix s name) unitSuffixes then name else "${name}.service";
in
{
  options.services.fleet-status = {
    enable = mkEnableOption "the fleet reporter: collectors and a sender that posts a signed snapshot of this machine's state every 60 seconds";

    endpoint = mkOption {
      type = types.nullOr types.str;
      default = null;
      example = "https://admin.example.test/api/fleet-status/ingest";
      description = ''
        The URL snapshots are posted to: origin and path, `https`, no query, no credentials. It is also the
        audience the signature is bound to, so it must equal, character for character, the audience the
        receiving site expects. Required: a wrong default would send the first report to the wrong place.
      '';
    };

    host = mkOption {
      type = types.nullOr idType;
      default = null;
      example = "machine-1";
      description = "The host name carried in the snapshot. The receiving site requires it to equal the host bound to the signing key; lower-case letters, digits and `-`, at most 32 characters.";
    };

    keyId = mkOption {
      type = types.nullOr idType;
      default = null;
      example = "collector-1";
      description = "The identifier of the signing key in the receiving site's key registry (sent as `x-socle-key`).";
    };

    signingKeyFile = mkOption {
      type = types.nullOr types.str;
      default = null;
      example = "/run/secrets/fleet-status-signing-key";
      description = ''
        Absolute path of the Ed25519 private key (PKCS#8 PEM, as `openssl genpkey -algorithm ed25519` writes it)
        that signs the snapshots. Received only as a path and delivered to the sender as a credential; it is
        never read at evaluation and never enters the store. It must be a canonical absolute path (no `.` or `..`
        segment, no `//`), outside the store, and a plain string: never interpolate a Nix path or a derivation into
        it, which would copy the key into the store before this module can refuse it. Its directory is made
        inaccessible to the sending unit, so it must be a directory of its own at least two levels deep (for
        instance `/run/secrets/fleet-status/key`), not `/run` or `/etc`, and not a directory the sender needs.
      '';
    };

    sessionNames = mkOption {
      type = types.enum [
        "counts-only"
        "names"
      ];
      default = "counts-only";
      description = ''
        `counts-only`: Tern sessions are reported as a count, and a client that names itself (through the
        relay) is reported without a name. `names`: session names and such client-reported device labels are
        reported, after normalisation to the schema's character set, and nothing else about a session.
      '';
    };

    systemUnits = mkOption {
      type = types.listOf unitType;
      default = [ ];
      example = [ "example-daemon.service" ];
      description = "System units whose state is reported. A name without a type suffix is a service. At most 64 units in total with `userUnits`.";
      apply = map normalise;
    };

    userUnits = mkOption {
      type = types.listOf unitType;
      default = [ ];
      example = [ "example-user-unit.service" ];
      description = "User units whose state is reported, read by the Tern host that sets `readsUserUnits` (the one whose account runs the user manager). Needs `XDG_RUNTIME_DIR` in that host's `environment`.";
      apply = map normalise;
    };

    ternHosts = mkOption {
      default = { };
      description = "The Tern hosts to report, by id (lower-case letters, digits and `-`, at most 32 characters). Each gets its own collector unit running as its own account, without network. At most 8.";
      type = types.attrsOf (
        types.submodule {
          options = {
            user = mkOption {
              type = types.str;
              example = "tern-example";
              description = "The account that owns the daemon; the collector runs as this user, so no process crosses a user boundary.";
            };
            binary = mkOption {
              type = types.strMatching "/.*";
              example = "/path/to/tern";
              description = "Absolute path of the `tern` executable that answers `inspect --json` and `--version`.";
            };
            environment = mkOption {
              type = types.attrsOf types.str;
              default = { };
              example = {
                TERN_DAEMON_SOCKET = "/path/to/daemon.sock";
              };
              description = "Environment of the collector unit: whatever the daemon's client needs to find its socket.";
            };
            readsHome = mkOption {
              type = types.bool;
              default = false;
              description = "The binary or the runtime state lives under /home: the unit then sees it read-only instead of not at all.";
            };
            readsUserUnits = mkOption {
              type = types.bool;
              default = false;
              description = "The declared `userUnits` are read by their own small unit, `fleet-status-user-units`, running as this host's account (the account whose user manager owns them), and not by the unit that runs the workspace program. That unit can talk to the account's user manager and nothing else; it needs `environment.XDG_RUNTIME_DIR` set to `/run/user/<uid>`. At most one host.";
            };
          };
        }
      );
    };

    peerTable = mkOption {
      default = { };
      description = ''
        What the units need to give peers a name. Public keys and addresses stay in the unit that reads them
        and are never emitted; a snapshot carries names only.
      '';
      type = types.submodule {
        options = {
          wireguard = mkOption {
            default = { };
            example = {
              wg-example = {
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" = {
                  name = "peer-1";
                  alwaysOn = true;
                };
              };
            };
            description = "Interface name to peer public key to peer. The interfaces named here are the ones reported (at most 8, at most 64 peers each). A key that is not listed is reported as `unknown`.";
            type = types.attrsOf (
              types.attrsOf (
                types.submodule {
                  options = {
                    name = mkOption {
                      type = labelType;
                      description = "The peer's name in the snapshot (letters, digits and ` ._:@+-`, at most 48 characters). `unknown` is reserved.";
                    };
                    alwaysOn = mkOption {
                      type = types.bool;
                      default = false;
                      description = "The peer is declared always connected: the page may call it down, not merely idle, when it stops handshaking.";
                    };
                  };
                }
              )
            );
          };
          overlay = mkOption {
            type = types.attrsOf labelType;
            default = { };
            example = {
              "192.0.2.10" = "peer-1";
            };
            description = "Overlay address of a peer to its name, used to name the clients a Tern daemon reports. The addresses are never emitted.";
          };
        };
      };
    };

    rehearsal = mkOption {
      type = types.bool;
      default = false;
      description = ''
        Rehearsal: the units of normal operation (same accounts, same sandboxes, same timer) collect and assemble
        on the real machine, but nothing is sent. The sender then has no network at all, `endpoint`, `keyId` and
        `signingKeyFile` may be unset, and the snapshot is signed with a throwaway key the sender makes in its
        private runtime directory (never written elsewhere, never logged). The sender validates the snapshot,
        signs it, verifies its own signature and writes one journal line of fixed codes and counts; a second
        unit, run after it as root, searches the snapshot for what must never appear. The command
        `fleet-status-rehearsal-result` prints the verdict. Turn it off, and set the endpoint and the key, for
        normal operation.
      '';
    };

    denyAddresses = mkOption {
      type = types.listOf types.str;
      default = [ ];
      example = [ "192.0.2.0/24" ];
      description = "Address ranges the sender cannot reach besides link-local and multicast: the overlay networks of the machine. Applied as `IPAddressDeny=` on the sending unit.";
    };
  };

  config = mkIf cfg.enable {
    assertions =
      let
        ternCount = lib.length (lib.attrNames cfg.ternHosts);
        interfaceCount = lib.length allInterfaces;
        carriers = lib.filter (h: h.readsUserUnits) (lib.attrValues cfg.ternHosts);
      in
      [
        {
          assertion =
            (rehearsing && cfg.endpoint == null)
            || (
              cfg.endpoint != null
              && builtins.match "https://[A-Za-z0-9.-]+(:[0-9]{1,5})?/[^?#[:space:]@]*" cfg.endpoint != null
            );
          message = "services.fleet-status.endpoint must be set to an https URL with a path, without query, fragment or credentials.";
        }
        {
          assertion = cfg.host != null && (cfg.keyId != null || rehearsing);
          message = "services.fleet-status.host and services.fleet-status.keyId must be set (the key id only in rehearsal may stay unset): no default names a real machine.";
        }
        {
          assertion =
            (rehearsing && cfg.signingKeyFile == null)
            || (
              cfg.signingKeyFile != null
              && !(builtins.hasContext cfg.signingKeyFile)
              && builtins.match "(/[A-Za-z0-9._@:+-]+)+" cfg.signingKeyFile != null
              && lib.all (s: s != "." && s != "..") (lib.splitString "/" cfg.signingKeyFile)
              && cfg.signingKeyFile != builtins.storeDir
              && !(lib.hasPrefix "${builtins.storeDir}/" cfg.signingKeyFile)
              && builtins.match "/[^/]+/[^/]+(/.*)?" keyDir != null
              && !(lib.any (p: keyDir == p || lib.hasPrefix "${p}/" keyDir) keyDirsTheSenderNeeds)
            );
          message = "services.fleet-status.signingKeyFile must be a canonical absolute path given as a plain string, outside the Nix store, in a directory at least two levels deep that is not one the sender needs (it is read at run time, never copied, and its directory is hidden from the sender).";
        }
        {
          assertion = lib.all (n: builtins.match "[a-z0-9-]{1,32}" n != null) (lib.attrNames cfg.ternHosts);
          message = "services.fleet-status.ternHosts: every id must match [a-z0-9-]{1,32}.";
        }
        {
          assertion = ternCount <= 8 && interfaceCount <= 8;
          message = "services.fleet-status: at most 8 Tern hosts and 8 WireGuard interfaces (the snapshot format's limits).";
        }
        {
          assertion = lib.all (n: builtins.match "[A-Za-z0-9_][A-Za-z0-9._-]{0,14}" n != null) allInterfaces;
          message = "services.fleet-status.peerTable.wireguard: interface names are at most 15 characters from [A-Za-z0-9._-] and do not start with '-' or '.'.";
        }
        {
          assertion = lib.all (peers: lib.length (lib.attrNames peers) <= 64) (
            lib.attrValues cfg.peerTable.wireguard
          );
          message = "services.fleet-status.peerTable.wireguard: at most 64 peers per interface.";
        }
        {
          assertion = lib.all (
            peers: lib.all (k: builtins.match "[A-Za-z0-9+/]{43}=" k != null) (lib.attrNames peers)
          ) (lib.attrValues cfg.peerTable.wireguard);
          message = "services.fleet-status.peerTable.wireguard: peer keys are WireGuard public keys (44 characters of base64).";
        }
        {
          # An inventory name is sent as it is. One that reads as a host and a port (`build:25`) or as an address
          # would be refused by the sender on every run, costing the whole section, so it cannot be configured.
          # Stricter than the sender's own test on purpose: no colon at all, and no dotted quad.
          assertion = lib.all (
            n:
            builtins.match ".*:.*" n == null
            && builtins.match ".*[0-9]{1,3}[.][0-9]{1,3}[.][0-9]{1,3}[.][0-9]{1,3}.*" n == null
          ) peerNames;
          message = "services.fleet-status.peerTable: a peer name must not contain a colon or an IPv4 address: a name that reads as a host and a port (`build:25`) or as an address is never sent, and the sender would refuse the whole section on every run.";
        }
        {
          assertion = !(lib.elem "unknown" peerNames);
          message = "services.fleet-status.peerTable: the name `unknown` is reserved for keys the table does not list.";
        }
        {
          assertion =
            !(hasRepeats (map emittedId cfg.systemUnits)) && !(hasRepeats (map emittedId cfg.userUnits));
          message = "services.fleet-status: two units in systemUnits (or in userUnits) become the same id in the snapshot (a name and its `.service` spelling, or names that share their first 48 characters).";
        }
        {
          assertion = lib.length cfg.systemUnits + lib.length cfg.userUnits <= 64;
          message = "services.fleet-status: at most 64 units in systemUnits and userUnits together.";
        }
        {
          assertion = lib.length carriers <= 1 && (cfg.userUnits == [ ] || lib.length carriers == 1);
          message = "services.fleet-status: userUnits needs exactly one ternHosts entry with readsUserUnits = true (and no more than one such entry).";
        }
        {
          assertion = lib.all (
            h:
            !h.readsUserUnits
            || builtins.match "/run/user/[0-9]{1,10}" (h.environment.XDG_RUNTIME_DIR or "") != null
          ) (lib.attrValues cfg.ternHosts);
          message = "services.fleet-status.ternHosts: a host with readsUserUnits needs environment.XDG_RUNTIME_DIR set to its account's runtime directory (/run/user/<uid>): the unit that reads the user units binds that account's `systemd/private` socket and nothing else of it.";
        }
        {
          assertion = lib.all (
            h:
            builtins.match "[A-Za-z_][A-Za-z0-9_-]{0,31}" h.user != null
            && h.user != "root"
            && (config.users.users.${h.user}.uid or null) != 0
          ) (lib.attrValues cfg.ternHosts);
          message = "services.fleet-status.ternHosts: a collector runs as a named account that is not root (no empty name, no numeric id, no account with uid 0).";
        }
      ];

    users.groups.${group} = { };

    # root:fleet-status 0750: only the sender (through the group) reads the fragments, and nothing can create
    # files in it but systemd, which opens each collector's output before dropping privileges.
    systemd.tmpfiles.rules = [ "d ${fragmentDir} 0750 root ${group} -" ];

    # The command that reads the last rehearsal's verdict from the journal (read access to the journal is all it needs).
    environment.systemPackages = lib.optional rehearsing resultCommand;

    systemd.services = {
      fleet-status-wireguard = wireguardService;
      fleet-status-send = sendService;
    }
    // {
      fleet-status-system-units = systemUnitsService;
    }
    // lib.optionalAttrs rehearsing { fleet-status-leak-check = leakCheckService; }
    // lib.optionalAttrs (carrierId != null) { fleet-status-user-units = userUnitsService; }
    // lib.mapAttrs' (
      id: host: lib.nameValuePair "fleet-status-tern-${id}" (ternService id host)
    ) cfg.ternHosts;

    systemd.timers.fleet-status = {
      description = "Fleet status: report every 60 seconds";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnBootSec = "1min";
        OnUnitActiveSec = "${toString intervalS}s";
        AccuracySec = "5s";
        Unit = "fleet-status-send.service";
      };
    };
  };
}
