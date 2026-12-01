# Evaluates the module under several configurations and writes what the checks assert as JSON.
# Nothing here builds a system: only option values and unit texts are evaluated.
{
  self,
  nixpkgs,
  pkgs,
}:
let
  inherit (pkgs) lib;

  eval =
    modules:
    nixpkgs.lib.nixosSystem {
      inherit (pkgs.stdenv.hostPlatform) system;
      modules = [
        {
          boot.loader.grub.enable = false;
          fileSystems."/" = {
            device = "/dev/example";
            fsType = "ext4";
          };
          system.stateVersion = "25.05";
          # An existing unit, to show the module leaves it alone.
          systemd.services.example-existing = {
            serviceConfig.ExecStart = "${pkgs.coreutils}/bin/true";
            wantedBy = [ "multi-user.target" ];
          };
        }
      ]
      ++ modules;
    };

  placeholder = {
    services.fleet-status = {
      enable = true;
      endpoint = "https://admin.example.test/api/fleet-status/ingest";
      host = "machine-1";
      keyId = "collector-1";
      signingKeyFile = "/run/keys/example-signing-key";
      sessionNames = "names";
      systemUnits = [
        "example-daemon"
        "example-web.service"
      ];
      userUnits = [ "example-user-unit.service" ];
      ternHosts = {
        host-a = {
          user = "example-tern";
          binary = "/opt/example/tern-a";
          environment.TERN_DAEMON_SOCKET = "/run/example/daemon.sock";
        };
        host-b = {
          user = "example-user";
          binary = "/opt/example/tern-b";
          readsHome = true;
          readsUserUnits = true;
          environment.XDG_RUNTIME_DIR = "/run/user/1000";
        };
      };
      peerTable = {
        wireguard.wg-a = {
          "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=" = {
            name = "peer-1";
            alwaysOn = true;
          };
          "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=" = {
            name = "peer-2";
          };
        };
        overlay."192.0.2.10" = "peer-3";
      };
      denyAddresses = [ "192.0.2.0/24" ];
    };
  };

  with' = extra: [ (lib.recursiveUpdate placeholder { services.fleet-status = extra; }) ];

  baseline = eval [ ];
  on = eval [
    self.nixosModules.default
    placeholder
  ];
  off = eval [ self.nixosModules.default ];

  unitViewOf = system: name: u: {
    inherit name;
    text = (unitFiles system)."${name}.service".text;
    inherit (u) restartIfChanged stopIfChanged wantedBy;
    wants = u.wants or [ ];
    after = u.after or [ ];
    onSuccess = u.onSuccess or [ ];
    onFailure = u.onFailure or [ ];
    environment = u.environment or { };
    serviceConfig = u.serviceConfig;
  };
  unitView = unitViewOf on;

  fleetUnitsOf =
    system: lib.filterAttrs (n: _: lib.hasPrefix "fleet-status" n) system.config.systemd.services;
  fleetUnits = fleetUnitsOf on;

  # Rehearsal as it is meant to be started: nothing about the site or the key is set.
  rehearsing = eval [
    self.nixosModules.default
    (lib.recursiveUpdate placeholder {
      services.fleet-status = {
        rehearsal = true;
        endpoint = lib.mkForce null;
        keyId = lib.mkForce null;
        signingKeyFile = lib.mkForce null;
      };
    })
  ];
  # Rehearsal on a machine whose normal operation is already configured: the key is configured, not used.
  rehearsingConfigured = eval ([ self.nixosModules.default ] ++ with' { rehearsal = true; });
  rehearsalView = system: {
    units = lib.mapAttrs (unitViewOf system) (fleetUnitsOf system);
    timer = {
      inherit (system.config.systemd.timers.fleet-status) timerConfig wantedBy;
    };
    failedAssertions = failed system;
    commands = map (p: p.name) system.config.environment.systemPackages;
    commandText = lib.concatMapStrings (
      p:
      if p.name == "fleet-status-rehearsal-result" then
        builtins.readFile "${p}/bin/fleet-status-rehearsal-result"
      else
        ""
    ) system.config.environment.systemPackages;
  };

  unitFiles = system: system.config.systemd.units;
  names = system: lib.attrNames (unitFiles system);
  common = lib.intersectLists (names baseline) (names on);
  changed =
    a: b:
    lib.filter (n: (unitFiles a).${n}.text != (unitFiles b).${n}.text) (
      lib.intersectLists (names a) (names b)
    );

  diffSets = a: b: {
    newUnits = lib.subtractLists (names a) (names b);
    changedUnits = changed a b;
    newEtc = lib.subtractLists (lib.attrNames a.config.environment.etc) (
      lib.attrNames b.config.environment.etc
    );
    newUsers = lib.subtractLists (lib.attrNames a.config.users.users) (
      lib.attrNames b.config.users.users
    );
    newGroups = lib.subtractLists (lib.attrNames a.config.users.groups) (
      lib.attrNames b.config.users.groups
    );
    newTmpfiles = lib.subtractLists a.config.systemd.tmpfiles.rules b.config.systemd.tmpfiles.rules;
    newActivation = lib.subtractLists (lib.attrNames a.config.system.activationScripts) (
      lib.attrNames b.config.system.activationScripts
    );
    newPackages =
      lib.length b.config.environment.systemPackages - lib.length a.config.environment.systemPackages;
  };

  failed = system: map (a: a.message) (lib.filter (a: !a.assertion) system.config.assertions);

  # A configuration that must be refused, either by an assertion or by an option's type.
  refusal =
    modules:
    let
      system = eval ([ self.nixosModules.default ] ++ modules);
      result = builtins.tryEval (builtins.deepSeq system.config.services.fleet-status (failed system));
    in
    if result.success then
      {
        type = "assertion";
        messages = result.value;
      }
    else
      {
        type = "option";
        messages = [ ];
      };

  bad = name: extra: lib.nameValuePair name (refusal (with' extra));
in
{
  units = lib.mapAttrs unitView fleetUnits;
  timer = { inherit (on.config.systemd.timers.fleet-status) timerConfig wantedBy; };
  options = {
    sessionNamesWhenUnset =
      (eval [ self.nixosModules.default ]).options.services.fleet-status.sessionNames.default;
    optionNames = lib.attrNames (eval [ self.nixosModules.default ]).options.services.fleet-status;
    defaults = {
      endpoint = (eval [ self.nixosModules.default ]).options.services.fleet-status.endpoint.default;
      host = (eval [ self.nixosModules.default ]).options.services.fleet-status.host.default;
      keyId = (eval [ self.nixosModules.default ]).options.services.fleet-status.keyId.default;
      signingKeyFile =
        (eval [ self.nixosModules.default ]).options.services.fleet-status.signingKeyFile.default;
      ternHosts = (eval [ self.nixosModules.default ]).options.services.fleet-status.ternHosts.default;
      peerTable = (eval [ self.nixosModules.default ]).options.services.fleet-status.peerTable.default;
      systemUnits =
        (eval [ self.nixosModules.default ]).options.services.fleet-status.systemUnits.default;
    };
  };
  failedAssertions = failed on;
  rehearsal = {
    bare = rehearsalView rehearsing;
    configured = rehearsalView rehearsingConfigured;
    # A machine that runs the resolver and the name-service cache is the machine rehearsal is meant for.
    withResolver = rehearsalView (
      eval (
        [ self.nixosModules.default ]
        ++ with' { rehearsal = true; }
        ++ [
          {
            services.resolved.enable = true;
            services.nscd.enable = true;
          }
        ]
      )
    );
    noUserUnits = rehearsalView (
      eval (
        [ self.nixosModules.default ]
        ++ with' {
          userUnits = lib.mkForce [ ];
          ternHosts.host-b.readsUserUnits = lib.mkForce false;
        }
      )
    );
    off = {
      commands = map (p: p.name) on.config.environment.systemPackages;
      units = lib.attrNames fleetUnits;
    };
  };
  masks = {
    placeholder = on.config.systemd.services.fleet-status-send.serviceConfig.InaccessiblePaths;
    secretsKey =
      (eval [
        self.nixosModules.default
        placeholder
        { services.fleet-status.signingKeyFile = lib.mkForce "/run/secrets/fleet-status/key"; }
      ]).config.systemd.services.fleet-status-send.serviceConfig.InaccessiblePaths;
  };
  tmpfiles = lib.filter (lib.hasInfix "fleet-status") on.config.systemd.tmpfiles.rules;
  groups = lib.attrNames on.config.users.groups;
  diffEnabled = diffSets baseline on;
  diffDisabled = diffSets baseline off;
  existingUnitPreserved =
    (unitFiles baseline)."example-existing.service".text == (unitFiles on)
    ."example-existing.service".text;
  normalisedUnits = {
    system = on.config.services.fleet-status.systemUnits;
    user = on.config.services.fleet-status.userUnits;
  };
  refused = lib.listToAttrs [
    (bad "no-endpoint" { endpoint = lib.mkForce null; })
    (bad "http-endpoint" { endpoint = "http://admin.example.test/x"; })
    (bad "endpoint-without-path" { endpoint = "https://admin.example.test"; })
    (bad "endpoint-with-query" { endpoint = "https://admin.example.test/x?a=b"; })
    (bad "endpoint-with-credentials" { endpoint = "https://user@admin.example.test/x"; })
    (bad "no-host" { host = lib.mkForce null; })
    (bad "no-key-id" { keyId = lib.mkForce null; })
    (bad "no-key-file" { signingKeyFile = lib.mkForce null; })
    (bad "carrier-without-runtime-directory" { ternHosts.host-b.environment = lib.mkForce { }; })
    (bad "carrier-with-another-runtime-directory" {
      ternHosts.host-b.environment = lib.mkForce { XDG_RUNTIME_DIR = "/srv/example"; };
    })
    (bad "rehearsal-without-host" {
      rehearsal = true;
      host = lib.mkForce null;
    })
    (bad "rehearsal-with-a-bad-endpoint" {
      rehearsal = true;
      endpoint = "http://admin.example.test/x";
    })
    (bad "rehearsal-with-a-key-in-the-store" {
      rehearsal = true;
      signingKeyFile = "${pkgs.hello}/bin/hello";
    })
    (bad "key-file-in-the-store" { signingKeyFile = "${pkgs.hello}/bin/hello"; })
    (bad "relative-key-file" { signingKeyFile = "key"; })
    (bad "key-file-with-dotdot" { signingKeyFile = "/run/keys/../keys/example"; })
    (bad "key-file-with-double-slash" { signingKeyFile = "/run//keys/example"; })
    (bad "key-file-store-spelled-noncanonically" { signingKeyFile = "${builtins.storeDir}//x/key"; })
    (bad "key-file-with-string-context" {
      signingKeyFile = "/run/keys/${builtins.baseNameOf pkgs.hello}";
    })
    (bad "key-file-directly-under-root" { signingKeyFile = "/key"; })
    (bad "key-file-in-run" { signingKeyFile = "/run/key"; })
    (bad "key-file-in-the-bus-directory" { signingKeyFile = "/run/dbus/key"; })
    (bad "empty-collector-user" { ternHosts.host-a.user = lib.mkForce ""; })
    (bad "numeric-collector-user" { ternHosts.host-a.user = lib.mkForce "0"; })
    (lib.nameValuePair "collector-user-with-uid-zero" (
      refusal (
        (with' { ternHosts.host-a.user = lib.mkForce "toor"; })
        ++ [
          {
            users.users.toor = {
              uid = 0;
              isSystemUser = true;
              group = "root";
            };
          }
        ]
      )
    ))
    (bad "host-not-an-id" { host = "Host_A"; })
    (bad "session-names-other" { sessionNames = "all"; })
    (bad "user-units-without-carrier" { ternHosts.host-b.readsUserUnits = lib.mkForce false; })
    (bad "two-carriers" { ternHosts.host-a.readsUserUnits = true; })
    (bad "collector-as-root" { ternHosts.host-a.user = lib.mkForce "root"; })
    (bad "bad-ternhost-id" {
      ternHosts.Upper = {
        user = "u";
        binary = "/x";
      };
    })
    (bad "nine-ternhosts" {
      ternHosts = lib.listToAttrs (
        map (
          n:
          lib.nameValuePair "h${toString n}" {
            user = "u";
            binary = "/x";
          }
        ) (lib.range 1 9)
      );
    })
    (bad "peer-name-shaped-like-an-endpoint-overlay" { peerTable.overlay."192.0.2.11" = "build:25"; })
    (bad "peer-name-shaped-like-an-endpoint-tunnel" {
      peerTable.wireguard.wg-a."AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=" = {
        name = "db.example.test:5432";
      };
    })
    (bad "peer-name-with-an-address" { peerTable.overlay."192.0.2.11" = "peer-192.0.2.7"; })
    (bad "reserved-peer-name" { peerTable.overlay."192.0.2.11" = "unknown"; })
    (bad "peer-key-not-a-key" {
      peerTable.wireguard.wg-a.nope = {
        name = "x";
      };
    })
    (bad "interface-name-too-long" {
      peerTable.wireguard.wg-name-way-too-long."AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=" = {
        name = "x";
      };
    })
    (bad "bad-unit-name" { systemUnits = [ "not a unit" ]; })
    (bad "unit-and-its-service-spelling" {
      systemUnits = [
        "example-a"
        "example-a.service"
      ];
    })
    (bad "user-unit-and-its-service-spelling" {
      userUnits = [
        "example-user-unit"
        "example-user-unit.service"
      ];
    })
    (bad "units-sharing-their-first-48-characters" {
      systemUnits = [
        "${lib.concatStrings (lib.replicate 48 "a")}-one"
        "${lib.concatStrings (lib.replicate 48 "a")}-two"
      ];
    })
    (bad "canonical-store-path-without-context" {
      signingKeyFile = builtins.unsafeDiscardStringContext "${pkgs.hello}/share/key";
    })
  ];
}
