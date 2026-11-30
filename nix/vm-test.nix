# A NixOS virtual-machine test of rehearsal mode against a real service manager.
#
# It needs a machine that can run virtual machines in reasonable time, so it is NOT part of `checks`: build it with
#
#     nix build .#rehearsal-vm-test
#
# `checks` only evaluates it (see `vm-test-evaluates`), so `nix flake check` never waits for it.
#
# The guests have the module in rehearsal mode, a synthetic WireGuard interface (documentation addresses,
# repeated-byte keys), a stub workspace program, an account per workspace host (one with a user manager and a user
# unit) and a secrets directory. One guest has a planted leak. Everything is asserted from the journal lines and from
# inside the sandboxes of the real units; nothing real is used.
{
  self,
  pkgs,
  nixpkgs,
}:
let
  privateKey = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="; # 32 equal bytes: visibly synthetic
  peerKey = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";
  # What a peer name equal to the key, without its padding, looks like (a label cannot carry `=`).
  keyShaped = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI";

  ternStub = pkgs.writeScript "tern-stub" ''
    #!${pkgs.python3}/bin/python3
    import json, os, sys, time

    if sys.argv[1:] == ["--version"]:
        print("tern 4.5.6")
    else:
        # A flag file makes this host's daemon hang, as a stuck daemon would.
        if os.path.exists("/etc/fleet-test-hang-" + os.environ.get("TERN_TEST_HOST", "")):
            time.sleep(600)
        print(json.dumps({
            "sessions": [{"name": "session-1", "shown": True, "tabs": [{}]}],
            "panes": [{"working": False}],
            "clients": [{"kind": "window", "window": "", "identity": {"hops": [{"method": "local"}]}}],
        }))
  '';

  guest =
    { peerName }:
    { pkgs, ... }:
    {
      imports = [ self.nixosModules.default ];
      environment.systemPackages = [
        pkgs.wireguard-tools
        pkgs.python3
      ];
      users.groups.tern-a = { };
      users.users.tern-a = {
        isSystemUser = true;
        group = "tern-a";
      };
      users.users.tern-b = {
        isNormalUser = true;
        uid = 1500;
        linger = true;
        extraGroups = [ "systemd-journal" ]; # what the result command needs, and nothing else
      };
      systemd.user.services.example-user-unit = {
        wantedBy = [ "default.target" ];
        serviceConfig.ExecStart = "${pkgs.coreutils}/bin/sleep infinity";
      };
      networking.wireguard.interfaces.wg-a = {
        ips = [ "192.0.2.1/24" ];
        inherit privateKey;
        listenPort = 51820;
        peers = [
          {
            publicKey = peerKey;
            allowedIPs = [ "192.0.2.2/32" ];
            endpoint = "192.0.2.2:51820";
          }
        ];
      };
      systemd.tmpfiles.rules = [
        "d /run/secrets/fleet-status 0700 root root -"
        "f /run/secrets/fleet-status/key 0600 root root - synthetic-not-a-key"
      ];
      services.fleet-status = {
        enable = true;
        rehearsal = true;
        host = "machine-1";
        sessionNames = "names";
        userUnits = [ "example-user-unit" ];
        ternHosts = {
          host-a = {
            user = "tern-a";
            binary = "${ternStub}";
            environment.TERN_TEST_HOST = "host-a";
          };
          host-b = {
            user = "tern-b";
            binary = "${ternStub}";
            readsUserUnits = true;
            environment = {
              XDG_RUNTIME_DIR = "/run/user/1500";
              TERN_TEST_HOST = "host-b";
            };
          };
        };
        peerTable.wireguard.wg-a.${peerKey} = {
          name = peerName;
          alwaysOn = true;
        };
      };
      virtualisation.memorySize = 1280;
      virtualisation.cores = 2;
      # Test only: the runs below are started by hand, so the timer never starts one in the middle of another.
      systemd.timers.fleet-status.wantedBy = pkgs.lib.mkForce [ ];
      # Test only: a guest without hardware virtualisation is emulated, and starting the program takes seconds of
      # CPU there; the production limit (30 s) is not what is being tested.
      systemd.services.fleet-status-send.serviceConfig.TimeoutStartSec = pkgs.lib.mkForce 240;
      systemd.services.fleet-status-wireguard.serviceConfig.TimeoutStartSec = pkgs.lib.mkForce 240;
      systemd.services.fleet-status-tern-host-a.serviceConfig.TimeoutStartSec = pkgs.lib.mkForce 240;
      systemd.services.fleet-status-tern-host-b.serviceConfig.TimeoutStartSec = pkgs.lib.mkForce 240;
    };
in
pkgs.testers.runNixOSTest {
  name = "fleet-reporter-rehearsal";

  nodes.machine = guest { peerName = "peer-1"; };
  nodes.leaky = guest { peerName = keyShaped; };

  testScript = ''
    import shlex

    SEND = "fleet-status-send.service"
    LEAK = "fleet-status-leak-check.service"
    RESULT = "/run/current-system/sw/bin/fleet-status-rehearsal-result"

    def lines(node, unit, prefix):
        out = node.succeed(f"journalctl -b --no-pager -o cat -u {unit}")
        return [x for x in out.splitlines() if x.startswith(prefix)]

    def has(line, *tokens):
        """Whether every token (`key=value`) is a whole token of the journal line."""
        found = set(line.split())
        return all(t in found for t in tokens)

    def rehearse(node):
        """One run of the sender, then the leak check it starts; returns the two new journal lines."""
        before = len(lines(node, LEAK, "fleet-status-leak-check v1"))
        status, _ = node.execute("systemctl start " + SEND)
        if status != 0:
            # the units' lines are fixed codes and counts: safe to show
            print(node.execute("journalctl -b --no-pager -o cat -u 'fleet-status-*' | tail -40")[1])
            print(node.execute("systemctl status --no-pager -l fleet-status-send.service | head -30")[1])
            raise Exception("the sender did not finish")
        node.wait_until_succeeds(
            f"test $(journalctl -b --no-pager -o cat -u {LEAK} | grep -c '^fleet-status-leak-check v1') -gt {before}"
        )
        node.wait_until_fails("systemctl is-active --quiet " + LEAK)
        return lines(node, SEND, "fleet-status-rehearsal v1")[-1], lines(node, LEAK, "fleet-status-leak-check v1")[-1]

    def result(node, user="tern-b"):
        """The command as an account with nothing but the journal group."""
        return node.execute(f"runuser -u {user} -- {RESULT}")

    def properties(node, unit):
        """The sandbox of a real unit, as `-p` arguments for a transient unit that runs a probe inside it."""
        keep = {
            "User", "DynamicUser", "SupplementaryGroups", "NoNewPrivileges", "ProtectSystem", "ProtectHome",
            "PrivateTmp", "PrivateDevices", "ProtectKernelTunables", "ProtectControlGroups", "RestrictSUIDSGID",
            "RestrictNamespaces", "LockPersonality", "MemoryDenyWriteExecute", "SystemCallFilter",
            "CapabilityBoundingSet", "AmbientCapabilities", "IPAddressDeny", "RestrictAddressFamilies",
            "InaccessiblePaths", "BindReadOnlyPaths", "ProtectProc", "ProcSubset",
        }  # fmt: skip
        found = []
        in_service = False
        for line in node.succeed(f"systemctl cat {unit}").splitlines():
            if line.startswith("["):
                in_service = line == "[Service]"
            elif in_service and "=" in line and line.split("=", 1)[0] in keep:
                found.append(line)
        return found

    def inside(node, unit, command, drop=()):
        """Run `command` inside the sandbox of `unit` (minus the properties named in `drop`); (status, output)."""
        flags = " ".join("-p " + shlex.quote(p) for p in properties(node, unit) if p.split("=", 1)[0] not in drop)
        return node.execute(f"systemd-run --wait --pipe --quiet {flags} {command} 2>&1")

    def connect(port):
        return f"${pkgs.python3}/bin/python3 -c 'import socket; socket.create_connection((\"localhost\", {port}), 3).close(); print(\"connec\" + \"ted\")'"

    def family(name):
        return f"${pkgs.python3}/bin/python3 -c 'import socket; socket.socket(socket.{name}).close(); print(\"op\" + \"ened\")'"

    start_all()
    for node in (machine, leaky):
        node.wait_for_unit("multi-user.target")
        node.wait_for_unit("wireguard-wg-a.service")
        node.wait_until_succeeds("systemctl --user --machine=tern-b@ is-active example-user-unit.service")

    # 1. A passing rehearsal: one fixed line from each program, the verdict in plain words, exit 0.
    sender_line, leak_line = rehearse(machine)
    assert has(sender_line, "verdict=pass", "schema=valid", "signature=verified"), sender_line
    assert has(sender_line, "wireguard=ok", "services=ok", "tern=ok", "userunits=1", "userunits.read=1", "errors=0"), sender_line
    assert has(leak_line, "result=pass", "snapshot=present", "error=none"), leak_line
    assert all(has(leak_line, f"{c}.found=0") for c in ("keys", "endpoints", "addresses", "accounts", "homes")), leak_line
    assert has(leak_line, "keys.checked=2"), leak_line  # the configured peer and the interface's own key
    status, text = result(machine)
    assert status == 0 and "PASSED" in text, text
    # nothing a collector controls is in either journal
    for unit in (SEND, LEAK):
        journal = machine.succeed(f"journalctl -b --no-pager -o cat -u {unit}")
        for word in ("session-1", "peer-1", "tern-a", "tern-b", "example-user-unit"):
            assert word not in journal, (unit, word)
    assert len(lines(machine, SEND, "fleet-status-rehearsal v1")) == 1
    # the snapshot and the throwaway key are gone once the leak check has read the snapshot
    machine.succeed("test ! -e /run/fleet-status-rehearsal")
    # nothing was sent: no connection was ever attempted from the sender's address families
    machine.succeed("systemctl show -p IPAddressDeny -p RestrictAddressFamilies " + SEND + " | grep -q AF_UNIX")

    # 2. A hung collector: the daemon of host-a hangs, its section is an error, everything else is intact.
    machine.succeed("touch /etc/fleet-test-hang-host-a")
    sender_line, leak_line = rehearse(machine)
    assert has(sender_line, "tern=error", "error.collect.timeout=1", "errors=1"), sender_line
    assert has(sender_line, "wireguard=ok", "services=ok", "hosts=1"), sender_line
    assert has(sender_line, "verdict=pass", "signature=verified"), sender_line
    status, text = result(machine)
    assert status == 1 and "section tern is error" in text, text
    machine.succeed("rm /etc/fleet-test-hang-host-a")
    sender_line, leak_line = rehearse(machine)
    status, text = result(machine)
    assert status == 0, text

    # 3. A planted leak: a peer named like a key is caught by the leak check, by class and count, never shown.
    sender_line, leak_line = rehearse(leaky)
    assert has(leak_line, "result=fail", "keys.found=1"), leak_line
    assert "${keyShaped}" not in leak_line and "${keyShaped}" not in sender_line
    status, text = result(leaky)
    assert status == 1 and "found 1 keys" in text, text
    assert "${keyShaped}" not in text

    # 4. The sender cannot open a network connection in rehearsal (from inside its sandbox); two layers, each alone enough.
    machine.succeed("systemctl start fleet-status-send.service")
    listener = machine.succeed("systemd-run --unit=probe-listener --collect ${pkgs.python3}/bin/python3 -m http.server 8080 --bind localhost; sleep 1; echo started")
    machine.wait_until_succeeds("${pkgs.curl}/bin/curl -s -o /dev/null http://localhost:8080/")
    status, text = inside(machine, SEND, connect(8080))
    assert status != 0 and "connected" not in text, text
    for name in ("AF_INET", "AF_INET6"):
        status, text = inside(machine, SEND, family(name))
        assert status != 0 and "opened" not in text, (name, text)
    status, text = inside(machine, SEND, family("AF_UNIX"))
    assert status == 0 and "opened" in text, text  # the system bus's socket stays available
    # each layer alone: without the address-family filter the address rule refuses; without the address rule the filter refuses
    status, text = inside(machine, SEND, connect(8080), drop=("RestrictAddressFamilies",))
    assert status != 0 and "connected" not in text, text
    status, text = inside(machine, SEND, family("AF_INET"), drop=("IPAddressDeny",))
    assert status != 0 and "opened" not in text, text
    # a control: with neither, the same probe connects (the probe itself works)
    status, text = inside(machine, SEND, connect(8080), drop=("RestrictAddressFamilies", "IPAddressDeny"))
    assert status == 0 and "connected" in text, text

    # 5. The tunnel collector cannot open a network connection, yet reads the tunnel (its one capability).
    WG = "fleet-status-wireguard.service"
    status, text = inside(machine, WG, connect(8080))
    assert status != 0 and "connected" not in text, text
    status, text = inside(machine, WG, family("AF_INET"))
    assert status != 0 and "opened" not in text, text
    status, text = inside(machine, WG, "${pkgs.wireguard-tools}/bin/wg show all peers")
    assert status == 0 and "${peerKey}" in text, text
    status, text = inside(machine, WG, "${pkgs.coreutils}/bin/cat /run/secrets/fleet-status/key")
    assert status != 0 and "synthetic-not-a-key" not in text, text

    # 6. The sender cannot read tunnel state or the secrets directory (the control: the same commands work as root).
    status, text = inside(machine, SEND, "${pkgs.wireguard-tools}/bin/wg show all peers")
    assert "${peerKey}" not in text, text
    assert "${peerKey}" in machine.succeed("${pkgs.wireguard-tools}/bin/wg show all peers")
    status, text = inside(machine, SEND, "${pkgs.coreutils}/bin/cat /run/secrets/fleet-status/key")
    assert status != 0 and "synthetic-not-a-key" not in text, text
    status, text = inside(machine, SEND, "${pkgs.coreutils}/bin/ls /run/secrets")
    assert status != 0, text
    assert "synthetic-not-a-key" in machine.succeed("cat /run/secrets/fleet-status/key")

    # 7. The leak check can write only in its runtime directory and has no network (from inside its sandbox).
    status, text = inside(machine, LEAK, "${pkgs.coreutils}/bin/touch /etc/leak-check-wrote-here")
    assert status != 0, text
    machine.succeed("test ! -e /etc/leak-check-wrote-here")
    status, text = inside(machine, LEAK, family("AF_INET"))
    assert status != 0 and "opened" not in text, text
    status, text = inside(machine, LEAK, "${pkgs.coreutils}/bin/cat /run/secrets/fleet-status/key")
    assert status != 0 and "synthetic-not-a-key" not in text, text

    # 8. The collector that reads user units sees only its own runtime directory, not the home directories.
    B = "fleet-status-tern-host-b.service"
    status, text = inside(machine, B, "${pkgs.coreutils}/bin/ls /run/user/1500")
    assert status == 0, text
    status, text = inside(machine, B, "${pkgs.coreutils}/bin/ls /${"ho"}me/tern-b")
    assert status != 0 or text.strip() == "", text
    status, text = inside(machine, B, "${pkgs.coreutils}/bin/ls /run/user")
    assert status == 0 and text.split() == ["1500"], text
  '';
}
