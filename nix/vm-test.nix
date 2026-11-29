# A NixOS virtual-machine test of the owner's procedure against a real service manager.
#
# It needs a machine with hardware virtualisation to run in reasonable time (qemu falls back to software emulation,
# which works but is very slow), so it is NOT part of `checks`: build it with
#
#     nix build .#owner-procedure-vm-test
#
# `checks` only evaluates it (see `vm-test-evaluates`), so a machine without virtualisation never waits for it.
#
# The guest has a synthetic WireGuard interface (documentation addresses, repeated-byte keys), a stub Tern
# program, an account per Tern host (one of them with a user manager), and a user unit. The units the procedure
# runs are the ones the module generates for a second, declared (never activated) system. The test runs the whole
# procedure as root on a pseudo-terminal to its passing verdict and checks that nothing is left; then a run that is
# terminated (caught signal) and a run that is killed (`SIGKILL`) followed by `--recover`.
{
  self,
  pkgs,
  nixpkgs,
}:
let
  system = pkgs.stdenv.hostPlatform.system;
  privateKey = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="; # 32 equal bytes: visibly synthetic
  peerKey = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";

  ternStub = pkgs.writeScript "tern-stub" ''
    #!${pkgs.python3}/bin/python3
    import json, sys
    if sys.argv[1:] == ["--version"]:
        print("tern 4.5.6")
    else:
        print(json.dumps({
            "sessions": [{"name": "session-1", "shown": True, "tabs": [{}]}],
            "panes": [{"working": False}],
            "clients": [{"kind": "window", "window": "", "identity": {"hops": [{"method": "local"}]}}],
        }))
  '';

  # The system that declares the module. Its units are generated, never activated, and only read by the procedure.
  declared = nixpkgs.lib.nixosSystem {
    inherit system;
    modules = [
      self.nixosModules.default
      {
        boot.loader.grub.enable = false;
        fileSystems."/" = {
          device = "/dev/example";
          fsType = "ext4";
        };
        system.stateVersion = "25.05";
        services.fleet-status = {
          enable = true;
          endpoint = "https://admin.example.test/api/fleet-status/ingest";
          host = "machine-1";
          keyId = "collector-1";
          signingKeyFile = "/run/secrets/fleet-status/key";
          sessionNames = "names";
          userUnits = [ "example-user-unit" ];
          ternHosts = {
            host-a = {
              user = "tern-a";
              binary = "${ternStub}";
            };
            host-b = {
              user = "tern-b";
              binary = "${ternStub}";
              readsUserUnits = true;
              environment.XDG_RUNTIME_DIR = "/run/user/1500";
            };
          };
          peerTable.wireguard.wg-a.${peerKey} = {
            name = "peer-1";
            alwaysOn = true;
          };
          denyAddresses = [ "192.0.2.0/24" ];
        };
      }
    ];
  };
  units = "${declared.config.system.build.toplevel}/etc/systemd/system";
  tools = "${self}/tools";
  owner = "${pkgs.python3}/bin/python3 -B ${tools}/owner_run.py";
in
pkgs.testers.runNixOSTest {
  name = "fleet-reporter-owner-procedure";

  nodes.machine =
    { pkgs, ... }:
    {
      environment.systemPackages = [
        pkgs.wireguard-tools
        pkgs.openssl
        pkgs.util-linux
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
      networking.hosts."192.0.2.50" = [ "admin.example.test" ];
      systemd.tmpfiles.rules = [ "d /run/secrets/fleet-status 0700 root root -" ];
      virtualisation.memorySize = 1024;
    };

  testScript = ''
    import re

    machine.wait_for_unit("multi-user.target")
    machine.wait_for_unit("wireguard-wg-a.service")
    machine.wait_until_succeeds("systemctl --user --machine=tern-b@ is-active example-user-unit.service")

    def run_as_person(command, out):
        # A pseudo-terminal, standard input typed with this machine's host name: what a person at a terminal does.
        return f"echo \"$(hostname)\" | script -qec '{command}' /dev/null > {out} 2>&1"

    def nothing_left():
        machine.fail("test -e /run/fleet-status")
        machine.fail("test -e /run/fleet-status-owner-run")
        machine.fail("getent group fleet-status")
        machine.fail("pgrep -f stub_receiver")
        machine.fail("systemctl list-units --all --plain --no-legend 'fleet-status-*-by-hand.service' | grep -q .")

    # 1. The whole procedure, to its passing verdict.
    machine.succeed(run_as_person("${owner} --units-dir ${units}", "/tmp/run1"))
    out = machine.succeed("cat /tmp/run1")
    assert "RESULT: PASSED" in out, out
    assert "LEFT BEHIND: none" in out, out
    nothing_left()

    # 2. A run that is terminated with a signal that can be caught unwinds and cleans up.
    machine.execute("(" + run_as_person("${owner} --units-dir ${units}", "/tmp/run2") + ") &")
    machine.wait_until_succeeds("test -f /run/fleet-status-owner-run/private/record.json")
    machine.wait_until_succeeds("test -d /run/fleet-status")
    machine.succeed("pkill -TERM -f 'owner_run.py --units-dir'")
    machine.wait_until_fails("pgrep -f 'owner_run.py --units-dir'")
    nothing_left()
    assert "RESULT: INTERRUPTED" in machine.succeed("cat /tmp/run2")

    # 3. A run that is killed with a signal that cannot be caught leaves its record, and --recover removes exactly that.
    machine.execute("(" + run_as_person("${owner} --units-dir ${units}", "/tmp/run3") + ") &")
    machine.wait_until_succeeds("test -f /run/fleet-status-owner-run/private/record.json")
    machine.wait_until_succeeds("test -d /run/fleet-status")
    machine.succeed("pkill -KILL -f 'owner_run.py --units-dir'")
    machine.wait_until_fails("pgrep -f 'owner_run.py --units-dir'")
    machine.succeed("test -d /run/fleet-status")
    machine.succeed(run_as_person("${owner} --recover", "/tmp/run4"))
    out = machine.succeed("cat /tmp/run4")
    assert "LEFT BEHIND: none" in out, out
    nothing_left()
  '';
}
