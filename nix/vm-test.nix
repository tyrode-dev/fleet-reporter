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

  # What a person at a terminal does: the program gets a pseudo-terminal as its controlling terminal and its three
  # standard streams; this machine's host name is typed once the prompt has appeared. Everything the program prints
  # goes to the file named first.
  terminal = pkgs.writeText "at-a-terminal.py" ''
    import os, pty, socket, sys

    out_path, argv = sys.argv[1], sys.argv[2:]
    pid, fd = pty.fork()
    if pid == 0:
        os.environ["TERM"] = "xterm"
        os.execv(argv[0], argv)
    seen, typed = b"", False
    with open(out_path, "wb", buffering=0) as out:
        while True:
            try:
                data = os.read(fd, 4096)
            except OSError:
                break
            if not data:
                break
            out.write(data)
            seen += data
            if not typed and b"host name to start" in seen:
                os.write(fd, socket.gethostname().encode() + b"\n")
                typed = True
    sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
  '';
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
      virtualisation.memorySize = 2048;
      virtualisation.cores = 2;
    };

  testScript = ''
    import shlex

    # The procedure's own process (not the shells and `script` around it): its command line starts with the interpreter.
    running = "'^/nix/store/[^ ]*python3[^ ]* -B /nix/store/[^ ]*owner_run.py'"

    machine.wait_for_unit("multi-user.target")
    machine.wait_for_unit("wireguard-wg-a.service")
    machine.wait_until_succeeds("systemctl --user --machine=tern-b@ is-active example-user-unit.service")

    def run_as_person(command, out):
        return f"${pkgs.python3}/bin/python3 -B ${terminal} {out} {command}"

    def passes(command, out):
        status, _ = machine.execute(run_as_person(command, out))
        text = machine.succeed(f"cat {out}")
        if status != 0:
            print(machine.execute("journalctl -b --no-pager | grep -i 'by-hand' | tail -60")[1])
        assert status == 0, text  # the procedure prints fixed codes only, so this is safe to show
        return text

    def in_background(command, out, unit):
        # Started as a transient service (no terminal of its own): `script` gives the procedure its pseudo-terminal.
        machine.succeed("systemd-run --unit=" + unit + " --collect sh -c " + shlex.quote(run_as_person(command, out)))

    def wait_for(condition, out):
        try:
            machine.wait_until_succeeds(condition, timeout=180)
        except Exception:
            print(machine.execute(f"cat {out}")[1])  # fixed codes only
            raise

    def nothing_left():
        machine.fail("test -e /run/fleet-status")
        machine.fail("test -e /run/fleet-status-owner-run")
        machine.fail("getent group fleet-status")
        machine.fail("pgrep -f stub_receiver")
        machine.fail("systemctl list-units --all --plain --no-legend 'fleet-status-*-by-hand.service' | grep -q .")

    # 1. The whole procedure, to its passing verdict.
    out = passes("${owner} --units-dir ${units}", "/tmp/run1")
    assert "RESULT: PASSED" in out, out
    assert "LEFT BEHIND: none" in out, out
    nothing_left()

    # 2. A run that is terminated with a signal that can be caught unwinds and cleans up.
    in_background("${owner} --units-dir ${units}", "/tmp/run2", "owner-run-2")
    wait_for("test -f /run/fleet-status-owner-run/private/record.json", "/tmp/run2")
    wait_for("test -d /run/fleet-status", "/tmp/run2")
    machine.succeed("pkill -TERM -f " + running + "")
    machine.wait_until_fails("pgrep -f " + running, timeout=120)
    nothing_left()
    assert "RESULT: INTERRUPTED" in machine.succeed("cat /tmp/run2")

    # 3. A run that is killed with a signal that cannot be caught leaves its record, and --recover removes exactly that.
    in_background("${owner} --units-dir ${units}", "/tmp/run3", "owner-run-3")
    wait_for("test -f /run/fleet-status-owner-run/private/record.json", "/tmp/run3")
    wait_for("test -d /run/fleet-status", "/tmp/run3")
    machine.succeed("pkill -KILL -f " + running + "")
    machine.wait_until_fails("pgrep -f " + running, timeout=120)
    machine.succeed("test -d /run/fleet-status")
    out = passes("${owner} --recover", "/tmp/run4")
    assert "LEFT BEHIND: none" in out, out
    nothing_left()
  '';
}
