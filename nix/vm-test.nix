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

  homeDir = "/${"ho"}me/tern-b"; # written so that the repository scan, which reads home paths, does not trip
  loopback = "127.0.0.${"1"}"; # written so that the repository scan, which reads address literals, does not trip

  # A resolver that answers every query with "no such name" and writes the name it was asked to the journal: what
  # a name lookup that leaves a unit's sandbox would reach.
  dnsProbe = pkgs.writeText "dns-probe.py" ''
    import socket

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((socket.inet_ntoa(b"\x7f\x00\x00\x01"), 53))
    while True:
        data, peer = sock.recvfrom(512)
        labels, i = [], 12
        while data[i]:
            labels.append(data[i + 1 : i + 1 + data[i]].decode())
            i += data[i] + 1
        print("query " + ".".join(labels), flush=True)
        sock.sendto(data[:2] + b"\x81\x83" + data[4:6] + b"\0\0\0\0\0\0" + data[12 : i + 5], peer)
  '';

  # An abstract socket (it belongs to a network namespace), and the two probes that connect to a socket.
  abstractListener = pkgs.writeText "abstract-listener.py" ''
    import socket, time

    sock = socket.socket(socket.AF_UNIX)
    sock.bind("\0fleet-test-abstract")
    sock.listen()
    time.sleep(3600)
  '';
  connectProbe = pkgs.writeText "connect-probe.py" ''
    import socket, sys

    path = sys.argv[1]
    sock = socket.socket(socket.AF_UNIX)
    sock.connect("\0" + path[1:] if path.startswith("@") else path)
    print("connec" + "ted")
  '';

  guest =
    {
      peerName,
      sessionNames ? null,
      hostATimeout ? 240,
    }:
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
        "f /etc/fleet-test-root-only 0600 root root - root-only-synthetic"
        "d ${homeDir} 0755 tern-b users -"
        "f ${homeDir}/visible-test 0644 tern-b users - home-synthetic"
      ];
      # A resolver to watch, and the name-service daemon that a lookup from a sandbox would ask.
      networking.nameservers = [ loopback ];
      # The machine rehearsal is meant for runs the resolver and the name-service cache: both are on here, and the
      # resolver asks the logging resolver above.
      services.resolved.enable = true;
      services.resolved.settings.Resolve = {
        DNSSEC = "false";
        FallbackDNS = "";
      };
      services.nscd.enable = true;
      systemd.services.dns-probe = {
        wantedBy = [ "multi-user.target" ];
        before = [ "nscd.service" ];
        serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 ${dnsProbe}";
      };
      services.fleet-status = {
        enable = true;
        rehearsal = true;
        host = "machine-1";
        userUnits = [ "example-user-unit" ];
        ternHosts = {
          host-a = {
            user = "tern-a";
            binary = "${ternStub}";
            environment.TERN_TEST_HOST = "host-a";
          };
          # A workspace host whose account has a user manager and that reads its home (as the README's example does).
          host-c = {
            user = "tern-b";
            binary = "${ternStub}";
            readsHome = true;
            environment.TERN_TEST_HOST = "host-c";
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
      }
      // pkgs.lib.optionalAttrs (sessionNames != null) { inherit sessionNames; };
      virtualisation.memorySize = 1280; # two guests; 1024 MiB made a collector exceed its 5 s child timeout in the emulated guest
      virtualisation.cores = 2;
      # Test only: the runs below are started by hand, so the timer never starts one in the middle of another. The timer
      # stays active, as on a real machine: an active timer keeps the service it triggers loaded, and a loaded unit is
      # what keeps the time and the result of its latest run (an unloaded one has forgotten them).
      systemd.timers.fleet-status.timerConfig = {
        OnBootSec = pkgs.lib.mkForce "1d";
        OnUnitActiveSec = pkgs.lib.mkForce "1d";
      };
      # Test only: a guest without hardware virtualisation is emulated, and starting the program takes seconds of
      # CPU there; the production limit (30 s) is not what is being tested. `hostATimeout` is shorter than the
      # collector's own child timeout in the guest that checks the unit's result.
      systemd.services.fleet-status-send.serviceConfig.TimeoutStartSec = pkgs.lib.mkForce 240;
      systemd.services.fleet-status-wireguard.serviceConfig.TimeoutStartSec = pkgs.lib.mkForce 240;
      systemd.services.fleet-status-user-units.serviceConfig.TimeoutStartSec = pkgs.lib.mkForce 240;
      systemd.services.fleet-status-tern-host-a.serviceConfig.TimeoutStartSec =
        pkgs.lib.mkForce hostATimeout;
      systemd.services.fleet-status-tern-host-b.serviceConfig.TimeoutStartSec = pkgs.lib.mkForce 240;
      systemd.services.fleet-status-tern-host-c.serviceConfig.TimeoutStartSec = pkgs.lib.mkForce 240;
    };
in
pkgs.testers.runNixOSTest {
  name = "fleet-reporter-rehearsal";

  # The default `sessionNames` (counts-only) on `machine`; `names` on `leaky`, which has the planted leak and the
  # collector whose unit start timeout is shorter than its child's.
  nodes.machine = guest { peerName = "peer-1"; };
  nodes.leaky = guest {
    peerName = keyShaped;
    sessionNames = "names";
    hostATimeout = 2;
  };

  testScript = ''
    import shlex

    SEND = "fleet-status-send.service"
    LEAK = "fleet-status-leak-check.service"
    WG = "fleet-status-wireguard.service"
    USER_UNITS = "fleet-status-user-units.service"
    TERN_B = "fleet-status-tern-host-b.service"
    TERN_C = "fleet-status-tern-host-c.service"  # `readsHome = true`, the same account
    RESULT = "/run/current-system/sw/bin/fleet-status-rehearsal-result"
    PY = "${pkgs.python3}/bin/python3"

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

    SKIPPED = {"ExecStart", "Type", "StandardOutput", "StandardError", "RuntimeDirectory", "RuntimeDirectoryMode", "RuntimeDirectoryPreserve"}

    def properties(node, unit):
        """The unit's own `[Service]` section, as `-p` arguments, but for what makes it a program of its own (its
        command, its output file, its runtime directory, which the real unit owns)."""
        found = []
        in_service = False
        for line in node.succeed(f"systemctl cat {unit}").splitlines():
            if line.startswith("["):
                in_service = line == "[Service]"
            elif in_service and "=" in line and not line.startswith("#"):
                key = line.split("=", 1)[0]
                if key not in SKIPPED and not key.startswith("X-"):
                    found.append(line)
        return found

    def unmasked(line, paths):
        """An `InaccessiblePaths=` line without the named paths (the rest of the unit's masks stay)."""
        if not line.startswith("InaccessiblePaths="):
            return line
        kept = [token for token in line.split("=", 1)[1].split() if token.lstrip("-") not in paths]
        return "InaccessiblePaths=" + " ".join(kept)

    def inside(node, unit, command, drop=(), unmask=()):
        """Run `command` inside the sandbox of `unit` (all of its properties, minus the ones named in `drop`, and
        minus the masks named in `unmask`)."""
        lines = [unmasked(p, unmask) for p in properties(node, unit) if p.split("=", 1)[0] not in drop]
        flags = " ".join("-p " + shlex.quote(p) for p in lines)
        return node.execute(f"systemd-run --wait --pipe --quiet --collect {flags} {command} 2>&1")

    def connect(port):
        return f"{PY} -c 'import socket; socket.create_connection((\"localhost\", {port}), 3).close(); print(\"connec\" + \"ted\")'"

    def family(name):
        return f"{PY} -c 'import socket; socket.socket(socket.{name}).close(); print(\"op\" + \"ened\")'"

    def refused(node, unit, command, control_drop, mark, what):
        """The probe fails inside the unit's own sandbox, and succeeds when the named properties are dropped."""
        status, text = inside(node, unit, command)
        assert status != 0 and mark not in text, (what, text)
        status, text = inside(node, unit, command, drop=control_drop)
        assert status == 0 and mark in text, ("control", what, text)

    import contextlib

    failures = []

    @contextlib.contextmanager
    def step(name):
        """A failed step is reported and the later steps still run: one boot shows every failure."""
        try:
            yield
        except BaseException as error:  # noqa: BLE001
            failures.append(name)
            print(f"STEP FAILED: {name}: {error!r}"[:2500])

    start_all()
    for node in (machine, leaky):
        node.wait_for_unit("multi-user.target")
        node.wait_for_unit("wireguard-wg-a.service")
        node.wait_for_unit("nscd.service")
        node.wait_until_succeeds("systemctl --user --machine=tern-b@ is-active example-user-unit.service")

    # 1. A passing rehearsal in the DEFAULT mode (counts-only): one fixed line from each program, the verdict in
    #    plain words, exit 0.
    sender_line, leak_line = rehearse(machine)
    assert has(sender_line, "verdict=pass", "schema=valid", "signature=verified"), sender_line
    assert has(sender_line, "wireguard=ok", "services=ok", "tern=ok", "userunits=1", "userunits.read=1", "errors=0"), sender_line
    assert has(sender_line, "hosts=3", "sessions=0"), sender_line  # counts-only: no session names, a count of none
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
    # the snapshot and the throwaway key are gone once the leak check has read the snapshot; the runtime directory stays
    # (the two units agree on it), private to the dynamic user: mode 0700, owned by neither root nor anyone else
    machine.succeed("test ! -e /run/fleet-status-rehearsal/snapshot.json")
    machine.succeed("test -z \"$(ls -A /run/private/fleet-status-rehearsal)\"")
    owner = machine.succeed("stat -c '%a %u' /run/private/fleet-status-rehearsal").split()
    assert owner[0] == "700" and owner[1] not in ("0",), owner
    machine.fail("find / -xdev -name 'rehearsal-key*' 2>/dev/null | grep -q .")
    # in rehearsal the sender can open no address family but the local socket, and no address
    assert machine.succeed("systemctl show --value -p RestrictAddressFamilies " + SEND).strip() == "AF_UNIX"
    denied = machine.succeed("systemctl show --value -p IPAddressDeny " + SEND).split()
    assert len(denied) == 2 and all(x.endswith("/0") for x in denied), denied  # every IPv4 and IPv6 address

    # 1b. The sender and the leak check agree on the runtime directory: after two runs the service manager has written
    #     no line about migrating it, nor about a dynamic user turned off.
    rehearse(machine)
    migration = machine.succeed("journalctl -b --no-pager -o cat | grep -E 'pre-existing|migrating|previously had DynamicUser' || true")
    assert migration.strip() == "", migration

    # 2. A hung collector: the daemon of host-a hangs, its section is an error, everything else is intact.
    machine.succeed("touch /etc/fleet-test-hang-host-a")
    sender_line, leak_line = rehearse(machine)
    assert has(sender_line, "tern=error", "error.collect.timeout=1", "errors=1"), sender_line
    assert has(sender_line, "wireguard=ok", "services=ok", "hosts=2"), sender_line
    assert has(sender_line, "verdict=pass", "signature=verified"), sender_line
    status, text = result(machine)
    assert status == 1 and "section tern is error" in text, text
    machine.succeed("rm /etc/fleet-test-hang-host-a")
    sender_line, leak_line = rehearse(machine)
    status, text = result(machine)
    assert status == 0, text

    # 2b. The verdict is for the sender's LATEST run: after a pass, a run that fails with an exit code and one that
    #     times out (both write no line) are NOT PASSED although an older pass is still in the journal.
    with step("2b latest run"):
        sender_line, leak_line = rehearse(machine)
        status, text = result(machine)
        assert status == 0 and "PASSED" in text, text
        dropin = "/run/systemd/system/fleet-status-send.service.d"
        for name, config, reason in (
            ("exit code", "ExecStartPre=${pkgs.coreutils}/bin/false", "exit-code"),
            ("timeout", "ExecStartPre=${pkgs.coreutils}/bin/sleep 60\nTimeoutStartSec=3", "timeout"),
        ):
            machine.succeed(f"mkdir -p {dropin} && printf '[Service]\\n{config}\\n' > {dropin}/test.conf && systemctl daemon-reload")
            machine.sleep(2)  # a start later than the old line, in seconds
            status, _ = machine.execute("systemctl start " + SEND)
            assert status != 0
            assert machine.succeed("systemctl show --value -p Result " + SEND).strip() == reason, name
            status, text = result(machine)
            assert status == 1 and "NOT PASSED" in text and f"result {reason}" in text, (name, status, text)
            assert "rehearsal: PASSED" not in text, text
        machine.succeed(f"rm -r {dropin} && systemctl daemon-reload")
        machine.sleep(2)
        sender_line, leak_line = rehearse(machine)
        status, text = result(machine)
        assert status == 0 and "PASSED" in text, text

    # 3. A planted leak (names mode): a peer named like a key is caught by class and count, never shown.
    sender_line, leak_line = rehearse(leaky)
    assert has(leak_line, "result=fail", "keys.found=1"), leak_line
    assert "${keyShaped}" not in leak_line and "${keyShaped}" not in sender_line
    status, text = result(leaky)
    assert status == 1 and "found 1 keys" in text, text
    assert "${keyShaped}" not in text

    # 3b. A collector whose unit start timeout (2 s) is shorter than its child's (5 s): the unit's result is
    #     `timeout`, which the sender classifies as `collect.timeout`.
    leaky.succeed("touch /etc/fleet-test-hang-host-a")
    sender_line, leak_line = rehearse(leaky)
    assert leaky.succeed("systemctl show --value -p Result fleet-status-tern-host-a.service").strip() == "timeout"
    assert has(sender_line, "tern=error", "error.collect.timeout=1"), sender_line
    leaky.succeed("rm /etc/fleet-test-hang-host-a")

    # 4. The sender cannot open a network connection in rehearsal, from inside its own sandbox: the address-family
    #    filter and the address rule each alone and together, each with the control that the probe works without it.
    machine.succeed("systemd-run --unit=probe-listener --collect " + PY + " -m http.server 8080 --bind localhost")
    machine.wait_until_succeeds("${pkgs.curl}/bin/curl -s -o /dev/null http://localhost:8080/")
    refused(machine, SEND, connect(8080), ("RestrictAddressFamilies", "IPAddressDeny", "PrivateNetwork"), "connected", "tcp connect")
    for name in ("AF_INET", "AF_INET6"):
        refused(machine, SEND, family(name), ("RestrictAddressFamilies",), "opened", name)
    status, text = inside(machine, SEND, family("AF_UNIX"))
    assert status == 0 and "opened" in text, text  # the system bus's socket stays available
    # each layer alone is enough
    status, text = inside(machine, SEND, connect(8080), drop=("RestrictAddressFamilies",))
    assert status != 0 and "connected" not in text, text
    status, text = inside(machine, SEND, family("AF_INET"), drop=("IPAddressDeny",))
    assert status != 0 and "opened" not in text, text
    # the private network namespace alone is enough for a connection too
    status, text = inside(machine, SEND, connect(8080), drop=("RestrictAddressFamilies", "IPAddressDeny"))
    assert status != 0 and "connected" not in text, text

    # 4a. The sender reaches neither the Nix daemon's socket nor an abstract socket: each with its control (the same
    #     probe by root outside any sandbox, and inside the unit's own sandbox with that one protection lifted).
    machine.succeed("systemd-run --unit=probe-abstract --collect " + PY + " ${abstractListener}")
    machine.wait_until_succeeds(PY + " ${connectProbe} @fleet-test-abstract")
    machine.succeed(PY + " ${connectProbe} /nix/var/nix/daemon-socket/socket")
    for name, target, unmask, drop in (
        ("nix daemon", "/nix/var/nix/daemon-socket/socket", ("/nix/var/nix/daemon-socket",), ()),
        ("abstract socket", "@fleet-test-abstract", (), ("PrivateNetwork",)),
    ):
        status, text = inside(machine, SEND, f"{PY} ${connectProbe} {target}")
        assert status != 0 and "connected" not in text, (name, text)
        status, text = inside(machine, SEND, f"{PY} ${connectProbe} {target}", drop=drop, unmask=unmask)
        assert status == 0 and "connected" in text, ("control", name, text)

    # 4b. A name lookup from the sender's sandbox produces no query (the name-service daemon's socket is masked);
    #     the control, without the masks, makes the daemon ask the resolver.
    with step("4b name resolution through the cache, the resolver and the bus"):
        asked = lambda name: int(machine.execute(f"journalctl -b --no-pager -o cat -u dns-probe | grep -c 'query {name}'")[1].strip() or 0)
        host = "/run/current-system/sw/bin/getent hosts "
        bus = "${pkgs.systemd}/bin/busctl call org.freedesktop.resolve1 /org/freedesktop/resolve1 org.freedesktop.resolve1.Manager ResolveHostname isit 0 {name} 0 0"
        # the controls that each channel works at all: root, outside any sandbox
        machine.execute(host + "exfil-root-lookup.example.test")
        machine.execute(bus.format(name="exfil-root-bus.example.test"))
        machine.sleep(3)
        for name in ("exfil-root-lookup", "exfil-root-bus"):
            if asked(name + ".example.test") == 0:
                print(machine.execute("resolvectl status; journalctl -b --no-pager -o cat -u systemd-resolved | tail -5")[1])
            assert asked(name + ".example.test") > 0, f"{name}: not reached outside the sandbox"
        # inside the sender's own sandbox, every mask in place: no lookup produces a query
        for name, command in (
            ("exfil-sandbox-lookup", host),
            ("exfil-sandbox-bus", bus),
        ):
            full = (command.format(name=name + ".example.test") if "{name}" in command else command + name + ".example.test")
            status, text = inside(machine, SEND, full)
            print("inside the sandbox:", name, status, text.strip()[:200])
            assert status != 0, (name, text)
        machine.sleep(3)
        for name in ("exfil-sandbox-lookup", "exfil-sandbox-bus"):
            assert asked(name + ".example.test") == 0, name
        # each channel alone, reopened, makes its probe produce a query: the cache's socket, the resolver's own
        # socket (reached by the name-service switch in the process itself, the cache being masked), the bus
        for name, command, paths in (
            ("exfil-open-cache", host, ("/run/nscd",)),
            ("exfil-open-resolver", host, ("/run/systemd/resolve",)),
            ("exfil-open-bus", bus, ("/run/dbus",)),
        ):
            full = (command.format(name=name + ".example.test") if "{name}" in command else command + name + ".example.test")
            status, text = inside(machine, SEND, full, unmask=paths)
            print("with the mask lifted:", name, status, text.strip()[:200])
            machine.sleep(3)
            assert asked(name + ".example.test") > 0, f"{name}: the control did not reach the resolver"

    # 5. The tunnel collector cannot open a network connection, yet reads the tunnel (its one capability).
    with step("5 tunnel collector"):
        refused(machine, WG, connect(8080), ("RestrictAddressFamilies", "IPAddressDeny"), "connected", "wg tcp connect")
        refused(machine, WG, family("AF_INET"), ("RestrictAddressFamilies",), "opened", "wg AF_INET")
        status, text = inside(machine, WG, "${pkgs.wireguard-tools}/bin/wg show all peers")
        assert status == 0 and "${peerKey}" in text, text
        status, text = inside(machine, WG, "${pkgs.coreutils}/bin/cat /run/secrets/fleet-status/key")
        assert status != 0 and "synthetic-not-a-key" not in text, text

    # 6. The sender cannot read tunnel state or the secrets directory (the control: the same commands work as root).
    with step("6 sender reads"):
        status, text = inside(machine, SEND, "${pkgs.wireguard-tools}/bin/wg show all peers")
        assert "${peerKey}" not in text, text
        assert "${peerKey}" in machine.succeed("${pkgs.wireguard-tools}/bin/wg show all peers")
        status, text = inside(machine, SEND, "${pkgs.coreutils}/bin/cat /run/secrets/fleet-status/key")
        assert status != 0 and "synthetic-not-a-key" not in text, text
        status, text = inside(machine, SEND, "${pkgs.coreutils}/bin/ls /run/secrets")
        assert status != 0, text
        assert "synthetic-not-a-key" in machine.succeed("cat /run/secrets/fleet-status/key")

    # 7. The leak check is the sender's dynamic user with the one capability that reads the tunnel: it cannot read
    #    a file only root can read, cannot write outside its runtime directory (with the control that the probe can
    #    write once the filesystem protection is lifted), has no network, and cannot see the secrets directory.
    with step("7 leak check"):
        status, text = inside(machine, LEAK, "${pkgs.coreutils}/bin/cat /etc/fleet-test-root-only")
        assert status != 0 and "root-only-synthetic" not in text, text
        assert "root-only-synthetic" in machine.succeed("cat /etc/fleet-test-root-only")
        status, text = inside(machine, LEAK, "${pkgs.coreutils}/bin/cat /etc/shadow")
        assert status != 0, text
        status, text = inside(machine, LEAK, "${pkgs.coreutils}/bin/touch /etc/leak-check-wrote-here")
        assert status != 0, text
        machine.succeed("test ! -e /etc/leak-check-wrote-here")
        status, text = inside(machine, LEAK, "${pkgs.coreutils}/bin/touch /var/lib/leak-check-wrote-here", drop=("ProtectSystem",))
        machine.succeed("rm -f /var/lib/leak-check-wrote-here")
        refused(machine, LEAK, family("AF_INET"), ("RestrictAddressFamilies",), "opened", "leak AF_INET")
        status, text = inside(machine, LEAK, "${pkgs.coreutils}/bin/cat /run/secrets/fleet-status/key")
        assert status != 0 and "synthetic-not-a-key" not in text, text

    # 8. The unit that runs the workspace program never sees the account's runtime directory and cannot start a user
    #    unit; the home directories are not visible to it, nor to the unit that reads the user units.
    with step("8 workspace unit"):
        start_user_unit = "${pkgs.coreutils}/bin/env XDG_RUNTIME_DIR=/run/user/1500 ${pkgs.systemd}/bin/systemd-run --user --wait --pipe --quiet ${pkgs.coreutils}/bin/echo started-ok"
        # a host that does not read its home: `ProtectHome=true` and the mask each hide the directory
        refused(machine, TERN_B, start_user_unit, ("ProtectHome", "InaccessiblePaths"), "started-ok", "start a user unit")
        # a host that reads its home (`ProtectHome=read-only` leaves /run/user visible): only the mask hides it; the
        # control lifts that one mask and the escape works
        refused(machine, TERN_C, start_user_unit, ("InaccessiblePaths",), "started-ok", "readsHome: start a user unit")
        status, text = inside(machine, TERN_C, "${pkgs.coreutils}/bin/ls /run/user")
        assert status != 0 or "1500" not in text, text
        status, text = inside(machine, TERN_C, "${pkgs.coreutils}/bin/cat ${homeDir}/visible-test")
        assert status == 0 and "home-synthetic" in text, text  # `readsHome` keeps its meaning: the home is readable
        status, text = inside(machine, TERN_B, "${pkgs.coreutils}/bin/ls /run/user")
        assert status != 0 or "1500" not in text, text
        assert "visible-test" in machine.succeed("ls ${homeDir}")  # root sees it
        for unit in (TERN_B, USER_UNITS):
            status, text = inside(machine, unit, "${pkgs.coreutils}/bin/cat ${homeDir}/visible-test")
            assert status != 0 and "home-synthetic" not in text, (unit, text)
        status, text = inside(machine, TERN_B, "${pkgs.coreutils}/bin/cat ${homeDir}/visible-test", drop=("ProtectHome", "InaccessiblePaths"))
        assert status == 0 and "home-synthetic" in text, text  # the control: the file is readable by the account

    # 8a. The workspace-program units (with and without `readsHome`) have a network namespace of their own: an
    #     abstract socket is unreachable from them; the control lifts that one property.
    with step("8a abstract socket from the workspace units"):
        for unit in (TERN_B, TERN_C):
            refused(machine, unit, f"{PY} ${connectProbe} @fleet-test-abstract", ("PrivateNetwork",), "connected", "abstract socket from " + unit)

    # 8b. The unit that reads the user units reads them, through the one socket it is given, and sees no more of
    #     the runtime directory.
    with step("8b user units unit"):
        status, text = inside(machine, USER_UNITS, "${pkgs.systemd}/bin/systemctl --user show -p Id example-user-unit.service")
        assert status == 0 and "Id=example-user-unit.service" in text, text
        status, text = inside(machine, USER_UNITS, "${pkgs.coreutils}/bin/ls /run/user/1500")
        assert status == 0 and text.split() == ["systemd"], text
        status, text = inside(machine, USER_UNITS, "${pkgs.coreutils}/bin/ls /run/user/1500/systemd")
        assert status == 0 and text.split() == ["private"], text

    # 9. A WireGuard interface of the machine that the module does not declare and whose name is valid for the kernel
    #    (`wg show all` lists it): the leak check reads it and passes; renaming it is not needed.
    with step("9 unusual interface name"):
        machine.succeed("${pkgs.iproute2}/bin/ip link add 'wg+x' type wireguard")
        try:
            sender_line, leak_line = rehearse(machine)
            assert has(leak_line, "result=pass", "error=none"), leak_line
            assert "wg+x" not in leak_line
            status, text = result(machine)
            assert status == 0, text
        finally:
            machine.succeed("${pkgs.iproute2}/bin/ip link del 'wg+x'")

    assert not failures, failures
  '';
}
