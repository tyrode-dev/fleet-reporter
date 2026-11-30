"""What the NixOS module declares, from the report the flake check evaluates (nix/module-report.nix)."""

import json
import os
import re
import unittest
from pathlib import Path

REPORT = json.loads(Path(os.environ["MODULE_REPORT"]).read_text(encoding="utf-8"))
UNITS = REPORT["units"]
PEER_KEYS = ["AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="]


def as_list(value):
    return value if isinstance(value, list) else [value]


def exec_config(unit: str) -> dict:
    text = UNITS[unit]["serviceConfig"]["ExecStart"]
    path = re.search(r"(/nix/store/\S+\.json)", text).group(1)
    return json.loads(Path(path).read_text(encoding="utf-8"))


class Options(unittest.TestCase):
    def test_the_options_are_those_of_the_work_item_and_nothing_sets_the_interval(self):
        self.assertEqual(
            sorted(n for n in REPORT["options"]["optionNames"] if not n.startswith("_")),
            sorted(
                [
                    "enable",
                    "endpoint",
                    "host",
                    "keyId",
                    "signingKeyFile",
                    "sessionNames",
                    "systemUnits",
                    "userUnits",
                    "ternHosts",
                    "peerTable",
                    "denyAddresses",
                    "rehearsal",
                ]
            ),
        )

    def test_no_option_defaults_to_a_machine_or_an_address(self):
        d = REPORT["options"]["defaults"]
        self.assertEqual([d["endpoint"], d["host"], d["keyId"], d["signingKeyFile"]], [None] * 4)
        self.assertEqual((d["ternHosts"], d["systemUnits"]), ({}, []))
        self.assertEqual(d["peerTable"], {})

    def test_session_names_default_to_counts_only(self):
        self.assertEqual(REPORT["options"]["sessionNamesWhenUnset"], "counts-only")

    def test_the_placeholder_configuration_is_accepted(self):
        self.assertEqual(REPORT["failedAssertions"], [])
        self.assertEqual(
            REPORT["normalisedUnits"],
            {"system": ["example-daemon.service", "example-web.service"], "user": ["example-user-unit.service"]},
        )

    def test_every_refused_configuration_is_refused(self):
        self.assertGreaterEqual(len(REPORT["refused"]), 20)
        for name, refusal in REPORT["refused"].items():
            with self.subTest(name):
                self.assertTrue(refusal["type"] == "option" or refusal["messages"], refusal)

    def test_the_runtime_path_and_account_contracts_are_enforced(self):
        for name in (
            "key-file-with-dotdot",
            "key-file-with-double-slash",
            "key-file-store-spelled-noncanonically",
            "key-file-with-string-context",
            "key-file-directly-under-root",
            "key-file-in-run",
            "key-file-in-the-bus-directory",
            "empty-collector-user",
            "numeric-collector-user",
            "collector-user-with-uid-zero",
            "unit-and-its-service-spelling",
            "user-unit-and-its-service-spelling",
            "units-sharing-their-first-48-characters",
            "canonical-store-path-without-context",
            "peer-name-shaped-like-an-endpoint-overlay",
            "peer-name-shaped-like-an-endpoint-tunnel",
            "peer-name-with-an-address",
        ):
            with self.subTest(name):
                self.assertEqual(REPORT["refused"][name]["type"], "assertion")
                self.assertTrue(REPORT["refused"][name]["messages"])

    def test_an_endpoint_shaped_peer_name_is_refused_with_a_message_naming_the_option(self):
        for name in (
            "peer-name-shaped-like-an-endpoint-overlay",
            "peer-name-shaped-like-an-endpoint-tunnel",
            "peer-name-with-an-address",
        ):
            messages = " ".join(REPORT["refused"][name]["messages"])
            self.assertIn("services.fleet-status.peerTable", messages, name)
            self.assertIn("peer name", messages, name)
        self.assertEqual(REPORT["failedAssertions"], [])  # the placeholder names are fine

    def test_the_refusal_messages_name_the_option(self):
        for name in (
            "no-endpoint",
            "http-endpoint",
            "key-file-in-the-store",
            "user-units-without-carrier",
            "collector-as-root",
            "nine-ternhosts",
            "reserved-peer-name",
        ):
            messages = " ".join(REPORT["refused"][name]["messages"])
            self.assertIn("services.fleet-status", messages, name)
        self.assertIn("store", " ".join(REPORT["refused"]["key-file-in-the-store"]["messages"]))


class Units(unittest.TestCase):
    def test_six_units_and_a_timer(self):
        self.assertEqual(
            sorted(UNITS),
            [
                "fleet-status-send",
                "fleet-status-system-units",
                "fleet-status-tern-host-a",
                "fleet-status-tern-host-b",
                "fleet-status-user-units",
                "fleet-status-wireguard",
            ],
        )
        self.assertEqual(
            REPORT["timer"]["timerConfig"],
            {"OnBootSec": "1min", "OnUnitActiveSec": "60s", "AccuracySec": "5s", "Unit": "fleet-status-send.service"},
        )
        self.assertEqual(REPORT["timer"]["wantedBy"], ["timers.target"])

    def test_every_unit_is_a_bounded_sandboxed_oneshot_with_a_store_path_exec(self):
        for name, unit in UNITS.items():
            sc = unit["serviceConfig"]
            with self.subTest(name):
                self.assertEqual(sc["Type"], "oneshot")
                self.assertEqual(sc["TimeoutStartSec"], 30)
                for flag in (
                    "NoNewPrivileges",
                    "PrivateTmp",
                    "ProtectKernelTunables",
                    "ProtectControlGroups",
                    "RestrictSUIDSGID",
                    "RestrictNamespaces",
                    "LockPersonality",
                    "MemoryDenyWriteExecute",
                ):
                    self.assertIs(sc[flag], True, flag)
                self.assertEqual(sc["ProtectSystem"], "strict")
                self.assertEqual(as_list(sc["SystemCallFilter"]), ["@system-service"])
                self.assertRegex(
                    sc["ExecStart"],
                    r"^/nix/store/[^ ]+/bin/python3 -B -s -E /nix/store/[^ ]+/main\.py (send|collect-wireguard|collect-tern|collect-user-units|collect-system-units) /nix/store/[^ ]+\.json$",
                )
                self.assertFalse(unit["restartIfChanged"])
                self.assertFalse(unit["stopIfChanged"])
                self.assertEqual(unit["wantedBy"], [], "units start only through the timer or the sender")

    def test_the_unit_that_reads_tunnel_state_has_no_network_and_no_credential(self):
        sc = UNITS["fleet-status-wireguard"]["serviceConfig"]
        self.assertIs(sc["DynamicUser"], True)
        self.assertEqual(as_list(sc["AmbientCapabilities"]), ["CAP_NET_ADMIN"])
        self.assertEqual(as_list(sc["CapabilityBoundingSet"]), ["CAP_NET_ADMIN"])
        self.assertEqual(sc["IPAddressDeny"], "any")
        self.assertEqual(sorted(sc["RestrictAddressFamilies"]), ["AF_NETLINK", "AF_UNIX"])
        self.assertNotIn("LoadCredential", sc)
        self.assertNotIn("SupplementaryGroups", sc)

    def test_the_unit_that_sends_has_no_capability_and_cannot_see_tunnel_state_or_secrets(self):
        sc = UNITS["fleet-status-send"]["serviceConfig"]
        self.assertIs(sc["DynamicUser"], True)
        self.assertEqual(sc["CapabilityBoundingSet"], "")
        self.assertNotIn("AmbientCapabilities", sc)
        self.assertEqual(sc["LoadCredential"], "signing-key:/run/keys/example-signing-key")
        # A missing key file still starts the unit, so the sender can classify it; the key's directory is hidden.
        self.assertEqual(sc["SetCredential"], "signing-key:")
        # The key's directory, the top of its tree and the conventional secrets directory, each once, each ignored when absent.
        # The sender reads no unit state, so the system bus's socket is masked as well (in both modes).
        buses = ["-/run/dbus", "-/run/systemd/private", "-/nix/var/nix/daemon-socket"]
        self.assertEqual(as_list(sc["InaccessiblePaths"]), ["-/run/keys", "-/run/secrets", *buses])
        self.assertEqual(REPORT["masks"]["placeholder"], ["-/run/keys", "-/run/secrets", *buses])
        self.assertEqual(REPORT["masks"]["secretsKey"], ["-/run/secrets/fleet-status", "-/run/secrets", *buses])
        for other in (
            "fleet-status-wireguard",
            "fleet-status-system-units",
            "fleet-status-tern-host-a",
            "fleet-status-tern-host-b",
        ):
            self.assertNotIn("SetCredential", UNITS[other]["serviceConfig"])
            if "tern" not in other:
                self.assertNotIn("InaccessiblePaths", UNITS[other]["serviceConfig"])
        self.assertEqual(sc["SupplementaryGroups"], ["fleet-status"])
        self.assertEqual(sorted(sc["RestrictAddressFamilies"]), ["AF_INET", "AF_INET6", "AF_UNIX"])
        self.assertEqual(as_list(sc["IPAddressDeny"]), ["link-local", "multicast", "192.0.2.0/24"])
        self.assertIs(sc["ProtectHome"], True)
        self.assertNotIn("AF_NETLINK", sc["RestrictAddressFamilies"])

    def test_the_sender_runs_after_the_collectors_and_does_not_require_them(self):
        unit = UNITS["fleet-status-send"]
        collectors = {
            "fleet-status-wireguard.service",
            "fleet-status-tern-host-a.service",
            "fleet-status-tern-host-b.service",
            "fleet-status-user-units.service",
            "fleet-status-system-units.service",
        }
        self.assertTrue(collectors <= set(unit["wants"]))
        self.assertTrue(collectors <= set(unit["after"]))

    def test_the_tern_collectors_run_as_their_own_account_with_no_network_and_no_capability(self):
        for name, user, home in (("host-a", "example-tern", True), ("host-b", "example-user", "read-only")):
            unit = UNITS[f"fleet-status-tern-{name}"]
            sc = unit["serviceConfig"]
            with self.subTest(name):
                self.assertEqual(sc["User"], user)
                self.assertNotIn("DynamicUser", sc)
                self.assertEqual(sc["IPAddressDeny"], "any")
                self.assertEqual(sc["RestrictAddressFamilies"], ["AF_UNIX"])
                self.assertEqual(sc["CapabilityBoundingSet"], "")
                self.assertEqual(sc["ProtectHome"], home)
                self.assertNotIn("LoadCredential", sc)

    def test_the_collector_environment_is_the_option(self):
        self.assertEqual(
            UNITS["fleet-status-tern-host-a"]["environment"]["TERN_DAEMON_SOCKET"], "/run/example/daemon.sock"
        )
        self.assertEqual(UNITS["fleet-status-tern-host-b"]["environment"]["XDG_RUNTIME_DIR"], "/run/user/1000")

    def test_a_collector_writes_through_systemd_only_and_is_bounded_in_size(self):
        for section, unit in (
            ("wireguard", "fleet-status-wireguard"),
            ("tern-host-a", "fleet-status-tern-host-a"),
            ("tern-host-b", "fleet-status-tern-host-b"),
        ):
            sc = UNITS[unit]["serviceConfig"]
            self.assertEqual(sc["StandardOutput"], f"truncate:/run/fleet-status/{section}.json")
            self.assertEqual(sc["LimitFSIZE"], 65536)
        self.assertNotIn("StandardOutput", UNITS["fleet-status-send"]["serviceConfig"])
        self.assertEqual(REPORT["tmpfiles"], ["d /run/fleet-status 0750 root fleet-status -"])
        self.assertIn("fleet-status", REPORT["groups"])

    def test_only_the_wireguard_unit_has_a_capability_and_only_the_sender_has_ip_sockets(self):
        for name, unit in UNITS.items():
            sc = unit["serviceConfig"]
            has_cap = "AmbientCapabilities" in sc
            has_ip = any(f in as_list(sc["RestrictAddressFamilies"]) for f in ("AF_INET", "AF_INET6"))
            self.assertEqual(has_cap, name == "fleet-status-wireguard", name)
            self.assertEqual(has_ip, name == "fleet-status-send", name)
            self.assertEqual(sc.get("IPAddressDeny") != "any", name == "fleet-status-send", name)


class Configuration(unittest.TestCase):
    def test_the_sender_gets_names_and_never_keys_or_addresses(self):
        cfg = exec_config("fleet-status-send")
        self.assertEqual(cfg["inventoryNames"], ["peer-1", "peer-2", "peer-3"])
        text = json.dumps(cfg)
        for secret in (*PEER_KEYS, "192.0.2.10", "signing-key-file", "/run/keys"):
            self.assertNotIn(secret, text)
        self.assertEqual(
            (cfg["endpoint"], cfg["host"], cfg["keyId"], cfg["sessionNames"]),
            ("https://admin.example.test/api/fleet-status/ingest", "machine-1", "collector-1", "names"),
        )
        self.assertEqual(cfg["ternHosts"], ["host-a", "host-b"])
        self.assertEqual(cfg["systemUnits"], ["example-daemon.service", "example-web.service"])
        self.assertEqual(cfg["credential"], "signing-key")
        self.assertEqual(cfg["wireguardInterfaces"], ["wg-a"])
        self.assertEqual(cfg["userUnits"], ["example-user-unit.service"])

    def test_the_wireguard_unit_reads_the_keys_and_the_tern_units_the_addresses(self):
        wg = exec_config("fleet-status-wireguard")
        self.assertEqual(wg["interfaces"]["wg-a"][PEER_KEYS[0]], {"name": "peer-1", "alwaysOn": True})
        self.assertEqual(wg["interfaces"]["wg-a"][PEER_KEYS[1]], {"name": "peer-2", "alwaysOn": False})
        tern = exec_config("fleet-status-tern-host-a")
        self.assertEqual(tern["overlay"], {"192.0.2.10": "peer-3"})
        self.assertNotIn(PEER_KEYS[0], json.dumps(tern))

    def test_user_units_go_to_their_own_unit_and_to_no_tern_collector(self):
        self.assertEqual(exec_config("fleet-status-user-units")["userUnits"], ["example-user-unit.service"])
        for host in ("host-a", "host-b"):
            self.assertEqual(sorted(exec_config(f"fleet-status-tern-{host}")), ["binary", "overlay", "sessionNames"])


class Footprint(unittest.TestCase):
    def test_enabling_adds_units_a_group_and_a_tmpfiles_rule_and_nothing_else(self):
        d = REPORT["diffEnabled"]
        self.assertEqual(
            d["newUnits"],
            [
                "fleet-status-send.service",
                "fleet-status-system-units.service",
                "fleet-status-tern-host-a.service",
                "fleet-status-tern-host-b.service",
                "fleet-status-user-units.service",
                "fleet-status-wireguard.service",
                "fleet-status.timer",
            ],
        )
        self.assertEqual(
            (d["newGroups"], d["newUsers"], d["newEtc"], d["newActivation"], d["newPackages"]),
            (["fleet-status"], [], [], [], 0),
        )
        self.assertEqual(d["newTmpfiles"], ["d /run/fleet-status 0750 root fleet-status -"])

    def test_no_existing_unit_changes_except_nixos_own_tmpfiles_re_run(self):
        # NixOS re-runs systemd-tmpfiles-resetup whenever the set of tmpfiles rules changes, so that the new
        # directory exists; it is the module's only effect on an existing unit.
        self.assertEqual(REPORT["diffEnabled"]["changedUnits"], ["systemd-tmpfiles-resetup.service"])
        self.assertTrue(REPORT["existingUnitPreserved"])

    def test_a_disabled_module_changes_nothing_at_all(self):
        self.assertEqual(
            REPORT["diffDisabled"],
            {
                "newUnits": [],
                "changedUnits": [],
                "newEtc": [],
                "newUsers": [],
                "newGroups": [],
                "newTmpfiles": [],
                "newActivation": [],
                "newPackages": 0,
            },
        )


def config_of(view: dict, unit: str) -> dict:
    text = view["units"][unit]["serviceConfig"]["ExecStart"]
    return json.loads(Path(re.search(r"(/nix/store/\S+\.json)", text).group(1)).read_text(encoding="utf-8"))


class Rehearsal(unittest.TestCase):
    BARE = REPORT["rehearsal"]["bare"]
    CONFIGURED = REPORT["rehearsal"]["configured"]
    #: What differs between rehearsal and normal operation for the sender, and nothing else.
    SENDER_DIFFERENCES = {
        "LoadCredential", "SetCredential", "RestrictAddressFamilies", "IPAddressDeny",
        "RuntimeDirectory", "RuntimeDirectoryMode", "RuntimeDirectoryPreserve",
        "ExecStart", "InaccessiblePaths", "User", "StandardError", "PrivateNetwork",
    }  # fmt: skip

    def test_it_needs_no_site_and_no_key(self):
        self.assertEqual(self.BARE["failedAssertions"], [])
        self.assertEqual(self.CONFIGURED["failedAssertions"], [])

    def test_the_units_of_normal_operation_run_and_only_the_leak_check_is_added(self):
        normal = set(UNITS)
        self.assertEqual(set(self.BARE["units"]), normal | {"fleet-status-leak-check"})
        self.assertNotIn("fleet-status-leak-check", REPORT["rehearsal"]["off"]["units"])

    def test_collectors_and_timer_are_exactly_those_of_normal_operation(self):
        for name in UNITS:
            if name == "fleet-status-send":
                continue
            with self.subTest(name):
                self.assertEqual(self.BARE["units"][name]["text"], UNITS[name]["text"])
        self.assertEqual(self.BARE["timer"], REPORT["timer"])

    def test_the_sender_differs_only_in_its_credential_and_its_network(self):
        normal = UNITS["fleet-status-send"]["serviceConfig"]
        for view in (self.BARE, self.CONFIGURED):
            sc = view["units"]["fleet-status-send"]["serviceConfig"]
            for key in set(normal) | set(sc):
                if key in self.SENDER_DIFFERENCES:
                    continue
                with self.subTest(key):
                    self.assertEqual(sc.get(key), normal.get(key))

    def test_sending_is_impossible_not_skipped(self):
        for view in (self.BARE, self.CONFIGURED):
            sc = view["units"]["fleet-status-send"]["serviceConfig"]
            self.assertEqual(sc["IPAddressDeny"], "any")
            self.assertEqual(as_list(sc["RestrictAddressFamilies"]), ["AF_UNIX"])
            self.assertNotIn("IPAddressAllow", sc)
            unit = view["units"]["fleet-status-send"]
            self.assertNotIn("network-online.target", unit["wants"] + unit["after"])
        self.assertTrue(config_of(self.BARE, "fleet-status-send")["rehearsal"])
        self.assertFalse(exec_config("fleet-status-send")["rehearsal"])

    def test_no_credential_is_handed_over_and_a_configured_key_is_not_used(self):
        for view in (self.BARE, self.CONFIGURED):
            sc = view["units"]["fleet-status-send"]["serviceConfig"]
            self.assertNotIn("LoadCredential", sc)
            self.assertNotIn("SetCredential", sc)
            self.assertNotIn("example-signing-key", view["units"]["fleet-status-send"]["text"])
        # the masks of the secrets directories stay, so the rehearsal shows the sender cannot read them
        for view in (self.BARE, self.CONFIGURED):
            masks = as_list(view["units"]["fleet-status-send"]["serviceConfig"]["InaccessiblePaths"])
            self.assertIn("-/run/secrets", masks)
        normal = as_list(UNITS["fleet-status-send"]["serviceConfig"]["InaccessiblePaths"])
        configured = as_list(self.CONFIGURED["units"]["fleet-status-send"]["serviceConfig"]["InaccessiblePaths"])
        self.assertTrue(set(normal) <= set(configured))

    def test_no_name_lookup_can_leave_through_a_local_socket(self):
        for view in (self.BARE, self.CONFIGURED):
            masks = as_list(view["units"]["fleet-status-send"]["serviceConfig"]["InaccessiblePaths"])
            for path in ("-/run/nscd", "-/run/systemd/resolve", "-/var/lib/sss"):
                self.assertIn(path, masks)
        # the bus is masked in both modes (the sender reads no unit state); the journal's socket stays
        for view in (self.BARE, self.CONFIGURED):
            masks = as_list(view["units"]["fleet-status-send"]["serviceConfig"]["InaccessiblePaths"])
            self.assertIn("-/run/dbus", masks)
            for path in ("-/run/systemd/journal", "-/run/systemd"):
                self.assertNotIn(path, masks)

    def test_a_machine_that_runs_the_resolver_and_the_name_service_cache_is_accepted(self):
        view = REPORT["rehearsal"]["withResolver"]
        self.assertEqual(view["failedAssertions"], [])
        masks = as_list(view["units"]["fleet-status-send"]["serviceConfig"]["InaccessiblePaths"])
        for path in ("-/run/nscd", "-/run/systemd/resolve", "-/run/dbus"):
            self.assertIn(path, masks)

    def test_the_rehearsing_sender_has_a_network_namespace_of_its_own_and_normal_operation_is_unchanged(self):
        for view in (self.BARE, self.CONFIGURED):
            self.assertIs(view["units"]["fleet-status-send"]["serviceConfig"]["PrivateNetwork"], True)
        self.assertNotIn("PrivateNetwork", UNITS["fleet-status-send"]["serviceConfig"])  # it must reach the network
        for view in (self.BARE, self.CONFIGURED):
            masks = as_list(view["units"]["fleet-status-send"]["serviceConfig"]["InaccessiblePaths"])
            self.assertIn("-/nix/var/nix/daemon-socket", masks)

    def test_the_sender_and_the_leak_check_share_one_dynamic_user_and_the_sender_keeps_no_core(self):
        send = self.BARE["units"]["fleet-status-send"]["serviceConfig"]
        leak = self.BARE["units"]["fleet-status-leak-check"]["serviceConfig"]
        self.assertEqual((send["User"], send["DynamicUser"]), ("fleet-status-rehearsal", True))
        self.assertEqual((leak["User"], leak["DynamicUser"]), ("fleet-status-rehearsal", True))
        self.assertEqual(send["StandardError"], "null")
        self.assertEqual(leak["StandardError"], "null")
        self.assertEqual(UNITS["fleet-status-send"]["serviceConfig"]["LimitCORE"], 0)
        self.assertEqual(send["LimitCORE"], 0)

    def test_the_snapshot_lives_in_a_private_runtime_directory_and_the_leak_check_runs_after_the_sender(self):
        sender = self.BARE["units"]["fleet-status-send"]
        self.assertEqual(sender["serviceConfig"]["RuntimeDirectory"], "fleet-status-rehearsal")
        self.assertEqual(sender["serviceConfig"]["RuntimeDirectoryMode"], "0700")
        self.assertEqual(sender["onSuccess"], ["fleet-status-leak-check.service"])
        self.assertEqual(sender["onFailure"], [])  # one trigger, so systemd has no duplicate to warn about
        self.assertEqual(UNITS["fleet-status-send"]["onSuccess"], [])

    def test_the_leak_check_is_root_sandboxed_without_network_and_removes_the_snapshot(self):
        unit = self.BARE["units"]["fleet-status-leak-check"]
        sc = unit["serviceConfig"]
        self.assertEqual(unit["after"], ["fleet-status-send.service"])
        self.assertEqual((sc["User"], sc["DynamicUser"]), ("fleet-status-rehearsal", True))
        self.assertEqual(as_list(sc["CapabilityBoundingSet"]), ["CAP_NET_ADMIN"])
        self.assertEqual(as_list(sc["AmbientCapabilities"]), ["CAP_NET_ADMIN"])
        self.assertEqual(sc["IPAddressDeny"], "any")
        self.assertEqual(sorted(as_list(sc["RestrictAddressFamilies"])), ["AF_NETLINK", "AF_UNIX"])
        self.assertEqual((sc["ProtectSystem"], sc["ProtectHome"], sc["PrivateDevices"]), ("strict", True, True))
        self.assertEqual(sc["Type"], "oneshot")
        self.assertEqual(sc["NoNewPrivileges"], True)
        self.assertEqual(sc["MemoryDenyWriteExecute"], True)
        paths = as_list(sc["InaccessiblePaths"])
        for hidden in ("-/run/secrets", "-/run/user", "-/run/fleet-status"):
            self.assertIn(hidden, paths)
        for writable in ("ReadWritePaths", "BindPaths", "StateDirectory", "LoadCredential"):
            self.assertNotIn(writable, sc)
        self.assertEqual(unit["wantedBy"], [])

    def test_the_sender_and_the_leak_check_agree_on_everything_that_decides_whether_the_directory_is_private(self):
        # a dynamic user's runtime directory is private unless it is removed when the unit stops, so a unit that
        # disagrees makes systemd migrate the directory back and forth at every run
        keys = ("DynamicUser", "User", "RuntimeDirectory", "RuntimeDirectoryMode", "RuntimeDirectoryPreserve")
        send = self.BARE["units"]["fleet-status-send"]["serviceConfig"]
        leak = self.BARE["units"]["fleet-status-leak-check"]["serviceConfig"]
        for key in keys:
            self.assertEqual(send[key], leak[key], key)
        self.assertEqual(leak["RuntimeDirectoryPreserve"], "yes")
        self.assertIs(leak["DynamicUser"], True)

    def test_the_leak_check_is_told_names_never_secrets(self):
        cfg = config_of(self.BARE, "fleet-status-leak-check")
        self.assertEqual(cfg["snapshot"], "/run/fleet-status-rehearsal/snapshot.json")
        self.assertEqual(sorted(cfg["keys"]), sorted(PEER_KEYS))
        self.assertEqual(cfg["addresses"], ["192.0.2.10"])
        self.assertEqual(cfg["endpointHosts"], [])  # no endpoint set
        self.assertEqual(sorted(cfg["accounts"]), ["example-tern", "example-user"])
        self.assertEqual(config_of(self.CONFIGURED, "fleet-status-leak-check")["endpointHosts"], ["admin.example.test"])
        self.assertNotIn("/run/keys", json.dumps(cfg))

    def test_the_result_command_is_installed_only_in_rehearsal(self):
        self.assertIn("fleet-status-rehearsal-result", self.BARE["commands"])
        self.assertNotIn("fleet-status-rehearsal-result", REPORT["rehearsal"]["off"]["commands"])
        text = self.BARE["commandText"]
        self.assertIn("rehearsal-result", text)
        for forbidden in ("sudo", "systemctl", "rm ", "tee"):
            self.assertNotIn(forbidden, text)
        path = re.search(r"(/nix/store/\S+\.json)", text).group(1)
        cfg = json.loads(Path(path).read_text(encoding="utf-8"))
        self.assertEqual(
            (cfg["senderUnit"], cfg["leakUnit"], cfg["userUnitsDeclared"]),
            ("fleet-status-send.service", "fleet-status-leak-check.service", True),
        )
        self.assertTrue(cfg["journalctl"].endswith("/bin/journalctl"))
        self.assertTrue(cfg["systemctl"].endswith("/bin/systemctl"))
        # a rehearsal line is trusted for five intervals of the timer, derived from it
        interval = int(REPORT["timer"]["timerConfig"]["OnUnitActiveSec"].removesuffix("s"))
        self.assertEqual(cfg["maxAgeS"], 5 * interval)

    def test_the_new_refusals(self):
        for name in (
            "rehearsal-without-host",
            "rehearsal-with-a-bad-endpoint",
            "rehearsal-with-a-key-in-the-store",
            "carrier-without-runtime-directory",
            "carrier-with-another-runtime-directory",
        ):
            with self.subTest(name):
                self.assertEqual(REPORT["refused"][name]["type"], "assertion")
                self.assertTrue(REPORT["refused"][name]["messages"])


class UserUnits(unittest.TestCase):
    """The user units are read by a small unit of their own; the unit that runs the workspace program never sees the
    account's runtime directory."""

    UNIT = UNITS["fleet-status-user-units"]
    SC = UNIT["serviceConfig"]

    def test_the_unit_reads_as_the_account_with_no_network_and_one_socket(self):
        self.assertEqual(self.SC["User"], "example-user")
        self.assertEqual(self.SC["IPAddressDeny"], "any")
        self.assertEqual(as_list(self.SC["RestrictAddressFamilies"]), ["AF_UNIX"])
        self.assertEqual(self.SC["ProtectHome"], "tmpfs")  # homes (and /run/user) hidden
        self.assertEqual(as_list(self.SC["BindReadOnlyPaths"]), ["-/run/user/1000/systemd/private"])
        self.assertEqual(self.UNIT["environment"]["XDG_RUNTIME_DIR"], "/run/user/1000")
        self.assertEqual(self.SC["StandardOutput"], "truncate:/run/fleet-status/user-units.json")

    def test_it_runs_this_repository_s_code_and_systemctl_only(self):
        cfg = exec_config("fleet-status-user-units")
        self.assertEqual(sorted(cfg), ["systemctl", "userUnits"])
        self.assertEqual(cfg["userUnits"], ["example-user-unit.service"])
        self.assertIn("collect-user-units", self.SC["ExecStart"])
        for key in ("LoadCredential", "SetCredential", "AmbientCapabilities", "ExecStartPre", "ExecStartPost"):
            self.assertNotIn(key, self.SC)
        self.assertIn(self.SC["CapabilityBoundingSet"], ("", [""], []))  # no capability

    def test_every_workspace_program_unit_has_the_runtime_directory_inaccessible_whatever_readsHome_says(self):
        for host in ("host-a", "host-b"):  # host-b sets `readsHome`
            sc = UNITS[f"fleet-status-tern-{host}"]["serviceConfig"]
            with self.subTest(host):
                self.assertEqual(as_list(sc["InaccessiblePaths"]), ["-/run/user"])
        self.assertEqual(UNITS["fleet-status-tern-host-b"]["serviceConfig"]["ProtectHome"], "read-only")

    def test_every_workspace_program_unit_has_a_network_namespace_of_its_own(self):
        # they have no network, and with it no abstract socket of the account's (those belong to a network namespace)
        for host in ("host-a", "host-b"):
            with self.subTest(host):
                self.assertIs(UNITS[f"fleet-status-tern-{host}"]["serviceConfig"]["PrivateNetwork"], True)
        # the tunnel collector reads the host's interfaces over netlink: it must stay in the host's namespace
        self.assertNotIn("PrivateNetwork", UNITS["fleet-status-wireguard"]["serviceConfig"])

    def test_the_workspace_program_s_unit_never_sees_the_runtime_directory(self):
        for host in ("host-a", "host-b"):
            sc = UNITS[f"fleet-status-tern-{host}"]["serviceConfig"]
            with self.subTest(host):
                self.assertNotIn("BindReadOnlyPaths", sc)
                self.assertNotIn("BindPaths", sc)
                self.assertIn(sc["ProtectHome"], (True, "read-only"))  # `read-only` only with `readsHome`
        self.assertEqual(UNITS["fleet-status-tern-host-a"]["serviceConfig"]["ProtectHome"], True)
        self.assertEqual(UNITS["fleet-status-tern-host-b"]["serviceConfig"]["ProtectHome"], "read-only")  # readsHome
        self.assertNotIn("userUnits", exec_config("fleet-status-tern-host-b"))

    def test_the_sender_waits_for_it_and_reads_its_fragment(self):
        send = UNITS["fleet-status-send"]
        self.assertIn("fleet-status-user-units.service", send["wants"])
        self.assertIn("fleet-status-user-units.service", send["after"])
        self.assertNotIn("userUnitCarrier", exec_config("fleet-status-send"))
        self.assertNotIn("systemctl", exec_config("fleet-status-send"))  # the sender never talks to the manager

    def test_there_is_no_such_unit_without_user_units(self):
        self.assertNotIn("fleet-status-user-units", REPORT["rehearsal"]["noUserUnits"]["units"])
        self.assertEqual(REPORT["rehearsal"]["noUserUnits"]["failedAssertions"], [])


class SystemUnits(unittest.TestCase):
    """The system units' states and the collectors' results are read by a small unit of their own."""

    UNIT = UNITS["fleet-status-system-units"]
    SC = UNIT["serviceConfig"]

    def test_it_reads_with_no_network_and_no_capability_and_hands_over_a_fragment(self):
        self.assertIs(self.SC["DynamicUser"], True)
        self.assertEqual(self.SC["IPAddressDeny"], "any")
        self.assertEqual(as_list(self.SC["RestrictAddressFamilies"]), ["AF_UNIX"])
        self.assertIn(self.SC["CapabilityBoundingSet"], ("", [""], []))
        self.assertIs(self.SC["ProtectHome"], True)
        self.assertEqual(self.SC["StandardOutput"], "truncate:/run/fleet-status/system-units.json")
        for key in ("LoadCredential", "SetCredential", "AmbientCapabilities", "SupplementaryGroups"):
            self.assertNotIn(key, self.SC)

    def test_it_runs_after_the_collectors_whose_results_it_records(self):
        cfg = exec_config("fleet-status-system-units")
        self.assertEqual(sorted(cfg), ["collectors", "systemUnits", "systemctl"])
        self.assertEqual(cfg["systemUnits"], ["example-daemon.service", "example-web.service"])
        self.assertEqual(
            sorted(cfg["collectors"]),
            [
                "fleet-status-tern-host-a.service",
                "fleet-status-tern-host-b.service",
                "fleet-status-user-units.service",
                "fleet-status-wireguard.service",
            ],
        )
        self.assertEqual(sorted(self.UNIT["after"]), sorted(["systemd-tmpfiles-setup.service", *cfg["collectors"]]))

    def test_the_sender_waits_for_it(self):
        send = UNITS["fleet-status-send"]
        self.assertIn("fleet-status-system-units.service", send["wants"])
        self.assertIn("fleet-status-system-units.service", send["after"])


if __name__ == "__main__":
    unittest.main()
