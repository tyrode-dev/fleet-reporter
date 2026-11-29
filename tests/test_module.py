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
        ):
            with self.subTest(name):
                self.assertEqual(REPORT["refused"][name]["type"], "assertion")
                self.assertTrue(REPORT["refused"][name]["messages"])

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
    def test_four_units_and_a_timer(self):
        self.assertEqual(
            sorted(UNITS),
            [
                "fleet-status-send",
                "fleet-status-tern-host-a",
                "fleet-status-tern-host-b",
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
                    r"^/nix/store/[^ ]+/bin/python3 -B -s -E /nix/store/[^ ]+/main\.py (send|collect-wireguard|collect-tern) /nix/store/[^ ]+\.json$",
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
        self.assertEqual(as_list(sc["InaccessiblePaths"]), ["-/run/keys", "-/run/secrets"])
        self.assertEqual(REPORT["masks"]["placeholder"], ["-/run/keys", "-/run/secrets"])
        self.assertEqual(REPORT["masks"]["secretsKey"], ["-/run/secrets/fleet-status", "-/run/secrets"])
        for other in ("fleet-status-wireguard", "fleet-status-tern-host-a", "fleet-status-tern-host-b"):
            self.assertNotIn("SetCredential", UNITS[other]["serviceConfig"])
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
        }
        self.assertTrue(collectors <= set(unit["wants"]))
        self.assertTrue(collectors <= set(unit["after"]))

    def test_the_tern_collectors_run_as_their_own_account_with_no_network_and_no_capability(self):
        # host-b only reads user units (no readsHome): the user manager socket is under /run/user, which ProtectHome=true hides.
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
        self.assertEqual((cfg["userUnits"], cfg["userUnitCarrier"]), (["example-user-unit.service"], "host-b"))

    def test_the_wireguard_unit_reads_the_keys_and_the_tern_units_the_addresses(self):
        wg = exec_config("fleet-status-wireguard")
        self.assertEqual(wg["interfaces"]["wg-a"][PEER_KEYS[0]], {"name": "peer-1", "alwaysOn": True})
        self.assertEqual(wg["interfaces"]["wg-a"][PEER_KEYS[1]], {"name": "peer-2", "alwaysOn": False})
        tern = exec_config("fleet-status-tern-host-a")
        self.assertEqual(tern["overlay"], {"192.0.2.10": "peer-3"})
        self.assertNotIn(PEER_KEYS[0], json.dumps(tern))

    def test_user_units_go_to_the_declared_carrier_only(self):
        self.assertEqual(exec_config("fleet-status-tern-host-b")["userUnits"], ["example-user-unit.service"])
        self.assertEqual(exec_config("fleet-status-tern-host-a")["userUnits"], [])


class GeneratedUnits(unittest.TestCase):
    """The owner's procedure reads the unit texts the module really generates (evaluated here, not hand-written)."""

    # The assignments the service manager accepts for a transient unit (a strict fake of its property parser): an
    # unknown name is refused, which is what happened to the activation metadata the units carry.
    MANAGER_PROPERTIES = frozenset(
        {"Type", "NoNewPrivileges", "ProtectSystem", "ProtectHome", "PrivateTmp", "ProtectKernelTunables",
         "ProtectControlGroups", "RestrictSUIDSGID", "RestrictNamespaces", "LockPersonality", "MemoryDenyWriteExecute",
         "SystemCallFilter", "TimeoutStartSec", "CapabilityBoundingSet", "AmbientCapabilities", "DynamicUser", "User",
         "SupplementaryGroups", "IPAddressDeny", "RestrictAddressFamilies", "LimitFSIZE", "StandardOutput",
         "InaccessiblePaths", "Environment", "LoadCredential", "SetCredential", "Description", "After", "Wants"}
    )  # fmt: skip

    def tools(self):
        import sys

        sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
        import hand_run

        return hand_run

    def test_the_generated_units_carry_activation_metadata_the_manager_would_refuse(self):
        for name, unit in UNITS.items():
            self.assertIn("X-RestartIfChanged=false", unit["text"], name)
            naive = [
                line.split("=", 1)[0] for line in unit["text"].splitlines() if "=" in line and not line.startswith("[")
            ]
            self.assertTrue(set(naive) - self.MANAGER_PROPERTIES - {"ExecStart"}, name)  # a naive copy would be refused

    def test_every_generated_unit_translates_into_properties_the_strict_manager_accepts(self):
        hand_run = self.tools()
        for name, unit in UNITS.items():
            with self.subTest(name):
                props, words = hand_run.parse_unit(unit["text"])
                argv = hand_run.command("systemd-run", name, props, words)
                sent = [argv[i + 1].split("=", 1)[0] for i, a in enumerate(argv) if a == "-p"]
                self.assertEqual(sorted(set(sent) - self.MANAGER_PROPERTIES), [])
                self.assertFalse(any(p.startswith("X-") for p in sent))
                self.assertIn("MemoryDenyWriteExecute", sent)
                self.assertEqual(words[1:4], ["-B", "-s", "-E"])
                self.assertEqual(
                    hand_run.ROLES.get(words[5], "collect-tern"), "collect-tern" if words[5] == "collect-tern" else name
                )

    def test_the_sender_unit_keeps_its_credential_directives_and_masks(self):
        hand_run = self.tools()
        props, _ = hand_run.parse_unit(UNITS["fleet-status-send"]["text"])
        keys = [k for k, _ in props]
        self.assertEqual([k for k in keys if "Credential" in k], ["LoadCredential", "SetCredential"])
        self.assertEqual([v for k, v in props if k == "InaccessiblePaths"], REPORT["masks"]["placeholder"])
        for name in ("fleet-status-wireguard", "fleet-status-tern-host-a", "fleet-status-tern-host-b"):
            collector_props, _ = hand_run.parse_unit(UNITS[name]["text"])
            self.assertFalse(any("Credential" in k for k, _ in collector_props), name)


class Footprint(unittest.TestCase):
    def test_enabling_adds_units_a_group_and_a_tmpfiles_rule_and_nothing_else(self):
        d = REPORT["diffEnabled"]
        self.assertEqual(
            d["newUnits"],
            [
                "fleet-status-send.service",
                "fleet-status-tern-host-a.service",
                "fleet-status-tern-host-b.service",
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


if __name__ == "__main__":
    unittest.main()
