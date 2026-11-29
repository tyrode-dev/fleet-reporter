"""Generate the published fixtures under fixtures/v1/ and their manifest.

All data is synthetic: names such as `machine-1` and `peer-1`, no address anywhere.
Run `python tools/make_fixtures.py` to rewrite the files; `--check` compares instead of writing.
Rewriting the fixtures changes the recorded hash: run tools/published-hash --write afterwards.
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "fixtures" / "v1"


def base_names() -> dict[str, Any]:
    return {
        "schema": "socle.fleet-status/v1",
        "host": "machine-1",
        "collectedAt": "2030-01-02T03:04:05Z",
        "wireguard": {
            "status": "ok",
            "interfaces": [
                {
                    "name": "wg-a",
                    "peers": [
                        {
                            "name": "peer-1",
                            "lastHandshakeAgeS": 37,
                            "keepalive": True,
                            "rxBytes": 7301,
                            "txBytes": 51,
                        },
                        {"name": "peer-2", "lastHandshakeAgeS": 913, "keepalive": False, "rxBytes": 128, "txBytes": 64},
                        {"name": "peer-3", "lastHandshakeAgeS": None, "keepalive": False, "rxBytes": 0, "txBytes": 0},
                        {"name": "unknown", "lastHandshakeAgeS": 12, "keepalive": False, "rxBytes": 5, "txBytes": 6},
                    ],
                },
                {"name": "wg-b", "peers": []},
            ],
        },
        "services": {
            "status": "ok",
            "units": [
                {
                    "id": "example-daemon",
                    "scope": "system",
                    "load": "loaded",
                    "active": "active",
                    "sub": "running",
                    "result": "success",
                    "sinceS": 8201,
                },
                {
                    "id": "example-job",
                    "scope": "system",
                    "load": "loaded",
                    "active": "active",
                    "sub": "exited",
                    "result": "success",
                    "sinceS": 17,
                },
                {
                    "id": "example-broken",
                    "scope": "system",
                    "load": "loaded",
                    "active": "failed",
                    "sub": "failed",
                    "result": "exit-code",
                    "sinceS": None,
                },
                {
                    "id": "example-missing",
                    "scope": "system",
                    "load": "not-found",
                    "active": "inactive",
                    "sub": "dead",
                    "result": "success",
                    "sinceS": None,
                },
                {
                    "id": "example-user-unit",
                    "scope": "user",
                    "load": "loaded",
                    "active": "active",
                    "sub": "running",
                    "result": "success",
                    "sinceS": 3333,
                },
            ],
        },
        "tern": {
            "status": "ok",
            "hosts": [
                {
                    "id": "host-a",
                    "version": "1.2.3",
                    "sessionCount": 2,
                    "sessions": [
                        {"name": "session-1", "shown": True, "tabs": 1},
                        {"name": "session-2 a_b", "shown": False, "tabs": 3},
                    ],
                    "panes": 4,
                    "working": 1,
                    "clients": [
                        {
                            "kind": "remote",
                            "window": "first",
                            "via": "wg-tern",
                            "peer": {"name": "peer-1", "source": "inventory"},
                        },
                        {"kind": "window", "window": "first", "via": "local", "peer": None},
                    ],
                },
                {
                    "id": "host-b",
                    "version": "1.2.3",
                    "sessionCount": 1,
                    "sessions": [{"name": "X" * 48, "shown": True, "tabs": 2}],
                    "panes": 1,
                    "working": 0,
                    "clients": [
                        {
                            "kind": "remote",
                            "window": "second",
                            "via": "relay",
                            "peer": {"name": "device-x", "source": "claimed"},
                        }
                    ],
                },
            ],
        },
        "errors": [],
    }


def counts_only() -> dict[str, Any]:
    doc = base_names()
    for host in doc["tern"]["hosts"]:
        del host["sessions"]
        for client in host["clients"]:
            if client["peer"] is not None and client["peer"]["source"] == "claimed":
                client["peer"] = None
    return doc


def empty_zero() -> dict[str, Any]:
    return {
        "schema": "socle.fleet-status/v1",
        "host": "machine-2",
        "collectedAt": "2030-12-31T23:59:59Z",
        "wireguard": {"status": "ok", "interfaces": []},
        "services": {"status": "ok", "units": []},
        "tern": {"status": "ok", "hosts": []},
        "errors": [],
    }


def partial_tern() -> dict[str, Any]:
    doc = base_names()
    doc["tern"]["status"] = "error"
    doc["tern"]["hosts"] = [h for h in doc["tern"]["hosts"] if h["id"] != "host-b"]
    doc["errors"] = [{"section": "tern.host-b", "stage": "collect", "reason": "unavailable"}]
    # The failed host reads the user units: they stay listed, with every state unknown.
    doc["services"]["units"][-1] = {
        "id": "example-user-unit",
        "scope": "user",
        "load": "unknown",
        "active": "unknown",
        "sub": "unknown",
        "result": "unknown",
        "sinceS": None,
    }
    return doc


def partial_wireguard() -> dict[str, Any]:
    doc = base_names()
    doc["wireguard"] = {"status": "error", "interfaces": []}
    doc["errors"] = [{"section": "wireguard", "stage": "handoff", "reason": "unknown-peer-name"}]
    return doc


def partial_many() -> dict[str, Any]:
    doc = base_names()
    doc["wireguard"] = {"status": "error", "interfaces": []}
    doc["services"] = {"status": "error", "units": []}
    doc["tern"] = {"status": "error", "hosts": []}
    doc["errors"] = [
        {"section": "wireguard", "stage": "collect", "reason": "timeout"},
        {"section": "services", "stage": "collect", "reason": "exit-failure"},
        {"section": "tern.host-a", "stage": "handoff", "reason": "oversize"},
        {"section": "tern.host-b", "stage": "collect", "reason": "no-output"},
    ]
    return doc


def stale_sections() -> dict[str, Any]:
    doc = base_names()
    doc["wireguard"]["status"] = "stale"
    doc["tern"]["status"] = "stale"
    doc["services"]["status"] = "stale"  # it lists the user units of a stale Tern fragment
    return doc


def at_limits_wireguard() -> dict[str, Any]:
    doc = empty_zero()
    doc["host"] = "h" * 32
    peer = {"name": "peer-1", "lastHandshakeAgeS": 1, "keepalive": False, "rxBytes": 2**53 - 1, "txBytes": 0}
    doc["wireguard"]["interfaces"] = [{"name": f"wg-{i}", "peers": [dict(peer) for _ in range(64)]} for i in range(8)]
    return doc


def at_limits_services_and_tern() -> dict[str, Any]:
    doc = empty_zero()
    doc["services"]["units"] = [
        {
            "id": f"example-unit-{i}",
            "scope": "system",
            "load": "loaded",
            "active": "active",
            "sub": "running",
            "result": "success",
            "sinceS": i,
        }
        for i in range(64)
    ]
    sessions = [{"name": f"s{i}", "shown": False, "tabs": 0} for i in range(32)]
    clients = [{"kind": "remote", "window": "first", "via": "direct", "peer": None} for _ in range(32)]
    doc["tern"]["hosts"] = [
        {
            "id": f"host-{i}",
            "version": "1.2.3",
            "sessionCount": 40,
            "sessions": copy.deepcopy(sessions),
            "panes": 0,
            "working": 0,
            "clients": copy.deepcopy(clients),
        }
        for i in range(8)
    ]
    return doc


VALID: list[tuple[str, str, dict[str, Any], str]] = [
    (
        "full-names",
        "names",
        base_names(),
        "Every section ok; session names, a claimed device label and a 48-character label.",
    ),
    (
        "counts-only",
        "counts-only",
        counts_only(),
        "The same host with sessionNames counts-only: no sessions key, no claimed peer.",
    ),
    ("empty-zero-states", "counts-only", empty_zero(), "Zero peers, zero units, zero Tern hosts, all sections ok."),
    (
        "partial-tern-error",
        "names",
        partial_tern(),
        "One Tern host failed: its entry in errors, the host not listed, tern.status error; other sections intact.",
    ),
    (
        "partial-wireguard-error",
        "names",
        partial_wireguard(),
        "The wireguard section refused at the handoff: status error, no interfaces, one entry.",
    ),
    (
        "partial-all-sections-error",
        "names",
        partial_many(),
        "Every section in error with one classified entry each; two Tern hosts failed.",
    ),
    ("stale-sections", "names", stale_sections(), "Stale sections carry their last data and have no entry in errors."),
    (
        "at-limits-wireguard",
        "counts-only",
        at_limits_wireguard(),
        "8 interfaces of 64 peers, the largest counter, a 32-character host. Written compactly: with every list at its maximum the body would exceed 64 KiB, so the limits cannot all be reached in one document.",
    ),
    (
        "at-limits-services-and-tern",
        "names",
        at_limits_services_and_tern(),
        "64 units and 8 Tern hosts with 32 sessions and 32 clients each, written compactly.",
    ),
]


def _unknown_top(d):
    d["extra"] = 1


def _unknown_nested(d):
    d["wireguard"]["interfaces"][0]["peers"][0]["endpoint"] = "x"


def _unknown_in_error(d):
    d["errors"] = [{"section": "wireguard", "stage": "collect", "reason": "timeout", "detail": "x"}]


def _schema_v2(d):
    d["schema"] = "socle.fleet-status/v2"


def _host_upper(d):
    d["host"] = "Host-A"


def _host_long(d):
    d["host"] = "h" * 33


def _time_text(d):
    d["collectedAt"] = "2030-01-02 03:04:05"


def _time_calendar(d):
    d["collectedAt"] = "2030-02-30T03:04:05Z"


def _label_49(d):
    d["tern"]["hosts"][0]["sessions"][0]["name"] = "X" * 49


def _label_slash(d):
    d["tern"]["hosts"][0]["sessions"][0]["name"] = "a/b"


def _label_accent(d):
    d["tern"]["hosts"][0]["sessions"][0]["name"] = "s\u00e9ance"


def _label_empty(d):
    d["tern"]["hosts"][0]["sessions"][0]["name"] = ""


def _counter_negative(d):
    d["wireguard"]["interfaces"][0]["peers"][0]["rxBytes"] = -1


def _counter_float(d):
    d["wireguard"]["interfaces"][0]["peers"][0]["rxBytes"] = 1.5


def _counter_huge(d):
    d["wireguard"]["interfaces"][0]["peers"][0]["rxBytes"] = 2**53


def _bool_as_int(d):
    d["wireguard"]["interfaces"][0]["peers"][0]["keepalive"] = 1


def _missing_section(d):
    del d["tern"]


def _missing_field(d):
    del d["wireguard"]["interfaces"][0]["peers"][0]["txBytes"]


def _status_unknown(d):
    d["services"]["status"] = "degraded"


def _via_unknown(d):
    d["tern"]["hosts"][0]["clients"][0]["via"] = "tunnel"


def _source_unknown(d):
    d["tern"]["hosts"][0]["clients"][0]["peer"]["source"] = "guess"


def _peers_65(d):
    d["wireguard"]["interfaces"][0]["peers"] = [dict(d["wireguard"]["interfaces"][0]["peers"][0]) for _ in range(65)]


def _units_65(d):
    unit = d["services"]["units"][0]
    d["services"]["units"] = [{**unit, "id": f"example-unit-{i}"} for i in range(65)]


def _label_not_a_string(d):
    d["tern"]["hosts"][0]["sessions"][0]["name"] = 5


def _interfaces_9(d):
    d["wireguard"]["interfaces"] = [{"name": f"wg-{i}", "peers": []} for i in range(9)]


def _sessions_33(d):
    d["tern"]["hosts"][0].update(
        sessionCount=40, sessions=[{"name": f"s{i}", "shown": False, "tabs": 0} for i in range(33)]
    )


def _error_with_data(d):
    d["wireguard"]["status"] = "error"
    d["errors"] = [{"section": "wireguard", "stage": "collect", "reason": "unavailable"}]


def _error_without_entry(d):
    d["wireguard"] = {"status": "error", "interfaces": []}


def _entry_on_ok_section(d):
    d["errors"] = [{"section": "services", "stage": "collect", "reason": "unavailable"}]


def _two_entries(d):
    d["services"] = {"status": "error", "units": []}
    d["errors"] = [
        {"section": "services", "stage": "collect", "reason": "unavailable"},
        {"section": "services", "stage": "collect", "reason": "timeout"},
    ]


def _tern_host_listed_and_failed(d):
    d["tern"]["status"] = "error"
    d["errors"] = [{"section": "tern.host-b", "stage": "collect", "reason": "unavailable"}]


def _tern_error_without_entry(d):
    d["tern"]["status"] = "error"


def _tern_ok_with_entry(d):
    d["tern"]["hosts"] = d["tern"]["hosts"][:1]
    d["errors"] = [{"section": "tern.host-b", "stage": "collect", "reason": "unavailable"}]


def _stage_send(d):
    d["errors"] = [{"section": "wireguard", "stage": "send", "reason": "network"}]
    d["wireguard"] = {"status": "error", "interfaces": []}


def _reason_wrong_stage(d):
    d["errors"] = [{"section": "wireguard", "stage": "collect", "reason": "oversize"}]
    d["wireguard"] = {"status": "error", "interfaces": []}


def _reason_unknown(d):
    d["errors"] = [{"section": "wireguard", "stage": "collect", "reason": "because"}]
    d["wireguard"] = {"status": "error", "interfaces": []}


def _section_unknown(d):
    d["errors"] = [{"section": "database", "stage": "collect", "reason": "unavailable"}]


def _count_below_listed(d):
    d["tern"]["hosts"][0]["sessionCount"] = 1


def _hosts_nine_with_failed(d):
    host = d["tern"]["hosts"][0]
    d["tern"]["hosts"] = [{**host, "id": f"host-{i}"} for i in range(8)]
    d["tern"]["status"] = "error"
    d["errors"] = [{"section": "tern.host-extra", "stage": "collect", "reason": "unavailable"}]


def _dup_host(d):
    d["tern"]["hosts"][1]["id"] = "host-a"


def _dup_interface(d):
    d["wireguard"]["interfaces"][1]["name"] = "wg-a"


def _dup_unit(d):
    d["services"]["units"][1]["id"] = "example-daemon"


def _unit_word(d):
    d["services"]["units"][0]["active"] = "Active"


def _peer_null_name(d):
    d["tern"]["hosts"][1]["clients"][0]["peer"]["name"] = None


# (file stem, builder, code the reference validator must raise, does the JSON Schema file alone refuse it)
INVALID: list[tuple[str, Any, str, bool, str]] = [
    ("unknown-key-top-level", _unknown_top, "unknown-key", True, "An unknown key at the top level."),
    (
        "unknown-key-nested",
        _unknown_nested,
        "unknown-key",
        True,
        "An unknown key deep inside a peer (an endpoint, which must never exist).",
    ),
    ("unknown-key-in-error-entry", _unknown_in_error, "unknown-key", True, "An unknown key in an errors entry."),
    ("schema-v2", _schema_v2, "wrong-schema", True, "Another schema identifier."),
    ("host-uppercase", _host_upper, "bad-pattern", True, "A host outside [a-z0-9-]."),
    ("host-33-characters", _host_long, "bad-pattern", True, "A host longer than 32 characters."),
    ("collected-at-not-iso", _time_text, "bad-pattern", True, "collectedAt in another notation."),
    (
        "collected-at-not-a-date",
        _time_calendar,
        "bad-value",
        False,
        "collectedAt that matches the pattern but is not a calendar date.",
    ),
    ("label-49-characters", _label_49, "bad-pattern", True, "A label of 49 characters."),
    ("label-forbidden-character", _label_slash, "bad-pattern", True, "A label with a character outside the set."),
    (
        "label-accented-character",
        _label_accent,
        "bad-pattern",
        True,
        "An accented label: the reporter replaces it by an underscore, so a receiver never sees one.",
    ),
    ("label-empty", _label_empty, "bad-pattern", True, "An empty label."),
    ("counter-negative", _counter_negative, "out-of-range", True, "A negative counter."),
    ("counter-float", _counter_float, "wrong-type", True, "A fractional counter."),
    ("counter-above-safe-integer", _counter_huge, "out-of-range", True, "A counter above 2^53 - 1."),
    ("boolean-as-integer", _bool_as_int, "wrong-type", True, "A boolean written as 1."),
    ("missing-section", _missing_section, "missing-key", True, "The tern section is absent."),
    ("missing-field", _missing_field, "missing-key", True, "A peer without txBytes."),
    ("status-unknown", _status_unknown, "bad-value", True, "A status outside ok, stale, error."),
    ("via-unknown", _via_unknown, "bad-value", True, "A route outside the closed list."),
    ("peer-source-unknown", _source_unknown, "bad-value", True, "A peer source outside inventory, claimed."),
    ("peers-65", _peers_65, "over-limit", True, "65 peers on one interface."),
    ("units-65", _units_65, "over-limit", True, "65 units."),
    ("label-not-a-string", _label_not_a_string, "wrong-type", True, "A label that is a number, not a string."),
    ("interfaces-9", _interfaces_9, "over-limit", True, "9 interfaces."),
    ("sessions-33", _sessions_33, "over-limit", True, "33 sessions on one host."),
    (
        "error-section-with-data",
        _error_with_data,
        "error-section-has-data",
        True,
        "A section in error that still lists interfaces.",
    ),
    (
        "error-section-without-entry",
        _error_without_entry,
        "error-without-entry",
        False,
        "A section in error with no entry in errors.",
    ),
    (
        "entry-for-ok-section",
        _entry_on_ok_section,
        "entry-without-error-section",
        False,
        "An errors entry for a section whose status is ok.",
    ),
    ("two-entries-for-one-section", _two_entries, "entry-not-single", False, "Two errors entries for one section."),
    (
        "tern-host-listed-and-failed",
        _tern_host_listed_and_failed,
        "tern-host-listed-and-failed",
        False,
        "A Tern host that is both listed and has an error entry.",
    ),
    (
        "tern-error-without-entry",
        _tern_error_without_entry,
        "error-without-entry",
        False,
        "tern.status error with no tern.* entry.",
    ),
    (
        "tern-ok-with-entry",
        _tern_ok_with_entry,
        "entry-without-error-section",
        False,
        "A tern.* entry while tern.status is ok.",
    ),
    ("error-stage-send", _stage_send, "bad-stage-reason", True, "Stage send never appears in a snapshot."),
    (
        "error-reason-for-another-stage",
        _reason_wrong_stage,
        "bad-stage-reason",
        True,
        "A reason that belongs to the handoff stage under collect.",
    ),
    ("error-reason-unknown", _reason_unknown, "bad-stage-reason", True, "A reason outside the closed list."),
    (
        "error-section-unknown",
        _section_unknown,
        "unknown-section",
        True,
        "An errors entry for a section that does not exist.",
    ),
    (
        "session-count-below-listed",
        _count_below_listed,
        "count-below-listed",
        False,
        "sessionCount smaller than the number of sessions listed.",
    ),
    (
        "tern-hosts-eight-listed-and-one-failed",
        _hosts_nine_with_failed,
        "over-limit",
        False,
        "Eight Tern hosts listed and a ninth, failed one: the failed hosts count toward the limit of eight.",
    ),
    ("tern-host-duplicate-id", _dup_host, "duplicate-entry", False, "Two Tern hosts with one id."),
    ("interface-duplicate-name", _dup_interface, "duplicate-entry", False, "Two interfaces with one name."),
    ("unit-duplicate-id", _dup_unit, "duplicate-entry", False, "Two units with one id and scope."),
    ("unit-state-not-lowercase", _unit_word, "bad-pattern", True, "A unit state outside [a-z-]."),
    ("peer-name-null", _peer_null_name, "wrong-type", True, "A peer whose name is null."),
]


COMPACT = {"at-limits-wireguard", "at-limits-services-and-tern"}


def render(doc: Any, compact: bool = False) -> str:
    if compact:
        return json.dumps(doc, separators=(",", ":"), ensure_ascii=False) + "\n"
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def raw_cases() -> list[tuple[str, str, str, bool, str]]:
    """Fixtures that are not a well-formed object: (stem, text, code, jsonSchemaRefuses, note)."""
    good = json.dumps(base_names(), indent=2) + "\n"
    duplicate = good.replace('"host": "machine-1",', '"host": "machine-1",\n  "host": "machine-2",', 1)
    decimal_count = good.replace('"sessionCount": 2,', '"sessionCount": 0.0,', 1)
    padded = json.dumps(empty_zero(), indent=2) + "\n"
    padded += " " * (65537 - len(padded.encode()))
    return [
        ("not-json", "{ this is not json\n", "not-json", True, "Text that does not parse."),
        ("not-an-object", "[]\n", "not-an-object", True, "A JSON array instead of the document."),
        (
            "session-count-decimal-below-listed",
            decimal_count,
            "count-below-listed",
            False,
            "sessionCount written as 0.0 with sessions listed: the consistency rules read counters by value.",
        ),
        (
            "duplicate-key",
            duplicate,
            "duplicate-key",
            False,
            "The same object key twice (a parser that keeps the last value would accept it).",
        ),
        (
            "not-a-number-constant",
            good.replace('"rxBytes": 7301', '"rxBytes": NaN', 1),
            "not-json",
            True,
            "NaN as a counter.",
        ),
        (
            "body-65537-bytes",
            padded,
            "body-too-large",
            False,
            "A valid document padded with white space to 65537 bytes: refused on size before anything is parsed.",
        ),
    ]


def integral_spelling() -> str:
    """Counters spelled as integral decimals and exponents: the same values as 1 and 1000 to a JSON Schema receiver."""
    doc = json.dumps(empty_zero(), indent=2)
    peers = '{"name": "peer-1", "lastHandshakeAgeS": 3.0, "keepalive": false, "rxBytes": 1.0, "txBytes": 1e3}'
    doc = doc.replace('"interfaces": []', '"interfaces": [{"name": "wg-a", "peers": [' + peers + "]}]", 1)
    return doc + "\n"


def build() -> dict[str, str]:
    files: dict[str, str] = {}
    manifest: list[dict[str, Any]] = []
    name = "valid/counter-integral-spelling.json"
    files[name] = integral_spelling()
    manifest.append(
        {
            "file": name,
            "expect": "valid",
            "sessionNames": "counts-only",
            "note": "Counters written as 1.0 and 1e3: values, not spelling, are what is checked.",
        }
    )
    for stem, mode, doc, note in VALID:
        name = f"valid/{stem}.json"
        files[name] = render(doc, stem in COMPACT)
        manifest.append({"file": name, "expect": "valid", "sessionNames": mode, "note": note})
    for stem, fn, code, schema_refuses, note in INVALID:
        name = f"invalid/{stem}.json"
        doc = _build_invalid(fn)
        files[name] = render(doc)
        manifest.append(
            {"file": name, "expect": "invalid", "code": code, "jsonSchemaRefuses": schema_refuses, "note": note}
        )
    for stem, text, code, schema_refuses, note in raw_cases():
        name = f"invalid/{stem}.json"
        files[name] = text
        manifest.append(
            {"file": name, "expect": "invalid", "code": code, "jsonSchemaRefuses": schema_refuses, "note": note}
        )
    files["manifest.json"] = render(
        {
            "format": "socle.fleet-status/v1",
            "note": "Synthetic data. `expect` is the verdict of a receiver that implements the schema and its consistency rules; `code` is the violation the reference validator reports first; `jsonSchemaRefuses` tells whether schema/fleet-status-v1.schema.json alone refuses the file (false: only the consistency rules do). `sessionNames` is the reporter option the fixture is consistent with.",
            "fixtures": manifest,
        }
    )
    return files


def _build_invalid(fn) -> dict[str, Any]:  # type: ignore[no-untyped-def]
    doc = base_names()
    fn(doc)
    return doc


def main() -> int:
    files = build()
    if "--check" in sys.argv:
        bad = [n for n, t in files.items() if not (OUT / n).is_file() or (OUT / n).read_text(encoding="utf-8") != t]
        extra = sorted(str(p.relative_to(OUT)) for p in OUT.rglob("*.json") if str(p.relative_to(OUT)) not in files)
        if bad or extra:
            print("fixtures differ from the generator:", bad, extra, file=sys.stderr)
            return 1
        return 0
    for name, text in files.items():
        path = OUT / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
