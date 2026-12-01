"""The snapshot format `socle.fleet-status/v1`: the reference validator and the label rule.

`schema/fleet-status-v1.schema.json` expresses the structure; the consistency rules
(a section in error carries no data and has exactly one entry in `errors`, ...) cannot be
written in JSON Schema and live here. A receiver implements both; the fixtures under
`fixtures/v1/` say which verdict each rule gives.

Every violation has a stable code (`CODES`); the manifest of the fixtures names the code a
refused fixture must raise.
"""

from __future__ import annotations

import datetime
import json
import math
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

SCHEMA = "socle.fleet-status/v1"
MAX_BODY_BYTES = 64 * 1024
MAX_LABEL = 48

LABEL_RE = re.compile(r"[A-Za-z0-9 ._:@+-]{1,48}")
ID_RE = re.compile(r"[a-z0-9-]{1,32}")
WORD_RE = re.compile(r"[a-z-]{1,24}")
TIME_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
MAX_COUNTER = 2**53 - 1

STATUSES = ("ok", "stale", "error")
SCOPES = ("system", "user")
CLIENT_KINDS = ("window", "remote")
VIAS = ("local", "wg-tern", "fleet", "relay", "direct")
PEER_SOURCES = ("inventory", "claimed")

#: Stage -> reasons. Closed lists (specification section 6, "Failures are classified").
STAGES: dict[str, tuple[str, ...]] = {
    "collect": ("unavailable", "timeout", "exit-failure", "no-output"),
    "handoff": ("oversize", "not-regular-file", "invalid", "unknown-peer-name"),
    "sign": ("key-missing", "key-invalid"),
    "send": ("network", "timeout", "redirect", "rejected"),
}
#: Only these stages can appear in a snapshot: for `sign` and `send` no snapshot reaches the site.
SNAPSHOT_STAGES = ("collect", "handoff")

LIMITS = {"interfaces": 8, "peers": 64, "units": 64, "hosts": 8, "sessions": 32, "clients": 32}
MAX_ERRORS = 16

CODES = (
    "body-too-large",
    "not-json",
    "duplicate-key",
    "not-an-object",
    "unknown-key",
    "missing-key",
    "wrong-type",
    "wrong-schema",
    "bad-pattern",
    "bad-value",
    "out-of-range",
    "over-limit",
    "duplicate-entry",
    "error-section-has-data",
    "error-without-entry",
    "entry-without-error-section",
    "entry-not-single",
    "unknown-section",
    "bad-stage-reason",
    "count-below-listed",
    "tern-host-listed-and-failed",
)


def normalise_label(text: str) -> str:
    """Make a free-text label fit the schema: other characters become `_`, long labels are cut."""
    cleaned = "".join(ch if re.fullmatch(r"[A-Za-z0-9 ._:@+-]", ch) else "_" for ch in text)
    cleaned = cleaned[:MAX_LABEL]
    return cleaned or "_"


@dataclass(frozen=True)
class Violation:
    code: str
    path: str

    def __str__(self) -> str:
        return f"{self.code} at {self.path or '(document)'}"


class Violations(Exception):
    def __init__(self, items: list[Violation]):
        super().__init__("; ".join(map(str, items)))
        self.items = items


class _Dup(Exception):
    pass


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise _Dup(key)
        out[key] = value
    return out


def _no_constant(name: str) -> Any:
    raise ValueError(name)


def parse_json(raw: bytes) -> Any:
    """Strict parse: UTF-8, no duplicate keys, no NaN or Infinity. Raises `Violations`."""
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_no_constant)
    except _Dup:
        raise Violations([Violation("duplicate-key", "")]) from None
    except (ValueError, RecursionError):
        raise Violations([Violation("not-json", "")]) from None


class _Check:
    def __init__(self) -> None:
        self.found: list[Violation] = []

    def add(self, code: str, path: str) -> None:
        self.found.append(Violation(code, path))

    def obj(self, value: Any, path: str, required: tuple[str, ...], optional: tuple[str, ...] = ()) -> bool:
        if not isinstance(value, dict):
            self.add("not-an-object", path)
            return False
        ok = True
        for key in value:
            if key not in required and key not in optional:
                self.add("unknown-key", f"{path}/{key}")
                ok = False
        for key in required:
            if key not in value:
                self.add("missing-key", f"{path}/{key}")
                ok = False
        return ok

    def label(self, value: Any, path: str) -> None:
        if not isinstance(value, str):
            self.add("wrong-type", path)
        elif not LABEL_RE.fullmatch(value):
            self.add("bad-pattern", path)

    def pattern(self, value: Any, path: str, regex: re.Pattern[str]) -> None:
        if not isinstance(value, str):
            self.add("wrong-type", path)
        elif not regex.fullmatch(value):
            self.add("bad-pattern", path)

    def one_of(self, value: Any, path: str, allowed: tuple[str, ...]) -> None:
        if not isinstance(value, str):
            self.add("wrong-type", path)
        elif value not in allowed:
            self.add("bad-value", path)

    def boolean(self, value: Any, path: str) -> None:
        if type(value) is not bool:
            self.add("wrong-type", path)

    def counter(self, value: Any, path: str, nullable: bool = False) -> None:
        if value is None and nullable:
            return
        # Values, not spelling: 1.0 and 1e3 are the integers 1 and 1000, as JSON Schema and JavaScript read them.
        if type(value) is float:
            if not math.isfinite(value):
                self.add("out-of-range", path)
                return
            if not value.is_integer():
                self.add("wrong-type", path)
                return
            value = int(value)
        if type(value) is not int:
            self.add("wrong-type", path)
        elif not 0 <= value <= MAX_COUNTER:
            self.add("out-of-range", path)

    def array(self, value: Any, path: str, limit: int) -> list[Any]:
        if not isinstance(value, list):
            self.add("wrong-type", path)
            return []
        if len(value) > limit:
            self.add("over-limit", path)
        return value


def _whole(value: Any) -> int | None:
    """The integer a counter stands for, whatever its spelling (3, 3.0, 3e0); None when it is not one."""
    if type(value) is float and math.isfinite(value) and value.is_integer():
        return int(value)
    return value if type(value) is int else None


def _status(c: _Check, value: Any, path: str) -> str | None:
    c.one_of(value, path, STATUSES)
    return value if isinstance(value, str) and value in STATUSES else None


def check_wireguard_data(c: _Check, value: Any, path: str) -> None:
    """`interfaces`: the data of the wireguard section (also the wireguard fragment's data)."""
    names: set[str] = set()
    for i, interface in enumerate(c.array(value, path, LIMITS["interfaces"])):
        p = f"{path}/{i}"
        if not c.obj(interface, p, ("name", "peers")):
            continue
        c.label(interface["name"], f"{p}/name")
        if isinstance(interface["name"], str):
            if interface["name"] in names:
                c.add("duplicate-entry", f"{p}/name")
            names.add(interface["name"])
        for j, peer in enumerate(c.array(interface["peers"], f"{p}/peers", LIMITS["peers"])):
            q = f"{p}/peers/{j}"
            if not c.obj(peer, q, ("name", "lastHandshakeAgeS", "keepalive", "rxBytes", "txBytes")):
                continue
            c.label(peer["name"], f"{q}/name")
            c.counter(peer["lastHandshakeAgeS"], f"{q}/lastHandshakeAgeS", nullable=True)
            c.boolean(peer["keepalive"], f"{q}/keepalive")
            c.counter(peer["rxBytes"], f"{q}/rxBytes")
            c.counter(peer["txBytes"], f"{q}/txBytes")


def check_units_data(c: _Check, value: Any, path: str) -> None:
    seen: set[tuple[Any, Any]] = set()
    for i, unit in enumerate(c.array(value, path, LIMITS["units"])):
        p = f"{path}/{i}"
        if not c.obj(unit, p, ("id", "scope", "load", "active", "sub", "result", "sinceS")):
            continue
        c.label(unit["id"], f"{p}/id")
        c.one_of(unit["scope"], f"{p}/scope", SCOPES)
        for key in ("load", "active", "sub", "result"):
            c.pattern(unit[key], f"{p}/{key}", WORD_RE)
        c.counter(unit["sinceS"], f"{p}/sinceS", nullable=True)
        ident = (unit["scope"], unit["id"]) if isinstance(unit["id"], str) and isinstance(unit["scope"], str) else None
        if ident is not None:
            if ident in seen:
                c.add("duplicate-entry", f"{p}/id")
            seen.add(ident)


def check_tern_host(c: _Check, host: Any, path: str, with_id: bool = True) -> None:
    """One Tern host. In a fragment (`with_id=False`) the id is not present: it comes from the file name."""
    required = ("version", "sessionCount", "panes", "working", "clients")
    if with_id:
        required = ("id", *required)
    if not c.obj(host, path, required, ("sessions",)):
        return
    if with_id:
        c.pattern(host["id"], f"{path}/id", ID_RE)
    c.label(host["version"], f"{path}/version")
    c.counter(host["sessionCount"], f"{path}/sessionCount")
    c.counter(host["panes"], f"{path}/panes")
    c.counter(host["working"], f"{path}/working")
    if "sessions" in host:
        sessions = c.array(host["sessions"], f"{path}/sessions", LIMITS["sessions"])
        for i, session in enumerate(sessions):
            p = f"{path}/sessions/{i}"
            if not c.obj(session, p, ("name", "shown", "tabs")):
                continue
            c.label(session["name"], f"{p}/name")
            c.boolean(session["shown"], f"{p}/shown")
            c.counter(session["tabs"], f"{p}/tabs")
        count = _whole(host["sessionCount"])
        if count is not None and len(sessions) > count:
            c.add("count-below-listed", f"{path}/sessionCount")
    for i, client in enumerate(c.array(host["clients"], f"{path}/clients", LIMITS["clients"])):
        p = f"{path}/clients/{i}"
        if not c.obj(client, p, ("kind", "window", "via", "peer")):
            continue
        c.one_of(client["kind"], f"{p}/kind", CLIENT_KINDS)
        c.label(client["window"], f"{p}/window")
        c.one_of(client["via"], f"{p}/via", VIAS)
        peer = client["peer"]
        if peer is not None and c.obj(peer, f"{p}/peer", ("name", "source")):
            c.label(peer["name"], f"{p}/peer/name")
            c.one_of(peer["source"], f"{p}/peer/source", PEER_SOURCES)


def _check_error_entries(c: _Check, errors: Any, path: str) -> list[tuple[str, str]]:
    sections: list[tuple[str, str]] = []
    for i, entry in enumerate(c.array(errors, path, MAX_ERRORS)):
        p = f"{path}/{i}"
        if not c.obj(entry, p, ("section", "stage", "reason")):
            continue
        section, stage, reason = entry["section"], entry["stage"], entry["reason"]
        if not isinstance(section, str) or not isinstance(stage, str) or not isinstance(reason, str):
            c.add("wrong-type", p)
            continue
        if section not in ("wireguard", "services") and not (
            section.startswith("tern.") and ID_RE.fullmatch(section[5:])
        ):
            c.add("unknown-section", f"{p}/section")
        if stage not in SNAPSHOT_STAGES or reason not in STAGES[stage]:
            c.add("bad-stage-reason", p)
        sections.append((section, p))
    return sections


def check_document(doc: Any) -> list[Violation]:
    c = _Check()
    if not c.obj(doc, "", ("schema", "host", "collectedAt", "wireguard", "services", "tern", "errors")):
        return c.found
    if doc["schema"] != SCHEMA:
        c.add("wrong-schema", "/schema")
    c.pattern(doc["host"], "/host", ID_RE)
    stamp = doc["collectedAt"]
    c.pattern(stamp, "/collectedAt", TIME_RE)
    if isinstance(stamp, str) and TIME_RE.fullmatch(stamp):
        try:
            datetime.datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            c.add("bad-value", "/collectedAt")

    entries = _check_error_entries(c, doc["errors"], "/errors")
    by_section: dict[str, int] = {}
    for section, _ in entries:
        by_section[section] = by_section.get(section, 0) + 1

    for name, key, check in (
        ("wireguard", "interfaces", check_wireguard_data),
        ("services", "units", check_units_data),
    ):
        part = doc[name]
        if not c.obj(part, f"/{name}", ("status", key)):
            continue
        status = _status(c, part["status"], f"/{name}/status")
        check(c, part[key], f"/{name}/{key}")
        listed = part[key]
        if status == "error":
            if isinstance(listed, list) and listed:
                c.add("error-section-has-data", f"/{name}/{key}")
            if by_section.get(name, 0) == 0:
                c.add("error-without-entry", f"/{name}/status")
            elif by_section[name] > 1:
                c.add("entry-not-single", f"/{name}/status")
        elif status is not None and by_section.get(name, 0) > 0:
            c.add("entry-without-error-section", f"/{name}/status")

    tern = doc["tern"]
    if c.obj(tern, "/tern", ("status", "hosts")):
        status = _status(c, tern["status"], "/tern/status")
        ids: set[str] = set()
        for i, host in enumerate(c.array(tern["hosts"], "/tern/hosts", LIMITS["hosts"])):
            check_tern_host(c, host, f"/tern/hosts/{i}")
            if isinstance(host, dict) and isinstance(host.get("id"), str):
                if host["id"] in ids:
                    c.add("duplicate-entry", f"/tern/hosts/{i}/id")
                ids.add(host["id"])
        failed = [s for s in by_section if s.startswith("tern.")]
        if len(ids | {s[5:] for s in failed}) > LIMITS["hosts"]:
            c.add("over-limit", "/tern/status")
        for section in failed:
            if by_section[section] > 1:
                c.add("entry-not-single", "/tern/status")
            if section[5:] in ids:
                c.add("tern-host-listed-and-failed", "/tern/hosts")
        if status == "error" and not failed:
            c.add("error-without-entry", "/tern/status")
        elif status in ("ok", "stale") and failed:
            c.add("entry-without-error-section", "/tern/status")

    return c.found


def check_fragment_data(section: str, data: Any, with_id: bool = False) -> list[Violation]:
    """Validate the data part of one fragment against its part of the schema.

    `section` is `wireguard`, `tern`, `user-units` or `system-units`. A `tern` fragment is one host (without its id); a
    `user-units` fragment is the user-scope unit states read by the unit that reads them.
    """
    c = _Check()
    if section == "wireguard":
        if c.obj(data, "", ("interfaces",)):
            check_wireguard_data(c, data["interfaces"], "/interfaces")
    elif section == "tern":
        check_tern_host(c, data, "", with_id=with_id)
    elif section == "system-units":
        # Internal hand-off (not part of the published snapshot): the declared system units' states and the recorded
        # result of each collector unit.
        if c.obj(data, "", ("units", "results")):
            check_units_data(c, data["units"], "/units")
            for i, unit in enumerate(data["units"] if isinstance(data["units"], list) else []):
                if isinstance(unit, dict) and unit.get("scope") != "system":
                    c.add("bad-value", f"/units/{i}/scope")
            results = data["results"]
            if not isinstance(results, dict):
                c.add("wrong-type", "/results")
            else:
                for name, word in results.items():
                    if not isinstance(name, str) or not isinstance(word, str) or not WORD_RE.fullmatch(word):
                        c.add("bad-value", f"/results/{name}")
    elif section == "user-units":
        if c.obj(data, "", ("units",)):
            check_units_data(c, data["units"], "/units")
            for i, unit in enumerate(data["units"] if isinstance(data["units"], list) else []):
                if isinstance(unit, dict) and unit.get("scope") != "user":
                    c.add("bad-value", f"/units/{i}/scope")
    else:
        raise ValueError(section)
    return c.found


def validate_body(raw: bytes) -> list[Violation]:
    """Everything the receiver checks on a snapshot body: size first, then parse, then the schema and its rules."""
    if len(raw) > MAX_BODY_BYTES:
        return [Violation("body-too-large", "")]
    try:
        doc = parse_json(raw)
    except Violations as exc:
        return exc.items
    return check_document(doc)


def validate_document(doc: Mapping[str, Any]) -> list[Violation]:
    return check_document(doc)
