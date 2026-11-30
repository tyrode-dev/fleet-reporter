"""The sender: reads the fragments, assembles one snapshot, signs it, posts it.

It holds the signing credential and the network, and no capability. The fragments are untrusted
input. Every unsuccessful part of a run ends as one classified terminal event (stage and reason
from the closed lists); the sender exits non-zero only when it could not deliver a snapshot.
"""

from __future__ import annotations

import base64
import contextlib
import ipaddress
import json
import os
import re
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from . import format as fmt
from . import rehearsal, units
from .children import run_child
from .config import SenderConfig
from .events import TerminalEvents
from .fragments import STALE_AFTER_S, FragmentError, read_fragment
from .signing import SignError, generate_key, sign, signed_bytes, verify

SEND_TIMEOUT_S = 10
#: The file of the rehearsal's snapshot in the unit's private runtime directory.
SNAPSHOT_FILE = "snapshot.json"
COLLECTOR_REASONS = ("unavailable", "timeout", "exit-failure")
#: systemd's recorded `Result` of a collector unit -> the `collect` reason.
RESULT_REASON = {"timeout": "timeout"}


@dataclass
class Section:
    """What one fragment became: data (`ok` or `stale`), or the failure that replaces it."""

    status: str
    data: dict[str, Any] | None = None
    failure: tuple[str, str] | None = None


def wireguard_unit() -> str:
    return "fleet-status-wireguard.service"


def tern_unit(host_id: str) -> str:
    return f"fleet-status-tern-{host_id}.service"


def user_units_unit() -> str:
    return "fleet-status-user-units.service"


def collector_units(cfg: SenderConfig) -> list[str]:
    """The collector units whose result the system-units fragment records."""
    return [wireguard_unit(), *(tern_unit(h) for h in cfg.tern_hosts), *([user_units_unit()] if cfg.user_units else [])]


def _failure(stage: str, reason: str) -> Section:
    return Section("error", None, (stage, reason))


def load_section(
    kind: str,
    cfg: SenderConfig,
    directory_fd: int | None,
    file_name: str,
    unit_props: dict[str, str] | None,
    now: float,
    host_id: str | None = None,
) -> Section:
    """One fragment, from the unit's recorded result and the file, to a section or its classified failure."""
    if unit_props is not None:
        result = unit_props.get("Result", "success")
        if result != "success":
            return _failure("collect", RESULT_REASON.get(result, "exit-failure"))
    try:
        if directory_fd is None:
            raise FragmentError("collect", "no-output")
        fragment = read_fragment(directory_fd, file_name)
        try:
            data = fmt.parse_json(fragment.raw)
        except fmt.Violations:
            raise FragmentError("handoff", "invalid") from None
        if isinstance(data, dict) and set(data) == {"error"}:
            if data["error"] not in COLLECTOR_REASONS:
                raise FragmentError("handoff", "invalid")
            raise FragmentError("collect", data["error"])
        _check_fragment(kind, cfg, data, host_id)
    except FragmentError as exc:
        return _failure(exc.stage, exc.reason)
    stale = now - fragment.mtime > STALE_AFTER_S
    return Section("stale" if stale else "ok", data)


def _check_fragment(kind: str, cfg: SenderConfig, data: Any, host_id: str | None = None) -> None:
    if fmt.check_fragment_data(kind, data):
        raise FragmentError("handoff", "invalid")
    allowed = cfg.inventory_names | {"unknown"}
    if kind == "system-units":
        # Exactly the declared units in the declared order, and a result for exactly the collector units.
        if [u["id"] for u in data["units"]] != [units.unit_id(n) for n in cfg.system_units]:
            raise FragmentError("handoff", "invalid")
        if set(data["results"]) != set(collector_units(cfg)):
            raise FragmentError("handoff", "invalid")
        return
    if kind == "user-units":
        # Exactly the declared units, in the declared order (a failure is `unknown` rows, never an omission).
        if [u["id"] for u in data["units"]] != [units.unit_id(n) for n in cfg.user_units]:
            raise FragmentError("handoff", "invalid")
        return
    if kind == "wireguard":
        declared_interfaces = set(cfg.wireguard_interfaces)
        names = [i["name"] for i in data["interfaces"]]
        names += [p["name"] for i in data["interfaces"] for p in i["peers"]]
        if any(_address_shaped(name) or _endpoint_shaped(name) for name in names):
            raise FragmentError("handoff", "invalid")
        if any(i["name"] not in declared_interfaces for i in data["interfaces"]):
            raise FragmentError("handoff", "invalid")
        for interface in data["interfaces"]:
            if any(peer["name"] not in allowed for peer in interface["peers"]):
                raise FragmentError("handoff", "unknown-peer-name")
        return
    if cfg.session_names == "counts-only" and "sessions" in data:
        raise FragmentError("handoff", "invalid")
    if any(_address_shaped(label) or _endpoint_shaped(label) for label in _labels(data)):
        raise FragmentError("handoff", "invalid")
    for client in data["clients"]:
        if client["via"] == "fleet":
            raise FragmentError("handoff", "invalid")  # reserved for later: this reporter never emits it
        peer = client["peer"]
        if peer is None:
            continue
        if peer["source"] == "claimed":
            if cfg.session_names == "counts-only":
                raise FragmentError("handoff", "invalid")
        elif peer["name"] not in allowed:
            raise FragmentError("handoff", "unknown-peer-name")


_ADDRESS_CHARS = re.compile(r"[^0-9A-Fa-f:.]+")


_ENDPOINT_PIECES = re.compile(r"[^A-Za-z0-9.:-]+")


def _endpoint_shaped(text: str) -> bool:
    """The sender's own test for a host and a port inside a label (it does not rely on the collector's).

    Rule: a host made of letters, digits, dots and hyphens, with at least one letter, directly followed by a colon
    and a port of two to five digits (10 to 65535, no leading zero) that is not itself followed by a letter or
    digit. The host may have any number of labels. `10:30:45`, `Note: 443`, `key:value` and `x:5` are not endpoints.
    """
    for piece in _ENDPOINT_PIECES.split(text):
        for colon, char in enumerate(piece):
            if char != ":":
                continue
            host = piece[:colon].rsplit(":", 1)[-1]
            port = piece[colon + 1 :]
            digits = port[: len(port) - len(port.lstrip("0123456789"))]
            after = port[len(digits) :][:1]
            if (
                any(c.isalpha() for c in host)
                and host.isascii()
                and 2 <= len(digits) <= 5
                and digits[0] != "0"
                and int(digits) <= 65535
                and not after.isalnum()
            ):
                return True
    return False


def _address_shaped(text: str) -> bool:
    """The sender's own test for an address inside a label (it does not rely on the collector's).

    Every stretch of characters an address can contain is tried, longest piece first, at every position.
    """
    for run in _ADDRESS_CHARS.split(text):
        for size in range(len(run), 1, -1):
            for start in range(len(run) - size + 1):
                try:
                    ipaddress.ip_address(run[start : start + size])
                except ValueError:
                    continue
                return True
    return False


def _labels(host: dict[str, Any]) -> list[str]:
    """Every free-text value of a Tern host's fragment."""
    labels = [host["version"]]
    labels += [s["name"] for s in host.get("sessions", [])]
    for client in host["clients"]:
        labels.append(client["window"])
        if client["peer"] is not None:
            labels.append(client["peer"]["name"])
    return labels


def _timestamp(now: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))


async def assemble(cfg: SenderConfig, now: float) -> tuple[dict[str, Any], list[tuple[str, str, str]]]:
    """The snapshot and the failures of this tick as `(stage, reason, section)`."""
    try:
        directory_fd: int | None = os.open(cfg.fragment_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError:
        directory_fd = None
    try:
        # The sender does not talk to the service manager: the states and the recorded results come in a fragment.
        states = load_section("system-units", cfg, directory_fd, "system-units.json", None, now)
        results = states.data["results"] if states.data else {}

        def recorded(unit: str) -> dict[str, str] | None:
            return {"Result": results[unit]} if unit in results else None

        wg = load_section("wireguard", cfg, directory_fd, "wireguard.json", recorded(wireguard_unit()), now)
        hosts = {
            h: load_section("tern", cfg, directory_fd, f"tern-{h}.json", recorded(tern_unit(h)), now, h)
            for h in cfg.tern_hosts
        }
        user = (
            load_section("user-units", cfg, directory_fd, "user-units.json", recorded(user_units_unit()), now)
            if cfg.user_units
            else None
        )
    finally:
        if directory_fd is not None:
            os.close(directory_fd)

    failures: list[tuple[str, str, str]] = []
    doc: dict[str, Any] = {
        "schema": fmt.SCHEMA,
        "host": cfg.host,
        "collectedAt": _timestamp(now),
    }
    doc["wireguard"] = {"status": wg.status, "interfaces": wg.data["interfaces"] if wg.data else []}
    if wg.failure:
        failures.append((*wg.failure, "wireguard"))

    if states.data is not None:
        entries = list(states.data["units"])
        services_status = "stale" if states.status == "stale" else "ok"
        if user is not None:
            # The declared user units are always listed: read by their own unit, or `unknown` when it could not.
            if user.data is not None:
                entries += user.data["units"]
                if user.status == "stale":
                    services_status = "stale"
            else:
                entries += [units.unknown_entry(n, "user") for n in cfg.user_units]
            if user.failure:
                # A terminal event only: the snapshot carries the `unknown` states, and no error entry (the schema
                # has no section for this unit).
                failures.append((*user.failure, "user-units"))
        doc["services"] = {"status": services_status, "units": entries}
    else:
        doc["services"] = {"status": "error", "units": []}
        failures.append((*(states.failure or ("collect", "unavailable")), "services"))

    tern_hosts: list[dict[str, Any]] = []
    for host_id in cfg.tern_hosts:
        section = hosts[host_id]
        if section.data:
            tern_hosts.append({"id": host_id, **section.data})
        if section.failure:
            failures.append((*section.failure, f"tern.{host_id}"))
    statuses = {s.status for s in hosts.values()}
    doc["tern"] = {
        "status": "error" if "error" in statuses else "stale" if "stale" in statuses else "ok",
        "hosts": tern_hosts,
    }
    doc["errors"] = [
        {"section": section, "stage": stage, "reason": reason}
        for stage, reason, section in failures
        if section != "user-units"
    ]
    return doc, failures


def classify_send(outcome: str, returncode: int | None, stdout: bytes) -> str | None:
    """The `send` reason of a curl run, or None when the answer was a 2xx."""
    if outcome == "timeout" or (outcome == "exit-failure" and returncode == 28):
        return "timeout"
    if outcome != "ok":
        return "network"
    text = stdout.decode("ascii", "replace").strip()
    if len(text) != 3 or not text.isdigit():
        return "network"
    code = int(text)
    if 200 <= code < 300:
        return None
    return "redirect" if 300 <= code < 400 else "rejected"


async def post(cfg: SenderConfig, body: bytes, timestamp: int, signature: bytes) -> str | None:
    """POST the snapshot. Returns the `send` reason of a failure, None on success."""
    fd, path = tempfile.mkstemp(prefix="body-")
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(body)
        argv = [
            cfg.curl,
            "-q",
            "--silent",
            "--show-error",
            "--proto",
            "=https",
            "--max-redirs",
            "0",
            "--max-time",
            str(SEND_TIMEOUT_S),
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code}",
            "--request",
            "POST",
            "--header",
            "content-type: application/json",
            "--header",
            f"x-socle-key: {cfg.key_id}",
            "--header",
            f"x-socle-timestamp: {timestamp}",
            "--header",
            f"x-socle-signature: {base64.b64encode(signature).decode('ascii')}",
            "--data-binary",
            f"@{path}",
            cfg.endpoint,
        ]
        result = await run_child(argv, timeout_s=SEND_TIMEOUT_S + 5, max_bytes=64)
    finally:
        os.unlink(path)
    return classify_send(result.outcome, result.returncode, result.stdout)


REHEARSAL_AUDIENCE = "https://rehearsal.example.test/fleet-status"
REHEARSAL_KEY_ID = "rehearsal"


async def rehearse(cfg: SenderConfig, write: Callable[[str], None], now: Callable[[], float]) -> int:
    """One rehearsal tick: build, validate, sign, verify; keep the snapshot in the runtime directory; send nothing.

    Writes exactly one line, of fixed codes and counts (`rehearsal.sender_line`). Returns 0 when the snapshot is
    valid and its own signature verifies (a section in error does not change that: the verdict of the whole
    rehearsal is read from the line), 1 otherwise.
    """
    runtime = cfg.runtime_directory
    if runtime is None:
        raise ValueError("rehearsal without a runtime directory")
    moment = now()
    doc, _ = await assemble(cfg, moment)
    body = json.dumps(doc, separators=(",", ":")).encode("utf-8")
    problems = fmt.check_document(doc)
    if len(body) > fmt.MAX_BODY_BYTES:
        write(rehearsal.sender_line(verdict="fail", schema="oversize", signature="not-made", size=len(body), doc=None))
        return 1
    if problems:
        code = problems[0].code if problems[0].code in fmt.CODES else "bad-value"
        write(
            rehearsal.sender_line(
                verdict="fail", schema="invalid", code=code, signature="not-made", size=len(body), doc=None
            )
        )
        return 1

    key = os.path.join(runtime, "rehearsal-key.pem")
    audience = cfg.endpoint or REHEARSAL_AUDIENCE
    signature_state = "failed"
    try:
        await generate_key(cfg.openssl, key)
        message = signed_bytes(audience, REHEARSAL_KEY_ID, int(moment), body)
        signature = await sign(cfg.openssl, key, message, directory=runtime)
        signature_state = (
            "verified" if await verify(cfg.openssl, key, message, signature, directory=runtime) else "unverified"
        )
    except SignError:
        signature_state = "failed"
    finally:
        with contextlib.suppress(OSError):
            os.unlink(key)
    if signature_state == "verified":
        _keep_snapshot(runtime, body)
    write(
        rehearsal.sender_line(
            verdict="pass" if signature_state == "verified" else "fail",
            schema="valid",
            signature=signature_state,
            size=len(body),
            doc=doc,
        )
    )
    return 0 if signature_state == "verified" else 1


def _keep_snapshot(runtime: str, body: bytes) -> None:
    """The snapshot, mode 0600, replaced at every run (written beside and renamed over, never half-written)."""
    fd, path = tempfile.mkstemp(prefix="snapshot-", dir=runtime)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(body)
        os.replace(path, os.path.join(runtime, SNAPSHOT_FILE))
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(path)
        raise


async def run_once(
    cfg: SenderConfig,
    write: Callable[[str], None],
    *,
    now: Callable[[], float] = time.time,
) -> int:
    """One tick. Returns the exit status: 0 when a snapshot was accepted, 1 otherwise."""
    if cfg.rehearsal:
        try:
            return await rehearse(cfg, write, now)
        except Exception:  # a defect of the sender itself: one line, nothing of the exception
            write(rehearsal.sender_line(verdict="fail", schema="not-built", signature="not-made", size=0, doc=None))
            return 1
    events = TerminalEvents(write)
    try:
        return await _tick(cfg, events, now)
    except Exception:  # a defect of the sender itself: one classified event, nothing of the exception
        events.emit("handoff", "invalid", "sender")
        return 1


async def _tick(cfg: SenderConfig, events: TerminalEvents, now: Callable[[], float]) -> int:
    moment = now()
    doc, failures = await assemble(cfg, moment)
    for stage, reason, section in failures:
        events.emit(stage, reason, section)

    body = json.dumps(doc, separators=(",", ":")).encode("utf-8")
    if len(body) > fmt.MAX_BODY_BYTES:
        events.emit("handoff", "oversize", "sender")
        return 1
    if fmt.check_document(doc):
        events.emit("handoff", "invalid", "sender")
        return 1

    timestamp = int(moment)
    credentials = os.environ.get("CREDENTIALS_DIRECTORY")
    try:
        if not credentials:
            raise SignError("key-missing")
        signature = await sign(
            cfg.openssl,
            os.path.join(credentials, cfg.credential),
            signed_bytes(cfg.endpoint, cfg.key_id, timestamp, body),
        )
    except SignError as exc:
        events.emit("sign", exc.reason, "sender")
        return 1

    reason = await post(cfg, body, timestamp, signature)
    if reason is not None:
        events.emit("send", reason, "sender")
        return 1
    return 0
