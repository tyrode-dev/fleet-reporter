"""What a rehearsal says: one journal line per program, made of fixed codes and counts.

Nothing a collector controls appears in either line: no name, no label, no address. Every token is a closed word
or a number, so the line can be read, compared and shown without escaping.
"""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

SENDER_PREFIX = "fleet-status-rehearsal"
LEAK_PREFIX = "fleet-status-leak-check"
VERSION = "v1"

VERDICTS = ("pass", "fail")
SCHEMA_STATES = ("valid", "invalid", "oversize", "not-built")
SIGNATURE_STATES = ("verified", "unverified", "failed", "not-made")
SECTION_STATES = ("ok", "stale", "error", "absent")
LEAK_CLASSES = ("keys", "endpoints", "addresses", "accounts", "homes")
LEAK_RESULTS = ("pass", "fail", "error")
LEAK_SNAPSHOT = ("present", "absent")
LEAK_ERRORS = ("none", "inventory", "snapshot", "config", "internal")

TOKEN_RE = re.compile(r"[a-z][a-z.-]{0,40}=[a-z0-9.-]{1,24}")


def _doc_counts(doc: dict[str, Any]) -> dict[str, int]:
    interfaces = doc["wireguard"]["interfaces"]
    units = doc["services"]["units"]
    hosts = doc["tern"]["hosts"]
    user_units = [u for u in units if u["scope"] == "user"]
    return {
        "interfaces": len(interfaces),
        "peers": sum(len(i["peers"]) for i in interfaces),
        "hosts": len(hosts),
        # `counts-only` (the default) has no `sessions` key: the count of names is then zero
        "sessions": sum(len(h.get("sessions", ())) for h in hosts),
        "units": len(units),
        "userunits": len(user_units),
        "userunits.read": sum(1 for u in user_units if u["load"] != "unknown"),
    }


def sender_line(
    *,
    verdict: str,
    schema: str,
    signature: str,
    size: int,
    doc: dict[str, Any] | None,
    code: str | None = None,
) -> str:
    """The single line the rehearsing sender writes."""
    if verdict not in VERDICTS or schema not in SCHEMA_STATES or signature not in SIGNATURE_STATES:
        raise ValueError("a word outside the closed lists")
    tokens = [f"verdict={verdict}", f"schema={schema}"]
    if code is not None:
        tokens.append(f"code={code}")
    tokens += [f"signature={signature}", f"size={size}"]
    if doc is not None:
        for section in ("wireguard", "services", "tern"):
            tokens.append(f"{section}={doc[section]['status']}")
        counts = _doc_counts(doc)
        tokens += [f"{k}={v}" for k, v in counts.items()]
        errors = Counter(f"{e['stage']}.{e['reason']}" for e in doc["errors"])
        tokens.append(f"errors={sum(errors.values())}")
        tokens += [f"error.{name}={n}" for name, n in sorted(errors.items())]
    return f"{SENDER_PREFIX} {VERSION} " + " ".join(tokens)


def leak_line(*, result: str, snapshot: str, error: str, checked: dict[str, int], found: dict[str, int]) -> str:
    """The single line the leak check writes: counts per class, never the item."""
    if result not in LEAK_RESULTS or snapshot not in LEAK_SNAPSHOT or error not in LEAK_ERRORS:
        raise ValueError("a word outside the closed lists")
    tokens = [f"result={result}", f"snapshot={snapshot}", f"error={error}"]
    for name in LEAK_CLASSES:
        tokens += [f"{name}.checked={checked.get(name, 0)}", f"{name}.found={found.get(name, 0)}"]
    return f"{LEAK_PREFIX} {VERSION} " + " ".join(tokens)


def parse_line(prefix: str, text: str) -> dict[str, str] | None:
    """The tokens of a line written by `sender_line` or `leak_line`; None for any other line."""
    parts = text.strip().split(" ")
    if len(parts) < 3 or parts[0] != prefix or parts[1] != VERSION:
        return None
    out: dict[str, str] = {}
    for token in parts[2:]:
        if not TOKEN_RE.fullmatch(token):
            return None
        key, _, value = token.partition("=")
        if key in out:
            return None
        out[key] = value
    return out


def _number(tokens: dict[str, str], key: str) -> int | None:
    value = tokens.get(key, "")
    return int(value) if value.isdigit() else None


def judge(sender: dict[str, str] | None, leak: dict[str, str] | None, *, declared_user_units: bool) -> list[str]:
    """What is wrong with a rehearsal, in plain words (empty: it passed)."""
    problems: list[str] = []
    if sender is None:
        return ["the sender has not reported a rehearsal run"]
    if sender.get("verdict") != "pass":
        problems.append("the sender could not build, sign and verify a snapshot")
    if sender.get("schema") != "valid":
        problems.append(f"the snapshot is not valid ({sender.get('schema', 'unknown')})")
    if sender.get("signature") != "verified":
        problems.append(f"the snapshot's signature is not verified ({sender.get('signature', 'unknown')})")
    for section in ("wireguard", "services", "tern"):
        state = sender.get(section, "absent")
        if state != "ok":
            problems.append(f"section {section} is {state}")
    for token, count in sorted(sender.items()):
        if token.startswith("error.") and count != "0":
            problems.append(f"{count} error entries {token.removeprefix('error.')}")
    if declared_user_units:
        read, total = _number(sender, "userunits.read"), _number(sender, "userunits")
        if not total or read != total:
            problems.append("user units were not positively read")
    if leak is None:
        problems.append("the leak check has not reported")
        return problems
    if leak.get("result") != "pass":
        problems.append(
            f"the leak check did not pass ({leak.get('result', 'unknown')}, error {leak.get('error', 'unknown')})"
        )
    for name in LEAK_CLASSES:
        found = _number(leak, f"{name}.found")
        if found is None or found != 0:
            problems.append(f"the leak check found {found if found is not None else 'an unreadable count of'} {name}")
    return problems
