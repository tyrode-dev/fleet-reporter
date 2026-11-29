"""The repository scan AGENTS.md promises: keys, tokens, addresses, home paths and real-looking endpoints.

    python tools/scan.py [ROOT]

Exit status 0: nothing found. 1: findings, printed as `path:line: rule` (never the matching text, so
a finding does not copy a secret into a log). Only the documentation ranges are accepted for addresses.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import re
import sys
from collections.abc import Iterator
from pathlib import Path

SKIP_DIRS = {".git", "__pycache__", "result", ".ruff_cache"}
DOC_V4 = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
DOC_V6 = ipaddress.ip_network("2001:db8::/32")
ALLOWED_HOSTS = (
    "example.test",
    "example.com",
    "example.org",
    "example.net",
    "localhost",
    "github.com",
    "raw.githubusercontent.com",
    "json-schema.org",
    "nixos.org",
    "freedesktop.org",
    "systemd.io",
)
#: The one file of published test material that is allowed to hold public keys: its own `notice` says so.
TEST_MATERIAL = "vectors/socle-ingest-v1.json"

PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|AGE-SECRET-KEY-1[A-Z0-9]+")
TOKENS = re.compile(
    r"gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|sk-[A-Za-z0-9]{20,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}"
)
ASSIGNED_SECRET = re.compile(
    r"(?i)\b(?:password|passwd|secret|token|api[_-]?key)\b[\"']?\s*[:=]\s*[\"'][^\"'\s]{8,}[\"']"
)
KEY_SHAPED = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=])")
#: base64 of a DER private key without its PEM markers (PKCS#8 and traditional RSA/EC headers).
BARE_PRIVATE_KEY = re.compile(
    r"(?<![A-Za-z0-9+/])(?:MC4CAQAw|MIG[A-Za-z0-9+/]|MIE[A-Za-z0-9+/]|MII[A-Za-z0-9+/])[A-Za-z0-9+/]{50,}"
)
HASH_TOKEN = re.compile(r"sha(?:256|512)-[A-Za-z0-9+/=]+")
IPV4 = re.compile(r"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9])")
IPV6 = re.compile(r"(?<![0-9A-Za-z:.])[0-9A-Fa-f:.]{3,}(?![0-9A-Za-z:])")
#: The unspecified IPv6 address (two colons), only when it stands alone: not a slice, not part of a longer token.
IPV6_UNSPECIFIED = re.compile(r"(?<![\w:.\[\]-])" + ":" * 2 + r"(?![\w:.\[\]-])")
#: The same address as the host of a URL (`://[` two colons `]`): a slice never follows `://`.
IPV6_UNSPECIFIED_URL = re.compile(r"://\[" + ":" * 2 + r"\]")
MAC = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:])")
HOME = re.compile(r"/home/[A-Za-z0-9._-]+|/Users/[A-Za-z0-9._-]+|[A-Za-z]:\\Users\\[A-Za-z0-9._-]+")
URL_HOST = re.compile(r"https?://(?:[^/\s@\"'<>]*@)?([A-Za-z0-9.-]+)")
TLDS = "com|net|org|dev|app|cloud|io|eu|invalid|local|lan|internal|corp|home"
BARE_HOST = re.compile(
    rf"(?<![A-Za-z0-9@./_-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+(?:{TLDS}))(?![A-Za-z0-9_-])", re.I
)
EMAIL = re.compile(r"[A-Za-z0-9._+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")


def files(root: Path) -> Iterator[Path]:
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts) or not path.is_file() or path.is_symlink():
            continue
        yield path


def host_allowed(host: str) -> bool:
    host = host.lower().rstrip(".")
    return any(host == h or host.endswith("." + h) for h in ALLOWED_HOSTS)


def synthetic_key(token: str) -> bool:
    """A placeholder whose 32 bytes are all the same: visibly not a key."""
    try:
        raw = base64.b64decode(token, validate=True)
    except binascii.Error:
        return False
    return len(raw) == 32 and len(set(raw)) == 1


def test_material_keys(root: Path, rel: str) -> frozenset[str]:
    """The two public keys the published test material may hold, when the file is that material; else none."""
    if rel != TEST_MATERIAL:
        return frozenset()
    try:
        data = json.loads((root / rel).read_text(encoding="utf-8"))
        notice = data["notice"]
        keys = frozenset((data["publicKeyBase64"], data["otherPublicKeyBase64"]))
    except (OSError, ValueError, KeyError, TypeError):
        return frozenset()
    if not (isinstance(notice, str) and notice.startswith("TEST MATERIAL")):
        return frozenset()
    return keys if all(isinstance(k, str) and KEY_SHAPED.fullmatch(k) for k in keys) else frozenset()


def scan_text(text: str, exempt_keys: frozenset[str] = frozenset()) -> Iterator[tuple[int, str]]:
    for number, line in enumerate(text.splitlines(), 1):
        line = HASH_TOKEN.sub("sha-hash", line)
        if PRIVATE_KEY.search(line) or BARE_PRIVATE_KEY.search(line):
            yield number, "private-key"
        if TOKENS.search(line) or ASSIGNED_SECRET.search(line):
            yield number, "token-or-secret"
        for m in KEY_SHAPED.finditer(line):
            if m.group(0) not in exempt_keys and not synthetic_key(m.group(0)):
                yield number, "key-shaped-value"
        for m in IPV4.finditer(line):
            try:
                address = ipaddress.ip_address(m.group(0))
            except ValueError:
                continue  # not an address: a version number such as 1.2.3.400
            if not any(address in net for net in DOC_V4):
                yield number, "address-outside-documentation-range"
        for m in IPV6.finditer(line):
            try:
                address6 = ipaddress.IPv6Address(m.group(0).strip("."))
            except ValueError:
                continue
            if address6 not in DOC_V6:
                yield number, "address-outside-documentation-range"
        if IPV6_UNSPECIFIED.search(line) or IPV6_UNSPECIFIED_URL.search(line):
            yield number, "address-outside-documentation-range"
        if MAC.search(line):
            yield number, "mac-address"
        if HOME.search(line):
            yield number, "home-path"
        for m in URL_HOST.finditer(line):
            if not host_allowed(m.group(1)):
                yield number, "endpoint-outside-allowed-hosts"
        for m in BARE_HOST.finditer(URL_HOST.sub("", EMAIL.sub("", line))):
            if not host_allowed(m.group(1)):
                yield number, "hostname-outside-allowed-hosts"
        for m in EMAIL.finditer(line):
            if not host_allowed(m.group(1)):
                yield number, "email-outside-allowed-hosts"


def scan(root: Path) -> list[tuple[str, int, str]]:
    findings: list[tuple[str, int, str]] = []
    for path in files(root):
        rel = path.relative_to(root).as_posix()
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            findings.append((rel, 0, "unreadable-or-binary-file"))
            continue
        for number, rule in scan_text(text, test_material_keys(root, rel)):
            findings.append((rel, number, rule))
    return findings


def main(argv: list[str]) -> int:
    root = Path(argv[1] if len(argv) > 1 else ".").resolve()
    findings = scan(root)
    for rel, number, rule in findings:
        print(f"{rel}:{number}: {rule}")
    print(f"scan: {len(findings)} finding(s) in {sum(1 for _ in files(root))} file(s)", file=sys.stderr)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
