"""A local stand-in for the administration site, for by-hand runs of the reporter before anything is activated.

    python -B tools/stub_receiver.py --public-key-base64 KEY --key-id=ID --audience URL --expect-host HOST \
        --out DIR [--port N] [--forbid FILE] [--once] [--allow-partial]

It serves HTTPS on the numeric loopback address with a throwaway certificate (written to DIR/ca.pem; give it to
the sender as CURL_CA_BUNDLE), and for every POST checks what the site's verifier and page check: the headers, the
timestamp window and replay rule, the signature over the audience-bound bytes (public half only), the snapshot
against the schema and its rules, that its host is the expected one, and a leak check (the repository scan's rules
plus every literal line of the --forbid file).

Everything is bounded before it is read: a request needs a well-formed Content-Length of at most 64 KiB (answered
411, 400 or 413 before a byte of the body is read), the connection and the whole request have deadlines, the
bodies kept are limited by a total budget and by a request count, and the body of a request that did not
authenticate is never kept. DIR is created private (mode 0700) and exclusively: an existing one is refused
before anything changes. One verdict line per request is printed, with fixed codes and counts only, never a value
a request chose. Answers: 204 when everything holds, 401 for the signature or headers, 409 for a replay, 411/400/413
for the length, 429 when the budget is spent, 422 for the snapshot, the host, the leak check, or an incomplete
snapshot (entries in `errors`, user units that could not be read) unless --allow-partial.
"""

from __future__ import annotations

import argparse
import base64
import http.server
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

sys.dont_write_bytecode = True  # importing the tools (and the package they use) creates nothing on disk
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import scan  # noqa: E402

from fleet_reporter import format as fmt  # noqa: E402

SPKI_ED25519_PREFIX = bytes.fromhex("302a300506032b6570032100")
WINDOW_S = 300
MAX_BODY = fmt.MAX_BODY_BYTES
CONNECTION_TIMEOUT_S = 5.0
REQUEST_DEADLINE_S = 10.0
STORAGE_BUDGET = 1024 * 1024
MAX_REQUESTS = 20
LOOPBACK = socket.inet_ntoa(b"\x7f\x00\x00\x01")  # the numeric loopback address, not a name that can resolve elsewhere
KEY_ID_RE = re.compile(r"[a-z0-9-]{1,32}")
HOST_RE = re.compile(r"[a-z0-9-]{1,32}")
PATH_RE = re.compile(r"/[A-Za-z0-9/_.-]{0,200}")
OPENSSL_TIMEOUT_S = 20


class ArgumentError(Exception):
    """A refused argument: the message is a fixed phrase, never an input value."""


def parse_arguments(argv: list[str]) -> argparse.Namespace:
    """Parse and validate every argument before anything on disk is touched. Raises `ArgumentError`."""

    class Parser(argparse.ArgumentParser):
        def error(self, message: str) -> None:  # noqa: ARG002 - argparse would echo the offending value
            raise ArgumentError("unusable arguments")

    ap = Parser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--public-key-base64", required=True, help="the raw 32-byte Ed25519 public key, base64")
    ap.add_argument("--key-id", required=True)
    ap.add_argument("--audience", required=True, help="the endpoint URL the sender is configured with")
    ap.add_argument("--expect-host", required=True, help="the host the snapshot must carry")
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--forbid", type=Path, help="file with one literal per line that must not appear in a snapshot")
    ap.add_argument("--once", action="store_true", help="exit after the first request")
    ap.add_argument("--allow-partial", action="store_true")
    args = ap.parse_args(argv[1:])
    try:
        raw_key = base64.b64decode(args.public_key_base64, validate=True)
    except ValueError:
        raise ArgumentError("the public key is not base64") from None
    if len(raw_key) != 32:
        raise ArgumentError("the public key is not 32 bytes")
    if not KEY_ID_RE.fullmatch(args.key_id):
        raise ArgumentError("the key id does not match [a-z0-9-]{1,32}")
    if not HOST_RE.fullmatch(args.expect_host):
        raise ArgumentError("the expected host does not match [a-z0-9-]{1,32}")
    try:
        parts = urlsplit(args.audience)
        audience_port = parts.port
    except ValueError:
        raise ArgumentError("the audience is not a valid URL") from None
    if (
        parts.scheme != "https"
        or parts.hostname != "localhost"
        or parts.username is not None
        or parts.password is not None
        or parts.query
        or parts.fragment
        or "@" in parts.netloc
        or audience_port is None
        or not 1 <= audience_port <= 65535
        or not PATH_RE.fullmatch(parts.path)
    ):
        raise ArgumentError(
            "the audience must be https://localhost:<port>/<path> with no user information, query or fragment"
        )
    if not 0 <= args.port <= 65535 or (args.port and args.port != audience_port):
        raise ArgumentError("the port is out of range or differs from the audience's")
    if args.forbid is not None and not args.forbid.is_file():
        raise ArgumentError("the forbid file is not a readable file")
    if shutil.which("openssl") is None:
        raise ArgumentError("openssl is not available")
    if not args.out.parent.is_dir():
        raise ArgumentError("the parent of the output directory does not exist")
    if os.path.lexists(args.out):
        raise ArgumentError("the output directory exists: it must be new")
    args.public_der = SPKI_ED25519_PREFIX + raw_key
    args.audience_port = audience_port
    return args


def create_output_directory(path: Path) -> None:
    """The one place the directory is made: exclusive, private from its creation. An existing path is an error."""
    os.mkdir(path, 0o700)


def verify_signature(public_der: Path, message: bytes, signature: bytes, work: Path) -> bool:
    (work / "message").write_bytes(message)
    (work / "signature").write_bytes(signature)
    argv = ["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER", "-inkey", str(public_der)]
    argv += ["-in", str(work / "message"), "-sigfile", str(work / "signature")]
    try:
        return subprocess.run(argv, capture_output=True, timeout=OPENSSL_TIMEOUT_S).returncode == 0
    except subprocess.TimeoutExpired:
        return False


def leaks(body: bytes, forbidden: list[str]) -> list[str]:
    text = body.decode("utf-8", "replace")
    found = sorted({rule for _, rule in scan.scan_text(text)})
    found += [f"forbidden-literal-{i}" for i, literal in enumerate(forbidden, 1) if literal in text]
    return found


def codes_of(violations: list[fmt.Violation]) -> list[str]:
    """Rule codes only: a violation's path can carry a key an input chose."""
    return sorted({v.code for v in violations})


def snapshot_verdict(
    body: bytes, forbidden: list[str], allow_partial: bool, expect_host: str | None = None
) -> tuple[dict[str, object], bool]:
    """What the receiver's page and the leak check say about one body: fixed codes and counts, never values."""
    problems = fmt.validate_body(body)
    verdict: dict[str, object] = {"schema": codes_of(problems), "leaks": leaks(body, forbidden)}
    errors: list[dict[str, str]] = []
    unread = 0
    host_ok = True
    if not problems:
        doc = json.loads(body)
        errors = doc["errors"]
        unread = sum(1 for u in doc["services"]["units"] if u["scope"] == "user" and u["load"] == "unknown")
        host_ok = expect_host is None or doc["host"] == expect_host
    verdict["errorEntries"] = len(errors)
    verdict["userUnitsUnread"] = unread  # a failed user-manager read is not a complete collection
    verdict["hostBound"] = host_ok
    verdict["complete"] = not problems and not errors and not unread and host_ok
    refuse = bool(problems or verdict["leaks"] or unread or not host_ok or (errors and not allow_partial))
    return verdict, refuse


def keep_body(stored: int, body: bytes, budget: int = STORAGE_BUDGET) -> bool:
    """Whether another body fits in the total storage budget."""
    return stored + len(body) <= budget


def read_body(rfile, length: int, deadline: float) -> bytes | None:
    """Read exactly `length` bytes before `deadline`; None when the client is too slow or stops early."""
    chunks: list[bytes] = []
    remaining = length
    while remaining:
        if time.monotonic() > deadline:
            return None
        try:
            chunk = rfile.read(min(remaining, 8192))
        except (TimeoutError, OSError):
            return None
        if not chunk:
            return None
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def content_length(header: str | None) -> int | str:
    """The declared length, or the fixed status word for a missing, malformed or oversized one."""
    if header is None:
        return "length-required"
    if not re.fullmatch(r"[0-9]{1,9}", header):
        return "length-malformed"
    value = int(header)
    return "length-too-large" if value > MAX_BODY else value


def main(argv: list[str]) -> int:
    try:
        args = parse_arguments(argv)
        forbidden = [x for x in args.forbid.read_text().splitlines() if x] if args.forbid else []
        create_output_directory(args.out)
    except (ArgumentError, OSError) as exc:
        message = str(exc) if isinstance(exc, ArgumentError) else "the output directory could not be created"
        print(f"refused: {message}", file=sys.stderr)
        return 2
    public_der = args.out / "public-key.der"
    public_der.write_bytes(args.public_der)
    cert, key = args.out / "ca.pem", args.out / "tls-key.pem"  # the key stays inside the private directory
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ed25519", "-nodes", "-days", "2", "-subj", "/CN=localhost",
            "-addext", "subjectAltName=DNS:localhost", "-keyout", str(key), "-out", str(cert),
        ],
        check=True,
        capture_output=True,
        timeout=OPENSSL_TIMEOUT_S,
    )  # fmt: skip
    path = urlsplit(args.audience).path
    state = {"n": 0, "last": 0, "stored": 0}

    class Handler(http.server.BaseHTTPRequestHandler):
        timeout = CONNECTION_TIMEOUT_S

        def answer(self, status: int, verdict: dict[str, object]) -> None:
            print(json.dumps({**verdict, "status": status}), flush=True)
            try:
                self.send_response(status)
                self.send_header("content-length", "0")
                self.send_header("connection", "close")
                self.end_headers()
            except OSError:
                pass

        def do_POST(self) -> None:  # noqa: N802
            started = time.monotonic()
            state["n"] += 1
            n = state["n"]
            verdict: dict[str, object] = {"n": n, "path": self.path == path}
            if n > MAX_REQUESTS:
                return self.answer(429, {**verdict, "budget": "requests"})
            declared = content_length(self.headers.get("content-length"))
            if isinstance(declared, str):  # decided before a byte of the body is read
                verdict["length"] = declared
                return self.answer({"length-required": 411, "length-malformed": 400}.get(declared, 413), verdict)
            body = read_body(self.rfile, declared, started + REQUEST_DEADLINE_S)
            if body is None:
                return self.answer(408, {**verdict, "length": "body-incomplete"})
            verdict["bytes"] = len(body)
            status = 204
            key_id = self.headers.get("x-socle-key")
            stamp = self.headers.get("x-socle-timestamp", "")
            try:
                signature = base64.b64decode(self.headers.get("x-socle-signature", ""), validate=True)
            except ValueError:
                signature = b""
            timestamp = int(stamp) if stamp.isdigit() and not stamp.startswith("0") and len(stamp) < 12 else 0
            message = f"socle.ingest/v1\n{args.audience}\n{key_id}\n{stamp}\n".encode() + body
            verdict["keyId"] = key_id == args.key_id
            verdict["headers"] = self.headers.get("content-type") == "application/json" and len(signature) == 64
            verdict["window"] = abs(time.time() - timestamp) <= WINDOW_S
            with tempfile.TemporaryDirectory() as work:
                verdict["signature"] = verify_signature(public_der, message, signature, Path(work))
            authenticated = bool(
                verdict["path"]
                and verdict["keyId"]
                and verdict["headers"]
                and verdict["window"]
                and verdict["signature"]
            )
            if not authenticated:
                status = 401  # the body of a request that did not authenticate is not kept
            elif timestamp <= state["last"]:
                verdict["replay"] = True
                status = 409
            else:
                state["last"] = timestamp
                content, refuse = snapshot_verdict(body, forbidden, args.allow_partial, args.expect_host)
                verdict.update(content)
                status = 422 if refuse else 204
                if keep_body(state["stored"], body):
                    state["stored"] += len(body)
                    (args.out / f"received-{n}.json").write_bytes(body)
                else:
                    verdict["budget"] = "storage"
            (args.out / f"verdict-{n}.json").write_text(json.dumps(verdict, indent=2) + "\n")
            self.answer(status, verdict)
            if args.once:
                self.server.shutdown_requested = True  # type: ignore[attr-defined]

        def log_message(self, *a: object) -> None:
            pass

    socket.setdefaulttimeout(CONNECTION_TIMEOUT_S)  # also bounds a silent client during the TLS handshake
    server = http.server.HTTPServer((LOOPBACK, args.audience_port if not args.port else args.port), Handler)
    server.shutdown_requested = False  # type: ignore[attr-defined]
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    port = server.server_address[1]
    print(json.dumps({"listening": f"https://localhost:{port}{path}", "ca": str(cert)}), flush=True)
    while not server.shutdown_requested:  # type: ignore[attr-defined]
        server.handle_request()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
