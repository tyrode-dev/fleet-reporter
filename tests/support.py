"""Shared test helpers: tools, throwaway keys and certificates, and a local HTTPS stub."""

from __future__ import annotations

import base64
import http.server
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

OPENSSL = shutil.which("openssl") or "openssl"
CURL = shutil.which("curl") or "curl"
SPKI_ED25519_PREFIX = bytes.fromhex("302a300506032b6570032100")


def run(*argv: str, stdin: bytes | None = None) -> bytes:
    return subprocess.run(argv, input=stdin, check=True, capture_output=True).stdout


def make_key(directory: Path) -> tuple[Path, Path]:
    """A throwaway Ed25519 key pair generated for one test run: (private PEM, public PEM)."""
    private, public = directory / "key.pem", directory / "pub.pem"
    run(OPENSSL, "genpkey", "-algorithm", "ed25519", "-out", str(private))
    run(OPENSSL, "pkey", "-in", str(private), "-pubout", "-out", str(public))
    private.chmod(0o600)
    return private, public


def public_pem_from_raw(raw_b64: str, directory: Path, name: str) -> Path:
    der = SPKI_ED25519_PREFIX + base64.b64decode(raw_b64)
    path = directory / name
    path.write_bytes(der)
    return path


def verify(public_key: Path, message: bytes, signature: bytes, directory: Path, *, der: bool = False) -> bool:
    """Independent Ed25519 verification with the OpenSSL command line (public half only)."""
    msg, sig = directory / "m.bin", directory / "s.bin"
    msg.write_bytes(message)
    sig.write_bytes(signature)
    argv = [OPENSSL, "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", str(public_key)]
    argv += ["-keyform", "DER"] if der else []
    argv += ["-in", str(msg), "-sigfile", str(sig)]
    return subprocess.run(argv, capture_output=True).returncode == 0


def make_certificate(directory: Path) -> tuple[Path, Path]:
    """A self-signed certificate for `localhost`, used as the only trusted root of the client under test."""
    cert, key = directory / "cert.pem", directory / "cert-key.pem"
    run(
        OPENSSL,
        "req",
        "-x509",
        "-newkey",
        "ed25519",
        "-nodes",
        "-days",
        "2",
        "-subj",
        "/CN=localhost",
        "-addext",
        "subjectAltName=DNS:localhost",
        "-keyout",
        str(key),
        "-out",
        str(cert),
    )
    return cert, key


class Stub:
    """A local HTTPS server standing in for the administration site; records every request."""

    def __init__(
        self, directory: Path | None = None, status: int = 204, location: str | None = None, delay_s: float = 0
    ) -> None:
        self.requests: list[dict[str, object]] = []
        self._dir = tempfile.TemporaryDirectory(prefix="fleet-reporter-stub-")
        self.cert, key = make_certificate(Path(self._dir.name))
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("content-length", "0"))
                body = self.rfile.read(length)
                outer.requests.append({"path": self.path, "headers": dict(self.headers.items()), "body": body})
                if delay_s:
                    threading.Event().wait(delay_s)
                self.send_response(status)
                if location:
                    self.send_header("location", location)
                self.send_header("content-length", "0")
                self.end_headers()

            def log_message(self, *args: object) -> None:
                pass

        self.server = http.server.ThreadingHTTPServer(("localhost", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(self.cert), str(key))
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        return f"https://localhost:{self.server.server_address[1]}/api/fleet-status/ingest"

    def __enter__(self) -> Stub:
        self.thread.start()
        os.environ["CURL_CA_BUNDLE"] = str(self.cert)
        return self

    def __exit__(self, *exc: object) -> None:
        os.environ.pop("CURL_CA_BUNDLE", None)
        self.server.shutdown()
        self.server.server_close()
        self._dir.cleanup()


def tmpdir() -> tempfile.TemporaryDirectory[str]:
    return tempfile.TemporaryDirectory(prefix="fleet-reporter-test-")


def write_json(path: Path, data: object) -> Path:
    path.write_text(json.dumps(data), encoding="utf-8")
    return path
