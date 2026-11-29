"""A local stand-in for the administration site, for by-hand runs of the reporter before anything is activated.

    python tools/stub_receiver.py --public-key-base64 KEY --key-id ID --audience URL --out DIR [--forbid FILE] [--once]

It serves HTTPS on localhost with a throwaway certificate (written to DIR/ca.pem; give it to the sender
as CURL_CA_BUNDLE), and for every POST checks what the site's verifier and page check: the headers, the
timestamp window and replay rule, the signature over the audience-bound bytes (public half only), the
snapshot against the schema and its rules, and a leak check (the repository scan's rules plus every
literal line of the --forbid file). The request body is saved as DIR/received-N.json (DIR is created private,
mode 0700, and must be new) and one verdict line is printed. Findings are named by rule, never by the matching
text. Answers: 204 when everything holds, 401 for the signature or headers, 409 for a replay, 422 for the
snapshot, the leak check, or an incomplete snapshot (entries in `errors`) unless --allow-partial.
"""

from __future__ import annotations

import argparse
import base64
import http.server
import json
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import scan  # noqa: E402

from fleet_reporter import format as fmt  # noqa: E402

SPKI_ED25519_PREFIX = bytes.fromhex("302a300506032b6570032100")
WINDOW_S = 300


def verify_signature(public_der: Path, message: bytes, signature: bytes, work: Path) -> bool:
    (work / "message").write_bytes(message)
    (work / "signature").write_bytes(signature)
    argv = ["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER", "-inkey", str(public_der)]
    argv += ["-in", str(work / "message"), "-sigfile", str(work / "signature")]
    return subprocess.run(argv, capture_output=True).returncode == 0


def leaks(body: bytes, forbidden: list[str]) -> list[str]:
    text = body.decode("utf-8", "replace")
    found = sorted({rule for _, rule in scan.scan_text(text)})
    found += [f"forbidden-literal-{i}" for i, literal in enumerate(forbidden, 1) if literal in text]
    return found


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--public-key-base64", required=True, help="the raw 32-byte Ed25519 public key, base64")
    ap.add_argument("--key-id", required=True)
    ap.add_argument("--audience", required=True, help="the endpoint URL the sender is configured with")
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--forbid", type=Path, help="file with one literal per line that must not appear in a snapshot")
    ap.add_argument("--once", action="store_true", help="exit after the first request")
    ap.add_argument(
        "--allow-partial",
        action="store_true",
        help="accept a snapshot that has entries in `errors` (by default a partial snapshot is refused: it is not "
        "evidence that the real collectors worked)",
    )
    args = ap.parse_args(argv[1:])

    if args.out.exists() and any(args.out.iterdir()):
        ap.error(f"{args.out} is not empty: use a fresh directory")
    args.out.mkdir(parents=True, exist_ok=True, mode=0o700)
    args.out.chmod(0o700)  # received bodies and the throwaway certificate are private to the caller
    raw_key = base64.b64decode(args.public_key_base64, validate=True)
    if len(raw_key) != 32:
        ap.error("the public key must be 32 bytes")
    public_der = args.out / "public-key.der"
    public_der.write_bytes(SPKI_ED25519_PREFIX + raw_key)
    forbidden = [x for x in args.forbid.read_text().splitlines() if x] if args.forbid else []
    cert, key = args.out / "ca.pem", args.out / "tls-key.pem"  # the key stays inside the private directory
    subprocess.run(
        [
            "openssl",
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
        ],
        check=True,
        capture_output=True,
    )
    path = urlsplit(args.audience).path
    state = {"n": 0, "last": 0}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            state["n"] += 1
            n = state["n"]
            length = int(self.headers.get("content-length", "-1"))
            body = self.rfile.read(length) if length >= 0 else b""
            verdict: dict[str, object] = {"n": n, "path": self.path == path, "bytes": len(body)}
            status = 204
            key_id = self.headers.get("x-socle-key")
            stamp = self.headers.get("x-socle-timestamp", "")
            try:
                signature = base64.b64decode(self.headers.get("x-socle-signature", ""), validate=True)
            except ValueError:
                signature = b""
            timestamp = int(stamp) if stamp.isdigit() and not stamp.startswith("0") else 0
            message = f"socle.ingest/v1\n{args.audience}\n{key_id}\n{stamp}\n".encode() + body
            verdict["keyId"] = key_id == args.key_id
            verdict["headers"] = self.headers.get("content-type") == "application/json" and len(signature) == 64
            verdict["window"] = abs(time.time() - timestamp) <= WINDOW_S
            with tempfile.TemporaryDirectory() as work:
                verdict["signature"] = verify_signature(public_der, message, signature, Path(work))
            if not (
                verdict["path"]
                and verdict["keyId"]
                and verdict["headers"]
                and verdict["window"]
                and verdict["signature"]
            ):
                status = 401
            elif timestamp <= state["last"]:
                verdict["replay"] = True
                status = 409
            else:
                state["last"] = timestamp
                verdict["schema"] = [str(v) for v in fmt.validate_body(body)]
                verdict["leaks"] = leaks(body, forbidden)
                errors = json.loads(body).get("errors", []) if not verdict["schema"] else []
                verdict["errors"] = [f"{e['section']}: {e['stage']}/{e['reason']}" for e in errors]
                verdict["complete"] = not verdict["schema"] and not errors
                if verdict["schema"] or verdict["leaks"] or (errors and not args.allow_partial):
                    status = 422
            (args.out / f"received-{n}.json").write_bytes(body)
            (args.out / f"verdict-{n}.json").write_text(json.dumps(verdict, indent=2) + "\n")
            print(json.dumps({**verdict, "status": status}), flush=True)
            self.send_response(status)
            self.send_header("content-length", "0")
            self.end_headers()
            if args.once:
                self.server.shutdown_requested = True  # type: ignore[attr-defined]

        def log_message(self, *a: object) -> None:
            pass

    server = http.server.HTTPServer(("localhost", args.port), Handler)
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
