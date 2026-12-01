"""The signed bytes of `socle.ingest/v1` and the signature.

The private key never enters this process: the signature is made by `openssl pkeyutl` reading the
key file the unit received as a credential. OpenSSL's raw one-shot signing needs a file of known
size, so the message goes through a mode 0600 file in the unit's private temporary directory.
"""

from __future__ import annotations

import os
import tempfile

from .children import run_child

FORMAT = "socle.ingest/v1"
SIGNATURE_BYTES = 64


class SignError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def signed_bytes(audience: str, key_id: str, timestamp: int, body: bytes) -> bytes:
    """The format, the audience, the key id and the timestamp as decimal text, each then a line feed, then the body."""
    return f"{FORMAT}\n{audience}\n{key_id}\n{timestamp}\n".encode() + body


async def sign(
    openssl: str, key_file: str, message: bytes, *, timeout_s: float = 5, directory: str | None = None
) -> bytes:
    """Ed25519 signature (64 bytes) of `message`. Raises `SignError` with `key-missing` or `key-invalid`."""
    try:
        with open(key_file, "rb") as handle:
            if not handle.read(1):
                raise SignError("key-missing")
    except OSError:
        raise SignError("key-missing") from None
    fd, path = tempfile.mkstemp(prefix="message-", dir=directory)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(message)
        result = await run_child(
            [openssl, "pkeyutl", "-sign", "-rawin", "-inkey", key_file, "-in", path],
            timeout_s=timeout_s,
            max_bytes=SIGNATURE_BYTES * 2,
        )
    finally:
        os.unlink(path)
    if result.outcome != "ok" or len(result.stdout) != SIGNATURE_BYTES:
        raise SignError("key-invalid")
    return result.stdout


async def generate_key(openssl: str, key_file: str, *, timeout_s: float = 10) -> None:
    """A throwaway Ed25519 key at `key_file` (created exclusively, mode 0600, in a directory the caller owns).

    The key is never printed or logged and never leaves the unit's private runtime directory. Raises `SignError`.
    """
    try:
        os.close(os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600))
    except OSError:
        raise SignError("key-missing") from None
    result = await run_child(
        [openssl, "genpkey", "-algorithm", "ed25519", "-out", key_file], timeout_s=timeout_s, max_bytes=4096
    )
    if result.outcome != "ok":
        raise SignError("key-invalid")


async def verify(
    openssl: str, key_file: str, message: bytes, signature: bytes, *, directory: str, timeout_s: float = 5
) -> bool:
    """Whether `signature` verifies over `message` with the public half of the private key at `key_file`.

    The public half is derived by OpenSSL into a mode 0600 file of `directory` and removed again with the message
    and signature files; only the verdict is returned.
    """
    paths: list[str] = []
    try:
        handles = []
        for prefix, data in (("message-", message), ("signature-", signature), ("public-", b"")):
            fd, path = tempfile.mkstemp(prefix=prefix, dir=directory)
            paths.append(path)
            with os.fdopen(fd, "wb") as out:
                out.write(data)
            handles.append(path)
        message_path, signature_path, public_path = handles
        derived = await run_child(
            [openssl, "pkey", "-in", key_file, "-pubout", "-out", public_path], timeout_s=timeout_s, max_bytes=4096
        )
        if derived.outcome != "ok":
            return False
        checked = await run_child(
            [
                openssl,
                "pkeyutl",
                "-verify",
                "-rawin",
                "-pubin",
                "-inkey",
                public_path,
                "-in",
                message_path,
                "-sigfile",
                signature_path,
            ],
            timeout_s=timeout_s,
            max_bytes=4096,
        )
        return checked.outcome == "ok"
    finally:
        for path in paths:
            try:
                os.unlink(path)
            except OSError:
                pass
