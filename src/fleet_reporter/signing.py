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


async def sign(openssl: str, key_file: str, message: bytes, *, timeout_s: float = 5) -> bytes:
    """Ed25519 signature (64 bytes) of `message`. Raises `SignError` with `key-missing` or `key-invalid`."""
    try:
        with open(key_file, "rb") as handle:
            if not handle.read(1):
                raise SignError("key-missing")
    except OSError:
        raise SignError("key-missing") from None
    fd, path = tempfile.mkstemp(prefix="message-")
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
