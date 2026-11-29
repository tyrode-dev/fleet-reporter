"""Reading a fragment: untrusted input.

A fragment is a regular file in a directory only systemd writes to, but the sender does not rely on
that: it opens the file relative to the directory without following links and without blocking,
refuses anything that is not a regular file, reads at most the size limit, and takes the section
from the file name it asked for, never from the content.
"""

from __future__ import annotations

import errno
import os
import stat
from dataclasses import dataclass

MAX_FRAGMENT_BYTES = 16 * 1024
STALE_AFTER_S = 150


class FragmentError(Exception):
    """The fragment was not usable: `stage` and `reason` come from the closed lists."""

    def __init__(self, stage: str, reason: str) -> None:
        super().__init__(f"{stage}/{reason}")
        self.stage = stage
        self.reason = reason


@dataclass(frozen=True)
class Fragment:
    raw: bytes
    mtime: float


def read_fragment(directory_fd: int, name: str) -> Fragment:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        fd = os.open(name, flags, dir_fd=directory_fd)
    except FileNotFoundError:
        raise FragmentError("collect", "no-output") from None
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENXIO, errno.EISDIR, errno.ENODEV):
            raise FragmentError("handoff", "not-regular-file") from None
        raise FragmentError("collect", "no-output") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise FragmentError("handoff", "not-regular-file")
        if info.st_size == 0:
            raise FragmentError("collect", "no-output")
        if info.st_size > MAX_FRAGMENT_BYTES:
            raise FragmentError("handoff", "oversize")
        # Read to the end, one byte beyond the limit at most: a file that grows while it is read is oversized.
        chunks: list[bytes] = []
        total = 0
        while total <= MAX_FRAGMENT_BYTES:
            chunk = os.read(fd, MAX_FRAGMENT_BYTES + 1 - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        raw = b"".join(chunks)
        if len(raw) > MAX_FRAGMENT_BYTES:
            raise FragmentError("handoff", "oversize")
        if not raw:
            raise FragmentError("collect", "no-output")
        after = os.fstat(fd)
        # A fragment rewritten while it was read is neither the old nor the new content.
        # The change time catches a same-size rewrite that put the modification time back.
        before_state = (info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        if (after.st_size, after.st_mtime_ns, after.st_ctime_ns) != before_state or len(raw) != info.st_size:
            raise FragmentError("handoff", "invalid")
        return Fragment(raw, after.st_mtime)
    except OSError:
        raise FragmentError("collect", "no-output") from None
    finally:
        os.close(fd)
