"""Run a command with the kernel's write-xor-execute rule switched on, as `MemoryDenyWriteExecute=yes` does.

Usage: mdwe_launch.py COMMAND [ARGUMENT...]. The rule is inherited by every child. Exit status 77: the kernel
does not offer it.
"""

import ctypes
import os
import sys

PR_SET_MDWE = 65
PR_MDWE_REFUSE_EXEC_GAIN = 1

libc = ctypes.CDLL(None, use_errno=True)
if libc.prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN, 0, 0, 0) != 0:
    sys.exit(77)
os.execv(sys.argv[1], sys.argv[1:])  # noqa: S606
