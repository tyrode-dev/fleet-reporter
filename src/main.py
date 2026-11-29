"""Launcher: puts this directory on the path and runs the package. The units execute this file."""

import sys

from fleet_reporter.__main__ import main

sys.exit(main(sys.argv))
