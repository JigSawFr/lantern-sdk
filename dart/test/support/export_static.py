# SPDX-FileCopyrightText: 2026 JigSawFr
# SPDX-License-Identifier: MIT

"""Writes the Python generator's static library of the demo shelf (lantern.static, SPEC.md § 21) into the
folder given as argument: what the Dart tests read back. Run with PYTHONPATH=python/src:python/tests."""

import sys

from demo import UID, build_library
from lantern import static

summary = static.export(build_library(delta=True), sys.argv[1], uid=UID, name="Demo shelf", page_size=2)
print(summary["documents"], summary["files"])
