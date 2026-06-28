#!/usr/bin/env python3
"""Customer-facing wrapper for packaging a scored review return."""

from __future__ import annotations

import runpy
from pathlib import Path


SCRIPT = Path(__file__).with_name("package-founder-review-return.py")


if __name__ == "__main__":
    runpy.run_path(SCRIPT.as_posix(), run_name="__main__")
