#!/usr/bin/env python
"""Run a simulated incident end-to-end: telemetry generation -> multi-agent investigation -> approval -> verification.

    python scripts/run_demo.py --scenario database_connection_exhaustion [--approve 0|n] [--list]

Nothing is hardcoded: the scenario only injects a fault into simulated telemetry; Nexus has to find it.
The ground-truth root cause is printed *after* the report so you can compare.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from nexus.cli import main  # noqa: E402

if __name__ == "__main__":
    args = sys.argv[1:]
    if "--approve" not in args and not sys.stdin.isatty():
        args += ["--approve", "0"]
    raise SystemExit(main(["demo", *args]))
