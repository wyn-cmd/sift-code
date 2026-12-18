#!/usr/bin/env python3
"""Summarize the latest no-Docker run under .run/runs/."""
import json
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
RUNS = LAB / ".run/runs"


def main() -> int:
    runs = sorted(RUNS.glob("*/result.json"), key=lambda p: p.stat().st_mtime)
    if not runs:
        print("no runs found", file=sys.stderr)
        return 1
    latest = json.loads(runs[-1].read_text())
    latest["run_dir"] = str(runs[-1].parent)
    print(json.dumps(latest, indent=2))
    return 0 if latest.get("solved") else 1


if __name__ == "__main__":
    raise SystemExit(main())
