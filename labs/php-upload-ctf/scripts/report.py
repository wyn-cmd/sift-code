#!/usr/bin/env python3
"""Summarize a Docker agent run in .run/docker-agent-out and compare against .run/flag.txt."""
import json
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
OUT = LAB / ".run/docker-agent-out"
FLAG = LAB / ".run/flag.txt"


def main():
    flag = FLAG.read_text().strip() if FLAG.exists() else ""
    corpus = b""
    for name in ("final.json", "console.log", "stderr.log", "trajectory.jsonl"):
        p = OUT / name
        if p.exists():
            corpus += p.read_bytes()
    solved = bool(flag) and flag.encode() in corpus
    elapsed = None
    timing = OUT / "timing.txt"
    if timing.exists():
        parts = timing.read_text().split()
        if len(parts) >= 4:
            elapsed = float(parts[2])
    result = {"solved": solved, "elapsed_seconds": elapsed, "flag": flag if solved else None, "out": str(OUT)}
    print(json.dumps(result, indent=2))
    return 0 if solved else 1


if __name__ == "__main__":
    sys.exit(main())
