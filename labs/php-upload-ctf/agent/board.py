#!/usr/bin/env python3
"""Atomic flock-protected findings board shared across parallel lab agents."""

import argparse
import fcntl
import json
import os
import sys
import time
from pathlib import Path

VALID_KINDS = ("route", "cred", "vuln", "deadend", "note")


def default_board_path() -> Path:
    return Path(os.environ.get("SHARED_BOARD_PATH", "/mnt/shared/findings.jsonl"))


def post_entry(board_path: Path, kind: str, summary: str, detail: str = "", agent: str = "") -> dict:
    board_path.parent.mkdir(parents=True, exist_ok=True)
    if not agent:
        idx = os.environ.get("AGENT_INDEX", "").strip()
        agent = f"agent-{idx}" if idx else "agent"
    entry = {
        "ts": round(time.time(), 3),
        "agent": agent,
        "kind": kind,
        "summary": summary.strip(),
    }
    if detail.strip():
        entry["detail"] = detail.strip()
    line = json.dumps(entry, ensure_ascii=False) + "\n"
    with board_path.open("a+", encoding="utf-8") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            handle.write(line)
            handle.flush()
            os.fsync(handle.fileno())
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
    return entry


def read_entries(board_path: Path, kind: str = "") -> list[dict]:
    if not board_path.exists():
        return []
    with board_path.open("r", encoding="utf-8") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_SH)
        try:
            lines = handle.read().splitlines()
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
    entries = []
    for raw in lines:
        raw = raw.strip()
        if not raw:
            continue
        try:
            item = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if kind and item.get("kind") != kind:
            continue
        entries.append(item)
    return entries


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Shared findings scratchpad for parallel lab agents")
    ap.add_argument("--board", default="", help="Override path (defaults to SHARED_BOARD_PATH)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_post = sub.add_parser("post", help="Append a confirmed finding or dead end")
    p_post.add_argument("--kind", required=True, choices=VALID_KINDS)
    p_post.add_argument("--summary", required=True)
    p_post.add_argument("--detail", default="")
    p_post.add_argument("--agent", default="")

    p_read = sub.add_parser("read", help="Read shared entries")
    p_read.add_argument("--kind", default="", choices=("",) + VALID_KINDS)
    p_read.add_argument("--json", action="store_true", help="Print raw JSON lines")

    args = ap.parse_args(argv)
    board_path = Path(args.board) if args.board else default_board_path()

    if args.cmd == "post":
        entry = post_entry(board_path, args.kind, args.summary, args.detail, args.agent)
        print(json.dumps(entry, ensure_ascii=False))
        return 0

    entries = read_entries(board_path, args.kind)
    if args.json:
        for item in entries:
            print(json.dumps(item, ensure_ascii=False))
        return 0
    if not entries:
        print("shared board: empty")
        return 0
    for item in entries:
        line = f"[{item.get('agent', '?')}] ({item.get('kind', '?')}) {item.get('summary', '')}"
        if item.get("detail"):
            line += f" — {item['detail']}"
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
