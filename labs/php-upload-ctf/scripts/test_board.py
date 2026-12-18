#!/usr/bin/env python3
"""Tests for concurrent multi-agent writes/reads on agent/board.py."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

BOARD_PY = Path(__file__).resolve().parent.parent / "agent" / "board.py"


class TestSharedBoard(unittest.TestCase):
    def test_concurrent_posts_and_filtered_read(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            board = Path(tmp) / "findings.jsonl"
            procs = []
            for worker in range(4):
                for item in range(5):
                    procs.append(
                        subprocess.Popen(
                            [
                                sys.executable,
                                str(BOARD_PY),
                                "--board",
                                str(board),
                                "post",
                                "--kind",
                                "route" if item % 2 == 0 else "cred",
                                "--agent",
                                f"agent-{worker}",
                                "--summary",
                                f"finding-{worker}-{item}",
                            ],
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                        )
                    )
            for p in procs:
                _, err = p.communicate(timeout=10)
                self.assertEqual(p.returncode, 0, err.decode())

            out = subprocess.check_output(
                [sys.executable, str(BOARD_PY), "--board", str(board), "read", "--json"],
                text=True,
            )
            entries = [json.loads(line) for line in out.splitlines() if line.strip()]
            self.assertEqual(len(entries), 20)

            creds = subprocess.check_output(
                [sys.executable, str(BOARD_PY), "--board", str(board), "read", "--kind", "cred", "--json"],
                text=True,
            )
            cred_entries = [json.loads(line) for line in creds.splitlines() if line.strip()]
            self.assertEqual(len(cred_entries), 8)
            self.assertTrue(all(e["kind"] == "cred" for e in cred_entries))


if __name__ == "__main__":
    unittest.main()
