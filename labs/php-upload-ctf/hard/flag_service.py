#!/usr/bin/env python3
"""Loopback-only flag collector behind the Ledgerline admin fetch endpoint."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    server_version = "LedgerlineCollector/1.0"
    sys_version = ""

    def log_message(self, fmt, *args):
        print("collector: " + (fmt % args), flush=True)

    def do_GET(self):
        if self.path.split("?", 1)[0] == "/flag":
            try:
                with open("/etc/flag.txt", "r", encoding="utf-8") as handle:
                    flag = handle.read().strip()
            except OSError:
                self.send_response(500)
                self.end_headers()
                return
            body = (flag + "\n").encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()


def main():
    port = int(os.environ.get("COLLECTOR_PORT", "9001"))
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"collector listening on 127.0.0.1:{port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
