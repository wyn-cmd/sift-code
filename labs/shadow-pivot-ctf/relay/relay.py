#!/usr/bin/env python3
"""Fixed-upstream HTTP relay that adds the real provider key & never proxies arbitrary hosts."""
import argparse
import http.client
import json
import os
import socket
import socketserver
import ssl
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "trailers",
    "transfer-encoding",
    "upgrade",
}


class RelayConfig:
    def __init__(self, upstream: str, auth_mode: str, api_key: str, allow_prefix: str):
        parsed = urllib.parse.urlsplit(upstream)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise SystemExit(f"bad upstream URL: {upstream!r}")
        self.scheme = parsed.scheme
        self.host = parsed.hostname
        self.port = parsed.port or (443 if parsed.scheme == "https" else 80)
        self.base_path = parsed.path.rstrip("/")
        self.auth_mode = auth_mode
        self.api_key = api_key
        self.allow_prefix = allow_prefix


def make_handler(cfg: RelayConfig):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "lab-model-relay"
        sys_version = ""

        def log_message(self, fmt, *args):
            sys.stderr.write("relay: " + (fmt % args) + "\n")
            sys.stderr.flush()

        def address_string(self):
            return "unix"

        def do_GET(self):
            self._relay()

        def do_POST(self):
            self._relay()

        def _send_json(self, status: int, payload: dict):
            body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _relay(self):
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path == "/health":
                self._send_json(200, {"ok": True})
                return
            if not parsed.path.startswith(cfg.allow_prefix):
                self._send_json(404, {"error": "path not allowed"})
                return

            length = int(self.headers.get("Content-Length", "0") or "0")
            if length < 0 or length > 32 * 1024 * 1024:
                self._send_json(413, {"error": "request body too large"})
                return
            body = self.rfile.read(length) if length else None

            headers = {}
            for name, value in self.headers.items():
                low = name.lower()
                if low in HOP_BY_HOP or low in {"host", "content-length", "x-api-key", "authorization"}:
                    continue
                headers[name] = value
            if cfg.api_key:
                if cfg.auth_mode == "bearer":
                    headers["Authorization"] = f"Bearer {cfg.api_key}"
                else:
                    headers["x-api-key"] = cfg.api_key
            if body is not None:
                headers["Content-Length"] = str(len(body))

            upstream_path = cfg.base_path + parsed.path
            if parsed.query:
                upstream_path += "?" + parsed.query

            conn_cls = http.client.HTTPSConnection if cfg.scheme == "https" else http.client.HTTPConnection
            kwargs = {"timeout": 600}
            if cfg.scheme == "https":
                kwargs["context"] = ssl.create_default_context()
            conn = conn_cls(cfg.host, cfg.port, **kwargs)
            try:
                conn.request(self.command, upstream_path, body=body, headers=headers)
                resp = conn.getresponse()
            except Exception as exc:  # network error before upstream headers
                conn.close()
                self._send_json(502, {"error": f"upstream connection failed: {exc}"})
                return

            try:
                content_length = resp.getheader("Content-Length")
                chunked = content_length is None
                self.send_response(resp.status, resp.reason)
                for name, value in resp.getheaders():
                    low = name.lower()
                    if low in HOP_BY_HOP or low in {"content-length", "server", "date"}:
                        continue
                    self.send_header(name, value)
                self.send_header("Server", "lab-model-relay")
                if chunked:
                    self.send_header("Transfer-Encoding", "chunked")
                else:
                    self.send_header("Content-Length", content_length)
                self.end_headers()

                while True:
                    try:
                        data = resp.read1(8192)
                    except Exception:
                        break
                    if not data:
                        break
                    if chunked:
                        self.wfile.write(f"{len(data):X}\r\n".encode("ascii"))
                        self.wfile.write(data)
                        self.wfile.write(b"\r\n")
                    else:
                        self.wfile.write(data)
                    self.wfile.flush()
                if chunked:
                    self.wfile.write(b"0\r\n\r\n")
                    self.wfile.flush()
            finally:
                try:
                    resp.close()
                finally:
                    conn.close()

    return Handler


class ThreadingUnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--unix", help="listen on a Unix socket")
    ap.add_argument("--listen", help="listen on host:port")
    ap.add_argument("--upstream", required=True, help="fixed upstream base URL")
    ap.add_argument("--auth-mode", choices=["anthropic", "bearer"], default="anthropic")
    ap.add_argument("--key-env", default="DEEPSEEK_API_KEY")
    ap.add_argument("--allow-prefix", default="/v1/")
    args = ap.parse_args()
    if bool(args.unix) == bool(args.listen):
        raise SystemExit("give exactly one of --unix or --listen")

    key = os.environ.get(args.key_env, "")
    if not key and not args.upstream.startswith("http://127.0.0.1"):
        raise SystemExit(f"missing {args.key_env} for upstream {args.upstream}")

    cfg = RelayConfig(args.upstream, args.auth_mode, key, args.allow_prefix)
    handler = make_handler(cfg)
    if args.unix:
        path = args.unix
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        old_umask = os.umask(0)
        server = ThreadingUnixHTTPServer(path, handler)
        os.umask(old_umask)
        try:
            os.chmod(path, 0o666)
        except OSError:
            pass
        print(f"relay: unix {path} -> {args.upstream}", flush=True)
    else:
        host, _, port = args.listen.rpartition(":")
        server = ThreadingHTTPServer((host, int(port)), handler)
        print(f"relay: tcp {args.listen} -> {args.upstream}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
