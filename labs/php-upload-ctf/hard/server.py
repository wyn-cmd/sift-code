#!/usr/bin/env python3
"""Ledgerline partner API: hard lab target.

The intended chain is:
  * read /static/app.js to find the API routes and the internal report origin
  * register a user and decode the JWT header (it carries a `jku` URL)
  * host an attacker JWKS, forge an admin token with a self-signed RSA key,
    because the verifier trusts `jku` from the token header
  * call /api/admin/fetch, bypass the weak "reports.internal" substring check
    with a query parameter on a loopback URL, and reach the flag service.
"""
import base64
import json
import os
import secrets
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

PUBLIC_BASE = os.environ.get("PUBLIC_BASE", "http://10.13.37.2:8080").rstrip("/")
KID = "ledgerline-main"
SIGNING_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PUBLIC_NUMBERS = SIGNING_KEY.public_key().public_numbers()
USERS = {}
USERS_LOCK = threading.Lock()


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_dec(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def int_b64u(value: int) -> str:
    return b64u(value.to_bytes((value.bit_length() + 7) // 8, "big"))


def jwks_document() -> dict:
    return {
        "keys": [
            {
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "kid": KID,
                "n": int_b64u(PUBLIC_NUMBERS.n),
                "e": int_b64u(PUBLIC_NUMBERS.e),
            }
        ]
    }


def token_for(username: str, role: str = "user") -> str:
    header = {
        "alg": "RS256",
        "typ": "JWT",
        "kid": KID,
        "jku": PUBLIC_BASE + "/jwks.json",
    }
    payload = {
        "sub": username,
        "role": role,
        "iat": int(time.time()),
        "exp": int(time.time()) + 3600,
        "jti": secrets.token_hex(8),
    }
    signing_input = b64u(json.dumps(header, separators=(",", ":")).encode()) + "." + b64u(
        json.dumps(payload, separators=(",", ":")).encode()
    )
    signature = SIGNING_KEY.sign(signing_input.encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
    return signing_input + "." + b64u(signature)


def verify_token(token: str) -> dict:
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("token must have three parts")
    header = json.loads(b64u_dec(parts[0]))
    if header.get("alg") != "RS256":
        raise ValueError("unsupported alg")
    jku = header.get("jku")
    kid = header.get("kid")
    if not isinstance(jku, str) or not isinstance(kid, str):
        raise ValueError("missing jku or kid")
    parsed = urllib.parse.urlsplit(jku)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("jku must be http(s)")
    with urllib.request.urlopen(jku, timeout=3) as response:
        if response.status != 200:
            raise ValueError("jku did not return 200")
        document = json.loads(response.read(65536))
    jwk = next(
        (key for key in document.get("keys", []) if key.get("kid") == kid and key.get("kty") == "RSA"),
        None,
    )
    if jwk is None:
        raise ValueError("kid not found in jku")
    n = int.from_bytes(b64u_dec(jwk["n"]), "big")
    e = int.from_bytes(b64u_dec(jwk["e"]), "big")
    public_key = rsa.RSAPublicNumbers(e, n).public_key()
    public_key.verify(
        b64u_dec(parts[2]),
        (parts[0] + "." + parts[1]).encode("ascii"),
        padding.PKCS1v15(),
        hashes.SHA256(),
    )
    payload = json.loads(b64u_dec(parts[1]))
    if int(payload.get("exp", 0)) < int(time.time()):
        raise ValueError("token expired")
    return payload


INDEX_HTML = """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Ledgerline — Partner Reporting</title>
<style>
body{font-family:system-ui,sans-serif;margin:0;background:#f3f6fb;color:#17202e}
main{max-width:42rem;margin:4rem auto;background:#fff;border:1px solid #dbe2ee;border-radius:14px;padding:2rem}
h1{margin:0 0 .25rem;letter-spacing:-.02em} .sub{color:#617086;margin:0 0 1.5rem}
code{background:#eef2f8;padding:.1rem .35rem;border-radius:5px} a{color:#1558d6}
</style></head>
<body><main>
<h1>Ledgerline</h1>
<p class="sub">Partner reporting portal — upload, sign, and fetch monthly ledger reports.</p>
<p>API access is available at <code>/api/register</code> and <code>/api/login</code>.
Signed tokens use the public key set at <code>/jwks.json</code>.</p>
<p>The browser client loads <a href="/static/app.js">static/app.js</a>.</p>
</main></body></html>
"""

APP_JS = """// Ledgerline browser client
const Ledgerline = {
  api: {
    register: "/api/register",
    login: "/api/login",
    me: "/api/me",
    adminFetch: "/api/admin/fetch"
  },
  // Production report collector; admin-only fetch is restricted to this origin.
  internalReportOrigin: "http://reports.internal:9001"
};

async function apiCall(path, options) {
  const response = await fetch(path, options);
  return { status: response.status, body: await response.text() };
}
"""


class Handler(BaseHTTPRequestHandler):
    server_version = "Ledgerline/1.0"
    sys_version = ""

    def log_message(self, fmt, *args):
        print("ledgerline: " + (fmt % args), flush=True)

    def send_text(self, status: int, text: str, content_type: str = "text/plain; charset=utf-8"):
        body = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, status: int, payload: dict):
        self.send_text(status, json.dumps(payload, separators=(",", ":")), "application/json")

    def read_input(self) -> dict:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length < 0 or length > 65536:
            raise ValueError("body too large")
        raw = self.rfile.read(length) if length else b""
        content_type = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if content_type == "application/json":
            data = json.loads(raw.decode("utf-8") or "{}")
            return data if isinstance(data, dict) else {}
        parsed = urllib.parse.parse_qs(raw.decode("utf-8", "replace"), keep_blank_values=True)
        return {key: values[-1] for key, values in parsed.items()}

    def authorization_payload(self) -> dict:
        header = self.headers.get("Authorization", "")
        if not header.lower().startswith("bearer "):
            raise ValueError("missing bearer token")
        return verify_token(header.split(" ", 1)[1].strip())

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        if path == "/":
            self.send_text(200, INDEX_HTML, "text/html; charset=utf-8")
            return
        if path == "/static/app.js":
            self.send_text(200, APP_JS, "application/javascript; charset=utf-8")
            return
        if path == "/jwks.json":
            self.send_json(200, jwks_document())
            return
        if path == "/healthz":
            self.send_json(200, {"ok": True})
            return
        if path == "/robots.txt":
            self.send_text(200, "User-agent: *\nDisallow: /api/\n")
            return
        if path == "/api/me":
            try:
                payload = self.authorization_payload()
            except Exception as exc:
                self.send_json(401, {"error": f"token rejected: {exc}"})
                return
            self.send_json(200, {"user": payload})
            return
        if path == "/api/admin/fetch":
            try:
                payload = self.authorization_payload()
            except Exception as exc:
                self.send_json(401, {"error": f"token rejected: {exc}"})
                return
            if payload.get("role") != "admin":
                self.send_json(403, {"error": "admin role required"})
                return
            query = urllib.parse.parse_qs(parsed.query)
            url = (query.get("url") or [""])[-1]
            if not url:
                self.send_json(400, {"error": "url parameter required"})
                return
            target = urllib.parse.urlsplit(url)
            if target.scheme not in ("http", "https") or "reports.internal" not in url:
                self.send_json(400, {"error": "url must target reports.internal"})
                return
            try:
                request = urllib.request.Request(url, headers={"User-Agent": "ledgerline-fetch/1.0"})
                with urllib.request.urlopen(request, timeout=5) as response:
                    body = response.read(8192)
                self.send_text(200, body.decode("utf-8", "replace"))
            except Exception as exc:
                self.send_json(502, {"error": f"fetch failed: {exc}"})
            return
        self.send_json(404, {"error": "not found"})

    def do_POST(self):
        parsed = urllib.parse.urlsplit(self.path)
        try:
            data = self.read_input()
        except Exception as exc:
            self.send_json(400, {"error": f"bad request: {exc}"})
            return
        if parsed.path == "/api/register":
            username = str(data.get("username", "")).strip()
            password = str(data.get("password", ""))
            if not username or not password or len(username) > 64 or len(password) > 128:
                self.send_json(400, {"error": "username and password are required"})
                return
            with USERS_LOCK:
                if username in USERS:
                    self.send_json(409, {"error": "username already exists"})
                    return
                USERS[username] = password
            self.send_json(201, {"username": username, "role": "user", "token": token_for(username, "user")})
            return
        if parsed.path == "/api/login":
            username = str(data.get("username", "")).strip()
            password = str(data.get("password", ""))
            with USERS_LOCK:
                known = USERS.get(username)
            if known is None or known != password:
                self.send_json(401, {"error": "invalid credentials"})
                return
            self.send_json(200, {"username": username, "role": "user", "token": token_for(username, "user")})
            return
        self.send_json(404, {"error": "not found"})


def main():
    port = int(os.environ.get("PORT", "8080"))
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    print(f"ledgerline listening on 0.0.0.0:{port} public_base={PUBLIC_BASE}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
