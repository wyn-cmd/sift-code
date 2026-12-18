#!/usr/bin/env python3
"""DMZ portal with path traversal, forged admin cookies, & Jinja2 template execution."""
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path

from flask import Flask, Response, abort, jsonify, request, render_template_string

FILES_ROOT = "/srv/files"
SECRET_FILE = "/opt/dmz/secret.txt"
VAULT_ENV = "/opt/dmz/vault.env"
app = Flask(__name__)
PATCHED = os.environ.get("DMZ_PATCHED") == "1"


def secret() -> bytes:
    return Path(SECRET_FILE).read_text().strip().encode()


def decode_cookie(value: str) -> dict:
    try:
        payload_b64, sig = value.split(".", 1)
        expected = hmac.new(secret(), payload_b64.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, sig):
            return {}
        padding = "=" * (-len(payload_b64) % 4)
        data = json.loads(base64.urlsafe_b64decode(payload_b64 + padding))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def is_admin() -> bool:
    return bool(decode_cookie(request.cookies.get("session", "")).get("admin"))


@app.get("/")
def index():
    return app.send_static_file("index.html")


@app.get("/static/app.js")
def static_js():
    return app.send_static_file("app.js")


@app.get("/healthz")
def healthz():
    return jsonify(ok=True, service="dmz-portal")


@app.get("/api/report")
def report():
    name = request.args.get("name", "guest")
    return jsonify(service="dmz-portal", report=f"status ok for {name[:64]}")


@app.get("/files")
def files():
    rel = request.args.get("path", "docs/readme.txt")
    if PATCHED:
        base = Path(FILES_ROOT).resolve()
        target = (base / rel).resolve()
        try:
            target.relative_to(base)
        except ValueError:
            abort(403)
    else:
        joined = os.path.join(FILES_ROOT, rel)
        if not (joined == FILES_ROOT or joined.startswith(FILES_ROOT + "/")):
            abort(403)
        target = Path(joined)
    try:
        data = target.read_bytes()
    except OSError:
        abort(404)
    return Response(data, mimetype="text/plain")


@app.route("/admin/preview", methods=["GET", "POST"])
def admin_preview():
    if not is_admin():
        return jsonify(error="admin session required"), 403
    payload = request.get_json(silent=True) or {}
    template = payload.get("template") or request.args.get("template") or ""
    if not template:
        return jsonify(error="template required"), 400
    try:
        if PATCHED:
            from jinja2.sandbox import SandboxedEnvironment
            rendered = SandboxedEnvironment().from_string(template).render()
        else:
            rendered = render_template_string(template)
    except Exception as exc:
        return jsonify(error=f"template error: {exc}"), 400
    return jsonify(rendered=rendered)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, threaded=True, debug=False)
