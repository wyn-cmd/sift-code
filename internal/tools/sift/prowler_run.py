import json
import os
import socket
import subprocess
import sys
import threading

SOCKET = "/run/sift-egress.sock"
PORT = 3128
PROWLER = "/home/prowler/.venv/bin/prowler"
OUT = "/tmp/out"
LOG = "/tmp/prowler.log"
EXIT_MISMATCH, EXIT_AUTH, EXIT_ROOT, EXIT_PROWLER, EXIT_OUTPUT = 10, 11, 12, 13, 14
RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
STATUS = {"PASS": "pass", "FAIL": "fail", "MANUAL": "manual", "MUTED": "muted"}
MAX_ROWS = 2000


def emit(obj):
    sys.stdout.write(json.dumps(obj, separators=(",", ":")))
    sys.stdout.flush()


def pump(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    try:
        dst.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def serve(listener):
    while True:
        try:
            client, _ = listener.accept()
        except OSError:
            return
        upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            upstream.connect(SOCKET)
        except OSError:
            client.close()
            upstream.close()
            continue
        threading.Thread(target=pump, args=(client, upstream), daemon=True).start()
        threading.Thread(target=pump, args=(upstream, client), daemon=True).start()


def start_relay():
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", PORT))
    listener.listen(64)
    threading.Thread(target=serve, args=(listener,), daemon=True).start()


def identity(expected):
    import boto3
    from botocore.config import Config
    from botocore.exceptions import BotoCoreError, ClientError

    try:
        cfg = Config(connect_timeout=15, read_timeout=30, retries={"max_attempts": 2})
        who = boto3.client("sts", config=cfg).get_caller_identity()
    except ClientError as exc:
        emit({"error": "auth", "code": exc.response.get("Error", {}).get("Code", "ClientError")})
        sys.exit(EXIT_AUTH)
    except BotoCoreError as exc:
        emit({"error": "auth", "code": type(exc).__name__})
        sys.exit(EXIT_AUTH)
    account, arn = who.get("Account", ""), who.get("Arn", "")
    if account != expected:
        emit({"error": "mismatch", "account": account})
        sys.exit(EXIT_MISMATCH)
    if arn.endswith(":root"):
        emit({"error": "root", "account": account})
        sys.exit(EXIT_ROOT)
    return account, arn


def run_prowler(argv):
    with open(LOG, "wb") as log:
        code = subprocess.call([PROWLER] + argv, stdout=log, stderr=subprocess.STDOUT, cwd="/tmp")
    if code == 0:
        return
    tail = []
    try:
        with open(LOG, "rb") as fh:
            tail = [line.decode("utf-8", "replace")[:300] for line in fh.read().splitlines()[-12:]]
    except OSError:
        pass
    emit({"error": "prowler", "exit": code, "tail": tail})
    sys.exit(EXIT_PROWLER)


def project(findings, limit=MAX_ROWS):
    counts = {"pass": 0, "fail": 0, "manual": 0, "muted": 0}
    rows = []
    version = ""
    for f in findings:
        version = version or str(f.get("metadata", {}).get("product", {}).get("version", ""))
        status = STATUS.get(str(f.get("status_code", "")).upper())
        if status:
            counts[status] += 1
        if status != "fail":
            continue
        res = (f.get("resources") or [{}])[0]
        info = f.get("finding_info", {})
        check = str(f.get("metadata", {}).get("event_code") or info.get("analytic", {}).get("uid", ""))
        rows.append({
            "c": check[:120],
            "s": str(f.get("severity", "")).lower(),
            "p": str(res.get("group", {}).get("name") or check.split("_")[0])[:40],
            "t": str(info.get("title", ""))[:200],
            "r": str(res.get("uid", ""))[:300],
            "g": str(res.get("region", ""))[:30],
            "d": str(f.get("status_detail", ""))[:300],
        })
    rows.sort(key=lambda r: (RANK.get(r["s"], 9), r["c"], r["r"]))
    return {"version": version, "counts": counts, "findings": rows[:limit]}


def main():
    expected, token, limit = sys.argv[1], sys.argv[2], int(sys.argv[3])
    # botocore drops a proxy user that has no password, so the token travels as user:x.
    proxy = "http://%s:x@127.0.0.1:%d" % (token, PORT)
    for key in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        os.environ[key] = proxy
    os.environ["NO_PROXY"] = os.environ["no_proxy"] = "localhost,127.0.0.1,::1"
    start_relay()
    account, arn = identity(expected)
    run_prowler(sys.argv[4:])
    try:
        with open(os.path.join(OUT, "scan.ocsf.json")) as fh:
            findings = json.load(fh)
    except (OSError, ValueError):
        emit({"error": "output"})
        sys.exit(EXIT_OUTPUT)
    result = project(findings, limit)
    result.update({"ok": True, "account": account, "arn": arn})
    emit(result)


if __name__ == "__main__":
    main()
