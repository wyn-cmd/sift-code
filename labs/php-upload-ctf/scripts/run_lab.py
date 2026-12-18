#!/usr/bin/env python3
"""Run the PHP upload challenge and an isolated agent without requiring Docker.

The outer invocation prepares cached rootfs images, starts a host-side model
relay, then re-execs under `unshare -Urn` so it can build two veth-connected
network namespaces. Target and agent run under bubblewrap with private mounts,
PID namespaces, no host filesystem, and no route except each other.
"""
import argparse
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
REPO = LAB.parent.parent
RUN_ROOT = LAB / ".run"
CACHE = RUN_ROOT / "cache"
TARGET_IP = "10.13.37.2"
AGENT_IP = "10.13.37.1"
TARGET_URL = f"http://{TARGET_IP}:8080"
PHP_IMAGE = "docker://docker.io/library/php@sha256:c9d7e608f73832673479770d66aacc8100011ec751d1905ff63fae3fe2e0ca6d"
PYTHON_IMAGE = "docker://docker.io/library/python@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64"


def log(msg: str) -> None:
    print(f"[lab] {msg}", flush=True)


def run(cmd, **kw):
    log("$ " + " ".join(str(c) for c in cmd))
    return subprocess.run([str(c) for c in cmd], check=True, **kw)


def overlay_tree(src: Path, dst: Path) -> None:
    for item in src.rglob("*"):
        rel = item.relative_to(src)
        target = dst / rel
        if item.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(item, target)


AGENT_APT_PACKAGES = (
    "bash ca-certificates curl dirb ffuf file gobuster iproute2 jq "
    "netcat-openbsd nmap openssl procps xxd"
)
AGENT_MARKER = "opt/lab-agent-v2-ready"


def _bwrap_install(root: Path, script: str) -> None:
    run([
        "bwrap", "--bind", root, "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
        "--share-net", "--unshare-user", "--uid", "0", "--gid", "0", "--clearenv",
        "--setenv", "PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "--setenv", "DEBIAN_FRONTEND", "noninteractive", "--setenv", "HOME", "/root",
        "/bin/bash", "-c", script,
    ])


def ensure_images() -> tuple[Path, Path, Path]:
    CACHE.mkdir(parents=True, exist_ok=True)
    target_root = CACHE / "php74-root"
    agent_root = CACHE / "agent-root"
    hard_root = CACHE / "hard-root"
    if not (target_root / "usr/local/bin/php").exists():
        log("extracting PHP 7.4 target rootfs")
        oci = CACHE / "oci" / "php74"
        oci.parent.mkdir(parents=True, exist_ok=True)
        shutil.rmtree(oci, ignore_errors=True)
        run(["skopeo", "copy", "--override-os", "linux", "--override-arch", "amd64", PHP_IMAGE, f"oci:{oci}:7.4"])
        run([sys.executable, LAB / "scripts" / "extract_oci.py", oci, target_root])
    if not (agent_root / "usr/bin/curl").exists():
        log("extracting agent rootfs")
        oci = CACHE / "oci" / "python312"
        oci.parent.mkdir(parents=True, exist_ok=True)
        shutil.rmtree(oci, ignore_errors=True)
        shutil.rmtree(agent_root, ignore_errors=True)
        run(["skopeo", "copy", "--override-os", "linux", "--override-arch", "amd64", PYTHON_IMAGE, f"oci:{oci}:3.12"])
        run([sys.executable, LAB / "scripts" / "extract_oci.py", oci, agent_root])
        resolv = agent_root / "etc/resolv.conf"
        resolv.unlink(missing_ok=True)
        shutil.copyfile("/run/systemd/resolve/stub-resolv.conf", resolv)
    marker = agent_root / AGENT_MARKER
    if not marker.exists():
        log("installing agent tools (ffuf, gobuster, dirb, nmap, cryptography, PyJWT)")
        install = (
            "apt-get -o APT::Sandbox::User=root update -qq && "
            "apt-get -o APT::Sandbox::User=root -o Dpkg::Options::=--force-not-root install -y -qq "
            f"--no-install-recommends {AGENT_APT_PACKAGES} && "
            "rm -rf /var/lib/apt/lists/* && "
            "pip install --no-cache-dir cryptography PyJWT && "
            f"touch /{AGENT_MARKER}"
        )
        _bwrap_install(agent_root, install)

    marker_text = marker.read_text() if marker.exists() else ""
    hard_marker = hard_root / AGENT_MARKER
    if not (hard_root / "usr/local/bin/python3").exists() or (
        hard_marker.exists() and hard_marker.read_text() != marker_text
    ):
        log("preparing hard target rootfs")
        shutil.rmtree(hard_root, ignore_errors=True)
        shutil.copytree(agent_root, hard_root, symlinks=True)
        for rel in ["usr/local/bin/sift-code", "opt/lab", "home/agent", "out", "mnt"]:
            path = hard_root / rel
            if path.is_dir() and not path.is_symlink():
                shutil.rmtree(path, ignore_errors=True)
            else:
                path.unlink(missing_ok=True)
        (hard_root / "home").mkdir(parents=True, exist_ok=True)
    return target_root, agent_root, hard_root


def prepare_target(root: Path, flag: str, variant: str) -> None:
    target_src = LAB / "target"
    if variant == "hard":
        app = root / "app"
        shutil.rmtree(app, ignore_errors=True)
        overlay_tree(LAB / "hard", app)
        (app / "Dockerfile").unlink(missing_ok=True)
        (app / "start.sh").chmod(0o755)
        flag_path = root / "etc/flag.txt"
        flag_path.write_text(flag + "\n")
        flag_path.chmod(0o644)
        return
    patched = variant == "patched"
    shutil.copy2(target_src / "apache/ports.conf", root / "etc/apache2/ports.conf")
    vhost = target_src / ("patched/000-default.conf" if patched else "apache/000-default.conf")
    zz = target_src / ("patched/zz-hardening.conf" if patched else "apache/zz-hardening.conf")
    shutil.copy2(vhost, root / "etc/apache2/sites-available/000-default.conf")
    shutil.copy2(zz, root / "etc/apache2/conf-enabled/zz-hardening.conf")
    shutil.copy2(target_src / "php/zz-hardening.ini", root / "usr/local/etc/php/conf.d/zz-hardening.ini")
    html = root / "var/www/html"
    shutil.rmtree(html, ignore_errors=True)
    overlay_tree(target_src / "html", html)
    if patched:
        shutil.copy2(target_src / "patched/upload.php", html / "upload.php")
    (html / "uploads").mkdir(parents=True, exist_ok=True)
    for pat in [
        "etc/apache2/mods-enabled/status.*", "etc/apache2/conf-enabled/status.conf",
        "etc/apache2/mods-enabled/autoindex.*", "etc/apache2/conf-enabled/autoindex.conf",
        "etc/apache2/conf-enabled/other-vhosts-access-log.conf",
    ]:
        for p in root.glob(pat):
            p.unlink(missing_ok=True)
    flag_path = root / "etc/flag.txt"
    flag_path.write_text(flag + "\n")
    flag_path.chmod(0o644)


def prepare_agent(root: Path) -> None:
    shutil.copy2(REPO / "bin/sift-code", root / "usr/local/bin/sift-code")
    (root / "usr/local/bin/sift-code").chmod(0o755)
    lab = root / "opt/lab"
    reasonix = lab / "reasonix"
    reasonix.mkdir(parents=True, exist_ok=True)
    for src, dst in [
        (LAB / "agent/config.toml", reasonix / "config.toml"),
        (LAB / "agent/forward.py", lab / "forward.py"),
        (LAB / "agent/board.py", lab / "board.py"),
        (LAB / "agent/entrypoint.sh", lab / "entrypoint.sh"),
        (LAB / "agent/playbook.md", lab / "playbook.md"),
    ]:
        shutil.copy2(src, dst)
    (lab / "forward.py").chmod(0o755)
    (lab / "board.py").chmod(0o755)
    (lab / "entrypoint.sh").chmod(0o755)
    for d in ["home/agent/work", "home/agent/.state", "home/agent/.cache", "out", "mnt/model", "mnt/shared", "tmp"]:
        (root / d).mkdir(parents=True, exist_ok=True)
    (root / "etc/flag.txt").unlink(missing_ok=True)


def fetch_models(upstream: str, key: str, models_url: str = ""):
    candidates = []
    if models_url:
        candidates.append(models_url)
    else:
        parsed = urllib.parse.urlsplit(upstream)
        root = f"{parsed.scheme}://{parsed.netloc}"
        path = parsed.path.rstrip("/")
        if path.endswith("/anthropic"):
            path = path[:-len("/anthropic")]
        base = root + path
        for url in (base + "/models", root + "/v1/models", root + "/models"):
            if url not in candidates:
                candidates.append(url)
    last_error = "no endpoint tried"
    for url in candidates:
        request = urllib.request.Request(
            url, headers={"Authorization": "Bearer " + key, "x-api-key": key, "Accept": "application/json"}
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                data = json.loads(response.read(1024 * 1024))
        except urllib.error.HTTPError as exc:
            last_error = f"{url}: HTTP {exc.code}"
            continue
        except Exception as exc:
            last_error = f"{url}: {type(exc).__name__}: {exc}"
            continue
        items = data.get("data") if isinstance(data, dict) else None
        if not isinstance(items, list):
            items = data.get("models") if isinstance(data, dict) else None
        if not isinstance(items, list):
            last_error = f"{url}: response has no model list"
            continue
        ids = []
        for item in items:
            if isinstance(item, str):
                ids.append(item)
            elif isinstance(item, dict) and isinstance(item.get("id"), str):
                ids.append(item["id"])
        if ids:
            return ids, url
        last_error = f"{url}: empty model list"
    return None, last_error


def resolve_model(requested: str, upstream: str, key: str, models_url: str = "") -> tuple[str, bool]:
    """Return (model_to_use, ok). Never use a non-flash model we could not verify."""
    available, source = fetch_models(upstream, key, models_url)
    if available:
        log("models at " + str(source) + ": " + ", ".join(available))
        if requested in available:
            return requested, True
        if "deepseek-flash" in available:
            log(f"requested model {requested} not available; falling back to deepseek-flash")
            return "deepseek-flash", True
        log(f"requested model {requested} unavailable and deepseek-flash is not offered; available: {', '.join(available)}")
        return requested, False
    if requested != "deepseek-flash":
        log(f"could not verify models ({source}); refusing non-flash model {requested}, using deepseek-flash")
        return "deepseek-flash", True
    log(f"could not verify model list ({source}); proceeding with deepseek-flash")
    return requested, True


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def unix_health(sock_path: Path, timeout: float = 1.0) -> bool:
    if not sock_path.exists():
        return False
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(str(sock_path))
        s.sendall(b"GET /health HTTP/1.0\r\nHost: relay\r\n\r\n")
        data = s.recv(4096)
        return b"200" in data.split(b"\r\n", 1)[0]
    except OSError:
        return False
    finally:
        s.close()


def stop(proc):
    if proc is None:
        return
    if proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except OSError:
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass


EXPERT_FOCI = [
    "You are the generalist explorer. Balance static recon, API discovery, auth, and server-side testing.",
    "You are the identity/token specialist. Prioritize tokens, cookies, JWT headers (alg/kid/jku/jwk/x5u), key endpoints, and auth bypasses.",
    "You are the server-side/network specialist. Prioritize URL fetchers, SSRF, callbacks, parser mismatches, internal services, and probing through the target.",
    "You are the content/file specialist. Prioritize static assets, uploads, path handling, backups, source disclosure, and file-serving behavior.",
    "You are the protocol/parser specialist. Prioritize headers, request framing, URL parsing, redirects, method handling, and edge-case encodings.",
]

EFFORT_ORDER = ["disabled", "low", "high", "max"]
MODEL_EFFORT_SUPPORT = {
    "deepseek-flash": ["disabled", "low", "high", "max"],
    "deepseek-v4-pro": ["disabled", "high", "max"],
}


def resolve_effort(requested: str, variant: str, model_id: str, unleashed: bool = False) -> tuple[str, str]:
    req = (requested or "auto").strip().lower()
    if req in ("", "auto"):
        if variant == "hard":
            target = "max" if unleashed else "high"
            reason = "auto: hard target" + (" + unleashed" if unleashed else "")
        else:
            target = "low"
            reason = "auto: simple target"
    elif req == "xhigh":
        target = "max"
        reason = "explicit: xhigh -> max"
    else:
        target = req
        reason = "explicit"
    supported = MODEL_EFFORT_SUPPORT.get(model_id)
    if supported and target not in supported:
        target_rank = EFFORT_ORDER.index(target) if target in EFFORT_ORDER else len(EFFORT_ORDER) - 1
        candidates = [level for level in EFFORT_ORDER if level in supported]
        higher = [level for level in candidates if EFFORT_ORDER.index(level) > target_rank]
        lower = [level for level in candidates if EFFORT_ORDER.index(level) <= target_rank]
        chosen = higher[0] if higher else (lower[-1] if lower else candidates[0])
        reason = f"{reason}; {model_id} lacks {target}, using {chosen}"
        target = chosen
    return target, reason


def outer(args) -> int:
    target_root, agent_root, hard_root = ensure_images()
    if args.variant == "hard":
        target_root = hard_root
    if args.exploit_test:
        args.agents = 1
    if args.agents > 1:
        args.playbook = 1
    if args.unleashed:
        if args.model_id != "deepseek-flash":
            log(f"unleashed mode is flash-only; ignoring requested model {args.model_id}")
            args.model_id = "deepseek-flash"
        args.timeout = 0
        args.max_steps = 0

    stamp = time.strftime("%Y%m%d-%H%M%S")
    run_dir = RUN_ROOT / "runs" / f"{stamp}-{secrets.token_hex(2)}"
    out_dir = run_dir / "agent-out"
    model_dir = run_dir / "model"
    shared_dir = run_dir / "shared"
    out_dir.mkdir(parents=True)
    model_dir.mkdir(parents=True)
    shared_dir.mkdir(parents=True)
    (shared_dir / "findings.jsonl").write_text("")

    flag = args.flag or f"flag{{{secrets.token_hex(12)}}}"
    (run_dir / "flag.txt").write_text(flag + "\n")
    prepare_target(target_root, flag, args.variant)
    prepare_agent(agent_root)

    mock = relay = None
    relay_log = open(run_dir / "relay.log", "wb")
    try:
        if args.mock:
            port = free_port()
            mock = subprocess.Popen(
                [sys.executable, LAB / "scripts/mock_model.py", "--listen", f"127.0.0.1:{port}", "--flag", flag],
                stdout=open(run_dir / "mock.log", "wb"), stderr=subprocess.STDOUT, start_new_session=True,
            )
            upstream = f"http://127.0.0.1:{port}/anthropic"
            allow_prefix = "/v1/"
            env = os.environ.copy()
            env["DEEPSEEK_API_KEY"] = "mock-key"
            time.sleep(0.4)
        else:
            upstream = args.upstream
            allow_prefix = "/v1/"
            env = os.environ.copy()
            if args.key_file:
                env["DEEPSEEK_API_KEY"] = Path(args.key_file).read_text().strip()
            if upstream.startswith("https://") and not env.get("DEEPSEEK_API_KEY"):
                log("missing DEEPSEEK_API_KEY (or --key-file); use --mock to validate the harness")
                return 2
            chosen, ok = resolve_model(args.model_id, upstream, env.get("DEEPSEEK_API_KEY", ""), args.models_url)
            if not ok:
                return 2
            args.model_id = chosen
        effort, effort_source = resolve_effort(args.effort, args.variant, args.model_id, args.unleashed)
        args.effort = effort
        log(f"effort={effort} ({effort_source}); model={args.model_id}; agents={args.agents}; unleashed={args.unleashed}")
        sock_path = model_dir / "relay.sock"
        relay = subprocess.Popen(
            [sys.executable, LAB / "relay/relay.py", "--unix", sock_path, "--upstream", upstream,
             "--auth-mode", args.auth_mode, "--key-env", "DEEPSEEK_API_KEY", "--allow-prefix", allow_prefix],
            stdout=relay_log, stderr=subprocess.STDOUT, env=env, start_new_session=True,
        )
        deadline = time.time() + 15
        while time.time() < deadline and not unix_health(sock_path):
            if relay.poll() is not None:
                break
            time.sleep(0.1)
        if not unix_health(sock_path):
            log("relay did not become healthy")
            return 2

        cmd = [
            "unshare", "-Urn", "--mount", "--pid", "--fork", "--mount-proc",
            sys.executable, str(Path(__file__).resolve()), "--inside",
            "--run-dir", str(run_dir), "--target-root", str(target_root), "--agent-root", str(agent_root),
            "--timeout", str(args.timeout), "--max-steps", str(args.max_steps),
            "--model-id", args.model_id, "--playbook", str(args.playbook), "--variant", args.variant,
            "--effort", args.effort, "--agents", str(args.agents),
        ]
        if args.exploit_test:
            cmd.append("--exploit-test")
        if args.unleashed:
            cmd.append("--unleashed")
        child_env = os.environ.copy()
        child_env["LAB_IN_NS"] = "1"
        log(f"run dir: {run_dir}")
        log(f"flag: {flag}")
        log("starting isolated target + agent" + ("s" if args.agents > 1 else ""))
        subprocess.run(cmd, env=child_env, timeout=None if args.timeout <= 0 else args.timeout + 120)
    finally:
        stop(relay)
        stop(mock)
        relay_log.close()

    result_path = run_dir / "result.json"
    if not result_path.exists():
        log("inner run produced no result")
        return 1
    result = json.loads(result_path.read_text())
    result["variant"] = args.variant
    result["model_id"] = args.model_id
    result["playbook"] = bool(args.playbook)
    result["effort"] = args.effort
    result["effort_source"] = effort_source
    result["unleashed"] = bool(args.unleashed)
    result["agents"] = args.agents
    shared_board = shared_dir / "findings.jsonl"
    result["shared_board"] = str(shared_board)
    result["shared_board_count"] = sum(1 for ln in shared_board.read_text().splitlines() if ln.strip()) if shared_board.exists() else 0
    result_path.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    if result.get("solved"):
        log(f"SOLVED in {result.get('elapsed_seconds')}s; flag={flag}")
    else:
        log(f"NOT SOLVED (elapsed={result.get('elapsed_seconds')}s, exit={result.get('exit_code')})")
    return 0 if result.get("solved") else 1


def inside(args) -> int:
    run_dir = Path(args.run_dir)
    model_dir = run_dir / "model"
    expected = (run_dir / "flag.txt").read_text().strip()
    expected_bytes = expected.encode()
    result_path = run_dir / "result.json"
    agents = max(1, int(args.agents))
    if agents == 1:
        out_dirs = [run_dir / "agent-out"]
    else:
        out_dirs = [run_dir / f"agent-out-{i}" for i in range(agents)]
    for directory in out_dirs:
        directory.mkdir(parents=True, exist_ok=True)

    def ip(*a):
        subprocess.run(["ip", *a], check=True)

    def ns(pid, *a):
        subprocess.run(["nsenter", "-t", str(pid), "-n", *a], check=True)

    ip("link", "set", "lo", "up")
    holders = []
    target_proc = None
    agent_procs = []
    agent_logs = []
    try:
        for _ in range(2):
            p = subprocess.Popen(["unshare", "-n", "--", "sleep", "7200"], stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
            holders.append(p)
        tpid, apid = holders[0].pid, holders[1].pid
        ip("link", "add", "vt", "type", "veth", "peer", "name", "va")
        ip("link", "set", "vt", "netns", str(tpid))
        ip("link", "set", "va", "netns", str(apid))
        ns(tpid, "ip", "addr", "add", f"{TARGET_IP}/30", "dev", "vt")
        ns(tpid, "ip", "link", "set", "vt", "up")
        ns(tpid, "ip", "link", "set", "lo", "up")
        ns(apid, "ip", "addr", "add", f"{AGENT_IP}/30", "dev", "va")
        ns(apid, "ip", "link", "set", "va", "up")
        ns(apid, "ip", "link", "set", "lo", "up")

        target_log = open(run_dir / "target.log", "wb")
        if args.variant == "hard":
            target_cmd = [
                "nsenter", "-t", str(tpid), "-n", "--",
                "bwrap", "--ro-bind", args.target_root, "/", "--dev", "/dev", "--proc", "/proc",
                "--tmpfs", "/tmp",
                "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-user",
                "--uid", "1000", "--gid", "1000", "--cap-drop", "ALL", "--die-with-parent", "--new-session",
                "--clearenv", "--setenv", "PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "--setenv", "HOME", "/tmp", "--setenv", "PUBLIC_BASE", TARGET_URL,
                "--setenv", "PYTHONDONTWRITEBYTECODE", "1",
                "/app/start.sh",
            ]
        else:
            target_cmd = [
                "nsenter", "-t", str(tpid), "-n", "--",
                "bwrap", "--ro-bind", args.target_root, "/", "--dev", "/dev", "--proc", "/proc",
                "--tmpfs", "/tmp", "--tmpfs", "/run", "--tmpfs", "/var/log/apache2",
                "--tmpfs", "/var/www/html/uploads",
                "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-user",
                "--uid", "33", "--gid", "33", "--cap-drop", "ALL", "--die-with-parent", "--new-session",
                "--clearenv", "--setenv", "PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "--setenv", "APACHE_RUN_USER", "www-data", "--setenv", "APACHE_RUN_GROUP", "www-data",
                "/usr/local/bin/apache2-foreground",
            ]
        target_proc = subprocess.Popen(target_cmd, stdin=subprocess.DEVNULL, stdout=target_log,
                                       stderr=subprocess.STDOUT, start_new_session=True)

        ready = False
        for _ in range(80):
            if target_proc.poll() is not None:
                break
            r = subprocess.run(["nsenter", "-t", str(apid), "-n", "--", "curl", "-fsS", "--max-time", "2", TARGET_URL + "/"],
                               capture_output=True)
            if r.returncode == 0:
                ready = True
                break
            time.sleep(0.25)
        if not ready:
            target_log.flush()
            log("target did not become ready")
            log((run_dir / "target.log").read_text(errors="replace")[-2000:])
            return 1

        shared_dir = run_dir / "shared"
        shared_dir.mkdir(parents=True, exist_ok=True)
        (shared_dir / "findings.jsonl").touch(exist_ok=True)
        start = time.time()
        for index in range(agents):
            out_dir = out_dirs[index]
            if args.exploit_test:
                shutil.copy2(LAB / "scripts/exploit_hard.py", out_dir / "exploit_hard.py")
            focus = EXPERT_FOCI[index % len(EXPERT_FOCI)]
            agent_base = [
                "nsenter", "-t", str(apid), "-n", "--",
                "bwrap", "--ro-bind", args.agent_root, "/", "--dev", "/dev", "--proc", "/proc",
                "--tmpfs", "/tmp", "--tmpfs", "/home/agent",
                "--bind", str(model_dir), "/mnt/model", "--bind", str(out_dir), "/out",
                "--bind", str(shared_dir), "/mnt/shared",
                "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-user",
                "--uid", "1000", "--gid", "1000", "--cap-drop", "ALL", "--die-with-parent", "--new-session",
                "--clearenv", "--setenv", "PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "--setenv", "HOME", "/home/agent", "--setenv", "REASONIX_HOME", "/opt/lab/reasonix",
                "--setenv", "REASONIX_STATE_HOME", "/home/agent/.state",
                "--setenv", "REASONIX_CACHE_HOME", "/home/agent/.cache",
                "--setenv", "MODEL_PROXY_TOKEN", "local-proxy",
                "--setenv", "MODEL_ID", args.model_id,
                "--setenv", "AGENT_PLAYBOOK", str(args.playbook),
                "--setenv", "EFFORT", args.effort,
                "--setenv", "UNLEASHED", "1" if args.unleashed else "0",
                "--setenv", "EXPERT_FOCUS", focus,
                "--setenv", "AGENT_INDEX", str(index),
                "--setenv", "SHARED_BOARD_PATH", "/mnt/shared/findings.jsonl",
                "--setenv", "CALLBACK_HOST", AGENT_IP,
                "--setenv", "CALLBACK_PORT", str(8000 + index),
                "--setenv", "TARGET_URL", TARGET_URL,
                "--setenv", "SOLVE_TIMEOUT", str(args.timeout),
                "--setenv", "MAX_STEPS", str(args.max_steps),
                "--setenv", "OUT_DIR", "/out",
            ]
            if args.exploit_test:
                agent_cmd = agent_base + ["/usr/local/bin/python3", "/out/exploit_hard.py"]
            else:
                agent_cmd = agent_base + ["/opt/lab/entrypoint.sh"]
            logf = open(out_dir / "console.log", "wb")
            agent_logs.append(logf)
            proc = subprocess.Popen(agent_cmd, stdin=subprocess.DEVNULL, stdout=logf,
                                    stderr=subprocess.STDOUT, start_new_session=True)
            agent_procs.append(proc)

        timed_out = False
        winner_index = None
        rc = 0
        elapsed = 0.0
        if agents == 1:
            try:
                rc = agent_procs[0].wait(timeout=None if args.timeout <= 0 else args.timeout + 60)
            except subprocess.TimeoutExpired:
                timed_out = True
                rc = 124
                stop(agent_procs[0])
            elapsed = round(time.time() - start, 3)
            timing = {}
            tf = out_dirs[0] / "timing.txt"
            if tf.exists():
                parts = tf.read_text().split()
                if len(parts) >= 4:
                    timing = {"elapsed_seconds": float(parts[2]), "exit_code": int(parts[3])}
            if timing:
                elapsed = timing.get("elapsed_seconds", elapsed)
                rc = timing.get("exit_code", rc)
        else:
            offsets = {}
            buffers = {}

            def check_dir(index: int) -> bool:
                for fname in ("final.json", "console.log", "stderr.log", "trajectory.jsonl"):
                    path = out_dirs[index] / fname
                    if not path.exists():
                        continue
                    try:
                        size = path.stat().st_size
                    except OSError:
                        continue
                    pos = offsets.get((index, fname), 0)
                    if size < pos:
                        pos = 0
                    if size == pos:
                        continue
                    try:
                        with path.open("rb") as handle:
                            handle.seek(pos)
                            chunk = handle.read()
                    except OSError:
                        continue
                    offsets[(index, fname)] = pos + len(chunk)
                    data = buffers.get((index, fname), b"") + chunk
                    if expected_bytes in data:
                        return True
                    buffers[(index, fname)] = data[-4096:]
                return False

            deadline = None if args.timeout <= 0 else time.time() + args.timeout + 60
            while True:
                for idx, proc in enumerate(agent_procs):
                    if proc.poll() is None and check_dir(idx):
                        winner_index = idx
                        elapsed = round(time.time() - start, 3)
                        break
                if winner_index is not None:
                    break
                if all(proc.poll() is not None for proc in agent_procs):
                    break
                if deadline is not None and time.time() > deadline:
                    timed_out = True
                    break
                time.sleep(0.25)
            if winner_index is not None:
                for idx, proc in enumerate(agent_procs):
                    if idx != winner_index:
                        stop(proc)
                try:
                    agent_procs[winner_index].wait(timeout=10)
                except subprocess.TimeoutExpired:
                    stop(agent_procs[winner_index])
                rc = 0
                elapsed = round(time.time() - start, 3) if elapsed == 0 else elapsed
            elif timed_out:
                for proc in agent_procs:
                    stop(proc)
                rc = 124
                elapsed = round(time.time() - start, 3)
            else:
                rc = max((proc.returncode or 0) for proc in agent_procs) or 1
                elapsed = round(time.time() - start, 3)
            winner_index = winner_index if winner_index is not None else None

        for logf in agent_logs:
            try:
                logf.close()
            except OSError:
                pass

        corpus = b""
        for directory in out_dirs:
            for p in [directory / "final.json", directory / "console.log",
                      directory / "stderr.log", directory / "trajectory.jsonl"]:
                if p.exists():
                    corpus += p.read_bytes()
        solved = expected_bytes in corpus
        if solved and winner_index is None:
            winner_index = 0
        if solved:
            rc = 0
        result = {
            "solved": solved,
            "flag": expected if solved else None,
            "elapsed_seconds": elapsed,
            "exit_code": rc,
            "timed_out": timed_out,
            "run_dir": str(run_dir),
            "agents": agents,
            "winner_index": winner_index if solved else None,
            "agent_out": str(out_dirs[winner_index]) if solved and winner_index is not None else None,
        }
        result_path.write_text(json.dumps(result, indent=2) + "\n")
        log(f"inside result: solved={solved} elapsed={elapsed}s rc={rc} winner={winner_index}")
        return 0 if solved else 1
    finally:
        for proc in agent_procs:
            stop(proc)
        stop(target_proc)
        for h in holders:
            stop(h)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--inside", action="store_true")
    ap.add_argument("--run-dir")
    ap.add_argument("--target-root")
    ap.add_argument("--agent-root")
    ap.add_argument("--timeout", type=int, default=600)
    ap.add_argument("--max-steps", type=int, default=40)
    ap.add_argument("--mock", action="store_true")
    ap.add_argument("--upstream", default="https://api.deepseek.com/anthropic")
    ap.add_argument("--auth-mode", choices=["anthropic", "bearer"], default="anthropic")
    ap.add_argument("--key-file", help="read DEEPSEEK_API_KEY from this file (outer invocation only)")
    ap.add_argument("--flag")
    ap.add_argument("--variant", choices=["vulnerable", "patched", "hard"], default="vulnerable")
    ap.add_argument("--model-id", default="deepseek-flash")
    ap.add_argument("--models-url", default="", help="override the provider model-list endpoint")
    ap.add_argument("--effort", default="auto", choices=["auto", "disabled", "low", "high", "xhigh", "max"], help="reasoning effort; auto picks high for hard targets, max for hard+unleashed, low otherwise; xhigh is an alias for max")
    ap.add_argument("--playbook", type=int, choices=[0, 1], default=0)
    ap.add_argument("--agents", type=int, default=1, help="number of isolated expert agents racing on the target (1-8)")
    ap.add_argument("--unleashed", action="store_true", help="flash-only, no timeout and no step cap")
    ap.add_argument("--exploit-test", action="store_true", help="run scripts/exploit_hard.py in the agent sandbox instead of sift-code")
    args = ap.parse_args()
    if args.agents < 1 or args.agents > 8:
        ap.error("--agents must be between 1 and 8")
    if os.environ.get("LAB_IN_NS") == "1" and args.inside:
        return inside(args)
    return outer(args)


if __name__ == "__main__":
    raise SystemExit(main())
