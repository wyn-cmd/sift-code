"""Nornir runner for sift-code that reads one JSON request file & prints one JSON answer.

The host decides which devices, addresses, & operations are allowed, while this file only carries them out. Credentials arrive in the environment, never in the request.
"""
import json
import os
import sys


def main():
    with open(sys.argv[1], encoding="utf-8") as f:
        req = json.load(f)
    action = req["action"]
    if action == "inventory":
        out = inventory(req["inventory_dir"])
    else:
        out = run(req, action)
    json.dump(out, sys.stdout, default=str)


def init(host_file, group_file, defaults_file, workers):
    from nornir import InitNornir

    return InitNornir(
        runner={"plugin": "threaded", "options": {"num_workers": workers}},
        inventory={"plugin": "SimpleInventory", "options": {
            "host_file": host_file, "group_file": group_file, "defaults_file": defaults_file}},
        logging={"enabled": False},
    )


def inventory(d):
    empty = os.path.join(os.environ["SIFT_NORNIR_WORK"], "empty.yaml")  # d holds only the files the host vetted
    with open(empty, "w", encoding="utf-8") as f:
        f.write("{}\n")
    pick = lambda name: os.path.join(d, name) if os.path.exists(os.path.join(d, name)) else empty
    nr = init(os.path.join(d, "hosts.yaml"), pick("groups.yaml"), pick("defaults.yaml"), 1)
    hosts = []
    for name, h in nr.inventory.hosts.items():
        params = h.get_connection_parameters("napalm")
        extras = (params.extras or {}).get("optional_args") or {}
        hosts.append({"name": name, "hostname": params.hostname or name, "port": params.port,
                      "platform": params.platform, "optional_args": extras})
    return {"hosts": hosts}


def run(req, action):
    work = os.environ["SIFT_NORNIR_WORK"]
    hosts = {}
    for d in req["devices"]:
        hosts[d["name"]] = {"hostname": d["address"], "port": d.get("port") or None, "platform": d["platform"],
                            "connection_options": {"napalm": {"extras": {"optional_args": d.get("optional_args") or {}}}}}
    host_file, empty = os.path.join(work, "hosts.json"), os.path.join(work, "empty.json")
    with open(host_file, "w", encoding="utf-8") as f:
        json.dump(hosts, f)
    with open(empty, "w", encoding="utf-8") as f:
        f.write("{}")
    nr = init(host_file, empty, empty, min(len(hosts), 5))
    secret = os.environ.get("SIFT_NORNIR_SECRET_VALUE", "")
    for h in nr.inventory.hosts.values():
        h.username = os.environ.get("SIFT_NORNIR_USERNAME_VALUE", "")
        h.password = os.environ.get("SIFT_NORNIR_PASSWORD_VALUE", "")
        if secret:
            h.connection_options["napalm"].extras["optional_args"]["secret"] = secret
    task = {"get": get_task, "diff": diff_task, "commit": commit_task}[action]
    results = nr.run(task=task, req=req)
    out = {}
    for name, multi in results.items():
        r = multi[0]
        err = None
        if r.failed:
            err = repr(r.exception) if r.exception is not None else str(r.result)
        out[name] = {"failed": bool(r.failed), "result": None if r.failed else r.result, "error": err}
    return {"hosts": out}


def device(task):
    return task.host.get_connection("napalm", task.nornir.config)


def get_task(task, req):
    dev = device(task)
    out = {}
    for g in req.get("getters") or []:
        out[g] = getattr(dev, g)()
    if req.get("commands"):
        out["commands"] = dev.cli(req["commands"])
    return out


def load(dev, req):
    if req["mode"] == "replace":
        dev.load_replace_candidate(config=req["config"])
    else:
        dev.load_merge_candidate(config=req["config"])


def diff_task(task, req):
    dev = device(task)
    try:
        load(dev, req)
        return dev.compare_config()
    finally:
        dev.discard_config()


def commit_task(task, req):
    dev = device(task)
    load(dev, req)
    diff = dev.compare_config()
    if diff != req["expected"].get(task.host.name, ""):
        dev.discard_config()
        return {"status": "drifted", "diff": diff}
    if not diff.strip():
        dev.discard_config()
        return {"status": "unchanged"}
    revert_in = int(req.get("revert_in") or 0)
    if revert_in <= 0:
        dev.commit_config()
        return {"status": "committed"}
    try:
        dev.commit_config(revert_in=revert_in)
    except NotImplementedError:
        dev.discard_config()
        return {"status": "no_rollback_support"}
    try:
        dev.get_facts()
        dev.confirm_commit()
    except Exception as e:  # the device rolls itself back when the commit is not confirmed
        return {"status": "unconfirmed", "error": repr(e)}
    return {"status": "confirmed"}


if __name__ == "__main__":
    main()
