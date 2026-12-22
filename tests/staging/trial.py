#!/usr/bin/env python3
"""Exercise a running staging trial and print measurements as JSON lines."""
import concurrent.futures
import json
import subprocess
import sys
import threading
import time

from stage import PUBLISHERS, ROOT, Stage, source

FAILED = []


def report(step, ok, **facts):
    if not ok:
        FAILED.append(step)
    print(json.dumps({"step": step, "ok": bool(ok), **facts}), flush=True)


def host_is_safe():
    with open("/proc/meminfo") as f:
        available = next(int(line.split()[1]) for line in f if line.startswith("MemAvailable"))
    used = int(subprocess.run(["df", "--output=pcent", "/"], capture_output=True, text=True).stdout.split()[-1].rstrip("%"))
    sick = subprocess.run(["docker", "ps", "--filter", "health=unhealthy", "--format", "{{.Names}}"], capture_output=True, text=True).stdout.split()
    if available < 4 * 1024 * 1024 or used >= 80 or sick:
        sys.exit(json.dumps({"stopped": "host limit reached", "available_kb": available, "disk_percent": used, "unhealthy": sick}))


def wait(what, ok, limit=60):
    began = time.time()
    while time.time() - began < limit:
        if ok():
            return round(time.time() - began, 1)
        time.sleep(.5)
    FAILED.append(what)
    return None


def clear(s):
    """Synthetic events only; makes room under the per-source quota."""
    s.sql("DELETE FROM relay.event;")
    s.receiver("status=204&reset=1")


def delivery(s):
    clear(s)
    sent = s.send("one", "basic", 50, every="20ms")
    drained = s.drain()
    r = s.receiver()
    report("delivery", drained and sent["results"] == {"202 accepted": 50} and r["events"] == 50 and not r["repeated"] and not r["unverifiable"], sent=sent, receiver=r)
    out = json.loads(s.compose("run", "--rm", "-T", "--no-deps", "sender", "send", "-url", "http://relay:8080", "-publisher", "two",
                               "-source", source("two"), "-key", "/keys/one.key", "-prefix", "forged", "-n", "1"))
    report("wrong key refused", out["results"] == {"401 unauthorized": 1}, results=out["results"])
    out = json.loads(s.compose("run", "--rm", "-T", "--no-deps", "sender", "send", "-url", "http://1.1.1.1", "-publisher", "one",
                               "-source", source("one"), "-key", "/keys/one.key", "-prefix", "out", "-n", "1"))
    report("no route out", out["results"] == {"unreachable": 1}, results=out["results"])


def withdrawal(s):
    clear(s)
    s.receiver("status=503")
    s.send("two", "held", 10)
    wait("first attempts", lambda: s.receiver()["refused"] >= 10)
    s.sql(f"UPDATE relay.subscription SET consent=false WHERE source='{source('two')}';")
    s.receiver("status=204&reset=1")
    s.sql("UPDATE relay.delivery SET available_at=now() WHERE state='retry';")
    time.sleep(5)
    blocked = s.receiver()["events"] == 0
    s.sql(f"UPDATE relay.subscription SET consent=true WHERE source='{source('two')}';")
    took = wait("closed as withdrawn", lambda: s.states() == {"withdrawn": "10"}, 90)
    s.send("two", "fresh", 5)
    s.drain()
    r = s.receiver()
    report("withdrawal", blocked and took is not None and r["events"] == 5, seconds_to_close=took, receiver=r)


def outage(s):
    clear(s)
    s.compose("kill", "-s", "KILL", "database")
    noticed = wait("not ready", lambda: not s.ready())
    during = s.send("three", "outage", 3)
    s.compose("up", "-d", "--wait", "--pull", "never", "database")
    recovered = wait("ready again", s.ready)
    after = s.send("three", "outage", 3)
    drained = s.drain()
    r = s.receiver()
    report("database outage", drained and set(during["results"]) == {"503 unavailable"} and after["results"] == {"202 accepted": 3} and r["events"] == 3,
           noticed_seconds=noticed, recovered_seconds=recovered, during=during["results"], after=after["results"], receiver=r)


def restart(s):
    clear(s)
    with concurrent.futures.ThreadPoolExecutor(1) as pool:
        job = pool.submit(s.send, "four", "restart", 300, 2, "30ms")
        time.sleep(3)
        began = time.time()
        s.compose("restart", "relay")
        took = round(time.time() - began, 1)
        first = job.result()
    wait("relay ready", s.ready)
    # A sender repeats what was not acknowledged; identical IDs, new bytes only in
    # the time field, so already accepted ones answer 409 here.
    second = s.send("four", "restart", 300, 2)
    drained = s.drain()
    r = s.receiver()
    lost = 300 - r["events"]
    report("relay restart under load", drained and lost == 0, restart_seconds=took, first=first["results"], second=second["results"], receiver=r)


def load(s, step="load", history=0):
    if not history:
        clear(s)
    s.receiver("reset=1")
    host_is_safe()
    peak, stop = {}, threading.Event()

    def sample():
        ids = s.compose("ps", "-q").split()
        while not stop.is_set():
            for line in s.run("docker", "stats", "--no-stream", "--format", "{{.Name}}|{{.MemUsage}}|{{.CPUPerc}}", *ids).splitlines():
                name, memory, cpu = line.split("|")
                p = peak.setdefault(name.rsplit("-", 2)[1], {"mib": 0, "cpu_percent": 0})
                value, unit = float("".join(c for c in memory.split(" /")[0] if c in "0123456789.")), memory.split(" /")[0].lstrip("0123456789.")
                p["mib"] = max(p["mib"], value / 1024 if unit == "KiB" else value * 1024 if unit == "GiB" else value)
                p["cpu_percent"] = max(p["cpu_percent"], float(cpu.rstrip("%")))
    sampler = threading.Thread(target=sample)
    sampler.start()
    began = time.time()
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        sent = list(pool.map(lambda n: s.send(n, step.replace(" ", "-"), 900, 4), PUBLISHERS))
    accepted = time.time() - began
    drained = s.drain(240)
    delivered = time.time() - began
    stop.set()
    sampler.join()
    r = s.receiver()
    ok = drained and all(x["results"] == {"202 accepted": 900} for x in sent) and r["events"] == 3600 and not r["repeated"]
    report(step, ok, events=3600, already_stored=history, accept_seconds=round(accepted, 1), deliver_seconds=round(delivered, 1), accepted_per_second=round(3600 / accepted, 1),
           delivered_per_second=round(3600 / delivered, 1), publishers=sent, receiver=r, peak=peak)
    size = s.sql("SELECT pg_size_pretty(pg_total_relation_size('relay.event')+pg_total_relation_size('relay.delivery'));")
    report("stored", True, size=size)
    host_is_safe()


def load_again(s):
    """The same load on top of the first one's finished deliveries."""
    load(s, "load with history", 3600)


def quota(s):
    where = f"WHERE source='{source('one')}'"
    s.sql(f"UPDATE relay.source_policy SET max_events=retained+5 {where};")
    over = s.send("one", "over", 6)
    s.sql(f"UPDATE relay.source_policy SET max_events=100000 {where};")
    s.drain()
    report("source quota", over["results"] == {"202 accepted": 5, "429 quota_exhausted": 1}, results=over["results"])


def restore(s):
    """Rehearse docs/SERVER.md in a second, temporary database."""
    dump = s.compose("exec", "-T", "database", "sh", "-c", 'PGPASSWORD="$POSTGRES_PASSWORD" exec pg_dump -U postgres -d relay -n relay')
    before = s.sql("SELECT count(*) FROM relay.event;")
    name = "goreecloud-relay-staging-restore"
    image = s.run("docker", "inspect", "-f", "{{.Config.Image}}", s.compose("ps", "-q", "database"))
    began = time.time()
    s.run("docker", "run", "-d", "--pull=never", "--name", name, "--network", "none", "--memory", "256m", "--cpus", "0.5", "--pids-limit", "128",
          "--label", "com.docker.compose.project=goreecloud-relay-staging", "-e", "POSTGRES_HOST_AUTH_METHOD=trust", "-e", "POSTGRES_DB=relay", image, "-c", "listen_addresses=")
    try:
        def sql(q):
            return s.run("docker", "exec", "-i", name, "psql", "-XqAt", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", "relay", data=q)
        wait("restore database", lambda: subprocess.run(["docker", "exec", name, "sh", "-c", 'test "$(cat /proc/1/comm)" = postgres && psql -XqAt -U postgres -d relay -c "SELECT 1"'], capture_output=True).returncode == 0)
        sql((s.private / "logins.sql").read_text())
        sql(dump)
        alive = sql("SELECT count(*) FROM relay.subscription WHERE enabled AND consent;")
        sql("SET ROLE relay_owner;\n" + (ROOT / "storage/postgres/after-restore.sql").read_text())
        locked = sql("SELECT (SELECT count(*) FROM relay.subscription WHERE enabled)+(SELECT count(*) FROM relay.publisher_grant WHERE enabled)+(SELECT count(*) FROM relay.worker_grant WHERE enabled);")
        after = sql("SELECT count(*) FROM relay.event;")
        report("backup and restore", after == before and alive == "4" and locked == "0", events_before=before, events_after=after,
               active_in_backup=alive, active_after_lockdown=locked, seconds=round(time.time() - began, 1), dump_mib=round(len(dump) / 2**20, 1))
    finally:
        s.run("docker", "rm", "-f", "-v", name)


if __name__ == "__main__":
    stage = Stage(sys.argv[1])
    for step in (delivery, withdrawal, outage, restart, load, load_again, quota, restore):
        host_is_safe()
        step(stage)
    clear(stage)
    print(json.dumps({"failed": FAILED}))
    sys.exit(bool(FAILED))
