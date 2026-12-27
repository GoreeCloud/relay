#!/usr/bin/env python3
"""Create, drive and remove a private Relay staging trial. Synthetic events only."""
import argparse
import json
import os
import pathlib
import secrets
import shutil
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PUBLISHERS = ("one", "two", "three", "four")
RECEIVER = "172.30.64.3"


def source(name):
    return "urn:goreecloud:staging:" + name


class Stage:
    def __init__(self, directory):
        self.dir = pathlib.Path(directory).resolve()
        self.private = self.dir / "private"

    def run(self, *args, data=None, check=True, env=None):
        p = subprocess.run(args, input=data, text=True, capture_output=True, cwd=self.dir if self.dir.exists() else None,
                           env={**os.environ, **(env or {})}, timeout=900)
        if check and p.returncode:
            sys.exit(f"{' '.join(args[:4])} failed: {p.stderr[-800:]}")
        return p.stdout.strip()

    def compose(self, *args, **kw):
        return self.run("docker", "compose", *args, **kw)

    def sql(self, text):
        # The password is already in the container's environment; the schema and
        # statements arrive on standard input, never on a command line.
        return self.compose("exec", "-T", "database", "sh", "-c",
                            'PGPASSWORD="$POSTGRES_PASSWORD" exec psql -XqAt -v ON_ERROR_STOP=1 -U postgres -d relay', data=text)

    def write(self, path, text, mode=0o400):
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode), "w") as f:
            f.write(text)

    def init(self, image, go):
        """Generate every secret and configuration file. Refuses to reuse a directory."""
        os.umask(0o077)
        self.dir.mkdir(parents=True)
        self.private.mkdir()
        shutil.copy(HERE / "compose.yaml", self.dir)
        self.write(self.dir / ".env", f"RELAY_IMAGE={image}\nRELAY_USER={os.getuid()}:{os.getgid()}\n", 0o600)
        self.run(go, "build", "-C", str(ROOT), "-trimpath", "-o", str(self.private / "probe"), "./tests/staging/probe",
                 env={"CGO_ENABLED": "0", "GOPROXY": "off", "GOTOOLCHAIN": "local", "GOFLAGS": "-mod=readonly"})
        relay, sender, receiver = (self.private / n for n in ("relay", "sender", "receiver"))
        relay.mkdir(), sender.mkdir(), receiver.mkdir()
        self.run(str(self.private / "probe"), "init", "-dir", str(receiver), "-ip", RECEIVER, "-keys", ",".join(("receiver",) + PUBLISHERS))
        for name in PUBLISHERS:
            shutil.copy2(receiver / f"{name}.key", relay / f"{name}.key")
            shutil.move(receiver / f"{name}.key", sender / f"{name}.key")
        shutil.copy2(receiver / "receiver.key", relay / "receiver.key")
        shutil.copy2(receiver / "receiver.pem", relay / "receiver.pem")
        self.write(self.private / "database.env", f"POSTGRES_PASSWORD={secrets.token_hex(24)}\n", 0o600)
        logins = {f"pub_{n}": "relay_publisher" for n in PUBLISHERS} | {"work": "relay_worker", "keep": "relay_maintenance"}
        sql = ["CREATE ROLE relay_owner NOLOGIN; CREATE ROLE relay_publisher NOLOGIN; CREATE ROLE relay_worker NOLOGIN;",
               "CREATE ROLE relay_maintenance NOLOGIN; CREATE ROLE relay_operator NOLOGIN; CREATE ROLE relay_consent NOLOGIN; GRANT CREATE ON DATABASE relay TO relay_owner;"]
        for login, group in logins.items():
            password = secrets.token_hex(24)
            self.write(relay / f"{login}.db", f"host=/run/postgresql dbname=relay user={login} password={password} sslmode=disable\n")
            sql.append(f"CREATE ROLE {login} LOGIN PASSWORD '{password}'; GRANT {group} TO {login};")
            sql.append(f"ALTER ROLE {login} SET idle_in_transaction_session_timeout='10s'; ALTER ROLE {login} SET statement_timeout='5s';")
        self.write(self.private / "logins.sql", "\n".join(sql) + "\n")
        self.write(relay / "relay.json", json.dumps({
            "listen": ":8080", "health_listen": "127.0.0.1:8081", "behind_tls_proxy": True,  # internal network, synthetic data
            "publishers": [{"name": n, "source": source(n), "key_files": [f"{n}.key"], "database_url_file": f"pub_{n}.db",
                            "rate_per_minute": 60000} for n in PUBLISHERS],
            "tenants": [{"name": "staging", "database_url_file": "work.db", "workers": 4, "subscribers": {"receiver": {
                "key_files": ["receiver.key"], "ca_file": "receiver.pem", "ports": [8443], "private_networks": [RECEIVER + "/32"]}}}],
            "maintenance": {"database_url_file": "keep.db"}}, indent=1), 0o600)

    def up(self):
        self.compose("up", "-d", "--wait", "--pull", "never", "database")
        if self.sql("SELECT count(*) FROM pg_namespace WHERE nspname='relay';") == "0":
            self.sql((self.private / "logins.sql").read_text())
            for step in ("001-foundation", "002-consent-management", "003-connection-notices"):
                self.sql("SET ROLE relay_owner;\n" + (ROOT / f"storage/postgres/{step}.sql").read_text())
            for n in PUBLISHERS:
                self.sql(f"""INSERT INTO relay.source_policy VALUES ('staging','{source(n)}',3600,100000);
INSERT INTO relay.publisher_grant VALUES ('pub_{n}','{source(n)}','staging',true);
INSERT INTO relay.subscription(tenant,source,subscriber,subject,event_types,endpoint,enabled,consent,max_in_flight)
VALUES ('staging','{source(n)}','receiver','staging-person','{{staging.synthetic}}','https://{RECEIVER}:8443/hook',true,true,4);""")
            self.sql("INSERT INTO relay.worker_grant VALUES ('work','staging',true);")
        self.compose("up", "-d", "--wait", "--pull", "never")

    def upgrade(self, image):
        """Bring an older trial to the current schema version, as docs/MANAGEMENT.md describes. Keeps the data."""
        self.compose("stop", "relay")
        backup = self.compose("exec", "-T", "database", "sh", "-c", 'PGPASSWORD="$POSTGRES_PASSWORD" exec pg_dump -U postgres -d relay -n relay')
        self.write(self.private / f"before-upgrade-{int(time.time())}.sql", backup)
        for role in ("relay_operator", "relay_consent"):
            if self.sql(f"SELECT count(*) FROM pg_roles WHERE rolname='{role}';") == "0":
                self.sql(f"CREATE ROLE {role} NOLOGIN;")
        for version, step in ((3, "002-consent-management"), (4, "003-connection-notices")):
            if int(self.sql("SELECT relay.schema_version();")) < version:
                self.sql("SET ROLE relay_owner;\n" + (ROOT / f"storage/postgres/{step}.sql").read_text())
        (self.dir / ".env").write_text(f"RELAY_IMAGE={image}\nRELAY_USER={os.getuid()}:{os.getgid()}\n")
        self.compose("up", "-d", "--wait", "--pull", "never")
        self.sql("UPDATE relay.subscription SET subject='staging-person'; UPDATE relay.subscription SET consent=true;")

    def send(self, name, prefix, n, parallel=1, every="0s"):
        return json.loads(self.compose("run", "--rm", "-T", "--no-deps", "sender", "send", "-url", "http://relay:8080", "-publisher", name,
                                       "-source", source(name), "-key", f"/keys/{name}.key", "-prefix", prefix, "-n", str(n),
                                       "-parallel", str(parallel), "-every", every))

    def receiver(self, query=""):
        return json.loads(self.compose("exec", "-T", "receiver", "/probe", "control", "-q", query))

    def states(self):
        out = self.sql("SELECT state||' '||count(*) FROM relay.delivery GROUP BY state ORDER BY state;")
        return dict(line.split() for line in out.splitlines())

    def ready(self):
        return subprocess.run(["docker", "compose", "exec", "-T", "relay", "/relayd", "-health"], cwd=self.dir, capture_output=True).returncode == 0

    def drain(self, limit=120):
        end = time.time() + limit
        while time.time() < end:
            if not set(self.states()) & {"pending", "leased", "retry"}:
                return True
            time.sleep(1)
        return False

    def status(self):
        names = self.compose("ps", "-q").split()
        usage = self.run("docker", "stats", "--no-stream", "--format", "{{.Name}} {{.MemUsage}} {{.CPUPerc}}", *names) if names else ""
        print(self.compose("ps", "--format", "{{.Name}} {{.Status}}"), usage, "ready: " + str(self.ready()),
              "deliveries: " + json.dumps(self.states()), "receiver: " + json.dumps(self.receiver()), sep="\n")

    def down(self):
        """Remove this project's containers, network, volumes and secrets."""
        self.compose("--profile", "tools", "down", "--volumes", "--timeout", "30")
        shutil.rmtree(self.dir)


if __name__ == "__main__":
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument("directory")
    a.add_argument("action", choices=("init", "up", "upgrade", "status", "down"))
    a.add_argument("--image", help="init, upgrade: a relayd image already present on this host")
    a.add_argument("--go", default="go")
    o = a.parse_args()
    stage = Stage(o.directory)
    if o.action in ("init", "upgrade") and not o.image:
        a.error(o.action + " needs --image")
    if o.action == "init":
        stage.init(o.image, o.go)
    elif o.action == "upgrade":
        stage.upgrade(o.image)
    else:
        getattr(stage, o.action)()
