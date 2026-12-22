#!/usr/bin/env python3
"""Disposable PostgreSQL contract test; no production credentials or host mounts."""
import concurrent.futures
import json
import os
import pathlib
import subprocess
import time
import uuid

# Reviewed immutable images only; select with RELAY_POSTGRES_MAJOR.
IMAGES = {
    "16": "postgres@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d",
    "18": "postgres@sha256:0115267ab5a509022df9319c77be365cef335adb71556c75f60f5360ee247e71",
}
MAJOR = os.environ.get("RELAY_POSTGRES_MAJOR", "16")
IMAGE = IMAGES[MAJOR]
ROOT = pathlib.Path(__file__).resolve().parents[2]
name = "relay-fixture-" + uuid.uuid4().hex[:12]
cid = None
def docker(*args, data=None, check=True):
    return subprocess.run(["docker", *args], input=data, text=True, capture_output=True,
                          check=check, timeout=45)
def sql(q, user="postgres", error=None):
    p = docker("exec", "-i", cid, "psql", "-X", "-qAt", "-v", "ON_ERROR_STOP=1",
               "-v", "VERBOSITY=verbose", "-U", user, "-d", "postgres",
               data="SET statement_timeout='10s';\n"+q, check=False)
    if error:
        assert p.returncode and error in p.stderr, (error,p.returncode,p.stderr[-500:])
        return ""
    assert p.returncode == 0, p.stderr[-1000:]
    return p.stdout.strip()
def ready():
    for _ in range(50):
        if docker("exec",cid,"sh","-c",'test "$(cat /proc/1/comm)" = postgres',check=False).returncode==0 and docker("exec",cid,"pg_isready","-U","postgres",check=False).returncode==0:
            if docker("exec",cid,"psql","-XAt","-U","postgres","-c","SELECT 1",check=False).returncode==0:
                return
        time.sleep(.3)
    raise RuntimeError("disposable PostgreSQL did not become ready")
def payload(key,source="urn:example:source",data=None):
    return json.dumps({"specversion":"1.0","source":source,"id":key,"type":"example.created",
                       "data":data},separators=(",",":")).encode()
def pub(body,user="pub_a",source="urn:example:source",error=None):
    return sql("SELECT event_id,duplicate FROM relay.publish('"+source+"',decode('"+body.hex()+"','hex'));",user,error)
def claim(user="worker_a",tenant="a",seconds=60):
    return sql("SELECT event_id,generation,attempt,event_key FROM relay.claim('"+tenant+"',"+str(seconds)+");",user)
def finish(row,user="worker_a",tenant="a",accepted="true",retry=1,error=None):
    i,g,*_=row.split("|")
    return sql(f"SELECT relay.finish('{tenant}',{i},{g},{accepted},{retry});",user,error)
def publish_after_snapshot(level,first,second,source):
    """Commit `first` while a second session at `level` already holds a snapshot."""
    cmd=["docker","exec","-i",cid,"psql","-X","-qAt","-v","ON_ERROR_STOP=1","-v","VERBOSITY=verbose",
         "-U","pub_a","-d","postgres"]
    late=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    late.stdin.write("BEGIN ISOLATION LEVEL "+level+";\nSELECT 'snapshot';\n"); late.stdin.flush()
    assert late.stdout.readline().strip()=="snapshot"
    winner=pub(first,source=source)
    out,_=late.communicate("SELECT event_id,duplicate FROM relay.publish('"+source+"',decode('"+second.hex()+"','hex'));\nCOMMIT;\n",timeout=30)
    return winner,out
def main():
    global cid
    cid = docker("run","-d","--pull=never","--name",name,"--label","org.goreecloud.fixture=relay",
                 "--network","none","--memory","256m","--cpus","1","--pids-limit","128",
                 "-e","POSTGRES_HOST_AUTH_METHOD=trust",IMAGE,
                 "-c","listen_addresses=","-c","max_connections=20").stdout.strip()
    try:
        ready()
        assert int(sql("SHOW server_version_num;"))//10000==int(MAJOR)
        sql("""CREATE ROLE relay_owner NOLOGIN; CREATE ROLE relay_publisher NOLOGIN;
CREATE ROLE relay_worker NOLOGIN; CREATE ROLE pub_a LOGIN; CREATE ROLE pub_b LOGIN;
CREATE ROLE denied LOGIN; CREATE ROLE worker_a LOGIN; CREATE ROLE worker_a2 LOGIN;
CREATE ROLE worker_b LOGIN;
GRANT relay_publisher TO pub_a,pub_b,denied;
GRANT relay_worker TO worker_a,worker_a2,worker_b;
GRANT CREATE ON DATABASE postgres TO relay_owner;""")
        sql("SET ROLE relay_owner;\n"+(ROOT/"storage/postgres/001-foundation.sql").read_text())
        sql("""INSERT INTO relay.source_policy VALUES ('a','urn:example:source',300,20),('b','urn:example:source',300,20),
 ('a','urn:example:quota',60,1),('a','urn:example:race',60,3);
INSERT INTO relay.publisher_grant VALUES ('pub_a','urn:example:source','a',true),('pub_b','urn:example:source','b',true),
 ('pub_a','urn:example:quota','a',true),('pub_a','urn:example:race','a',true),('denied','urn:example:source','a',false);
INSERT INTO relay.worker_grant VALUES ('worker_a','a',true),('worker_a2','a',true),('worker_b','b',true);""")
        assert sql("SELECT rolsuper,rolcreaterole,rolbypassrls FROM pg_roles WHERE rolname='relay_owner';")=="f|f|f"
        first=pub(payload("one")); assert first.endswith("|f")
        assert pub(payload("one"))==first.replace("|f","|t")
        pub(payload("one",data=2),error="23505")
        other=pub(payload("one"),"pub_b"); assert other.split("|")[0]!=first.split("|")[0]
        pub(payload("denied"),"denied",error="42501")
        pub(payload("bad","urn:example:other"),error="22023")
        pub(b'{"specversion":"1.0","source":"urn:example:source","id":"x","id":"y","type":"x"}',error="22023")
        pub(b"["*40+b"0"+b"]"*40,error="22023")
        nested=0
        for _ in range(35): nested=[nested]
        pub(payload("deep",data=nested),error="22023")
        pub(b"x"*65537,error="22023")
        pub(b"\xff",error="22023")
        def attrs(**extra):
            return json.dumps({"specversion":"1.0","source":"urn:example:source","id":"attr","type":"t",**extra},
                              ensure_ascii=False).encode()
        for bad in ({"id":""},{"id":" x"},{"id":"x\t"},{"id":"x\n"},{"id":7},{"id":"\u00e9"*129},{"type":" t"},
                    {"type":None},{"specversion":"0.3"},{"data":1,"data_base64":"eA=="},{"time":None},{"time":5},
                    {"time":"yesterday"},{"time":"2026-02-30T00:00:00Z"},{"time":"2026-01-01T24:00:00Z"},
                    {"time":"2026-01-01 00:00:00Z"},{"time":"2026-01-01T00:00:00"}):
            pub(attrs(**bad),error="22023")
        for n,good in enumerate(({"time":"2026-12-22T11:30:00Z"},{"time":"2024-02-29T23:59:59.123456789-06:00"},
                                 {"id":"\u00e9"*128})):
            assert pub(attrs(**{"id":"good-"+str(n),**good})).endswith("|f")
        assert sql("DELETE FROM relay.event WHERE event_key LIKE 'good-%' OR event_key LIKE '\u00e9%' RETURNING 1;").split()==["1"]*3
        pub(payload("q","urn:example:quota"),source="urn:example:quota")
        pub(payload("q2","urn:example:quota"),source="urn:example:quota",error="54000")
        sql("SELECT body FROM relay.event;","pub_a","42501")
        sql("SELECT * FROM relay.claim('a',1);","pub_a","42501")
        sql("SELECT * FROM relay.claim('b',1);","worker_a","42501")
        sql("SELECT relay.purge_expired();","worker_a","42501")
        print("PASS scope, malformed body, duplicate conflict, quota and direct access",flush=True)
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            rows=list(pool.map(lambda _:pub(payload("race")),range(6)))
        assert len({r.split("|")[0] for r in rows})==1 and sum(r.endswith("|f") for r in rows)==1
        assert sql("SELECT count(*) FROM relay.event e JOIN relay.outbox o ON o.event_id=e.id WHERE e.event_key='race';")=="1"
        body=payload("rollback").hex()
        sql("BEGIN; SELECT * FROM relay.publish('urn:example:source',decode('"+body+"','hex')); ROLLBACK;","pub_a")
        assert sql("SELECT count(*) FROM relay.event WHERE event_key='rollback';")=="0"
        assert sql("SELECT count(*) FROM relay.event e LEFT JOIN relay.outbox o ON o.event_id=e.id WHERE o.event_id IS NULL;")=="0"
        # A non-owner may SET ROLE to its capability group, but the session identity is stable.
        sql("SET ROLE relay_publisher; SELECT * FROM relay.publish('urn:example:source',decode('00','hex'));","denied","42501")
        # Concurrent distinct events never exceed the source quota.
        race="urn:example:race"
        def attempt(n):
            body=payload("r"+str(n),race).hex()
            p=docker("exec","-i",cid,"psql","-XqAt","-v","VERBOSITY=verbose","-U","pub_a","-d","postgres",
                     data="SELECT duplicate FROM relay.publish('"+race+"',decode('"+body+"','hex'));",check=False)
            return "accepted" if p.stdout.strip()=="f" else "quota" if "54000" in p.stderr else p.stderr
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results=sorted(pool.map(attempt,range(8)))
        assert results==["accepted"]*3+["quota"]*5,results
        # A snapshot older than the winning commit must not defeat quota or deduplication.
        for level in ("REPEATABLE READ","SERIALIZABLE"):
            sql("DELETE FROM relay.event WHERE source='"+race+"';")
            for n in range(2): pub(payload("fill"+str(n),race),source=race)
            _,out=publish_after_snapshot(level,payload("last",race),payload("over",race),race)
            assert "25001" in out,out
            assert sql("SELECT count(*) FROM relay.event WHERE source='"+race+"';")=="3"
        winner,out=publish_after_snapshot("READ COMMITTED",payload("fill0",race),payload("fill0",race),race)
        assert winner.endswith("|t") and out.strip()==winner,(winner,out)
        sql("DELETE FROM relay.event WHERE source='"+race+"';")
        print("PASS concurrent duplicate, quota race, stale snapshot refusal and transaction rollback",flush=True)
        a=claim(seconds=1); assert a.endswith("|one")
        b=claim("worker_b","b"); assert b.endswith("|one")
        finish(a,"worker_a2",error="42501")
        finish(a,"worker_b","b",error="42501")
        assert finish(b,"worker_b","b")=="accepted"
        time.sleep(1.2)
        a2=claim("worker_a2"); assert a2.split("|")[0]==a.split("|")[0] and a2.split("|")[1]=="2"
        finish(a,error="42501")
        assert finish(a2,"worker_a2",accepted="false")=="retry"
        sql("UPDATE relay.outbox SET available_at=clock_timestamp()-interval '1 day' WHERE event_id="+a2.split("|")[0]+";")
        a3=claim(); assert a3.split("|")[:2]==[a2.split("|")[0],"3"]
        # Same worker, different generation: must deny independently of worker identity.
        finish(a,error="42501")
        sql("UPDATE relay.worker_grant SET enabled=false WHERE principal='worker_a' AND tenant='a';")
        finish(a3,error="42501")
        sql("SELECT * FROM relay.claim('a',1);","worker_a","42501")
        sql("UPDATE relay.worker_grant SET enabled=true WHERE principal='worker_a' AND tenant='a';")
        assert finish(a3)=="accepted"
        finish(a3,error="42501")
        # Source grant withdrawal is effective on the next operation.
        sql("UPDATE relay.publisher_grant SET enabled=false WHERE principal='pub_a' AND source='urn:example:source';")
        pub(payload("revoked"),error="42501")
        sql("UPDATE relay.publisher_grant SET enabled=true WHERE principal='pub_a' AND source='urn:example:source';")
        # Claim distinct deliveries under competing workers.
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            c,d=list(pool.map(lambda u:claim(u),["worker_a","worker_a2"]))
        assert c and d and c.split("|")[0]!=d.split("|")[0]
        assert finish(c)=="accepted"; assert finish(d,"worker_a2")=="accepted"
        # Recover an exhausted lease and expire/purge an old record.
        ex=pub(payload("exhausted")).split("|")[0]
        sql("UPDATE relay.outbox SET state='leased',attempts=5,generation=5,worker='worker_a',lease_until=clock_timestamp()-interval '1 second' WHERE event_id="+ex+";")
        assert sql("SELECT relay.reap('a');","worker_a")=="1"
        assert sql("SELECT state FROM relay.outbox WHERE event_id="+ex+";")=="failed"
        old=pub(payload("old")).split("|")[0]
        sql("UPDATE relay.event SET accepted_at=clock_timestamp()-interval '2 days',expires_at=clock_timestamp()-interval '25 hours',purge_at=clock_timestamp()-interval '1 hour' WHERE id="+old+";")
        assert sql("SELECT relay.reap('a');","worker_a")=="1"
        assert sql("SELECT state FROM relay.outbox WHERE event_id="+old+";")=="expired"
        assert sql("SET ROLE relay_owner; SELECT relay.purge_expired();")=="1"
        assert sql("SELECT count(*) FROM relay.outbox WHERE event_id="+old+";")=="0"
        print("PASS lease fencing, scope, retries, revocation, competing claims, reaping and retention",flush=True)
        committed=pub(payload("survives"))
        # Exact disposable container, same anonymous data volume; abrupt termination.
        docker("kill","--signal","KILL",cid)
        docker("start",cid); ready()
        assert pub(payload("survives"))==committed.replace("|f","|t")
        assert sql("SELECT count(*) FROM relay.outbox WHERE event_id="+committed.split("|")[0]+";")=="1"
        print("PASS abrupt restart and durable event/outbox recovery",flush=True)
    finally:
        if cid:
            # Only the exact container created by this process, including its anonymous volume.
            result=docker("rm","-f","-v",cid,check=False)
            if result.returncode!=0:
                raise RuntimeError("fixture cleanup failed: "+cid)
            assert docker("inspect",cid,check=False).returncode!=0
            print("PASS disposable container cleanup",flush=True)
if __name__=="__main__":
    main()
