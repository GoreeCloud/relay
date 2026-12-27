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
    "16": "postgres@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93",
    "18": "postgres@sha256:8b91ad9fee480dd9c050dd82285299bd6922db2a7cf19afb00fdb936ec561ce5",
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
    """delivery|generation|attempt|subscriber, plus the event key looked up by the owner."""
    row=sql("SELECT delivery_id,generation,attempt,subscriber FROM relay.claim('"+tenant+"',"+str(seconds)+");",user)
    return row and row+"|"+sql("SELECT e.event_key FROM relay.event e JOIN relay.delivery d ON d.event_id=e.id WHERE d.id="+row.split("|")[0]+";")
def prepare(row,user="worker_a",tenant="a"):
    i,g,*_=row.split("|")
    return sql(f"SELECT event_key,endpoint,encode(body,'hex'),remaining_ms BETWEEN 1 AND 300000 FROM relay.prepare('{tenant}',{i},{g});",user)
def finish(row,user="worker_a",tenant="a",outcome="accepted",retry=1,error=None):
    i,g,*_=row.split("|")
    return sql(f"SELECT relay.finish('{tenant}',{i},{g},'{outcome}',{retry});",user,error)
def subscribe(name,source,tenant,types="{*}",enabled=True,consent=True,error=None,endpoint=None,subject="person"):
    return sql(f"""INSERT INTO relay.subscription(tenant,source,subscriber,subject,event_types,endpoint,enabled,consent)
 VALUES('{tenant}','{source}','{name}','{subject}','{types}','{endpoint or 'https://'+name+'.example/hook'}',{enabled},{consent});""",error=error)
def step(name):
    sql("SET ROLE relay_owner;\n"+(ROOT/f"storage/postgres/{name}.sql").read_text())
def structure():
    dump=docker("exec",cid,"pg_dump","-U","postgres","-s","-n","relay","postgres").stdout
    return [l for l in dump.splitlines() if not l.startswith(("\\restrict","\\unrestrict"))]
def migration():
    before=structure()
    old="INSERT INTO relay.subscription(tenant,source,subscriber,event_types,endpoint,enabled,consent) VALUES('m','urn:m','%s','{*}','https://m.example',true,%s);"
    sql("INSERT INTO relay.source_policy VALUES('m','urn:m',300,10);"+old%("agreed","true")+old%("asked","false"))
    look="SELECT string_agg(subscriber||' '||consent||' '||revision,',' ORDER BY id) FROM relay.subscription;"
    step("002-consent-management")
    # Nobody is on record as having agreed, so consent does not carry over.
    assert sql(look)=="agreed false 2,asked false 1" and sql("SELECT string_agg(DISTINCT subject,',') FROM relay.subscription;")=="unassigned"
    try: step("002-consent-management")
    except AssertionError as e: assert "schema version 2" in str(e)
    else: raise AssertionError("upgrade ran twice")
    sql("UPDATE relay.subscription SET subject='person'; UPDATE relay.subscription SET consent=true WHERE subscriber='agreed';")
    step("002-consent-management.down")
    assert sql(look)=="agreed true 4,asked false 2" and sql("SELECT relay.schema_version();")=="2"
    after=structure()
    assert before==after,[l for l in set(before)^set(after)][:6]
    step("002-consent-management")
    # Version 4 asks again, because nobody was shown a description before.
    before=structure()
    sql("UPDATE relay.subscription SET subject='person'; UPDATE relay.subscription SET consent=true WHERE subscriber='agreed';")
    step("003-connection-notices")
    assert sql("SELECT string_agg(consent||' '||notice::text,',') FROM relay.subscription;")=="false {},false {}" and sql("SELECT relay.schema_version();")=="4"
    sql("UPDATE relay.subscription SET notice='"+NOTICE+"'; UPDATE relay.subscription SET consent=true WHERE subscriber='agreed';")
    step("003-connection-notices.down")
    assert sql("SELECT string_agg(consent::text,',' ORDER BY id) FROM relay.subscription;")=="true,false"
    after=structure(); assert before==after,[l for l in set(before)^set(after)][:6]
    step("003-connection-notices")
    sql("DELETE FROM relay.subscription; DELETE FROM relay.subscription_history; DELETE FROM relay.source_policy;")
NOTICE=json.dumps({"app":"Lamp app","place":"Hall lamp","place_kind":"light","what":"That someone is home","when":"When the door opens","kept":"Nothing"})
def notices():
    """A description is complete or absent, bounded, and part of what is agreed to."""
    good=json.loads(NOTICE); check=lambda n: sql("SELECT relay.notice_ok('"+json.dumps(n).replace("'","''")+"');")
    assert check(good)=="t" and check({})=="t" and sql("SELECT relay.notice_ok(NULL);")=="f"
    bad=[[],"x",1,None,{**good,"more":"x"},{**good,"place_kind":"house"},{**good,"what":"x"*501},{**good,"app":"x"*161},{**good,"app":""},{**good,"when":" soon"},{**good,"kept":"a\nb"},{**good,"what":["x"]},{**good,"what":None}]
    bad+=[{k:v for k,v in good.items() if k!=gone} for gone in good]+[{**{k:v for k,v in good.items() if k!="app"},"other":"x"}]
    for n in bad: assert check(n)=="f",n
def management():
    """Operators arrange connections; only the person concerned consents."""
    src="urn:example:manage"
    sql(f"""CREATE ROLE op LOGIN; CREATE ROLE op_other LOGIN; CREATE ROLE ana LOGIN; CREATE ROLE ben LOGIN; CREATE ROLE portal LOGIN;
GRANT relay_operator TO op,op_other; GRANT relay_consent TO ana,ben,portal;
INSERT INTO relay.source_policy VALUES('h','{src}',300,50),('i','{src}',300,50);
INSERT INTO relay.publisher_grant VALUES('pub_b','{src}','h',true); INSERT INTO relay.worker_grant VALUES('worker_b','h',true);
INSERT INTO relay.operator_grant VALUES('op','h',true),('op_other','i',true);
INSERT INTO relay.consent_grant VALUES('ana','h','ana',true),('ben','h','ben',true),('portal','i','*',true);""")
    def create(name,subject="ana",types="{*}",endpoint="https://home.example/hook",tenant="h",user="op",error=None,flight=4,source=src,notice=NOTICE):
        return sql(f"SELECT id,revision FROM relay.operator_create('{tenant}','{source}','{name}','{subject}','{types}','{endpoint}',{flight},'{notice}');",user,error)
    def decide(i,yes,rev="NULL",user="ana",subject="ana",tenant="h",error=None):
        return sql(f"SELECT consent,revision,changed FROM relay.consent_decide('{tenant}','{subject}',{i},{yes},{rev});",user,error)
    def update(i,rev,subject="ana",types="{*}",endpoint="https://home.example/hook",flight=4,error=None,user="op",notice=NOTICE):
        return sql(f"SELECT revision,consent FROM relay.operator_update('h',{i},{rev},'{subject}','{types}','{endpoint}',{flight},'{notice}');",user,error)
    i,r=create("lamp").split("|"); assert r=="1"
    other,_=create("door","ben").split("|")
    row=lambda user="op": sql("SELECT subscriber,enabled,consent,revision FROM relay.operator_list('h',NULL,100) ORDER BY id;",user).split()
    assert row()==["lamp|f|f|1","door|f|f|1"]
    # What the person sees: their own connections, and the host rather than the address.
    seen=sql("SELECT id,subscriber,event_types,destination,enabled,consent,revision FROM relay.consent_list('h','ana',NULL,100);","ana")
    assert seen==f"{i}|lamp|{{*}}|home.example|f|f|1",seen
    # Nothing flows on enablement alone, and consent alone is not enough either.
    assert sql(f"SELECT relay.operator_enable('h',{i},true);","op")=="2"
    send=lambda key: pub(payload(key,src),"pub_b",src)
    send("m1"); assert claim("worker_b","h")==""
    decide(i,"true",1,error="RLY01"); decide(i,"true",error="RLY01")
    assert decide(i,"true",2)=="t|3|t" and decide(i,"true",3)=="t|3|f"
    send("m2"); a=claim("worker_b","h"); assert a.endswith("|lamp|m2") and prepare(a,"worker_b","h").startswith("m2|https://home.example/hook|")
    # Withdrawing needs no revision and stops a delivery already claimed.
    assert decide(i,"false")=="f|4|t" and decide(i,"false")=="f|4|f" and prepare(a,"worker_b","h")=="" and finish(a,"worker_b","h","retry")=="withdrawn"
    # Any change to what was agreed withdraws consent; other settings do not.
    assert decide(i,"true",4)=="t|5|t" and update(i,5,flight=9)=="5|t"
    assert update(i,5,endpoint="https://elsewhere.example/hook")=="6|f" and decide(i,"true",6)=="t|7|t"
    assert update(i,7,types="{example.created}",endpoint="https://elsewhere.example/hook")=="8|f" and decide(i,"true",8)=="t|9|t"
    assert update(i,9,subject="ben",types="{example.created}",endpoint="https://elsewhere.example/hook")=="10|f"
    decide(i,"false",error="P0002")
    assert update(i,10,types="{example.created}",endpoint="https://elsewhere.example/hook")=="11|f"
    update(i,3,error="RLY01"); update(999999,1,error="P0002")
    # So does a new description. Without one nothing can be saved or agreed to.
    other_words=NOTICE.replace("someone is home","the time"); keep=dict(types="{example.created}",endpoint="https://elsewhere.example/hook")
    for n in ("{}",'{"app":"x"}'): update(i,11,error="22023" if n=="{}" else "23514",notice=n,**keep); create("undescribed",error="22023" if n=="{}" else "23514",notice=n)
    assert decide(i,"true",11)=="t|12|t" and update(i,12,notice=other_words,**keep)=="13|f" and update(i,13,**keep)=="14|f"
    sql(f"INSERT INTO relay.subscription(tenant,source,subscriber,subject,event_types,endpoint) VALUES('h','{src}','bare','ana','{{*}}','https://bare.example');")
    bare=sql("SELECT id FROM relay.subscription WHERE subscriber='bare';"); decide(bare,"true",1,error="RLY02"); assert decide(bare,"false")=="f|1|f"
    # The history says what happened and who spoke. The person asked before learns only that it ended.
    told=lambda who,n: sql(f"SELECT event FROM relay.consent_history('h','{who}',NULL,{n}) WHERE connection_id={i};",who).split()
    assert told("ana",9)==["changed","changed","allowed","requested","removed","allowed","changed","allowed"] or told("ana",10)[:4]==["changed","changed","allowed","requested"],told("ana",20)
    assert told("ben",5)==["removed","requested"] and sql(f"SELECT count(*) FROM relay.consent_history('h','ben',NULL,100) WHERE connection_id={i} AND consent;","ben")=="0"
    sql(f"UPDATE relay.subscription SET consent=true WHERE id={i}; UPDATE relay.subscription SET consent=false WHERE id={i};"); assert told("ana",2)==["turned_off","turned_on"]
    sql(f"SELECT relay.operator_enable('h',{i},false);","op"); sql(f"SELECT relay.operator_enable('h',{i},true);","op"); assert told("ana",2)==["resumed","paused"]
    assert sql(f"SELECT last_event,kept_hours,notice->>'place' FROM relay.consent_list('h','ana',NULL,100) WHERE id={i};","ana")=="turned_off|25|Hall lamp"
    sql(f"DELETE FROM relay.subscription WHERE id={bare};"); now=sql(f"SELECT revision FROM relay.subscription WHERE id={i};")
    # Scope: another person, another tenant, a subject of someone else's, wildcards.
    decide(i,"true",now,user="ben",subject="ben",error="P0002"); decide(i,"true",now,user="ben",error="42501"); decide(i,"true",now,subject="ben",error="42501")
    for subject in ("*","unassigned",""," ana"): decide(i,"true",now,subject=subject,error="42501")
    decide(i,"true",now,tenant="i",error="42501"); decide(i,"true",now,user="portal",error="42501")
    sql("SELECT * FROM relay.consent_list('h',NULL,NULL,10);","ana","42501")
    sql(f"SELECT relay.operator_enable('h',{i},true);","op_other","42501"); sql(f"SELECT relay.operator_enable('i',{i},true);","op_other","P0002")
    create("x",tenant="i",error="42501"); create("x","*",error="23514"); create("lamp",error="23505"); create("x",source="urn:none",error="23503")
    create("x",endpoint="http://x.example",error="23514"); create("x",types="{}",error="23514"); create("x",flight="NULL",error="23502")
    # A service that authenticates people itself may act for each of them, by name.
    j,_=create("portal","cleo",tenant="i",user="op_other").split("|")
    assert decide(j,"true",1,"portal","cleo","i")=="t|2|t"; decide(j,"false",user="portal",subject="dan",tenant="i",error="P0002")
    # No role reaches past its own functions.
    for user,calls in {"op":["relay.consent_decide('h','ana',1,true,1)","relay.consent_list('h','ana',NULL,1)","relay.purge_history()","relay.claim('h',1)"],
                       "ana":["relay.operator_list('h',NULL,1)","relay.operator_enable('h',1,true)","relay.require_consent('h','ana')","relay.reap('h')"],
                       "worker_b":["relay.operator_list('h',NULL,1)","relay.consent_withdraw_all('h','ana')"]}.items():
        for call in calls: sql("SELECT * FROM "+call+";",user,"42501")
        for table in ("subscription","subscription_history","consent_grant","operator_grant"):
            sql("SELECT * FROM relay."+table+";",user,"42501"); sql("DELETE FROM relay."+table+";",user,"42501")
    for bad in ("0","101","NULL"): sql(f"SELECT * FROM relay.operator_list('h',NULL,{bad});","op","22023"); sql(f"SELECT * FROM relay.consent_history('h','ana',NULL,{bad});","ana","22023")
    # Withdraw everything at once, only for oneself.
    k,_=create("radio").split("|"); decide(k,"true",1); decide(i,"true",now); decide(other,"true",1,"ben","ben")
    assert sql("SELECT relay.consent_withdraw_all('h','ana');","ana")=="2" and sql("SELECT relay.consent_withdraw_all('h','ana');","ana")=="0"
    assert [x.split("|")[2] for x in row()]==["f","t","f"]
    # Each decision is on record with who was asked; people see only their own.
    mine=sql("SELECT subscriber,action,consent,destination FROM relay.consent_history('h','ana',NULL,100);","ana").split()
    assert mine[:2]==["radio|changed|f|home.example","lamp|changed|f|elsewhere.example"] or mine[:2]==["lamp|changed|f|elsewhere.example","radio|changed|f|home.example"],mine[:2]
    assert not any("door" in x for x in mine) and len(mine)==len(set(sql("SELECT id FROM relay.consent_history('h','ana',NULL,100);","ana").split()))
    page=sql("SELECT id FROM relay.operator_history('h',NULL,3);","op").split(); assert len(page)==3 and page==sorted(page,key=int,reverse=True)
    assert int(sql(f"SELECT max(id) FROM relay.operator_history('h',{page[-1]},100);","op"))<int(page[-1])
    assert sql("SELECT DISTINCT changed_by FROM relay.operator_history('h',NULL,100) ORDER BY 1;","op").split()==["ana","ben","op"]
    # Withdrawing works while access to everything else is being removed.
    sql(f"SELECT relay.operator_enable('h',{other},false);","op"); assert decide(other,"false",user="ben",subject="ben").startswith("f|")
    sql("UPDATE relay.consent_grant SET enabled=false WHERE principal='ben';"); decide(other,"false",user="ben",subject="ben",error="42501")
    # One year of history, always keeping the proof for a connection that still exists.
    sql(f"SELECT relay.operator_remove('h',{k});","op"); sql(f"SELECT relay.operator_remove('h',{k});","op","P0002")
    sql("UPDATE relay.subscription_history SET changed_at=now()-interval '366 days' WHERE tenant='h';")
    sql("SELECT relay.purge_history();","op","42501")
    assert int(sql("SELECT relay.purge_history();","keeper"))>10 and sql("SELECT relay.purge_history();","keeper")=="0"
    assert sql("SELECT string_agg(subscriber,',' ORDER BY subscriber) FROM relay.subscription_history WHERE tenant='h';")=="door,lamp"
def blocks(query,user):
    """Database pages touched by one call, including inside functions."""
    plan=json.loads(sql("EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+query,user))[0]["Plan"]
    return plan["Shared Hit Blocks"]+plan["Shared Read Blocks"]
def scaling():
    """Claim and publish must not slow down with history or backlog."""
    src,t="urn:example:big","g"
    sql(f"""INSERT INTO relay.source_policy VALUES('{t}','{src}',3600,100000);
INSERT INTO relay.publisher_grant VALUES('pub_a','{src}','{t}',true); INSERT INTO relay.worker_grant VALUES('worker_a','{t}',true);""")
    for n in range(4): subscribe("s"+str(n),src,t)
    def measure():
        cost=[]
        for n in range(3):
            body=payload(uuid.uuid4().hex,src).hex()
            cost.append((blocks(f"SELECT * FROM relay.publish('{src}',decode('{body}','hex'));","pub_a"),blocks(f"SELECT * FROM relay.claim('{t}',300);","worker_a")))
        return min(c[0] for c in cost),min(c[1] for c in cost)
    small=measure()
    sql(f"""INSERT INTO relay.event(tenant,source,event_key,event_type,body,accepted_at,expires_at,purge_at)
 SELECT '{t}','{src}','h'||n,'x','x',now(),now()+interval '1 hour',now()+interval '25 hours' FROM generate_series(1,20000) n;
UPDATE relay.source_policy SET retained=retained+20000 WHERE source='{src}';
INSERT INTO relay.delivery(event_id,subscription_id,revision,available_at,state)
 SELECT e.id,s.id,1,now(),CASE WHEN e.id%4=0 THEN 'pending' ELSE 'accepted' END FROM relay.event e,relay.subscription s WHERE e.source='{src}' AND e.event_key LIKE 'h%' AND s.source='{src}';""")
    large=measure()
    assert large[0]<small[0]+60 and large[1]<small[1]+120,("cost grows with history",small,large)
    # The maintained count equals the real one after publishing and deleting.
    sql(f"DELETE FROM relay.event WHERE source='{src}' AND event_key LIKE 'h1%';")
    assert sql(f"SELECT p.retained=(SELECT count(*) FROM relay.event e WHERE e.source=p.source) FROM relay.source_policy p WHERE p.source='{src}';")=="t"
    sql(f"DELETE FROM relay.event WHERE source='{src}';")
    print("PASS cost independent of 20000 retained events; pages (publish, claim)",small,large,flush=True)
def fanout():
    """Subscriptions, consent and withdrawal, in a tenant of its own."""
    src,t="urn:example:fan","f"
    states=lambda key: sql(f"""SELECT string_agg(s.subscriber||'='||d.state,' ' ORDER BY s.subscriber) FROM relay.delivery d
 JOIN relay.event e ON e.id=d.event_id JOIN relay.subscription s ON s.id=d.subscription_id WHERE e.source='{src}' AND e.event_key='{key}';""")
    change=lambda name,what: sql(f"UPDATE relay.subscription SET {what} WHERE tenant='{t}' AND subscriber='{name}';")
    send=lambda key: pub(payload(key,src),source=src)
    take=lambda: claim(tenant=t)
    assert send("alone").endswith("|f") and states("alone")==""
    subscribe("no-consent",src,t,consent=False); subscribe("not-enabled",src,t,enabled=False)
    subscribe("every",src,t); subscribe("typed",src,t,types="{example.created,example.b}"); subscribe("other",src,t,types="{example.b}")
    sql(f"INSERT INTO relay.subscription(tenant,source,subscriber,subject,event_types,endpoint) VALUES('{t}','{src}','default','person','{{*}}','https://d.example');")
    send("one"); assert states("one")=="every=pending typed=pending",states("one")
    # A grant is not retroactive, for new or already waiting events.
    change("no-consent","consent=true"); assert states("one")=="every=pending typed=pending"
    change("no-consent","consent=false")
    # Claiming discloses no content; preparing needs the exact live lease.
    a=take(); b=take(); assert {a.split("|")[3],b.split("|")[3]}=={"every","typed"} and take()==""
    if a.split("|")[3]!="every": a,b=b,a
    assert prepare(a,tenant=t)=="one|https://every.example/hook|"+payload("one",src).hex()+"|t"
    i,g,*_=a.split("|")
    assert prepare(a,"worker_a2",t)=="" and prepare(a,tenant="a")=="" and prepare(f"{i}|{int(g)+1}",tenant=t)==""
    sql("SELECT * FROM relay.prepare('b',"+i+","+g+");","worker_a","42501")
    # Withdrawal after a claim: no content, and a failed attempt does not retry.
    change("typed","consent=false")
    assert prepare(b,tenant=t)=="" and finish(b,tenant=t,outcome="retry")=="withdrawn" and finish(a,tenant=t)=="accepted"
    assert states("one")=="every=accepted typed=withdrawn"
    # Granting again, or moving the destination, never revives what was waiting.
    change("typed","consent=true"); send("two"); assert states("two")=="every=pending typed=pending"
    change("typed","consent=false"); change("typed","consent=true"); change("every","endpoint='https://moved.example/hook'")
    assert take()=="" and sql("SELECT relay.reap('f');","worker_a")=="2" and states("two")=="every=withdrawn typed=withdrawn"
    # Consent was for the old destination, so it has to be given again.
    assert sql("SELECT consent FROM relay.subscription WHERE tenant='f' AND subscriber='every';")=="f"
    change("every","consent=true")
    # Unrelated or repeated settings leave waiting deliveries alone.
    send("three"); change("every","consent=true,max_in_flight=1"); change("typed","enabled=false")
    a=take(); assert a.split("|")[3]=="every" and take()=="" and prepare(a,tenant=t).startswith("three|https://moved.example/hook|")
    # A slow subscriber holds at most its own share.
    change("typed","enabled=true"); send("four")
    b=take(); assert b.split("|")[3:]==["typed","four"] and take()==""
    assert finish(a,tenant=t,outcome="rejected")=="failed" and finish(b,tenant=t)=="accepted"
    a=take(); assert a.split("|")[3:]==["every","four"]
    # An uncommitted withdrawal already blocks release, and wins once committed.
    cmd=["docker","exec","-i",cid,"psql","-X","-qAt","-v","ON_ERROR_STOP=1","-U","postgres","-d","postgres"]
    w=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
    w.stdin.write("BEGIN; UPDATE relay.subscription SET consent=false WHERE tenant='f' AND subscriber='every'; SELECT 'held';\n"); w.stdin.flush()
    assert w.stdout.readline().strip()=="held"
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        waiting=pool.submit(prepare,a,"worker_a",t); time.sleep(1); assert not waiting.done()
        w.communicate("COMMIT;\n",timeout=20); assert waiting.result()==""
    assert finish(a,tenant=t,outcome="retry")=="withdrawn"
    change("every","consent=true")
    scaling()
    # Twelve attempts, then failed.
    send("five"); change("typed","enabled=false")
    for n in range(1,13):
        a=take(); assert a.split("|")[2:]==[str(n),"every","five"],a
        assert finish(a,tenant=t,outcome="retry")==("retry" if n<12 else "failed")
        sql("UPDATE relay.delivery SET available_at=clock_timestamp() WHERE state='retry';")
    finish(a,tenant=t,outcome="done",error="22023")
    for user in ("pub_a","worker_a"):
        for table in ("subscription","subscription_history","delivery","event","worker_grant"):
            sql("SELECT * FROM relay."+table+";",user,"42501")
        sql("UPDATE relay.subscription SET consent=true;",user,"42501")
        sql("SELECT relay.require_worker('f');",user,"42501")
    for bad in ("http://x.example","https://user@x.example","https://","https://x.example/a b","https://x.example/#f","https://x.example?q","file:///x","https://x.example\\y"):
        subscribe("bad",src,t,endpoint=bad,error="23514")
    for bad in ("{}","{NULL}","{\"\"}","{\" x\"}","{{a},{b}}"): subscribe("bad",src,t,types=bad,error="23514")
    subscribe("Bad Name",src,t,error="23514",endpoint="https://x.example"); subscribe("every",src,t,error="23505")
    for fixed in ("tenant='a'","subscriber='x'","source='urn:example:source'"):
        sql("UPDATE relay.subscription SET "+fixed+" WHERE tenant='f' AND subscriber='every';",error="55000")
    have=int(sql("SELECT count(*) FROM relay.subscription WHERE tenant='f';"))
    for n in range(have,64): subscribe("n"+str(n),src,t,enabled=False)
    subscribe("n64",src,t,error="54000")
    # The record covers every decision, including removal, and nothing immaterial.
    sql("DELETE FROM relay.subscription WHERE tenant='f' AND subscriber='typed';")
    log=sql("SELECT action||revision||consent||enabled||changed_by FROM relay.subscription_history WHERE subscriber='typed' ORDER BY id;").split()
    assert log==["created1truetruepostgres","changed2falsetruepostgres","changed3truetruepostgres","changed4falsetruepostgres","changed5truetruepostgres",
                 "changed6truefalsepostgres","changed7truetruepostgres","changed8truefalsepostgres","removed8truefalsepostgres"],log
    # A login recreated under the same name inherits nothing.
    sql("CREATE ROLE temp LOGIN; GRANT relay_publisher,relay_worker TO temp; INSERT INTO relay.publisher_grant VALUES('temp','"+src+"','f',true); INSERT INTO relay.worker_grant VALUES('temp','f',true);")
    assert pub(payload("temp",src),"temp",src).endswith("|f"); claim("temp",t)
    sql("DROP ROLE temp; CREATE ROLE temp LOGIN; GRANT relay_publisher,relay_worker TO temp;")
    pub(payload("temp",src),"temp",src,"42501"); sql("SELECT * FROM relay.claim('f',1);","temp","42501")
    sql("INSERT INTO relay.worker_grant VALUES('nobody','f',true);",error="42704")
    sql("INSERT INTO relay.worker_grant VALUES('relay_worker','f',true);",error="42704")
    sql("UPDATE relay.worker_grant SET principal='worker_b' WHERE principal='temp';",error="55000")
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
CREATE ROLE relay_worker NOLOGIN; CREATE ROLE relay_maintenance NOLOGIN; CREATE ROLE relay_operator NOLOGIN; CREATE ROLE relay_consent NOLOGIN; CREATE ROLE keeper LOGIN; CREATE ROLE pub_a LOGIN; CREATE ROLE pub_b LOGIN;
CREATE ROLE denied LOGIN; CREATE ROLE worker_a LOGIN; CREATE ROLE worker_a2 LOGIN;
CREATE ROLE worker_b LOGIN;
GRANT relay_publisher TO pub_a,pub_b,denied; GRANT relay_maintenance TO keeper;
GRANT relay_worker TO worker_a,worker_a2,worker_b;
GRANT CREATE ON DATABASE postgres TO relay_owner;""")
        step("001-foundation")
        migration()
        print("PASS upgrades to versions 3 and 4, each with a way back to an identical structure",flush=True)
        sql("""INSERT INTO relay.source_policy VALUES ('a','urn:example:source',300,20),('b','urn:example:source',300,20),
 ('a','urn:example:quota',60,1),('a','urn:example:race',60,3),('f','urn:example:fan',300,50);
INSERT INTO relay.publisher_grant VALUES ('pub_a','urn:example:source','a',true),('pub_b','urn:example:source','b',true),
 ('pub_a','urn:example:quota','a',true),('pub_a','urn:example:race','a',true),('pub_a','urn:example:fan','f',true),('denied','urn:example:source','a',false);
INSERT INTO relay.worker_grant VALUES ('worker_a','a',true),('worker_a2','a',true),('worker_b','b',true),
 ('worker_a','f',true),('worker_a2','f',true);""")
        for tenant in ("a","b"): subscribe("main","urn:example:source",tenant)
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
        assert sql("SELECT count(*) FROM relay.event e JOIN relay.delivery d ON d.event_id=e.id WHERE e.event_key='race';")=="1"
        body=payload("rollback").hex()
        sql("BEGIN; SELECT * FROM relay.publish('urn:example:source',decode('"+body+"','hex')); ROLLBACK;","pub_a")
        assert sql("SELECT count(*) FROM relay.event WHERE event_key='rollback';")=="0"
        assert sql("SELECT count(*) FROM relay.event e LEFT JOIN relay.delivery d ON d.event_id=e.id WHERE d.id IS NULL AND e.source='urn:example:source';")=="0"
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
        assert sql("SELECT bool_and(p.retained=(SELECT count(*) FROM relay.event e WHERE e.tenant=p.tenant AND e.source=p.source)) FROM relay.source_policy p;")=="t"
        print("PASS concurrent duplicate, quota race, stale snapshot refusal and transaction rollback",flush=True)
        fanout()
        print("PASS fan-out, consent, withdrawal ordering, in-flight limit, decision record and recreated logins",flush=True)
        notices(); management()
        print("PASS operator and consent separation, descriptions, revisions, scope, history and its retention",flush=True)
        a=claim(seconds=1); assert a.endswith("|one")
        b=claim("worker_b","b"); assert b.endswith("|one")
        finish(a,"worker_a2",error="42501")
        finish(a,"worker_b","b",error="42501")
        assert finish(b,"worker_b","b")=="accepted"
        time.sleep(1.2)
        a2=claim("worker_a2"); assert a2.split("|")[0]==a.split("|")[0] and a2.split("|")[1]=="2"
        finish(a,error="42501")
        assert finish(a2,"worker_a2",outcome="retry")=="retry"
        sql("UPDATE relay.delivery SET available_at=clock_timestamp()-interval '1 day' WHERE id="+a2.split("|")[0]+";")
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
        pub(payload("second"))
        assert sql("SELECT count(*) FROM relay.delivery d JOIN relay.event e ON e.id=d.event_id WHERE e.tenant='a' AND d.state='pending';")=="2"
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            c,d=list(pool.map(lambda u:claim(u),["worker_a","worker_a2"]))
        assert c and d and c.split("|")[0]!=d.split("|")[0]
        assert finish(c)=="accepted"; assert finish(d,"worker_a2")=="accepted"
        # Recover an exhausted lease and expire/purge an old record.
        ex=pub(payload("exhausted")).split("|")[0]
        sql("UPDATE relay.delivery SET state='leased',attempts=12,generation=12,worker='worker_a',lease_until=clock_timestamp()-interval '1 second' WHERE event_id="+ex+";")
        assert sql("SELECT relay.reap('a');","worker_a")=="1"
        assert sql("SELECT state FROM relay.delivery WHERE event_id="+ex+";")=="failed"
        old=pub(payload("old")).split("|")[0]
        sql("UPDATE relay.event SET accepted_at=clock_timestamp()-interval '2 days',expires_at=clock_timestamp()-interval '25 hours',purge_at=clock_timestamp()-interval '1 hour' WHERE id="+old+";")
        assert sql("SELECT relay.reap('a');","worker_a")=="1"
        assert sql("SELECT state FROM relay.delivery WHERE event_id="+old+";")=="expired"
        sql("SELECT relay.purge_expired();","pub_a","42501")
        for denied in ("SELECT * FROM relay.event;","SELECT relay.reap('a');","SELECT * FROM relay.publish('urn:example:source','x');"):
            sql(denied,"keeper","42501")
        assert sql("SELECT relay.purge_expired();","keeper")=="1"
        assert sql("SELECT count(*) FROM relay.delivery WHERE event_id="+old+";")=="0"
        print("PASS lease fencing, scope, retries, revocation, competing claims, reaping and retention",flush=True)
        committed=pub(payload("survives"))
        # Exact disposable container, same anonymous data volume; abrupt termination.
        docker("kill","--signal","KILL",cid)
        docker("start",cid); ready()
        assert pub(payload("survives"))==committed.replace("|f","|t")
        assert sql("SELECT count(*) FROM relay.delivery WHERE event_id="+committed.split("|")[0]+";")=="1"
        print("PASS abrupt restart and durable event/delivery recovery",flush=True)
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
