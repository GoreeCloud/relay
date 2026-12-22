-- Original GoreeCloud development schema. Run once as a dedicated migration owner.
-- Requires pre-provisioned NOLOGIN relay_publisher and relay_worker roles.
BEGIN;
CREATE SCHEMA relay;
REVOKE ALL ON SCHEMA relay FROM PUBLIC;
CREATE TABLE relay.source_policy (
 tenant text NOT NULL CHECK (length(tenant) BETWEEN 1 AND 128),
 source text NOT NULL CHECK (octet_length(source) BETWEEN 1 AND 512),
 ttl_seconds integer NOT NULL CHECK (ttl_seconds BETWEEN 60 AND 86400),
 max_events integer NOT NULL CHECK (max_events BETWEEN 1 AND 1000),
 PRIMARY KEY(tenant,source)
);
CREATE TABLE relay.publisher_grant (
 principal name NOT NULL,
 source text NOT NULL,
 tenant text NOT NULL,
 enabled boolean NOT NULL DEFAULT false,
 PRIMARY KEY(principal,source),
 FOREIGN KEY(tenant,source) REFERENCES relay.source_policy(tenant,source)
);
CREATE TABLE relay.worker_grant (
 principal name NOT NULL,
 tenant text NOT NULL CHECK (length(tenant) BETWEEN 1 AND 128),
 enabled boolean NOT NULL DEFAULT false,
 PRIMARY KEY(principal,tenant)
);
CREATE TABLE relay.event (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 tenant text NOT NULL,
 source text NOT NULL,
 event_key text NOT NULL CHECK (octet_length(event_key) BETWEEN 1 AND 256),
 body bytea NOT NULL CHECK (octet_length(body) BETWEEN 1 AND 65536),
 accepted_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL,
 purge_at timestamptz NOT NULL,
 CHECK (accepted_at < expires_at AND expires_at < purge_at),
 UNIQUE(tenant,source,event_key),
 FOREIGN KEY(tenant,source) REFERENCES relay.source_policy(tenant,source)
);
CREATE TABLE relay.outbox (
 event_id bigint PRIMARY KEY REFERENCES relay.event(id) ON DELETE CASCADE,
 state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','leased','retry','accepted','failed','expired')),
 generation bigint NOT NULL DEFAULT 0 CHECK (generation BETWEEN 0 AND 5),
 attempts integer NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5),
 available_at timestamptz NOT NULL,
 worker name,
 lease_until timestamptz,
 CHECK (generation=attempts),
 CHECK ((state='leased' AND worker IS NOT NULL AND lease_until IS NOT NULL)
     OR (state<>'leased' AND worker IS NULL AND lease_until IS NULL))
);
CREATE INDEX ON relay.outbox(available_at,event_id) WHERE state IN ('pending','retry','leased');
CREATE INDEX ON relay.event(tenant,purge_at,id);

-- Depth is intentionally capped in the storage boundary as well as future ingress.
CREATE FUNCTION relay.depth_ok(v jsonb, d integer) RETURNS boolean
 LANGUAGE plpgsql IMMUTABLE STRICT SET search_path=pg_catalog,relay,pg_temp AS $$
DECLARE child jsonb;
BEGIN
 IF d>32 THEN RETURN false; END IF;
 CASE jsonb_typeof(v)
 WHEN 'object' THEN
  FOR child IN SELECT value FROM jsonb_each(v) LOOP
   IF NOT relay.depth_ok(child,d+1) THEN RETURN false; END IF;
  END LOOP;
 WHEN 'array' THEN
  FOR child IN SELECT value FROM jsonb_array_elements(v) LOOP
   IF NOT relay.depth_ok(child,d+1) THEN RETURN false; END IF;
  END LOOP;
 ELSE NULL;
 END CASE;
 RETURN true;
END $$;

-- Text attribute bounds, in bytes to match the Go validator. No surrounding
-- whitespace and no control characters.
CREATE FUNCTION relay.text_ok(v text, max_bytes integer) RETURNS boolean
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,relay,pg_temp AS $$
 SELECT v IS NOT NULL AND octet_length(v) BETWEEN 1 AND max_bytes
    AND v !~ '[[:cntrl:]]' AND v !~ '^[[:space:]]' AND v !~ '[[:space:]]$'
$$;

-- Optional RFC 3339 time attribute. The cast rejects impossible calendar values.
CREATE FUNCTION relay.time_ok(v text) RETURNS boolean
 LANGUAGE plpgsql STABLE SET search_path=pg_catalog,relay,pg_temp AS $$
BEGIN
 IF v IS NULL OR octet_length(v)>64 OR
    v !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]([.][0-9]+)?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$'
 THEN RETURN false; END IF;
 PERFORM substr(v,1,10)::date;
 RETURN true;
EXCEPTION WHEN datetime_field_overflow OR invalid_datetime_format THEN RETURN false;
END $$;

-- Scope is derived from the login principal and an explicit source grant, not JSON.
-- Source-policy lock serializes quota, acceptance and idempotency for that source.
-- That only holds when each statement sees the latest commit: with a snapshot fixed
-- before the lock was granted, a waiting caller would count and deduplicate against
-- stale rows. The caller chooses the isolation level, so any other level is refused.
CREATE FUNCTION relay.publish(p_source text,p_body bytea)
 RETURNS TABLE(event_id bigint,duplicate boolean)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,relay,pg_temp AS $$
DECLARE t text; policy relay.source_policy%ROWTYPE; j json; k text;
 existing relay.event%ROWTYPE; created bigint; ts timestamptz;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' THEN
  RAISE EXCEPTION 'read committed isolation required' USING ERRCODE='25001';
 END IF;
 SELECT g.tenant INTO t FROM relay.publisher_grant g
 WHERE g.principal=session_user AND g.source=p_source AND g.enabled FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION 'publisher denied' USING ERRCODE='42501'; END IF;
 SELECT * INTO STRICT policy FROM relay.source_policy s
 WHERE s.tenant=t AND s.source=p_source FOR UPDATE;
 IF p_body IS NULL OR octet_length(p_body) NOT BETWEEN 1 AND 65536 THEN
  RAISE EXCEPTION 'invalid event body' USING ERRCODE='22023';
 END IF;
 BEGIN
  j:=convert_from(p_body,'UTF8')::json;
  IF json_typeof(j) IS DISTINCT FROM 'object' THEN RAISE EXCEPTION 'invalid'; END IF;
  IF (SELECT count(*) FROM json_each(j))>64 OR
     EXISTS (SELECT 1 FROM json_each(j) GROUP BY key HAVING count(*)>1) OR
     json_typeof(j->'specversion') IS DISTINCT FROM 'string' OR j->>'specversion'<>'1.0' OR
     json_typeof(j->'source') IS DISTINCT FROM 'string' OR j->>'source'<>p_source OR
     json_typeof(j->'id') IS DISTINCT FROM 'string' OR
     json_typeof(j->'type') IS DISTINCT FROM 'string' OR
     (j->'data' IS NOT NULL AND j->'data_base64' IS NOT NULL) OR
     NOT relay.depth_ok(j::jsonb,1) THEN RAISE EXCEPTION 'invalid'; END IF;
  k:=j->>'id';
  IF NOT relay.text_ok(k,256) OR NOT relay.text_ok(j->>'type',256) OR
     (j->'time' IS NOT NULL AND (json_typeof(j->'time')<>'string' OR
      NOT relay.time_ok(j->>'time'))) THEN RAISE EXCEPTION 'invalid'; END IF;
 EXCEPTION WHEN OTHERS THEN
  RAISE EXCEPTION 'invalid event body' USING ERRCODE='22023';
 END;
 SELECT * INTO existing FROM relay.event e WHERE e.tenant=t AND e.source=p_source AND e.event_key=k;
 IF FOUND THEN
  IF existing.body<>p_body THEN RAISE EXCEPTION 'event identity conflict' USING ERRCODE='23505'; END IF;
  RETURN QUERY SELECT existing.id,true; RETURN;
 END IF;
 IF (SELECT count(*) FROM relay.event e WHERE e.tenant=t AND e.source=p_source)>=policy.max_events THEN
  RAISE EXCEPTION 'source quota exhausted' USING ERRCODE='54000';
 END IF;
 ts:=clock_timestamp();
 INSERT INTO relay.event(tenant,source,event_key,body,accepted_at,expires_at,purge_at)
 VALUES(t,p_source,k,p_body,ts,ts+make_interval(secs=>policy.ttl_seconds),
        ts+make_interval(secs=>policy.ttl_seconds)+interval '24 hours')
 RETURNING id INTO created;
 INSERT INTO relay.outbox(event_id,available_at) VALUES(created,ts);
 RETURN QUERY SELECT created,false;
END $$;

-- Claims are per tenant and worker login. No endpoint or network operation.
CREATE FUNCTION relay.claim(p_tenant text,p_lease_seconds integer)
 RETURNS TABLE(event_id bigint,generation bigint,attempt integer,source text,event_key text,body bytea)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,relay,pg_temp AS $$
DECLARE chosen bigint; ts timestamptz; deadline timestamptz;
BEGIN
 PERFORM 1 FROM relay.worker_grant g WHERE g.principal=session_user AND g.tenant=p_tenant AND g.enabled FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION 'worker denied' USING ERRCODE='42501'; END IF;
 IF p_lease_seconds IS NULL OR p_lease_seconds NOT BETWEEN 1 AND 300 THEN
  RAISE EXCEPTION 'invalid lease' USING ERRCODE='22023';
 END IF;
 ts:=clock_timestamp();
 SELECT o.event_id,e.expires_at INTO chosen,deadline FROM relay.outbox o JOIN relay.event e ON e.id=o.event_id
 WHERE e.tenant=p_tenant AND e.expires_at>ts AND o.attempts<5 AND
 ((o.state IN ('pending','retry') AND o.available_at<=ts) OR (o.state='leased' AND o.lease_until<=ts))
 ORDER BY o.available_at,o.event_id LIMIT 1 FOR UPDATE OF o SKIP LOCKED;
 IF NOT FOUND THEN RETURN; END IF;
 ts:=clock_timestamp();
 IF deadline<=ts THEN RETURN; END IF;
 RETURN QUERY UPDATE relay.outbox o SET state='leased',worker=session_user,
 generation=o.generation+1,attempts=o.attempts+1,lease_until=least(deadline,ts+make_interval(secs=>p_lease_seconds))
 FROM relay.event e WHERE o.event_id=chosen AND e.id=chosen
 RETURNING o.event_id,o.generation,o.attempts,e.source,e.event_key,e.body;
END $$;

-- A transport acceptance is not a subscriber processing receipt.
CREATE FUNCTION relay.finish(p_tenant text,p_id bigint,p_generation bigint,p_accepted boolean,p_retry_seconds integer)
 RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,relay,pg_temp AS $$
DECLARE o relay.outbox%ROWTYPE; deadline timestamptz; ts timestamptz; next_state text;
BEGIN
 PERFORM 1 FROM relay.worker_grant g WHERE g.principal=session_user AND g.tenant=p_tenant AND g.enabled FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION 'worker denied' USING ERRCODE='42501'; END IF;
 IF p_accepted IS NULL OR p_retry_seconds IS NULL OR p_retry_seconds NOT BETWEEN 1 AND 3600 THEN
  RAISE EXCEPTION 'invalid outcome' USING ERRCODE='22023';
 END IF;
 SELECT q.* INTO o FROM relay.outbox q JOIN relay.event e ON e.id=q.event_id
 WHERE e.tenant=p_tenant AND q.event_id=p_id FOR UPDATE OF q;
 IF NOT FOUND THEN RAISE EXCEPTION 'claim denied' USING ERRCODE='42501'; END IF;
 SELECT e.expires_at INTO STRICT deadline FROM relay.event e WHERE e.id=p_id;
 ts:=clock_timestamp();
 IF o.state<>'leased' OR o.worker IS DISTINCT FROM session_user OR
    o.generation IS DISTINCT FROM p_generation OR o.lease_until<=ts OR deadline<=ts THEN
  RAISE EXCEPTION 'claim denied' USING ERRCODE='42501';
 END IF;
 next_state:=CASE WHEN p_accepted THEN 'accepted' WHEN o.attempts>=5 THEN 'failed'
  WHEN ts+make_interval(secs=>p_retry_seconds)>=deadline THEN 'expired' ELSE 'retry' END;
 UPDATE relay.outbox q SET state=next_state,worker=NULL,lease_until=NULL,
 available_at=ts+make_interval(secs=>p_retry_seconds) WHERE q.event_id=p_id;
 RETURN next_state;
END $$;

-- Bounded scoped recovery of expired or exhausted leases, without payload exposure.
CREATE FUNCTION relay.reap(p_tenant text) RETURNS integer
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,relay,pg_temp AS $$
DECLARE n integer; ts timestamptz;
BEGIN
 PERFORM 1 FROM relay.worker_grant g WHERE g.principal=session_user AND g.tenant=p_tenant AND g.enabled FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION 'worker denied' USING ERRCODE='42501'; END IF;
 ts:=clock_timestamp();
 WITH picked AS (
 SELECT o.event_id,e.expires_at FROM relay.outbox o JOIN relay.event e ON e.id=o.event_id
 WHERE e.tenant=p_tenant AND o.state IN ('pending','retry','leased') AND
 (e.expires_at<=ts OR (o.state='leased' AND o.attempts>=5 AND o.lease_until<=ts))
 ORDER BY o.event_id LIMIT 100 FOR UPDATE OF o SKIP LOCKED)
 UPDATE relay.outbox o SET state=CASE WHEN picked.expires_at<=ts THEN 'expired' ELSE 'failed' END,
 worker=NULL,lease_until=NULL FROM picked WHERE o.event_id=picked.event_id;
 GET DIAGNOSTICS n=ROW_COUNT; RETURN n;
END $$;

-- Owner-only bounded expiry retention purge. Not an automatic timer.
CREATE FUNCTION relay.purge_expired() RETURNS integer
 LANGUAGE plpgsql SET search_path=pg_catalog,relay,pg_temp AS $$
DECLARE n integer;
BEGIN
 WITH picked AS (SELECT e.id FROM relay.event e WHERE e.purge_at<=clock_timestamp()
 ORDER BY e.purge_at,e.id LIMIT 100 FOR UPDATE SKIP LOCKED)
 DELETE FROM relay.event e USING picked WHERE e.id=picked.id;
 GET DIAGNOSTICS n=ROW_COUNT; RETURN n;
END $$;
REVOKE ALL ON ALL TABLES IN SCHEMA relay FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA relay FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA relay FROM PUBLIC;
GRANT USAGE ON SCHEMA relay TO relay_publisher,relay_worker;
GRANT EXECUTE ON FUNCTION relay.publish(text,bytea) TO relay_publisher;
GRANT EXECUTE ON FUNCTION relay.claim(text,integer),relay.finish(text,bigint,bigint,boolean,integer),relay.reap(text) TO relay_worker;
COMMIT;
