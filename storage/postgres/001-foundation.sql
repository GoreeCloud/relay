-- Original GoreeCloud development schema. Run once as a dedicated migration owner.
-- Requires pre-provisioned NOLOGIN relay_publisher, relay_worker and relay_maintenance roles.
BEGIN;
CREATE SCHEMA relay;
REVOKE ALL ON SCHEMA relay FROM PUBLIC;
CREATE TABLE relay.source_policy (
 tenant text NOT NULL CHECK (length(tenant) BETWEEN 1 AND 128),
 source text NOT NULL CHECK (octet_length(source) BETWEEN 1 AND 512),
 ttl_seconds integer NOT NULL CHECK (ttl_seconds BETWEEN 60 AND 86400),
 max_events integer NOT NULL CHECK (max_events BETWEEN 1 AND 100000),
 retained integer NOT NULL DEFAULT 0 CHECK (retained>=0), -- maintained by publish and a trigger
 PRIMARY KEY(tenant,source)
);
CREATE TABLE relay.publisher_grant (
 principal name NOT NULL,
 source text NOT NULL,
 tenant text NOT NULL,
 enabled boolean NOT NULL DEFAULT false,
 principal_oid oid NOT NULL, -- set by trigger
 PRIMARY KEY(principal,source),
 FOREIGN KEY(tenant,source) REFERENCES relay.source_policy(tenant,source)
);
CREATE TABLE relay.worker_grant (
 principal name NOT NULL,
 tenant text NOT NULL CHECK (length(tenant) BETWEEN 1 AND 128),
 enabled boolean NOT NULL DEFAULT false,
 principal_oid oid NOT NULL, -- set by trigger
 PRIMARY KEY(principal,tenant)
);
CREATE TABLE relay.event (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 tenant text NOT NULL,
 source text NOT NULL,
 event_key text NOT NULL CHECK (octet_length(event_key) BETWEEN 1 AND 256),
 event_type text NOT NULL CHECK (octet_length(event_type) BETWEEN 1 AND 256),
 body bytea NOT NULL CHECK (octet_length(body) BETWEEN 1 AND 65536),
 accepted_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL,
 purge_at timestamptz NOT NULL,
 CHECK (accepted_at < expires_at AND expires_at < purge_at),
 UNIQUE(tenant,source,event_key),
 FOREIGN KEY(tenant,source) REFERENCES relay.source_policy(tenant,source)
);
CREATE INDEX ON relay.event(tenant,purge_at,id);

-- Pin each grant to the login that existed when it was written. A login dropped and
-- recreated under the same name has a new OID and inherits nothing.
CREATE FUNCTION relay.pin_principal() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog,relay,pg_temp AS $$
BEGIN
 SELECT r.oid INTO NEW.principal_oid FROM pg_roles r WHERE r.rolname=NEW.principal AND r.rolcanlogin;
 IF NOT FOUND THEN RAISE EXCEPTION 'principal is not a login' USING ERRCODE='42704'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER pin BEFORE INSERT ON relay.publisher_grant FOR EACH ROW EXECUTE FUNCTION relay.pin_principal();
CREATE TRIGGER pin BEFORE INSERT ON relay.worker_grant FOR EACH ROW EXECUTE FUNCTION relay.pin_principal();
CREATE FUNCTION relay.keep_principal() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog,relay,pg_temp AS $$
BEGIN
 RAISE EXCEPTION 'delete and insert the grant to change its principal' USING ERRCODE='55000';
END $$;
CREATE TRIGGER keep BEFORE UPDATE OF principal,principal_oid ON relay.publisher_grant
 FOR EACH ROW EXECUTE FUNCTION relay.keep_principal();
CREATE TRIGGER keep BEFORE UPDATE OF principal,principal_oid ON relay.worker_grant
 FOR EACH ROW EXECUTE FUNCTION relay.keep_principal();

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

CREATE FUNCTION relay.types_ok(v text[]) RETURNS boolean
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,relay,pg_temp AS $$
 SELECT v IS NOT NULL AND array_ndims(v)=1 AND cardinality(v) BETWEEN 1 AND 32
    AND (SELECT bool_and(relay.text_ok(t,256)) FROM unnest(v) t)
$$;

-- One subscriber's standing request for events from one source. Nothing is delivered
-- until an operator enables it and the affected person's consent is recorded; both
-- default to false. event_types lists exact types, or {*} for every type.
CREATE TABLE relay.subscription (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 tenant text NOT NULL,
 source text NOT NULL,
 subscriber text NOT NULL CHECK (subscriber ~ '^[a-z0-9-]{1,64}$'),
 event_types text[] NOT NULL CHECK (relay.types_ok(event_types)),
 endpoint text NOT NULL CHECK (octet_length(endpoint)<=2048 AND
  endpoint ~ '^https://[^[:space:][:cntrl:]@/?#\\]+(/[^[:space:][:cntrl:]#]*)?$'),
 enabled boolean NOT NULL DEFAULT false,
 consent boolean NOT NULL DEFAULT false,
 revision bigint NOT NULL DEFAULT 1 CHECK (revision>0),
 max_in_flight integer NOT NULL DEFAULT 4 CHECK (max_in_flight BETWEEN 1 AND 100),
 UNIQUE(tenant,source,subscriber),
 FOREIGN KEY(tenant,source) REFERENCES relay.source_policy(tenant,source)
);
-- Decision record written by trigger. Kept after a subscription is removed.
CREATE TABLE relay.subscription_history (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 subscription_id bigint NOT NULL,
 tenant text NOT NULL,
 source text NOT NULL,
 subscriber text NOT NULL,
 action text NOT NULL CHECK (action IN ('created','changed','removed')),
 revision bigint NOT NULL,
 event_types text[] NOT NULL,
 endpoint text NOT NULL,
 enabled boolean NOT NULL,
 consent boolean NOT NULL,
 changed_by name NOT NULL DEFAULT session_user,
 changed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- Every material change takes a new revision. Deliveries carry the revision they were
-- created under, so withdrawing and granting again never revives waiting deliveries,
-- and events accepted for one destination never go to another.
CREATE FUNCTION relay.subscription_guard() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog,relay,pg_temp AS $$
BEGIN
 IF TG_OP='INSERT' THEN
  PERFORM 1 FROM relay.source_policy p WHERE p.tenant=NEW.tenant AND p.source=NEW.source FOR UPDATE;
  IF current_setting('transaction_isolation')<>'read committed' THEN
   RAISE EXCEPTION 'read committed isolation required' USING ERRCODE='25001';
  END IF;
  IF (SELECT count(*) FROM relay.subscription s WHERE s.tenant=NEW.tenant AND s.source=NEW.source)>=64 THEN
   RAISE EXCEPTION 'subscription limit reached' USING ERRCODE='54000';
  END IF;
  NEW.revision:=1;
  RETURN NEW;
 END IF;
 IF (NEW.id,NEW.tenant,NEW.source,NEW.subscriber) IS DISTINCT FROM (OLD.id,OLD.tenant,OLD.source,OLD.subscriber) THEN
  RAISE EXCEPTION 'subscription identity is fixed' USING ERRCODE='55000';
 END IF;
 NEW.revision:=OLD.revision;
 IF (NEW.enabled,NEW.consent,NEW.endpoint,NEW.event_types) IS DISTINCT FROM (OLD.enabled,OLD.consent,OLD.endpoint,OLD.event_types) THEN
  NEW.revision:=OLD.revision+1;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER guard BEFORE INSERT OR UPDATE ON relay.subscription
 FOR EACH ROW EXECUTE FUNCTION relay.subscription_guard();
CREATE FUNCTION relay.subscription_record() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog,relay,pg_temp AS $$
DECLARE r relay.subscription%ROWTYPE; what text;
BEGIN
 IF TG_OP='UPDATE' AND NEW.revision=OLD.revision THEN RETURN NULL; END IF;
 IF TG_OP='DELETE' THEN r:=OLD; ELSE r:=NEW; END IF;
 what:=CASE TG_OP WHEN 'INSERT' THEN 'created' WHEN 'UPDATE' THEN 'changed' ELSE 'removed' END;
 INSERT INTO relay.subscription_history(subscription_id,tenant,source,subscriber,action,revision,event_types,endpoint,enabled,consent)
 VALUES(r.id,r.tenant,r.source,r.subscriber,what,r.revision,r.event_types,r.endpoint,r.enabled,r.consent);
 RETURN NULL;
END $$;
CREATE TRIGGER record AFTER INSERT OR UPDATE OR DELETE ON relay.subscription
 FOR EACH ROW EXECUTE FUNCTION relay.subscription_record();

-- One row per event and subscription, created in the publishing transaction.
CREATE TABLE relay.delivery (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 event_id bigint NOT NULL REFERENCES relay.event(id) ON DELETE CASCADE,
 subscription_id bigint NOT NULL REFERENCES relay.subscription(id) ON DELETE CASCADE,
 revision bigint NOT NULL,
 state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','leased','retry','accepted','failed','expired','withdrawn')),
 generation bigint NOT NULL DEFAULT 0 CHECK (generation BETWEEN 0 AND 12),
 attempts integer NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 12),
 available_at timestamptz NOT NULL,
 worker name,
 lease_until timestamptz,
 UNIQUE(event_id,subscription_id),
 CHECK (generation=attempts),
 CHECK ((state='leased' AND worker IS NOT NULL AND lease_until IS NOT NULL)
     OR (state<>'leased' AND worker IS NULL AND lease_until IS NULL))
);
-- Unfinished deliveries only, in the order claim takes them.
CREATE INDEX delivery_due ON relay.delivery(subscription_id,revision,available_at,id) WHERE state IN ('pending','retry','leased');
CREATE INDEX delivery_leased ON relay.delivery(subscription_id) WHERE state='leased';
-- Each delivery is updated several times; clean up behind it early.
ALTER TABLE relay.delivery SET (autovacuum_vacuum_scale_factor=0.02,autovacuum_vacuum_threshold=500);

-- Keeps the quota count exact however events are removed.
CREATE FUNCTION relay.event_removed() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog,relay,pg_temp AS $$
BEGIN
 UPDATE relay.source_policy p SET retained=p.retained-g.n
 FROM (SELECT tenant,source,count(*)::integer AS n FROM gone GROUP BY tenant,source) g
 WHERE p.tenant=g.tenant AND p.source=g.source;
 RETURN NULL;
END $$;
CREATE TRIGGER removed AFTER DELETE ON relay.event REFERENCING OLD TABLE AS gone
 FOR EACH STATEMENT EXECUTE FUNCTION relay.event_removed();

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
 WHERE g.principal=session_user AND g.source=p_source AND g.enabled
 AND g.principal_oid=(SELECT r.oid FROM pg_roles r WHERE r.rolname=session_user) FOR SHARE;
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
 IF policy.retained>=policy.max_events THEN
  RAISE EXCEPTION 'source quota exhausted' USING ERRCODE='54000';
 END IF;
 ts:=clock_timestamp();
 INSERT INTO relay.event(tenant,source,event_key,event_type,body,accepted_at,expires_at,purge_at)
 VALUES(t,p_source,k,j->>'type',p_body,ts,ts+make_interval(secs=>policy.ttl_seconds),
        ts+make_interval(secs=>policy.ttl_seconds)+interval '24 hours')
 RETURNING id INTO created;
 UPDATE relay.source_policy p SET retained=p.retained+1 WHERE p.tenant=t AND p.source=p_source;
 INSERT INTO relay.delivery(event_id,subscription_id,revision,available_at)
 SELECT created,s.id,s.revision,ts FROM relay.subscription s
 WHERE s.tenant=t AND s.source=p_source AND s.enabled AND s.consent
 AND s.event_types && ARRAY['*',j->>'type'];
 RETURN QUERY SELECT created,false;
END $$;

-- Not granted to any runtime role; called only from the functions below.
CREATE FUNCTION relay.require_worker(p_tenant text) RETURNS void
 LANGUAGE plpgsql SET search_path=pg_catalog,relay,pg_temp AS $$
BEGIN
 PERFORM 1 FROM relay.worker_grant g WHERE g.principal=session_user AND g.tenant=p_tenant AND g.enabled
 AND g.principal_oid=(SELECT r.oid FROM pg_roles r WHERE r.rolname=session_user) FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION 'worker denied' USING ERRCODE='42501'; END IF;
END $$;

-- Takes a lease on one delivery and returns no event content. Deliveries whose
-- subscription is withdrawn or changed are skipped without spending an attempt.
-- max_in_flight keeps one slow subscriber from holding every worker; concurrent
-- claims may briefly exceed it.
CREATE FUNCTION relay.claim(p_tenant text,p_lease_seconds integer)
 RETURNS TABLE(delivery_id bigint,generation bigint,attempt integer,subscriber text)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,relay,pg_temp AS $$
DECLARE chosen bigint; deadline timestamptz; ts timestamptz; candidate record;
BEGIN
 PERFORM relay.require_worker(p_tenant);
 IF p_lease_seconds IS NULL OR p_lease_seconds NOT BETWEEN 1 AND 300 THEN
  RAISE EXCEPTION 'invalid lease' USING ERRCODE='22023';
 END IF;
 ts:=clock_timestamp();
 -- Visit subscriptions by their oldest due delivery, then take that delivery. Each
 -- step reads the head of delivery_due, so cost does not grow with the backlog or
 -- with finished deliveries still in retention.
 FOR candidate IN
  SELECT s.id,s.revision,s.subscriber FROM relay.subscription s CROSS JOIN LATERAL (
   SELECT d.available_at,d.id FROM relay.delivery d
   WHERE d.subscription_id=s.id AND d.revision=s.revision AND d.state IN ('pending','retry','leased')
   AND d.available_at<=ts AND d.attempts<12 AND (d.state<>'leased' OR d.lease_until<=ts)
   ORDER BY d.available_at,d.id LIMIT 1) head
  WHERE s.tenant=p_tenant AND s.enabled AND s.consent
  AND (SELECT count(*) FROM relay.delivery l WHERE l.subscription_id=s.id AND l.state='leased' AND l.lease_until>ts)<s.max_in_flight
  ORDER BY head.available_at,head.id
 LOOP
  SELECT d.id,e.expires_at INTO chosen,deadline FROM relay.delivery d JOIN relay.event e ON e.id=d.event_id
  WHERE d.subscription_id=candidate.id AND d.revision=candidate.revision AND d.state IN ('pending','retry','leased')
  AND d.available_at<=ts AND d.attempts<12 AND (d.state<>'leased' OR d.lease_until<=ts) AND e.expires_at>ts
  ORDER BY d.available_at,d.id LIMIT 1 FOR UPDATE OF d SKIP LOCKED;
  EXIT WHEN FOUND;
 END LOOP;
 IF chosen IS NULL THEN RETURN; END IF;
 ts:=clock_timestamp();
 IF deadline<=ts THEN RETURN; END IF;
 RETURN QUERY UPDATE relay.delivery d SET state='leased',worker=session_user,
 generation=d.generation+1,attempts=d.attempts+1,lease_until=least(deadline,ts+make_interval(secs=>p_lease_seconds))
 WHERE d.id=chosen RETURNING d.id,d.generation,d.attempts,candidate.subscriber;
END $$;

-- Releases content for a live lease, immediately before sending. The share lock orders
-- this against withdrawal: once a withdrawal commits, no content is released. Returns
-- no row when the lease or permission is gone. Content already released cannot be recalled.
CREATE FUNCTION relay.prepare(p_tenant text,p_delivery bigint,p_generation bigint)
 RETURNS TABLE(source text,event_key text,endpoint text,body bytea,remaining_ms integer)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,relay,pg_temp AS $$
DECLARE d relay.delivery%ROWTYPE; destination text; ts timestamptz;
BEGIN
 PERFORM relay.require_worker(p_tenant);
 SELECT q.* INTO d FROM relay.delivery q JOIN relay.event e ON e.id=q.event_id
 WHERE e.tenant=p_tenant AND q.id=p_delivery AND q.generation=p_generation
 AND q.state='leased' AND q.worker=session_user FOR SHARE OF q;
 IF NOT FOUND THEN RETURN; END IF;
 SELECT s.endpoint INTO destination FROM relay.subscription s
 WHERE s.id=d.subscription_id AND s.enabled AND s.consent AND s.revision=d.revision FOR SHARE;
 IF NOT FOUND THEN RETURN; END IF;
 ts:=clock_timestamp();
 IF d.lease_until<=ts THEN RETURN; END IF;
 RETURN QUERY SELECT e.source,e.event_key,destination,e.body,(extract(epoch FROM d.lease_until-ts)*1000)::integer
 FROM relay.event e WHERE e.id=d.event_id;
END $$;

-- Outcomes: accepted (the endpoint acknowledged transport, not that it processed the
-- event), retry, or rejected (retrying cannot help).
CREATE FUNCTION relay.finish(p_tenant text,p_delivery bigint,p_generation bigint,p_outcome text,p_retry_seconds integer)
 RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,relay,pg_temp AS $$
DECLARE d relay.delivery%ROWTYPE; deadline timestamptz; ts timestamptz; next_state text; permitted boolean;
BEGIN
 PERFORM relay.require_worker(p_tenant);
 IF p_outcome IS NULL OR p_outcome NOT IN ('accepted','retry','rejected') OR
    p_retry_seconds IS NULL OR p_retry_seconds NOT BETWEEN 1 AND 3600 THEN
  RAISE EXCEPTION 'invalid outcome' USING ERRCODE='22023';
 END IF;
 SELECT q.* INTO d FROM relay.delivery q JOIN relay.event e ON e.id=q.event_id
 WHERE e.tenant=p_tenant AND q.id=p_delivery FOR UPDATE OF q;
 IF NOT FOUND THEN RAISE EXCEPTION 'claim denied' USING ERRCODE='42501'; END IF;
 SELECT e.expires_at INTO STRICT deadline FROM relay.event e WHERE e.id=d.event_id;
 SELECT s.enabled AND s.consent AND s.revision=d.revision INTO STRICT permitted
 FROM relay.subscription s WHERE s.id=d.subscription_id;
 ts:=clock_timestamp();
 IF d.state<>'leased' OR d.worker IS DISTINCT FROM session_user OR
    d.generation IS DISTINCT FROM p_generation OR d.lease_until<=ts THEN
  RAISE EXCEPTION 'claim denied' USING ERRCODE='42501';
 END IF;
 next_state:=CASE WHEN p_outcome='accepted' THEN 'accepted' WHEN p_outcome='rejected' THEN 'failed'
  WHEN NOT permitted THEN 'withdrawn' WHEN d.attempts>=12 THEN 'failed'
  WHEN ts+make_interval(secs=>p_retry_seconds)>=deadline THEN 'expired' ELSE 'retry' END;
 UPDATE relay.delivery q SET state=next_state,worker=NULL,lease_until=NULL,
 available_at=ts+make_interval(secs=>p_retry_seconds) WHERE q.id=p_delivery;
 RETURN next_state;
END $$;

-- Closes at most 100 deliveries that can no longer be sent. No content exposure.
CREATE FUNCTION relay.reap(p_tenant text) RETURNS integer
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,relay,pg_temp AS $$
DECLARE n integer; ts timestamptz;
BEGIN
 PERFORM relay.require_worker(p_tenant);
 ts:=clock_timestamp();
 WITH picked AS (
 SELECT d.id,CASE WHEN NOT (s.enabled AND s.consent AND s.revision=d.revision) THEN 'withdrawn'
                  WHEN e.expires_at<=ts THEN 'expired' ELSE 'failed' END AS outcome
 FROM relay.delivery d JOIN relay.event e ON e.id=d.event_id JOIN relay.subscription s ON s.id=d.subscription_id
 WHERE e.tenant=p_tenant AND d.state IN ('pending','retry','leased') AND (d.state<>'leased' OR d.lease_until<=ts) AND
 (e.expires_at<=ts OR d.attempts>=12 OR NOT (s.enabled AND s.consent AND s.revision=d.revision))
 ORDER BY d.id LIMIT 100 FOR UPDATE OF d SKIP LOCKED)
 UPDATE relay.delivery d SET state=picked.outcome,worker=NULL,lease_until=NULL FROM picked WHERE d.id=picked.id;
 GET DIAGNOSTICS n=ROW_COUNT; RETURN n;
END $$;

-- Bounded removal of events past retention, for a dedicated maintenance login that can
-- read nothing. Not an automatic timer; returns only a count.
CREATE FUNCTION relay.purge_expired() RETURNS integer
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,relay,pg_temp AS $$
DECLARE n integer;
BEGIN
 WITH picked AS (SELECT e.id FROM relay.event e WHERE e.purge_at<=clock_timestamp()
 ORDER BY e.purge_at,e.id LIMIT 100 FOR UPDATE SKIP LOCKED)
 DELETE FROM relay.event e USING picked WHERE e.id=picked.id;
 GET DIAGNOSTICS n=ROW_COUNT; RETURN n;
END $$;
-- A program refuses to run against a version it was not built for.
CREATE FUNCTION relay.schema_version() RETURNS integer
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,relay,pg_temp AS 'SELECT 2';
REVOKE ALL ON ALL TABLES IN SCHEMA relay FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA relay FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA relay FROM PUBLIC;
GRANT USAGE ON SCHEMA relay TO relay_publisher,relay_worker,relay_maintenance;
GRANT EXECUTE ON FUNCTION relay.schema_version() TO relay_publisher,relay_worker,relay_maintenance;
GRANT EXECUTE ON FUNCTION relay.purge_expired() TO relay_maintenance;
GRANT EXECUTE ON FUNCTION relay.publish(text,bytea) TO relay_publisher;
GRANT EXECUTE ON FUNCTION relay.claim(text,integer),relay.prepare(text,bigint,bigint),
 relay.finish(text,bigint,bigint,text,integer),relay.reap(text) TO relay_worker;
COMMIT;
