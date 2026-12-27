-- Upgrade from schema version 3 to 4: plain names and a description of every connection,
-- so that people read what they agree to, and a history that says what happened.
-- Run once as the schema owner, with Relay stopped, after a backup. To go back, run
-- 003-connection-notices.down.sql.
BEGIN;
DO $$ BEGIN
 IF relay.schema_version()<>3 THEN RAISE EXCEPTION 'this upgrade needs schema version 3'; END IF;
END $$;

-- Nobody was shown a description before this version, so consent is asked for again.
-- This also closes deliveries waiting under it.
UPDATE relay.subscription SET consent=false WHERE consent;

-- What a person is shown: the app and the place by name, what is sent, when, and how
-- long the place keeps it. Either all of it or nothing. The limits are in bytes.
CREATE FUNCTION relay.notice_ok(n jsonb) RETURNS boolean
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,relay,pg_temp AS $$
 SELECT CASE WHEN n IS NULL OR jsonb_typeof(n)<>'object' THEN false WHEN n='{}' THEN true ELSE
  (SELECT count(*)=6 FROM jsonb_object_keys(n)) AND n->>'place_kind' IN ('display','frame','light','chime','phone','computer','service')
  AND (SELECT bool_and(coalesce(jsonb_typeof(n->k)='string' AND relay.text_ok(n->>k,b),false))
   FROM (VALUES('app',160),('place',160),('place_kind',16),('what',500),('when',300),('kept',500)) v(k,b)) END
$$;
REVOKE ALL ON FUNCTION relay.notice_ok(jsonb) FROM PUBLIC;
ALTER TABLE relay.subscription ADD COLUMN notice jsonb NOT NULL DEFAULT '{}' CHECK (relay.notice_ok(notice));
ALTER TABLE relay.subscription_history ADD COLUMN notice jsonb; -- null before version 4
ALTER TABLE relay.subscription_history ADD COLUMN event text
 CHECK (event IN ('requested','allowed','withdrawn','changed','paused','resumed','turned_on','turned_off','removed'));

CREATE OR REPLACE FUNCTION relay.subscription_guard() RETURNS trigger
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
 -- Consent was given by one person for what they were shown.
 IF (NEW.subject,NEW.endpoint,NEW.event_types,NEW.notice) IS DISTINCT FROM (OLD.subject,OLD.endpoint,OLD.event_types,OLD.notice) THEN
  NEW.consent:=false;
 END IF;
 NEW.revision:=OLD.revision;
 IF (NEW.enabled,NEW.consent,NEW.subject,NEW.endpoint,NEW.event_types,NEW.notice)
  IS DISTINCT FROM (OLD.enabled,OLD.consent,OLD.subject,OLD.endpoint,OLD.event_types,OLD.notice) THEN
  NEW.revision:=OLD.revision+1;
 END IF;
 RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION relay.subscription_record() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog,relay,pg_temp AS $$
DECLARE r relay.subscription%ROWTYPE; what text; happened text;
BEGIN
 IF TG_OP='INSERT' THEN r:=NEW; what:='created'; happened:='requested';
 ELSIF TG_OP='DELETE' THEN r:=OLD; what:='removed'; happened:='removed';
 ELSE
  IF NEW.revision=OLD.revision THEN RETURN NULL; END IF;
  r:=NEW; what:='changed';
  IF NEW.subject<>OLD.subject THEN
   -- The person asked before learns that it ended, and nothing about the new settings.
   happened:='requested';
   INSERT INTO relay.subscription_history(subscription_id,tenant,source,subscriber,action,revision,event_types,endpoint,enabled,consent,subject,notice,event)
   VALUES(OLD.id,OLD.tenant,OLD.source,OLD.subscriber,what,NEW.revision,OLD.event_types,OLD.endpoint,OLD.enabled,false,OLD.subject,OLD.notice,'removed');
  ELSIF (NEW.endpoint,NEW.event_types,NEW.notice) IS DISTINCT FROM (OLD.endpoint,OLD.event_types,OLD.notice) THEN happened:='changed';
  ELSIF NEW.consent<>OLD.consent THEN
   -- Only a consent login speaks for the person. Anyone else is the administrator.
   IF EXISTS (SELECT 1 FROM relay.consent_grant g WHERE g.principal=session_user AND g.tenant=r.tenant AND g.subject IN (r.subject,'*')) THEN
    happened:=CASE WHEN NEW.consent THEN 'allowed' ELSE 'withdrawn' END;
   ELSE happened:=CASE WHEN NEW.consent THEN 'turned_on' ELSE 'turned_off' END;
   END IF;
  ELSE happened:=CASE WHEN NEW.enabled THEN 'resumed' ELSE 'paused' END;
  END IF;
 END IF;
 INSERT INTO relay.subscription_history(subscription_id,tenant,source,subscriber,action,revision,event_types,endpoint,enabled,consent,subject,notice,event)
 VALUES(r.id,r.tenant,r.source,r.subscriber,what,r.revision,r.event_types,r.endpoint,r.enabled,r.consent,r.subject,r.notice,happened);
 RETURN NULL;
END $$;

DROP FUNCTION relay.operator_list(text,bigint,integer),relay.operator_create(text,text,text,text,text[],text,integer),relay.operator_update(text,bigint,bigint,text,text[],text,integer),relay.operator_history(text,bigint,integer),relay.consent_list(text,text,bigint,integer),relay.consent_history(text,text,bigint,integer);
CREATE FUNCTION relay.operator_list(p_tenant text,p_after bigint,p_limit integer)
 RETURNS TABLE(id bigint,source text,subscriber text,subject text,event_types text[],endpoint text,
  max_in_flight integer,enabled boolean,consent boolean,revision bigint,notice jsonb)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,relay,pg_temp AS $$
BEGIN
 PERFORM relay.require_operator(p_tenant);
 IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 THEN RAISE EXCEPTION 'invalid page' USING ERRCODE='22023'; END IF;
 RETURN QUERY SELECT s.id,s.source,s.subscriber,s.subject,s.event_types,s.endpoint,s.max_in_flight,s.enabled,s.consent,s.revision,s.notice
 FROM relay.subscription s WHERE s.tenant=p_tenant AND s.id>coalesce(p_after,0) ORDER BY s.id LIMIT p_limit;
END $$;

CREATE FUNCTION relay.operator_create(p_tenant text,p_source text,p_subscriber text,p_subject text,p_event_types text[],
  p_endpoint text,p_max_in_flight integer,p_notice jsonb)
 RETURNS TABLE(id bigint,revision bigint)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,relay,pg_temp AS $$
BEGIN
 PERFORM relay.require_operator(p_tenant);
 IF p_notice IS NULL OR p_notice='{}' THEN RAISE EXCEPTION 'a description is required' USING ERRCODE='22023'; END IF;
 RETURN QUERY INSERT INTO relay.subscription AS s(tenant,source,subscriber,subject,event_types,endpoint,max_in_flight,notice)
 VALUES(p_tenant,p_source,p_subscriber,p_subject,p_event_types,p_endpoint,p_max_in_flight,p_notice) RETURNING s.id,s.revision;
END $$;

CREATE FUNCTION relay.operator_update(p_tenant text,p_id bigint,p_revision bigint,p_subject text,p_event_types text[],
  p_endpoint text,p_max_in_flight integer,p_notice jsonb)
 RETURNS TABLE(revision bigint,consent boolean)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,relay,pg_temp AS $$
DECLARE current bigint;
BEGIN
 PERFORM relay.require_operator(p_tenant);
 IF p_notice IS NULL OR p_notice='{}' THEN RAISE EXCEPTION 'a description is required' USING ERRCODE='22023'; END IF;
 SELECT s.revision INTO current FROM relay.subscription s WHERE s.tenant=p_tenant AND s.id=p_id FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'no such subscription' USING ERRCODE='P0002'; END IF;
 IF current IS DISTINCT FROM p_revision THEN RAISE EXCEPTION 'subscription changed' USING ERRCODE='RLY01'; END IF;
 RETURN QUERY UPDATE relay.subscription s SET subject=p_subject,event_types=p_event_types,endpoint=p_endpoint,max_in_flight=p_max_in_flight,notice=p_notice
 WHERE s.id=p_id RETURNING s.revision,s.consent;
END $$;

CREATE FUNCTION relay.operator_history(p_tenant text,p_before bigint,p_limit integer)
 RETURNS TABLE(id bigint,changed_at timestamptz,subscription_id bigint,action text,source text,subscriber text,subject text,
  event_types text[],endpoint text,enabled boolean,consent boolean,revision bigint,changed_by text,event text,notice jsonb)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,relay,pg_temp AS $$
BEGIN
 PERFORM relay.require_operator(p_tenant);
 IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 THEN RAISE EXCEPTION 'invalid page' USING ERRCODE='22023'; END IF;
 RETURN QUERY SELECT h.id,h.changed_at,h.subscription_id,h.action,h.source,h.subscriber,h.subject,h.event_types,h.endpoint,
 h.enabled,h.consent,h.revision,h.changed_by::text,coalesce(h.event,CASE h.action WHEN 'created' THEN 'requested' WHEN 'removed' THEN 'removed' ELSE 'changed' END),
 coalesce(h.notice,'{}') FROM relay.subscription_history h
 WHERE h.tenant=p_tenant AND (p_before IS NULL OR h.id<p_before) ORDER BY h.id DESC LIMIT p_limit;
END $$;

CREATE FUNCTION relay.consent_list(p_tenant text,p_subject text,p_after bigint,p_limit integer)
 RETURNS TABLE(id bigint,source text,subscriber text,event_types text[],destination text,enabled boolean,consent boolean,revision bigint,
  notice jsonb,kept_hours integer,last_event text,last_at timestamptz)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,relay,pg_temp AS $$
BEGIN
 PERFORM relay.require_consent(p_tenant,p_subject);
 IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 THEN RAISE EXCEPTION 'invalid page' USING ERRCODE='22023'; END IF;
 RETURN QUERY SELECT s.id,s.source,s.subscriber,s.event_types,substring(s.endpoint FROM '^https://([^/]+)'),s.enabled,s.consent,s.revision,
 s.notice,ceil(p.ttl_seconds/3600.0)::integer+24,l.event,l.changed_at
 FROM relay.subscription s JOIN relay.source_policy p ON p.tenant=s.tenant AND p.source=s.source
 LEFT JOIN LATERAL (SELECT coalesce(h.event,CASE h.action WHEN 'created' THEN 'requested' WHEN 'removed' THEN 'removed' ELSE 'changed' END) AS event,h.changed_at FROM relay.subscription_history h
  WHERE h.subscription_id=s.id AND h.subject=s.subject AND h.event IS DISTINCT FROM 'paused' AND h.event IS DISTINCT FROM 'resumed'
  ORDER BY h.id DESC LIMIT 1) l ON true
 WHERE s.tenant=p_tenant AND s.subject=p_subject AND s.id>coalesce(p_after,0) ORDER BY s.id LIMIT p_limit;
END $$;

CREATE FUNCTION relay.consent_history(p_tenant text,p_subject text,p_before bigint,p_limit integer)
 RETURNS TABLE(id bigint,changed_at timestamptz,action text,source text,subscriber text,event_types text[],destination text,
  enabled boolean,consent boolean,connection_id bigint,event text,notice jsonb)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,relay,pg_temp AS $$
BEGIN
 PERFORM relay.require_consent(p_tenant,p_subject);
 IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 THEN RAISE EXCEPTION 'invalid page' USING ERRCODE='22023'; END IF;
 RETURN QUERY SELECT h.id,h.changed_at,h.action,h.source,h.subscriber,h.event_types,substring(h.endpoint FROM '^https://([^/]+)'),
 h.enabled,h.consent,h.subscription_id,coalesce(h.event,CASE h.action WHEN 'created' THEN 'requested' WHEN 'removed' THEN 'removed' ELSE 'changed' END),coalesce(h.notice,'{}') FROM relay.subscription_history h
 WHERE h.tenant=p_tenant AND h.subject=p_subject AND (p_before IS NULL OR h.id<p_before) ORDER BY h.id DESC LIMIT p_limit;
END $$;

-- A connection without a description cannot be agreed to.
CREATE OR REPLACE FUNCTION relay.consent_decide(p_tenant text,p_subject text,p_id bigint,p_consent boolean,p_revision bigint)
 RETURNS TABLE(consent boolean,revision bigint,changed boolean)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,relay,pg_temp AS $$
DECLARE s relay.subscription%ROWTYPE;
BEGIN
 PERFORM relay.require_consent(p_tenant,p_subject);
 IF p_consent IS NULL THEN RAISE EXCEPTION 'invalid value' USING ERRCODE='22023'; END IF;
 SELECT * INTO s FROM relay.subscription q WHERE q.tenant=p_tenant AND q.subject=p_subject AND q.id=p_id FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'no such connection' USING ERRCODE='P0002'; END IF;
 IF p_consent AND s.revision IS DISTINCT FROM p_revision THEN
  RAISE EXCEPTION 'connection changed' USING ERRCODE='RLY01';
 END IF;
 IF p_consent AND s.notice='{}' THEN RAISE EXCEPTION 'connection is not described' USING ERRCODE='RLY02'; END IF;
 IF s.consent=p_consent THEN RETURN QUERY SELECT s.consent,s.revision,false; RETURN; END IF;
 RETURN QUERY UPDATE relay.subscription q SET consent=p_consent WHERE q.id=p_id RETURNING q.consent,q.revision,true;
END $$;

CREATE OR REPLACE FUNCTION relay.schema_version() RETURNS integer
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,relay,pg_temp AS 'SELECT 4';
REVOKE ALL ON FUNCTION relay.operator_list(text,bigint,integer),relay.operator_create(text,text,text,text,text[],text,integer,jsonb),relay.operator_update(text,bigint,bigint,text,text[],text,integer,jsonb),relay.operator_history(text,bigint,integer),relay.consent_list(text,text,bigint,integer),relay.consent_history(text,text,bigint,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION relay.operator_list(text,bigint,integer),relay.operator_create(text,text,text,text,text[],text,integer,jsonb),relay.operator_update(text,bigint,bigint,text,text[],text,integer,jsonb),relay.operator_history(text,bigint,integer) TO relay_operator;
GRANT EXECUTE ON FUNCTION relay.consent_list(text,text,bigint,integer),relay.consent_history(text,text,bigint,integer) TO relay_consent;
COMMIT;
