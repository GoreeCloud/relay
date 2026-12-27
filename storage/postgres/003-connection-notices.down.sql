-- Return from schema version 4 to 3. Run as the schema owner, with Relay stopped, after a
-- backup. Names, descriptions and what happened are lost; consent stays as it is.
BEGIN;
DO $$ BEGIN
 IF relay.schema_version()<>4 THEN RAISE EXCEPTION 'this step needs schema version 4'; END IF;
END $$;
DROP FUNCTION relay.operator_list(text,bigint,integer),relay.operator_create(text,text,text,text,text[],text,integer,jsonb),relay.operator_update(text,bigint,bigint,text,text[],text,integer,jsonb),relay.operator_history(text,bigint,integer),relay.consent_list(text,text,bigint,integer),relay.consent_history(text,text,bigint,integer);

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
 -- Consent was given for one person, destination and set of event types.
 IF (NEW.subject,NEW.endpoint,NEW.event_types) IS DISTINCT FROM (OLD.subject,OLD.endpoint,OLD.event_types) THEN
  NEW.consent:=false;
 END IF;
 NEW.revision:=OLD.revision;
 IF (NEW.enabled,NEW.consent,NEW.subject,NEW.endpoint,NEW.event_types)
  IS DISTINCT FROM (OLD.enabled,OLD.consent,OLD.subject,OLD.endpoint,OLD.event_types) THEN
  NEW.revision:=OLD.revision+1;
 END IF;
 RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION relay.subscription_record() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog,relay,pg_temp AS $$
DECLARE r relay.subscription%ROWTYPE; what text;
BEGIN
 IF TG_OP='UPDATE' AND NEW.revision=OLD.revision THEN RETURN NULL; END IF;
 IF TG_OP='DELETE' THEN r:=OLD; ELSE r:=NEW; END IF;
 what:=CASE TG_OP WHEN 'INSERT' THEN 'created' WHEN 'UPDATE' THEN 'changed' ELSE 'removed' END;
 INSERT INTO relay.subscription_history(subscription_id,tenant,source,subscriber,action,revision,event_types,endpoint,enabled,consent,subject)
 VALUES(r.id,r.tenant,r.source,r.subscriber,what,r.revision,r.event_types,r.endpoint,r.enabled,r.consent,r.subject);
 RETURN NULL;
END $$;

ALTER TABLE relay.subscription DROP COLUMN notice;
ALTER TABLE relay.subscription_history DROP COLUMN notice,DROP COLUMN event;
DROP FUNCTION relay.notice_ok(jsonb);

CREATE FUNCTION relay.operator_list(p_tenant text,p_after bigint,p_limit integer)
 RETURNS TABLE(id bigint,source text,subscriber text,subject text,event_types text[],endpoint text,
  max_in_flight integer,enabled boolean,consent boolean,revision bigint)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,relay,pg_temp AS $$
BEGIN
 PERFORM relay.require_operator(p_tenant);
 IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 THEN RAISE EXCEPTION 'invalid page' USING ERRCODE='22023'; END IF;
 RETURN QUERY SELECT s.id,s.source,s.subscriber,s.subject,s.event_types,s.endpoint,s.max_in_flight,s.enabled,s.consent,s.revision
 FROM relay.subscription s WHERE s.tenant=p_tenant AND s.id>coalesce(p_after,0) ORDER BY s.id LIMIT p_limit;
END $$;

CREATE FUNCTION relay.operator_create(p_tenant text,p_source text,p_subscriber text,p_subject text,p_event_types text[],
  p_endpoint text,p_max_in_flight integer)
 RETURNS TABLE(id bigint,revision bigint)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,relay,pg_temp AS $$
BEGIN
 PERFORM relay.require_operator(p_tenant);
 RETURN QUERY INSERT INTO relay.subscription AS s(tenant,source,subscriber,subject,event_types,endpoint,max_in_flight)
 VALUES(p_tenant,p_source,p_subscriber,p_subject,p_event_types,p_endpoint,p_max_in_flight) RETURNING s.id,s.revision;
END $$;

CREATE FUNCTION relay.operator_update(p_tenant text,p_id bigint,p_revision bigint,p_subject text,p_event_types text[],
  p_endpoint text,p_max_in_flight integer)
 RETURNS TABLE(revision bigint,consent boolean)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,relay,pg_temp AS $$
DECLARE current bigint;
BEGIN
 PERFORM relay.require_operator(p_tenant);
 SELECT s.revision INTO current FROM relay.subscription s WHERE s.tenant=p_tenant AND s.id=p_id FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'no such subscription' USING ERRCODE='P0002'; END IF;
 IF current IS DISTINCT FROM p_revision THEN RAISE EXCEPTION 'subscription changed' USING ERRCODE='RLY01'; END IF;
 RETURN QUERY UPDATE relay.subscription s SET subject=p_subject,event_types=p_event_types,endpoint=p_endpoint,max_in_flight=p_max_in_flight
 WHERE s.id=p_id RETURNING s.revision,s.consent;
END $$;

CREATE FUNCTION relay.operator_history(p_tenant text,p_before bigint,p_limit integer)
 RETURNS TABLE(id bigint,changed_at timestamptz,subscription_id bigint,action text,source text,subscriber text,subject text,
  event_types text[],endpoint text,enabled boolean,consent boolean,revision bigint,changed_by text)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,relay,pg_temp AS $$
BEGIN
 PERFORM relay.require_operator(p_tenant);
 IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 THEN RAISE EXCEPTION 'invalid page' USING ERRCODE='22023'; END IF;
 RETURN QUERY SELECT h.id,h.changed_at,h.subscription_id,h.action,h.source,h.subscriber,h.subject,h.event_types,h.endpoint,
 h.enabled,h.consent,h.revision,h.changed_by::text FROM relay.subscription_history h
 WHERE h.tenant=p_tenant AND (p_before IS NULL OR h.id<p_before) ORDER BY h.id DESC LIMIT p_limit;
END $$;

CREATE FUNCTION relay.consent_list(p_tenant text,p_subject text,p_after bigint,p_limit integer)
 RETURNS TABLE(id bigint,source text,subscriber text,event_types text[],destination text,enabled boolean,consent boolean,revision bigint)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,relay,pg_temp AS $$
BEGIN
 PERFORM relay.require_consent(p_tenant,p_subject);
 IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 THEN RAISE EXCEPTION 'invalid page' USING ERRCODE='22023'; END IF;
 RETURN QUERY SELECT s.id,s.source,s.subscriber,s.event_types,substring(s.endpoint FROM '^https://([^/]+)'),s.enabled,s.consent,s.revision
 FROM relay.subscription s WHERE s.tenant=p_tenant AND s.subject=p_subject AND s.id>coalesce(p_after,0) ORDER BY s.id LIMIT p_limit;
END $$;

CREATE FUNCTION relay.consent_history(p_tenant text,p_subject text,p_before bigint,p_limit integer)
 RETURNS TABLE(id bigint,changed_at timestamptz,action text,source text,subscriber text,event_types text[],destination text,
  enabled boolean,consent boolean)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,relay,pg_temp AS $$
BEGIN
 PERFORM relay.require_consent(p_tenant,p_subject);
 IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 THEN RAISE EXCEPTION 'invalid page' USING ERRCODE='22023'; END IF;
 RETURN QUERY SELECT h.id,h.changed_at,h.action,h.source,h.subscriber,h.event_types,substring(h.endpoint FROM '^https://([^/]+)'),
 h.enabled,h.consent FROM relay.subscription_history h
 WHERE h.tenant=p_tenant AND h.subject=p_subject AND (p_before IS NULL OR h.id<p_before) ORDER BY h.id DESC LIMIT p_limit;
END $$;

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
 IF s.consent=p_consent THEN RETURN QUERY SELECT s.consent,s.revision,false; RETURN; END IF;
 RETURN QUERY UPDATE relay.subscription q SET consent=p_consent WHERE q.id=p_id RETURNING q.consent,q.revision,true;
END $$;

CREATE OR REPLACE FUNCTION relay.schema_version() RETURNS integer
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,relay,pg_temp AS 'SELECT 3';
REVOKE ALL ON FUNCTION relay.operator_list(text,bigint,integer),relay.operator_create(text,text,text,text,text[],text,integer),relay.operator_update(text,bigint,bigint,text,text[],text,integer),relay.operator_history(text,bigint,integer),relay.consent_list(text,text,bigint,integer),relay.consent_history(text,text,bigint,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION relay.operator_list(text,bigint,integer),relay.operator_create(text,text,text,text,text[],text,integer),relay.operator_update(text,bigint,bigint,text,text[],text,integer),relay.operator_history(text,bigint,integer) TO relay_operator;
GRANT EXECUTE ON FUNCTION relay.consent_list(text,text,bigint,integer),relay.consent_history(text,text,bigint,integer) TO relay_consent;
COMMIT;
