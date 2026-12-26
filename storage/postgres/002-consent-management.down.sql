-- Return from schema version 3 to 2. Run as the schema owner, with Relay stopped, after a
-- backup. Operator and consent logins stop working. Whose consent was given is lost, but
-- the consent switches themselves are kept, because version 2 still obeys them.
BEGIN;
DO $$ BEGIN
 IF relay.schema_version()<>3 THEN RAISE EXCEPTION 'this step needs schema version 3'; END IF;
END $$;
REVOKE ALL ON FUNCTION relay.schema_version() FROM relay_operator,relay_consent;
REVOKE ALL ON SCHEMA relay FROM relay_operator,relay_consent;
DROP FUNCTION relay.require_operator(text),relay.operator_list(text,bigint,integer),relay.operator_create(text,text,text,text,text[],text,integer),relay.operator_update(text,bigint,bigint,text,text[],text,integer),relay.operator_enable(text,bigint,boolean),relay.operator_remove(text,bigint),relay.operator_history(text,bigint,integer),relay.require_consent(text,text),relay.consent_list(text,text,bigint,integer),relay.consent_decide(text,text,bigint,boolean,bigint),relay.consent_withdraw_all(text,text),relay.consent_history(text,text,bigint,integer),relay.purge_history();
DROP TABLE relay.operator_grant,relay.consent_grant;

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
 NEW.revision:=OLD.revision;
 IF (NEW.enabled,NEW.consent,NEW.endpoint,NEW.event_types) IS DISTINCT FROM (OLD.enabled,OLD.consent,OLD.endpoint,OLD.event_types) THEN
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
 INSERT INTO relay.subscription_history(subscription_id,tenant,source,subscriber,action,revision,event_types,endpoint,enabled,consent)
 VALUES(r.id,r.tenant,r.source,r.subscriber,what,r.revision,r.event_types,r.endpoint,r.enabled,r.consent);
 RETURN NULL;
END $$;

DROP INDEX relay.subscription_subject,relay.history_tenant,relay.history_subject,relay.history_subscription,relay.history_age;
ALTER TABLE relay.subscription DROP COLUMN subject;
ALTER TABLE relay.subscription_history DROP COLUMN subject;
CREATE OR REPLACE FUNCTION relay.schema_version() RETURNS integer
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,relay,pg_temp AS 'SELECT 2';
COMMIT;
