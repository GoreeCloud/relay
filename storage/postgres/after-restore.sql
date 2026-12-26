-- Run as the schema owner immediately after restoring a backup and before any
-- program connects. A backup can predate a withdrawal of consent or of access, and
-- login OIDs can match by coincidence in a rebuilt cluster, so nothing restored is
-- trusted. Turning a subscription off also closes every delivery it had waiting.
-- Review each row before turning it on again; see docs/SERVER.md.
BEGIN;
UPDATE relay.publisher_grant SET enabled=false;
UPDATE relay.worker_grant SET enabled=false;
UPDATE relay.operator_grant SET enabled=false;
UPDATE relay.consent_grant SET enabled=false;
UPDATE relay.subscription SET enabled=false;
COMMIT;
