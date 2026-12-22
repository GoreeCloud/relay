# Implemented features

Document revision: rev.6 | Edition: 0.1.0 (planning) | Last edited: 2026-12-22T12:39:27+00:00

Development foundation: bounded envelope validation, HMAC v1 signing/verification with rotation/timestamp checks, and bounded retry calculation.

Development storage contract (PostgreSQL 16 and 18, disposable-container tests only): scope from the database login and an explicit grant; atomic event and delivery insert; byte-exact duplicate detection within retention; per-source quota that holds under concurrency; body, depth and attribute bounds; worker claims with lease generation fencing, at most twelve attempts, expiry, reaping and owner-only purge; recovery after abrupt restart. See [PERSISTENCE](PERSISTENCE.md).

Development ingress (PostgreSQL 16 and 18, end-to-end tests over local HTTP): signature verified before parsing; publisher bound to one source and one database login; 202 only after commit; safe resend after an unknown outcome; bounded body, read time and concurrent store calls; responses and observer carry no payload or error detail. See [INGRESS](INGRESS.md).

Development subscriptions (same tests): one delivery per event and permitted subscription; exact type filters; enablement and consent both off by default; withdrawal ordered against content release; a new revision for every material change; decision record; per-subscriber in-flight limit.

Development outbound worker (PostgreSQL 16 and 18, end-to-end tests with a verifying HTTPS receiver on loopback): exact signed body; private and metadata addresses refused at connection time unless an operator opens a private network for one subscriber; retry, rejection and repeat after a lost result; withdrawal during a lease. See [OUTBOUND](OUTBOUND.md).

Development server (same tests, plus the container image running read-only without capabilities): configuration and secret-file checks, key and certificate rotation by reload, rejected bad reloads, refusal of elevated or shared database logins, per-publisher rate limits, probes, database outage and recovery, delivery finished during shutdown, retention cleanup, and restore from a backup older than a consent withdrawal. See [SERVER](SERVER.md).

Limits: no address-based limits for unauthenticated clients, metrics or processing receipts, no payload encryption, no live Identity, no GoreeShield connection or way for a person to set consent, no field-level minimization, no version-to-version migration, performance or production qualification. No UI, production security or MIPS qualification.
