# Implemented features

Document revision: rev.3 | Edition: 0.1.0 (planning) | Last edited: 2026-12-22T11:38:22+00:00

Development foundation: bounded envelope validation, HMAC v1 signing/verification with rotation/timestamp checks, and bounded retry calculation.

Development storage contract (PostgreSQL 16 and 18, disposable-container tests only): scope from the database login and an explicit grant; atomic event and outbox insert; byte-exact duplicate detection within retention; per-source quota that holds under concurrency; body, depth and attribute bounds; worker claims with lease generation fencing, at most five attempts, expiry, reaping and owner-only purge; recovery after abrupt restart. See [PERSISTENCE](PERSISTENCE.md).

Development ingress (PostgreSQL 16 and 18, end-to-end tests over local HTTP): signature verified before parsing; publisher bound to one source and one database login; 202 only after commit; safe resend after an unknown outcome; bounded body, read time and concurrent store calls; responses and observer carry no payload or error detail. See [INGRESS](INGRESS.md).

Limits: one delivery per event, no subscriber fan-out, no server binary, TLS, request rate limiting or outbound delivery, no payload encryption, no live Identity or consent, no backup/restore, migration, performance or production qualification. No UI, production security or MIPS qualification.
