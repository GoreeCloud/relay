# Changelogs

Document revision: rev.3 | Edition: 0.1.0 (planning) | Last edited: 2026-12-22T11:38:22+00:00

2026-12-22 — Authenticated HTTP ingress handler and database/sql store adapter. Requests are verified by HMAC, bound to one configured source, and committed before a 202 response. End-to-end tests use a real PostgreSQL 16 and 18, including outage and restart. No server binary, release or deployment.

2026-12-22 — PostgreSQL development schema for durable, source-scoped event acceptance: atomic event and outbox insert, byte-exact idempotency, per-source quota, fenced worker leases, finite retry, expiry and retention. Contract tests run on PostgreSQL 16 and 18. During review, publish was found to exceed its quota and mishandle duplicates when a caller chose REPEATABLE READ; it now requires READ COMMITTED. CI Go toolchain moved to 1.27.5. No software release or deployment.

2026-12-13 — Initial original offline Go development foundation and test suite; no software release or deployment.
