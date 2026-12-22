# Changelogs

Document revision: rev.2 | Edition: 0.1.0 (planning) | Last edited: 2026-12-22T11:32:17+00:00

2026-12-22 — PostgreSQL development schema for durable, source-scoped event acceptance: atomic event and outbox insert, byte-exact idempotency, per-source quota, fenced worker leases, finite retry, expiry and retention. Contract tests run on PostgreSQL 16 and 18. During review, publish was found to exceed its quota and mishandle duplicates when a caller chose REPEATABLE READ; it now requires READ COMMITTED. CI Go toolchain moved to 1.27.5. No software release or deployment.

2026-12-13 — Initial original offline Go development foundation and test suite; no software release or deployment.
