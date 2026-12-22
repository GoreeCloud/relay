# Changelogs

Document revision: rev.5 | Edition: 0.1.0 (planning) | Last edited: 2026-12-22T12:12:24+00:00

2026-12-22 — Outbound HTTPS worker: signed requests, destination checks at connection time, no redirects or proxies, bounded retries with random spread. The attempt limit rose from 5 to 12, because five attempts ended after about 75 seconds and lost events during a short subscriber outage. No server binary, release or deployment.

2026-12-22 — Subscriptions with fan-out, replacing the single outbox row per event. Delivery requires both operator enablement and recorded consent; withdrawal stops waiting and leased deliveries. Workers now claim without content and call prepare before sending. Grants are pinned to a login's OID. The worker functions are incompatible with the previous development schema, which was never deployed.

2026-12-22 — Authenticated HTTP ingress handler and database/sql store adapter. Requests are verified by HMAC, bound to one configured source, and committed before a 202 response. End-to-end tests use a real PostgreSQL 16 and 18, including outage and restart. No server binary, release or deployment.

2026-12-22 — PostgreSQL development schema for durable, source-scoped event acceptance: atomic event and outbox insert, byte-exact idempotency, per-source quota, fenced worker leases, finite retry, expiry and retention. Contract tests run on PostgreSQL 16 and 18. During review, publish was found to exceed its quota and mishandle duplicates when a caller chose REPEATABLE READ; it now requires READ COMMITTED. CI Go toolchain moved to 1.27.5. No software release or deployment.

2026-12-13 — Initial original offline Go development foundation and test suite; no software release or deployment.
