# Changelogs

Document revision: rev.10 | Edition: 0.1.0 (planning) | Last edited: 2026-12-27T05:14:06+00:00

2026-12-26 — Plain words for people (schema version 4): every connection has a name for the app and the place and says what is sent, when, and how long it is kept. Nobody can agree without that, and changing it withdraws consent. The history says what happened and whether the person or an administrator did it. The upgrade withdraws existing consent, because nobody was shown a description before. No release or deployment.

2026-12-26 — GoreeCloud Identity sign-in for the operator and consent APIs, now part of the server and off by default. Each has its own address, service name, permissions and key. Operators are listed by name, use their own database login, and need a recent sign-in to change anything. Uses Identity's shared Go module. Tested with a disposable copy of Identity's engine, its own sign-in page and synthetic people; nothing is registered at a real one. No release or deployment.

2026-12-26 — Subscription management and consent (schema version 3): each connection names the person whose consent it needs; separate operator and consent roles, functions and HTTP APIs; consent tied to the revision the person saw and withdrawn when the person, destination or event types change; one year of history. First numbered schema upgrade, with a tested way back. The upgrade withdraws existing consent, because version 2 did not record whose it was. PostgreSQL test images updated to current builds. Not in the server yet; no release or deployment.

2026-12-22 — Fixes from the first staging trial. Claiming a delivery read every delivery of a subscription, so it slowed with history and hit the statement timeout at 3600 events; it now reads only the oldest due one, with a regression test. The per-source limit rose from 1000 to 100000 retained events, because retention of at least 24 hours made 1000 about one day's events. Outbound `Webhook-Id` now covers source and event ID, because receivers deduplicating by event ID alone would lose events when two sources used the same one. Schema version is 2.

2026-12-22 — Private staging kit in `tests/staging`, with a repeatable trial.

2026-12-22 — `relayd` server: strict configuration, secrets from protected files, reload without a restart, per-publisher rate limits, TLS, health probes, retention cleanup on a dedicated login, clean shutdown and a minimal container image. Workers now finish a delivery in progress when stopping instead of abandoning it. Schema gains a version number and the relay_maintenance role. No release or deployment.

2026-12-22 — Correction: earlier documentation said grants fail closed after restoring to another cluster. A rebuilt cluster can assign the same login OIDs, so they may not, and a backup can also restore consent that was withdrawn later. `after-restore.sql` now turns everything off, with a tested restore procedure.

2026-12-22 — Outbound HTTPS worker: signed requests, destination checks at connection time, no redirects or proxies, bounded retries with random spread. The attempt limit rose from 5 to 12, because five attempts ended after about 75 seconds and lost events during a short subscriber outage. No server binary, release or deployment.

2026-12-22 — Subscriptions with fan-out, replacing the single outbox row per event. Delivery requires both operator enablement and recorded consent; withdrawal stops waiting and leased deliveries. Workers now claim without content and call prepare before sending. Grants are pinned to a login's OID. The worker functions are incompatible with the previous development schema, which was never deployed.

2026-12-22 — Authenticated HTTP ingress handler and database/sql store adapter. Requests are verified by HMAC, bound to one configured source, and committed before a 202 response. End-to-end tests use a real PostgreSQL 16 and 18, including outage and restart. No server binary, release or deployment.

2026-12-22 — PostgreSQL development schema for durable, source-scoped event acceptance: atomic event and outbox insert, byte-exact idempotency, per-source quota, fenced worker leases, finite retry, expiry and retention. Contract tests run on PostgreSQL 16 and 18. During review, publish was found to exceed its quota and mishandle duplicates when a caller chose REPEATABLE READ; it now requires READ COMMITTED. CI Go toolchain moved to 1.27.5. No software release or deployment.

2026-12-13 — Initial original offline Go development foundation and test suite; no software release or deployment.
