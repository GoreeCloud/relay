# Relay PostgreSQL development persistence

Document revision: rev.8 | Edition: 0.1.0 (development documentation) | Last edited: 2026-12-27T05:14:06+00:00

## Ownership and scope
Original SQL, not a Notify schema fork. Mesh orchestrates; Relay owns event transport; Notify owns recipient-specific delivery; Open Sync owns state reconciliation. This development slice implements event acceptance, subscriptions and one delivery record per event and subscription, not webhook I/O (see [INGRESS](INGRESS.md) and [OUTBOUND](OUTBOUND.md)), live Identity authorization, encrypted application payloads or a production migration.

## Contract
A separately provisioned non-login migration owner creates the schema and owns functions. Non-login capability groups relay_publisher, relay_worker and relay_maintenance receive only explicit function EXECUTE and schema USAGE; distinct login roles and enabled grant rows determine source/tenant scope via session_user. No public schema access. Do not use shared pool logins to impersonate users: the live Identity adapter and trusted mapping are unimplemented. Use parameterized calls, not user-built SQL. Grant changes are serialized against admitted work with row locks; source-policy row locks serialize quota and acceptance. Scope is not inferred from caller-supplied JSON. No credentials in source.

**Isolation.** publish runs only at READ COMMITTED and refuses any other level (SQLSTATE 25001). The source-policy row lock serializes quota and duplicate checks only when each statement sees the latest commit. The caller picks the isolation level, and with an older snapshot a waiting publisher was observed to exceed its quota and to receive a raw unique violation for a matching duplicate. Both cases are now regression tests.

**Open transactions.** A login that leaves a transaction open keeps its row locks: a publisher blocks its own source, and a worker's uncommitted claim hides that delivery even after the lease expires. Set idle_in_transaction_session_timeout, statement_timeout and lock_timeout on every publisher and worker login.

**Grants belong to a login, not a name.** Each grant is pinned to the OID of the login that existed when it was written. Dropping a login and creating another with the same name leaves the new one with no access. This does not protect a restore: a rebuilt cluster can assign the same OIDs again. After any restore, run `storage/postgres/after-restore.sql` and follow [SERVER](SERVER.md).

**SQLSTATE contract for publish.** 42501 denied, 22023 invalid event, 23505 identity conflict, 54000 quota exhausted, 25001 wrong isolation level.

publish(source, raw bytes): validates bounded structured JSON subset (64 KiB, at most 64 top-level fields, depth 32); exact raw bytes retained for source+ID idempotency within the granted tenant. Matching duplicate returns existing ID; different bytes conflict, even semantically equivalent JSON. The event and its deliveries insert atomically. Per-source 1–100000 retained events, counted exactly in the policy row; TTL 60–86400 seconds; retention for idempotency extends 24 hours beyond expiry. The bounded purge is an explicit operation for a dedicated relay_maintenance login that can read nothing; the server runs it once a minute. Once purged, a previously used ID may be accepted again; retention is finite, not permanent replay protection. Future authenticated webhook ingress must verify HMAC before calling publish; no signature verification at SQL boundary. Text attributes are bounded in bytes to match the Go validator, reject control characters and surrounding whitespace, and an optional time must be a valid RFC 3339 timestamp. The two validators are close but not identical (for example URI syntax is checked only in Go), so ingress must run both. SQL validates a subset, not full CloudEvents compliance.

## Subscriptions and consent
A subscription names one subscriber, one source, the exact event types wanted (or `*`) and one https destination. At most 64 per source. Two switches must both be on, and both default to off:

| Switch | Meaning |
| --- | --- |
| `enabled` | An operator allows this connection |
| `consent` | The person named in `subject` agreed; see [MANAGEMENT](MANAGEMENT.md) |

Rules:

- **Granting starts now.** Only events accepted while both switches are on create deliveries. Earlier events are never sent.
- **Withdrawing takes effect at once.** After it commits, no content is released, even to a worker already holding the delivery. Content already released cannot be recalled.
- **Granting again starts fresh.** Changing a switch, the person, the destination, the event types or the description takes a new revision, and changing any but a switch also withdraws consent. Deliveries waiting under an older revision are closed as `withdrawn`. An event accepted for one destination is therefore never sent to another.
- **Decisions are recorded.** A trigger writes each creation, material change and removal to `subscription_history` with the login and time. Runtime roles cannot read or change it. A superuser can, and TRUNCATE is not recorded. Decisions are kept for one year, and always the latest one of a subscription that still exists.

These rules follow Notify's consent model and GoreeShield's revision model, so an adapter can be added later. There is no GoreeShield connection or consent screen. Subscribers receive the whole event; field-level minimization is not implemented.

## Worker contract
| Step | Function | Behavior |
| --- | --- | --- |
| 1 | `claim(tenant, lease)` | Leases one permitted delivery and returns its ID, generation, attempt and subscriber. No event content. Withdrawn deliveries are skipped without using an attempt. |
| 2 | `prepare(tenant, delivery, generation)` | Returns the destination, exact body and remaining lease time, only for the current lease holder and only if still permitted. No row means do not send. |
| 3 | `finish(tenant, delivery, generation, outcome, retry)` | `accepted`, `retry` (1–3600 seconds) or `rejected`. A retry after withdrawal becomes `withdrawn`. |
| Periodic | `reap(tenant)` | Closes up to 100 expired, exhausted or withdrawn deliveries. |

At most twelve attempts. Leases last 1–300 seconds and never outlive the event. `accepted` means the destination acknowledged receipt, not that it processed the event. `max_in_flight` (default 4) stops one slow subscriber from holding every worker; concurrent claims may briefly exceed it. The cost of a claim depends on the number of subscriptions, not on the backlog or on finished deliveries in retention. A crash after sending and before finishing causes a repeat, so delivery is at least once and receivers must deduplicate, by `Webhook-Id` or by source and event ID together.

A worker that keeps a transaction open after `prepare` delays a withdrawal of that subscription. Commit before sending.

## Qualification
Run `python3 tests/postgres/verify.py` with the pinned OCI image available locally. `RELAY_POSTGRES_MAJOR` selects 16 (default) or 18, and hosted CI runs both; the fixture uses an isolated disposable container, no host mounts or ports, synthetic database login roles and local socket trust only. Tests exercise exact byte duplicate/conflict, attribute bounds, concurrent acceptance, concurrent quota admission, stale-snapshot refusal, scope and direct access denial, body/depth bounds, quota, transaction rollback, fan-out by type, consent defaults, withdrawal before and during a lease, revision changes, the in-flight limit, the decision record, recreated logins, worker fencing/retry, grant withdrawal, concurrent claims, expiry/purge and abrupt restart of the same disposable volume. No production credential, migration, backup/restore or performance qualification. Review the deployment threat model, live Identity/consent, least-privileged connection pool, encrypted payloads, retention policy, source fairness, failover, and SSRF-safe egress before using this schema beyond development.
