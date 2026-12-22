# Relay authenticated ingress

Document revision: rev.3 | Edition: 0.1.0 (development documentation) | Last edited: 2026-12-22T18:01:24+00:00

## Scope

`ingress` is an HTTP handler, not a server. `pgstore` connects it to the schema in [PERSISTENCE](PERSISTENCE.md). The program that runs it is described in [SERVER](SERVER.md). Mesh orchestrates integrations and may consume this contract; Relay owns event transport, Notify owns recipient delivery and Open Sync owns application state.

## Request

`POST /v1/publishers/{publisher}/events`

| Part | Requirement |
| --- | --- |
| `Content-Type` | `application/cloudevents+json`, UTF-8, no `Content-Encoding` |
| `Webhook-Id` | Exactly one; equal to the event `id` |
| `Webhook-Timestamp` | Exactly one; Unix seconds within 5 minutes |
| `Webhook-Signature` | Exactly one header; Standard Webhooks `v1` HMAC-SHA256 values over the raw body |
| Body | Structured JSON event, at most 64 KiB, whose `source` is the one configured for the publisher |

`Webhook-Id` cannot contain a dot, because the signed text uses dots as separators. Event IDs sent through ingress therefore cannot contain one either. Outbound deliveries use a different `Webhook-Id`; see [OUTBOUND](OUTBOUND.md).

## Response

The body is `{"status":"<code>"}`. It never contains payloads, storage IDs or error detail.

| Status | Code | Sender action |
| --- | --- | --- |
| 202 | `accepted`, `duplicate` | Done. The event is committed. It has not been delivered to anyone. |
| 400 | `invalid_event`, `unreadable` | Fix the event; do not retry unchanged. |
| 401 | `unauthorized` | Check the key, clock and publisher name. The cause is not disclosed. |
| 403 | `source_denied` | The source is not granted to this publisher. |
| 409 | `identity_conflict` | This ID was already used with different bytes. |
| 413, 415 | `too_large`, `unsupported_media_type` | Fix the request. |
| 429 | `quota_exhausted` | Retained events fill the source quota. Space returns when they are purged. |
| 429 | `rate_limited` | Too many requests. Wait at least the `Retry-After` time, then resend. |
| 503 | `busy`, `unavailable` | Resend the same bytes with a new timestamp and signature. |

A 503 can follow a commit whose confirmation was lost. Resending identical bytes returns `duplicate`, so a sender never needs to guess. This holds only within retention.

## Threat model

| Threat | Control | Remaining risk |
| --- | --- | --- |
| Forged or altered event | HMAC over ID, timestamp and raw body, checked before parsing or storage | A stolen key is valid until removed |
| Replay | 5-minute window, then byte-exact deduplication by source and ID | After purge, an ID can be accepted again |
| Publisher claims another source | Source comes from configuration and is compared with the payload; the database login is checked again | Wrong operator configuration |
| Cross-tenant access | One database login and pool per publisher; scope from `session_user` | A pool shared between publishers would defeat this |
| Key reuse across publishers | Rejected at construction, since the path is not signed | None known within one handler; separate handlers are not compared |
| Publisher name probing | Same status and body as a bad signature, and an HMAC is still computed | Exact timing equality is not claimed |
| Memory or connection exhaustion | 64 KiB body limit, bounded body read time, per-publisher limit on store calls | Connection and request rates must be limited by the server or proxy |
| Data in logs | The observer receives only publisher name and outcome code | The server or proxy may log on its own |

Revoking a grant in the database takes effect on the next request. Removing a key requires building a new handler. GoreeCloud Identity, GoreeShield consent and Wardveil are not connected.

## Operator requirements

Terminate TLS in front of the handler. Set `ReadHeaderTimeout`, `ReadTimeout`, `IdleTimeout` and `MaxHeaderBytes` on the server. Load keys from a managed secret store. Give each publisher its own login with the timeouts described in PERSISTENCE.

## Dependencies

The library uses only the Go standard library. The end-to-end test is a separate module that uses [pgx](https://github.com/jackc/pgx) 5.13.0 (MIT) as the `database/sql` driver, pinned by checksum in `tests/e2e/go.sum`.
