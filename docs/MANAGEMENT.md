# Relay subscription management and consent

Document revision: rev.2 | Edition: 0.1.0 (development documentation) | Last edited: 2026-12-26T18:05:27+00:00

## Scope

Operators arrange connections. Only the person concerned can agree to one. The two have separate database logins, separate functions and separate HTTP APIs.

`relayd` can run both, each on its own address. Both are off unless configured, and people sign in with GoreeCloud Identity. **Development only:** tested with disposable copies of Identity's engine; no real Identity is connected. There is no consent screen.

## Rules

- A connection names the person whose consent it needs (`subject`, an opaque identifier).
- New connections are switched off and without consent.
- No operator function can turn consent on. A person sees and decides only about their own connections.
- **Consent covers what the person saw.** Granting needs the revision they were shown. If the connection changed meanwhile, the answer is `changed` and they must look again.
- **Changing the person, destination or event types withdraws consent,** whoever makes the change. Other settings do not.
- **Withdrawing always works** and needs no revision. It stops waiting and leased deliveries, as described in [PERSISTENCE](PERSISTENCE.md).
- Repeating a choice changes nothing.
- Every change is recorded with the login and time. Decisions are kept for one year, and always the latest one of a connection that still exists, because it is the proof of its current consent.

People see the destination's host name, not its full address, and not which login made a change.

## Sign-in

Relay follows Identity's [profile for services](https://github.com/GoreeCloud/identity/blob/main/docs/SERVICE-ACCESS-TOKENS.md) and uses its shared Go module for the checks. The names below are proposals until they are registered at Identity.

| | Consent API | Operator API |
| --- | --- | --- |
| Service name | `relay-api` | `relayadmin-api` |
| Permission to read | `relay.consents.read` | `relayadmin.connections.read` |
| Permission to change | `relay.consents.write` | `relayadmin.connections.write` |
| Who | Anyone who signs in, for themselves only | Only the people listed in the configuration |
| Recent sign-in | Not needed | Within five minutes, for a change |

- A token for one API is refused by the other.
- Every request asks Identity whether the token is still valid. If Identity cannot be reached, the request is refused. Events keep moving.
- Service accounts and programs acting for someone else are refused.
- Each API has its own key, which stays on the machine that runs Relay.
- Each operator has their own database login, so the history shows who made a change.
- A person is identified by `sub` at the one issuer that is configured. **Before changing the issuer, withdraw all consent:** the same identifier could mean someone else there.

While Identity is down, nobody can withdraw consent through the API. An administrator can still stop deliveries in the database by setting `enabled` to false or `consent` to false, or by stopping Relay.

## Database logins

| Role | Grant | May |
| --- | --- | --- |
| `relay_operator` | `operator_grant(principal, tenant)` | List, create, change, switch and remove connections of one tenant, and read its history |
| `relay_consent` | `consent_grant(principal, tenant, subject)` | List, grant and withdraw for that person, and read their history |

`relayd` needs one login for each operator, and one `*` login for the consent API. `subject` may be `*` only for a service that authenticates people itself and passes on who they are. Such a login can decide for anyone in the tenant, so protect it like an identity service. Grants are pinned to a login's OID. The subject `unassigned` marks a connection that has no person yet; nobody can decide about it.

## Operator API

| Method and path | Body | Result |
| --- | --- | --- |
| `GET /v1/subscriptions?after=&limit=` | | Page of connections |
| `POST /v1/subscriptions` | `source`, `subscriber`, `subject`, `event_types`, `endpoint`, optional `max_in_flight` | 201 with `id` and `revision` |
| `PUT /v1/subscriptions/{id}` | `revision`, `subject`, `event_types`, `endpoint`, `max_in_flight` | New `revision` and whether consent remains |
| `PUT /v1/subscriptions/{id}/enabled` | `enabled` | New `revision` |
| `DELETE /v1/subscriptions/{id}` | | 204; history stays |
| `GET /v1/subscription-history?before=&limit=` | | Changes, newest first |

## Consent API

| Method and path | Body | Result |
| --- | --- | --- |
| `GET /v1/consents?after=&limit=` | | The person's connections |
| `PUT /v1/consents/{id}` | `consent`; to grant, also `revision` | `consent`, `revision`, `changed` |
| `DELETE /v1/consents` | | Withdraws everything; returns how many |
| `GET /v1/consent-history?before=&limit=` | | The person's own history, newest first |

Pages hold 1 to 100 entries, 50 by default. `next` continues the list and is null at the end. Bodies are one JSON object of at most 32 KiB, sent as `application/json`; unknown fields are refused.

Errors are `{"status":"<code>"}`: 400 `invalid`, 401 `unauthorized` or `sign_in_again`, 403 `denied`, 404 `not_found`, 409 `changed`, `exists` or `limit_reached`, 503 `unavailable`. Another person's connection answers 404, as if it did not exist. `WWW-Authenticate` says what is missing: a valid token, a permission or a recent sign-in.

## Threat model

| Threat | Control | Remaining risk |
| --- | --- | --- |
| Operator consents for someone | Separate role, login and functions; operator requests with a consent field are refused | The schema owner and database administrators can still change rows; the change is recorded |
| Operator names the wrong person, for example themselves | The person named is part of what is recorded, and changing it withdraws consent | **Not prevented.** Relay does not know whose data a source carries, so it takes the operator's word. Review the history until a source can name its own person |
| Person decides for another | The person comes from the authenticator, never from the request; checked again in the database | A `*` login that passes on the wrong person |
| Agreeing to something that changed | Revision required to grant; relevant changes withdraw consent | None known |
| Stolen operator token | Lives five minutes at most, can be revoked at once, and changes need a recent sign-in | Reading until it expires or is revoked |
| Flood of requests | Separate addresses and limits, so events and consent do not block each other; Identity is asked only about properly signed tokens | No limit by address; provide it in front |
| Request from another website | JSON content type required, no cross-origin permission given | An authenticator that relies on cookies must add its own protection |
| Guessing connection numbers | Same 404 for unknown and other people's | None known |
| Tampering with history | Written by trigger; no role can read or change the table directly | Database administrators; TRUNCATE is not recorded |

## Upgrade from schema version 2

1. Stop Relay and take a backup.
2. As an administrator, create the roles: `CREATE ROLE relay_operator NOLOGIN; CREATE ROLE relay_consent NOLOGIN;`
3. As the schema owner, run `storage/postgres/002-consent-management.sql`.
4. Start the matching `relayd`, which refuses other versions.
5. Name the person for each connection, then ask them to consent.

Version 2 did not record whose consent was given, so the upgrade withdraws all of it and closes waiting deliveries. New installations run `001-foundation.sql`, then this file.

To go back, stop Relay, run `002-consent-management.down.sql` and start the previous `relayd`. Consent given under version 3 stays switched on, but whose it was is lost. Tests check that the result is identical to version 2.
