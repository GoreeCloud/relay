# Relay outbound delivery

Document revision: rev.3 | Edition: 0.1.0 (development documentation) | Last edited: 2026-12-22T18:01:24+00:00

## Scope

`outbound` is a worker library that sends claimed deliveries over HTTPS. `pgstore.Queue` connects it to the schema in [PERSISTENCE](PERSISTENCE.md), which decides who may receive what. The program that runs it is described in [SERVER](SERVER.md).

## Request

A POST of the exact stored event bytes to the subscription's destination, with `Content-Type: application/cloudevents+json` and Standard Webhooks headers. `Webhook-Id` is `evt_` followed by a digest of the source and event ID. It stays the same across retries. Event IDs are unique only within their source, so the event ID alone would make a receiver of two sources discard one of them as a repeat. While keys rotate, one signature per key is sent, separated by spaces.

Delivery is at least once. A receiver must verify the signature, check the timestamp and ignore a `Webhook-Id` it has already processed.

## Outcomes

| Response | Result |
| --- | --- |
| 2xx | `accepted`: receipt acknowledged, not proof of processing |
| 408, 425, 429, 5xx, no connection, TLS failure, timeout | Retry |
| 3xx | `failed`: redirects are never followed |
| Other 4xx, destination not permitted, invalid destination | `failed`: not retried |

Up to 12 attempts with exponential delay from 5 seconds to 1 hour and random spread, about one to two and a half hours in total. `Retry-After` in seconds is honored up to 1 hour. Delivery also stops when the event expires, so the source's time to live must be at least as long as the outage to be survived.

## Destination control

The address is checked after name resolution and immediately before each connection, so a name that changes between check and use gains nothing.

- Public addresses are allowed on port 443 only, unless the operator lists other ports.
- Loopback, private, shared (100.64.0.0/10), link-local, multicast, documentation and IPv4-embedding IPv6 ranges are refused.
- An operator can open specific private networks for one subscriber with `Target.Private`. Link-local addresses, which hold cloud metadata services, can never be opened.
- This allowance is program configuration, not database data. Changing a subscription row cannot open the private network.
- Proxy settings in the environment are ignored, because a proxy would hide the real destination.

Opening a network allows every address in it on the listed ports. Prefer a single address (`/32` or `/128`).

## Threat model

| Threat | Control | Remaining risk |
| --- | --- | --- |
| Request forgery into internal services | Connect-time address check, port list, no redirects, no proxy | Anything inside a network the operator opened |
| Sending after consent is withdrawn | Content is released only by `prepare`, which rechecks permission | A request already in progress cannot be recalled |
| Impersonated receiver | TLS 1.2 or later with certificate verification | A compromised certificate authority or endpoint |
| Impersonated Relay | HMAC signature per subscriber | A stolen key is valid until removed |
| Hostile or slow receiver | Time, header and response limits; per-subscriber in-flight limit; response body discarded | Slow receivers still occupy a worker until the timeout |
| Data in logs | The observer gets subscriber name, outcome and a fixed reason code | Errors passed to `report` come from the database driver and should be treated as internal |

Each subscriber should have its own key. The library does not reject a key shared between subscribers.

## Not implemented

Processing receipts, per-field minimization, ordering, circuit breaking, dead-letter review, payload encryption at rest, and connections to GoreeCloud Identity, GoreeShield, Wardveil or Mesh.
