# GoreeCloud Relay

Document revision: rev.7 | Edition: 0.1.0 (planning) | Last edited: 2026-12-26T18:05:27+00:00

A self-hosted event transport project for reliable webhook and event delivery. Independent transport ownership; Mesh coordinates integrations, Notify owns user-facing notifications, and Open Sync owns application-state reconciliation. No private deployment defaults.

**Development foundation only:** Go library for bounded structured event-envelope validation, HMAC v1 webhook signatures (raw decoded keys), key rotation and timestamp tolerance, and bounded retry-delay calculation; a PostgreSQL schema for source-scoped durable acceptance, finite-retention deduplication and a leased outbox ([contract](docs/PERSISTENCE.md)); and an HTTP handler that authenticates signed events and commits them to that schema ([contract and threat model](docs/INGRESS.md)); and a worker that sends deliveries to consented subscribers over HTTPS ([contract and threat model](docs/OUTBOUND.md)); and `relayd`, a server that runs them ([operation, backup and restore](docs/SERVER.md)). Separate operator and consent APIs use GoreeCloud Identity sign-in and are off by default ([rules and contract](docs/MANAGEMENT.md)). No broker, client, live permissions, UI, or deployment. Signatures do not substitute for authorization, and deduplication lasts only as long as retention. Validation is a supported subset, not complete CloudEvents conformance. Do not expose it to the internet yet.

## Local verification
Go 1.27; no external modules.
```sh
go vet ./...
go test -race -cover ./...
```

The storage contract test needs Docker and Python 3, and creates and removes one isolated container:
```sh
RELAY_POSTGRES_MAJOR=16 python3 tests/postgres/verify.py
```

The end-to-end test is a separate module that downloads the pinned pgx driver. Set `RELAY_E2E_IMAGE` to one of the images in `tests/postgres/verify.py`; without it the test is skipped:
```sh
cd tests/e2e && go test -race -v ./...
```

## Standards and license
Original Go implementation, referencing the [CloudEvents specification](https://github.com/cloudevents/spec) and [Standard Webhooks specification](https://github.com/standard-webhooks/standard-webhooks), with no imported third-party source. Apache-2.0; see LICENSE. Deployment and MIPS integration remain unimplemented. See docs/ for scope and planned gates.
