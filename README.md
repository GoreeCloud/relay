# GoreeCloud Relay

Document revision: rev.1 | Edition: 0.1.0 (planning) | Last edited: 2026-12-13T18:31:41+00:00

A self-hosted event transport project for reliable webhook and event delivery. Independent transport ownership; Mesh coordinates integrations, Notify owns user-facing notifications, and Open Sync owns application-state reconciliation. No private deployment defaults.

**Development foundation only:** Go library for bounded structured event-envelope validation, HMAC v1 webhook signatures (raw decoded keys), key rotation and timestamp tolerance, and bounded retry-delay calculation. No server, durable deduplication, broker, client, live permissions, UI, or deployment. Signatures do not substitute for authorization or atomic replay protection. Validation is a supported subset, not complete CloudEvents conformance. Do not expose this library directly as a service.

## Local verification
Go 1.27; no external modules.
```sh
go vet ./...
go test -race -cover ./...
```

## Standards and license
Original Go implementation, referencing the [CloudEvents specification](https://github.com/cloudevents/spec) and [Standard Webhooks specification](https://github.com/standard-webhooks/standard-webhooks), with no imported third-party source. Apache-2.0; see LICENSE. Deployment, storage, MIPS, transport security, SSRF protection and durable delivery remain unimplemented. See docs/ for scope and planned gates.
