# Integrations

Document revision: rev.4 | Edition: 0.1.0 (planning) | Last edited: 2026-12-22T12:06:32+00:00

Mesh orchestrates; Relay owns event transport. Notify retains domain notification delivery, Open Sync owns app-state sync, Nexus API owns capability invocation. GC UI, Mesh, Identity, Open Sync, Wardveil and GoreeShield applicable; all unqualified. Notify and optional AI unqualified. PostgreSQL 16 or 18 is the development store; no extension is required. Its login grants are not GoreeCloud Identity, and its consent switch follows GoreeShield's revision model without being connected to GoreeShield. Ingress accepts Standard Webhooks v1 signatures and structured CloudEvents JSON; interoperability with third-party senders has not been tested. No credentials or production endpoints.
