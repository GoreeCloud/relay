# Relay server

Document revision: rev.5 | Edition: 0.1.0 (development documentation) | Last edited: 2026-12-27T05:14:06+00:00

`relayd` runs event ingress, outbound delivery and retention cleanup in one process. It is development software: tested in disposable containers, not deployed or released. It is a separate Go module in `server/`, so the library stays free of third-party dependencies.

## Configuration

One JSON file; see `server/relay.example.json`. Unknown fields are errors. It contains no secrets, only paths, relative to the file itself.

| Field | Meaning |
| --- | --- |
| `listen` | Event listener. Any address other than loopback needs `tls` or `behind_tls_proxy`. |
| `health_listen` | Probe listener. Keep it on loopback or a private network. |
| `tls` | `cert_file` and `key_file`. TLS 1.2 or later. |
| `behind_tls_proxy` | States that a proxy on a private network terminates TLS. |
| `allow_plaintext_database` | Permits an unencrypted connection to a database on another host. Off by default; use `sslmode=verify-full` instead where possible. |
| `max_requests` | Requests in progress at once, default 64. |
| `publishers` | Name, source, 1 to 4 `key_files`, `database_url_file`, `rate_per_minute` (default 600, with a burst of one tenth). |
| `tenants` | Name, `database_url_file`, `workers` (default 2) and `subscribers`: `key_files`, `private_networks`, `ports`, `ca_file`. |
| `operator_api` | Off unless present. `listen`, `identity`, and `operators`: `name`, `subject`, `tenant`, `database_url_file`. See [MANAGEMENT](MANAGEMENT.md). |
| `consent_api` | Off unless present. `listen`, `identity`, `tenant`, `database_url_file`. |
| `identity` | In each of the two: `issuer`, `key_file`, `apps` (client IDs that people may use), and `ca_file` for a private certificate authority. |
| `maintenance` | `database_url_file` for the cleanup login. Without it nothing is purged and source quotas eventually fill. |

Check a configuration without contacting the database: `relayd -config relay.json -check`.

## Management listeners

The two management APIs listen on their own addresses, with the same `tls` or `behind_tls_proxy` setting as events. Keep the operator address on a private network. Each allows 32 requests in progress.

Make one Identity key for each API where Relay runs, then register its public half at Identity. Relay refuses one key for both. From the `server` folder:

```sh
go run github.com/GoreeCloud/identity/integrations/oidc/accesstoken/cmd/client-key new --out relay-api.key
```

Relay starts without Identity and connects when someone first signs in.

## Secrets

Each secret is a file holding one value, supplied by any secret manager. Signing keys use the Standard Webhooks form, `whsec_` followed by base64 of 24 to 64 random bytes. Database files hold a PostgreSQL address.

A file is refused if other users can read it or its group can change it; use mode 0400 or 0440. An Identity key must be readable by its owner alone, and not a link. Error messages and logs name files, never their content. Because Relay reads files rather than calling a secret manager, it starts even while that manager is down.

## Database logins

Every publisher, tenant and the maintenance task needs its own login. The server refuses to start with a superuser or other elevated login, a login without the expected role, a login used twice, or a schema version it was not built for.

```sql
CREATE ROLE relay_pub_example LOGIN;  -- set authentication separately
GRANT relay_publisher TO relay_pub_example;
ALTER ROLE relay_pub_example SET idle_in_transaction_session_timeout = '10s';
```

The server sets statement, lock and idle-transaction timeouts on its own sessions. Set them on the logins as well, so they hold for any other client.

## Reload

SIGHUP rereads the configuration, keys and certificate. The new set is built and verified before it replaces the old one, and work in progress finishes on the old one. If anything is wrong, the error is logged and the old set stays in use. Listener addresses, `max_requests` and turning TLS on or off need a restart. This includes turning a management API on or off. Rate-limit allowances start again after a reload.

To rotate a key: add the new file beside the old one and reload, move the other side to the new key, then remove the old file and reload.

## Probes and logs

`/healthz` answers 200 while the process runs. `/readyz` answers 200 only when every database login works. Both return a status code and nothing else. `relayd -health` asks a running server, for container health checks.

Logs are JSON on standard error: publisher, tenant, subscriber or operator name with an outcome code. They contain no payloads, tokens, personal identifiers, event IDs, endpoints, addresses, keys or driver messages.

## Container

```sh
docker build -f server/Containerfile -t relayd .
docker run --read-only --cap-drop ALL --security-opt no-new-privileges \
  --memory 128m --pids-limit 64 --stop-timeout 30 \
  --user "$(id -u):$(id -g)" -v /path/to/config:/etc/relay:ro relayd
```

The image contains the program, public certificate roots and the license; there is no shell. The user must be able to read the secret files. Allow 30 seconds to stop: a delivery in progress is finished, for at most 15 seconds, so that it is not repeated.

## Limits to provide in front

The server bounds request size, time and number, and limits each publisher after authentication. It does not limit unauthenticated clients by address. Do that at the proxy or firewall, or a client holding many slow connections can keep the listener busy.

## Schema versions

Files in `storage/postgres` are numbered. A new installation runs them in order. An existing one runs only those it lacks, with Relay stopped and after a backup; each checks the version it starts from. The current version is 4. Its upgrade and way back are in [MANAGEMENT](MANAGEMENT.md).

## Backup and restore

An event is kept for its time to live plus 24 hours. Set `max_events` for each source to at least the number it sends in that period, or it will be refused with `quota_exhausted`.

Back up the `relay` schema with `pg_dump -n relay` or as part of the whole database. Event bodies are not encrypted by Relay, so protect backups as you would the data.

**A backup can predate a withdrawal of consent.** Restore in this order:

1. Keep every Relay program stopped.
2. Create the roles and logins, then restore the dump.
3. As the schema owner, run `storage/postgres/after-restore.sql`. It turns off every grant and subscription and closes all waiting deliveries.
4. Compare consent and access with what changed after the backup. If that is not known, withdraw all consent and ask again.
5. Delete and insert the grants you approve, then enable the subscriptions you approve.
6. Start Relay.

Do not rely on grants failing by themselves after a restore. They are pinned to login OIDs, but a rebuilt cluster can assign the same OIDs again.

Events accepted after the backup are lost unless senders resend them. Events already delivered are not sent again.

## Not covered yet

A connection to a live GoreeCloud Identity, high availability, metrics, load limits, and connections to GoreeShield, Wardveil or Mesh.
