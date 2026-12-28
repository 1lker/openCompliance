# Self-hosted operations

Open Compliance exposes health probes, opt-in Prometheus metrics, sign-in throttling, and structured JSON logs so you can connect the install to your own monitoring and alerting stack. The repository does not bundle Prometheus, Alertmanager, or a log aggregator.

See [Backup, restore, and upgrade](workspace-recovery.md) for backups and recovery, and `open-compliance-api check-deployment --live` in [Self-hosting](self-hosting.md#prove-sign-in-connectors-and-https-before-go-live) for pre-cutover configuration checks.

## What to alert on

| Signal | Condition to alert on | What it means |
| --- | --- | --- |
| Readiness probe (`GET /api/health/ready`) | HTTP `503` or container unhealthy | PostgreSQL is unreachable, migrations are not current, or the private evidence directory is inaccessible or not writable. Check `checks.database`, `checks.migrations`, and `checks.evidenceDirectory` in the JSON body. |
| `open_compliance_scheduler_lag_seconds{connector="..."}` | Sustained value above `0` for an enabled connector | Scheduled collection is overdue or stalled because the connector is paused, failing, or backing off. |
| `open_compliance_connector_failed_runs_total{connector="..."}` | Counter increasing, or `open_compliance_connector_last_complete_collection_timestamp_seconds` stale past your collection cadence | Connector runs are failing or completing with gaps (expired provider credentials, revoked consent, rate limits, or upstream outages). |
| `open_compliance_due_work_queue{kind="..."}` | Sustained growth across `connector_schedules`, `notification_deliveries`, or `collection_alerts` | Background workers are falling behind or unable to drain due work. |
| `open_compliance_notification_failures_total{channel="..."}` | Counter increasing for `email`, `webhook`, `slack`, or `teams` | Notification deliveries reached permanent failure (check SMTP credentials/TLS, Slack/Teams webhook URL, or custom webhook URL and signing secret). |
| `open_compliance_db_pool_connections` | `state="active"` approaching `open_compliance_db_pool_max_connections` (or `state="idle"` sustained at `0`) | Database pool saturation: a request that waits about 8 seconds answers `503 server_busy`. Connections still being opened count as active. If PostgreSQL logs `too many clients already`, lower `OPEN_COMPLIANCE_DATABASE_MAX_CONNECTIONS`; otherwise raise it if the database allows it ([Database connections](self-hosting.md#database-connections)). |
| `open_compliance_evidence_store_bytes` | Approaching available volume capacity | The private evidence store volume is filling up. Pair with `OPEN_COMPLIANCE_PREFLIGHT_MIN_FREE_MEBIBYTES` in `check-deployment --live`. |
| Sign-in throttling (`sign_in_throttled` Activity events / HTTP `429` on `POST /api/session`) | Repeated throttle bursts from one source or targeting one member | Possible access-code brute-force attempt or misconfigured proxy allowlist (`OPEN_COMPLIANCE_TRUSTED_PROXY_IPS`). |
| OIDC policy invalidations (`oidc_policy_invalidated` Activity events) | Unexpected event outside a planned authentication change | Sign-in policy changed and existing preview or prior-generation OIDC sessions were invalidated. |

## Health checks: liveness and readiness

| Endpoint | Purpose | Success | Failure |
| --- | --- | --- | --- |
| `GET /api/health/live` | Process liveness — confirms the HTTP server accepts requests without touching PostgreSQL or disk | `200` `{"status":"ok"}` | Process unreachable |
| `GET /api/health/ready` | Service readiness — checks PostgreSQL (`SELECT 1`), embedded migration state against the binary, and evidence directory accessibility and writability | `200` `{"status":"ok","checks":{"database":"ok","migrations":"ok","evidenceDirectory":"ok"\|"not_configured"}}` | `503` `{"status":"not_ready","checks":{...}}` |
| `GET /api/health` | Backwards-compatible readiness alias (same checks and status codes as `/api/health/ready`) | `200` | `503` |

Readiness relies on the database pool acquire timeout and `open-compliance-api healthcheck`'s request timeout rather than a separate readiness timeout. Response fields use closed status labels (`ok`, `unavailable`, `pending`, `dirty`, `incompatible`, `not_configured`) and never expose host filesystem paths or secrets.

Both the container image (`Dockerfile`) and `compose.yaml` run `open-compliance-api healthcheck`, which probes `GET /api/health/ready` on the port configured in `APP_BIND`. In `compose.yaml`, the `app` service's `healthcheck` sets only `test`; the rest comes from the image: a `30m` start period with a check every `5s`, then Docker's defaults (`30s` interval, `30s` timeout, `3` retries). While an update applies its migrations the container is `starting`. It turns `healthy` with the first good answer and `unhealthy` at once when the process exits. Stopping PostgreSQL or removing write access to the evidence directory flips `/api/health/ready` to `503` and marks the container unhealthy within the healthcheck window.

Point container restart probes at `/api/health/live` (if your orchestrator separates liveness from readiness) and load balancers or readiness gates at `/api/health/ready`.

## Opt-in Prometheus metrics

Metrics are disabled by default. On the public listener, `GET /api/metrics` returns `404` unless explicitly enabled.

### Option 1: dedicated loopback listener (recommended)

Bind a separate metrics listener on loopback and scrape `GET /metrics` from a local collector or sidecar:

```sh
OPEN_COMPLIANCE_METRICS_BIND=127.0.0.1:9090
```

You may also require a Bearer token on the loopback listener by setting `OPEN_COMPLIANCE_METRICS_TOKEN_FILE`. If you bind `OPEN_COMPLIANCE_METRICS_BIND` to any non-loopback address, `OPEN_COMPLIANCE_METRICS_TOKEN_FILE` is mandatory and startup fails without it.

### Option 2: token-protected public endpoint

To scrape `GET /api/metrics` through the main listener, opt in explicitly and supply a token file:

```sh
OPEN_COMPLIANCE_METRICS_PUBLIC=true
OPEN_COMPLIANCE_METRICS_TOKEN_FILE=/run/secrets/open_compliance_metrics_token
```

Store the token on a single line in a private file readable by UID/GID `10001`, and configure your scraper to send `Authorization: Bearer <token>`. Unauthenticated requests and browser sessions (including reviewer sessions) are rejected with `401`. Public metrics cannot be enabled alongside `PUBLIC_DEMO=true`. Setting `OPEN_COMPLIANCE_METRICS_TOKEN_FILE` without enabling either listener is rejected at startup.

### Metrics settings

| Setting | Default | Description |
| --- | --- | --- |
| `OPEN_COMPLIANCE_METRICS_BIND` | unset (off) | Dedicated `ip:port` listener serving `GET /metrics` (for example `127.0.0.1:9090`). Non-loopback addresses require `OPEN_COMPLIANCE_METRICS_TOKEN_FILE`. |
| `OPEN_COMPLIANCE_METRICS_TOKEN_FILE` | unset | Path to a file containing the Bearer token required on metrics scrapes (verified in constant time). |
| `OPEN_COMPLIANCE_METRICS_PUBLIC` | `false` | Set to `true` (with `OPEN_COMPLIANCE_METRICS_TOKEN_FILE`) to serve `GET /api/metrics` on the main HTTP listener. |

### Exported metrics

All metric labels come from fixed enumerations (connector provider, queue kind, notification channel, and pool state). Workspace identifiers, member IDs, secrets, tokens, and evidence bodies never appear in metrics output or labels.

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `open_compliance_scheduler_lag_seconds` | gauge | `connector` | Maximum seconds behind schedule for enabled, connected collections |
| `open_compliance_connector_last_complete_collection_timestamp_seconds` | gauge | `connector` | Unix timestamp of the latest complete collection (`0` if none) |
| `open_compliance_connector_failed_runs_total` | counter | `connector` | Recorded failed or incomplete collection runs |
| `open_compliance_due_work_queue` | gauge | `kind` (`connector_schedules`, `notification_deliveries`, `collection_alerts`) | Currently due, unclaimed background work items |
| `open_compliance_notification_failures_total` | counter | `channel` (`email`, `webhook`, `slack`, `teams`) | Permanent notification delivery failures |
| `open_compliance_db_pool_connections` | gauge | `state` (`total`, `idle`, `active`) | PostgreSQL connection pool size by state |
| `open_compliance_db_pool_max_connections` | gauge | — | Configured maximum PostgreSQL pool connections |
| `open_compliance_evidence_store_configured` | gauge | — | `1` when a private evidence directory is configured, `0` otherwise |
| `open_compliance_evidence_store_bytes` | gauge | — | Total bytes stored in the private evidence directory |
| `open_compliance_evidence_store_objects` | gauge | — | Total objects stored in the private evidence directory |

## Database copy before migrations

Before an update applies new migrations, the app copies its database on the same PostgreSQL server, so the update can be undone ([Undo an update](workspace-recovery.md#undo-an-update)).

| Setting | Default | Description |
| --- | --- | --- |
| `OPEN_COMPLIANCE_COPY_BEFORE_MIGRATIONS` | `on` | `off` skips the copy. Set it to `off` when more than one server uses the database, because the copy needs the database to itself. Invalid values stop startup. |

## Vendor signal reads

The server contacts the domains of the vendors in the register, and a public breach catalogue, on its own. [Vendors' public signals](self-hosting.md#vendors-public-signals) lists what is contacted and what is sent.

| Setting | Default | Description |
| --- | --- | --- |
| `OPEN_COMPLIANCE_VENDOR_SIGNAL_READS` | `daily` | How often each domain is read: `daily`, `weekly`, or `off` for a server on a closed network. Invalid values stop startup. |
| `OPEN_COMPLIANCE_VENDOR_BREACH_NOTICES` | `on` | `off` never asks the breach catalogue. Invalid values stop startup. |

## Known exploited vulnerabilities

| Setting | Default | Description |
| --- | --- | --- |
| `OPEN_COMPLIANCE_EXPLOITED_LIST_READS` | `on` | `off` never reads the CISA catalogue and the EPSS scores online and keeps to those of the release ([what is read](self-hosting.md#known-exploited-vulnerabilities)). Invalid values stop startup. |

## Sign-in throttling

`POST /api/session` enforces in-process rate limits on repeated failed access-code attempts per source IP and per targeted workspace member. Once a source or a named member reaches the limit, further wrong codes from that source or for that member receive `429 Too Many Requests` with a `Retry-After` header (in seconds) and `{"error":"rate_limited"}`, and are not counted again. A valid, unused code is not counted and signs the member in. An IPv6 /64 counts as one source.

Passwords, passkeys and password resets are refused before they are checked while their source is at its limit. Wrong passwords for an email are limited for each source with the per-member number, and over all sources together with the per-source number ([Sign in with a password](sign-in-and-access.md#sign-in-with-a-password)).

Each throttle burst records one summarized `sign_in_throttled` event in Activity (never one event per attempt, and never storing or logging access codes). A successful sign-in clears that member's failure counter without resetting the source IP window. When an OIDC policy change invalidates existing preview or prior-generation sessions, the server records an `oidc_policy_invalidated` Activity event.

### Throttling settings and defaults

| Setting | Default | Source for default |
| --- | --- | --- |
| `OPEN_COMPLIANCE_SIGN_IN_MEMBER_MAX_ATTEMPTS` | `10` | PCI DSS v4.0.1 Requirement 8.3.4 (no more than 10 invalid authentication attempts; also within NIST SP 800-63B Section 5.2.2's 100-attempt ceiling). |
| `OPEN_COMPLIANCE_SIGN_IN_MEMBER_WINDOW_SECONDS` | `1800` | PCI DSS v4.0.1 Requirement 8.3.4 (minimum 30-minute lockout duration). |
| `OPEN_COMPLIANCE_SIGN_IN_SOURCE_MAX_ATTEMPTS` | `100` | NIST SP 800-63B Section 5.2.2 (upper bound of 100 consecutive failed attempts), set above the per-member limit per the OWASP Authentication Cheat Sheet to avoid locking out shared corporate NAT or VPN gateways. |
| `OPEN_COMPLIANCE_SIGN_IN_SOURCE_WINDOW_SECONDS` | `1800` | PCI DSS v4.0.1 Requirement 8.3.4 (30-minute lockout window). |
| `OPEN_COMPLIANCE_TRUSTED_PROXY_IPS` | unset (trust no proxy) | Unset ignores `X-Forwarded-For` and always uses the TCP peer IP so untrusted clients cannot spoof their source address. |

`compose.https.yaml` trusts Docker's own address ranges (`172.16.0.0/12,192.168.0.0/16`), because only the bundled HTTPS proxy reaches the app there and it sets `X-Forwarded-For $remote_addr`. Behind another reverse proxy, or with Docker networks outside those ranges, set `OPEN_COMPLIANCE_TRUSTED_PROXY_IPS` to a comma-separated list of your proxy's IP addresses or CIDR ranges (for example the Docker proxy network CIDR). Otherwise all visitors share the proxy's address, and its limit: wrong attempts of one visitor then keep the others from signing in with a password or a passkey until the window ends. On Kubernetes, set it to the addresses of your ingress controller ([Helm](helm.md)).

The Trust Center's public forms have a limit for each workspace and a smaller one for each visitor address, so one visitor cannot use up the form for everyone. A visitor's address is the last public `X-Forwarded-For` entry that is not a proxy in the list. When there is none, only the workspace limit applies. A CDN or load balancer with public addresses in front of your proxy hides its visitors: all of them then count as its own address, unless your proxy passes the visitor's on (in nginx, `set_real_ip_from` with the CDN's ranges and `real_ip_header`). The forms for document requests and for subscriptions each send at most three emails a day to an address that has not confirmed. That limit and the workspace limits are kept in the database and hold across several servers. The visitor limits are kept in memory, never in the database, and start again when the server restarts.

The published policies that visitors download as PDF have a limit of their own: the server writes at most 300 policy files an hour and 1,000 a day for one visitor address, all workspaces together, and two at a time for everyone. Visitors whose address it cannot tell count together, up to 1,200 an hour and 4,000 a day. It keeps the last files in memory, up to 32 MiB, and sending a kept file does not count. A file over 8 MiB is never kept, so every download of it counts. At most 100 downloads wait for their turn, each for up to 10 seconds: 4 of one address, and 8 of the visitors without one; further ones are asked to try again later. When the visitors behind a CDN all count as one address, they share this limit too, so pass their addresses on as described above.

## Connector response size limit

| Setting | Default | Effect |
| --- | --- | --- |
| `OPEN_COMPLIANCE_CONNECTOR_RESPONSE_MAX_BYTES` | unset | Optional maximum HTTP response body size, in whole bytes greater than zero, applied across connector HTTP readers and OIDC discovery/token reads. When unset, readers with a built-in limit keep their built-in limit and uncapped readers stay uncapped. When set, it replaces built-in reader limits; invalid values stop startup. A response larger than the limit ends that read as incomplete (`insufficient_evidence`) with a stored reason explaining that the response was larger than the deployment allows, while other reads in the run continue. |

## Outbound destination address guard

Outbound notification destinations (Slack, Microsoft Teams Workflows, custom webhooks), UI-configured SMTP relays, and signed artifact downloads validate both literal IP addresses and resolved DNS records before connecting, pin HTTP connections to the validated addresses without falling back to system DNS, disable HTTP redirects, and ignore `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` environment proxies.

- **IPv4:** refuses loopback, RFC 1918 private networks, CGNAT (`100.64.0.0/10`), link-local / cloud metadata (`169.254.0.0/16`), IETF protocol assignments (`192.0.0.0/24`), documentation ranges, deprecated 6to4 relay anycast (`192.88.99.0/24`), benchmarking (`198.18.0.0/15`), multicast, and reserved / broadcast space.
- **IPv6:** admits only IANA Global Unicast (`2000::/3`) minus non-global sub-ranges (`2001::/23`, `2001:db8::/32`, `2002::/16`, `3fff::/20`), plus unwrapped IPv4-mapped IPv6 (`::ffff:0:0/96`) and the RFC 6052 well-known NAT64 prefix (`64:ff9b::/96`) **only when the embedded IPv4 address is public** so IPv6-only clusters using DNS64 can reach public IPv4 endpoints while private, loopback, link-local, metadata, and local-use NAT64 (`64:ff9b:1::/48`) targets remain refused.

## Structured logs and request IDs

Logs are written to `stderr`, one event per line.

| Setting | Default | Values |
| --- | --- | --- |
| `OPEN_COMPLIANCE_LOG_FORMAT` | `text` | `text` (human-readable lines) or `json` (one JSON object per line). Invalid values stop startup. |

In `json` mode, each line is a JSON object with `timestamp` (UTC RFC 3339), `level`, `target`, `message`, `request_id` (for events emitted while handling an HTTP request), and structured fields such as `method`, `path`, `status`, and `duration_ms`:

```json
{"timestamp":"2026-12-06T21:30:00.123Z","level":"INFO","target":"open_compliance_core::request_id","message":"HTTP request completed","request_id":"550e8400-e29b-41d4-a716-446655440000","method":"GET","path":"/api/health/ready","status":200,"duration_ms":2}
```

### Request ID correlation

Every HTTP response on the main HTTP listener (including `401`, `403`, `404`, `429`, `500`, and `503` errors) carries a fresh server-generated 128-bit RFC 9562 UUIDv4 in the `x-request-id` header, matching the `request_id` field recorded on every log line emitted during that request (the minimal dedicated metrics listener configured via `OPEN_COMPLIANCE_METRICS_BIND` does not attach `x-request-id`). Untrusted client `x-request-id` headers are ignored so callers cannot forge correlation IDs or inject arbitrary text into logs.

### Log redaction

HTTP request spans record only the request path and never the query string (so OIDC and OAuth callback `code` and `state` parameters never enter logs). In addition, the log layer redacts sensitive field names and secret-looking values — including PEM private keys, provider tokens, API tokens (`oct_...`), JWTs, `Bearer`/`Basic` credentials, session and OIDC flow cookies (`__Host-oc_session`, `oc_loopback_session`, `__Host-oc_oidc_flow`, `oc_loopback_oidc_flow`), URL passwords, bare 64-hex access codes or session tokens, and evidence document bodies — before writing to `stderr`.
