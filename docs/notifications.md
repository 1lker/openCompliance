# Notifications

The server can tell people about work that needs them without opening the app: each member gets one email a day listing their overdue work, and the work due within `OPEN_COMPLIANCE_DUE_SOON_DAYS` (only overdue work when that is unset), by the same rule as **My work**. Operators are told once for each alert scheduled GitHub collection raises when it stays incomplete for `OPEN_COMPLIANCE_COLLECTION_INCOMPLETE_RUNS_ALERT` runs in a row; the next alert comes only after a complete run. Alerts raised before a channel was first set up are listed as not sent on that channel rather than arriving as a backlog. Messages carry titles, due dates and a link into the app, which still requires sign-in. They never contain evidence, document references, digests or secrets. Deactivated members receive nothing, and members without a contact email are listed as suppressed.

With neither server settings nor workspace destinations configured, nothing is sent and the app works as before. Administrators see how each channel and destination is doing, inspect delivery details, filter the log by status or channel, send test messages, and manually retry failed deliveries under **Notifications**. Reviewers, testers and participants cannot open it.

When `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` is set, workspace administrators can also manage workspace-scoped destinations through `/api/notifications/destinations` — Slack Incoming Webhooks (Block Kit with a plain-text fallback, paced to at most one request per second per destination), Microsoft Teams Workflows (Adaptive Card v1.4; retired `*.webhook.office.com` Office 365 Connectors are rejected), and signed custom HTTPS webhooks — and override workspace reminder defaults (`PUT /api/notifications/settings`). Destination URLs and custom webhook signing secrets are sealed at rest and never returned by `GET` endpoints (which show only redacted host hints). Workspace alerts deliver once per enabled subscribed destination, never once per member.

| Setting | Effect |
| --- | --- |
| `OPEN_COMPLIANCE_SMTP_HOST`, `OPEN_COMPLIANCE_SMTP_PORT` | SMTP relay for email. Setting any SMTP value requires host, port, security and sender |
| `OPEN_COMPLIANCE_SMTP_SECURITY` | `tls` (TLS from the first byte), `starttls` (required upgrade) or `none` (only without credentials, for a relay on a private network). TLS uses rustls with the bundled web PKI roots |
| `OPEN_COMPLIANCE_SMTP_FROM` | Sender, such as `Open Compliance <compliance@example.com>` |
| `OPEN_COMPLIANCE_SMTP_USERNAME`, `OPEN_COMPLIANCE_SMTP_PASSWORD_FILE` | Optional credentials; the password is read from the file |
| `OPEN_COMPLIANCE_WEBHOOK_URL` | HTTPS endpoint that receives every message as JSON (plain HTTP only on a loopback address) |
| `OPEN_COMPLIANCE_WEBHOOK_SECRET_FILE` | File holding the signing secret, at least 32 bytes: RFC 2104 advises an HMAC key no shorter than the hash output, which is 32 bytes for SHA-256 |
| `OPEN_COMPLIANCE_NOTIFY_DIGEST_HOUR_UTC` | UTC hour (0–23) from which each day's digest is sent. Default `7` |
| `OPEN_COMPLIANCE_NOTIFY_MAX_ATTEMPTS` | Attempts per message before it is recorded as failed. Default `3` |
| `OPEN_COMPLIANCE_NOTIFY_RETRY_SECONDS` | Wait before the first retry; each later retry waits that long times the attempts made. Default `300` |

Each SMTP or HTTP attempt, from connecting through TLS to the last reply, times out after 10 seconds, the same limit as other outbound requests. Redirects are never followed, outbound addresses are validated against public IP rules at save and send time, and unreachable or failing relays and endpoints are retried up to the attempt limit and then shown as failed while other messages keep going out and the rest of the app is unaffected. Delivery is at least once: automatic retries and crash recovery (when the server stops between sending a message and recording the outcome) resend the same delivery with the original `deliveryId` (`X-Open-Compliance-Delivery`), so receivers can deduplicate those by delivery ID. By contrast, an administrator's manual retry queues a new delivery with a new `deliveryId`, and the webhook payload does not include `retriedFromDeliveryId`, so receivers must not rely on delivery-ID deduplication to suppress manual retries. An invalid setting stops the server at startup and fails `check-deployment`.

Custom workspace webhooks and the server-level `OPEN_COMPLIANCE_WEBHOOK_URL` webhook both send `POST` requests with a JSON body containing `"version": 1`, `event` (`work_digest`, `collection_incomplete`, `policy_acknowledgement_reminder` or `test`), `category` (`work_digest`, `connector_health`, `due_reminders` or `test`), `workspaceId`, `deliveryId`, `recipientMemberId` (`null` for workspace-wide alerts and destination tests), `title`, `summary` and `link`, plus event-specific fields: `items` and `more` for `work_digest`; `runs` and `raisedAt` for `collection_incomplete`; `policyId`, `policyTitle`, `revision`, `dueOn`, `overdue` and `assignmentId` for `policy_acknowledgement_reminder`.

Every signed webhook request carries four headers:
- `X-Open-Compliance-Timestamp`: Unix timestamp in seconds taken when that delivery attempt is sent;
- `X-Open-Compliance-Signature`: `v1=<hex>`, the lowercase hexadecimal HMAC-SHA256 over `<timestamp>.<body>` computed with the destination's `whsec_` signing secret (or `OPEN_COMPLIANCE_WEBHOOK_SECRET_FILE` for the server webhook);
- `X-Open-Compliance-Delivery`: the delivery ID (matching `deliveryId` in the JSON payload);
- `X-Open-Compliance-Event`: the event name (matching `event` in the JSON payload).

To verify a webhook delivery and guard against replays, receivers should:
1. Parse `X-Open-Compliance-Timestamp` and reject timestamps outside a tolerance window chosen by the receiver (both stale and far-future timestamps).
2. Recompute `v1=<hex>` as HMAC-SHA256 over `<timestamp>.<raw request body>` using the configured signing secret and compare it against `X-Open-Compliance-Signature` in constant time.
3. Deduplicate automatic retries and crash-recovery replays by `X-Open-Compliance-Delivery` (also in the JSON body as `deliveryId`). Manual retries triggered by an administrator arrive with a new delivery ID (and no `retriedFromDeliveryId` in the webhook payload), so delivery-ID deduplication does not suppress them.

Workspace custom webhook signing secrets (`whsec_…`) are returned once on creation (`POST /api/notifications/destinations`) and once on rotation (`POST /api/notifications/destinations/{id}/rotate-secret`). Secret rotation uses immediate cutover with no dual-signature overlap window: every delivery sent after rotation is signed exclusively with the new secret, so update the receiver's verification secret as soon as rotation completes.
