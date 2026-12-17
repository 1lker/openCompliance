# Notifications

The server can tell people about work that needs them without opening the app: each member gets one email a day listing their overdue work, and the work due within `OPEN_COMPLIANCE_DUE_SOON_DAYS` (only overdue work when that is unset), by the same rule as **My work**. Operators are told once for each alert scheduled GitHub collection raises when it stays incomplete for `OPEN_COMPLIANCE_COLLECTION_INCOMPLETE_RUNS_ALERT` runs in a row; the next alert comes only after a complete run. Alerts raised before a channel was first set up are listed as not sent on that channel rather than arriving as a backlog. Messages carry titles, due dates and a link into the app, which still requires sign-in. They never contain evidence, document references, digests or secrets. Deactivated members receive nothing, and members without a contact email are listed as suppressed.

Each member chooses, under **Settings › Notifications**, how each kind of event their role can receive reaches them: as it happens (one message per event, or one per collection run for failed checks), in their digest, or not at all, and whether their digest comes daily, weekly (on the workspace's weekly digest day) or not at all. Until a member chooses, the workspace default applies, which administrators set under **Defaults for members**; without one, failed checks wait for the digest and everything else is sent as it happens. A message a member turned off is listed in the delivery log as not sent (`opted_out`), and every message to a member names the choice that caused it and whose it was (`choice`, `choiceSource`). Events reach only the members they concern: work assigned to someone goes to them, an auditor's follow-up to the members who manage the program, and failed checks and connector health to those who administer the workspace or manage the program. Nobody is notified of their own action. Workspace destinations (Slack, Microsoft Teams and custom webhooks) receive each event once, as they always have, whatever members choose.

Each kind of event also has an in-app switch. Events a member keeps in the app land in their **Inbox** (the first item in the sidebar, with the unread count), whether or not email is set up on the server, and stay there for 180 days. The inbox works even when no channel is configured; email choices apply once it is. The API is `GET /api/me/inbox` (newest first, 30 at a time, `?before=<id>` for older), `GET /api/me/inbox/unread` and `POST /api/me/inbox/read` with `{"ids": [...]}` or `{"all": true}`.

Every email to a member ends with a link to **Settings › Notifications** and, when `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` is set, a signed **Turn off these emails** link plus `List-Unsubscribe` / `List-Unsubscribe-Post` headers (RFC 8058 one-click). The link opens `/unsubscribe`, which works without signing in, names the kind of email and changes nothing until confirmed; confirming (or a mail app's one-click `POST`) turns off email for that kind of event only, never the inbox. Links name one member and one kind of email, are signed with a key derived from the encryption secret, and stop working when the member leaves.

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

For notification events, custom workspace webhooks and the server-level `OPEN_COMPLIANCE_WEBHOOK_URL` webhook both send `POST` requests with a JSON body containing `"version": 1`, `event` (`work_digest`, `collection_incomplete`, `policy_acknowledgement_reminder`, `check_failed`, `connector_attention`, `auditor_follow_up`, `auditor_reply`, `auditor_resolved`, `engagement_access`, `mention` or `test`), `category` (`work_digest`, `connector_health`, `failed_checks`, `auditor_follow_ups`, `engagement_access`, `assignments`, `due_reminders` or `test`), `workspaceId`, `deliveryId`, `recipientMemberId` (`null` for workspace-wide alerts and destination tests), `title`, `summary` and `link`, plus event-specific fields: `items` and `more` for `work_digest` (with `updates` and `moreUpdates` when the member chose to get updates in it); `target` (`kind`, `id`), and `items` and `more` for a batch, for an event sent as it happens; `runs` and `raisedAt` for `collection_incomplete`; `policyId`, `policyTitle`, `revision`, `dueOn`, `overdue` and `assignmentId` for `policy_acknowledgement_reminder`.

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

## Record events

In **Settings → Notifications**, add or edit a signed webhook and choose **Record events**. You can also [manage subscriptions by API](api.md#webhook-subscriptions) with `recordEvents`. These choices are independent of notification categories. All existing destinations start with no record events. Slack, Teams, the server webhook and member inboxes receive none.

Each line below is a separate example request body. The same four headers and verification steps above apply. Verify the signed `workspaceId` against the expected workspace before processing the change. For this family, `version` identifies the record change. Compare versions only within the same workspace, kind and ID. The message excludes record contents, actor details, evidence, document references and hashes. A link requires the usual sign-in and access checks.

```jsonl
{"event":"evidence.submitted","workspaceId":"northwind","deliveryId":100,"kind":"evidence","id":"42","version":1,"link":"https://app.example.org/controls?control=7&request=42"}
{"event":"evidence.decided","workspaceId":"northwind","deliveryId":101,"kind":"evidence","id":"42","version":2,"link":"https://app.example.org/controls?control=7&request=42"}
{"event":"control.created","workspaceId":"northwind","deliveryId":102,"kind":"control","id":"7","version":1,"link":"https://app.example.org/controls/7"}
{"event":"control.updated","workspaceId":"northwind","deliveryId":103,"kind":"control","id":"7","version":2,"link":"https://app.example.org/controls/7"}
{"event":"risk.updated","workspaceId":"northwind","deliveryId":104,"kind":"risk","id":"12","version":3,"link":"https://app.example.org/risk-register?risk=12"}
{"event":"policy.published","workspaceId":"northwind","deliveryId":105,"kind":"policy","id":"5","version":2,"link":"https://app.example.org/policies/5"}
{"event":"vendor.updated","workspaceId":"northwind","deliveryId":106,"kind":"vendor","id":"11","version":4,"link":"https://app.example.org/vendors?vendor=11"}
{"event":"task.completed","workspaceId":"northwind","deliveryId":107,"kind":"task","id":"8","version":2,"link":"https://app.example.org/my-work?peek=ad_hoc_task:8"}
{"event":"connector.health_changed","workspaceId":"northwind","deliveryId":108,"kind":"connector","id":"github","version":91,"link":"https://app.example.org/github"}
```

- Evidence uses the evidence request ID. Attempt n is submitted at version 2n-1 and decided at 2n, so a first submission is 1 and its decision 2, a resubmission 3 and its decision 4. A follow-up has its own request ID.
- A new control starts at 1. Edits use the saved revision. Retirement sends `control.updated` with the last revision plus one.
- A risk edit, closure or reopening sends `risk.updated`. Its version is the content revision plus the number of closures and reopenings so far. For example, closing and reopening revision 1 and then saving revision 2 sends versions 2, 3 and 4. Use the record’s own revision for edits.
- Vendor updates use the saved revision. Policy publication uses the published revision.
- Task completion applies to ad hoc tasks marked done and uses the task version. The link opens the completed task for members with access, even after it leaves their queue. Closing a task as irrelevant sends nothing.
- Connector health uses the provider ID and the health event sequence number. The initial recorded state and each state change emit an event. Repeated observations of the same state are silent.

The record transaction writes a pending delivery per subscribed, enabled destination. Rollback removes the delivery too. For a given destination and record the worker waits for any earlier pending delivery, including a leased attempt or one waiting for retry. Other records can progress. Automatic retries preserve the delivery ID. Apply each change idempotently, since a crash after receipt can cause a duplicate. The configured attempt limit still applies. A terminal failure appears in the log and releases the queue. A manual replay can arrive later with a new delivery ID, so ignore versions already processed.

Before downgrading to a release without record events, clear record subscriptions and let pending record deliveries finish. Older workers cannot decode those messages.
