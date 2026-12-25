# Notifications

The server can tell people about work that needs them without opening the app: each member gets one email a day listing their overdue work, and the work due within the workspace's **Due soon** days (only overdue work when there are none), by the same rule as **My work**. Operators are told once for each alert scheduled GitHub collection raises when it stays incomplete for `OPEN_COMPLIANCE_COLLECTION_INCOMPLETE_RUNS_ALERT` runs in a row; the next alert comes only after a complete run. Alerts raised before a channel was first set up are listed as not sent on that channel rather than arriving as a backlog. Messages carry titles, due dates and a link into the app, which still requires sign-in. In the email, a task on a source that is disconnected or no longer read says that it can be closed without proof. They never contain evidence, document references, digests or secrets. A sampled audit request goes by its number ("Sample 7"), because its title often names a person; the name shows only in the app. Slack channels, Teams and webhook messages leave out the name of an overdue leaver, which only the email and the direct Slack message to the person responsible hold. A digest leaves out an update on something the member may no longer open. Deactivated members receive nothing, and members without a contact email are listed as suppressed.

Each member chooses, under **Settings → Notifications**, how each kind of event their role can receive reaches them: as it happens (one message per event, or one per collection run for failed checks), in their digest, or not at all, and whether their digest comes daily, weekly (on the workspace's weekly digest day) or not at all. Until a member chooses, the workspace default applies, which administrators set under **Defaults for members**; without one, failed checks wait for the digest and everything else is sent as it happens. A message a member turned off is listed in the delivery log as not sent (`opted_out`), and every message to a member names the choice that caused it and whose it was (`choice`, `choiceSource`). Events reach only the members they concern: an evidence request, a task, an incident follow-up, a corrective action, a management review action, an audit request or a finding to test goes to the member it is given to, a control, risk, vendor, vulnerability or incident to its new owner when they may open it (several given in one step, or opened together by the evidence schedule, as one message), an approval of a policy, a change, a risk acceptance, a check exception or a vulnerability's acceptance or false positive to the members who may both open and decide it (what one person or pipeline asks in quick succession as one message), a visitor's request for documents of the Trust Center to those who decide on it (without anything the visitor wrote; further requests within an hour as one message), the decision to the member who asked for it, evidence, a policy or a recorded fix that is sent back for changes to the member who has to change it (when that member has left: a policy to its owner, and evidence, a fix or a policy without an owner to the members who manage the program), a finding whose fix was verified to its tester for the retest, an auditor's follow-up or a request without an owner to the members who manage the program, a request with one to its owner, an answer to the audit team, connector health to those who administer the workspace or manage the program, and failed checks to those of them who can open the check. A notice about a record is queued only for a member who can open that record, and this is checked again when it is sent: one who lost the permission in between is not told, and the delivery log says so (`no_access`). An inbox item whose record the member can no longer open says that access ended, without the title. A digest sent more than an hour after it was put together, for example after retries, counts the due work instead of naming it. Nobody is notified of their own action. Workspace destinations (Slack, Microsoft Teams and custom webhooks) receive each event once, as they always have, whatever members choose.

Each kind of event also has an in-app switch. Events a member keeps in the app land in their **Inbox** (in the sidebar, with the unread count), whether or not email is set up on the server, and stay there until the workspace chooses a period for **Notices** on **Settings > Evidence retention**. The inbox works even when no channel is configured; email choices apply once it is. The API is `GET /api/me/inbox` (newest first, 30 at a time, `?before=<id>` for older), `GET /api/me/inbox/unread` and `POST /api/me/inbox/read` with `{"ids": [...]}` or `{"all": true}`.

Emails to a member come in the language they read the app in (see [Languages](languages.md#the-language-of-notification-emails)); Direct Slack messages do too; Slack channel, Teams and webhook messages stay in English. Every email to a member ends with a link to **Settings → Notifications** and, when `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` is set, a signed **Turn off these emails** link plus `List-Unsubscribe` / `List-Unsubscribe-Post` headers (RFC 8058 one-click). The link opens `/unsubscribe`, which works without signing in, names the kind of email and changes nothing until confirmed; confirming (or a mail app's one-click `POST`) turns off email for that kind of event only, never the inbox. Links name one member and one kind of email, are signed with a key derived from the encryption secret, and stop working when the member leaves.

With neither server settings nor workspace destinations configured, nothing is sent and the app works as before. Administrators see how each channel and destination is doing, inspect delivery details, filter the log by status or channel, send test messages, and manually retry failed deliveries under **Notifications**. Reviewers, testers and participants cannot open it.

When `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` is set, workspace administrators can also manage workspace-scoped destinations through `/api/notifications/destinations` — Slack Incoming Webhooks (Block Kit with a plain-text fallback, paced to at most one request per second per destination), Microsoft Teams Workflows (Adaptive Card v1.4; retired `*.webhook.office.com` Office 365 Connectors are rejected), and signed custom HTTPS webhooks — and override workspace reminder defaults (`PUT /api/notifications/settings`). Destination URLs and custom webhook signing secrets are sealed at rest and never returned by `GET` endpoints (which show only redacted host hints). Workspace alerts deliver once per enabled subscribed destination, never once per member.

## What an email looks like

Every email the server sends has the same page: the workspace's logo, or the Open Compliance name when there is none, a drawing, a heading, one button, a list where there is something to list, and a last part that says why it came and which workspace sent it. It follows the light or dark setting of the mail program. The pictures travel inside the email, so opening it loads nothing from a server and tells nobody that it was read. Each email also carries the same message as plain text for programs that do not show pages.

The drawings and icons are in `apps/api/crates/views/src/notifications/email`, as SVG files and the PNG files made from them. After changing an SVG, run `node scripts/render-email-images.mjs`.

## Set up email in Settings

On a server that hosts one workspace, a member with the Administrator permissions sets up email under **Settings → Notifications → Channels → Email** instead of the server's settings. Pick a provider and the host, port and user name fill in; paste the provider's key and the sender address, then **Send test email** sends a message to your own address with those values (nothing is saved) and reads the sender domain's public DNS records. **Save** starts sending at once: digests, alerts, invitations and password reset links all use it. The password is sealed with `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` and never sent back; it is kept only while the host and user name stay the same. Saving and removing are listed in the Activity log.

When any `OPEN_COMPLIANCE_SMTP_*` setting below is set, the server's settings win: Settings shows the relay read-only and cannot change it. A relay saved in Settings must use TLS on port 465 or STARTTLS on 587 or 2525, and must answer on a public address: every message resolves the host again and dials only the addresses it checked. A relay on a private network, or one without encryption, stays a server setting.

| Provider | Host | User name | Password |
| --- | --- | --- | --- |
| Resend (recommended: the free plan sends 3,000 emails a month, 100 a day) | `smtp.resend.com` | `resend` | An API key |
| Amazon SES | `email-smtp.<region>.amazonaws.com` | SMTP user name from the SES console | SMTP password from the SES console (not your AWS access keys) |
| Postmark | `smtp.postmarkapp.com` | SMTP token access key | SMTP token secret key |
| SendGrid | `smtp.sendgrid.net` | `apikey` | An API key |
| Mailgun | `smtp.mailgun.org` (`smtp.eu.mailgun.org` in the EU) | SMTP user | SMTP password |
| Brevo | `smtp-relay.brevo.com` | Your SMTP login | An SMTP key |
| Google Workspace | `smtp.gmail.com` | Your full address | An app password (needs 2-Step Verification) |
| Microsoft 365 | `smtp.office365.com` | Your full address | Your password; Microsoft turns off password sign-in for SMTP by default from the end of December 2026, so an administrator must allow SMTP AUTH for the mailbox |

Receiving servers trust mail from your domain only when its DNS says the provider may send for it. The test lists what the sender's domain publishes:

- **SPF**: a `TXT` record on the domain starting `v=spf1` that includes your provider (for example `include:_spf.google.com` for Google, `include:spf.protection.outlook.com` for Microsoft 365). Resend and SES put theirs on a sending subdomain (such as `send.<domain>`), so the domain itself may show none while mail still passes on DKIM.
- **DKIM**: the signing key records your provider shows when you verify the domain with it. The test checks them for Resend (`resend._domainkey`), Google (`google._domainkey`), Microsoft 365 (`selector1._domainkey`) and SendGrid (`s1`, `s2`); for other providers, check them in the provider's dashboard.
- **DMARC**: a `TXT` record at `_dmarc.<domain>`, such as `v=DMARC1; p=none; rua=mailto:dmarc@<domain>` to start, moving to `p=quarantine` or `p=reject` once mail passes.

The server never sends straight to recipients' mail servers: cloud providers block outbound port 25, and mail from a server without a sending reputation lands in spam.

## Direct Slack messages

A member can get their own notices as a direct message in Slack, next to email and the inbox. An administrator sets it up once under **Settings → Notifications → Direct Slack messages**:

1. **Create the Slack app** opens Slack's form for a new app with the permissions filled in. Create it and choose **Install to Workspace**.
2. Copy the **Bot User OAuth Token** (it starts with `xoxb-`) from the app's **OAuth & Permissions** page and save it. The server checks it with Slack, seals it with `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` and never sends it back.

This app is separate from the read-only Slack connector, whose permissions stay as they are, and nothing is asked for until an administrator sets this up:

| Permission | Why |
| --- | --- |
| `users:read.email`, `users:read` | Find the person who has a member's contact email. Slack grants the first only with the second, which also shows profiles |
| `im:write` | Open the direct conversation with that person |
| `chat:write` | Write in it, as the app |

The app cannot read messages, channels or files. If the token holds more permissions than these, Settings names them.

Slack is asked for the person at every message. Nothing is sent, and the delivery log says why, when nobody in Slack has the address (`slack_person_not_found`) or the match is not certain (`slack_person_unclear`): Slack returns another address, a bot, a deactivated account or someone of another organization, or two active members here share the address. The member sees the same under their own notifications.

Each member turns Slack on or off per kind of event. Until they do, Slack follows their email choice: what is emailed as it happens also comes in Slack, the rest does not. The digest stays an email. A message says what the email says and no more, in the member's language, with a link that asks for sign-in and one to these choices. Turning off emails with the link in an email leaves Slack as it was.

Direct messages have a queue of their own, so a slow or failing Slack delays no email, webhook or channel message. A failed message is tried again like any other; `slack_access_refused` means Slack refused the token or a permission is missing. **Remove** deletes the token here. Delete the app in Slack to end its access there.

## Server settings

| Setting | Effect |
| --- | --- |
| `OPEN_COMPLIANCE_SMTP_HOST`, `OPEN_COMPLIANCE_SMTP_PORT` | SMTP relay for email. Setting any SMTP value requires host, port, security and sender |
| `OPEN_COMPLIANCE_SMTP_SECURITY` | `tls` (TLS from the first byte), `starttls` (required upgrade) or `none` (only without credentials, for a relay on a private network). TLS uses rustls with the bundled web PKI roots |
| `OPEN_COMPLIANCE_SMTP_FROM` | Sender, such as `Open Compliance <compliance@example.com>`. An address alone is shown as `Open Compliance` |
| `OPEN_COMPLIANCE_SMTP_USERNAME`, `OPEN_COMPLIANCE_SMTP_PASSWORD_FILE` | Optional credentials; the password is read from the file |
| `OPEN_COMPLIANCE_WEBHOOK_URL` | HTTPS endpoint that receives every message as JSON (plain HTTP only on a loopback address) |
| `OPEN_COMPLIANCE_WEBHOOK_SECRET_FILE` | File holding the signing secret, at least 32 bytes: RFC 2104 advises an HMAC key no shorter than the hash output, which is 32 bytes for SHA-256 |
| `OPEN_COMPLIANCE_NOTIFY_DIGEST_HOUR_UTC` | UTC hour (0–23) from which each day's digest is sent. Default `7` |
| `OPEN_COMPLIANCE_NOTIFY_MAX_ATTEMPTS` | Attempts per message before it is recorded as failed. Default `3` |
| `OPEN_COMPLIANCE_NOTIFY_RETRY_SECONDS` | Wait before the first retry; each later retry waits that long times the attempts made. Default `300` |

Each SMTP or HTTP attempt, from connecting through TLS to the last reply, times out after 10 seconds, the same limit as other outbound requests. Redirects are never followed, outbound addresses are validated against public IP rules at save and send time, and unreachable or failing relays and endpoints are retried up to the attempt limit and then shown as failed while other messages keep going out and the rest of the app is unaffected. The updates in a digest that a passing fault kept back (a relay that is down, answers with a 4xx code or refuses the server's own sign-in) stay for the member's next digest, until a little more than four days after the first digest that listed them. When the mail server refuses the message or its address for good (another 5xx code), they are not sent again. A digest counts as delivered when `OPEN_COMPLIANCE_WEBHOOK_URL` is set and that endpoint accepted it, also when the email failed. Email to people without an account is all they get, so a policy to acknowledge and a Trust Center message are not bound by the attempt limit: they are tried seven times over a little more than four days, the confirmation of a Trust Center subscription for the 24 hours its request stays open. When the confirmation of a document request was given up, the team gets the request marked **Address not confirmed**. A refusal for good ends them at once, and the policy's list then says **Email not sent**. A Trust Center message that was given up is named in the server's log only. Delivery is at least once: automatic retries and crash recovery (when the server stops between sending a message and recording the outcome) resend the same delivery with the original `deliveryId` (`X-Open-Compliance-Delivery`), so receivers can deduplicate those by delivery ID. By contrast, an administrator's manual retry queues a new delivery with a new `deliveryId`, and the webhook payload does not include `retriedFromDeliveryId`, so receivers must not rely on delivery-ID deduplication to suppress manual retries. An invalid setting stops the server at startup and fails `check-deployment`.

For notification events, custom workspace webhooks and the server-level `OPEN_COMPLIANCE_WEBHOOK_URL` webhook both send `POST` requests with a JSON body containing `"version": 1`, `event` (`work_digest`, `collection_incomplete`, `policy_acknowledgement_reminder`, `check_failed`, `connector_attention`, `auditor_follow_up`, `auditor_reply`, `auditor_resolved`, `engagement_access`, `access_review_assigned`, `access_review_overdue`, `access_review_not_started`, `vendor_signal_changed`, `audit_request_asked`, `audit_requests_added`, `audit_request_answered`, `audit_request_returned`, `audit_request_message`, `audit_completed`, `trust_center_proof_expiring`, `trust_center_proof_expired`, `policy_exception_ending`, `mention`, `comment_reply`, `requested_task_finished`, `backup_overdue`, `returned_for_changes`, `retest_ready` or `test`), `category` (`work_digest`, `connector_health`, `failed_checks`, `auditor_follow_ups`, `engagement_access`, `assignments`, `due_reminders` or `test`), `workspaceId`, `deliveryId`, `recipientMemberId` (`null` for workspace-wide alerts and destination tests), `title`, `summary` and `link`, plus event-specific fields: `items` and `more` for `work_digest` (with `updates` and `moreUpdates` when the member chose to get updates in it; an item has `sourceGone: true` when it is a task on a source that is disconnected or no longer read, which can be closed without proof); `target` (`kind`, `id`), and `items` and `more` for a batch, for an event sent as it happens; `runs` and `raisedAt` for `collection_incomplete`; `policyId`, `policyTitle`, `revision`, `dueOn`, `overdue` and `assignmentId` for `policy_acknowledgement_reminder`.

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
{"event":"check.result_changed","workspaceId":"northwind","deliveryId":109,"kind":"check","id":"27","version":3,"link":"https://app.example.org/evidence?check=run-4","result":"insufficient_evidence","coverage":"partial"}
{"event":"audit.phase_changed","workspaceId":"northwind","deliveryId":110,"kind":"audit","id":"79","version":2,"link":"https://app.example.org/audits/engagements?engagement=79","phase":"fieldwork"}
```

- Evidence uses the evidence request ID. Attempt n is submitted at version 2n-1 and decided at 2n, so a first submission is 1 and its decision 2, a resubmission 3 and its decision 4. A follow-up has its own request ID.
- A new control starts at 1. Edits use the saved revision. Retirement sends `control.updated` with the last revision plus one.
- A risk edit, closure or reopening sends `risk.updated`. Its version is the content revision plus the number of closures and reopenings so far. For example, closing and reopening revision 1 and then saving revision 2 sends versions 2, 3 and 4. Use the record’s own revision for edits.
- Vendor updates use the saved revision. Policy publication uses the published revision.
- Task completion applies to ad hoc tasks marked done and uses the task version. The link opens the completed task for members with access, even after it leaves their queue. Closing a task as irrelevant sends nothing.
- Connector health uses the provider ID and the health event sequence number. The initial recorded state and each state change emit an event. Repeated observations of the same state are silent.
- A check ID in this feed identifies a series of results for a provider, rule and target, including the pull request for GitHub change approval. Custom rules use the rule and subject. The link opens the individual run. The first result is version 1. Only a newer run with a different stored `result` advances the version. Repeats and older imports are silent. Existing checks start with their latest result as the baseline. The result is `passed`, `failed`, `insufficient_evidence` or `not_applicable`. Source `coverage`, when available, is separate. A change in coverage alone, connector health or a reviewer’s decision does not change the result.
- An audit uses the engagement ID. Its initial plan is a silent baseline. Changes to the current phase advance the version from 1. For an open engagement, the first late phase takes priority, followed by the first unfinished phase with work still open. A phase with no requests left to collect and status `no_requests` is skipped. The values are `planning`, `observation`, `evidence`, `fieldwork`, `follow_ups`, `report` and `none` when no phase remains. Completing or revoking an engagement changes its current phase to `none`. Date changes and evidence updates stay silent while it is closed or revoked. Reopening announces the current phase again. Engagement writes update the phase in their transaction. A background job checks for changes due to the UTC date at startup and hourly.

The record transaction writes a pending delivery per subscribed, enabled destination. Rollback removes the delivery too. For a given destination and record the worker waits for any earlier pending delivery, including a leased attempt or one waiting for retry. Other records can progress. Automatic retries preserve the delivery ID. Apply each change idempotently, since a crash after receipt can cause a duplicate. The configured attempt limit still applies. A terminal failure appears in the log and releases the queue. A manual replay can arrive later with a new delivery ID, so ignore versions already processed.

Before downgrading to a release without record events, clear record subscriptions and let pending record deliveries finish. Older workers cannot decode those messages.
