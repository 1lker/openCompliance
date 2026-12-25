# Jira Cloud setup

The Jira Cloud and Jira Service Management connector reads one Atlassian Cloud site over HTTPS through the official Atlassian API gateway (`https://api.atlassian.com/ex/jira/{cloudId}`) and evaluates two separate checks with independent ticket filters:

- **Change approvals (`jira.change-and-access-approvals@2`):** Every sampled change ticket implemented within the audit period must receive independent approval by someone other than the requester before reaching an implemented status, or—when both `emergency_label` and `retrospective_approval_days` are configured—carry the configured emergency change label and receive independent retrospective approval within that window after implementation.
- **Access request approvals (`jira.access-request-approvals@1`):** Every sampled access request granted within its separate audit period and ticket filter must receive independent approval by someone other than the requester before reaching a `granted_statuses` status (`approved_after_grant` always fails; retrospective emergency approval does not apply to access requests). Only this check maps to access-provisioning requirements (`SOC 2 CC6.2`, `ISO 27001 A.5.18`, `NIS2 CIR-11.2.2`, `DORA RTS-1774-ART-21`, and `DORA RTS-1774-ART-33`) and the **Approved access requests** starter control.

For both checks, the project's Jira Cloud `projectTypeKey` decides which approval rule applies per ticket: Jira Service Management (`service_desk`) projects use JSM approval records exclusively and never fall back to workflow transitions, while other Jira project types (such as Jira Software `software`, `business`, or `product_discovery`) use native workflow status transitions into operator-configured `approved_statuses`. It issues strictly read-only HTTP `GET` requests, reads metadata fields only (never issue descriptions or comments), and is unavailable in public demo or approval example modes.

## Connect Jira Cloud step by step

The **Connect Jira Cloud** form asks for **Cloud ID** and **API token or OAuth access token**. **Account email** is required for a scoped API token and must be blank for OAuth 2.0. **Site address** is optional and only used for display.

1. **Cloud ID:** open `https://<your site>.atlassian.net/_edge/tenant_info` in your browser and copy `cloudId`.
2. Use a dedicated Atlassian account with **Browse spaces** in every space containing change or access tickets, including access to secured tickets. For Jira Service Management (JSM), the account must also be able to view the customer requests.
3. Sign in to [Atlassian API tokens](https://id.atlassian.com/manage-profile/security/api-tokens) with that account. Choose **Create API token with scopes**, name the token, set an expiry (1–365 days) and choose **Jira**. Select `read:jira-work`. Add `read:servicedesk-request` only for JSM projects.
4. Choose **Create**, then **Copy to clipboard**. You cannot retrieve the token later.
5. In Open Compliance, open **Connectors** > **Jira Cloud** > **Connect Jira Cloud**. Enter the cloud ID, scoped API token and token owner's email. If you already have an OAuth 2.0 (3LO) access token with the same scopes, skip steps 3–4, enter it instead and leave **Account email** blank. Optionally enter the site origin, such as `https://example.atlassian.net`. Choose **Save and connect**.
6. Under **Tests**, open each Jira test's **Settings** and name the projects and statuses to read.

Connected looks like this: the **Jira Cloud** row on **Connectors** reads **Connected** and the approval checks show results.

## Deployment settings and authentication

With server settings, credentials stay in an operator-managed regular file on the server (at most 64 KiB, opened non-blocking without following symlinks) and are read fresh on every run so rotating a token file needs no server restart. Tokens never enter logs, checks, or receipts. A secret entered in the app's form is kept encrypted in the database instead, and the browser never gets it back.

Two read-only Atlassian token modes work against the same `https://api.atlassian.com/ex/jira/{cloudId}` gateway and classic scopes:

- **Atlassian Scoped API Token (recommended for unattended/scheduled runs):** Create a scoped API token for a dedicated read-only Atlassian user with only the required scopes below (valid up to 1 year), put the token in the file named by `OPEN_COMPLIANCE_JIRA_TOKEN_FILE`, and set `OPEN_COMPLIANCE_JIRA_ACCOUNT_EMAIL` to that Atlassian account's email address. Open Compliance sends `Authorization: Basic base64(email:token)`.
- **Atlassian OAuth 2.0 (3LO) Bearer token:** Leave `OPEN_COMPLIANCE_JIRA_ACCOUNT_EMAIL` unset and store a read-only OAuth 2.0 access token in `OPEN_COMPLIANCE_JIRA_TOKEN_FILE`. Open Compliance sends `Authorization: Bearer <token>`. Note that Atlassian OAuth 2.0 3LO access tokens expire after 1 hour, so unattended schedules require external token refresh or a Scoped API Token.

| Setting | Required | Purpose |
| --- | --- | --- |
| `OPEN_COMPLIANCE_JIRA_WORKSPACE` | Yes (when enabled) | Private workspace ID that owns the Jira Cloud connector |
| `OPEN_COMPLIANCE_JIRA_CLOUD_ID` | Yes (when enabled) | Atlassian Cloud ID UUID (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`); all API calls route exclusively to `https://api.atlassian.com/ex/jira/{cloudId}` |
| `OPEN_COMPLIANCE_JIRA_TOKEN_FILE` | Yes (when enabled) | Path to an operator-managed regular file (at most 64 KiB) holding the read-only Atlassian Scoped API Token or OAuth 2.0 access token. With Docker Compose and `deploy/compose/jira.yaml`, set this in `.env` to the host file path; the overlay mounts it read-only inside the container at `/run/secrets/jira_token` |
| `OPEN_COMPLIANCE_JIRA_ACCOUNT_EMAIL` | Optional | Atlassian account email for HTTP Basic authentication with a Scoped API Token; omit for OAuth 2.0 Bearer authentication |
| `OPEN_COMPLIANCE_JIRA_SITE_URL` | Optional | Display-only Jira Cloud site origin (`https://<subdomain>.atlassian.net` with no path, query, or fragment) used for human-readable target labels; never used as an API target |

## Required scopes, Jira permissions, and JSM plan notes

Never grant write or admin scopes (`write:jira-work`, `manage:jira-project`, `manage:jira-configuration`, or `write:servicedesk-request`).

| Scope | Access | Why Open Compliance needs it |
| --- | --- | --- |
| `read:jira-work` | Read-only (`GET`) | Check the connection with one small read while no test is set up yet (`GET /rest/api/3/project/search`, one project, nothing kept), check that the account can browse every configured project (the same address, filtered by project key), search issues in configured projects (`GET /rest/api/3/search/jql`, metadata fields only including `project.projectTypeKey` and `labels`), read native status transition history (`GET /rest/api/3/issue/{key}/changelog`), and read remote pull request links (`GET /rest/api/3/issue/{key}/remotelink`) |
| `read:servicedesk-request` | Read-only (`GET`, `service_desk` projects only) | Read Jira Service Management approval records (`GET /rest/servicedeskapi/request/{key}/approval`: `finalDecision`, `approvers`, `createdDate`, and `completedDate`); never requested and not required when no `service_desk` project is in scope |

Earlier versions of this guide also asked for `read:jira-user`. No request needs it. A token that has it keeps working; leave the scope out when you create the next token.

In addition to token scopes, the dedicated read-only Atlassian user needs these Jira permissions:

- **Browse projects** (labeled **Browse spaces** in newer Jira UI) on every configured project; without it, Jira omits issues or refuses the search. Each run first asks Jira which of the configured projects the account can browse and reads the tickets of those. A project that is missing from the answer, also because its key is mistyped or has changed, is named in the result, and the test then records insufficient evidence instead of a pass.
- **Issue security level** access for every security level applied to change or access tickets; otherwise Jira silently omits secured tickets.
- **Customer-request view permission** on Jira Service Management (`service_desk`) projects so `/rest/servicedeskapi/request/{key}/approval` is readable.
- **Project-type rule selection and JSM plan note:** Each ticket's Jira Cloud `projectTypeKey` decides the rule:
  - **`service_desk` projects (Jira Service Management):** Use `/rest/servicedeskapi/request/{key}/approval` exclusively and never fall back to workflow status transitions. JSM change management requires **Premium** or **Enterprise**. Existing Free and Standard service spaces retain their existing request types and work types. The behaviour of `/approval` on JSM Free or Standard plans is undocumented and may return HTTP `404`, which fails closed to `insufficient_evidence` / `approval_record_unavailable`.
  - **Other Jira project types (`software`, `business`, `product_discovery`):** Skip `/rest/servicedeskapi/request/{key}/approval` completely (so pure Jira Software sites never need `read:servicedesk-request`) and verify native workflow status transitions (`fieldId == "status"`, `fieldtype == "jira"`) into `approved_statuses`. If `approved_statuses` is unset or empty when a non-`service_desk` ticket is sampled, the ticket records `setting_not_set` (`insufficient_evidence`).
  - **Missing `projectTypeKey`:** Fails closed to `insufficient_evidence` (`unreadable_approval`, `not_stated`) and degrades connection health.

## Test settings

Configure each check's parameters on its own **Settings** page under **Tests**. Every parameter starts unset (`default: None`), so change tickets and access requests are filtered and judged apart.

Where to find the values in Jira: the **project key** is the prefix of the project's issue keys (the `CHG` of `CHG-12`), listed under **Projects** > **View all projects**. **Issue types** and **statuses** are on the project's **Project settings** > **Issue types** and **Workflows** pages; choose the status someone other than the reporter moves a ticket to before work ships as approved, and the status that means it shipped as implemented. If Jira opens with "Product has been deactivated", Atlassian switched the app off for inactivity: reactivate it in [Atlassian Administration](https://admin.atlassian.com) > **Apps** before setting anything. If your team does not track changes or access requests in Jira, leave the test unset or turn it off on **Tests**.

**Change approvals (`jira.change-and-access-approvals@2`):**

| Setting | Key | Meaning | When unset |
| --- | --- | --- | --- |
| Jira project keys | `project_keys` | Project keys (for example `CHG`, `IT`) to sample (`[A-Za-z][A-Za-z0-9_]*`, max 64 chars, case-insensitive) | `insufficient_evidence` (`setting_not_set`) |
| Change issue types | `issue_types` | Issue type names (for example `Change`); confirming **None** includes all issue types in the configured projects | `insufficient_evidence` (`setting_not_set`) |
| Approved statuses | `approved_statuses` | Workflow statuses marking approval for non-`service_desk` projects (for example `Approved`); must be disjoint from `implemented_statuses` | Allowed for `service_desk`-only sites; `insufficient_evidence` (`setting_not_set`) if any non-`service_desk` ticket is sampled or `overlapping_settings` if overlapping `implemented_statuses` |
| Implemented statuses | `implemented_statuses` | Workflow statuses marking implementation (for example `Done`, `Implemented`); must be disjoint from `approved_statuses` | `insufficient_evidence` (`setting_not_set`) |
| Audit period in days | `lookback_days` | Positive whole number of days back from the run time (`1..=65535`) | `insufficient_evidence` (`setting_not_set`) |
| Emergency change label | `emergency_label` | Jira issue label marking an emergency change eligible for retrospective approval (for example `emergency`, case-insensitive) | Retrospective approvals disabled if `retrospective_approval_days` is also unset; `insufficient_evidence` (`setting_not_set`) if `retrospective_approval_days` is set and a ticket lacks pre-implementation approval |
| Retrospective approval window | `retrospective_approval_days` | Whole days after implementation (`0..=65535`) in which a labeled emergency ticket must receive independent retrospective approval | Retrospective approvals disabled if `emergency_label` is also unset; `insufficient_evidence` (`setting_not_set`) if `emergency_label` is set and a labeled emergency ticket lacks pre-implementation approval |

**Access request approvals (`jira.access-request-approvals@1`):**

| Setting | Key | Meaning | When unset |
| --- | --- | --- | --- |
| Jira access request project keys | `project_keys` | Project keys holding access request tickets (for example `IT`, `SEC`) to sample (`[A-Za-z][A-Za-z0-9_]*`, max 64 chars, case-insensitive) | `insufficient_evidence` (`setting_not_set`) |
| Access request issue types | `issue_types` | Issue type names treated as access requests (for example `Access Request`, `Service Request`); confirming **None** includes all issue types in the configured projects | `insufficient_evidence` (`setting_not_set`) |
| Approved statuses | `approved_statuses` | Workflow statuses marking approval prior to granting access for non-`service_desk` projects (for example `Approved`); must be disjoint from `granted_statuses` | Allowed for `service_desk`-only sites; `insufficient_evidence` (`setting_not_set`) if any non-`service_desk` ticket is sampled or `overlapping_settings` if overlapping `granted_statuses` |
| Access granted statuses | `granted_statuses` | Workflow statuses marking that access was granted or provisioned (for example `Access Granted`, `Done`); must be disjoint from `approved_statuses` | `insufficient_evidence` (`setting_not_set`) |
| Audit period in days | `lookback_days` | Positive whole number of days back from the run time (`1..=65535`) to sample granted access requests | `insufficient_evidence` (`setting_not_set`) |

## Error classification, pagination, and offline replay

- **Evaluation precedence:** On `service_desk` projects, every JSM approval gate must end independently approved (`finalDecision == "approved"`, `completedDate <= implemented_at`, approving `accountId != requester.accountId`); a `declined` record is superseded only by a strictly later independent `approved` record on the same gate, while `pending`, `self_approved`, post-implementation, undated `declined`, or missing-identity records are never superseded. On non-`service_desk` projects, the latest pre-implementation native status transition into `approved_statuses` (`fromString != toString`) must be authored by an account with `accountId != requester.accountId`. Reopened tickets re-implemented inside the audit window require a fresh approval strictly after the prior implementation. When both `emergency_label` and `retrospective_approval_days` are configured, a sampled ticket carrying `emergency_label` (case-insensitive) without pre-implementation approval passes as `retrospectively_approved` when it receives independent approval (`accountId != requester.accountId`) on or before `implemented_at + retrospective_approval_days`, and its key is recorded in `tickets_retrospectively_approved`; while the window is still open with no disqualifying approval, it records `emergency_approval_pending` (`insufficient_evidence`), and once the window expires without timely independent approval it fails (labeled emergency tickets whose retrospective deadline falls within `lookback_days` and that did not already pass before the audit period remain evaluated past deadline expiry even when `retrospective_approval_days >= lookback_days`). Setting only one of `emergency_label` or `retrospective_approval_days` fails closed (`setting_not_set`, `insufficient_evidence`) whenever a ticket requires emergency evaluation. Non-emergency post-implementation approvals, self-approvals, and unapproved tickets all **fail**. Zero sampled tickets in the audit period stay `insufficient_evidence` because missing **Browse projects** or issue security levels silently hide tickets.
- **Error classification:** HTTP `401` marks connection health `revoked` with `source_unavailable` (never `missing_permission`). HTTP `403` marks health `degraded` with `missing_permission` naming the refused scope (`read:jira-work` or `read:servicedesk-request`), except when another call in the same run already proved that scope granted (per-issue `403`s fail closed as `source_unavailable` without reporting an already-proven scope missing). HTTP `404` on `/approval` records `approval_record_unavailable` (`source_unavailable`), and HTTP `404` on `/remotelink` fails closed (`source_unavailable`, `degraded`). HTTP `429` retries honoring `Retry-After` or exponential backoff within the run deadline before recording `rate_limit`. Contradictory pagination flags, repeated `nextPageToken` cycles, `size != values.len()`, missing `isLast`/`isLastPage`, unknown `finalDecision` values, or deadline expiry all fail closed (`pagination_gap` / `insufficient_evidence`).
- **Linked pull requests and disabled Issue Linking:** Remote links matching pull/merge request paths (`/pull/`, `/merge_requests/`, `/pull-requests/`, `/pullrequest/`) are sanitized to `https` only, refusing URLs with `userinfo` and stripping query strings and fragments before storage. When global Jira **Issue Linking** is disabled on the site and `/remotelink` returns Jira's HTTP `403` issue-linking-disabled response, Open Compliance records an informational `issue-linking-disabled` observation, keeps connection health `verified`, does not report `read:jira-work` missing, and completes approval verification normally.
- **Offline replay:** Every run stores a normalized receipt in `jira_runs.receipt` (no tokens, descriptions, or comments) and compact portable check records (`<= 64 KiB`): the change check pinned to `change-approval`, `separation-of-duties`, and `non-code-change-management`, and the separate `jira.access-request-approvals@1` check pinned exclusively to the **Approved access requests** starter control and access-provisioning requirements (`SOC 2 CC6.2`, `ISO 27001 A.5.18`, `NIS2 CIR-11.2.2`, `DORA RTS-1774-ART-21`, `DORA RTS-1774-ART-33`). Both `Receipt::replay()` and `POST /api/checks/{id}/connector-record` (`portable::verify_judged`) reproduce the exact verdict offline for change `@1`/`@2` records and access-request `@1` records, including which approval rule decided each ticket and which emergency change tickets passed only through retrospective approval.
