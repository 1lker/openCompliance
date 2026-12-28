# Linear setup

The Linear connector reads one Linear workspace over HTTPS through Linear's official GraphQL endpoint (`https://api.linear.app/graphql`) and evaluates two separate checks with independent issue filters:

- **Change approvals (`linear.change-and-access-approvals@3`):** Every sampled change issue implemented within the audit period must have an independent workflow state transition (`IssueHistory`) into an operator-configured approved state by someone other than the issue's assignees at approval and implementation (its creator when unassigned) before entering an implemented state, or—when both `emergency_label` and `retrospective_approval_days` are configured—carry the configured emergency change label and receive an independent approved workflow state transition within that window after implementation.
- **Access request approvals (`linear.access-request-approvals@1`):** Every sampled access request granted within its separate audit period and team/label filter must have an independent workflow state transition (`IssueHistory`) into an operator-configured approved state by someone other than the issue creator before entering a `granted_states` state (`approved_after_grant` always fails; retrospective emergency approval does not apply to access requests). Only this check maps to access-provisioning requirements (`SOC 2 CC6.2`, `ISO 27001 A.5.18`, `NIS2 CIR-11.2.2`, `DORA RTS-1774-ART-21`, and `DORA RTS-1774-ART-33`) and the **Approved access requests** starter control.

It issues strictly read-only GraphQL queries (zero mutations), reads metadata fields only (never issue descriptions, comments, or user emails), and is unavailable in public demo or approval example modes.

## Connect Linear step by step

The **Connect Linear** form asks for **Organization** and an **API key**. An OAuth app's **OAuth client ID** and **OAuth client secret** work instead of the key; fill in one or the other, never both.

1. **Organization:** the part after `linear.app/` in your Linear address.
2. In Linear, go to **Settings** > **Account** > **Security & access** (your own account's settings, at the bottom of the settings list, not the workspace's Administration; the address is `linear.app/<workspace>/settings/account/security`) and, under **Personal API keys**, choose **New API key**. Name it `Open Compliance`. If you cannot create one, a Linear admin allows it in **Settings** > **Administration** > **API** > **Member API keys**.
3. Give it the **Read** permission only, not full access. You can limit it to the teams whose issues the tests read.
4. Create the key and copy it. The key reads as you. It stops working if your account is suspended or removed and works again if the suspension is lifted.
5. In Open Compliance, open **Connectors** > **Linear**, choose **Connect Linear**, paste the key into **API key**, leave the OAuth fields empty and choose **Save and connect**.
6. Under **Tests**, open each Linear test's **Settings** and name the teams and states to read.

To connect without a person's key, use an OAuth app in place of steps 2–5.

1. As a [workspace admin](https://linear.app/docs/api-and-webhooks), open **Settings** > **Administration** > **API** and open [Create OAuth app](https://linear.app/settings/api/applications/new). Enable **Client credentials**. Linear documents at least one HTTP or HTTPS redirect URI for a [complete app manifest](https://linear.app/developers/oauth-app-manifests). Use a URI your organization controls if prompted. The connector uses client credentials and does not receive an OAuth redirect.
2. Choose **Connect Linear**, enter the organization and the app's **OAuth client ID** and **OAuth client secret**, leave **API key** empty and choose **Save and connect**. Open Compliance requests only the `read` scope.
3. The app initially has access to public teams. After the [first app token is issued](https://linear.app/developers/oauth-2-0-authentication#client-credentials-tokens), grant access to any required private teams on the app details page in Linear.

Connected looks like this: the **Linear** row on **Connectors** reads **Connected** and the approval checks show results.

## Fill in the test settings

Both tests need you to say which issues are changes or access requests and which workflow states mean "approved" and "done". Linear has no standard for this, so the tests start with **Not set yet** and record insufficient evidence until you choose. Find each value in Linear under **Settings** > **Teams** > your team:

| Setting | Where to find it | Example |
| --- | --- | --- |
| **Linear team keys** | The short prefix of the team's issue IDs (the `ENG` of `ENG-123`), shown on **Settings** > **Teams** | `ENG` |
| **Change issue labels** | The team's **Labels** page. Choose **Confirm none** when every issue in the team is a change | None |
| **Approved workflow states** | The team's **Statuses** page: the state someone other than the author moves an issue to before it ships, such as a QA or review sign-off | `Tested` |
| **Implemented workflow states** | The same page: the state that means the change is live, often set by the GitHub integration on merge to `main` (the team's **Rules** page shows it) | `Live` |
| **Audit period in days** | Your audit period, or the time since your last audit | `90` |
| **Emergency change label** and **Retrospective approval window** | Optional: a label for urgent fixes that may be approved after they ship, and how many days that approval may take | `hotfix`, `3` |

A label or state name that Linear does not have leaves the test at insufficient evidence, and its result names it. Remove an old name from the settings when you rename it in Linear. The names are looked up in every team the connection can read: a name that only another team uses is not reported. Upper and lower case do not matter, but `Onayli` and `Onaylı` are two names. Enter `Onaylı`, not `ONAYLI`, when that is how Linear spells it: a capital `I` typed in the settings is kept as `i`. The evidence shows a name as your settings spell it.

An issue passes when someone other than its author moved it to an approved state before it reached an implemented state. An author who approves their own issue does not count, so a team where everyone moves their own issues to the approved state gets a failing result: that is a real finding for an auditor, not a setup error. The approved and implemented states must not overlap.

For the access request test, name the team or label where people ask for access and the states that mean "approved" and "access granted". If your team does not track access requests in Linear, leave the test unset or turn it off on **Tests**.


## Deployment settings and authentication

Open Compliance supports two mutually exclusive server-side credential modes (setting `OPEN_COMPLIANCE_LINEAR_TOKEN_FILE` alongside `OPEN_COMPLIANCE_LINEAR_CLIENT_ID` or `OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE` is refused at startup). Secret files must be operator-managed regular files on the server (at most 64 KiB, opened non-blocking without following symlinks) and are read fresh on every run so rotating a secret file needs no server restart. Client secrets and bearer access tokens stay in memory for one run only (wiped on drop) and never enter logs, checks, or receipts. A secret entered in the app's form is kept encrypted in the database instead, and the browser never gets it back.

- **Mode A — OAuth 2.0 `client_credentials` app (`actor=app`, recommended for unattended and scheduled runs):** Create a Linear OAuth application with **Client credentials** enabled (`read` scope only) and set `OPEN_COMPLIANCE_LINEAR_CLIENT_ID` and `OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE`. On each run, Open Compliance exchanges those credentials at `POST https://api.linear.app/oauth/token` (`grant_type=client_credentials`, `scope=read`) for a fresh **30 days** (`expires_in: 2591999`) `actor=app` bearer token in memory (see [Linear OAuth 2.0 client credentials](https://linear.app/developers/oauth-2-0-authentication#client-credentials-tokens)). Scheduled runs keep working past the 30-day token lifetime without manual token rotation, and a running check automatically renews the in-memory token if `expires_in` elapses during the run (tracked at exact `expires_in` with no pre-expiry margin) or hits an authentication refusal mid-run. Rotating the client secret in Linear immediately invalidates previously issued client-credentials tokens; updating `OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE` takes effect on the next run with no server restart.
- **Mode B — API key or OAuth 2.0 bearer token file (`OPEN_COMPLIANCE_LINEAR_TOKEN_FILE`):** Sends a personal API key as `Authorization: <key>`, or `Authorization: Bearer <token>` for a pre-minted `read`-scope OAuth token, read fresh from `OPEN_COMPLIANCE_LINEAR_TOKEN_FILE` on every run. Under Linear's OAuth 2.0 token lifetimes (migrated April 1, 2026):
  - **`client_credentials` (`actor=app`) app tokens:** Valid for **30 days**; if supplied via `OPEN_COMPLIANCE_LINEAR_TOKEN_FILE` instead of Mode A, rotate externally before expiry.
  - **Authorization-code user tokens:** Access tokens expire after **24 hours** (with **30-day** rotating refresh tokens), so unattended schedules using `OPEN_COMPLIANCE_LINEAR_TOKEN_FILE` require external refresh at least daily.
- **Personal API keys (`lin_api_...`) use the same setting:** write the key to `OPEN_COMPLIANCE_LINEAR_TOKEN_FILE`. Open Compliance sends it as `Authorization: <key>`, without `Bearer`, as Linear expects. A key's permission cannot be read from the key string, so create it in Linear with **Read** only. The key belongs to one person and stops working when that person's account is removed; Mode A does not depend on a person.

| Setting | Mode | Purpose |
| --- | --- | --- |
| `OPEN_COMPLIANCE_LINEAR_WORKSPACE` | Both | Private workspace ID that owns the Linear connector |
| `OPEN_COMPLIANCE_LINEAR_ORGANIZATION` | Both | Linear workspace `urlKey` slug (lowercase ASCII letters, digits, and hyphens, max 64 chars); verified case-insensitively against `organization.urlKey` on every run so a misdirected token never reads another organization |
| `OPEN_COMPLIANCE_LINEAR_CLIENT_ID` | Mode A: OAuth 2.0 `client_credentials` app | Client ID of a read-only Linear OAuth application with `client_credentials` enabled |
| `OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE` | Mode A: OAuth 2.0 `client_credentials` app | Path to an operator-managed regular file (at most 64 KiB) holding the Linear OAuth app client secret; exchanged per run at `POST https://api.linear.app/oauth/token` for an in-memory `read`-scope app token. With Docker Compose and `deploy/compose/linear.yaml`, set this in `.env` to the host file path; the overlay mounts it read-only inside the container at `/run/secrets/linear_client_secret` |
| `OPEN_COMPLIANCE_LINEAR_TOKEN_FILE` | Mode B: API key or OAuth 2.0 bearer token file | Path to an operator-managed regular file (at most 64 KiB) holding a Linear personal API key created with Read only (`lin_api_...`) or a pre-minted read-only Linear OAuth 2.0 (`read` scope) bearer access token. With Docker Compose and `deploy/compose/linear-token.yaml`, set this in `.env` to the host file path; the overlay mounts it read-only inside the container at `/run/secrets/linear_token` |

## Required scope, workflow model, and plan notes

Never grant write or admin scopes (`write`, `issues:create`, `comments:create`, or `admin`).

| Scope | Access | Why Open Compliance needs it |
| --- | --- | --- |
| `read` | Read-only GraphQL (`POST /graphql`, queries only) | Verify workspace identity (`organization.urlKey`), list accessible teams (`teams`), list active and archived issues and labels in configured teams (`issues` with `includeArchived: true`), read per-issue workflow state transitions (`IssueHistory`), look up labels and states from the settings that no issue has (`issueLabels`, `workflowStates`), and read linked pull request attachments (`attachments`) |

Plan and coverage notes:

- **Plan support:** GraphQL read access (`read` scope) works on **every Linear plan including Free**. Linear's workspace Audit Log (`auditEntries`, 90-day retention) requires **Linear Enterprise** and is not queried by this check.
- **State-transition approval model:** Linear has no native approval object, so approvals are verified from `IssueHistory` transitions where `fromState != toState`, `toState` matches `approved_states`, `createdAt <= implemented_at`, and `actor.id` differs from the change issue's `assignee.id` at approval and implementation (`creator.id` while it has no assignee; always `creator.id` for access requests).
- **How a run reads Linear:** the issues listing returns each change issue's assignee, labels, first 50 history entries and first 10 attachments, up to 12 issues per query. The client logs the reported query complexity and halves subsequent batches above 80% of the per-query limit. Only issues with more history ask again, and only sampled or unreadable issues need further attachment pages.
- **Assignment history:** Starting with rule `@3` and collector `@2`, the check walks `fromAssignee` and `toAssignee` changes back from the listing for each approval and implementation, including retrospective approvals. When there is no creator, a verifiable assignee is required at both times. Incomplete pages and inconsistent assignments leave an issue undecided, implemented or not, because the missing entry may be the one that recorded the implementation. An assignment simultaneous with an approval or implementation leaves an issue undecided only when it is sampled; one that is not implemented yet, or was implemented before the audit period, is left out. The ticket shows the assignee at each verified transition alongside the current assignment. Access requests use the creator and do not query assignment history. Earlier receipts keep their original replay rules. Exceptions for earlier versions require renewal.
- **Private teams:** For a [personal API key](https://linear.app/docs/api-and-webhooks), the owner must have access to each required team and any team restrictions on the key must include it. For client credentials, grant the app access on its details page after token generation. For authorization-code user tokens, the authorizing user must belong to the team. Open Compliance resolves every configured `team_keys` entry against accessible `teams` before querying issues; any missing or hidden private team fails closed to `insufficient_evidence` (`missing_permission`).

## Test settings

Configure each check's parameters on its own **Settings** page under **Tests**. Every parameter starts unset (`default: None`), so change issues and access requests are filtered and judged apart:

**Change approvals (`linear.change-and-access-approvals@3`):**

| Setting | Key | Meaning | When unset |
| --- | --- | --- | --- |
| Linear team keys | `team_keys` | Team keys (for example `ENG`, `SEC`) to sample (`[A-Za-z0-9_-]+`, max 64 chars, case-insensitive) | `insufficient_evidence` (`setting_not_set`) |
| Change issue labels | `ticket_labels` | Issue label names (for example `change`); confirming **None** includes all issues in the configured teams | `insufficient_evidence` (`setting_not_set`) |
| Approved workflow states | `approved_states` | Workflow state names marking approval (for example `Approved`); must be disjoint from `implemented_states` | `insufficient_evidence` (`setting_not_set`) |
| Implemented workflow states | `implemented_states` | Workflow state names marking implementation (for example `Done`, `Deployed`); must be disjoint from `approved_states` | `insufficient_evidence` (`setting_not_set`) |
| Audit period in days | `lookback_days` | Positive whole number of days back from the run time (`1..=65535`) | `insufficient_evidence` (`setting_not_set`) |
| Emergency change label | `emergency_label` | Linear issue label marking an emergency change eligible for retrospective approval (for example `emergency`, case-insensitive) | Retrospective approvals disabled if `retrospective_approval_days` is also unset; `insufficient_evidence` (`setting_not_set`) if `retrospective_approval_days` is set and an issue lacks pre-implementation approval |
| Retrospective approval window | `retrospective_approval_days` | Whole days after implementation (`0..=65535`) in which a labeled emergency issue must receive independent retrospective approval | Retrospective approvals disabled if `emergency_label` is also unset; `insufficient_evidence` (`setting_not_set`) if `emergency_label` is set and a labeled emergency issue lacks pre-implementation approval |

**Access request approvals (`linear.access-request-approvals@1`):**

| Setting | Key | Meaning | When unset |
| --- | --- | --- | --- |
| Linear access request team keys | `team_keys` | Team keys holding access request issues (for example `IT`, `SEC`) to sample (`[A-Za-z0-9_-]+`, max 64 chars, case-insensitive) | `insufficient_evidence` (`setting_not_set`) |
| Access request issue labels | `ticket_labels` | Issue label names treated as access requests (for example `access-request`); confirming **None** includes all issues in the configured teams | `insufficient_evidence` (`setting_not_set`) |
| Approved workflow states | `approved_states` | Workflow state names marking approval before access is granted (for example `Approved`); must be disjoint from `granted_states` | `insufficient_evidence` (`setting_not_set`) |
| Access granted workflow states | `granted_states` | Workflow state names marking that access was granted or provisioned (for example `Access Granted`, `Done`); must be disjoint from `approved_states` | `insufficient_evidence` (`setting_not_set`) |
| Audit period in days | `lookback_days` | Positive whole number of days back from the run time (`1..=65535`) to sample granted access requests | `insufficient_evidence` (`setting_not_set`) |

## Error classification, pagination, and offline replay

- **Evaluation precedence:** All issue, label, history, and attachment queries pass `includeArchived: true` so archived implemented issues within the audit window are evaluated. A sampled implemented issue passes only when `approved_states` and `implemented_states` are disjoint and the latest pre-implementation `IssueHistory` transition into `approved_states` (`fromState != toState`, `createdAt <= implemented_at`) was authored by a non-empty `actor.id` other than the assignees at approval and implementation (the creator when unassigned), or—when both `emergency_label` and `retrospective_approval_days` are configured—the issue carries `emergency_label` (case-insensitive) and receives an independent `IssueHistory` transition into `approved_states` on or before `implemented_at + retrospective_approval_days` (recording `retrospectively_approved` and listing its identifier in `tickets_retrospectively_approved`). Reopened issues re-implemented inside the audit window require a fresh approval transition strictly after the prior implementation. A labeled emergency issue still inside its retrospective approval window without a disqualifying transition records `emergency_approval_pending` (`insufficient_evidence`); once the window expires without timely independent approval it fails (labeled emergency issues whose retrospective deadline falls within `lookback_days` and that did not already pass before the audit period remain evaluated past deadline expiry even when `retrospective_approval_days >= lookback_days`). Setting only one of `emergency_label` or `retrospective_approval_days` fails closed (`setting_not_set`, `insufficient_evidence`) whenever an issue requires emergency evaluation. Non-emergency post-implementation approvals, self-approvals (including after rework), and missing approval transitions all **fail**. Missing `creator.id`, missing `actor.id` on the latest approval transition, overlapping `approved_states`/`implemented_states` (`overlapping_settings`), hidden/missing teams, organization mismatch, or zero sampled issues stay `insufficient_evidence`.
- **Error classification:** On `/oauth/token`, HTTP `401`, HTTP `400` with `invalid_client`, `unauthorized_client`, `unsupported_grant_type`, `access_denied`, `invalid_grant`, or Linear's client/grant/secret refusal `"Error"` payload, and non-scope HTTP `403`—as well as HTTP `401` or GraphQL `AUTHENTICATION_ERROR` on `/graphql`, or `organization.urlKey` mismatch—mark connection health `revoked` with `source_unavailable` (never `missing_permission`). On `/oauth/token`, HTTP `400` `invalid_scope` (or scope-related `"Error"`), scope-related HTTP `403`, or a token response omitting `read` scope—as well as HTTP `403` or GraphQL `FORBIDDEN` on `/graphql`, or inaccessible private teams—mark health `degraded` with `missing_permission`. On `/oauth/token`, HTTP `400` `invalid_request`, `temporarily_unavailable`, `server_error`, or unrecognized `400` bodies, as well as network or `5xx` errors, mark health `degraded` with `source_unavailable`. HTTP `429` (on either `/oauth/token` or `/graphql`) or GraphQL `RATELIMITED` retry honoring `Retry-After`, `X-RateLimit-Requests-Reset`, `X-RateLimit-Complexity-Reset`, or exponential backoff within the run deadline before recording `rate_limit`. Any unexpected GraphQL `errors` array, missing/empty/repeated `endCursor` when `hasNextPage == true`, or deadline expiry fails closed (`insufficient_evidence`).
- **Linked pull requests:** Attachments with PR `sourceType` (`github`, `gitlab`, `bitbucket`, `azure_devops`) or pull/merge request URL paths (`/pull/`, `/merge_requests/`, `/pull-requests/`, `/pullrequest/`) are sanitized to `https` only, refusing URLs with `userinfo` and stripping query strings and fragments before storage.
- **Offline replay:** Every run stores a normalized receipt in `linear_runs.receipt` (no tokens, descriptions, comments, or emails) and compact portable check records (`<= 64 KiB`): the change check pinned to `change-approval`, `separation-of-duties`, and `non-code-change-management`, and the separate `linear.access-request-approvals@1` check pinned exclusively to the **Approved access requests** starter control and access-provisioning requirements (`SOC 2 CC6.2`, `ISO 27001 A.5.18`, `NIS2 CIR-11.2.2`, `DORA RTS-1774-ART-21`, `DORA RTS-1774-ART-33`). Both `Receipt::replay()` and `POST /api/checks/{id}/connector-record` (`portable::verify_judged`) reproduce the exact verdict offline for change `@1`/`@2` records and access-request `@1` records, including which emergency change issues passed only through retrospective approval.
