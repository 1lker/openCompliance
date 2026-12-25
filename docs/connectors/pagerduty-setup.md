# PagerDuty setup

The PagerDuty connector reads one PagerDuty account over HTTPS (supporting both **US** and **EU** service regions) and runs four automated checks:

- **PagerDuty services have active on-call schedules and escalation policies** (`pagerduty-service-oncall-coverage@1`)
- **PagerDuty incidents record acknowledgement and resolution times** (`pagerduty-incident-acknowledgement-and-resolution@1`)
- **PagerDuty major incidents have completed post-incident reviews and follow-ups** (`pagerduty-post-incident-reviews-completed@1`)
- **PagerDuty account audit trail is enabled and readable** (`pagerduty-audit-trail-available@1`)

It sends only read-only `GET` requests to the PagerDuty REST API v2 and writes nothing to PagerDuty. The connector is unavailable in public demo mode.

## Connect PagerDuty step by step

The **Connect PagerDuty** form asks for **Region** and a **Read-only API key** (or an OAuth app's **Subdomain**, **OAuth client ID** and **OAuth client secret**).

1. **Region:** `us`, or `eu` if your PagerDuty address ends in `.eu.pagerduty.com`.
2. As an **Admin** or **Account Owner** in PagerDuty, go to **Integrations** > **Developer Tools** > **API Access Keys** > **Create New API Key**. Check the plan requirements below for Audit Trail and Post-Incident Reviews. Checks for unavailable features show insufficient evidence.
3. Enter `Open Compliance` in **Description**, check **Read-only API Key** and select **Create Key**. Copy the key before choosing **Close**. It appears in full only once.
4. In Open Compliance, open **Connectors** > **PagerDuty**, choose **Connect PagerDuty**, fill **Region** and the key, and choose **Save and connect**.

For a scoped OAuth app instead, follow [Mode B — Scoped OAuth 2.0 Private App (`client_credentials`)](#mode-b--scoped-oauth-20-private-app-client_credentials). Connected looks like this: the **PagerDuty** row on **Connectors** reads **Connected** and the checks show results.

## Authentication modes and server configuration

Open Compliance supports two mutually exclusive server-side credential modes (setting both is refused at startup). Credentials are read fresh from server secret files at the start of each run so key rotation requires no restart. Secrets, API keys, OAuth client secrets, and bearer tokens are **never** written to logs, error messages, database receipts, exported checks, or setup probes. A secret entered in the app's form is kept encrypted in the database instead, and the browser never gets it back.

| Setting | Mode | Value |
| --- | --- | --- |
| `OPEN_COMPLIANCE_PAGERDUTY_WORKSPACE` | Both | Private workspace ID that owns the PagerDuty connector (required; never `demo`). |
| `OPEN_COMPLIANCE_PAGERDUTY_REGION` | Both | Optional PagerDuty service region: `us` (default, `https://api.pagerduty.com`) or `eu` (`https://api.eu.pagerduty.com`). See [PagerDuty Service Regions](https://docs.pagerduty.com/get-started/service-regions). |
| `OPEN_COMPLIANCE_PAGERDUTY_SUBDOMAIN` | Required for OAuth; optional label for API key | PagerDuty account subdomain (`[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?`, forming `https://<subdomain>.pagerduty.com` in US or `https://<subdomain>.eu.pagerduty.com` in EU). |
| `OPEN_COMPLIANCE_PAGERDUTY_API_KEY_FILE` | Mode A: Read-only General Access API key | Container path of an operator-managed regular file (readable only by UID 10001, mode `0400` or `0600`) holding a **Read-only** General Access REST API key (`Authorization: Token token=<key>`). Never use a full-access write key. With Docker Compose and `deploy/compose/pagerduty.yaml`, set this in `.env` to the host file path; the overlay mounts it read-only inside the container at `/run/secrets/pagerduty_api_key`. |
| `OPEN_COMPLIANCE_PAGERDUTY_CLIENT_ID` | Mode B: Scoped OAuth 2.0 Private App | Client ID of a PagerDuty Scoped OAuth (`client_credentials`) Private App. |
| `OPEN_COMPLIANCE_PAGERDUTY_CLIENT_SECRET_FILE` | Mode B: Scoped OAuth 2.0 Private App | Container path of an operator-managed regular file (readable only by UID 10001, mode `0400` or `0600`) holding the OAuth app client secret. With Docker Compose and `deploy/compose/pagerduty-oauth.yaml`, set this in `.env` to the host file path; the overlay mounts it read-only inside the container at `/run/secrets/pagerduty_client_secret`. |

### Mode A — Read-only General Access REST API key

1. In PagerDuty, go to **Integrations** > **Developer Tools** > **API Access Keys** and choose **Create New API Key** ([PagerDuty API Access Keys](https://docs.pagerduty.com/account-admin/api-access-keys)).
2. Enter a **Description**, check **Read-only API Key**, select **Create Key** and copy the key before choosing **Close**.
3. Place the key in a file outside the repository readable only by UID 10001 and set `OPEN_COMPLIANCE_PAGERDUTY_WORKSPACE`, optional `OPEN_COMPLIANCE_PAGERDUTY_REGION` / `OPEN_COMPLIANCE_PAGERDUTY_SUBDOMAIN`, and `OPEN_COMPLIANCE_PAGERDUTY_API_KEY_FILE`.

### Mode B — Scoped OAuth 2.0 Private App (`client_credentials`)

1. As a Manager, Global Admin or Account Owner, go to **Integrations** > **Developer Tools** > **App Registration**. On **My Apps**, choose **New App** and [register the app](https://docs.pagerduty.com/developer/register-an-app) with a name and description. Keep **App Type** set to **Private**. Under **Functionality**, select **Add** on the **OAuth** card and choose **Scoped OAuth** for the app token flow (`client_credentials`) ([PagerDuty Private Apps](https://docs.pagerduty.com/developer/private-apps)).
2. Grant only the read-only scopes listed in the table below (never grant `.write` scopes).
3. Each run requests a short-lived bearer token from `POST https://identity.pagerduty.com/oauth/token` (shared by both US and EU regions) using `scope=as_account-<region>.<subdomain>` plus the six core read-only scopes (`services.read`, `escalation_policies.read`, `schedules.read`, `oncalls.read`, `users.read`, `incidents.read`), and makes **separate, isolated** token requests for the optional `incident_reviews.read`, `audit_records.read` and, when needed, `priorities.read` scopes so a plan or app lacking either scope never blocks other PagerDuty checks. Returned OAuth token `scope` fields are verified before calling PagerDuty endpoints.
4. Store the client secret in a server secret file readable only by UID 10001 and set `OPEN_COMPLIANCE_PAGERDUTY_WORKSPACE`, `OPEN_COMPLIANCE_PAGERDUTY_REGION`, `OPEN_COMPLIANCE_PAGERDUTY_SUBDOMAIN`, `OPEN_COMPLIANCE_PAGERDUTY_CLIENT_ID`, and `OPEN_COMPLIANCE_PAGERDUTY_CLIENT_SECRET_FILE`.

## Read-only scopes and why each is needed

| Scope | Required or optional | Endpoint(s) read | Why Open Compliance needs it |
| --- | --- | --- | --- |
| `services.read` | Core | `GET /services` | List all enabled services and their assigned escalation policies for service on-call coverage. |
| `escalation_policies.read` | Core | `GET /escalation_policies` | Verify every enabled service's escalation policy targets an on-call schedule (v2 `schedule_reference` or v3 `schedule_v3_reference`) rather than only direct users. |
| `schedules.read` | Core | `GET /schedules` | Verify v2 on-call schedules referenced by escalation policies exist in the account. |
| `oncalls.read` | Core | `GET /oncalls` | Confirm at least one responder is actively on call at the observation time for each service's escalation policy and schedule. |
| `users.read` | Core | `GET /users` | Resolve responder names for active on-call assignments. |
| `incidents.read` | Core | `GET /incidents`, `GET /incidents/{id}/log_entries?is_overview=true` | List incidents in the configured lookback window and read overview log entries (`acknowledge_log_entry` and `resolve_log_entry`) to verify acknowledgement and resolution timestamps. |
| `incident_reviews.read` | Optional (plan-gated) | `GET /incidents/reviews`, `GET /incidents/reviews/action_items` | Verify every resolved major incident has a completed Post-Incident Review and all follow-up action items closed. |
| `priorities.read` | Optional | `GET /priorities` | Check that a name in `major_incident_priorities` exists in the account. Read only when that setting names a priority that no incident of the run has. |
| `audit_records.read` | Optional (plan-gated) | `GET /audit/records` | Verify whether PagerDuty's Admin Audit Records API is included on the account's plan and readable. |

## Plan availability and Post-Incident Reviews EOL notice

- **REST API v2 core endpoints** (`/services`, `/escalation_policies`, `/schedules`, `/oncalls`, `/users`, `/incidents`, `/incidents/{id}/log_entries`): available on [all current plans and some legacy plans](https://docs.pagerduty.com/account-admin/api-access-keys).
- **Post-Incident Reviews** (`/incidents/reviews`, `/incidents/reviews/action_items`): included on PagerDuty **Professional, Business, and Enterprise Incident Management** plans, and on **PD Reliability Platform** plans (not included on Free). Legacy PagerDuty Postmortems reached end-of-life on **31 October 2026** and the standalone Jeli UI reached end-of-life on **22 December 2026** ([Post-Incident Reviews and Postmortems](https://docs.pagerduty.com/incident-management/incidents/post-incident-reviews-and-postmortems)); Open Compliance reads exclusively from `/incidents/reviews` and `/incidents/reviews/action_items`. When the connected PagerDuty plan does not include Post-Incident Reviews (HTTP `402`, error code `2014`, or plan-gating `403`), `pagerduty-post-incident-reviews-completed@1` records **`insufficient_evidence`** (`out_of_licence`) stating `"Post-incident reviews are not on this PagerDuty plan."` — never a pass. If an OAuth app omits optional `incident_reviews.read`, Check 3 records **`insufficient_evidence`** (`missing_permission`) while Checks 1, 2, and 4 still complete normally.
- **Audit Trail** (`/audit/records`): included on PagerDuty **Business, Enterprise for Incident Management, and legacy Digital Operations** plans (not included on Free or Professional plans) ([Audit Records API](https://docs.pagerduty.com/developer/audit-records-api)). When the connected plan does not include Audit Trail (HTTP `402`, error code `2014`, or plan-gating `403`), `pagerduty-audit-trail-available@1` records **`insufficient_evidence`** (`out_of_licence`) stating `"Audit trail is not on this PagerDuty plan."` — never a pass. If an OAuth app omits optional `audit_records.read`, Check 4 records **`insufficient_evidence`** (`missing_permission`) while Checks 1–3 still complete normally.

## Operator test settings

Configure PagerDuty rule parameters on each test's **Settings** page under **Tests** (never as deployment environment variables):

| Rule | Setting key | Meaning and documented bounds | Default |
| --- | --- | --- | --- |
| `pagerduty-incident-acknowledgement-and-resolution`, `pagerduty-post-incident-reviews-completed` | `incident_lookback_days` | Whole number of days of incidents and reviews examined in each run (`1` to `180` days). | **30 days**, from PagerDuty's [REST API v2 `GET /incidents` reference](https://docs.pagerduty.com/developer/api/reference) (1-month default range; 6-month maximum). |
| `pagerduty-post-incident-reviews-completed` | `major_incident_priorities` | PagerDuty priority names (for example `P1`, `SEV1`, matched case-insensitively against `priority.name` falling back to `priority.summary`) classifying resolved incidents as major incidents. | None: unset or confirmed empty uses PagerDuty's built-in `urgency == "high"`. |

PagerDuty resolves an incident that was merged into another one without an acknowledgement of its own. When the incident it went into is judged by the same test, only that one counts. Otherwise the merged incident is judged like any other.

When `major_incident_priorities` names a priority that no incident of the run has, the run reads the priorities of your account (`GET /priorities`). A name PagerDuty does not have leaves the test at insufficient evidence and is named in the result. A priority that exists and that no incident had passes with "0 resolved major incidents". Where the priorities cannot be read, for example because an OAuth app lacks `priorities.read`, the test also stays at insufficient evidence, even when incidents with another configured name were judged. A major incident that fails still fails the test, with partial coverage and the name in the result. A read-only API key needs nothing more.

## Scheduling, pagination, rate limits, and offline replay

- **Scheduling and on-demand runs:** Connected in the app, the server reads right after the save and then every 24 hours, and an operator can change that or turn it off. Connected with server settings, nothing runs on a schedule until an operator enables it on the **PagerDuty** screen (`POST /api/connectors/pagerduty/schedule`, 1 to 168 hours). Choose **Run now** (`POST /api/connectors/pagerduty/runs`) for an on-demand run.
- **Pagination and rate limits:** Classic offset endpoints send `limit=100`, `offset`, and `total=true`; exceeding PagerDuty's 10,000-record classic ceiling, truncating below `total`, or returning an empty page with `more: true` fails closed as `insufficient_evidence` (`pagination_gap`). Cursor endpoints (`/incidents/reviews`, `/incidents/reviews/action_items`, `/audit/records`) guard against repeated/blank cursors and `more: true` with no cursor. On HTTP `429` (PagerDuty documents 960 requests/min per token/key), the connector waits using `ratelimit-reset` or `Retry-After` (or exponential backoff) within the run deadline and fails closed as `rate_limit` if throttling persists.
- **Offline replay and secret hygiene:** Every run saves a complete receipt in PostgreSQL with all normalized inputs (no keys, client secrets, or bearer tokens) and records four portable checks with compact judged inputs that stay within the 64 KiB export limit and verify offline (see [Replay a connector check](google-workspace-setup.md#replay-a-connector-check)). Open **Setup check** as a workspace operator to verify **PagerDuty connection** and **PagerDuty workspace** without exposing secret contents.
