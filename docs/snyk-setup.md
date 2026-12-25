# Snyk setup

The full guide to the Snyk connector: the plan it needs, regional hosts, permissions, repository scope and findings in the vulnerabilities register.

> **Snyk Enterprise plan required:** Snyk restricts REST API access, Service Accounts, and custom roles exclusively to **Snyk Enterprise** plans. **Free and Team plans are out of scope** (tokens from Free or Team plans return HTTP `401 Unauthorized`).

The Snyk connector reads accessible Snyk organizations, imported repository targets, active projects, latest scan timestamps, and open project issues from Snyk REST API (`2024-10-15`) through a read-only Enterprise Service Account API token. Each run evaluates two automated checks:

- **In-scope repositories actively scanned by Snyk** (`snyk.repositories-monitored@1`)
- **Critical and high Snyk findings fixed within deadline** (`snyk.critical-high-within-sla@1`)

Each run also syncs active-project open vulnerability findings (excluding license issues and `info` severity) across all accessible Snyk organizations into Open Compliance's existing vulnerabilities register (`vulnerabilities`) while preserving immutable policy due dates, sticky late-closure history, and dual-control risk acceptance and false-positive workflows. A Snyk ignore is informational only — never a compliance disposition — and ignored issues are never auto-closed as `fixed`.

Open Compliance issues strictly HTTP `GET` requests with redirects disabled (`Policy::none()`), writes nothing to Snyk, and stores a full receipt per run that replays deterministically offline.

## Requirements

- **Snyk Enterprise plan (Free and Team out of scope):** Snyk restricts REST API access, service accounts, and custom user roles exclusively to **Snyk Enterprise** plans. Free and Team plans are out of scope for this connector because their API tokens return HTTP `401 Unauthorized` on Snyk REST endpoints. See Snyk's official documentation:
  - [Authentication for API](https://docs.snyk.io/developer-tools/snyk-api/authentication-for-api.md)
  - [Service accounts](https://docs.snyk.io/platform-administration/service-accounts/service-accounts.md)
  - [Pre-defined roles](https://docs.snyk.io/platform-administration/user-management/pre-defined-roles.md)
  - [User role management](https://docs.snyk.io/platform-administration/user-management/user-role-management.md)
- **Regional REST API host:** Every Snyk tenant belongs to one of four official regional deployments. Open Compliance routes requests strictly to the official HTTPS `/rest` base URL for `OPEN_COMPLIANCE_SNYK_REGION` with `?version=2024-10-15` and `Accept: application/vnd.api+json`:

| Region (`OPEN_COMPLIANCE_SNYK_REGION`) | Official REST API base URL |
| --- | --- |
| `SNYK-US-01` | `https://api.snyk.io/rest` |
| `SNYK-US-02` | `https://api.us.snyk.io/rest` |
| `SNYK-EU-01` | `https://api.eu.snyk.io/rest` |
| `SNYK-AU-01` | `https://api.au.snyk.io/rest` |

  See [About the REST API — API URLs](https://docs.snyk.io/developer-tools/snyk-api/rest-api/about-the-rest-api.md#api-urls). Calling a different region than the one that hosts your Snyk tenant returns HTTP `401 Unauthorized` even when the token itself is valid.
- **Public demo:** Because the connector reads provider credentials from the server, Open Compliance refuses to start it in public demo mode.

## Create a narrowest read-only Service Account API token

A Snyk administrator performs these steps once in the Snyk web app:

1. Decide whether Open Compliance should cover every organization in a Snyk Group or one specific Snyk Organization:
   - **Group-wide coverage (recommended for multi-org tenants):** Create a **Group-level service account** (API key authentication) with the built-in **`Group Viewer`** role.
   - **Single-organization coverage:** Create a custom organization role restricted strictly to the three read permissions in the table below, then create an **Organization-level service account** (API key authentication) assigned only that custom role.
2. Copy the generated Service Account API token immediately (Snyk displays it only once) and store it in a server-side secret file (see [Connect the server](#connect-the-server)).

### Required read-only permissions and why each is needed

Open Compliance sends `Authorization: token <API_TOKEN>` and issues only the following read-only `GET` requests against Snyk REST API `2024-10-15`:

| Snyk permission | API identifier | Endpoint(s) read | Why Open Compliance needs it |
| --- | --- | --- | --- |
| `View Organization` | `org.read` | `GET /orgs?version=2024-10-15&limit=100` (or `GET /orgs/{org_id}?version=2024-10-15` when `OPEN_COMPLIANCE_SNYK_ORG_ID` is set) | Discovers accessible Snyk organizations (or reads the configured pinned organization) so every organization in scope is enumerated before reading targets, projects, and issues. |
| `View Projects` | `org.project.read` | `GET /orgs/{org_id}/targets?version=2024-10-15&limit=100&exclude_empty=false` and `GET /orgs/{org_id}/projects?version=2024-10-15&limit=100&meta.latest_issue_counts=true&meta.latest_dependency_total=true` | Lists imported repository targets (passing `exclude_empty=false` so repositories with zero projects are visible as never scanned) and active projects with latest scan metadata. |
| `View Project history` | `org.project.snapshot.read` | `GET /orgs/{org_id}/issues?version=2024-10-15&limit=100&status=open` | Required alongside `org.read` and `org.project.read` to list open vulnerability issues, creation timestamps, severities, and Snyk ignore status/IDs (`attributes.ignored` and `relationships.ignore.data.id`). Open Compliance filters to project-scoped non-license issues client-side; ignore reason, actor, and expiry are not fetched because reading them requires an additional permission (`org.project.ignore.read`) outside this read-only role. |

> **Security warning — NEVER grant write or broad roles:**
> - **Never assign `Organization Collaborator`**, **`Organization Admin`**, **`Group Admin`**, or any custom role containing write permissions (such as ignoring issues, editing policies, importing/deleting projects, or managing users). `Organization Collaborator` holds write permissions and must not be used for Open Compliance.
> - Use only **`Group Viewer`** (for a Group service account) or a **custom read-only organization role** limited strictly to `org.read`, `org.project.read`, and `org.project.snapshot.read`.

If the service account lacks any of the three permissions, Snyk returns HTTP `403`, affected checks record `insufficient_evidence` (`missing_permission`, never a pass), connection health becomes `degraded`, and both the **Snyk** connection page and check observations name the exact missing permission(s).

## Pagination, rate limits, and error classification

- **Pagination (`limit=100`):** Every list endpoint requests Snyk's documented maximum `limit=100` and follows JSON:API cursor `links.next` (both string and `{ "href": "..." }` object forms). Open Compliance preserves `version=2024-10-15` and required initial query parameters if a relative `links.next` omits them, refuses any cross-origin link, rejects cursor cycles and empty next links, enforces a 500-page ceiling per listing (`pagination_gap`), caps every HTTP response body at 8 MiB, and bounds collection to the run lease deadline.
- **Rate limits (`1,620` req/min):** Snyk enforces **1,620 requests per minute per API key** ([About the REST API — Rate limiting](https://docs.snyk.io/developer-tools/snyk-api/rest-api/about-the-rest-api.md#rate-limiting)). On HTTP `429 Too Many Requests`, Open Compliance honors non-zero `Retry-After`, `Ratelimit-Reset`, or `X-RateLimit-Reset` headers (or bounded exponential backoff) within the run lease deadline, and records `insufficient_evidence` (`rate_limit`) with `degraded` health if throttling persists.
- **Refused token or wrong region (`401` -> `revoked`):** HTTP `401` marks connection health `revoked` (`token_refused`) with no missing-permission reason. Check that the Service Account token is active, belongs to a **Snyk Enterprise** plan, and matches the configured `OPEN_COMPLIANCE_SNYK_REGION`.
- **Missing permission (`403` -> `degraded`):** HTTP `403` marks connection health `degraded` (`missing_permission`) naming `View Organization (org.read)`, `View Projects (org.project.read)`, and/or `View Project history (org.project.snapshot.read)`.
- **Bad request (`400` -> `degraded`):** HTTP `400 Bad Request` is classified as an invalid response (`source_unavailable`) rather than retried as transient unavailability.
- **Pinned organization not found (`404` -> `degraded`):** HTTP `404` on `GET /orgs/{org_id}` marks health `degraded` (`org_not_found`, `source_unavailable`).
- **Unreadable local token file (`degraded`):** When `OPEN_COMPLIANCE_SNYK_API_TOKEN_FILE` is missing, unreadable, empty, a symlink/directory/FIFO, exceeds 64 KiB, or contains whitespace or control characters, Open Compliance makes zero HTTP calls to Snyk, marks health `degraded`, and records `secret_unreadable`.
- **Multi-org partial failures:** If one organization succeeds while another returns `403`, `429`, `5xx`, or a pagination gap, Open Compliance retains the healthy organization's data and records the failing organization's error (`partial` coverage). Auto-closure in the vulnerabilities register is skipped (`scan_complete = false`), while any confirmed overdue critical or high finding observed in the readable organization still fails `snyk.critical-high-within-sla@1`.

## Connect the server

Store only the Snyk Service Account API token in a regular server-side file outside the repository, readable only by the app container's UID `10001` (mode `0400` or `0600`), and mount it read-only.

### Secret hygiene guarantee

- Open Compliance opens `OPEN_COMPLIANCE_SNYK_API_TOKEN_FILE` non-blocking without following symlinks (`O_NOFOLLOW`), verifies via `fstat` that it is a regular file of at most **64 KiB**, reads the token fresh at the start of every run (so rotating the file requires no server restart), marks the `Authorization` header sensitive, and wipes in-memory token bytes with volatile writes on drop.
- Neither the token nor the host filesystem path is ever sent to browsers, stored in PostgreSQL, written to server logs, returned in HTTP API responses, or included in check observations, run receipts, or portable exports. A secret entered in the app's form is kept encrypted in the database instead, and the browser never gets it back.

### Deployment settings

| Setting | Required | Value |
| --- | --- | --- |
| `OPEN_COMPLIANCE_SNYK_WORKSPACE` | Yes (when enabled) | The private workspace ID that owns the Snyk connector (never `demo`). |
| `OPEN_COMPLIANCE_SNYK_REGION` | Yes (when enabled) | Official Snyk regional deployment: `SNYK-US-01`, `SNYK-US-02`, `SNYK-EU-01`, or `SNYK-AU-01` (case-insensitive). |
| `OPEN_COMPLIANCE_SNYK_API_TOKEN_FILE` | Yes (when enabled) | Path to the regular server-side file holding the Snyk Enterprise Service Account API token (`<= 64 KiB`). |
| `OPEN_COMPLIANCE_SNYK_ORG_ID` | Optional | Canonical Snyk organization UUID (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`) to pin collection to one organization. Omit to discover all accessible organizations via `GET /orgs`. |

### Docker Compose secret overlay

`compose.yaml` forwards all four `OPEN_COMPLIANCE_SNYK_*` variables. Use `deploy/compose/snyk.yaml` to mount the host file named by `OPEN_COMPLIANCE_SNYK_API_TOKEN_FILE` read-only at `/run/secrets/snyk_api_token`:

```sh
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/snyk.yaml run --rm --no-deps app check-deployment
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/snyk.yaml up -d
```

`check-deployment` reports `snyk: configured` when the settings are valid and the token file is a readable regular file holding a usable token. `check-deployment --live` and **Setup check** run the `snyk_connection` and `snyk_workspace` probes without exposing token contents.

### Schedule, disconnect, and reconnect

- **Manual runs:** Choose **Run now** / **Run again** on **Snyk** (`POST /api/connectors/snyk/runs`, returning `202 Accepted`). Overlapping runs return `409 snyk_run_in_progress`; runs on a paused restored installation return `409 collection_paused`.
- **Scheduled runs:** Connected in the app, the server reads right after the save and then every 24 hours, and an operator can change that or turn it off. Connected with server settings, nothing runs on a schedule until an operator enables one on **Snyk** (`POST /api/connectors/snyk/schedule`, interval `1` to `168` hours, UTC).
- **Disconnect and reconnect:** Disconnecting Snyk in **Connectors** (`POST /api/connectors/inventory/snyk/disconnect`) or from the **Snyk** page menu immediately blocks manual runs (`409 connector_disconnected`), stops scheduled runs, and blocks schedule enablement while preserving all historical `snyk_runs`, recorded checks, receipts, and synced vulnerabilities register rows. Reconnecting (`POST /api/connectors/inventory/snyk/reconnect`) allows runs and scheduling again without changing server environment variables.

## Configure operator test settings

All Snyk operator parameters start unset (`default: None`) so each organization sets its own scan freshness window and remediation SLA under **Tests** > **Settings**.

> **Per-rule settings:** Open Compliance stores test settings independently for each rule. You must configure `scan_window_days` (and `in_scope_repositories`, if you override automatic repository discovery) on **both** `snyk.repositories-monitored` and `snyk.critical-high-within-sla`.

| Setting key | UI label | Rule(s) | Meaning | When unset |
| --- | --- | --- | --- | --- |
| `scan_window_days` | Scan freshness window | Both rules (configured separately on each) | Maximum whole days (`>= 1`) since every active Snyk project on a repository was last scanned before scan coverage is treated as stale. | `insufficient_evidence` (`setting_not_set`) |
| `critical_days` | Days to fix a critical finding | `snyk.critical-high-within-sla` | Maximum whole days (`>= 1`) an open critical Snyk finding (including one ignored in Snyk, unless accepted or marked false positive in Open Compliance) may stay open from `created_at` to run completion. | `insufficient_evidence` (`setting_not_set`) whenever at least one SLA-counted open critical finding exists |
| `high_days` | Days to fix a high finding | `snyk.critical-high-within-sla` | Maximum whole days (`>= 1`) an open high Snyk finding (including one ignored in Snyk, unless accepted or marked false positive in Open Compliance) may stay open from `created_at` to run completion. | `insufficient_evidence` (`setting_not_set`) whenever at least one SLA-counted open high finding exists |
| `in_scope_repositories` | In-scope repositories | Both rules (configured separately on each) | Optional repository URLs or `owner/repo` names required to be monitored by Snyk (up to 256 chars each, matched case-insensitively). | Uses automatic cross-SCM discovery (see below) |

### Automatic cross-SCM repository discovery

When `in_scope_repositories` is unset or confirmed empty, Open Compliance automatically builds the expected repository list in this order:

1. **Connected code-host connectors:** Reads active, selected, non-archived repositories from every connected (non-disconnected) **GitHub**, **Azure DevOps**, **Bitbucket Cloud**, and **GitLab** connector in the same workspace, normalizing URLs and slugs across hosts (including Azure DevOps `/_git/` paths) to match Snyk targets.
2. **Standalone Snyk fallback:** If no connected code-host connector has selected repositories, scope defaults to all discovered Snyk targets across accessible organizations.

A code-host connector whose settings the server refused at startup (a missing or wrong setting turns off only that connector) cannot list its repositories, so neither step above knows them. While one is refused for this workspace, both checks record `insufficient_evidence` and name the connector, in step 1 and in the standalone fallback alike; fix its setting and restart the server, or list the repositories in `in_scope_repositories`. A refused connector whose settings name no valid workspace counts for every workspace, because it may hold any workspace's repositories.

The resolved `expected_repositories` snapshot is stored in `snyk_runs.receipt` at collection time so offline replay never queries the database.

## What the checks decide

### `snyk.repositories-monitored@1`

For each in-scope repository, Open Compliance matches discovered Snyk SCM targets (excluding container/non-SCM targets) and computes each active project's effective latest scan timestamp as the newest present value among `meta.latest_issue_counts.updated_at`, `meta.latest_dependency_total.updated_at`, and `meta.cli_monitored_at`. A repository is fresh **only when every active monitored Snyk project on that repository** has a non-null scan timestamp within `scan_window_days`.

- **Pass:** Organization, target, and project listings completed with zero errors, at least one repository is in scope, `scan_window_days` is set, and every in-scope repository has a matching Snyk target where **every** active project was scanned within `scan_window_days`.
- **Fail:** Complete organization and target listings prove an in-scope repository has no matching Snyk target, or a matching target with complete project listings has zero projects or only `inactive` projects (`never_scanned`) while every active project of its organization names a listed target.
- **Insufficient evidence:** The token file is unreadable, Snyk returned `400`/`401`/`403`/`429`/`404`/`5xx` or a pagination gap, `scan_window_days` is unset, zero repositories or accessible organizations are in scope, a code-host connector's settings were refused at startup (above), an active project names no target in the listing (so its repository is unknown), or **any** active project on an in-scope repository has a missing scan timestamp or a scan older than `scan_window_days` (`stale_scan`; stale projects are named on the repository row and in the check observation).

### `snyk.critical-high-within-sla@1`

Evaluates open vulnerability issues filtered client-side to project-scoped active projects (`status == "open"` and `scan_item.type == "project"`, excluding Snyk Cloud `environment` items, `inactive` projects, and **license issues** where `attributes.type == "license"`) belonging to in-scope repositories.

- **Snyk ignores are informational only:** A Snyk ignore (`attributes.ignored == true`) never exempts a finding from SLA. Findings ignored in Snyk — including findings already ignored in Snyk before the first sync — enter `/vulnerabilities` as `open` (marked as ignored in Snyk) and **still count toward `snyk.critical-high-within-sla@1`** until they are **accepted** (with an unexpired expiry date) or marked **false positive** through Open Compliance's dual-control workflow.
- **Why ignore reason, actor, and expiry are not read:** `GET /orgs/{org_id}/issues` under the three read-only permissions returns only `attributes.ignored` and `relationships.ignore.data.id`. Reading ignore reason, actor, and expiry requires an additional Snyk permission (`org.project.ignore.read`), which Open Compliance intentionally does not request.
- **Pass:** All organization, target, project, and issue listings completed cleanly, every in-scope repository has every active project scanned within `scan_window_days`, and zero SLA-counted open `critical` or `high` findings exceed `critical_days` or `high_days`.
- **Fail:** At least one SLA-counted open `critical` or `high` finding (not accepted or marked false positive in Open Compliance) on an active project of an in-scope repository has been open longer than `critical_days` or `high_days`. Confirmed overdue findings always fail even when another organization had partial coverage.
- **Insufficient evidence:** Any auth, permission (`org.project.snapshot.read`), rate-limit, pagination, or orphan-project error occurred; an active project names no target in the listing; any in-scope repository is never scanned or has a stale active project (an empty issue list never passes without complete recent scanning); `scan_window_days` is unset on this rule; a code-host connector's settings were refused at startup (above), unless a confirmed overdue finding already fails the check; or an SLA-counted open critical/high finding exists while its deadline parameter (`critical_days` / `high_days`) is unset.

## Vulnerabilities register integration

Inside each run's write transaction, Open Compliance feeds all open active-project non-license vulnerability findings (`critical`, `high`, `medium`, and `low`; **license issues** where `type: license` and `info` severity are excluded) across **all accessible Snyk organizations** into the workspace's single vulnerabilities register (`/vulnerabilities`, `source = 'scanner_import'`, `scanner_name = 'Snyk'`, deterministic `external_key = snyk:{org_id}:{issue_id}`). Feeding is intentionally decoupled from `in_scope_repositories` so editing the test parameter never silently closes out-of-scope repository vulnerabilities as `fixed`.

Every IAN-121 register invariant is enforced:

- **Immutable due dates & sticky late closure:** New findings receive `due_date = found_at + policy_days` once from the workspace vulnerability policy (`vulnerability_policies`, defaulting to FedRAMP POA&M 30/30/90/180 days). Subsequent Snyk runs update metadata only on `open` / `in_progress` rows and never alter `due_date`, `found_at`, `severity`, `policy_days_at_recording`, or `ever_closed_late`.
- **Dual-control dispositions preserved:** Rows marked `accepted` (unexpired) or `false_positive` in Open Compliance keep their disposition (expired acceptances are automatically re-opened as `open` with an `acceptance_expired` history entry and Activity event). Only unexpired `accepted` and `false_positive` dispositions take a finding out of `snyk.critical-high-within-sla@1`.
- **Fixed findings that come back:** A finding marked `fixed` is reopened, with its due date unchanged, when the scanner reports it as open again: always when a scan had closed it, and otherwise when the project's last Snyk scan is later than the closure.
- **Snyk ignores are informational and audited:** Findings already ignored in Snyk before the first sync enter `/vulnerabilities` as `open`, marked `"Ignored in Snyk"` (with the ignore ID when present), and count toward SLA until accepted or marked `false_positive` in Open Compliance. Ignore and un-ignore transitions are recorded as dedicated `upstream_ignored` ("Ignored in scanner") and `upstream_unignored` ("Un-ignored in scanner") entries in finding history with the Snyk ignore ID. Ignored issues stay in the scan's seen set so they are never auto-closed as `fixed`. Ignore reason, actor, and expiry are not read because doing so requires `org.project.ignore.read` outside the read-only role.
- **Scoped complete-scan-only auto-closure:** When the workspace policy enables `close_missing_on_complete_scan`, missing Snyk findings are closed as `fixed` (recording `on_time` or sticky `late` timeliness and `closure_scan_batch_id`) **only** when every organization, target, project, and issue listing succeeded with zero gaps and at least one accessible organization was read, and **only** for keys matching the organization key prefix(es) covered by that scan (`snyk:{org_id}:`) — never closing out-of-scope organizations or legacy CSV-imported Snyk rows. Incomplete or failed runs never auto-close any finding.

## Offline receipts and replay

Each run stores a full normalized receipt in `snyk_runs.receipt` (organizations, targets, projects, issues, expected repositories, settings, errors, and assessments — never tokens or secret paths) and records two portable connector checks (`snyk.repositories-monitored@1` and `snyk.critical-high-within-sla@1`) mapped to **Vulnerability management** (`vulnerability-management`) and direct SOC 2 (`CC7.1`), ISO 27001 (`A.8.8`), NIS2 (`CIR-6.10.1`), and DORA (`RTS-1774-ART-10`, `RTS-1774-ART-34`) requirements. Both stored receipts (`Receipt::replay`) and exported portable check bundles (`POST /api/checks/{id}/connector-record`, `<= 64 KiB`, verified with `open-compliance-api verify-connector-check`) replay deterministically offline and reject tampering.

## Live verification checklist

Before relying on Snyk evidence in production against a live Snyk Enterprise tenant, verify:

1. **Deployment validation:** Run `check-deployment` and confirm `snyk: configured`, then run `check-deployment --live` or open **Setup check** and confirm both **Snyk connection** and **Snyk connector workspace** pass without printing any token value.
2. **Read-only permission verification:** Run a manual check on **Snyk** (`Run now`) and confirm all three permissions (`View Organization (org.read)`, `View Projects (org.project.read)`, `View Project history (org.project.snapshot.read)`) report granted and that the service account holds no write role (`Organization Collaborator` / Admin).
3. **Threshold & scope configuration:** Open Compliance stores test settings independently per rule. Set `scan_window_days` (and optional `in_scope_repositories` if overriding connected SCM discovery) on **both** `snyk.repositories-monitored` and `snyk.critical-high-within-sla`, and set `critical_days` and `high_days` on `snyk.critical-high-within-sla` under **Tests** > **Settings**, run again, and confirm expected repositories appear under **Scanned repositories**.
4. **Vulnerabilities register sync:** Open **Vulnerabilities** (`/vulnerabilities`) and verify active non-license Snyk findings appear under scanner `Snyk` with policy due dates, and that any Snyk-ignored finding enters as `open` (marked as ignored in Snyk with dedicated history entries) and continues counting in SLA until accepted or marked `false_positive` in Open Compliance without auto-closing as `fixed`.
5. **Failure-mode hygiene:** Confirm that switching to the wrong `OPEN_COMPLIANCE_SNYK_REGION` triggers `401` (`revoked`) rather than a false pass, and that removing `org.project.snapshot.read` triggers `403` (`degraded`, naming the missing permission) on `snyk.critical-high-within-sla`.
6. **Disconnect, reconnect, and offline replay:** Disconnect and reconnect Snyk from **Connectors** to verify runs stop while disconnected and historical receipts remain readable, then export one portable check (`POST /api/checks/{id}/connector-record`) and verify it offline with `open-compliance-api verify-connector-check`.
