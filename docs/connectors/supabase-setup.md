# Supabase setup

The Supabase connector reads one Supabase organization over HTTPS (`https://api.supabase.com`) using a read-only **Scoped Personal Access Token** (`sbp_fc...`) and runs 15 security checks: **Organization Owners and Administrators MFA**, **Organization members MFA**, **Organization leavers removed**, **Database network restrictions applied**, **Postgres SSL/TLS enforcement enabled**, **Automated database backups enabled**, **Security Advisor RLS and Data API protection**, **Security Advisor no critical findings**, **Storage buckets not public**, **Point-in-Time Recovery (PITR) enabled**, **Project Auth MFA enabled**, **Leaked password protection**, **Minimum password length**, **Email confirmation**, and **Refresh token rotation**.

It issues strictly HTTP `GET` requests, never follows HTTP redirects (so the `Authorization` header cannot leak across origins), and writes nothing to Supabase. In public demo mode the connector stays off, and an invalid setting keeps it off with a startup log line naming the setting.

## Connect Supabase step by step

The **Connect Supabase** form asks for **Organization slug** and **Scoped access token**.

1. **Organization slug:** open your organization in the [Supabase Dashboard](https://supabase.com/dashboard). The slug is the part after `/org/` in the address.
2. Open **Account Settings** > **Access Tokens** and create a [scoped personal access token](https://supabase.com/docs/guides/platform/personal-access-tokens) (`sbp_fc…`). Select only this organization and all its projects. Set an expiry. The token cannot extend the [member’s access](https://supabase.com/docs/guides/platform/access-control). A project subset can leave projects outside the connector’s view.
3. Start with **No access**. The [**Read-only** preset includes secrets](https://supabase.com/blog/scope-your-personal-access-tokens). Select **Read only** individually for the nine entries in [Supabase permissions](#supabase-permissions). Leave everything else unchecked, including secret permissions and every **Read and write** option. Never use a legacy full-access token.
4. Copy the token into **Connectors** > **Supabase** > **Connect Supabase** along with the organization slug. Choose **Save and connect**. Confirm the project scope, permissions and results after the first run.
5. For server configuration instead, put the token in a file outside the checkout readable only by the application user (for example mode `0400`). The connector reads this file at the start of each run.

On a [shared installation](../self-hosting.md#deployment-mode) the steps are the same. Each workspace connects its own organization with its own token, and no other workspace can see or use them. To connect another organization, remove the settings and connect again.

## Supabase settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_SUPABASE_WORKSPACE` | The workspace that owns the connector and receives its checks (cannot be `demo`) |
| `OPEN_COMPLIANCE_SUPABASE_ORG_SLUG` | The target Supabase organization slug (1–128 ASCII letters, digits, `-`, or `_`) |
| `OPEN_COMPLIANCE_SUPABASE_TOKEN_FILE` | Path to the server-side file holding the read-only Scoped PAT (`sbp_fc...`). With Docker Compose and `deploy/compose/supabase.yaml`, set this in `.env` to the host file path; the overlay mounts it read-only inside the container at `/run/secrets/supabase_token` |

## Supabase permissions

Use the [full permission matrix](https://supabase.com/docs/guides/platform/personal-access-tokens#permission-scopes) and select **Read only** for each label below. The connector does not list organizations or account-wide projects. Project settings, Action runs, Analytics config, Logs, Usage analytics, SQL snippets and all other unlisted permissions are unnecessary. No Auth hook or user access is required. A refused permission leaves the affected evidence incomplete.

| Permission (`x-fga-permissions`) | Dashboard label | Exact reason / checks unlocked |
| --- | --- | --- |
| `members_read` | [Organization members (Read only)](https://supabase.com/docs/reference/api/v2-list-organization-members) | Lists organization members (`GET /v2/organizations/{slug}/members` with [v1 fallback](https://supabase.com/docs/reference/api/v1-list-organization-members)) with their roles and `mfa_enabled` status for **Organization Owners and Administrators MFA**, **Organization members MFA**, and **Organization leavers removed**. |
| `organization_admin_read` | [Organization settings (Read only)](https://supabase.com/docs/reference/api/v1-get-an-organization) | Reads organization name and billing plan (`GET /v1/organizations/{slug}`) so Free-plan and unlicensed features degrade cleanly to `insufficient_evidence` (`out_of_licence`) for **Automated database backups enabled**, **Point-in-Time Recovery (PITR) enabled**, **Leaked password protection**, and **Security Advisor no critical findings**. |
| `organization_projects_read` | [Organization projects (Read only)](https://supabase.com/docs/reference/api/v1-get-all-projects-for-organization) | Enumerates organization projects via `GET /v1/organizations/{slug}/projects` (preserving `is_branch` so preview branches are skipped) for all project-scoped checks. |
| `database_network_restrictions_read` | [Network restrictions (Read only)](https://supabase.com/docs/reference/api/v1-get-network-restrictions) | Reads `GET /v1/projects/{ref}/network-restrictions` to check entitlement, applied status, and IPv4/IPv6 CIDR allowlists for **Database network restrictions applied**. |
| `database_ssl_config_read` | [SSL enforcement (Read only)](https://supabase.com/docs/reference/api/v1-get-ssl-enforcement-config) | Reads `GET /v1/projects/{ref}/ssl-enforcement` to verify `currentConfig.database` and `appliedSuccessfully` for **Postgres SSL/TLS enforcement enabled**. |
| `backups_read` | [Backups (Read only)](https://supabase.com/docs/reference/api/v1-list-all-backups) | Reads `GET /v1/projects/{ref}/database/backups` to verify completed daily backups, WAL-G status, and PITR physical backup timestamps for **Automated database backups enabled** and **Point-in-Time Recovery (PITR) enabled**. |
| `advisors_read` | [Advisors (Read only)](https://supabase.com/docs/reference/api/v1-get-security-advisors) | Reads `GET /v1/projects/{ref}/advisors/security` to detect ERROR-level RLS/Data API exposure lints (including `insecure_queue_exposed_in_api`), WARN-level `rls_policy_always_true`, and unresolved ERROR-level security findings. |
| `storage_read` | [Storage (Read only)](https://supabase.com/docs/reference/api/v1-list-all-buckets) | Lists Storage bucket metadata (`GET /v1/projects/{ref}/storage/buckets`) to check each bucket's `public` flag for **Storage buckets not public**. |
| `auth_config_read` | [Auth config (Read only)](https://supabase.com/docs/reference/api/v1-get-auth-service-config) | Reads only MFA, password, email confirmation and refresh rotation settings from `GET /v1/projects/{ref}/config/auth`. Secret fields are ignored. |

## What the checks establish

- [Password security](https://supabase.com/docs/guides/auth/password-security) recommends at least eight characters and makes leaked password protection available from Pro. The connector checks `password_min_length >= 8` and `password_hibp_enabled = true` separately. A Free plan or an unknown plan leaves the latter check without sufficient evidence.
- The [Auth configuration](https://supabase.com/docs/reference/api/v1-get-auth-service-config) checks require `mailer_autoconfirm = false` for [email confirmation](https://supabase.com/docs/guides/auth/general-configuration) and `refresh_token_rotation_enabled = true` for [session refresh](https://supabase.com/docs/guides/auth/sessions). These are project settings. They do not establish that individual users have confirmed addresses or enrolled in MFA. A missing setting cannot establish a pass.
- [Security Advisor](https://supabase.com/docs/reference/api/v1-get-security-advisors) reports findings. A clean report cannot establish [RLS](https://supabase.com/docs/guides/database/postgres/row-level-security) on every table. Review tables outside Advisor coverage separately. The connector does not request **Database**, submit [SQL](https://supabase.com/docs/reference/api/v1-read-only-query), read customer rows or retrieve keys.

Preview branches (`is_branch: true`) are skipped during project enumeration, and non-`ACTIVE_HEALTHY` (for example paused) projects record `insufficient_evidence` rather than failing.

## Plan requirements and add-on gates

The connector records confirmed plan restrictions as insufficient evidence (`out_of_licence`) separately from operational errors and check failures. See [backups and PITR](https://supabase.com/docs/guides/platform/backups), [network restrictions](https://supabase.com/docs/guides/platform/network-restrictions) and [SSL enforcement](https://supabase.com/docs/guides/platform/ssl-enforcement).

- A Free plan leaves managed backups and PITR unverified. The PITR check treats `pitr_enabled: false` as unavailable and checks WAL-G and physical backup timestamps when enabled.
- Network and SSL checks require applied settings. An unavailable project or unreadable configuration cannot establish a pass.
- **Note on SSO and MFA:** Per policy, organization SSO accounts (`is_sso_user: true`) still require Supabase account-level `mfa_enabled: true` in `supabase-org-admins-mfa` and `supabase-org-members-mfa`. Organization-level leaver checks (`supabase-org-leavers-removed`) join against the shared HR people roster in `hr_rosters` and treat duplicate SSO + non-SSO accounts sharing a leaver's email as unremoved access.

## Rate limits and pagination

See [Management API rate limits](https://supabase.com/docs/reference/api/introduction).

- **429 handling:** When Supabase returns `429 Too Many Requests`, the client honors `Retry-After` (delay-seconds or HTTP-date) or `X-RateLimit-Reset` within the run's lease budget; without a valid wait header or if the budget would be exceeded, the affected check records `insufficient_evidence` with coverage reason `rate_limit`.
- **Pagination integrity:** Organization members follow `links.next` cursor pagination on Management API v2 (same-origin checked, loop-guarded, falling back to v1 on 404/405/410/501), and projects use v1 `offset`/`limit` (page size 100). Any mid-pagination failure records `insufficient_evidence` with `pagination_gap` and never passes on partial data.

## Test settings, runs, and disconnection

Two checks carry organization-specific operator settings on their **Tests** pages with no invented defaults:

- **Leaver grace days** (`leaver_grace_days` on `supabase-org-leavers-removed`): whole days after an HR leaver's `end_date` before remaining Supabase membership fails (`0` means the day after `end_date`). Starts unset.
- **Intentionally public buckets** (`intentionally_public_buckets` on `supabase-storage-buckets-not-public`): normalized list of `project_ref/bucket_name` (or `bucket_name`) entries approved to be public, or confirmed **none**. Starts unset; when no bucket is public the test passes even while unset.

Each recorded check carries its recorded settings and replays offline via `Receipt::replay` and `POST /api/checks/{id}/connector-record`. Operators can run checks on demand (`POST /api/connectors/supabase/runs`), enable a schedule between 1 and 168 hours (`POST /api/connectors/supabase/schedule`), and disconnect or reconnect Supabase under **Connectors** without losing historical checks or receipts.
