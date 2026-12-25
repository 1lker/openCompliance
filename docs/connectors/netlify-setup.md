# Netlify setup

The Netlify connector reads one Netlify team (`account_slug`) over the public Netlify REST API (Swagger v2.65.0) using strictly read-only `GET` requests and records ten security posture checks: **Netlify team Owner count within allowed range**, **Only approved accounts hold the Netlify Owner role**, **People who left are removed from Netlify teams**, **Netlify team audit log is active**, **Every active Netlify site enforces HTTPS**, **Every Netlify custom-domain site has a valid TLS certificate**, **Sensitive Netlify environment variables are marked secret**, **Production Netlify secrets are isolated from non-production contexts**, **Netlify build-time secret scanning is not disabled**, and **Netlify Database backups are current**. Like the other connectors holding provider credentials, it refuses to start in public demo mode.

> **High-privilege token warning:** Netlify does **not** offer read-only tokens, scoped Personal Access Tokens, OAuth2 scopes, service accounts, or a read-only admin role. Any Netlify Personal Access Token (`nfp_...`) inherits the creating user's full UI privileges across all accessible sites and teams. Open Compliance issues only read-only `GET` requests and disables HTTP redirects so the `Authorization` header never leaves `api.netlify.com`, **but the token itself can perform write and administrative actions**. Store the token file with mode `0400` outside the repository, always configure an explicit **Expiration** date when creating the token, and establish a regular rotation schedule. Because the connector reads the token file when each run starts, replacing the file rotates the credential without restarting the server.

## Connect Netlify step by step

The **Connect Netlify** form asks for **Team slug** and **Personal access token**. Netlify has no read-only token: the token can do whatever its owner can. Open Compliance only reads.

1. **Team slug:** open your team in Netlify. The slug is the part after `/teams/` in the address, also shown under **Team settings** > **General**.
2. Sign in as a dedicated account with the **Owner** role on the team (a **Developer** works too, with fewer checks). Team audit logs require Pro or Enterprise. If the team requires SSO, sign in through SSO first.
3. Open **User settings** > **Applications** > **Personal access tokens** > **New access token** and enter a name. If the team uses SAML SSO, tick **Allow access to my SAML-based Netlify team**. Set **Expiration**, select **Generate token** and copy the token (`nfp_…`) before leaving the page.
4. In Open Compliance, open **Connectors** > **Netlify**, choose **Connect Netlify**, fill both values and choose **Save and connect**.

On a [shared installation](../self-hosting.md#deployment-mode) the steps are the same. Each workspace connects its own team with its own token, and no other workspace can see or use them. To connect another team, remove the settings and connect again.

Connected looks like this: the **Netlify** row on **Connectors** reads **Connected** and the checks show results.

## Create a Netlify Personal Access Token

1. Sign in to Netlify as a dedicated compliance or service account holding the **Team Owner** role on the target team (or a **Developer** assigned to all sites if you accept graceful degradation on Owner-only checks; see the role table below).
2. If the team enforces **SAML SSO** (`Only SSO allowed`), sign in through SAML SSO first and check **Allow access to my SAML-based Netlify team** when creating the token. Netlify restricts each SSO-granted token to **one SSO-enforced team**—configure one token per `account_slug`. Note that resetting the user's Netlify password or toggling/deleting Organization SSO invalidates previously created tokens.
3. Open **User settings > Applications > Personal access tokens > New access token**, give it a clear description (for example `open-compliance-evidence-reader`), set an explicit **Expiration** date, select **Generate token**, and copy the `nfp_...` token once.
4. Save only the raw token value to a server-only file readable by the Open Compliance process (for example `/secure/open-compliance/netlify-token`, mode `0400`). Find the team's `account_slug` under **Team settings > General > Team details > Team information** (or in the dashboard URL).

[Netlify API guide](https://docs.netlify.com/api-and-cli-guides/api-guides/get-started-with-api/) · [Netlify roles and permissions](https://docs.netlify.com/manage/workspaces-and-account/members/roles-and-permissions/) · [Team SAML SSO](https://docs.netlify.com/manage/workspaces-and-account/access-and-authentication/configure-team-saml-sso/)

## Netlify settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_NETLIFY_WORKSPACE` | The workspace ID that owns the connector (cannot be `demo`) |
| `OPEN_COMPLIANCE_NETLIFY_ACCOUNT_SLUG` | The target Netlify team slug (1–128 ASCII letters, digits, `-`, or `_`; configure one token per `account_slug`) |
| `OPEN_COMPLIANCE_NETLIFY_TOKEN_FILE` | Path to the server-side file holding the Netlify Personal Access Token (`nfp_...`); read at run time, never stored in PostgreSQL, logged, or returned in responses. With Docker Compose and `deploy/compose/netlify.yaml`, set this in `.env` to the host file path; the overlay mounts it read-only inside the container at `/run/secrets/netlify_token` |

## Roles, permissions, and graceful degradation

Netlify has no granular API scopes; every API call inherits the creating user's role. The connection screen (`GET /api/connectors/netlify`) surfaces the explicit high-privilege warning (`readOnlyWarning`) and reports whether each required read succeeded on the latest run.

| Role / Permission Label | Endpoints Read | Used By | Graceful Degradation |
| --- | --- | --- | --- |
| `Team Owner or Developer role (account read)` | `GET /api/v1/accounts`, `GET /api/v1/accounts/{account_id}` | Plan tier detection, Owner ID cross-checks | HTTP 401 records `token_refused` and marks connection health `revoked` |
| `Team Owner role (members read)` | `GET /api/v1/{account_slug}/members` | Owner count, approved Owner roster, leaver removal | HTTP 403 (for example on a Developer token) records `insufficient_evidence` (`missing_permission`) naming this role without failing site checks |
| `Team Owner role (audit log read)` | `GET /api/v1/accounts/{account_id}/audit` | Team audit log active (Pro and Enterprise) | HTTP 403 records `insufficient_evidence` (`missing_permission`) naming this role; Free, Personal, and Legacy Starter evaluate to `out_of_licence` |
| `Team Owner or Developer role (sites read)` | `GET /api/v1/{account_slug}/sites` | Site HTTPS enforced, custom-domain discovery, legacy `build_settings.env` key-name scan | Succeeds with Team Owner or a Developer granted access to all in-scope sites |
| `Team Owner or Developer role (TLS certificates read)` | `GET /api/v1/sites/{site_id}/ssl` | Custom-domain TLS certificate validity | Succeeds with Team Owner or Developer on assigned sites |
| `Team Owner role (env vars read)` | `GET /api/v1/user`, `GET /api/v1/accounts/{account_id}/env`, `GET /api/v1/accounts/{account_id}/env?site_id={site_id}` | Sensitive vars marked secret, production secret isolation, secret scanning flags | Netlify omits shared team env vars on HTTP `200` for non-Owner tokens; on plans supporting shared env vars, the connector verifies Team Owner status via `GET /api/v1/user` against `account.owner_ids`/`members` and records `insufficient_evidence` (`missing_permission`) naming this role (and marks `Team Owner role (env vars read)` not granted / connection health `degraded`) whenever Team Owner status cannot be confirmed or on HTTP 403 |
| `Team Owner or Developer role (database snapshots read)` | `GET /api/v1/sites/{site_id}/database/snapshots` | Netlify Database backups current (Credit-based plans) | HTTP 404 on a site means no Netlify Database is provisioned (`not_applicable` if no site uses Netlify DB); Legacy plans evaluate to `out_of_licence` |

## Secret exclusion and endpoint scope

- **No arbitrary environment variable values & secrets scanning boundary:** During JSON parsing, the connector discards `values[].value` for every environment variable and discards all values in legacy `build_settings.env` (retaining only key names, `is_secret`, `scopes`, `values[].context`, and the boolean disabled state of the two exact control keys `SECRETS_SCAN_ENABLED` and `SECRETS_SCAN_SMART_DETECTION_ENABLED`). If `SECRETS_SCAN_ENABLED` or `SECRETS_SCAN_SMART_DETECTION_ENABLED` is marked `is_secret: true` with a redacted API value, `netlify-secrets-scanning-not-disabled` evaluates to `insufficient_evidence` (`not_stated`) rather than assuming it is enabled. `netlify-secrets-scanning-not-disabled` inspects **Netlify-managed team and site environment variables only**: it cannot detect `SECRETS_SCAN_*` overrides committed in repository `netlify.toml` (which override UI and account settings at build time), and it records only the presence (not values) of `SECRETS_SCAN_OMIT_PATHS`, `SECRETS_SCAN_OMIT_KEYS`, and `SECRETS_SCAN_SMART_DETECTION_OMIT_VALUES`, so repository `netlify.toml` settings and omission patterns must be verified via repository review and branch protection. Secret values never enter receipts, check records, observations, logs, or API responses.
- **No database credentials:** The connector calls only `GET /api/v1/sites/{site_id}/database/snapshots` and never calls `GET /api/v1/sites/{site_id}/database` or `/database/branches`, which return plaintext Postgres `connection_string` credentials.
- **Pure public Swagger v2.65.0 only:** Undocumented internal UI endpoints and Terraform-provider-only endpoints (Firewall Traffic Rules, Managed WAF, Log Drains, and extra site preview/SSO fields) are intentionally excluded. Team 2FA enforcement and SAML SSO enforcement have no public API endpoint and remain manual evidence.

## Plan limits and out-of-licence handling

Features unavailable on the team's Netlify plan always evaluate to `insufficient_evidence` with reason `out_of_licence`, never `failed`, and do not degrade connection health:

| Plan Tier | Included Checks & Limits | Plan-Gated Behavior |
| --- | --- | --- |
| **Free (Credit-based)** | HTTPS, TLS certificates, Secrets Controller (`is_secret`), `SECRETS_SCAN_ENABLED`, single Owner, Netlify DB snapshots (3-day retention) | Team Audit Log -> `out_of_licence`; smart secret detection skipped (never fails Free); `minOwners > 1` -> `out_of_licence`; `min_snapshot_retention_days > 3` -> `out_of_licence` |
| **Personal (Credit-based)** | Everything on Free plus smart secret detection (`SECRETS_SCAN_SMART_DETECTION_ENABLED`) and Netlify DB 7-day retention | Team Audit Log -> `out_of_licence`; `minOwners > 1` -> `out_of_licence`; `min_snapshot_retention_days > 7` -> `out_of_licence` |
| **Pro (Credit-based)** | All 10 automated checks: multi-member teams, multiple Owners, shared env vars, Team Audit Log (7-day history), Netlify DB 30-day retention | Retention above 30 days -> `out_of_licence` |
| **Enterprise (Credit-based)** | All 10 automated checks with full-history Team Audit Logs and Netlify DB 30-day retention | Full automated coverage |
| **Legacy plans (pre-2025-09-04: Free, Starter, Pro, Enterprise)** | Legacy Pro and Enterprise include Team Audit Logs, shared env vars, multiple Owners, and smart detection; Legacy Free and Starter are single-Owner without audit logs or smart detection | Netlify Database is unavailable on all Legacy plans -> `netlify-database-backups-current` evaluates to `out_of_licence`, never `failed` |

## Rate limits and pagination

- Netlify's general REST API rate limit is **500 requests per minute** (`X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`) with a 30-second server request timeout. On HTTP `429`, the connector honours `Retry-After` or `X-RateLimit-Reset` within the run lease budget with bounded exponential backoff, and classifies exhaustion as `rate_limit` (`insufficient_evidence`).
- List endpoints request `per_page=100` (1-indexed `page`) and follow same-origin RFC 5988 `Link` `rel="next"` headers with loop and page-count guards. Any error after page 1 records `pagination_gap` so partial listings can never pass.

## Test settings and leaver join

Configure operator parameters on each test's **Settings** page under **Tests**:

- `netlify-owner-count`: **Allowed Owner count range** (`owner_count_range`, unset by default).
- `netlify-owner-roster-approved`: **Approved Owner emails** (`approved_owner_emails`, unset by default).
- `netlify-leavers-removed`: **Leaver grace days** (`leaver_grace_days`, unset by default); joins against the workspace's latest complete shared HR roster (`hr_rosters`, for example from Rippling).
- `netlify-account-audit-log-active`: **Maximum silent days** (`max_silent_days`, optional; leave unset to verify active event recording only).
- `netlify-site-https-enforced`: **Excluded site IDs** (`excluded_site_ids`, optional).
- `netlify-site-tls-certificate-valid`: **Minimum certificate days remaining** (`min_cert_days_remaining`, optional; leave unset to fail expired certificates regardless of `state` and require an active `provisioned`, `issued`, or `ready` state).
- `netlify-env-sensitive-vars-marked-secret`: **Non-secret key allowlist** (`non_secret_key_allowlist`, optional, empty by default; case-sensitive Netlify env var key names exempted from heuristic credential-name checks; Netlify's documented framework client-side prefixes `NEXT_PUBLIC_`, `REACT_APP_`, `GATSBY_`, `NUXT_ENV_`, and `VUE_APP_` are also treated as public).
- `netlify-env-production-secrets-isolated`: **Non-secret key allowlist** (`non_secret_key_allowlist`, optional, empty by default; case-sensitive Netlify env var key names exempted from heuristic credential-name checks; variables marked `is_secret: true` remain enforced even if listed).
- `netlify-database-backups-current`: **Maximum snapshot age** (`max_snapshot_age_days`, default 1 day per Netlify's daily scheduled backup documentation) and **Minimum snapshot retention** (`min_snapshot_retention_days`, optional).

## Runs and schedule

- `GET /api/connectors/netlify` reads connection status, `readOnlyWarning`, observed permission status, schedule, and the latest run's ten check summaries.
- `POST /api/connectors/netlify/runs` starts a manual run (`202 Accepted`; refuses concurrent runs with `409 netlify_run_in_progress` and disconnected connectors with `409 connector_disconnected`).
- `POST /api/connectors/netlify/schedule` configures an interval of `1` to `168` hours (`enabled: true` is refused with `409 connector_disconnected` while disconnected).
- Disconnecting Netlify on **Connectors** stops manual runs, schedule enablement, and scheduled ticks immediately without deleting historical runs or checks; reconnecting resumes collection.
