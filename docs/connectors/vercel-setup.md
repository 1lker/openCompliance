# Vercel setup

The Vercel connector reads one Vercel team through a read-only Team-scoped Access Token and records ten security checks: **Vercel team Owner count within allowed range**, **People who left are removed from the Vercel team**, **SAML Single Sign-On enforced on the Vercel team**, **Enterprise Audit Log Drain enabled and healthy**, **Vercel Web Application Firewall enabled on every project**, **Preview deployments protected on every non-exempt project**, **Git Fork Protection enabled on every Git-connected project**, **Active TLS certificates valid for custom domains**, **No secret environment variable stored readable or plaintext**, and **Production secrets separated from preview and development**. It issues only HTTP `GET` requests to `https://api.vercel.com`, disables redirects so credentials never cross origins, reads only environment variable metadata, and discards raw environment variable values and drain delivery secrets during decoding. Like the other server-side connectors, it is unavailable in public demo mode.

## Connect Vercel step by step

The **Connect Vercel** form asks for **Team ID** and **Team access token**.

1. **Team ID:** in Vercel, open the team, then **Settings** > **General**, and copy **Team ID** (`team_…`).
2. Add a dedicated member with the **Viewer** role (Enterprise **Viewer**, or **Pro Viewer** on Pro) under **Settings** > **Members**, and turn on two-factor authentication for it.
3. Signed in as that member, open **Account Settings** > **Tokens** and choose **Create**. In **Scope** choose your team and **All Projects**, not a single project: a project token cannot read members, certificates or team settings. Set an expiry date. Do not use a full-account token.
4. Copy the token.
5. In Open Compliance, open **Connectors** > **Vercel**, choose **Connect Vercel**, fill both values and choose **Save and connect**.

On a [shared installation](../self-hosting.md#deployment-mode) the steps are the same. Each workspace connects its own team with its own token, and no other workspace can see or use them. To connect another team, remove the settings and connect again.

Connected looks like this: the **Vercel** row on **Connectors** reads **Connected** and the ten checks show results. A feature your Vercel plan lacks reads insufficient evidence, never failed.

## Create a dedicated Viewer service account and Team-scoped token

1. Create a dedicated Vercel service account rather than tying collection to an employee's account (removing a team member immediately invalidates their tokens). On Enterprise Managed Users (EMU) teams, provision the service account in your identity provider on a verified domain and sign in once via SAML SSO.
2. Assign the least-privileged Viewer role for your plan under **Team Settings > Members**:
   - **Enterprise:** assign **Enterprise Viewer** (`VIEWER`).
   - **Pro:** assign **Pro Viewer** (`VIEWER_FOR_PLUS`, unlimited free Viewer seats).
   - **Hobby:** single-user personal account only (no multi-member RBAC).
3. Enable Two-Factor Authentication (TOTP authenticator app) on the service account. Teams with Two-Factor Authentication Enforcement reject tokens whose owner lacks 2FA, and Vercel mandates TOTP across all accounts by January 20, 2027.
4. Open **Account Settings > Tokens** (`https://vercel.com/account/tokens`) as the service account, choose **Create**, select the target team and **All Projects** (**Team-scoped Access Token**), and set a finite expiration date. Do not use a **Project-scoped** token (refused on team endpoints) or a **Full Account** token (spans every team and conflicts with SAML-enforced teams).
5. Copy the Team ID from **Team Settings > General** (`team_...`). Save the token value alone in a server-side file outside the checkout, owned by the app user with mode `0400` (for example `/secure/open-compliance/vercel-token`). Rotating the token replaces the file on disk and applies on the next run without restarting the server.

[Vercel Access Tokens](https://vercel.com/docs/accounts/access-tokens) · [Vercel Access Roles](https://vercel.com/docs/rbac/access-roles) · [Team-Level Roles](https://vercel.com/docs/rbac/access-roles/team-level-roles)

## Vercel settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_VERCEL_WORKSPACE` | The workspace that owns the connector (cannot be `demo`) |
| `OPEN_COMPLIANCE_VERCEL_TEAM_ID` | The Vercel Team ID (`ASCII` letters, digits, `-` or `_`, up to 128 characters) |
| `OPEN_COMPLIANCE_VERCEL_TOKEN_FILE` | Path to a server-side file holding the Team-scoped Access Token. Read in memory per run and never stored, logged or returned. With Docker Compose and `deploy/compose/vercel.yaml`, set this in `.env` to the host file path; the overlay mounts it read-only inside the container at `/run/secrets/vercel_token` |

Configure operator parameters for the six parameterized tests (**Allowed team Owners** on `vercel-team-owner-count`, **Leaver grace days** on `vercel-leavers-removed`, **Public preview projects** on `vercel-preview-deployment-protection`, **Minimum certificate days remaining** on `vercel-tls-certificates-valid`, and **Exempt environment variable keys** on `vercel-env-no-readable-secrets` and `vercel-production-secrets-separated`) on each test's **Settings** page under **Tests**. None carries an invented default: `exempt_env_keys` starts empty (`vercel-env-no-readable-secrets` allows non-sensitive `type: "plain"` variables when `visibility: "config"` or when using a browser-public prefix (`NEXT_PUBLIC_`, `VITE_`, or `PUBLIC_`) without `readable-secret` in `securityIssues`, while sensitive-named keys, `readable-secret` findings, and `type: "plain"` variables lacking both Config visibility and a browser-public prefix still fail), and unset required parameters stay `insufficient_evidence` whenever the verdict depends on them. To evaluate `vercel-leavers-removed`, connect at least one HR connector so the shared people roster (`hr_rosters`) is populated.

## Permissions and Viewer RBAC caveats

GA Vercel Access Tokens inherit the creating user's RBAC role and carry no per-token read-only toggle (`VIEWER` and `VIEWER_FOR_PLUS` hold zero write permissions across infrastructure, team settings, firewall, domains, drains, environment variables and billing). Where a Viewer role lacks access to a specific endpoint, the affected check degrades cleanly to `insufficient_evidence` (`missing_permission`) naming the exact Vercel permission rather than requiring a write-capable `SECURITY`, `MEMBER` or `OWNER` token.

| Permission | Purpose | Enterprise `VIEWER` | Pro `VIEWER_FOR_PLUS` |
| --- | --- | --- | --- |
| `team:read` | Team plan, deployment protection defaults and production secret policy (`GET /v2/teams/{teamId}`) | Granted | Granted |
| `teamFellowMembership:list` | Confirmed team members, OWNER counts and pending invitations (`GET /v3/teams/{teamId}/members`) | Granted | Granted |
| `samlConfig:read` | SAML SSO connection state and `saml.enforced` flag on `GET /v2/teams/{teamId}` | Omitted in Vercel's RBAC matrix (`OWNER`/`SECURITY`); if `saml` is hidden, check stays `insufficient_evidence` | Same (SAML SSO is also a paid add-on on Pro) |
| `drain:list,read` | Enterprise Audit Log Drains and delivery health (`GET /v1/drains?includeDeliveryStats=true`) | Granted | Omitted (Audit Log Drains are Enterprise-only; degrades to `out_of_licence`) |
| `project:list,read` | Project list, Git Fork Protection and Deployment Protection (`GET /v10/projects`) | Granted | Granted |
| `ipBlocking:list,read` | Active Vercel WAF firewall configuration (`GET /v1/security/firewall/config/active`: `firewallEnabled`, `managedRules`, OWASP `crs`, custom `rules`, and `ips`) | Granted | Omitted in Vercel's RBAC matrix (`403` degrades `vercel-waf-enabled` to `insufficient_evidence` naming `ipBlocking:list,read`) |
| `defaultDeploymentProtection:read` | Team default Deployment Protection settings | Granted | Granted |
| `domainCertificate:list,read` | Active TLS certificates and expiration dates (`GET /v8/certs`) | Granted | Granted |
| `projectDomain:list,read` | Verified custom project domains (`GET /v9/projects/{idOrName}/domains`) | Granted | Granted |
| `projectEnvVars:list,read` | Project environment variable metadata only (`GET /v10/projects/{idOrName}/env`, never values) | Omitted in `/api/v5/user/all-permissions` (`403` or `hiddenProductionEnvCount > 0` degrades cleanly to `insufficient_evidence`) | Same |
| `sharedEnvVars:list,read` | Team shared environment variable metadata only (`GET /v1/env`, never values) | Omitted in `/api/v5/user/all-permissions` (`403` degrades cleanly to `insufficient_evidence`) | Same |

## Plan limits

Features unavailable on the team's Vercel plan always evaluate to `insufficient_evidence` with reason `out_of_licence`, never `failed`:

- **Hobby:** Single personal seat with no team RBAC, SAML SSO or Audit Log Drains. `vercel-team-owner-count`, `vercel-leavers-removed`, `vercel-saml-sso-enforced` and `vercel-audit-log-drain-enabled-and-healthy` report `out_of_licence`. `vercel-production-secrets-separated` reports `out_of_licence` when `disjunctiveProductionSecretPolicy` is absent on Hobby (while per-variable production/preview secret overlap still runs and fails if violated); on Pro and Enterprise, `disjunctiveProductionSecretPolicy` must be `"on"` alongside per-variable target separation. `vercel-waf-enabled` verifies both `firewallEnabled: true` and at least one active enforcing WAF protection (`managedRules`, OWASP Core Ruleset `crs` groups, custom `rules`, or `ips`, excluding log-only rules); because OWASP Core Ruleset is unavailable on Hobby, Hobby projects with `firewallEnabled: true` and no enforcing custom, IP, or managed rules report `out_of_licence` rather than failing. Project, Deployment Protection, Git Fork Protection, TLS certificate and environment variable metadata checks apply across all plans.
- **Pro:** Includes team RBAC (`VIEWER_FOR_PLUS` free seats). SAML SSO is a $300/month paid add-on: when `saml` is absent on Pro, `vercel-saml-sso-enforced` reports `out_of_licence`. Audit Log Drains are Enterprise-only, so `vercel-audit-log-drain-enabled-and-healthy` always reports `out_of_licence` on Pro without degrading connection health. OWASP Core Ruleset is available on Pro only for projects upgraded to the paid **Priority projects** add-on (**Settings > General > Project Tier**): standard Pro projects with `firewallEnabled: true` and no enforcing custom rules, IP blocks, or managed rulesets report `out_of_licence`, whereas Pro Priority projects with empty or log-only WAF configurations fail `vercel-waf-enabled`.
- **Enterprise:** Includes `VIEWER`, SAML SSO, Directory Sync (SCIM), Audit Logs, Audit Log Drains (`schemas.audit_log`), and OWASP Core Ruleset on all projects (`vercel-waf-enabled` fails when `firewallEnabled: false` or when any Enterprise project has zero active enforcing WAF protections across `managedRules`, `crs`, custom `rules`, and `ips`, including log-only configurations).

## Rate limits

Vercel enforces isolated per-endpoint rate limits (`GET /v2/teams/{teamId}`: 600/60s, `GET /v3/teams/{teamId}/members`: 120/60s, `GET /v1/drains`: 100/60s, `GET /v8/certs`: 500/60s, `GET /v9/projects/{idOrName}/domains`: 500/60s, `GET /v10/projects/{idOrName}/env`: 500/60s). On HTTP `429`, the connector honors `Retry-After` (or `X-RateLimit-Reset`) within the run's lease budget and otherwise records `insufficient_evidence` with `rate_limit` rather than passing on partial data.

## Manual evidence items

Vercel's public REST API omits current-state read endpoints for several security controls; track these through manual evidence uploads. The names in backticks are suggested labels for that evidence, not tests in the catalogue:

- **Team 2FA enforcement and per-member MFA (`vercel-team-2fa-enforcement-and-member-mfa`):** Neither `GET /v2/teams/{teamId}` nor `GET /v3/teams/{teamId}/members` returns team 2FA enforcement status or per-member 2FA enrollment. Capture screenshots of **Team Settings > Security & Privacy > Two-Factor Authentication Enforcement** and **Team Settings > Members** filtered by disabled 2FA (or export **Security Dashboard > Export CSV** for `members-no-mfa`), or rely on enforced SAML SSO paired with a connected identity provider's MFA check while reviewing any non-SSO service accounts.
- **Enterprise Audit Log CSV exports:** Vercel provides no public REST endpoint to pull Enterprise Audit Logs, and dashboard CSV exports under **Team Settings > Security & Privacy > Audit Log** cover only the trailing 90 days. Teams without an active Audit Log Drain exporting to external storage or a SIEM should export CSV logs at least every 90 days and attach them as manual evidence.
- **Team-wide Personal Access Token (PAT) inventory:** `GET /v6/user/tokens` returns only the authenticated caller's own tokens. Use **Security Dashboard > Export CSV** (`Personal access tokens that never expire`) to review non-expiring member tokens.

## Check it works

1. Start Open Compliance with the settings above and sign in as a workspace operator.
2. Open **Vercel** (`GET /api/connectors/vercel`). Before the first run it shows the configured Team ID and all permissions with `granted: null`.
3. Choose **Run now** (`POST /api/connectors/vercel/runs`). All ten checks are recorded under **Tests** and **Evidence**, each with an offline-verifiable portable check record.
4. Choose **Enable schedule** (`POST /api/connectors/vercel/schedule` with an interval of 1 to 168 hours) to keep running on a UTC schedule. Disconnecting Vercel on **Connectors** stops manual runs, schedule enablement and scheduled runs until reconnected.
