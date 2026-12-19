# Heroku setup

The Heroku connector reads configuration and identity posture from the Heroku Platform API v3 (`https://api.heroku.com/`) using strictly read-only OAuth scopes (`identity` and `read`). It never requests `read-protected`, `global`, `write`, or `write-protected`, and it never reads runtime config vars (`GET /apps/{app}/config-vars`). Embedded credentials in Cedar log-drain URLs are stripped before storage, Fir telemetry `exporter.headers` values are omitted, and OAuth token values returned by `GET /oauth/authorizations` are never retained. Note that `GET /oauth/authorizations` and `GET /account/keys` inspect only the calling connector account (never the whole team) and may return HTTP 403 under `identity` + `read`, recording **Insufficient evidence** rather than failing; never escalate the token to `global`.

## Connect Heroku step by step

The **Connect Heroku** form asks for one value: **Read-only OAuth token**.

1. Sign in to Heroku as a dedicated user with multi-factor authentication, not a federated SSO user.
2. On your computer, create a read-only token with the Heroku CLI:

   ```sh
   heroku login
   heroku authorizations:create --scope=identity,read --description="Open Compliance read-only"
   ```

   Copy the **Token** it prints. Never add `read-protected`, `global` or a write scope.
3. In Open Compliance, open **Connectors** > **Heroku**, choose **Connect Heroku**, paste the token and choose **Save and connect**.
4. On the **Heroku** page, choose **Connect Heroku** once more. The server checks the token, finds your plan and seals it. Then choose **Run tests**.

A Viewer member reads fewer endpoints; those checks read insufficient evidence, never failed ([Read-only OAuth scopes and RBAC presets](#read-only-oauth-scopes-and-rbac-presets)). Connected looks like this: the **Heroku** row on **Connectors** reads **Connected** and the checks show results.

## Read-only OAuth scopes and RBAC presets

Heroku enforces both the OAuth token scope and the authenticating user's RBAC role. Create a dedicated non-federated Heroku integrations user protected with native MFA (federated SSO accounts cannot issue non-expiring direct OAuth authorizations), then mint a read-only token via:

```sh
heroku authorizations:create --scope=identity,read --description="Open Compliance read-only"
```

Start with the **minimal read-only preset** first and widen only the RBAC role (keeping OAuth scopes fixed at `identity` + `read`) if you want automated coverage for platform checks whose endpoints return HTTP 403 for Viewers. Any 403 endpoint records **Insufficient evidence** naming the required permission and never fails a check.

| Layer | Scope or role | Purpose |
| --- | --- | --- |
| OAuth scope (required) | `identity` | Verifies authenticated account identity via `GET /account` and establishes the personal-app collaborator baseline. |
| OAuth scope (required) | `read` | Verified on connect, verify, and `--live` readiness checks via `GET /apps` (`Range: id ..; max=1;`). Grants read-only access to teams, members, apps, spaces, domains, SNI endpoints, log/telemetry drains, add-ons, stacks, features, and preferences. Excludes writes and runtime config vars. |
| RBAC — Minimal preset (recommended start) | Team `viewer` + Enterprise `view` | Strictly read-only at both OAuth and RBAC layers. Covers member MFA/SSO, leavers, admin bounds, default roles, collaborators, invitations, app locking, stacks, Private Space placement, Internal Routing, custom domains, and Cedar TLS cipher features. |
| RBAC — Optional SAML cert inspection | Team `member` | Adds `GET /teams/{team}/identity-providers` to inspect SAML signing certificate expiry (still constrained to OAuth `read`). |
| RBAC — Optional per-app platform coverage | Per-app `Manage` + `Deploy`/`Operate` | For non-admin accounts: `Manage` reads SNI endpoints (`GET /apps/{app}/sni-endpoints`) and log/telemetry drains (`GET /apps/{app}/log-drains`, `/telemetry-drains`); `Deploy` or `Operate` reads per-app add-ons (`GET /apps/{app}/addons`), while OAuth `read` prevents any write mutation. |
| RBAC — Optional team-level platform coverage | Team `admin` | Required for Private Space inbound rulesets (`GET /spaces/{space}/inbound-ruleset`), team add-ons (`GET /teams/{team}/addons`), and Team Add-on Controls allowlists (`GET /teams/{team}/allowed-addon-services`), while OAuth `read` prevents any write mutation. |
| RBAC — Optional Enterprise Audit Trail | Enterprise `manage` | Adds `GET /enterprise-accounts/{id}/events`, `/archives`, and all-teams discovery (`GET /enterprise-accounts/{id}/teams`). Omit if you prefer Audit Trail tests to stay **Insufficient evidence**. |

Do not grant `read-protected`, `global`, `write`, or `write-protected`, and do not use a single-team authorization (`--team`) for organisation-wide checks (`heroku-connector-account-oauth-tokens-scoped-and-rotated` flags `read-protected` alongside `global`, `write`, and `write-protected`). Note that `heroku-connector-account-oauth-tokens-scoped-and-rotated` (`GET /oauth/authorizations`) and `heroku-connector-account-no-stale-ssh-keys` (`GET /account/keys`) inspect only the calling connector account (never other team members) and record **Insufficient evidence** if Heroku returns HTTP 403 under `identity` + `read`; do **not** escalate the token to `global`. Use `open-compliance-api check-deployment` (and `--live` / **Setup check**) to verify the settings, token file, and both `identity` (`GET /account`) and `read` (`GET /apps` with `Range: id ..; max=1;`) scopes before connecting.

## Environment settings

Configure a server encryption secret (`OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE`), and a server-side token file (`OPEN_COMPLIANCE_HEROKU_TOKEN_FILE`) before enabling Heroku. Credentials are loaded solely from operator-managed regular files (not from browser or HTTP request bodies), validated at startup as readable regular files within 4 KiB. With Docker Compose, layer `deploy/compose/heroku.yaml` alongside `compose.encryption-secret.yaml`. The connector refuses to start in public demo mode.

| Setting | Required | Value |
| --- | --- | --- |
| `OPEN_COMPLIANCE_HEROKU_WORKSPACE` | Yes | Private workspace ID that owns the Heroku connection (never `demo`). |
| `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` | Yes | Path to the server encryption secret file (>= 32 bytes) used to seal the Heroku OAuth token at rest under `Purpose::HerokuToken`. |
| `OPEN_COMPLIANCE_HEROKU_TOKEN_FILE` | Yes | Regular server-side file (<= 4 KiB, no trailing symlink) holding the read-only Heroku OAuth Bearer token. Validated at startup and read when **Connect** seals the token in PostgreSQL. |

## Connect, run, schedule, and disconnect

1. **Connect** (`POST /api/connectors/heroku/connect`): supply any optional `plan` and rule `parameters` (`productionApps`, `leaverGraceDays`, `minTeamAdmins`, `maxTeamAdmins`, `allowedEmailDomains`, etc.) — never a raw token in the request body. Open Compliance reads the token from `OPEN_COMPLIANCE_HEROKU_TOKEN_FILE`, verifies both `identity` (`GET /account`) and `read` (`GET /apps` with `Range: id ..; max=1;`) scopes, infers the Heroku plan (`personal`, `teams`, or `enterprise`), seals the token at rest, and records connection health as **Configured**.
2. **Verify** (`POST /api/connectors/heroku/verify`): re-validates the sealed token against both `GET /account` (`identity`) and `GET /apps` with `Range: id ..; max=1;` (`read`) — matching `check-deployment --live` / **Setup check** readiness probing — and refreshes connection health without altering stored check outcomes.
3. **Run tests** (`POST /api/connectors/heroku/runs`): reads the latest workspace HR roster (for `heroku-leavers-removed`), collects read-only Platform API v3 evidence across all 28 checks, stores an offline-replayable receipt, and records every check through the shared connector contract.
4. **Schedule** (`POST /api/connectors/heroku/schedule`): configures an hourly cadence between 1 and 168 hours and optionally updates rule parameters.
5. **Disconnect** (`POST /api/connectors/heroku/disconnect` or `POST /api/connectors/inventory/heroku/disconnect`): deletes the sealed token from `heroku_connections`, disables the schedule, marks the connector disconnected in the connector inventory so no further runs execute, records `NotConfigured` health, and retains earlier check records and receipts for audit history.

## Plan limits and manual evidence

Absent paid plans always record **Insufficient evidence** (`out_of_licence`) and never **Failed**:

- **Personal accounts (no Heroku Teams):** team member MFA/SSO, admin bounds, default team roles, SAML SSO, app locking, pending invitations, and Team Add-on Controls stay **Insufficient evidence**.
- **Common Runtime (no Private Spaces / Shield Spaces):** inbound rulesets, Private Space app isolation, Internal Routing (Cedar-only), Private/Shield data add-on isolation, and Cedar TLS cipher features stay **Insufficient evidence**.
- **Non-Enterprise workspaces:** Enterprise Audit Trail activity/retention and `required_email_domains` stay **Insufficient evidence**. If a non-Enterprise Team omits `two_factor_authentication` on team members, MFA rules also stay **Insufficient evidence**.
- **Entry datastore tiers & Postgres follower exemptions:** Postgres High Availability (`heroku-postgres-high-availability-tier`) verifies HA-eligible Classic plan tiers (Premium, Private, or Shield) on non-exempt production databases and stays **Insufficient evidence** when no HA-eligible Classic Postgres tier exists (or when all production Postgres add-ons are exempted). Because Platform API v3 `/addons` cannot distinguish read followers (which lack standby failover until unfollowed) or verify live `HA Status` (run `heroku pg:info`), operators may list known follower add-ons in `exemptAddons`; note that `exemptAddons` is shared with `heroku-private-space-data-addons-isolated`, so listing a follower exempts it from both HA tier and Private Space data add-on isolation checks (only exempt followers already confirmed isolated in Private/Shield Spaces). Key-Value Store persistence & HA (`heroku-kvs-persistence-and-ha-tier`) stays **Insufficient evidence** when only `mini` plans exist.
- **Outside documented Platform API v3:** PGBackups schedules/restore drills, Postgres major versions, live Postgres `HA Status` (`heroku pg:info`) and live Postgres Advanced HA toggles, BYOK AWS KMS keys, Shield space-level log drains (`heroku drains:get --space`), org-wide user OAuth tokens/SSH keys, and downstream SIEM log retention remain manual evidence.
