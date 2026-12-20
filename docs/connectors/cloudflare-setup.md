# Cloudflare setup

The Cloudflare connector reads one Cloudflare account through a custom read-only **Account API Token** (`cfat_...`) and records ten security checks: **Cloudflare account enforces two-factor authentication**, **Cloudflare administrators have two-factor authentication enabled**, **Every active Cloudflare member has two-factor authentication enabled**, **Cloudflare Super Administrator count within allowed range**, **Departed personnel are removed from the Cloudflare account**, **Cloudflare account Audit Logs v2 are active and readable**, **Active Cloudflare zones enforce Full (strict) SSL/TLS mode**, **Active Cloudflare zones enable Always Use HTTPS**, **Active Cloudflare zones enforce Minimum TLS 1.2 or 1.3**, and **Cloudflare WAF Managed Rulesets are deployed and enforcing**. It issues only HTTP `GET` requests to `https://api.cloudflare.com`, disables redirects so the `Authorization` header never crosses origins, and keeps the token in memory for the duration of a run. Like the other server-side connectors, it refuses to start in public demo mode or for the `demo` workspace.

## Connect Cloudflare step by step

The **Connect Cloudflare** form asks for **Account ID** and **Account API token**.

1. **Account ID:** in the Cloudflare dashboard, press `Ctrl+K` (or `Cmd+K`) and choose **Copy account ID**. It is also the 32 characters after `dash.cloudflare.com/` in the address.
2. As a **Super Administrator** or a member with **API Token Provisioning**, open **Manage account > Settings > Account settings > Access management > Account API tokens**. Choose **Create token**, then **Start from scratch** under **Permission policies**. You can grant only permissions you have.
3. Add two policies: one for **Entire Account** with **Account Settings: Read** (add **Account WAF: Read** only for the Enterprise account-level WAF fallback), and one for **All Domains** with **Zone: Read**, **Zone Settings: Read** and **Zone WAF Rules: Read**, which the review page lists as **Zone WAF Read**. Set an expiry. Choose **Review token** > **Create token**.
4. Copy the token now. It appears only once (it starts with `cfat_`). Copy the token itself, not the `curl` command that the same page shows for testing it.
5. In Open Compliance, open **Connectors** > **Cloudflare**, choose **Connect Cloudflare**, fill both values and choose **Save and connect**.

On a [shared installation](../self-hosting.md#deployment-mode) the steps are the same. Each workspace connects its own account with its own token, and no other workspace can see or use them. To connect another account, remove the settings and connect again.

Connected looks like this: the **Cloudflare** row on **Connectors** reads **Connected** and the checks show results.

## Create a custom Account API Token

Use an **Account API Token** (owned by the Cloudflare account, `cfat_...` prefix) rather than a personal User API Token or the legacy Global API Key. Account API Tokens survive employee offboarding, enforce strict least-privilege read permissions, and are available on every Cloudflare plan.

1. Sign in to the Cloudflare dashboard as a member holding **Super Administrator - All Privileges** or the **API Token Provisioning** role, and select the target account.
2. Copy the 32-character hexadecimal **Account ID** via dashboard Quick Search (`CMD/CTRL + K` -> **Copy account ID**), a domain's **Overview > API** section, or **Workers & Pages > Overview** (or from the dashboard URL `https://dash.cloudflare.com/<account_id>`).
3. Open **Manage account > Settings > Account settings > Access management > Account API tokens**, choose **Create token**, and under **Permission policies** choose **Start from scratch**.
4. Give the token a descriptive name such as `open-compliance-read-only` and configure two read-only permission policies covering only the permissions in the table below (add **Account WAF > Read** if you deploy WAF managed rulesets at the account level for Enterprise-plan zones instead of per zone):
   - Policy 1 — scope **`Entire Account`**: **Account Settings > Read** *(and optional, Enterprise account-level WAF only: **Account WAF > Read**)*
   - Choose **Add policy** -> Policy 2 — scope **`All Domains`**: **Zone > Read**, **Zone Settings > Read**, and **Zone WAF Rules > Read** (listed as **Zone WAF Read** once chosen)
5. *(Recommended)* Restrict **Client IP Address Filtering** to the egress CIDR of your Open Compliance server and choose a finite **Token expiration** (**7 days**, **30 days**, **90 days**, **1 year**, or **Custom**; avoid **No expiration**) aligned with your credential rotation schedule.
6. Choose **Review token > Create token**. Verify the token before saving if desired (`GET https://api.cloudflare.com/client/v4/accounts/<account_id>/tokens/verify`).
7. Save only the token value in a server-side file outside the checkout, owned by the app user with mode `0400` (for example `/secure/open-compliance/cloudflare-token`). Replacing the file on disk rotates the token on the next run without restarting the server.

[Account API tokens](https://developers.cloudflare.com/fundamentals/api/get-started/account-owned-tokens/) · [Find zone and account IDs](https://developers.cloudflare.com/fundamentals/account/find-account-and-zone-ids/) · [API token permissions](https://developers.cloudflare.com/fundamentals/api/reference/permissions/)

## Cloudflare settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_CLOUDFLARE_WORKSPACE` | The workspace that owns the connector (cannot be `demo`) |
| `OPEN_COMPLIANCE_CLOUDFLARE_ACCOUNT_ID` | The Cloudflare Account ID (32-character hex ID, or ASCII letters, digits, `-` and `_`, up to 64 characters) |
| `OPEN_COMPLIANCE_CLOUDFLARE_TOKEN_FILE` | Path to a server-side file holding the custom Account API Token (`cfat_...`). Read in memory per run and never stored, logged or returned. With Docker Compose and `deploy/compose/cloudflare.yaml`, set this in `.env` to the host file path; the overlay mounts it read-only inside the container at `/run/secrets/cloudflare_token` |

Configure operator parameters for the seven parameterized tests on each test's **Settings** page under **Tests**:

- **Excluded member emails** (`excluded_member_emails`) on `cloudflare-all-members-2fa`
- **Super Administrators allowed** (`super_admin_count_range`) on `cloudflare-super-admin-count`
- **Leaver grace days** (`leaver_grace_days`) on `cloudflare-leavers-removed`
- **Require audit events within days** (`require_events_in_days`) on `cloudflare-audit-logs-active`
- **Exempt zones** (`exempt_zones`) on `cloudflare-ssl-mode-full-strict`, `cloudflare-always-use-https`, and `cloudflare-min-tls-version`

None of these parameters carries an invented default: whenever a verdict depends on an unset parameter, the check evaluates to `insufficient_evidence` until an operator sets the parameter (or confirms an empty list where applicable). To evaluate `cloudflare-leavers-removed`, connect at least one HR connector (such as Rippling) so the shared people roster (`hr_rosters`) is populated.

## Permissions

Every permission requested by the connector is strictly read-only. If the token lacks one of these permissions, Cloudflare returns HTTP `403` and only the checks that depend on that permission record `insufficient_evidence` (`missing_permission`) naming the exact permission; all other checks still run. A token Cloudflare cannot use (malformed, expired or revoked) is classified separately as an authentication failure (`token_refused`): HTTP `401`, or the HTTP `400` and `403` answers that name the token itself instead of a resource.

| Permission | Scope | Purpose | Tests using it |
| --- | --- | --- | --- |
| `Account Settings Read` | Account | Reads account settings (`enforce_twofactor`), account members, IAM User Groups and their memberships, and Account Audit Logs v2 | `cloudflare-account-2fa-enforced`, `cloudflare-admins-2fa`, `cloudflare-all-members-2fa`, `cloudflare-super-admin-count`, `cloudflare-leavers-removed`, `cloudflare-audit-logs-active` |
| `Zone Read` | Zone | Lists active zones in the account and reads each zone's plan and entitlements | `cloudflare-ssl-mode-full-strict`, `cloudflare-always-use-https`, `cloudflare-min-tls-version`, `cloudflare-waf-managed-rules-enabled` |
| `Zone Settings Read` | Zone | Reads individual zone TLS settings (`settings/ssl`, `settings/always_use_https`, `settings/min_tls_version`) | `cloudflare-ssl-mode-full-strict`, `cloudflare-always-use-https`, `cloudflare-min-tls-version` |
| `Zone WAF Read` | Zone | Reads the zone Ruleset Engine `http_request_firewall_managed` entrypoint to verify enforcing WAF managed rulesets | `cloudflare-waf-managed-rules-enabled` |
| `Account WAF Read` *(optional, Enterprise zones)* | Account | Reads the account-level `http_request_firewall_managed` entrypoint only when at least one Enterprise-plan zone lacks an enforcing zone-level paid WAF ruleset (omitting it when WAF is deployed per zone does not degrade health or run completeness) | `cloudflare-waf-managed-rules-enabled` *(Enterprise-zone fallback)* |

## Strictly read-only boundary and excluded endpoints

Open Compliance never requests write permissions and never calls deprecated Cloudflare APIs:

- **Logpush is excluded from API collection.** Reading Cloudflare Logpush jobs requires the `Logs Write` permission (`GET /accounts/{account_id}/logpush/jobs` has no read-only scope). Because the connector stays strictly read-only, Logpush SIEM forwarding and external log-retention controls are tracked as manual evidence. Account Audit Logs v2 retain 18 months of events via API on all plans with `Account Settings Read`.
- **Deprecated endpoints are never called.** The connector reads each zone TLS setting individually (`GET /client/v4/zones/{zone_id}/settings/{setting_id}`) rather than the deprecated bulk `GET /zones/{zone_id}/settings` endpoint, and inspects WAF managed rulesets exclusively through the Ruleset Engine (`GET /client/v4/zones/{zone_id}/rulesets/phases/http_request_firewall_managed/entrypoint`) rather than retired `/firewall/rules` or `/firewall/waf/packages` endpoints.

## Plan limits

Features unavailable on a zone's Cloudflare plan always evaluate to `insufficient_evidence` with coverage reason `out_of_licence`, never `failed`:

- **Free plan:** All nine account, audit log, and zone TLS checks (`cloudflare-account-2fa-enforced`, `cloudflare-admins-2fa`, `cloudflare-all-members-2fa`, `cloudflare-super-admin-count`, `cloudflare-leavers-removed`, `cloudflare-audit-logs-active`, `cloudflare-ssl-mode-full-strict`, `cloudflare-always-use-https`, `cloudflare-min-tls-version`) run in full on Free accounts. Note that Cloudflare defaults new zones to **Minimum TLS Version 1.0**, so `cloudflare-min-tls-version` often catches real misconfigurations immediately. Paid WAF managed rulesets (Cloudflare Managed Ruleset and Cloudflare OWASP Core Ruleset) are unavailable on Free zones (the built-in Cloudflare Free Managed Ruleset only covers emergency zero-day patches), so `cloudflare-waf-managed-rules-enabled` records `insufficient_evidence` (`out_of_licence`) for Free zones rather than failing.
- **Pro and Business plans:** Include paid zone-level WAF managed rulesets. `cloudflare-waf-managed-rules-enabled` passes when every active, unpaused zone deploys and enforces Cloudflare Managed Ruleset or Cloudflare OWASP Core Ruleset across full-zone traffic (omitted/empty expression, `true`, or matching the zone name; zone-level `execute` rules scoped to a subset of traffic fail) without disabling the ruleset, overriding its action to `log` or `skip`, or overriding the OWASP Core Ruleset scoring rule (`6179ae15870a4bb7b2d480d4843b323c`) in `action_parameters.overrides.rules[]` to `log`, `skip`, or `enabled: false`.
- **Enterprise plan:** Supports both zone-level and account-level WAF managed rulesets. Account-level WAF rulesets apply strictly to Enterprise-plan zones (including Enterprise zones inside `"standard"` accounts) and are checked only when an Enterprise-plan zone does not deploy an enforcing full-zone managed ruleset at the zone entrypoint (requires optional `Account WAF Read`; if omitted when fallback is needed, records `insufficient_evidence` naming `Account WAF Read`). The same OWASP Core Ruleset scoring-rule override check (`6179ae15870a4bb7b2d480d4843b323c`) applies to account-level rules, and account-level execute rules must use an expression that covers the zone; partial or unprovable scoping expressions evaluate to `insufficient_evidence` rather than passing.

## Two-factor authentication caveat (Email 2FA)

Cloudflare's `settings.enforce_twofactor` and `user.two_factor_authentication_enabled` flags apply to **dashboard logins only** (not API token authentication), do not expose factor strength (WebAuthn hardware key vs TOTP vs Email 2FA), and are satisfied by Cloudflare's **Email 2FA** fallback. Every recorded observation for `cloudflare-account-2fa-enforced`, `cloudflare-admins-2fa`, and `cloudflare-all-members-2fa` states this caveat explicitly. For phishing-resistant MFA assurance, enforce SSO with a phishing-resistant identity provider (such as Okta or Microsoft Entra ID) alongside Cloudflare dashboard 2FA.

## Rate limits

Cloudflare enforces a global API limit of **1,200 requests per 5 minutes** per user/token and **200 requests per second** per client IP across `/client/v4/*` endpoints. On HTTP `429`, the connector honors `Retry-After` (or the `t=` wait in Cloudflare's `Ratelimit` header) when it fits within the run's 180-second lease budget, and otherwise stops cleanly and records `insufficient_evidence` (`rate_limit`). Truncated pagination records `insufficient_evidence` (`pagination_gap`) so partial data never produces a passing verdict.

## Check it works

1. Start Open Compliance with the settings above and sign in as a workspace operator.
2. Open **Cloudflare** (`GET /api/connectors/cloudflare`). Before the first run it shows the configured Account ID and the four read-only permissions with `granted: null`.
3. Choose **Run now** (`POST /api/connectors/cloudflare/runs`). All ten checks are recorded under **Tests** and **Evidence**, each with an offline-verifiable portable check record.
4. Choose **Enable schedule** (`POST /api/connectors/cloudflare/schedule` with an interval of 1 to 168 hours) to keep running on a UTC schedule. Disconnecting Cloudflare on **Connectors** stops manual runs, schedule enablement, and scheduled runs until reconnected.
