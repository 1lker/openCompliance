# 1Password setup

The 1Password connector lists active and suspended 1Password users and 120-day MFA and sign-in audit event metadata through a read-only OAuth 2.0 API client, joins them against the workspace's latest recorded HR people roster, and runs two checks: **1Password workforce enrolment and leaver suspension** (`onepassword-enrolment-and-leavers@2`) and **1Password active accounts have no unremediated MFA disable events** (`onepassword-mfa-not-disabled@1`). It requires **1Password Business** or **1Password Enterprise Password Manager** (not 1Password Teams), calls only read endpoints (`POST /v1/oauth/token`, `GET /v1/accounts/{account}/users`, and `GET /v3/accounts/{account}/audit-events`), and writes nothing to 1Password. **No vault item contents, concealed fields, or secrets are ever requested, read, or stored.** The connector is unavailable in public demo mode.

## Connect 1Password step by step

The **Connect 1Password** form asks for **API address**, **Account ID**, **Client ID** and **Client secret**. You need permission to manage integrations in 1Password Business or Enterprise, for example as an owner, administrator or Security group member.

1. **API address:** by your 1Password region: `https://api.1password.com` (US), `https://api.1password.ca`, `https://api.1password.eu` or `https://api.ent.1password.com`.
2. **Account ID:** in the 1Password admin console, the 26 uppercase letters and digits shown for your account.
3. Open **Integrations**. If you already have integrations, select **Directory**. Choose **OAuth Application** > **Client credentials** > **Next**. Name the application and select only **View users** and **View audit events** (the scopes `users.view` and `audit-events.view` in [Create the OAuth 2.0 API client](#create-the-oauth-20-api-client)).
4. Choose **Next**. Copy the **Client ID** and **Client secret**. The secret is shown once.
5. In Open Compliance, open **Connectors** > **1Password**, choose **Connect 1Password**, fill the values and choose **Save and connect**.

Accounts that use automated provisioning cannot list users through this API; those checks then read insufficient evidence. Connected looks like this: the **1Password** row on **Connectors** reads **Connected** and the checks show results.

On a [shared installation](../self-hosting.md#deployment-mode) the steps are the same. Each workspace connects its own 1Password account with its own API client, and no other workspace can see or use them.

## Create the OAuth 2.0 API client

1. Under **Integrations**, select **Directory** if you already have integrations. Choose **OAuth Application** > **Client credentials** > **Next** and name the application Open Compliance. After selecting the scopes below, choose **Next** and note your 26-character uppercase alphanumeric **Account ID** (for example `WX52YXL2MVEPBK43P3R4XMWKXI`), **Client ID**, and **Client Secret**.
2. Grant only the following two read-only scopes:

   | Scope | UI label | What it lets the connector read |
   | --- | --- | --- |
   | `users.view` | View users | Lists active and suspended 1Password users (`GET /v1/accounts/{account}/users`) to match active workforce enrolment, leaver suspension, unmatched accounts, and active-account MFA status. |
   | `audit-events.view` | View audit events | Reads 1Password audit events (`GET /v3/accounts/{account}/audit-events`, 120-day lookback) to judge unremediated MFA-disable events and record sign-in metadata; no vault item contents or secrets are read or stored. |

   Never grant any user-management, group-management, or vault-item write or read scope.

Each run exchanges the client ID and client secret at `POST {base_url}/v1/oauth/token` using HTTP Basic authentication only (`grant_type=client_credentials`) for a short-lived bearer token (15-minute lifetime, `900` seconds). Tokens stay in memory for that run only. Neither the client secret nor any bearer access token is stored in PostgreSQL, written to logs, returned in HTTP responses, or recorded in receipts or checks. A secret entered in the app's form is kept encrypted in the database instead, and the browser never gets it back.

## Connect the server

Store only the client secret in a file on the server readable by the app container's UID 10001 (mode `0400` or `0600`) and mount it read-only. The file is read fresh at the start of each run so rotating the secret by replacing the file needs no restart.

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_ONEPASSWORD_WORKSPACE` | The workspace that owns the connector (never `demo`). |
| `OPEN_COMPLIANCE_ONEPASSWORD_BASE_URL` | One of the four official 1Password regional HTTPS origins, with no path: `https://api.1password.com` (`1Password.com (US)`), `https://api.1password.ca` (`1Password.ca (CA)`), `https://api.1password.eu` (`1Password.eu (EU)`), or `https://api.ent.1password.com` (`ent.1password.com (Enterprise)`). |
| `OPEN_COMPLIANCE_ONEPASSWORD_ACCOUNT_ID` | Your 26-character uppercase alphanumeric 1Password Account ID (`A-Z0-9`). |
| `OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_ID` | The 1Password OAuth client ID (no whitespace or `:`). |
| `OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_SECRET_FILE` | The container path of the file holding the 1Password OAuth client secret. With Docker Compose and `deploy/compose/onepassword.yaml`, set this in `.env` to the host file path; the overlay mounts it read-only inside the container at `/run/secrets/onepassword_client_secret`. |

An operator starts a manual run with `POST /api/connectors/onepassword/runs` and saves a recurring schedule of 1 to 168 hours with `POST /api/connectors/onepassword/schedule`. Connected in the app, the server reads right after the save and then every 24 hours, and an operator can change that or turn it off. Connected with server settings, nothing runs on a schedule until an operator enables it. Disconnecting `onepassword` in the connector inventory (`POST /api/connectors/inventory/onepassword/disconnect`) stops manual and scheduled runs immediately while preserving all historical runs, checks, and receipts; `POST /api/connectors/inventory/onepassword/reconnect` allows runs again.

## HR people roster prerequisite, SCIM caveat, and test settings

This connector reads no HR system directly. For `onepassword-enrolment-and-leavers@2`, each run reads the latest HR people roster recorded for the same workspace by an HR connector such as Rippling (see [Rippling setup](rippling-setup.md#rippling-setup)); without a recorded roster, or when the latest roster is incomplete, `onepassword-enrolment-and-leavers@2` records insufficient evidence naming why while leaving 1Password connection health `verified`. `onepassword-mfa-not-disabled@1` does not require an HR people roster.

- **SCIM automated provisioning caveat:** 1Password does not support the Users API (`GET /v1/accounts/{account}/users`) on accounts that use SCIM automated provisioning. When 1Password returns a SCIM/precondition refusal (`failed_precondition`, `unimplemented`, or a provisioning error), Open Compliance records `insufficient_evidence` explaining the SCIM limitation rather than passing or failing.
- **Unmatched 1Password accounts:** Active 1Password accounts whose normalized email matches no HR roster entry fail `onepassword-enrolment-and-leavers@2` unless the operator approves their email or 1Password user ID in `approved_unmatched_accounts` (suspended unmatched accounts do not fail).
- **MFA-disable events and Unlock with SSO:** `onepassword-mfa-not-disabled@1` judges active 1Password accounts against 120-day `user.mfa.disable` and `account.mfa.disable` events when no later successful `user.mfa.create` event follows (without requiring an HR roster). Tenants that enforce Unlock with SSO set `sso_enforced` to `true`, reporting `not_applicable` so MFA is verified on the identity provider connector instead.

Configure the operator parameters on each test's **Settings** page under **Tests**:

| Rule | Setting | Parameter name | Meaning | Default |
| --- | --- | --- | --- | --- |
| `onepassword-enrolment-and-leavers@2` | Leaver grace days | `leaverGraceDays` (`leaver_grace_days`) | Whole number of days after a leaver's HR end date before an active 1Password account fails this check. | None (unset until an operator sets it) |
| `onepassword-enrolment-and-leavers@2` | Approved unmatched accounts | `approvedUnmatchedAccounts` (`approved_unmatched_accounts`) | 1Password account emails or user IDs approved to hold active access without matching a person on the HR people roster (set to confirmed none when zero unmatched accounts are approved). | None (unset until an operator sets it) |
| `onepassword-mfa-not-disabled@1` | Unlock with SSO enforced | `ssoEnforced` (`sso_enforced`) | Whether this 1Password account enforces Unlock with SSO (`true` reports `not_applicable`; `false` judges active accounts for unremediated MFA-disable events). | None (unset until an operator sets it) |

## Errors, health and replay

- Missing `users.view` or `audit-events.view` records insufficient evidence naming the missing scope and marks connection health degraded (`missing_permission`).
- Invalid, expired, or revoked client credentials (HTTP `401`, OAuth `unauthorized_client`, or an empty-body HTTP `403` from Events API v3) mark connection health revoked and never report a missing permission.
- HTTP `429` responses retry using `Retry-After` when present or exponential backoff within the run's retry budget; throttling beyond the budget, mid-pagination failures, repeated cursors, or empty `{}` user listings record insufficient evidence, never a pass.
- Each run keeps a full receipt (including the HR people roster snapshot read when the run started and 120-day MFA and sign-in event metadata) and records portable connector checks mapped to **Access removal for leavers and movers** (`leavers-and-movers`) and **Authentication standard** (`authentication-standard`). Both replay offline to the same outcome (see [Replay a connector check](google-workspace-setup.md#replay-a-connector-check)).
