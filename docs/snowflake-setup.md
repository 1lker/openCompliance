# Snowflake setup

Open Compliance connects to Snowflake through the [Snowflake SQL API v2](https://docs.snowflake.com/en/developer-guide/sql-api/intro) using short-lived RSA key-pair JWT authentication (`X-Snowflake-Authorization-Token-Type: KEYPAIR_JWT`). Each collection run verifies database role membership via `IS_DATABASE_ROLE_IN_SESSION(...)` and queries **only** metadata views in [`SNOWFLAKE.ACCOUNT_USAGE`](https://docs.snowflake.com/en/sql-reference/account-usage) (`USERS`, `GRANTS_TO_USERS`, and `LOGIN_HISTORY`) — **no customer table data is ever read**.

Each run evaluates two automated checks and stores an offline-replayable receipt:

- **Every active Snowflake user has MFA or single sign-on** (`snowflake.users-mfa-or-sso@1`) — verifies that every active non-service user has active MFA (`HAS_MFA` or `EXT_AUTHN_DUO`, with no active `BYPASS_MFA_UNTIL`) or passwordless federated SSO (`!HAS_PASSWORD` plus SSO login history), and records per-user MFA, disabled state, last login, granted roles, admin role holders (`ACCOUNTADMIN`, `SECURITYADMIN`, `USERADMIN`, `SYSADMIN`, `ORGADMIN`), and matched HR roster entries.
- **Snowflake accounts of people who left are disabled** (`snowflake.leavers-disabled@1`) — joins `SNOWFLAKE.ACCOUNT_USAGE.USERS` against the workspace's recorded HR people roster to verify leavers hold no enabled Snowflake account past `leaver_grace_days`.

## Requirements and Snowflake editions

- **Standard Edition and up:** `SNOWFLAKE.ACCOUNT_USAGE` views (`USERS`, `GRANTS_TO_USERS`, `LOGIN_HISTORY`) are available on Standard Edition and above.
- **Enterprise Edition:** Required by Snowflake for `ACCESS_HISTORY` and 90-day Time Travel (if added in future checks).
- **Business Critical Edition:** Required by Snowflake for customer-managed keys (Tri-Secret Secure) and AWS/Azure/GCP PrivateLink.
- **Shared sign-in:** Configure [shared OIDC sign-in with MFA](sign-in-and-access.md#shared-sign-in-with-oidc) first. Because Snowflake reads a server-side private key PEM file, the connector refuses to start without shared OIDC sign-in or in public demo mode.

## Create the narrowest read-only Snowflake role and service user

Run the following SQL as a Snowflake administrator (`ACCOUNTADMIN` / `SECURITYADMIN`):

```sql
CREATE ROLE IF NOT EXISTS OPEN_COMPLIANCE_READER;

GRANT DATABASE ROLE SNOWFLAKE.SECURITY_VIEWER TO ROLE OPEN_COMPLIANCE_READER;
GRANT DATABASE ROLE SNOWFLAKE.GOVERNANCE_VIEWER TO ROLE OPEN_COMPLIANCE_READER;
GRANT DATABASE ROLE SNOWFLAKE.OBJECT_VIEWER TO ROLE OPEN_COMPLIANCE_READER;
GRANT USAGE ON WAREHOUSE COMPLIANCE_WH TO ROLE OPEN_COMPLIANCE_READER;

CREATE USER IF NOT EXISTS OPEN_COMPLIANCE_SVC
  TYPE = SERVICE
  DEFAULT_ROLE = OPEN_COMPLIANCE_READER
  DEFAULT_WAREHOUSE = COMPLIANCE_WH
  RSA_PUBLIC_KEY = '<YOUR_PUBLIC_KEY_PEM_BODY>';

GRANT ROLE OPEN_COMPLIANCE_READER TO USER OPEN_COMPLIANCE_SVC;
```

### Required roles and privileges and why each is needed

| Snowflake role / privilege | Why Open Compliance needs it |
| --- | --- |
| `SNOWFLAKE.SECURITY_VIEWER` | Reads `SNOWFLAKE.ACCOUNT_USAGE.USERS`, `GRANTS_TO_USERS`, and `LOGIN_HISTORY` to collect per-user MFA, disabled/deleted state, last login, granted roles, and admin role holders. |
| `SNOWFLAKE.GOVERNANCE_VIEWER` | Verifies read-only governance metadata view visibility without granting `SELECT` on any customer database or table. |
| `SNOWFLAKE.OBJECT_VIEWER` | Verifies read-only account object metadata view visibility without granting `SELECT` on any customer database or table. |
| `USAGE ON WAREHOUSE <warehouse>` | Executes the fixed read-only `ACCOUNT_USAGE` SQL statements via `/api/v2/statements`. Never grant warehouse `MODIFY` or `OPERATE`, `ACCOUNTADMIN`, or table `SELECT`. |

If any required database role is missing, a statement fails or a view is unreadable, or your Snowflake plan lacks a required view, Open Compliance marks the check **insufficient evidence** (never passing or failing on partial visibility).

## Server settings and secret handling

| Setting | Required | Value |
| --- | --- | --- |
| `OPEN_COMPLIANCE_SNOWFLAKE_WORKSPACE` | Yes (when enabled) | Private workspace ID owning the connector (never `demo`) |
| `OPEN_COMPLIANCE_SNOWFLAKE_ACCOUNT` | Yes (when enabled) | Snowflake account identifier (for example `ORG-ACCOUNT` or `xy12345.us-east-1`) |
| `OPEN_COMPLIANCE_SNOWFLAKE_USER` | Yes (when enabled) | Read-only Snowflake service user (for example `OPEN_COMPLIANCE_SVC`) |
| `OPEN_COMPLIANCE_SNOWFLAKE_ROLE` | Optional | Custom read-only role (defaults to `OPEN_COMPLIANCE_READER`) |
| `OPEN_COMPLIANCE_SNOWFLAKE_WAREHOUSE` | Yes (when enabled) | Warehouse for executing `ACCOUNT_USAGE` SQL queries |
| `OPEN_COMPLIANCE_SNOWFLAKE_PRIVATE_KEY_FILE` | Yes (when enabled) | Path to a regular PEM file (`<= 64 KiB`, PKCS#8 or PKCS#1 RSA private key). Read fresh per run, wiped from memory after signing `KEYPAIR_JWT`, and never written to logs, check records, receipts, or HTTP responses. |

With Docker Compose, `compose.yaml` forwards all six settings and `deploy/compose/snowflake.yaml` mounts the PEM file read-only at `/run/secrets/snowflake_private_key`.
