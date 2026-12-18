# Sign-in, members and access

## Members and evidence access

The first administrator comes from the setup link (see [Run locally](self-hosting.md#run-locally)). In preview mode, an administrator adds people under **Settings > Members** and sends each the invitation link the app shows once. The link carries a single-use sign-in code after `#`, so the code never reaches server logs; it lasts seven days until the person first signs in, and a new link for someone who has signed in before lasts 15 minutes. On the deployment host, an operator can also issue a 15-minute, single-use sign-in code. A session ends after 24 hours without use and at the latest 7 days after sign-in; see [How long a session lasts](#how-long-a-session-lasts). Switching authentication modes invalidates earlier preview sessions and unused codes. Send links and codes through a private channel. When server email is configured (the `OPEN_COMPLIANCE_SMTP_*` settings), the link dialog also offers to email the link to the person's contact email; the server sends it at once and keeps neither the link nor a delivery record.

```sh
docker compose exec -T app open-compliance-api issue-access default owner operator
docker compose exec -T app open-compliance-api issue-access default external-reviewer reviewer CHECK_ID
docker compose exec -T app open-compliance-api revoke-access default external-reviewer
```

The server audits reads and exports and checks workspace and reviewer permissions on each request. Open evidence views recheck the session every 15 seconds and when the tab returns to focus. An operator can see their workspace's checks. A reviewer can see and export only specifically shared checks. Use the `tester` role for an external tester who can work with assigned findings through the API. Earlier evidence is migrated to the protected `default` workspace when the schema upgrades.

Omit `CHECK_ID` when provisioning a reviewer for an audit engagement. Assign the reviewer and select the evidence through the audit engagements API.

An engagement has an audit team of one or more reviewers, one of them the lead. The team sees the engagement only after the operator releases it, and only from its first to its last access date (UTC, both included). Access to an engagement ends after its last access date, when it is completed or revoked, or when the operator removes the reviewer; a reviewer with no engagement left is told why at sign-in. Completion also locks the team until the operator reopens the engagement. Extending the access window and reopening each record a reason, which Activity shows.

Set `OPEN_COMPLIANCE_AUDIT_ACCESS_MAX_DAYS` to the longest access window the server accepts, as a whole number of days greater than zero, counting the first and the last day. When it is unset, the operator chooses any last access date. A longer window or extension is refused with `422 access_window_too_long`. An invalid value stops the server at startup.

Reissuing a code replaces unused codes for that membership. Revocation removes its sessions, codes, reviewer grants, active finding assignments, and engagement access. Dated reports and their recorded authors remain in history.

Compose defaults to an HTTP loopback origin. Set `OPEN_COMPLIANCE_ORIGIN` to the exact browser-facing origin when using a different local hostname, the Vite dev server, or an HTTPS reverse proxy. Operator-issued codes are available in preview mode. An unset authentication mode selects preview only for an HTTP loopback origin and a database that has never used OIDC. Set `OPEN_COMPLIANCE_AUTH_MODE=preview` to opt in to codes on an HTTPS private preview. HTTPS origins use a Secure session cookie. Keep bundled PostgreSQL credentials confined to the internal Compose `backend` network and supply a unique `OPEN_COMPLIANCE_POSTGRES_PASSWORD` (or use `deploy/compose/external-postgres.yaml`). Only `deploy/compose/approval-example.yaml` embeds a local synthetic password.

Run `scripts/test-evidence-access.sh` to verify both roles in Chromium and WebKit against a fresh, isolated Docker database with synthetic records.

## How long a session lasts

A session ends after a time without use, and at the latest a fixed time after sign-in, however it was started (a sign-in link, the identity provider, SAML or an embedded sign-in). Out of the box that is 24 hours without use and 7 days in all. A workspace administrator changes both under **Settings > Workspace**: **Sign out after no use for** (1 hour to 7 days) and **Sign in again at least every** (1 day to 30 days). Through the API (`PUT /api/workspace/session-settings`) the time without use can be anything from 15 minutes and the longest session anything from 1 hour, both up to 30 days. A shorter limit applies to open sessions at once; a longer one applies to an open session from its next use. Activity records the change.

Only a press, a key or a scroll counts as use. Opening the app, or a tab left open, does not keep a session alive. Five minutes before a session ends the app says when; before the idle limit, **Stay signed in** or any use of the page keeps it.

## Shared sign-in with OIDC

This section sets one OpenID Connect provider for the whole deployment. To let one workspace trust its own identity provider instead, see [SAML single sign-on](saml.md). To create, update and deactivate members from the identity provider, see [SCIM 2.0 provisioning](api.md#scim-20-provisioning).

Use a confidential OpenID Connect client with S256 PKCE. Keycloak is the self-hosted reference. Register the exact browser-facing callback `<OPEN_COMPLIANCE_ORIGIN>/api/oidc/callback` and configure an authentication flow that verifies MFA and emits the required ACR value.

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_AUTH_MODE` | Set to `oidc` explicitly when using shared sign-in |
| `OPEN_COMPLIANCE_ORIGIN` | The app's HTTPS origin on a shared deployment |
| `OPEN_COMPLIANCE_OIDC_ISSUER` | The exact OIDC issuer advertised by the provider |
| `OPEN_COMPLIANCE_OIDC_CLIENT_ID` | The provider's confidential client ID |
| `OPEN_COMPLIANCE_OIDC_CLIENT_SECRET` or `OPEN_COMPLIANCE_OIDC_CLIENT_SECRET_FILE` | The server-only client secret or a mounted file containing it |
| `OPEN_COMPLIANCE_OIDC_REQUIRED_ACR` | The exact ACR value emitted by the approved MFA flow |
| `OPEN_COMPLIANCE_OIDC_ALLOW_LOOPBACK_HTTP` | Set to `true` for an isolated local fixture with an HTTP loopback issuer and app |

Start or recreate the app after setting these values. Startup requires all provider settings in OIDC mode. Restart after changing provider metadata or signing keys. Changing the issuer, client ID, or required ACR retires existing app sessions. Returning to an earlier configuration still requires users to sign in again. A Docker deployment needs an issuer URL reachable from both the browser and the app container. Keep the demonstration stack separate from the identity provider configuration. [OIDC and Keycloak decision](decisions/0002-authentication.md)

The usual way in is an invitation. An administrator adds the person in **Members** and sends the invitation link; their first sign-in through the provider links that account to the member and ends the invitation. When someone signs in without the link, their account is linked only if the provider marks its email as verified and that email is the contact email of exactly one invited member, so check the contact email before you invite, above all with a provider shared by many organizations. An account that is already linked never moves to another member.

An operator can also grant access to the exact immutable subject from the configured issuer. Use the provider's administrator view to identify the subject. For a default Keycloak realm this is the user's ID.

```sh
docker compose exec -T app open-compliance-api link-oidc-identity default owner PROVIDER_SUBJECT operator
docker compose exec -T app open-compliance-api link-oidc-identity default reviewer PROVIDER_SUBJECT reviewer CHECK_ID
docker compose exec -T app open-compliance-api link-oidc-identity default external-tester TESTER_SUBJECT tester
```

OIDC mode accepts only sessions established through the configured issuer and assurance policy. Sign out ends the Open Compliance session. The identity provider controls reauthentication at its own end. Workspace membership and evidence grants remain in Open Compliance. The existing `revoke-access` command removes workspace access and its linked identity, grants, and sessions. [Keycloak OIDC endpoints](https://www.keycloak.org/securing-apps/oidc-layers) · [Keycloak authentication flows](https://www.keycloak.org/docs/latest/server_admin/)

For a disposable local Keycloak and PostgreSQL regression, build both app bundles and run the opt-in browser test:

```sh
cargo build --locked --workspace
pnpm --dir apps/web build
python3 scripts/test-oidc.py
```
