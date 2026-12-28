# Doppler setup

Doppler keeps a team's environment secrets, so who can sign in to it matters. This connector reads two things with read-only credentials: whether every workplace member signs in with MFA or single sign-on, and whether service account API tokens expire and are still in use. It never reads a secret value. Open Compliance sends only GET requests to `https://api.doppler.com` and follows no redirects.

## Connect Doppler step by step

1. Sign in to Doppler as a workplace **Owner**. Only Owners can manage the [Audit token](https://docs.doppler.com/reference/audit-api_reference), and the Audit API needs the Team plan or higher.
2. Open **Tokens** and choose the **Audit** tab. Copy the Audit token shown; if none is shown, choose **Roll** to make one. It starts with `dp.audit.`. The Audit API is read-only, the token belongs to one workplace and it cannot read secrets.
3. Copy the workplace ID from your browser's address bar: the part after `dashboard.doppler.com/workplace/`.
4. Optional, for the service account token test (Team or Enterprise plan): under **Team** > **Service Accounts**, [create a service account](https://docs.doppler.com/docs/service-accounts) for Open Compliance. Give it an inline workplace role with only **View Service Accounts** and **View Service Account API Tokens**, and no project access, so it cannot read secrets. Then add an API token under **Service Account API Tokens**; it starts with `dp.sa.`.
5. Open **Connectors** > **Doppler** > **Connect Doppler** as an administrator. Enter the workplace ID, the Audit token and, if you made one, the service account token, then choose **Save and connect**. Alternatively, configure the server settings below.
6. Choose **Run now** and open **Doppler member MFA** and **Doppler service account tokens**. Check each result and its coverage separately from connection health. Connected in the app, the server then reads Doppler every 24 hours: change or turn that off on the connector's page. Connected with server settings, nothing runs on a schedule until an operator turns it on there.

On a [shared installation](../self-hosting.md#deployment-mode) the steps are the same. Each workspace connects its own Doppler workplace with its own tokens, and no other workspace can see or use them. To connect another workplace, remove the settings and connect again.

On a [shared installation](../self-hosting.md#deployment-mode) the steps are the same. Each workspace connects its own Doppler workplace with its own tokens, and no other workspace can see or use them. To connect another workplace, remove the settings and connect again.

## Doppler settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_DOPPLER_WORKSPACE` | Private workspace ID, excluding `demo` |
| `OPEN_COMPLIANCE_DOPPLER_WORKPLACE_ID` | Expected Doppler workplace ID, checked before each collection |
| `OPEN_COMPLIANCE_DOPPLER_AUDIT_TOKEN_FILE` | Path to a regular file containing the Audit token, at most 64 KiB |
| `OPEN_COMPLIANCE_DOPPLER_SERVICE_ACCOUNT_TOKEN_FILE` | Optional. Path to a regular file containing the service account token |

With Docker Compose, include `deploy/compose/doppler.yaml` to mount the Audit token at `/run/secrets/doppler_audit_token`, and `deploy/compose/doppler-service-account.yaml` as well if you use the service account token. The server reads both files on each run.

## What the checks read

**Doppler member MFA** (`doppler.member-mfa@1`) reads the [workplace](https://docs.doppler.com/reference/workplace-get) and pages through [workplace users](https://docs.doppler.com/reference/users-list). A member passes with Doppler MFA turned on, or when they sign in through SAML single sign-on or Google or GitHub, because Doppler leaves the second factor to that provider. A member who signs in with a password and no MFA fails the check. A member whose sign-in state Doppler does not report, an empty member list or an interrupted read cannot produce a pass. Receipts keep member IDs, email addresses, names, roles and sign-in state for offline replay.

**Doppler service account tokens** (`doppler.service-account-tokens@1`) needs the optional service account token. It lists [service accounts](https://docs.doppler.com/reference/service_accounts-list) and their [API tokens](https://docs.doppler.com/reference/service_account_tokens-list). Expired tokens are left out. A live token without an expiry date fails, and so does a token not used within the idle period (default 45 days, the limit [CIS Critical Security Controls v8](https://www.cisecurity.org/controls/v8) Safeguard 5.3 sets for dormant accounts); a token never used counts from its creation. Without the service account token the check reports missing evidence, never a pass. With no live tokens it does not apply.

The Audit token cannot list [service tokens](https://docs.doppler.com/docs/service-tokens) of individual configs or project members: Doppler only lists those to a token that may also change them. Review them in Doppler.

An [access review](../access-reviews.md#choose-the-account-source) can start from the workplace members of the latest run that read them all, with their role and MFA state, also without the service account token. A member who signs in with SAML, Google or GitHub without Doppler MFA shows an unknown second factor. Service accounts are not part of the list.
