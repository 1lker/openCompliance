# Anthropic setup

Connect one Claude Console organization. An [organization admin](https://platform.claude.com/docs/en/manage-claude/admin-api-keys) must create the key. Individual Console accounts cannot create it. **The Admin API key can change organization data.** Console offers no scope selector for this key. Open Compliance sends only GET requests to `https://api.anthropic.com` and does not follow redirects.

1. In Claude Console, open [Settings > Organization](https://platform.claude.com/settings/organization) and copy the organization ID. The connector checks this ID against `GET /v1/organizations/me` before collecting data.
2. Open [Admin keys](https://platform.claude.com/keys/admin-keys), choose **Create admin key**, enter a name, choose an expiration and select **Add**. Store the key securely when it appears. Claude Console displays it only once.
3. In **Connectors > Anthropic**, choose **Connect Anthropic**, enter the organization ID and Admin API key, and choose **Save and connect**. For a server-managed connection use the settings below instead.
4. In **Tests > Settings**, set the maximum age of an active API key, the grace period after someone leaves and the maximum age of the HR roster, all in days. Connect an HR source and collect a complete roster for this workspace. No threshold has a default.

On a [shared installation](../self-hosting.md#deployment-mode) the steps are the same. Each workspace connects its own organization with its own Admin API key, and no other workspace can see or use them.

The connector reads [users and roles](https://platform.claude.com/docs/en/api/organization/users/list), [invitations](https://platform.claude.com/docs/en/api/organization/invites/list), [workspaces](https://platform.claude.com/docs/en/api/organization/workspaces/list) and [API key metadata](https://platform.claude.com/docs/en/api/organization/api_keys/list). It reads no messages or key values.

- **Leaver access** matches work email against organization members and pending, unexpired invitations. Remove the membership or revoke the invitation if access remains after the grace period.
- **API key age and ownership** checks active keys against the age limit and flags keys with no bound user or service account. The creator may differ from the principal. Legacy workspace and admin keys can be unbound by design. Review those keys before replacing them.

An [access review](../access-reviews.md#choose-the-account-source) can start from the organization members of the latest run that read them all, with their role. Open invitations are left out, and the second factor shows as unknown because Anthropic does not report it.

## Anthropic settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_ANTHROPIC_WORKSPACE` | Private workspace ID, excluding `demo` |
| `OPEN_COMPLIANCE_ANTHROPIC_ORGANIZATION` | Claude Console organization ID |
| `OPEN_COMPLIANCE_ANTHROPIC_ADMIN_KEY_FILE` | Path to a regular file containing the Admin API key, at most 64 KiB |

For Docker Compose, `deploy/compose/anthropic.yaml` mounts the key at `/run/secrets/anthropic_admin_key`. The server reads the file on each run. Replace it before the key expires.
