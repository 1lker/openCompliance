# OpenAI setup

The connector uses GET requests to the OpenAI API Platform Admin API. It reads the organization's display name, organization users and roles, invitations, non-archived projects and active project API key metadata. It does not read prompts, responses or audit events.

1. As an API Platform organization owner, copy the organization ID from [General](https://platform.openai.com/settings/organization/general).
2. In the same organization, open [Admin keys](https://platform.openai.com/settings/organization/admin-keys) and choose **Create new admin key**. Set **Organization Administration** to **Read** and leave every other permission off, including **Audit Logs**. Copy the key securely. A project key or ChatGPT workspace key cannot authenticate these requests. See [OpenAI’s Admin API guide](https://help.openai.com/en/articles/9687866-admin-and-audit-logs-api-for-the-api-platform).
3. As a workspace administrator, open **Connectors** > **OpenAI** > **Connect OpenAI**, enter the organization ID and admin key, and save. For a server-managed connection, use the settings below instead.
4. In **Tests**, set **Leaver grace days**, **Maximum key age** in days and **Maximum owners** on the corresponding tests. Run the workspace HR connector to get a complete people roster, then run OpenAI. An unset limit cannot produce a pass.

On a [shared installation](../self-hosting.md#deployment-mode) the steps are the same. Each workspace connects its own organization with its own admin key, and no other workspace can see or use them.

The leaver check matches work email without regard to case against current users and pending invitations. Access is overdue on the first UTC day after the end date plus the grace period. Only current owners count toward the owner limit.

The [project key listing](https://developers.openai.com/api/reference/resources/admin/subresources/organization/subresources/projects/subresources/api_keys/methods/list) includes user and service account owners, creation time and last use. The connector asks for active keys even when the owner lost project access. OpenAI may omit keys whose owner or redacted value it no longer retains. The check covers returned keys only. An explicitly null owner fails, while missing or malformed metadata prevents a pass. OpenAI can take time to reflect revocations.

Verify audit logging manually under **Data controls** > **Data retention**. The [audit events endpoint](https://developers.openai.com/api/reference/resources/admin/subresources/organization/subresources/audit_logs/methods/list) does not report the current switch state.

## OpenAI settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_OPENAI_WORKSPACE` | ID of the private workspace that owns the connection |
| `OPEN_COMPLIANCE_OPENAI_ORGANIZATION` | API Platform organization ID starting with `org-` |
| `OPEN_COMPLIANCE_OPENAI_ADMIN_KEY_FILE` | Path to a regular file containing the admin key, up to 64 KiB |

For Docker Compose, add `deploy/compose/openai.yaml` to mount the host file read-only at `/run/secrets/openai_admin_key`. The server reads the file again on each run.
