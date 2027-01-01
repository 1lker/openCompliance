# Connector settings by workspace

The [catalogue](../apps/api/crates/connectors/src/connector_contract.rs) has 59 providers.
**57 are server-bound**. Each has an administrator form and one workspace selector.
Twenty-one of them, [1Password, Anthropic, Auth0, Clerk, Cloudflare, Confluence, DigitalOcean, Doppler, JumpCloud,
Kandji, KnowBe4, MongoDB Atlas, Netlify, Notion, OpenAI, Render, Sentry, Snowflake, Supabase, Tailscale and
Vercel](#design-note-for-connector-groups), can also be connected by each workspace of a shared installation with its
own account.
**Two are workspace-configured**. Email domain and People joins use workspace records
and need no provider credential. Prowler, task sync and the public Trust Center are
[separate bindings](#workspace-configured-providers-and-related-bindings).

In `multi` mode, [startup](../apps/api/src/deployment.rs) refuses even one nonblank
server-bound setting, including a credential file setting without a workspace selector.
[check-deployment](../apps/api/src/deployment_check.rs) exits with status 1 and reports
`deploymentValid: false` and the first setting name in `blockedSetting`. Environment
settings take precedence over saved settings. An unrecognized stored name is reported
as `connector_settings`. Neither command prints the value. Remove the setting and check
again. If installation-wide settings remain in the database, keep it in `single` mode
and use a fresh database for shared hosting.

This is a migration plan for [#1338](https://github.com/1lker/openCompliance/issues/1338). [Connector setup](connector-setup.md) remains the operator guide for single-workspace installations.

## How to read the inventory

- **Server-bound** covers both sources for every row below. [Environment settings](../apps/api/crates/core/src/config.rs) take precedence over [settings saved in the app](../apps/api/crates/connectors/src/saved_settings.rs). A switch can mask both. The form fills in the current workspace unless the environment supplies it. The [database](../apps/api/migrations/0576_connector_settings_by_workspace.sql) can hold one set of settings and switches for the installation and one for each workspace. Only 1Password, Anthropic, Auth0, Clerk, Cloudflare, Confluence, DigitalOcean, Doppler, JumpCloud, Kandji, KnowBe4, MongoDB Atlas, Netlify, Notion, OpenAI, Render, Sentry, Snowflake, Supabase, Tailscale and Vercel use a workspace's own set, in `multi` mode. For every other connector a second workspace still cannot connect its own account.
- The input column lists [form fields](../apps/api/crates/connectors/src/saved_settings/registry.rs) and additional server options. Replace the final `WORKSPACE` in the binding with each suffix. For example, GitHub's `APP_ID` is `OPEN_COMPLIANCE_GITHUB_APP_ID`. Fields ending in `_FILE` name files, including [Compose secret mounts](../deploy/compose/). For form submissions the server seals those fields in `connector_settings` with the server encryption secret, then writes private files under `OPEN_COMPLIANCE_CONNECTOR_RUNTIME_DIRECTORY` at startup or reload. Other form fields are text. **Extra** means outside the form.
- **Sealed in DB** identifies a second layer of storage in the provider's own database records. For example, [Slack](../apps/api/crates/slack/src/slack_connector.rs) binds a token to workspace and team, and [GitLab](../apps/api/crates/gitlab/src/gitlab.rs) binds one to workspace and base URL. Their initial settings and scheduler still serve one workspace.
- **Iterates?** asks whether the [scheduled worker](../apps/api/src/cli/schedulers.rs) can claim work across workspaces today. A workspace filter on a claim, a loop over repositories or a per-workspace schedule table alone does not do this. Each **No** needs both workspace-specific settings and a worker that loads the owning workspace's connection for each due job.

## Server-bound catalogue providers

| Connector | Server inputs and existing sealed connections | Workspace binding | Iterates? | Additional work in multi mode |
| --- | --- | --- | --- | --- |
| 1Password | `BASE_URL`, `ACCOUNT_ID`, `CLIENT_ID`, `CLIENT_SECRET_FILE` | `OPEN_COMPLIANCE_ONEPASSWORD_WORKSPACE` in `single`, the administrator's own workspace in `multi` | In `multi`, [lists the workspaces that are due](../apps/api/crates/connectors/src/token_account.rs) | None. The address, the account ID, the client ID and the secret are read together. |
| Auth0 | `DOMAIN`, `CLIENT_ID`, `CLIENT_SECRET_FILE` | `OPEN_COMPLIANCE_AUTH0_WORKSPACE` in `single`, the administrator's own workspace in `multi` | In `multi`, [lists the workspaces that are due](../apps/api/crates/connectors/src/token_account.rs) | None. The domain, the client ID and the secret are read together. |
| AWS | `ACCOUNT_ID`, `ACCESS_KEY_ID`, `SECRET_ACCESS_KEY_FILE`, `ROLE_ARN`, `EXTERNAL_ID`, `REGIONS`. Extra `PROFILE` | `OPEN_COMPLIANCE_AWS_WORKSPACE` | No | Isolate account, regions and role assumption. Exclude the host credential chain. |
| Anthropic | `ORGANIZATION`, `ADMIN_KEY_FILE` | `OPEN_COMPLIANCE_ANTHROPIC_WORKSPACE` in `single`, the administrator's own workspace in `multi` | In `multi`, [lists the workspaces that are due](../apps/api/crates/connectors/src/token_account.rs) | None. Each run checks that the admin key opens the saved organization. |
| Azure | `TENANT_ID`, `SUBSCRIPTIONS`, `CLIENT_ID`, `CLIENT_SECRET_FILE`, `CLIENT_CERTIFICATE_FILE`. Extra `USE_AZURE_CLI` | `OPEN_COMPLIANCE_AZURE_WORKSPACE` | No | Use a tenant-specific app secret or certificate and subscription list. Exclude the host CLI login. |
| Azure DevOps | `CLIENT_ID`, `CLIENT_SECRET_FILE`, `CLIENT_CERTIFICATE_FILE`, `PAT_FILE`. Extra `DELEGATED_TOKEN_FILE`, `MANAGED_IDENTITY`. Sealed in DB — credential material for file modes | `OPEN_COMPLIANCE_AZURE_DEVOPS_WORKSPACE` | No | Bind tenant, organization and credential type together. Exclude host managed identity. |
| BambooHR | `SUBDOMAIN`, `API_KEY_FILE`, `ACCESS_TOKEN_FILE` | `OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE` | No | Keep the subdomain and chosen HR credential together. |
| Bitbucket | `TOKEN_FILE`. Sealed in DB — token | `OPEN_COMPLIANCE_BITBUCKET_WORKSPACE` | No | Scope email, provider workspace and repository selections together. |
| Cloudflare | `ACCOUNT_ID`, `TOKEN_FILE` | `OPEN_COMPLIANCE_CLOUDFLARE_WORKSPACE` in `single`, the administrator's own workspace in `multi` | In `multi`, [lists the workspaces that are due](../apps/api/crates/connectors/src/token_account.rs) | None. A replacement token must open the saved account. |
| Confluence | `SITE`, `EMAIL`, `API_TOKEN_FILE` | `OPEN_COMPLIANCE_CONFLUENCE_WORKSPACE` in `single`, the administrator's own workspace in `multi` | In `multi`, [lists the workspaces that are due](../apps/api/crates/connectors/src/token_account.rs) | None. The site, the account email and the token are read together. |
| CrowdStrike Falcon | `BASE_URL`, `CLIENT_ID`, `CLIENT_SECRET_FILE` | `OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_WORKSPACE` | No | Keep the regional API host with its client. |
| Datadog | `SITE`, `API_KEY_FILE`, `APP_KEY_FILE` | `OPEN_COMPLIANCE_DATADOG_WORKSPACE` | No | Rotate both keys together within the selected site. |
| Deel | `TOKEN_FILE` | `OPEN_COMPLIANCE_DEEL_WORKSPACE` | No | Use only the workspace's organization token and HR roster. |
| DigitalOcean | `TOKEN_FILE`. Sealed in DB — token | `OPEN_COMPLIANCE_DIGITALOCEAN_WORKSPACE` in `single`, the administrator's own workspace in `multi` | In `multi`, [claims the next due workspace](../apps/api/crates/digitalocean/src/digitalocean_connector/store.rs) | None. A replacement token must open the same team. |
| Fleet | `URL`, `TEAM_ID`, `API_TOKEN_FILE` | `OPEN_COMPLIANCE_FLEET_WORKSPACE` | No | Keep server URL and team filter with the token. |
| GitHub | `APP_ID`, `INSTALLATION_ID`, `PRIVATE_KEY_FILE`, `URL`, `CA_FILE`. Extra `PRIVATE_KEY`, `REPOSITORY` | `OPEN_COMPLIANCE_GITHUB_WORKSPACE` | No | Scope App registration, installation, repository choices and catch-up claims together. |
| GitLab | `TOKEN_FILE`. Sealed in DB — token | `OPEN_COMPLIANCE_GITLAB_WORKSPACE` | No | Preserve the self-managed host and group scope on reconnect. |
| Google Cloud | `ORGANIZATION_ID`, `PROJECTS`, `CREDENTIALS_FILE`. Extra `SERVICE_ACCOUNT`, `USE_HOST_IDENTITY` | `OPEN_COMPLIANCE_GCP_WORKSPACE` | No | Bind project or organization selection to an explicit identity. Exclude host credentials. |
| Google Workspace | `CUSTOMER`, `CLIENT_ID`, `CLIENT_SECRET_FILE`. Extra `USER_IDS`, `ALERT_CENTER_CREDENTIALS_FILE`, `ALERT_CENTER_DELEGATED_ADMIN`. Sealed in DB — refresh token for unattended access | `OPEN_COMPLIANCE_GOOGLE_WORKSPACE` | No | Bind consent callbacks, customer, roster and delegated access to the same workspace. |
| HiBob | `SERVICE_USER_ID`, `TOKEN_FILE` | `OPEN_COMPLIANCE_HIBOB_WORKSPACE` | No | Keep the service user ID with its token. |
| Jamf Pro | `URL`, `CLIENT_ID`, `CLIENT_SECRET_FILE` | `OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE` | No | Pair the tenant URL with its client. |
| Jira | `CLOUD_ID`, `TOKEN_FILE`, `ACCOUNT_EMAIL`, `SITE_URL` | `OPEN_COMPLIANCE_JIRA_WORKSPACE` | No | Scope site, cloud ID and token owner together. |
| JumpCloud | `API_KEY_FILE`, `REGION`. Sealed in DB — API key | `OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE` in `single`, the administrator's own workspace in `multi` | In `multi`, [lists the workspaces that are due](../apps/api/crates/jumpcloud/src/jumpcloud_connector/store.rs) | None. A replacement key must open the same organization in the saved region. |
| Kandji | `URL`, `API_TOKEN_FILE` | `OPEN_COMPLIANCE_KANDJI_WORKSPACE` in `single`, the administrator's own workspace in `multi` | In `multi`, [lists the workspaces that are due](../apps/api/crates/connectors/src/token_account.rs) | None. A token goes only to the address it was saved with. |
| KnowBe4 | `BASE_URL`, `API_KEY_FILE` | `OPEN_COMPLIANCE_KNOWBE4_WORKSPACE` in `single`, the administrator's own workspace in `multi` | In `multi`, [lists the workspaces that are due](../apps/api/crates/connectors/src/token_account.rs) | None. A replacement key must open the console that KnowBe4 named for the saved one. |
| Organization issue tracker (OAuth or token) | `ORGANIZATION`, `CLIENT_ID`, `CLIENT_SECRET_FILE`, `TOKEN_FILE` | `OPEN_COMPLIANCE_LINEAR_WORKSPACE` | No | Keep organization and chosen OAuth or token flow together. |
| Microsoft Defender for Endpoint | `TENANT_ID`, `CLIENT_ID`, `CLIENT_SECRET_FILE`, `CLIENT_CERTIFICATE_FILE` | `OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_WORKSPACE` | No | Isolate tenant and app identity for device matching. |
| Microsoft Entra ID | `TENANT_ID`, `CLIENT_ID`, `CLIENT_SECRET_FILE`, `CLIENT_CERTIFICATE_FILE`. Extra `ACCOUNTS` | `OPEN_COMPLIANCE_ENTRA_WORKSPACE` | No | Keep tenant, app and account roster together. |
| Microsoft Intune | `TENANT_ID`, `CLIENT_ID`, `CLIENT_SECRET_FILE`, `CLIENT_CERTIFICATE_FILE` | `OPEN_COMPLIANCE_INTUNE_WORKSPACE` | No | Scope tenant credentials and device matching together. |
| Kubernetes | `URL`, `CA_FILE`, `AUTH_TOKEN_FILE` | `OPEN_COMPLIANCE_KUBERNETES_WORKSPACE` | No | Keep the cluster endpoint, trusted CA and service account token together. |
| MongoDB Atlas | `ORG_ID`, `CLIENT_ID`, `CLIENT_SECRET_FILE`. Sealed in DB — client secret | `OPEN_COMPLIANCE_MONGODB_ATLAS_WORKSPACE` in `single`, the administrator's own workspace in `multi` | In `multi`, [lists the workspaces that are due](../apps/api/crates/mongodb-atlas/src/mongodb_atlas_connector/store.rs) | None. A replacement client ID and secret must open the same organization. |
| Netlify | `ACCOUNT_SLUG`, `TOKEN_FILE` | `OPEN_COMPLIANCE_NETLIFY_WORKSPACE` in `single`, the administrator's own workspace in `multi` | In `multi`, [lists the workspaces that are due](../apps/api/crates/connectors/src/token_account.rs) | None. A replacement token must open the saved team. |
| Notion | `NAME`, `TOKEN_FILE` | `OPEN_COMPLIANCE_NOTION_WORKSPACE` in `single`, the administrator's own workspace in `multi` | In `multi`, [lists the workspaces that are due](../apps/api/crates/connectors/src/token_account.rs) | None. A replacement token must open the Notion workspace that Notion named for the saved one. |
| Okta | `ORG_URL`, `CLIENT_ID`, `PRIVATE_KEY_FILE`, `KEY_ID` | `OPEN_COMPLIANCE_OKTA_WORKSPACE` | No | Pair the signing key and key ID with the organization's client. |
| PagerDuty | `REGION`, `API_KEY_FILE`, `SUBDOMAIN`, `CLIENT_ID`, `CLIENT_SECRET_FILE` | `OPEN_COMPLIANCE_PAGERDUTY_WORKSPACE` | No | Keep region and subdomain with the selected key or OAuth client. |
| Personio | `CLIENT_ID`, `CLIENT_SECRET_FILE` | `OPEN_COMPLIANCE_PERSONIO_WORKSPACE` | No | Keep the client ID with the secret. |
| Qualys VMDR | `PLATFORM`, `USERNAME_FILE`, `PASSWORD_FILE` | `OPEN_COMPLIANCE_QUALYS_VMDR_WORKSPACE` | No | Rotate both files together for the selected platform. |
| Render | `TOKEN_FILE`, `ORG_ID`, `ORG_AUDIT_TOKEN_FILE`. Sealed in DB — owner and optional audit tokens | `OPEN_COMPLIANCE_RENDER_WORKSPACE` in `single`, the administrator's own workspace in `multi` | In `multi`, [lists the workspaces that are due](../apps/api/crates/render/src/render_connector/store.rs) | None. A replacement key must open the same Render workspace, and a new audit log key the same organization. |
| Rippling | `TOKEN_FILE` | `OPEN_COMPLIANCE_RIPPLING_WORKSPACE` | No | Use only this workspace's token for people and device data. |
| SentinelOne | `URL`, `API_TOKEN_FILE` | `OPEN_COMPLIANCE_SENTINELONE_WORKSPACE` | No | Keep the console address with the token. |
| PostHog | `URL`, `ORGANIZATION`, `PROJECT`, `AUTH_TOKEN_FILE` | `OPEN_COMPLIANCE_POSTHOG_WORKSPACE` | No | Keep the HTTPS origin, organization UUID and numeric project ID with the personal key. |
| Oracle Cloud Infrastructure | `TENANCY`, `USER`, `REGION`, `FINGERPRINT`, `PRIVATE_KEY_FILE` | `OPEN_COMPLIANCE_OCI_WORKSPACE` | No | Dedicated IAM user with an API signing key. |
| OpenAI | `ORGANIZATION`, `ADMIN_KEY_FILE` | `OPEN_COMPLIANCE_OPENAI_WORKSPACE` in `single`, the administrator's own workspace in `multi` | In `multi`, [lists the workspaces that are due](../apps/api/crates/connectors/src/token_account.rs) | None. Each request names the saved organization. |
| Clerk | `INSTANCE_ID`, `SECRET_KEY_FILE` | `OPEN_COMPLIANCE_CLERK_WORKSPACE` in `single`, the administrator's own workspace in `multi` | In `multi`, [lists the workspaces that are due](../apps/api/crates/connectors/src/token_account.rs) | None. Each run verifies the instance ID before it collects administrator MFA. The secret key also permits writes. |
| Doppler | `WORKPLACE_ID`, `AUDIT_TOKEN_FILE`, optional `SERVICE_ACCOUNT_TOKEN_FILE` | `OPEN_COMPLIANCE_DOPPLER_WORKSPACE` in `single`, the administrator's own workspace in `multi` | In `multi`, [lists the workspaces that are due](../apps/api/crates/connectors/src/token_account.rs) | None. Each run verifies the workplace of each token before it collects. The Audit token is read-only. |
| Hetzner Cloud | `PROJECT`, `TOKEN_FILE`, optional `PROJECT_2`, `TOKEN_2_FILE` up to `PROJECT_5`, `TOKEN_5_FILE` | `OPEN_COMPLIANCE_HETZNER_WORKSPACE` | No | One API token with the Read permission per Hetzner Cloud project. One run reads every project. |
| Sentry | `URL`, `ORGANIZATION`, `AUTH_TOKEN_FILE` | `OPEN_COMPLIANCE_SENTRY_WORKSPACE` in `single`, the administrator's own workspace in `multi` | In `multi`, [lists the workspaces that are due](../apps/api/crates/connectors/src/token_account.rs) | None. The address, the organization and the token are read together. A replacement token must open the saved organization. |
| Terraform | `URL`, `ORGANIZATION`, `TOKEN_FILE`, optional `CA_FILE` | `OPEN_COMPLIANCE_TERRAFORM_WORKSPACE` | No | Keep the Terraform address, its certificate authority and the organization name with the token. |
| Slack | `TEAM_ID`, `CLIENT_ID`, `CLIENT_SECRET_FILE`, `TOKEN_FILE`. Sealed in DB — user token | `OPEN_COMPLIANCE_SLACK_WORKSPACE` | No | Bind OAuth state and team verification to the initiating workspace. |
| Snowflake | `ACCOUNT`, `USER`, `ROLE`, `WAREHOUSE`, `PRIVATE_KEY_FILE` | `OPEN_COMPLIANCE_SNOWFLAKE_WORKSPACE` in `single`, the administrator's own workspace in `multi` | In `multi`, [lists the workspaces that are due](../apps/api/crates/connectors/src/token_account.rs) | None. The account, the user, the role, the warehouse and the private key are read together. |
| Snyk | `REGION`, `API_TOKEN_FILE`, `ORG_ID` | `OPEN_COMPLIANCE_SNYK_WORKSPACE` | No | Limit repository matching to this workspace's source-control connections. |
| Sophos Central | `CLIENT_ID`, `CLIENT_SECRET_FILE` | `OPEN_COMPLIANCE_SOPHOS_CENTRAL_WORKSPACE` | No | Scope discovered tenants to the authenticated client. |
| Supabase | `ORG_SLUG`, `TOKEN_FILE` | `OPEN_COMPLIANCE_SUPABASE_WORKSPACE` in `single`, the administrator's own workspace in `multi` | In `multi`, [lists the workspaces that are due](../apps/api/crates/connectors/src/token_account.rs) | None. A replacement token must open the saved organization. |
| Tailscale | `TAILNET`, `CLIENT_ID`, `CLIENT_SECRET_FILE` | `OPEN_COMPLIANCE_TAILSCALE_WORKSPACE` in `single`, the administrator's own workspace in `multi` | In `multi`, [lists the workspaces that are due](../apps/api/crates/connectors/src/token_account.rs) | None. The tailnet, the client ID and the secret are read together. |
| Tenable VM | `ACCESS_KEY_FILE`, `SECRET_KEY_FILE`, `DEPLOYMENT` | `OPEN_COMPLIANCE_TENABLE_VM_WORKSPACE` | No | Keep both keys with their deployment. |
| Vercel | `TEAM_ID`, `TOKEN_FILE` | `OPEN_COMPLIANCE_VERCEL_WORKSPACE` in `single`, the administrator's own workspace in `multi` | In `multi`, [lists the workspaces that are due](../apps/api/crates/connectors/src/token_account.rs) | None. A replacement token must open the saved team. |
| Zendesk | `SUBDOMAIN`, `CLIENT_ID`, `CLIENT_SECRET_FILE`, `EMAIL`, `API_TOKEN_FILE` | `OPEN_COMPLIANCE_ZENDESK_WORKSPACE` | No | Keep the subdomain with its OAuth client or email and token. |

## Workspace-configured providers and related bindings

| Source | Credentials or inputs today | Workspace binding | Iterates? | Work in multi mode |
| --- | --- | --- | --- | --- |
| Email domain (workspace-configured) | Public DNS, no credentials. Domains are workspace records. | None | Yes, [claims the next due workspace](../apps/api/crates/email-domain/src/email_domain/store.rs) | Keep the claim fence and workspace filter. |
| Websites (workspace-configured) | Public host names, no credentials. Websites are workspace records. | None | Yes, [claims the next due workspace](../apps/api/crates/websites/src/websites/store.rs) | Keep the claim fence and workspace filter. |
| People joins (workspace-configured) | Workspace imports and roster data, no provider secret | None | No worker, [on demand](../apps/api/crates/hr/src/people_joins/routes.rs) | Keep imports, settings and results scoped to the caller. |
| [Prowler](../apps/api/crates/controls/src/control_register/prowler.rs) (server-bound) | Uploaded scans, expected account from `OPEN_COMPLIANCE_PROWLER_AWS_ACCOUNT` | `OPEN_COMPLIANCE_PROWLER_WORKSPACE` | No worker | Store the expected account per workspace and enforce it before accepting a scan. |
| [Task sync and Slack commands](task-sync.md) | [Workspace-configured in the app](../apps/api/migrations/0516_task_sync_settings.sql) with sealed secrets, or server-bound via `OPEN_COMPLIANCE_TASK_SYNC_CONFIG_FILE`, which wins. Write credentials, signing secrets and mappings stay separate from read-only connectors | The saving administrator's workspace, or the one inside the file. The app routes answer 404 in `multi` | No cross-workspace worker | Scope mappings, signatures and replay protection together. Keep write access separate. |
| [Tickets from failed tests](task-sync.md#open-a-ticket-from-a-failed-test) | [Workspace-configured in the app](../apps/api/crates/views/src/test_tickets.rs) with a sealed key that may create issues in one Linear team or Jira project | The saving administrator's workspace. The app routes answer 404 or offer nothing in `multi` | Yes, the status reader walks the open tickets of every connected workspace, and does nothing in `multi` | Allow the routes and the status reader per workspace. |
| [Public Trust Center](../apps/api/crates/core/src/trust_center_site.rs) (server-bound site) | No provider login. `OPEN_COMPLIANCE_TRUST_CENTER_ORIGIN` selects the site, `OPEN_COMPLIANCE_TRUST_CENTER_BIND` its optional listener; a listener without an origin serves the domain verified in the workspace's Trust Center settings. | `OPEN_COMPLIANCE_TRUST_CENTER_WORKSPACE` defaults to `default` for a configured site | Request routing only | Done for the listener: in `multi` it [resolves the request's verified host name to one workspace](self-hosting.md#each-workspaces-own-address-on-a-shared-installation) and answers 404 for any other, including for downloads and access links. Certificates and routing stay with the operator's proxy. |

## Migration boundaries

1. Reuse the deployment setting from [#1404](https://github.com/1lker/openCompliance/pull/1404). Leave `single` (including unset) unchanged. In `multi`, stop startup before layering connectors if any server-bound setting is present, even without its workspace selector. Report the setting name alone. Check the raw environment before masking, and prevent old global database settings from reappearing on reload. Never assign them to the first workspace.
2. Use the registry as a starting point for detection. Include the extra inputs above, legacy roster seeds, provider-specific scope and policy overrides read by loaders, and the [Trust Center configuration](../apps/api/src/runtime_config.rs). Keep shared infrastructure such as `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` separate. [Compose](../compose.yaml) can supply empty settings and the [site overlay](../compose.trust-center.yaml) can supply a default workspace.
3. Host identities cannot be copied into a workspace form. AWS can use the SDK chain, including `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `AWS_PROFILE`, `AWS_CONFIG_FILE`, `AWS_SHARED_CREDENTIALS_FILE` or container credentials. Google Cloud can use application default credentials (`OPEN_COMPLIANCE_GCP_ADC_FILE` mounted as `GOOGLE_APPLICATION_CREDENTIALS`) for impersonation. Azure CLI and Azure DevOps managed identity also act as the host. Require explicit workspace credentials or an isolated delegation design before enabling these paths in multi mode.
4. Scope settings, switches, refusal state, caches and scheduler claims by workspace and provider. Bind sealed secrets to that identity and the setting or connection target. Avoid process-wide file names and configuration swaps. Reuse administrator forms, return only saved-state indicators and keep secrets out of logs, Activity, exports and fixtures. Exercise two accounts, rotation, disabling and scheduled runs independently. A foreign connection must produce the same 404 body as a missing one.

## Design note for connector groups

Keep the settings routes returning 404 in `multi` until the provider supports workspace storage end to end. `WORKSPACE_PROVIDERS` in [saved settings](../apps/api/crates/connectors/src/saved_settings.rs) lists those that do.

The storage is in place:

- `connector_settings` and `connector_switches` have a `workspace_id` foreign key, with unique keys on `(workspace_id, provider, setting)` and `(workspace_id, provider)`. Rows without a workspace are the installation's, unique through separate partial indexes. Every read and write in [saved settings](../apps/api/crates/connectors/src/saved_settings.rs) names its scope, the installation or one workspace, and neither falls back to the other. Single mode reads and writes only the installation's rows.
- Existing ciphertext and switches keep their original scope. An administrator must reconnect explicitly. The startup guard still rejects the installation's settings in multi mode and lets a workspace's own settings pass. Never infer ownership from a member ID or the first workspace. A workspace's ciphertext is bound to workspace, provider and setting through authenticated additional data, in an encoding that the installation's rows never use. [Secret rotation](encryption-rotation.md) and recovery checks cover both.
- A workspace's settings and switches are deleted with it and stay out of its [export](design/workspace-export.md).

1Password, Anthropic, Auth0, Clerk, Cloudflare, Confluence, DigitalOcean, Doppler, JumpCloud, Kandji, KnowBe4, MongoDB Atlas, Netlify, Notion, OpenAI, Render, Sentry, Snowflake, Supabase, Tailscale and Vercel use it. In `multi` mode:

- An administrator saves the token or API key on the connector's page and connects the account, as in `single` mode. The server reads the saved secret when it connects the account, then keeps its own sealed copy with the connection. It never reads an environment setting, a file or the installation's rows for this. Without a server encryption secret no workspace can save one.
- 1Password, Anthropic, Auth0, Clerk, Cloudflare, Confluence, Doppler, Kandji, KnowBe4, Netlify, Notion, OpenAI, Sentry, Snowflake, Supabase, Tailscale and Vercel seal no copy, as in `single` mode: every run reads the account and the token the workspace saved. They share this in [`token_account`](../apps/api/crates/connectors/src/token_account.rs). Saving them connects the account. A run is recorded only if the workspace still reads the same account when the run ends. A new token is saved only after it opens the saved account. Another account can be saved with or without a new token.
- Notion's settings hold a name the administrator chose, which does not tell two accounts apart. A worker asks Notion for the ID of the workspace behind the saved token and keeps it as the [verified account](../apps/api/crates/connectors/src/account_identity.rs), as in `single` mode. A new token is saved only after it opens that workspace. While Notion has not named it, a new token is taken as another workspace's, so what was read before counts no more.
- KnowBe4 serves a console in one of five regions, and its settings hold only that region. A worker asks KnowBe4 for the console's ID, as for Notion. KnowBe4 does not give every plan's console an ID. Without one, a new API key is always taken as another console's.
- Auth0, Confluence, Kandji and Snowflake serve each account at a host name of its own. A run reads the token in the same transaction as the address and the other settings it was saved with, and does not use it if they are not the ones the run started with. A new token therefore never goes to an earlier address. The same holds for the client ID that 1Password, Auth0 and Tailscale take with a client secret, for the regional address of 1Password, for the address of Sentry, and for the user, the role and the warehouse of Snowflake.
- An Auth0 domain has to end with `.auth0.com`, and a tailnet needs its name or ID, not `-`. In `single` mode a custom Auth0 domain is accepted too, which may lead to a private network address. A Sentry address has to be `sentry.io` or end with `.sentry.io`, and without one a run reads `sentry.io`. A self-hosted Sentry, which may lie in a private network, is accepted in `single` mode only.
- Every screen, route and run asks whether this workspace has saved its secret and has not turned the connector off. If not, the connector reads as not configured, with the same answers as on a server without it.
- A save or a switch takes effect at once and does not reload the server's connectors, so it interrupts no other workspace. A run that is still collecting for a workspace that has just removed its secret or turned the connector off is not recorded.
- A setting that decides where the account is read, such as the JumpCloud region, is the workspace's own too. The server refuses to save a value it does not know, or a Render organization ID without its audit log key, because no start of the server would report it. While an account is connected the setting changes only together with a secret that opens the same account there.
- One scheduler for each connector serves every workspace. It starts with the schedule due longest, reads with that workspace's connection and goes on until none is due. Workspaces are read one after the other, so a slow account delays the next one by at most the time limit of one run.
- A connection that was made in `single` mode is not used until an administrator of its workspace saves a secret that opens the same account.
- [Suspending a workspace](api.md#platform-api) does not stop its scheduled collection. Turn the connector off first when it should stop.

To enable another provider:

- Take the workspace from the guarded session or the claimed job. Apply it to reads, updates, deletes, switches and connection lookups inside the same transaction. Load credentials for that workspace only, without calling the process-wide settings installer. Enable a provider only after proving that a second workspace can neither read nor replace its account, including during reload, rotation and scheduled collection.

## Proposed migration groups

Each group moves its connectors to the shared storage above and lets their schedulers claim
work across workspaces. Each should prove
that two workspaces can connect different accounts and rotate or disable them independently.

| Group | Server-bound connectors | Shared work |
| --- | --- | --- |
| Existing sealed connections | DigitalOcean (done), JumpCloud (done), Render (done), MongoDB Atlas (done) | Follow DigitalOcean, JumpCloud where a plain setting goes with the secret, or Render where a second secret is optional. Preserve target checks and optional credentials on reconnect. |
| Account tokens | Cloudflare (done), Netlify (done), Supabase (done), Vercel (done), Clerk (done), Doppler (done), OpenAI (done), Anthropic (done), Notion (done), Hetzner | Implement `TokenAccount`, as Cloudflare does. It builds the connector's configuration from the workspace's own settings for each request and run, and pairs the token with the chosen account, team or organization. Where the settings do not identify the account, as for Notion, implement `named_by_provider` too. |
| Tenant endpoints | Confluence (done), Kandji (done), KnowBe4 (done), Sentry (done), Fleet, SentinelOne, Terraform, PostHog | Follow Confluence or Kandji, whose hosts lie under the provider's own domain, or Sentry, whose address can be left out. Fleet and SentinelOne take any HTTPS host and may read a private network address, which a shared installation must refuse. Keep team, project and roster filters local. |
| Paired secrets | Datadog, Tenable VM, Qualys VMDR | Rotate both credentials together. |
| Client credentials | Auth0 (done), Tailscale (done), 1Password (done), CrowdStrike Falcon, Jamf Pro, Sophos Central | Follow Auth0, Tailscale or 1Password, where the client ID is one of the settings that go with the secret. The settings of CrowdStrike Falcon and Sophos Central do not identify the account, so implement `named_by_provider` too. Jamf Pro takes any HTTPS host, which may read a private network address. |
| HR sources | BambooHR, Deel, HiBob, Personio, Rippling | Isolate roster joins and source failures. |
| OAuth and token alternatives | Slack, Jira, the organization issue tracker, PagerDuty, Zendesk | Bind callbacks and direct credentials to the initiating workspace. |
| Code and repository access | GitHub, GitLab, Bitbucket, Azure DevOps, Snyk | Scope installations, repository selections, catch-up and shared coverage. |
| Microsoft tenants | Microsoft Entra ID, Intune, Defender for Endpoint, Azure | Bind certificates or client secrets to tenant and subscription scope. |
| Google accounts | Google Workspace, Google Cloud | Isolate grants, delegated identities and resource selections. |
| Signing keys and cloud roles | Snowflake (done), Okta, Oracle Cloud Infrastructure, AWS | Follow Snowflake, whose user, role and warehouse go with its private key. Scope key and role selection and prevent host credential fallback. |
| Cluster access | Kubernetes | Isolate cluster trust roots and bearer tokens. |
| Import scope | Prowler | Validate the expected account within the importing workspace. |

Handle task sync separately for write permissions, signatures and replay protection.
Public Trust Center routing has its own hostname ownership and download checks, in the listener.
