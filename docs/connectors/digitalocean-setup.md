# DigitalOcean setup

The DigitalOcean connector runs **32 automated, strictly read-only** security posture checks against the DigitalOcean REST API v2 (`https://api.digitalocean.com`) using a **custom-scoped Personal Access Token (`dop_v1_...`)**.

> **Security Warning — Never Use `api:read`, `secret:read`, or Spaces S3 Full Access**
>
> - **NEVER grant `api:read` ("Read Only" global alias)**: `api:read` automatically expands to every current and future read scope, including `secret:read` (which returns plaintext Secrets Manager secret values via `GET /v2/security/secrets/{secret}`) and `genai:read` (whose schema contains `secret_key`).
> - **NEVER grant**: `api:write`, `api:read`, `secret:read`, `database:view_credentials`, `kubernetes:access_cluster`, `partner_network_connect:view_credentials`, `spaces_key:create_credentials`, `function:admin`, `genai:read`, or Spaces S3 Full Access (`All: Buckets & Objects`).
> - **Prefer a least-privilege Custom Role over built-in `Resource Viewer`**: DigitalOcean's built-in `Resource Viewer` role includes `secret:read` on Secrets Manager. Create a dedicated read-only user with a Custom Role holding `tokens:read`, `tokens:create`, and only the exact `<resource>:read` permissions needed for the checks you run.
> - **No secret values are ever read or stored**: `digitalocean-app-platform-secrets-encrypted` inspects only `envs[].key`, `envs[].scope`, and `envs[].type` (`SECRET` vs `GENERAL`) and discards `envs[].value` during deserialization. `digitalocean-secrets-manager-rotation-hygiene` calls only `GET /v2/security/secrets` (`security:read`, metadata only) and never calls `GET /v2/security/secrets/{secret}`.

---

## Connect DigitalOcean step by step

The **Connect DigitalOcean** form asks for one value: **Read-only token**.

1. In the DigitalOcean Control Panel, switch to the team you want to read.
2. Open **Account** > **API**. On **Tokens**, under **Personal access tokens**, select **Generate New Token**. Enter a name, set an expiry and choose **Custom Scopes**. Your team role limits the available scopes.
3. Start with `account:read` and `firewall:read`, and add only the `…:read` scopes in [2. Custom Read-Only Token Scopes & Mandatory Companion Scopes](#2-custom-read-only-token-scopes--mandatory-companion-scopes). Never choose **Read Only** (`api:read`) or `secret:read`: they can read secret values.
4. Select **Generate Token** and copy the token (`dop_v1_…`) while it is visible. Scopes cannot be changed later.
5. In Open Compliance, open **Connectors** > **DigitalOcean**, choose **Connect DigitalOcean**, paste the token and choose **Save and connect**.
6. On the **DigitalOcean** page, choose **Connect DigitalOcean** once more. Then run the checks.

On a [shared installation](../self-hosting.md#deployment-mode) the steps are the same. Each workspace connects its own team with its own token, and no other workspace can see or use it.

Connected looks like this: the **DigitalOcean** row on **Connectors** reads **Connected**. A check whose scope you did not grant reads insufficient evidence naming the scope.

## 1. Recommended Starting Scope (Least Permission, $0)

To verify your connection and run your first critical check (`digitalocean-firewall-no-open-admin-ports`), grant just two zero-companion scopes:

- `account:read` — verifies team identity on connect/verify (`GET /v2/account`).
- `firewall:read` — inspects all Cloud Firewalls for open SSH (22), RDP (3389), or all-ports rules (`GET /v2/firewalls`, $0 on all plans).

Runner-up single-scope check: add `security:read` (0 companions, $0 CSPM Free plan) for `digitalocean-cspm-no-critical-high-findings` and `digitalocean-cspm-recent-scan-completed`.

---

## 2. Custom Read-Only Token Scopes & Mandatory Companion Scopes

Create a Personal Access Token in the target DigitalOcean Team context:
**Control Panel -> Switch to target Team -> Account -> API -> Personal access tokens -> Generate New Token -> Custom Scopes** (clicking **Account -> API** opens **Applications & API** on the **Tokens** tab).

Token scopes cannot be edited after creation, and narrowing the creator's team role immediately revokes those permissions from existing tokens. Each team PAT accesses one team.

| Scope | Mandatory Companion Scopes | Purpose / Checks Enabled |
|---|---|---|
| `account:read` | None | Verifies connected team UUID, name, and status (`GET /v2/account`). |
| `firewall:read` | None | Reads Cloud Firewalls and inbound rules (`digitalocean-firewall-no-open-admin-ports`, `digitalocean-firewall-no-open-sensitive-ports`). |
| `security:read` | None | Reads CSPM scans, findings, settings, and Secrets Manager **metadata only** (`digitalocean-cspm-*`, `digitalocean-secrets-manager-rotation-hygiene`). Never grants plaintext secret values. |
| `certificate:read` | None | Reads TLS certificate state, DNS names, and expiry (`digitalocean-certificates-valid-and-not-expiring`, `digitalocean-cdn-custom-domain-tls`). |
| `cdn:read` | None | Reads Spaces CDN custom domains and certificate bindings (`digitalocean-cdn-custom-domain-tls`; 5 req/10s limit). |
| `ssh_key:read` | None | Reads team SSH public keys and fingerprints (`digitalocean-ssh-keys-strong-algorithms`, `digitalocean-ssh-keys-approved-inventory`; 10 GET req/60s limit). |
| `tag:read` | None | Reads resource tags across Droplets, Firewalls, Databases, DOKS, Volumes, and Snapshots. |
| `project:read` | None | Reads project IDs for production database scope matching (`digitalocean-database-high-availability`). |
| `actions:read`, `regions:read`, `sizes:read` | None for `sizes:read` itself | Mandatory companion scopes required by DigitalOcean whenever granting resource `:read` scopes below. |
| `spaces_key:read` | `spaces:read`, `regions:read`, `sizes:read`, `actions:read` | Reads Spaces key metadata and bucket grants (`digitalocean-spaces-keys-least-privilege`, `digitalocean-spaces-keys-rotated`). Never returns secret keys. |
| `droplet:read` | `regions:read`, `sizes:read`, `actions:read`, `image:read`, `snapshot:read` | Reads standard & GPU Droplets, backup policies, backups, and firewall attachments (`digitalocean-droplets-have-firewall`, `digitalocean-droplet-backups-enabled`, `digitalocean-monitoring-alert-policies-active`). |
| `block_storage:read` | `droplet:read`, `regions:read`, `sizes:read`, `actions:read`, `image:read`, `snapshot:read` | Reads Block Storage Volumes (`digitalocean-volume-snapshots-recent`). |
| `snapshot:read` | `image:read`, `droplet:read`, `regions:read`, `sizes:read`, `actions:read` | Reads volume snapshots (`GET /v2/snapshots?resource_type=volume`). |
| `vpc:read` | `regions:read`, `sizes:read`, `actions:read` | Reads VPC networks, VPC members, and DOKS `vpc_uuid` (`digitalocean-vpc-custom-isolation`, `digitalocean-doks-network-isolation-and-control-plane-firewall`). |
| `load_balancer:read` | `regions:read`, `sizes:read`, `actions:read`, `droplet:read`, `image:read`, `snapshot:read`, `tag:read`, `vpc:read` | Reads Load Balancer HTTPS/redirect and TLS cipher policy (`digitalocean-lb-https-and-redirect`, `digitalocean-lb-strong-tls-cipher-policy`). |
| `database:read` | `regions:read`, `sizes:read`, `actions:read` | Reads Managed Databases, options, Trusted Sources, TLS config, backups, and logsinks (`digitalocean-database-*`). Excludes `database:view_credentials`. |
| `kubernetes:read` | `regions:read`, `sizes:read`, `actions:read` | Reads DOKS clusters, options, HA/surge, CPF, and OIDC SSO (`digitalocean-doks-*`). Excludes `kubernetes:access_cluster`. |
| `app:read` | `regions:read`, `sizes:read`, `actions:read` | Reads App Platform domains, TLS, threat control, log destinations, and env var key/type metadata (`digitalocean-app-platform-*`, `digitalocean-log-export-configured`). |
| `monitoring:read` | `droplet:read`, `regions:read`, `sizes:read`, `actions:read`, `image:read`, `snapshot:read` | Reads classic Monitoring alert policies and OpenSearch log sinks (`digitalocean-monitoring-alert-policies-active`, `digitalocean-log-export-configured`). |
| `insights:read` *(optional)* | None | Reads Insights alert rules and OTLP/HTTP log-export destinations/policies where enabled on the team. Handled gracefully if 403/404. |
| `microvm:read` *(optional)* | None | Reads MicroVM access token expiration metadata (`digitalocean-microvm-tokens-expire`). Never returns token values. |

Missing a scope causes only the affected rule(s) to return `insufficient_evidence` (`missing_permission`) naming the exact missing read scope(s).

---

## 3. Environment Variables

The DigitalOcean connector requires private mode (`PUBLIC_DEMO=false`), the server encryption secret used to seal tokens at rest under HKDF purpose `open-compliance/digitalocean-token/v1`, and a server-managed PAT file (validated at startup as a readable regular file within 4 KiB), or a token saved in the **Connect DigitalOcean** form. The `connect` request itself never carries the token.

- **With Docker Compose** (`deploy/compose/digitalocean.yaml` layered alongside `compose.encryption-secret.yaml`): set `OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE` on the **host** to the host-side PAT file path. Compose bind-mounts that file read-only into the container at `/run/secrets/digitalocean_api_token` and sets the container's `OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE` environment variable to `/run/secrets/digitalocean_api_token`.
- **Outside Docker Compose** (running the API binary directly): `OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE` is the filesystem path read directly by the API process.

On a server set up with `scripts/setup.sh` the secret is there already: leave out `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE`, because another file would hide the one in use.

```bash
OPEN_COMPLIANCE_DIGITALOCEAN_WORKSPACE=<private-workspace-id>
OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE=/secure/open-compliance/encryption-secret
# Host path when using deploy/compose/digitalocean.yaml (mounted inside the container at
# /run/secrets/digitalocean_api_token), or direct path when running the API binary:
OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE=/secure/open-compliance/digitalocean-pat
```

---

## 4. Connect, Verify, Run, Schedule, and Disconnect Flow

1. **Connect (`POST /api/connectors/digitalocean/connect`)**: Submit `{ "plan": "standard", "parameters": { ... } }` (never the token itself). The server reads the PAT saved in the form or in `OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE`, verifies it via `GET /v2/account`, seals it with AES-256-GCM (`Purpose::DigitaloceanToken`) bound to `(workspace_id, target_id)`, saves `digitalocean_connections`, marks inventory connected, records `HealthState::Configured`, and logs `digitalocean_connected`.
2. **Verify (`POST /api/connectors/digitalocean/verify`)**: Unseals the stored PAT, verifies it against `GET /v2/account` (refusing if the returned account/team `target_id` no longer matches the sealed target), refreshes target display metadata, and records `HealthState::Verified`.
3. **Run Now (`POST /api/connectors/digitalocean/runs`)**: Checks inventory connection state, acquires a fenced lease in `digitalocean_check_schedules`, runs all read-only DigitalOcean API v2 reads with no database transaction open, then opens a guarded transaction to record all 32 `CheckResult` records, connector health, offline-replayable `Receipt`, and `digitalocean_collected`.
4. **Schedule (`POST /api/connectors/digitalocean/schedule`)**: Configures recurring collection (`intervalHours` between `1` and `168`, `enabled: true|false`) and logs `digitalocean_schedule_configured`.
5. **Disconnect (`POST /api/connectors/digitalocean/disconnect` or `POST /api/connectors/inventory/digitalocean/disconnect`)**: Deletes the sealed PAT from `digitalocean_connections` and the one typed in the app from `connector_settings`, disables the schedule, marks `connector_inventory` disconnected (preserving all prior checks and receipts), records `HealthState::NotConfigured`, and logs `digitalocean_disconnected`. Also revoke the PAT in DigitalOcean **Account -> API -> Personal access tokens**.

---

## 5. Paid-Plan Gates (Always `insufficient_evidence`, Never `failed`)

Unsubscribed paid add-ons always evaluate to `insufficient_evidence` with `CoverageReason::OutOfLicence`:

- **CSPM Basic ($5/workload/month)**: Workload rules (Droplets, Managed Databases, DOKS) and suppressions. CSPM Free ($0/month) covers Standard rules (IAM configurations, Volumes, Load balancers, Firewalls, VPCs, DOCR repositories, access tokens, and domains); all CSPM scans are manual only.
- **DOKS HA Control Plane ($40/month/cluster)**: Surge upgrades ($0) fail if disabled, while absent paid HA returns `insufficient_evidence`.
- **DOKS Isolated Workers**: Isolated Worker Nodes require a paid VPC NAT Gateway (missing isolation when `requireIsolatedWorkers` is true returns `insufficient_evidence`). DOKS Control Plane Firewall and DOKS OIDC SSO are both free GA features ($0 on all DOKS clusters) and therefore evaluate to `failed` when disabled or unconfigured.
- **Managed Database High Availability**: Paid multi-node HA capacity (2+ nodes with standby connection for PostgreSQL, Standard MySQL, Valkey, and Caching; 3+ consensus/replica nodes for Advanced MySQL, MongoDB, Kafka, and OpenSearch). Under DigitalOcean's Oct/Nov 2026 plan rules, new Standard Edition PostgreSQL/MySQL clusters cannot add standby nodes (Advanced Edition required); Standard Edition PG/MySQL clusters and non-PG/MySQL clusters lacking paid multi-node HA return `insufficient_evidence`, whereas under-provisioned Advanced Edition clusters (`advanced_pg` with fewer than 2 nodes or no standby connection, or `advanced_mysql` with fewer than 3 nodes) evaluate to `failed`.
- **External Log Forwarding**: Insights log forwarding ($0.10/GB, blocked for HIPAA BAA teams) and paid DO-hosted Monitoring OpenSearch sinks (absence of paid log forwarding in `digitalocean-log-export-configured` returns `insufficient_evidence`). Managed Database Logsinks (`digitalocean-database-logsink-and-audit-logging`) are free GA ($0, not counted against outbound bandwidth) and therefore evaluate to `failed` when zero Logsinks are configured.
- **Secrets Manager & MicroVMs**: Optional usage-based Secrets Manager (0 secrets -> `insufficient_evidence`) and MicroVMs unavailable on free-trial accounts.

---

## 6. Manual-Only Team & Access Checks (Excluded from Automated Rules)

While DigitalOcean's REST API v2 exposes organization-level team list/create endpoints (`GET /v2/organizations/teams` and `POST /v2/organizations/team`), it exposes **0 endpoints** for team membership, RBAC roles, per-member 2FA/Secure Sign-In, OIDC SSO configuration, PAT inventory, or Team Security History. Keep these 6 checks as manual Control Panel evidence. The names below are suggested labels for that evidence, not tests in the catalogue:

1. `digitalocean-team-secure-sign-in-and-mfa` — Control Panel -> **Settings -> Team -> Secure sign-in & Team Members** (viewed as Team Owner; pair upstream IdP 2FA evidence for Google/GitHub sign-ins).
2. `digitalocean-team-sso-enforced` — Control Panel -> **Settings -> Team -> Single sign-on (OIDC) -> Edit SSO -> Secure Settings** ("Require sign-in via SSO only") and **Settings -> Team -> Single sign-on (OIDC) -> Show more -> View SSO Activity**.
3. `digitalocean-team-members-and-roles-reviewed` — Control Panel -> **Settings -> Team -> Team Members** and **Settings -> Role Access** (custom roles matrix).
4. `digitalocean-leavers-removed` — Team removal plus Droplet OS-level `~/.ssh/authorized_keys` revocation (removing a member from a team does NOT remove their SSH keys from existing Droplets) and Organization Security/Billing Contact Email cleanup.
5. `digitalocean-personal-access-tokens-reviewed` — Control Panel -> **Account -> API -> Personal access tokens** (PAT scopes, last-used status, expiry) and Authorized OAuth Applications.
6. `digitalocean-security-history-reviewed` — Control Panel -> **Settings -> Security -> Security History** (actor, IP, action, timestamp) and **My Account -> Activity**.
