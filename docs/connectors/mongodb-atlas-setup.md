# MongoDB Atlas setup

Configure `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` before enabling the MongoDB Atlas connector. Open Compliance connects strictly through an **OAuth 2.0 Service Account** (MongoDB's recommended programmatic authentication method; legacy HTTP Digest API keys are not used) with the **`Organization Read Only` (`ORG_READ_ONLY`)** role only. It never requests write privileges, never accesses cluster data or Data Explorer, and seals the Service Account client secret at rest with a key derived specifically for `Purpose::MongodbAtlasSecret`.

## Connect MongoDB Atlas step by step

The **Connect MongoDB Atlas** form asks for **Organization ID**, **Service account client ID** and **Service account secret**.

1. Sign in to Atlas as an Organization Owner. **Organization ID:** open **Organization Settings** > **General Settings** and copy the 24-character ID.
2. Go to **Identity & Access** > **Applications** > **Add new** > **Service Account**. Name it `open-compliance-read-only`, enter a description and set **Client Secret Expiration**. Under **Organization Permissions**, select only **Organization Read Only**. Choose **Create**.
3. Copy the **Client ID** and **Client Secret**. Atlas shows the secret once.
4. If your organization requires an IP access list for the Admin API, add your Open Compliance server's outgoing IP address to the service account.
5. In Open Compliance, open **Connectors** > **MongoDB Atlas**, choose **Connect MongoDB Atlas**, fill the values and choose **Save and connect**.
6. On the **MongoDB Atlas** page, choose **Connect MongoDB Atlas** once more and enter the organization ID if it asks.

On a [shared installation](../self-hosting.md#deployment-mode) the steps are the same. Each workspace connects its own organization with its own service account, and no other workspace can see or use them. To connect another organization, remove the settings and connect again.

Connected looks like this: the **MongoDB Atlas** row on **Connectors** reads **Connected** and the checks show results.

## Create a read-only OAuth 2.0 Service Account

1. In MongoDB Atlas, sign in as an Organization Owner and open **Identity & Access -> Applications** for the target organization.
2. Select **Add new -> Service Account**, enter a name (for example `open-compliance-read-only`) and a description, set an appropriate secret expiration (Atlas supports 8 hours to 365 days), assign **only** the **`Organization Read Only` (`ORG_READ_ONLY`)** role, and select **Create**.
3. Copy the generated **Client ID** and **Client Secret** once (Atlas will not show the secret again).
4. If **Require IP Access List for the Atlas Administration API** (`apiAccessListRequired`) is enabled on the organization (recommended), select **Add Access List Entry** on the Service Account to add Open Compliance's outbound egress IP/CIDR. Token creation at `POST /api/oauth/token` succeeds from any IP, but Administration API v2 calls return HTTP 403 unless allowlisted.
5. Note the organization's 24-character **Organization ID** under **Organization Settings > General Settings**.

## Roles and why elevated write roles are excluded

| Atlas role (UI / API enum) | Access | Used by |
| --- | --- | --- |
| `Organization Read Only` (`ORG_READ_ONLY`) | Strictly read-only across org and all projects; zero cluster data access | **Recommended default:** covers all 24 strictly read-only tests plus Flex cluster restore job history (`mongodb-atlas-backup-restore-tested`), including org settings, org/project users, API keys, service accounts, Activity Feed events, Atlas Resource Policies, clusters, Flex clusters, `processArgs`, database users, X.509 certificates, IP access lists, KMS bindings, backups, private connectivity, alerts, and project settings |
| `Organization Member` (`ORG_MEMBER`) + `Project Read Only` (`GROUP_READ_ONLY`) | Narrower read-only alternative scoped to explicitly assigned projects | Single-project deployments that do not grant org-wide project visibility. Cannot read `/orgs/{orgId}/serviceAccounts` (requires `ORG_READ_ONLY`), causing Service Account checks to report `insufficient_evidence` (`missing_permission`) |

Open Compliance **deliberately excludes** controls whose Atlas Administration API v2 read endpoints require write-capable elevated roles (`Organization Owner` / `ORG_OWNER` or `Project Owner` / `GROUP_OWNER`). Evidence offered only through a write-capable path stays manual evidence:

- **Database auditing configuration** (`GET /groups/{groupId}/auditLog`, requires `Project Owner`) — upload manual audit configuration export.
- **Federated SSO / SAML / OIDC configuration** (`GET /orgs/{orgId}/federationSettings/*`, requires `Organization Owner`) — upload manual Federation Management Console evidence.
- **External log and event export integrations** (`GET /groups/{groupId}/logIntegrations`, `GET /orgs/{orgId}/logIntegrations`, requires `Project Owner` / `Organization Owner`) — upload manual log export and SIEM retention evidence.
- **Backup Compliance Policy** (`GET /groups/{groupId}/backupCompliancePolicy`, requires `Project Owner`) — upload manual Backup Compliance Policy evidence.
- **Dedicated `M10+` backup restore job history** (`GET /groups/{groupId}/clusters/{clusterName}/backup/restoreJobs`, requires `Project Backup Manager` / `GROUP_BACKUP_MANAGER`) — `mongodb-atlas-backup-restore-tested` evaluates Flex clusters under `ORG_READ_ONLY` and records `insufficient_evidence` with `missing_permission` naming `Project Backup Manager` on `M10+` clusters so operators upload manual DR restore test records instead of granting restore-capable credentials.

## Deployment environment variables

For server configuration instead of the form, add to `.env` (and mount the secret files read-only by UID 10001; with Docker Compose, layer `deploy/compose/mongodb-atlas.yaml` alongside `compose.encryption-secret.yaml`). `OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE` is required and validated at startup as a readable regular file within 4 KiB; the `connect` request never carries the client secret, and `clientId` cannot contain `:` (RFC 7617 section 2):

On a server set up with `scripts/setup.sh` the secret is there already: leave out `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE`, because another file would hide the one in use.

```sh
OPEN_COMPLIANCE_MONGODB_ATLAS_WORKSPACE=default
OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE=/secure/open-compliance/encryption-secret
OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE=/secure/open-compliance/mongodb-atlas-client-secret
# Optional public ID defaults (can also be supplied on POST /api/connectors/mongodb-atlas/connect):
OPEN_COMPLIANCE_MONGODB_ATLAS_ORG_ID=<24-char Atlas Organization ID>
OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_ID=<Service Account Client ID>
```

The connector refuses to start in public demo mode, without `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE`, or without a readable regular `OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE`.

## Connect, verify, schedule, and disconnect

1. **Connect (`POST /api/connectors/mongodb-atlas/connect`):** Provide `orgId` and `clientId` (if not set in environment defaults) plus optional rule `parameters` — never a raw `clientSecret` in the request body. Open Compliance reads the client secret saved in the form or in `OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE`, exchanges the Service Account credentials at `POST https://cloud.mongodb.com/api/oauth/token` for a 1-hour Bearer token, verifies `GET /api/atlas/v2/orgs/{orgId}`, seals the secret bound to `(workspace_id, org_id)`, marks the connector connected in the inventory, and records `mongodb_atlas_connected`.
2. **Verify (`POST /api/connectors/mongodb-atlas/verify`):** Re-exchanges the sealed secret and checks `GET /api/atlas/v2/orgs/{orgId}` without holding a database transaction across network calls.
3. **Run now (`POST /api/connectors/mongodb-atlas/runs`) and Schedule (`POST /api/connectors/mongodb-atlas/schedule`):** Acquires an exclusive lease in `mongodb_atlas_check_schedules`, caches `GET /api/atlas/v2/orgs/{orgId}/settings` once per run (respecting Atlas's 10-cap / 5-per-60s bucket), reads the latest shared workspace HR roster (`hr_rosters`) for `mongodb-atlas-leavers-removed`, enumerates projects and clusters (`/clusters` + `/flexClusters` with per-resource `Accept: application/vnd.atlas.<yyyy-mm-dd>+json` headers), records all 25 check results and an offline-replayable receipt, and releases the lease.
4. **Disconnect (`POST /api/connectors/mongodb-atlas/disconnect` or `POST /api/connectors/inventory/mongodb_atlas/disconnect`):** Deletes the sealed connection row and the settings typed in the app, disables the schedule, marks the inventory disconnected, resets health to `not_configured`, and records `mongodb_atlas_disconnected`. Earlier checks and receipts remain readable.

## Cluster tier gates (`M0` / Flex vs `M10+` Dedicated)

Atlas restricts several security features to `M10+` dedicated clusters. Open Compliance **never fails** a Free (`M0`) or Flex cluster for features unavailable on its tier; instead, it records `insufficient_evidence` with `out_of_licence`:

- **`processArgs` (TLS floor, custom ciphers, server-side JavaScript, `noTableScan`):** `M10+` dedicated only (`mongodb-atlas-tls-min-version-and-ciphers`, `mongodb-atlas-cluster-hardening-process-args`). Default TLS 1.2+ remains always on across all tiers.
- **CMK Encryption at Rest and KMS private networking:** `M10+` dedicated only (`mongodb-atlas-cmk-encryption-at-rest`, `mongodb-atlas-cmk-private-networking`). Default AES-256 volume encryption remains always on across all tiers.
- **Private Endpoints and VPC Peering:** `M10+` dedicated only (`mongodb-atlas-private-connectivity`).
- **Continuous Cloud Backups (PITR) and custom retention schedules:** `M10+` dedicated only (`mongodb-atlas-backup-pitr-and-retention`; on Atlas Infinite, continuous PITR always runs with an included 24-hour window, while cross-region snapshot copy is unsupported during public preview and yields `insufficient_evidence` with `out_of_licence`).
- **Cloud Backups (`mongodb-atlas-cloud-backups-enabled`):** Applies to `M10+` dedicated clusters (including Atlas Infinite's always-on 24-hour continuous backup window even when `backupEnabled` is `false` for Additional Backup Retention) and Flex clusters older than 24 hours; Free (`M0`) clusters without the optional paid backup add-on (private preview) yield `insufficient_evidence` (`out_of_licence`).

**Database user authentication (`mongodb-atlas-database-users-auth-method`):** Evaluated across **Free (`M0`), Flex, and `M10+` projects alike**, because Free and Flex clusters support passwordless `$external` authentication via X.509 Certificates and AWS IAM (only Workforce/Workload OIDC requires `M10+` dedicated clusters running MongoDB `7.0.11+`, while LDAP is password-based directory authentication requiring `M10+` and deprecated starting in MongoDB 8.0).
