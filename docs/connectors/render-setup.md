# Render setup

The Render connector reads one Render workspace through a fine-grained, workspace-scoped
read-only API key (plus an optional read-only Organization Audit log API key on Scale or
Enterprise) and evaluates 29 compliance tests across access control, audit logs, Postgres,
Key Value, services, environments, disks, and log streams. The connector never reads or stores
secrets; however, because Render bundles `View webhooks` (which exposes webhook signing secrets
on `GET /v1/webhooks`) inside `Workspaces > Members, notifications, webhooks, and log and metric streams: Read`,
treat the workspace API key as carrying webhook-secret read authority.

## Connect Render step by step

The **Connect Render** form asks for **API key**, and optionally **Organization ID** with an **Audit log API key** (Scale and Enterprise plans).

1. In the Render Dashboard, open **Account Settings** > **API Keys** > **Create API key** and name the key.
2. Choose fine-grained permissions for your workspace. Choose **Clear all** first. Never choose the **Read only** preset: it can read secrets. Then grant only the rows in [1. Create a fine-grained workspace-scoped API key](#1-create-a-fine-grained-workspace-scoped-api-key).
3. Select **Generate API key** and copy the key. Render shows the full value only once.
4. Optional, on Scale or Enterprise: create an organization audit log key as in [2. Optional: Organization Audit log API key (Scale / Enterprise)](#2-optional-organization-audit-log-api-key-scale--enterprise), and copy your organization ID.
5. In Open Compliance, open **Connectors** > **Render**, choose **Connect Render**, fill the values and choose **Save and connect**.
6. On the **Render** page, choose **Connect Render** once more and pick the workspace. Then run the tests.

On a [shared installation](../self-hosting.md#deployment-mode) the steps are the same. Each workspace connects its own Render workspace with its own keys, and no other workspace can see or use them. An organization ID is saved only together with its audit log key, and both can be added or cleared later. To read another organization, remove the settings and connect again.

Connected looks like this: the **Render** row on **Connectors** reads **Connected** and the tests show results. A feature your plan lacks reads insufficient evidence.

## Security warning: do NOT use the Dashboard "Read only" preset

Render's one-click **Read only** preset exposes plaintext environment variables, secret files,
database passwords, and database export download URLs
([Render guidance](https://render.com/articles/what-a-read-only-render-api-key-can-still-see)).
**Never click the `Read only` preset.** Always click **`Clear all`** first and grant **only**
the minimal `Read` rows below.

By design, this connector **never** reads or stores secrets and **never** calls `GET /v1/webhooks`
(which returns webhook signing secrets), `/connection-info` (database passwords), `/exports` /
`/export` (database dumps), `/env-vars`, or `/secret-files`. Note that Render bundles
`View webhooks` (which exposes `webhook.secret` on `GET /v1/webhooks`) inside
`Workspaces > Members, notifications, webhooks, and log and metric streams: Read`, so the
workspace API key itself carries webhook-secret read authority and must be protected accordingly.

## 1. Create a fine-grained workspace-scoped API key

Open **Account Settings → API Keys → Create API key**
(`https://dashboard.render.com/u/settings?add-api-key`), select your single target Render
workspace, click **`Clear all`**, and grant only these minimal `Read` rows:

| Scoped API key permission row | Required role / plan | Exact reason |
|---|---|---|
| `Workspaces > Members, notifications, webhooks, and log and metric streams: Read` | Any role (`WORKSPACE_VIEWER` on Scale+; `DEVELOPER`/`ADMIN` on Pro+) | Reads workspace owners, team member roster and MFA status, workspace inbound IP rules, and log stream configuration. Render bundles `View webhooks` (`GET /v1/webhooks`, which exposes `webhook.secret`) in this row; the connector never calls `/v1/webhooks`, but treat the key as carrying webhook-secret read authority. |
| `Audit logs > Read workspace audit logs: Read` | `ADMIN` creator (Pro, Scale, or Enterprise) | Reads workspace audit logs over the operator's lookback window (within Render's 90-day retention floor). Omit on Hobby. |
| `Services > Web and private services, static sites, background workers, and cron jobs: Read` | Any role | Reads service inventory, deploy triggers, custom domains, `onrender.com` subdomain policy, static-site HSTS headers, and persistent disks/snapshots. |
| `Postgres > Postgres instances: Read` | Any role | Reads Postgres instances, IP allow lists, PITR recovery status, PostgreSQL major versions, High Availability, and storage autoscaling (and attempts `GET /v1/postgres/{id}/credentials` for credential rotation metadata — no passwords; see note below). |
| `Key Value > Key Value instances: Read` | Any role | Reads Key Value instances, IP allow lists, Valkey/Redis engine versions, and persistence settings. |
| `Projects > Projects and environments: Read` | Any role | Reads projects, environments, protected environment status, network isolation, and environment IP allow lists. |
| `Environment groups > Environment groups: Read` | Any role | Reads non-secret environment group metadata (`environmentId`, `serviceLinks`) without reading variable values or secret files. |

Leave all secret-, credential-, and data-exposing `Read` rows unset:
`Services > Environment variables and secret files`, `Workflows > Workflow secrets`,
`Sandboxes > Sandbox lifecycle and snapshots` (public beta — execution history & credential settings),
`Monitoring > Read resource logs, metrics, events, and export settings` (includes service logs),
`Postgres > Postgres credentials and connection details`, `Postgres > Postgres exports and backups`,
`Key Value > Read Key Value connection details`, `Object storage > Objects and blobs` (early access),
`Build sources > Build-source environment variables and secret files` (limited early access), and
`Environment groups > Environment group variables and secret files` — as well as every `Write`,
`Run`, and `Execute` permission.

> **Note on `/v1/postgres/{id}/credentials`:** Render's API key permissions table separates
> `Postgres > Postgres instances: Read` (*View databases and their configuration*) from
> `Postgres > Postgres credentials and connection details: Read` (*View connection strings and
> credentials*). When Render returns HTTP `403` for `GET /v1/postgres/{id}/credentials` under
> `Postgres > Postgres instances: Read`, only `render-postgres-credential-rotation` reports
> **Insufficient evidence** (`missing_permission`), while connector health, run completeness,
> `Postgres instances: Read` scope status, and all other Postgres checks remain unaffected.
> Do **not** grant `Postgres > Postgres credentials and connection details: Read`, because it
> also exposes plaintext database passwords on `/connection-info`.

> **Note on HR leaver checks:** `render-leavers-removed` and `render-members-linked-to-people`
> read the shared workspace HR roster (`hr_rosters`) recorded by a connected HR connector (such as
> Rippling). Configure `leaverGraceDays` to judge leaver removal timing. A leaver who matches no
> member stays undecided while a member that is not inactive has no email address.

## 2. Optional: Organization Audit log API key (Scale / Enterprise)

For `render-org-audit-logs-active`, an **Org Owner** on a Scale or Enterprise organization can
create a dedicated read-only **Audit log API key** under
**Settings → Audit Logs → Audit Log API Keys → Create API key** after selecting the organization
from the workspace menu. Copy the key while it is visible, place it in an
operator-managed regular file on the server, and configure both `OPEN_COMPLIANCE_RENDER_ORG_ID`
and `OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE` below. Render does not expose an organization
discovery endpoint, so `OPEN_COMPLIANCE_RENDER_ORG_ID` must be provided explicitly.

## 3. Deployment environment variables

The Render connector requires private mode (`PUBLIC_DEMO` off), the
server encryption secret (`OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE`, which seals tokens at rest
using HKDF-SHA256 + AES-256-GCM under `Purpose::RenderToken`), and server-side token files
validated at startup as readable regular files within 4 KiB (never passed in HTTP request
bodies). With Docker Compose, layer `deploy/compose/render.yaml` alongside `compose.encryption-secret.yaml`
(to mount the optional Scale/Enterprise Organization Audit log API key, also layer
`deploy/compose/render-org-audit.yaml`, point host `OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE` at your
key file, and set `OPEN_COMPLIANCE_RENDER_ORG_ID`):

| Variable | Required | Purpose |
|---|---|---|
| `OPEN_COMPLIANCE_RENDER_WORKSPACE` | Yes (enables Render) | Private Open Compliance workspace ID that owns this Render connector. |
| `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` | Yes | File holding at least 32 bytes used to seal stored Render tokens at rest. |
| `OPEN_COMPLIANCE_RENDER_TOKEN_FILE` | Yes | Regular server-side file (<= 4 KiB, no trailing symlink) holding the workspace-scoped Render API key. |
| `OPEN_COMPLIANCE_RENDER_ORG_ID` | Optional (paired) | Render organization ID for `render-org-audit-logs-active` (default when `orgId` is omitted on connect; requires `OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE`). |
| `OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE` | Optional (paired) | Regular server-side file (<= 4 KiB, no trailing symlink) holding the Scale/Enterprise read-only Organization Audit log API key. |

## 4. Connect, verify, schedule, and disconnect

1. **Connect (`POST /api/connectors/render/connect`)** — Supply optional `ownerId`, optional
   `plan` (`hobby`, `pro`, `scale`, `enterprise`, `unknown`), optional `orgId` (e.g.
   `{ "ownerId": "...", "plan": "...", "orgId": "org-..." }` when `OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE`
   is configured), and optional rule `parameters` (never the keys themselves). Open Compliance reads the workspace
   key saved in the form or in `OPEN_COMPLIANCE_RENDER_TOKEN_FILE` (and optional organization audit key from
   `OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE`), verifies them against Render, seals them at
   rest in `render_connections`, reconnects the connector inventory, and records `render_connected`.
2. **Verify (`POST /api/connectors/render/verify`)** — Re-verifies the sealed key(s) against
   Render and updates connector health to `verified`.
3. **Run now (`POST /api/connectors/render/runs`)** — Claims the run lease, collects all
   non-secret metadata and the latest HR roster without holding a database transaction, records
   all 29 checks with an offline-replayable receipt, and releases the lease.
4. **Schedule (`POST /api/connectors/render/schedule`)** — Enables periodic runs every 1–168
   hours in `render_check_schedules`.
5. **Disconnect (`POST /api/connectors/render/disconnect` or `POST /api/connectors/inventory/render/disconnect`)** — Deletes sealed tokens from
   `render_connections` and the keys typed in the app from `connector_settings`, disables the
   schedule, marks the connector disconnected in `connector_inventory`, resets health to
   `not_configured`, and records `render_disconnected`.
   Revoke the API key(s) in the Render Dashboard afterwards (Render has no API revocation
   endpoint).

## 5. Plan gating (Hobby, Pro, Scale, Enterprise)

Because `GET /v1/owners/{ownerId}` does not return the workspace billing plan tier, operators may
declare `plan` when connecting. Every plan-gated capability evaluates to **Insufficient evidence**
with reason `out_of_licence` — **never** `failed` — when the required tier is absent or
unconfirmed:

- **Hobby:** Single-user workspace; workspace audit logs, multi-member roster rules, and
  cross-environment network isolation report `out_of_licence`.
- **Pro:** Unlocks multi-member team rosters, workspace audit logs (≥90 days), 7-day paid
  Postgres PITR, per-resource log-stream drop overrides, and cross-environment network isolation.
  Organization audit logs and web/static inbound IP rules remain `out_of_licence`.
- **Scale / Enterprise:** Unlocks organizations, organization audit logs (≥90 days), and
  workspace/environment/service inbound IP rules for web services and static sites.
- **Compute plans:** Free Postgres (no PITR/HA/autoscaling), sub-1-CPU / PG <13 / unconfirmed
  `custom` Postgres (no HA), legacy fixed-storage Postgres (no storage autoscaling), Free
  Key Value (in-memory only, no disk persistence), and Free services without disks all report
  `out_of_licence`.
