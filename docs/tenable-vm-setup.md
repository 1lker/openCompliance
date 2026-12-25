# Tenable Vulnerability Management setup

The Tenable Vulnerability Management connector reads configured scan definitions (`GET /scans`), full asset inventory exports (`POST /assets/v2/export`, status polling, and chunk downloads), and vulnerability exports (`POST /vulns/export`, status polling, and chunk downloads) from Tenable's official cloud REST API using read-only API keys (`X-ApiKeys`). Each run evaluates two automated checks:

- **In-scope assets recently scanned by Tenable VM** (`tenable-vm.assets-scanned@1`)
- **Critical and high Tenable VM findings fixed within deadline** (`tenable-vm.critical-high-within-sla@1`)

Each run also syncs open vulnerability findings (`OPEN` and `REOPENED`, severities `critical`, `high`, `medium`, and `low`, excluding `info`) across the deployment into Open Compliance's single vulnerabilities register (`vulnerabilities`) while preserving immutable policy due dates, sticky late-closure history, and dual-control risk acceptance and false-positive workflows.

Open Compliance never launches scans, modifies assets, edits tags, or writes anything to Tenable VM. HTTP redirects are disabled (`Policy::none()`), requests go strictly to the configured official Tenable origin, raw plugin `output` blobs are never persisted, and every run stores an offline-replayable receipt.

## Requirements

- **Official cloud deployment origin:** Open Compliance accepts only Tenable's two official cloud origins (no custom base URLs, eliminating SSRF):

| Deployment (`OPEN_COMPLIANCE_TENABLE_VM_DEPLOYMENT`) | Official API origin |
| --- | --- |
| `cloud` (default when unset) | `https://cloud.tenable.com` |
| `fedcloud` | `https://fedcloud.tenable.com` |

- **Public demo:** In public demo mode, in approval example mode, or when a Tenable VM setting is refused, only the Tenable VM connector stays off and the startup log names the reason while the server and other connectors keep running.
- **Standalone Nessus Professional is not supported:** Standalone Nessus Professional does not expose Tenable's cloud export API; operators can use Open Compliance's CSV vulnerability import instead.

## Create narrowest read-only API keys

A Tenable Vulnerability Management administrator performs these steps once in the Tenable portal:

1. Create a dedicated read-only service user assigned the **`Basic [16]`** role:
   - Grant **`Can View`** permission on **`All Assets`** (required for asset and vulnerability exports).
   - Grant **`Can View [16]`** permission on in-scope scans (required for `GET /scans` supplemental scan history).
   - **Custom-role equivalent:** If your organization uses custom roles, grant only `VM.VM_EXPLORE.VM_EXPLORE.EXPORT` and `VM.VM_SCAN.VM_SCAN.READ` scoped to `All Assets`.
   - **FedRAMP GovCloud caveat (`fedcloud`):** [Tenable requires **`Administrator [64]`** for `POST /assets/v2/export` on FedRAMP GovCloud](https://developer.tenable.com/reference/export-assets-v2). On `fedcloud`, if `Basic [16]` returns HTTP `403` on `/assets/v2/export`, `tenable-vm.assets-scanned@1` fails closed (`insufficient_evidence`, `missing_permission`) while any proven overdue critical or high finding observed from `/vulns/export` still fails `tenable-vm.critical-high-within-sla@1`.
2. Generate API keys (**Access Key** and **Secret Key**) for that user and copy each key into its own regular server-side file (see [Connect the server](#connect-the-server)).

### Required read-only permissions and why each is needed

| Tenable VM role / permission | Endpoints read | Why Open Compliance needs it |
| --- | --- | --- |
| `Basic [16]` + `Can View` on `All Assets` (or custom `VM.VM_EXPLORE.VM_EXPLORE.EXPORT`; FedRAMP `Administrator [64]` for `/assets/v2/export`) | `POST /assets/v2/export`, `GET /assets/export/{export_uuid}/status`, `GET /assets/export/{export_uuid}/chunks/{chunk_id}`, `POST /vulns/export`, `GET /vulns/export/{export_uuid}/status`, `GET /vulns/export/{export_uuid}/chunks/{chunk_id}` | Exports every in-scope host, network, container, and cloud asset with its latest scan timestamps (`last_authenticated_scan_date`, `last_licensed_scan_date`, `last_scan_time`) and every `OPEN`, `REOPENED`, and `FIXED` vulnerability finding (`critical`, `high`, `medium`, `low`) with `first_found`, `last_fixed`, CVEs, CVSS3, and VPR (`vpr.score` / `vpr_score`). |
| `Basic [16]` + `Can View [16]` on Scans (or custom `VM.VM_SCAN.VM_SCAN.READ`) | `GET /scans` | Reads configured scan definitions and recent scan history for supplemental run context. A `/scans`-only `403` is recorded cleanly as a missing permission without blocking asset or vulnerability export checks when both exports succeed. |

> **Security warning — NEVER grant write roles on commercial `cloud`:**
> - Never grant `Scan Operator [24]`, `Standard [32]`, `Scan Manager [40]`, or `Administrator [64]` on commercial `cloud.tenable.com` (only FedRAMP GovCloud `fedcloud` requires `Administrator [64]` for `/assets/v2/export` due to Tenable's documented platform restriction).

## Export flow, bounds, and error classification

- **Read-only export initiation:** Although Tenable's asynchronous export API uses `POST /assets/v2/export` (`{"chunk_size": 1000}`) and `POST /vulns/export` (`{"num_assets": 500, "include_unlicensed": true, "filters": {"severity": ["critical", "high", "medium", "low"], "state": ["OPEN", "REOPENED"], "since": …}}`, then the same with `"state": ["FIXED"]` and no `since`), these calls only initiate read-only data exports and never modify Tenable state.
- **How far back:** Open and reopened findings are read over the last 730 days, because without `since` Tenable leaves out every finding a scan did not find in the last 30 days. Fixed findings keep Tenable's own 30 days.
- **Safety bounds:** Export UUIDs returned by Tenable are validated as path-safe `[A-Za-z0-9-]` tokens before polling status or downloading chunks; chunk downloads are bounded by `MAX_PAGES = 500` and `MAX_RESPONSE_BODY_BYTES = 8 MiB` (configurable via `OPEN_COMPLIANCE_CONNECTOR_RESPONSE_MAX_BYTES`); polling is bounded by the run lease deadline.
- **Independent per-endpoint errors:** `/scans`, `/assets/v2/export`, and `/vulns/export` record errors independently (short-circuiting remaining calls only on HTTP `401` or unreadable secret files).
  - HTTP `401` -> `credentials_refused`, health `revoked`.
  - HTTP `403` -> `insufficient_evidence` (`missing_permission`), health `degraded`, naming the exact missing Tenable permission.
  - HTTP `429` -> bounded retries respecting rate-limit headers/backoff; exhaustion records `insufficient_evidence` (`rate_limit`), health `degraded`.
  - Export status `ERROR`/`CANCELLED`, any export reporting non-empty `chunks_failed` or `chunks_cancelled` (including when `status` is `FINISHED` or `PROCESSING`), a `FINISHED` status omitting `chunks_available`, malformed JSON, HTTP `5xx`, timeout, or body over limit -> `insufficient_evidence` (`source_unavailable`), health `degraded`, and `scan_complete = false` so no open register findings are auto-closed.
  - More than 500 chunks -> `insufficient_evidence` (`pagination_gap`), health `degraded`.

## Connect the server

Store the Tenable VM access key and secret key in two separate regular server-side files outside the repository, readable only by UID `10001` (mode `0400` or `0600`), and mount them read-only.

### Secret hygiene guarantee

- Open Compliance reads both files fresh on every run via `secret_file::read` (`O_NOFOLLOW | O_NONBLOCK`, regular file `<= 64 KiB`), formats `X-ApiKeys: accessKey=<access>; secretKey=<secret>` inside a sensitive `RedactedHeaderToken`, and wipes secret bytes with volatile writes on drop.
- Neither key nor either host filesystem path is ever logged, printed in `Debug`, returned in HTTP responses, stored in PostgreSQL, or written to `SetupCheck`, `Receipt`, or exported portable check bundles. A secret entered in the app's form is kept encrypted in the database instead, and the browser never gets it back.

### Deployment settings

| Setting | Required | Value |
| --- | --- | --- |
| `OPEN_COMPLIANCE_TENABLE_VM_WORKSPACE` | Yes (when enabled) | The private workspace ID that owns the connector (never `demo`). |
| `OPEN_COMPLIANCE_TENABLE_VM_ACCESS_KEY_FILE` | Yes (when enabled) | Path to the regular server-side file holding the Tenable VM access key (`<= 64 KiB`). |
| `OPEN_COMPLIANCE_TENABLE_VM_SECRET_KEY_FILE` | Yes (when enabled) | Path to the regular server-side file holding the Tenable VM secret key (`<= 64 KiB`). |
| `OPEN_COMPLIANCE_TENABLE_VM_DEPLOYMENT` | Optional | Official cloud deployment: `cloud` (default, `https://cloud.tenable.com`) or `fedcloud` (`https://fedcloud.tenable.com`). |

### Docker Compose secret overlay

`compose.yaml` forwards all four `OPEN_COMPLIANCE_TENABLE_VM_*` variables. Use `deploy/compose/tenable-vm.yaml` to mount both host key files read-only at `/run/secrets/tenable_vm_access_key` and `/run/secrets/tenable_vm_secret_key`:

```sh
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/tenable-vm.yaml run --rm --no-deps app check-deployment
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/tenable-vm.yaml up -d
```

`check-deployment` reports `tenableVm: configured` when the settings are valid and both key files are readable regular files holding usable keys. `check-deployment --live` and **Setup check** run `tenable_vm_connection` and `tenable_vm_workspace` without printing key values or paths.

### API endpoints, schedule, disconnect, and reconnect

All routes require an authenticated workspace operator holding **Workspace administration** (`ADMINISTER`):

- `GET /api/connectors/tenable-vm` — read connection state, permissions, parameters, and latest run assessments.
- `POST /api/connectors/tenable-vm/runs` — start an asynchronous run (`202 Accepted`; returns `409 tenable_vm_run_in_progress` if a run holds the lease, `409 connector_disconnected` if disconnected, `409 collection_paused` if paused).
- `POST /api/connectors/tenable-vm/schedule` — save a scheduled interval (`1` to `168` hours, UTC). Connected in the app, the server reads right after the save and then every 24 hours; connected with server settings, nothing runs on a schedule until an operator enables it.
- `POST /api/connectors/inventory/tenable_vm/disconnect` / `reconnect` — stop or resume collection while keeping all historical `tenable_vm_runs`, checks, receipts, and register rows intact.

## Configure operator test settings

Every Tenable VM parameter starts **unset** (`default: None`) under **Tests** > **Settings** (configured independently per rule):

| Setting key | Rule(s) | Meaning | When unset |
| --- | --- | --- | --- |
| `scan_window_days` | Both rules (configured separately on each) | Maximum whole days (`1..=65535`) since an in-scope asset's latest scan timestamp before coverage is stale. | `insufficient_evidence` (`setting_not_set`), unless an in-scope asset is already proven `never_scanned` or `missing_from_scanner` (`failed`) |
| `critical_days` | `tenable-vm.critical-high-within-sla` | Maximum whole days (`1..=65535`) an open critical finding (without active Open Compliance `accepted` or `false_positive` disposition) may remain open from `first_found`. | `insufficient_evidence` (`setting_not_set`) when an SLA-counted open critical finding exists (unless a high finding is already proven overdue -> `failed`) |
| `high_days` | `tenable-vm.critical-high-within-sla` | Maximum whole days (`1..=65535`) an open high finding (without active Open Compliance disposition) may remain open from `first_found`. | `insufficient_evidence` (`setting_not_set`) when an SLA-counted open high finding exists (unless a critical finding is already proven overdue -> `failed`) |
| `in_scope_assets` | Both rules (configured separately on each) | Optional list of asset UUIDs, FQDNs, hostnames, or IPv4/IPv6 addresses (up to 256 chars each, matched case-insensitively). Unmatched entries fail as `missing_from_scanner`. | Every exported asset in the deployment is in scope |

## Vulnerabilities register integration and offline replay

Inside each run's write transaction, Open Compliance feeds every open (`OPEN`/`REOPENED`) `critical`, `high`, `medium`, and `low` finding across the entire deployment into `/vulnerabilities` (`scanner_name = 'Tenable VM'`, `external_key = tenable_vm:{deployment}:{asset_uuid}:{plugin_id}[:{port}/{protocol}]`, capped deterministically at 160 chars). A finding marked `fixed` is reopened, with its due date unchanged, when the scanner reports it as open again: always when a scan had closed it, and otherwise when Tenable's `last_found` is later than the closure. Register sync is decoupled from `in_scope_assets` so narrowing scope never auto-closes out-of-scope assets' open vulnerabilities; complete-scan auto-closure (`close_missing_on_complete_scan`) runs only when both asset and vulnerability exports succeeded with zero gaps and only within prefix `tenable_vm:{deployment}:`.

Every run stores a normalized receipt in `tenable_vm_runs.receipt` (no keys, paths, or raw plugin `output`) that replays deterministically offline (`Receipt::replay`), and records two fixed-size portable check bundles (`<= 64 KiB`) verified offline with `open-compliance-api verify-connector-check`.
