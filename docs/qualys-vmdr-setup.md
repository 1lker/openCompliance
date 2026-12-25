# Qualys VMDR setup

The full guide to the Qualys VMDR connector: the read-only API user, paging and error handling, deployment settings, the schedule and findings in the vulnerabilities register.

The Qualys VMDR connector reads host inventory (`GET /api/2.0/fo/asset/host/?action=list&truncation_limit=1000&details=Basic`) and host VM detections (`GET /api/2.0/fo/asset/host/vm/detection/?action=list&truncation_limit=1000&show_qds=1&show_results=0&status=New,Active,Re-Opened,Fixed`) from one configured official Qualys regional platform pod using read-only **Reader** API credentials (`Authorization: Basic` + `X-Requested-With: Open Compliance`). Each run evaluates two automated checks:

- **In-scope hosts recently scanned by Qualys VMDR** (`qualys-vmdr.hosts-scanned@1`)
- **Critical and high Qualys VMDR findings fixed within deadline** (`qualys-vmdr.critical-high-within-sla@1`)

Each run also syncs open Confirmed and Potential detections (`New`, `Active`, `Re-Opened`, mapped by Qualys Detection Score `QDS` 90–100 / 70–89 / 40–69 / 1–39, falling back to Qualys `SEVERITY` 5 / 4 / 3 / 1–2; skipping `Info`, `Information Gathered`, and `Practice`) across the platform pod into Open Compliance's single vulnerabilities register (`vulnerabilities`).

Open Compliance issues strictly HTTP `GET` requests with redirects disabled (`Policy::none()`), writes nothing to Qualys, parses XML with a fail-closed zero-dependency reader that ignores Qualys's standard external prolog `<!DOCTYPE ... SYSTEM "...">` without fetching external URLs while rejecting internal DTD subsets (`[...]`) and any `<!ENTITY`/`<!ELEMENT`/`<!ATTLIST`/`<!NOTATION` declarations (XXE protection), never persists raw XML responses, and stores an offline-replayable receipt per run.

## Requirements

- **Official regional platform pod (`OPEN_COMPLIANCE_QUALYS_VMDR_PLATFORM`):** Open Compliance accepts only Qualys's 13 official regional platform pods (case-insensitive, normalized to uppercase; no custom URLs):

| Platform (`OPEN_COMPLIANCE_QUALYS_VMDR_PLATFORM`) | Official API origin |
| --- | --- |
| `US1` | `https://qualysapi.qualys.com` |
| `US2` | `https://qualysapi.qg2.apps.qualys.com` |
| `US3` | `https://qualysapi.qg3.apps.qualys.com` |
| `US4` | `https://qualysapi.qg4.apps.qualys.com` |
| `EU1` | `https://qualysapi.qualys.eu` |
| `EU2` | `https://qualysapi.qg2.apps.qualys.eu` |
| `EU3` | `https://qualysapi.qg3.apps.qualys.it` |
| `IN1` | `https://qualysapi.qg1.apps.qualys.in` |
| `CA1` | `https://qualysapi.qg1.apps.qualys.ca` |
| `AE1` | `https://qualysapi.qg1.apps.qualys.ae` |
| `UK1` | `https://qualysapi.qg1.apps.qualys.co.uk` |
| `AU1` | `https://qualysapi.qg1.apps.qualys.com.au` |
| `KSA1` | `https://qualysapi.qg1.apps.qualys.sa` |

- **Public demo:** In public demo mode, in approval example mode, or when a Qualys VMDR setting is refused, only the Qualys VMDR connector stays off and the startup log names the reason while the server and other connectors keep running.

## Create a narrowest read-only `Reader` API user

A [Manager, User Administrator or Unit Manager](https://docs.qualys.com/en/vmdr/latest/user_accounts/win_user.htm) can add the user in VM/VMDR.

1. Go to [**Users** > **Users** > **New** > **User**](https://docs.qualys.com/en/admin/portal/latest/user/add_new_user_from_vm.htm) and create a dedicated user with the **`Reader`** role and **API access enabled**, scoped to all in-scope asset groups or tags.
2. Open the [registration email](https://docs.qualys.com/en/vm/qweb-all-api/mergedProjects/qapi-user/users/user_registration.htm) for the new account. For API-only access, use the platform URL and the account’s credentials with HTTP Basic authentication to [accept the Qualys license agreement via `/msp/acceptEULA.php`](https://docs.qualys.com/en/vm/qweb-all-api/mergedProjects/qapi-user/users/accept_eula.htm) before connecting. This completes the first login and activates the account. If the account has web access, sign in and complete the **First Login** form instead. Set a password if prompted.
3. Store the username and password in two separate regular server-side files (see [Connect the server](#connect-the-server)).

> **Critical role warning — NEVER use `Auditor` (and never use `Scanner`, `Unit Manager`, or `Manager`):**
> - **NEVER assign the Qualys `Auditor` role.** Qualys's official VM API documentation explicitly states that *"Auditors have no permission to view VM scanned hosts."* An `Auditor` user fails with HTTP `403` or Qualys XML error code `1901` (`missing_permission`) and produces `insufficient_evidence` rather than host inventory or detections.
> - **NEVER assign `Scanner`, `Unit Manager`, or `Manager`** — those roles hold write/scan/admin privileges unnecessary for Open Compliance.
> - Use strictly **`Reader`** with API access enabled.

### Required read-only role and why each endpoint is read

| Qualys role / permission | Endpoints read | Why Open Compliance needs it |
| --- | --- | --- |
| `Reader` with API access enabled (scoped to all in-scope hosts; **never `Auditor`**) | `GET /api/2.0/fo/asset/host/?action=list&truncation_limit=1000&details=Basic` | Lists every host in scope with ID, IP, DNS, NetBIOS, OS, tracking method, and scan timestamps (`LAST_VM_SCANNED_DATE`, `LAST_VM_AUTH_SCANNED_DATE`, `LAST_VULN_SCAN_DATETIME`). |
| `Reader` with API access enabled (scoped to all in-scope hosts; **never `Auditor`**) | `GET /api/2.0/fo/asset/host/vm/detection/?action=list&truncation_limit=1000&show_qds=1&show_results=0&status=New,Active,Re-Opened,Fixed` | Lists per-host Confirmed and Potential detections (omitting verbose `<RESULTS>` scanner blobs via `show_results=0`) with `UNIQUE_VULN_ID`, `QID`, `SEVERITY`, `QDS`, `STATUS`, `FIRST_FOUND_DATETIME`, `LAST_FOUND_DATETIME`, `LAST_FIXED_DATETIME`, `IS_IGNORED`, `IS_DISABLED`, and detection-side host scan timestamps (`LAST_SCAN_DATETIME`, merged to keep the latest scan timestamp per host). |

## Pagination, XML hardening, and error classification

- **Same-origin pagination (`CODE 1980`):** Qualys paginates truncated XML responses via `<WARNING><CODE>1980</CODE><URL>...</URL></WARNING>`. Before following any next-page URL, Open Compliance parses it and verifies exact scheme, host, port, and exact endpoint path (`/api/2.0/fo/asset/host/` or `/api/2.0/fo/asset/host/vm/detection/`), rejects cross-origin or duplicate/looping URLs, caps pages at `MAX_PAGES = 500` (`pagination_gap`), and caps every response body at `8 MiB` (`OPEN_COMPLIANCE_CONNECTOR_RESPONSE_MAX_BYTES`).
- **Fail-closed XML parser:** Allows and ignores at most one bare external prolog `<!DOCTYPE <NAME> SYSTEM "<url>">` before the root element (never fetching external URLs) while skipping `<!--...-->` comments and `<![CDATA[...]]>` sections. Any internal DTD subset (`[...]`), post-root `<!DOCTYPE`, `<!ENTITY`/`<!ELEMENT`/`<!ATTLIST`/`<!NOTATION` declaration outside CDATA/comments, nesting deeper than 64 elements, or malformed/unclosed tags is rejected immediately as `source_unavailable` (`insufficient_evidence`).
- **Upstream ignores & disabled flags:** Qualys `IS_IGNORED=1` is recorded as informational audit metadata (`upstream_ignored = true` in `/vulnerabilities` with `upstream_ignored` / `upstream_unignored` history transitions) and **never** waives SLA without an approved Open Compliance dual-control `accepted` (unexpired) or `false_positive` disposition. `IS_DISABLED=1` is similarly informational only and never suppresses SLA or register sync.
- **Error classification:**
  - HTTP `401` or Qualys authentication XML error -> `credentials_refused`, health `revoked`.
  - HTTP `403` or Qualys XML error code `1901` / permission text (including `Auditor` role refusal) -> `insufficient_evidence` (`missing_permission`), health `degraded`, naming `Reader (API access; never Auditor)`.
  - HTTP `409 Conflict` (with `X-RateLimit-ToWait-Sec` and/or XML error codes `1960`/`1965`) or HTTP `429` -> bounded retries respecting `X-RateLimit-ToWait-Sec`, standard rate-limit headers, and exponential backoff; exhaustion records `insufficient_evidence` (`rate_limit`), health `degraded`.
  - HTTP `5xx`, timeout, malformed XML, forbidden internal DTD/ENTITY payload, or cross-origin pagination URL -> `insufficient_evidence` (`source_unavailable`), health `degraded`.

## Connect the server

Store the Qualys `Reader` API username and password in two separate regular server-side files outside the repository, readable only by UID `10001` (mode `0400` or `0600`), and mount them read-only.

### Secret hygiene guarantee

- Open Compliance reads both files fresh on every run via `secret_file::read` (`O_NOFOLLOW | O_NONBLOCK`, regular file `<= 64 KiB`), validates no `:` in username and no CR/LF/NUL in either credential, encodes `Authorization: Basic ...` into a sensitive `RedactedHeaderToken`, and immediately wipes intermediate strings and buffers with volatile writes.
- Neither credential nor either host filesystem path is ever logged, printed in `Debug`, returned in HTTP responses, stored in PostgreSQL, or written to `SetupCheck`, `Receipt`, or exported portable check bundles. A secret entered in the app's form is kept encrypted in the database instead, and the browser never gets it back.

### Deployment settings

| Setting | Required | Value |
| --- | --- | --- |
| `OPEN_COMPLIANCE_QUALYS_VMDR_WORKSPACE` | Yes (when enabled) | The private workspace ID that owns the connector (never `demo`). |
| `OPEN_COMPLIANCE_QUALYS_VMDR_PLATFORM` | Yes (when enabled) | Official Qualys regional pod: `US1`, `US2`, `US3`, `US4`, `EU1`, `EU2`, `EU3`, `IN1`, `CA1`, `AE1`, `UK1`, `AU1`, or `KSA1`. |
| `OPEN_COMPLIANCE_QUALYS_VMDR_USERNAME_FILE` | Yes (when enabled) | Path to the regular server-side file holding the Qualys `Reader` API username (`<= 64 KiB`). |
| `OPEN_COMPLIANCE_QUALYS_VMDR_PASSWORD_FILE` | Yes (when enabled) | Path to the regular server-side file holding the Qualys `Reader` API password (`<= 64 KiB`). |

### Docker Compose secret overlay

`compose.yaml` forwards all four `OPEN_COMPLIANCE_QUALYS_VMDR_*` variables. Use `deploy/compose/qualys-vmdr.yaml` to mount both host files read-only at `/run/secrets/qualys_vmdr_username` and `/run/secrets/qualys_vmdr_password`:

```sh
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/qualys-vmdr.yaml run --rm --no-deps app check-deployment
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/qualys-vmdr.yaml up -d
```

`check-deployment` reports `qualysVmdr: configured` when the settings are valid and both credential files are readable regular files holding usable credentials. `check-deployment --live` and **Setup check** run `qualys_vmdr_connection` and `qualys_vmdr_workspace` without printing credentials or paths.

### API endpoints, schedule, disconnect, and reconnect

All routes require an authenticated workspace operator holding **Workspace administration** (`ADMINISTER`):

- `GET /api/connectors/qualys-vmdr` — read connection state, permissions, parameters, and latest run assessments.
- `POST /api/connectors/qualys-vmdr/runs` — start an asynchronous run (`202 Accepted`; returns `409 qualys_vmdr_run_in_progress` if a run holds the lease, `409 connector_disconnected` if disconnected, `409 collection_paused` if paused).
- `POST /api/connectors/qualys-vmdr/schedule` — save a scheduled interval (`1` to `168` hours, UTC). Connected in the app, the server reads right after the save and then every 24 hours; connected with server settings, nothing runs on a schedule until an operator enables it.
- `POST /api/connectors/inventory/qualys_vmdr/disconnect` / `reconnect` — stop or resume collection while keeping all historical `qualys_vmdr_runs`, checks, receipts, and register rows intact.

## Configure operator test settings

Every Qualys VMDR parameter starts **unset** (`default: None`) under **Tests** > **Settings** (configured independently per rule):

| Setting key | Rule(s) | Meaning | When unset |
| --- | --- | --- | --- |
| `scan_window_days` | Both rules (configured separately on each) | Maximum whole days (`1..=65535`) since an in-scope host's latest scan timestamp before coverage is stale. | `insufficient_evidence` (`setting_not_set`), unless an in-scope host is already proven `never_scanned` or `missing_from_scanner` (`failed`) |
| `critical_days` | `qualys-vmdr.critical-high-within-sla` | Maximum whole days (`1..=65535`) an open critical detection (including upstream-ignored detections, unless accepted or marked false positive in Open Compliance) may remain open from `FIRST_FOUND_DATETIME`. | `insufficient_evidence` (`setting_not_set`) when an SLA-counted open critical detection exists (unless a high detection is already proven overdue -> `failed`) |
| `high_days` | `qualys-vmdr.critical-high-within-sla` | Maximum whole days (`1..=65535`) an open high detection (without active Open Compliance disposition) may remain open from `FIRST_FOUND_DATETIME`. | `insufficient_evidence` (`setting_not_set`) when an SLA-counted open high detection exists (unless a critical detection is already proven overdue -> `failed`) |
| `in_scope_hosts` | Both rules (configured separately on each) | Optional list of host IDs, IPv4/IPv6 addresses, DNS names, or NetBIOS names (up to 256 chars each, matched case-insensitively). Unmatched entries fail as `missing_from_scanner`. | Every listed host on the platform pod is in scope |

## Vulnerabilities register integration and offline replay

Inside each run's write transaction, Open Compliance feeds every open (`New`, `Active`, `Re-Opened`) Confirmed or Potential `critical`, `high`, `medium`, and `low` detection across the entire platform pod into `/vulnerabilities` (`scanner_name = 'Qualys VMDR'`, `external_key = qualys_vmdr:{platform}:{host_id}:{unique_vuln_id}` or `qid-{qid}` fallback, capped deterministically at 160 chars). A finding marked `fixed` is reopened, with its due date unchanged, when the scanner reports it as open again: always when a scan had closed it, and otherwise when Qualys's `LAST_FOUND_DATETIME` is later than the closure. Register sync is decoupled from `in_scope_hosts` so narrowing scope never auto-closes out-of-scope hosts' open vulnerabilities; complete-scan auto-closure (`close_missing_on_complete_scan`) runs only when both host and detection listings succeeded with zero gaps and only within prefix `qualys_vmdr:{platform}:`.

Every run stores a normalized receipt in `qualys_vmdr_runs.receipt` (no credentials, paths, or raw XML) that replays deterministically offline (`Receipt::replay`), and records two fixed-size portable check bundles (`<= 64 KiB`) verified offline with `open-compliance-api verify-connector-check`.
