# Microsoft Intune setup

The Microsoft Intune connector reads managed device inventory, compliance policy device statuses, and Microsoft Defender protection states from one standalone Microsoft Intune tenant through a read-only Microsoft Entra app registration over Microsoft Graph `v1.0`. Each run evaluates four checks — disk encryption (`microsoft-intune.disk-encryption`), Windows anti-malware compliance policy (`microsoft-intune.antimalware-policy`), Microsoft Defender protection state (`microsoft-intune.defender-protection-state`), and Microsoft Defender Tamper Protection (`microsoft-intune.defender-tamper-protection`) — and stores a receipt that replays offline. It sends only Microsoft Graph `v1.0` `GET` requests, never calls Graph `beta`, writes nothing to Microsoft Entra or Intune, and never requests BitLocker or FileVault recovery keys.

## Requirements

- **Standalone Microsoft Intune licence:** Every Microsoft Graph Intune API requires an active Microsoft Intune licence in the tenant. Standalone Intune only is supported; Configuration Manager (hybrid / SCCM) managed devices are not supported by Microsoft Graph Intune MDM APIs and are marked out of scope.
- **Public demo:** Because the connector holds provider credentials, the server refuses to start it in public demo mode.

## Create a read-only Microsoft Entra app registration

A Microsoft Entra administrator performs these steps once in the Microsoft Entra admin center:

1. Go to **Entra ID** > **App registrations** > **New registration**.
2. Name the registration (for example `Open Compliance Intune Read-Only`), select **Single tenant only - `<your tenant>`**, leave the redirect URI blank, and register it.
3. Record the **Directory (tenant) ID** and **Application (client) ID** (both GUIDs).
4. Go to **API permissions** > **Add a permission** > **Microsoft Graph** > **Application permissions** and add **only** the two read-only permissions below. Remove any default delegated `User.Read` permission if unused.

| Permission | Graph `v1.0` endpoints called | Why the connector needs it | Licence |
| --- | --- | --- | --- |
| `DeviceManagementManagedDevices.Read.All` | `GET /v1.0/deviceManagement/managedDevices` and `GET /v1.0/deviceManagement/managedDevices/{id}/windowsProtectionState` | Reads managed device metadata, disk encryption status (`isEncrypted`), last sync time (`lastSyncDateTime`), owner type, OS/version, and per-device Windows Defender protection state (`malwareProtectionEnabled`, `realTimeProtectionEnabled`, `tamperProtectionEnabled`, `signatureUpdateOverdue`, `productStatus`, `lastReportedDateTime`). | Active standalone Microsoft Intune licence |
| `DeviceManagementConfiguration.Read.All` | `GET /v1.0/deviceManagement/deviceCompliancePolicies`, `GET /v1.0/deviceManagement/deviceCompliancePolicies/{id}/deviceStatuses`, and `GET /v1.0/deviceManagement/deviceCompliancePolicies/{id}/deviceSettingStateSummaries` | Lists Intune device compliance policies and reads per-device compliance statuses and per-setting compliance summaries for operator-selected Windows anti-malware compliance policies. Also reads `GET /v1.0/deviceManagement/deviceCompliancePolicySettingStateSummaries` and, for the inactivity lock, firewall and antivirus settings, `/{id}/deviceComplianceSettingStates`, to show them for each device in **People > Devices**. A setting no compliance policy asks for reads as not reported. | Active standalone Microsoft Intune licence |

> **Read-only permissions only:** Never grant `DeviceManagementManagedDevices.ReadWrite.All`, `DeviceManagementConfiguration.ReadWrite.All`, or any BitLocker/FileVault recovery-key permission (such as `BitlockerKey.Read.All`). The connector never writes to Intune and never collects recovery keys.

5. Select **Grant admin consent for \<tenant\>** so both application permissions show **Granted**.
6. Under **Certificates & secrets**, create **one** credential:
   - **Client certificate (recommended):** Upload an X.509 RSA certificate (public key only) to Entra and keep a PEM file containing both the matching RSA private key and X.509 certificate on the server. The connector signs client assertions with `PS256` and the `x5t#S256` certificate thumbprint. Non-RSA private keys (such as EC keys) are refused (`not_rsa_key`).
   - **Client secret:** Create a client secret and copy its **Value** (not its Secret ID) into a server-side secret file. Track its expiration date so you can rotate the file before it expires.

If a required permission is missing or lacks admin consent, Microsoft Graph returns HTTP `403`, the affected check records `insufficient_evidence` (never a pass), and both the connection status and check observations explicitly name the missing permission.

## Connect the server

Place the client secret or certificate PEM in a server-side file readable only by the application container user (UID `10001`), mounted read-only outside the repository. The server reads the file on each run start, so rotating a secret or certificate file requires no restart. Client secrets, certificate private keys, client assertions, and OAuth bearer tokens are never logged, returned in API responses, or written into receipts, and a secret or key read from a server file is never stored in PostgreSQL. BitLocker and FileVault recovery keys are never requested from Microsoft, so they are never stored either. A secret entered in the app's form is kept encrypted in the database instead, and the browser never gets it back.

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_INTUNE_WORKSPACE` | The private workspace ID that owns the connector. |
| `OPEN_COMPLIANCE_INTUNE_TENANT_ID` | The Microsoft Entra directory (tenant) ID (GUID). |
| `OPEN_COMPLIANCE_INTUNE_CLIENT_ID` | The Entra app registration application (client) ID (GUID). |
| `OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE` | Path to a server-side file holding the client secret. Set this **or** `OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE`, never both. |
| `OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE` | Path to a server-side PEM file holding the RSA private key and X.509 certificate. Set this **or** `OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE`, never both. |

`compose.yaml` forwards all five `OPEN_COMPLIANCE_INTUNE_*` settings into the `app` service. Use the read-only secret overlay `deploy/compose/intune.yaml` (mounts `OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE` read-only at `/run/secrets/intune_client_secret`) or `deploy/compose/intune-certificate.yaml` (mounts `OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE` read-only at `/run/secrets/intune_client_certificate`):

```sh
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/intune.yaml run --rm --no-deps app check-deployment
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/intune.yaml up -d
```

Replace `deploy/compose/intune.yaml` with `deploy/compose/intune-certificate.yaml` when authenticating with a client certificate PEM. `check-deployment` reports `intune: configured`; `check-deployment --live` and **Setup check** probe `intune_connection` and `intune_workspace` without printing secrets or keys.

### Runs, schedule, and disconnect

- **Read connection:** `GET /api/connectors/intune` returns configuration status, tenant and client IDs, credential type (`client_secret` or `client_certificate`), health state, per-permission grant status from the latest run, current operator parameters, and the latest run's four assessments without calling Microsoft Graph.
- **Run now:** `POST /api/connectors/intune/runs` starts an on-demand collection run (`202 Accepted`). Only one run per workspace can hold the lease at a time (`409 intune_run_in_progress`).
- **Schedule:** Connected in the app, the server reads right after the save and then every 24 hours, and an operator can change that or turn it off. Connected with server settings, nothing runs on a schedule until an operator enables the schedule (`POST /api/connectors/intune/schedule`, interval `1` to `168` hours).
- **Disconnect:** Disconnecting Microsoft Intune in the connector inventory (`POST /api/connectors/inventory/intune/disconnect`) immediately refuses manual runs (`409 connector_disconnected`), stops scheduled runs, refuses enabling the schedule, and discards any in-flight run before recording while preserving earlier checks and receipts.

## Configure operator test settings

Each check's scoping and freshness parameters are configured on that test's **Settings** page under **Tests**. None of these parameters has a universal provider-stated default, so all start unset and leave the affected test at `insufficient_evidence` (naming the missing parameter) until an operator saves them:

| Rule | Setting key | Meaning | Notes and when unset |
| --- | --- | --- | --- |
| All 4 Intune rules | `max_days_since_last_sync` | Maximum whole days since a managed device last synced (`lastSyncDateTime`) or reported policy/Defender status (`lastReportedDateTime`) before its reading is treated as stale. | Starts unset (`insufficient_evidence`). Microsoft's Intune compliance overview defaults the compliance status validity period to **30 days** (configurable **1 to 120 days**) as the nearest provider value, not a device sync limit. |
| All 4 Intune rules | `included_owner_types` | `managedDeviceOwnerType` values counted in scope: any of `company`, `personal`, or `unknown`. | Starts unset (`insufficient_evidence`). Typically `company` for corporate fleets. |
| `microsoft-intune.disk-encryption` | `included_platforms` | Operating system platforms counted in scope: any of `windows`, `macos`, `ios`, `ipados`, `android`, or `linux`. | Starts unset (`insufficient_evidence`). |
| All 4 Intune rules | `excluded_device_ids` | Optional Intune managed device IDs excluded from scope (for example lab or shared test devices). | Optional; leave unset or empty to exclude none. |
| `microsoft-intune.antimalware-policy` | `selected_compliance_policy_ids` | Intune Windows 10/11 compliance policy IDs (`#microsoft.graph.windows10CompliancePolicy`) evaluating at least one active anti-malware or antivirus setting in `deviceSettingStateSummaries`. | Starts unset (`insufficient_evidence`). See the Graph `v1.0` note below. |

> **Microsoft Graph `v1.0` note for `selected_compliance_policy_ids`:** On Microsoft Graph `v1.0`, `windows10CompliancePolicy` does not expose `defenderEnabled`, `rtpEnabled`, `antivirusRequired`, or `signatureOutOfDate` boolean properties (those properties exist only on Graph `beta`). Because Open Compliance uses Graph `v1.0` only, `microsoft-intune.antimalware-policy@2` verifies each selected policy has `@odata.type == "#microsoft.graph.windows10CompliancePolicy"`, evaluates at least one active anti-malware or antivirus setting in `deviceSettingStateSummaries` (`defenderEnabled`, `rtpEnabled`, `signatureOutOfDate`, or `antivirusRequired`), and reports fresh compliant `deviceStatuses`, while `microsoft-intune.defender-protection-state@2` independently verifies live Defender protection flags and `productStatus`. Newly created or newly assigned compliance policies remain `insufficient_evidence` until Intune populates `deviceSettingStateSummaries` after initial device check-in.

## What the four checks decide

Excluded device IDs and Configuration Manager (hybrid / SCCM) managed devices are marked out of scope across all four checks. Recognized non-computer and non-included Intune platforms (`Windows Phone`, `WindowsPhone`, `Windows Mobile`, `WindowsRT`, `ChromeOS`, `visionOS`, `tvOS`, and legacy mobile/embedded OSes documented in Microsoft Graph `deviceType`) are marked out of scope across all four checks (and excluded from Windows computers), while blank or unrecognized `operatingSystem` strings remain `insufficient_evidence` (`platform_unknown`).

- **`microsoft-intune.disk-encryption` (Disk encryption on Intune managed devices):**
  - Evaluates `managedDevice.isEncrypted` across the operator-selected platforms (`windows`, `macos`, `ios`, `ipados`, `android`, `linux`). `managedDevice.isEncrypted` is a platform-reported boolean only and does not distinguish the encryption mechanism (such as BitLocker, FileVault, or third-party encryption), secondary fixed data drives, or recovery-key escrow.
  - **Pass:** All required parameters are set, `managedDevices` completed every page, at least one device is in scope, and every in-scope device reports `isEncrypted = true` with `lastSyncDateTime` within `max_days_since_last_sync`.
  - **Fail:** Any in-scope device reports `isEncrypted = false` within `max_days_since_last_sync`.
  - **Insufficient evidence:** Any required parameter is unset or empty, zero devices match scope, `DeviceManagementManagedDevices.Read.All` is missing, credentials expired, Graph returned HTTP `429` or a failed page, the run reached its lease deadline, or any in-scope device has `isEncrypted = null`, a stale/missing/unparseable/future `lastSyncDateTime` (including Graph's `0001-01-01T00:00:00Z` zero-date sentinel), or an unrecognized owner type or OS.
- **`microsoft-intune.antimalware-policy` (Anti-malware compliance policy on Intune Windows devices, `@2`):**
  - **Pass:** All required parameters are set, every selected policy exists in the tenant, has `@odata.type == "#microsoft.graph.windows10CompliancePolicy"`, reports at least one verified active anti-malware or antivirus setting in `deviceSettingStateSummaries` (`defenderEnabled`, `rtpEnabled`, `signatureOutOfDate`, or `antivirusRequired`), and completed `managedDevices`, `deviceCompliancePolicies`, `deviceStatuses`, and `deviceSettingStateSummaries` listings in full; at least one Windows computer is in scope; and every in-scope Windows computer is `compliant` with at least one selected policy (and `compliant` or `notApplicable` on any other selected policy) with fresh device sync and policy report timestamps.
  - **Fail:** Any in-scope Windows computer reports `nonCompliant`, `error`, `conflict`, or an explicit matched `notAssigned` status on a verified selected anti-malware compliance policy within the operator window.
  - **Insufficient evidence:** No compliance policy is selected, a selected policy ID is not found in Intune, is not `#microsoft.graph.windows10CompliancePolicy`, has no verified active anti-malware or antivirus setting in `deviceSettingStateSummaries` (including newly created or newly assigned policies before initial device check-in), or failed to read `deviceSettingStateSummaries`; required parameters are unset or empty; `DeviceManagementConfiguration.Read.All` or `DeviceManagementManagedDevices.Read.All` is missing; credentials expired; HTTP `429`, failed page, or lease deadline cutoff occurred; zero Windows computers are in scope; any in-scope Windows computer has no matched `deviceComplianceDeviceStatus` row (including unmatched device-group `"System account"`, userless/null-UPN, or ambiguous `(deviceDisplayName, userPrincipalName)` rows); or any in-scope device has stale, `unknown`, or `remediated` `complianceStatus`.
- **`microsoft-intune.defender-protection-state` (Microsoft Defender protection state on Intune Windows devices, `@2`):**
  - **Pass:** All required parameters are set, `managedDevices` and in-scope per-device `windowsProtectionState` reads completed in full, at least one Windows computer is in scope, and every in-scope Windows computer reports `malwareProtectionEnabled = true`, `realTimeProtectionEnabled = true`, `tamperProtectionEnabled = true`, `signatureUpdateOverdue = false`, a recognized `productStatus` (`windowsDefenderProductStatus`) with no critical failure flags (such as `noStatus`, `0`, `noStatusFlagsSet`, `524288`, or documented non-critical flags), and `lastReportedDateTime` within `max_days_since_last_sync`. `quickScanOverdue` is recorded for context only and does not affect pass/fail. (`windowsProtectionState` is queried only for in-scope standalone Intune Windows computers; Configuration Manager agents, excluded devices, and excluded owner types are skipped.)
  - **Fail:** Any in-scope Windows computer reports `malwareProtectionEnabled = false`, `realTimeProtectionEnabled = false`, `tamperProtectionEnabled = false`, `signatureUpdateOverdue = true`, or any critical `windowsDefenderProductStatus` flag (`serviceNotRunning`, `serviceStartedWithoutMalwareProtection`, `avSignaturesOutOfDate`, `asSignaturesOutOfDate`, `productExpired`, `threatRemediationFailedCritically`, `platformOutOfDate`, or `signatureOrPlatformEndOfLifeIsPastOrIsImpending`, by name or integer bitmask) within the operator window.
  - **Insufficient evidence:** Required parameters are unset or empty, `DeviceManagementManagedDevices.Read.All` is missing, credentials expired, HTTP `429`, per-device read error, failed page, or lease deadline cutoff occurred, zero Windows computers are in scope, or any in-scope Windows computer returns HTTP `204 No Content`, HTTP `404 Not Found`, or an empty `windowsProtectionState` (for example when telemetry has not reported yet or a third-party anti-malware product replaces Defender), null protection flags, null/empty/unrecognized `productStatus` (including unknown bitmask flags), or a stale/missing `lastReportedDateTime`.
- **`microsoft-intune.defender-tamper-protection` (Microsoft Defender Tamper Protection on Intune Windows devices, `@1`):**
  - Reuses the `tamperProtectionEnabled` property already read from `GET /v1.0/deviceManagement/managedDevices/{id}/windowsProtectionState` under `DeviceManagementManagedDevices.Read.All` (no additional Graph call or permission).
  - **Supporting check (no direct framework mappings):** Attached to starter controls as supporting evidence that Microsoft Defender Tamper Protection is enabled on managed Windows devices to prevent local tampering with Defender security and telemetry settings. It carries no direct framework requirement mappings because it does **not** verify Windows Event Log ACLs (`ChannelAccess` / `wevtutil`), centralised SIEM or archive immutability, or vulnerability/configuration-change monitoring; verify those controls separately.
  - **Pass:** All required parameters (`max_days_since_last_sync`, `included_owner_types`) are set, `managedDevices` and in-scope per-device `windowsProtectionState` reads completed in full, at least one Windows computer is in scope, and every in-scope Windows computer reports `tamperProtectionEnabled = true` with both `lastSyncDateTime` and `lastReportedDateTime` within `max_days_since_last_sync`.
  - **Fail:** Any in-scope Windows computer reports `tamperProtectionEnabled = false` with fresh `lastSyncDateTime` and `lastReportedDateTime` within `max_days_since_last_sync`.
  - **Insufficient evidence:** Required parameters are unset or empty, `DeviceManagementManagedDevices.Read.All` is missing, credentials expired, HTTP `429`, per-device read error, incomplete `@odata.nextLink` pagination, or lease deadline cutoff occurred, zero Windows computers are in scope, or any in-scope Windows computer returns HTTP `204 No Content`, HTTP `404 Not Found`, or an empty `windowsProtectionState`, `tamperProtectionEnabled = null`, or a stale/missing/invalid `lastSyncDateTime` (including Graph's `0001-01-01T00:00:00Z` zero-date sentinel) or `lastReportedDateTime`.

## Error classification and Microsoft Graph throttling limits

The connector separates authentication, authorization, throttling, pagination, per-device transport, and lease-deadline failures so operators know the exact remediation:

| Condition | Connector health | Coverage reason | Operator action |
| --- | --- | --- | --- |
| Expired or rejected secret/certificate (`POST /{tenant}/oauth2/v2.0/token`, or initial Graph HTTP `401` before any read succeeds) | `revoked` (failure: `refused`) | `source_unavailable` | Rotate the client secret or RSA certificate file on the server. Never misclassified as a missing permission. |
| Mid-run Graph HTTP `401` (after earlier Graph reads succeeded, e.g. token expired mid-run) | `degraded` (failure: `null`) | `source_unavailable` | Re-run collection; earlier reads remain partial coverage and never pass. |
| Unreadable credential file or non-RSA certificate key | `degraded` (failure: `unreadable` or `not_rsa_key`) | `source_unavailable` | Fix file permissions/path or replace the certificate with an RSA key (`PS256`). |
| Missing application permission or Intune licence (Graph HTTP `403`) | `degraded` | `missing_permission` | Grant the exact named permission (`DeviceManagementManagedDevices.Read.All` or `DeviceManagementConfiguration.Read.All`) with admin consent and confirm an active standalone Intune licence. |
| Microsoft Graph throttling (HTTP `429`) | `degraded` | `rate_limit` | The connector performs bounded retries honouring RFC 9110 `Retry-After` (delay-seconds or HTTP-date) with exponential backoff fallback bounded by the run lease. If throttling persists or `Retry-After` exceeds the remaining lease, reduce schedule frequency or concurrent Graph consumers and retry later. |
| Failed page mid-listing or invalid/looped `@odata.nextLink` | `degraded` | `pagination_gap` | Re-run collection; partial listings never pass. |
| Per-device `windowsProtectionState` transport/5xx error or run lease deadline reached | `degraded` | `source_unavailable` | Re-run collection; unread devices are named in check observations with partial coverage rather than overrunning the lease or reporting a pagination gap. |

**Microsoft Graph throttling limits for Intune** (documented by Microsoft Learn, read 2026-12-04):
- **Intune managed devices** (`/deviceManagement/managedDevices` and `windowsProtectionState`): **4,000 requests per 20 seconds** per tenant across all apps; **2,000 requests per 20 seconds** per app per tenant (any method).
- **Other Intune service groups** (including device configuration / compliance policies): **2,000 requests per 20 seconds** per tenant across all apps; **1,000 requests per 20 seconds** per app per tenant (any method).

## Offline receipts and replay

Each run persists a receipt in `intune_runs` containing per-device evidence fields required for audit verification — device ID, device name, serial number, OS and OS version, `isEncrypted`, user principal name, `lastSyncDateTime`, owner type, selected compliance policy statuses and setting summaries, and `windowsProtectionState` flags — and drops all unrecognized fields at parse time so recovery keys can never enter storage. Both the stored run receipt and exported connector check records (`POST /api/checks/{id}/connector-record`) replay offline against their recorded operator settings to produce the exact same outcomes.

## Verify against a consenting Intune test tenant

1. Create the read-only Entra app registration with only `DeviceManagementManagedDevices.Read.All` and `DeviceManagementConfiguration.Read.All` (admin consented) in a consenting standalone Intune tenant.
2. Configure `OPEN_COMPLIANCE_INTUNE_WORKSPACE`, `OPEN_COMPLIANCE_INTUNE_TENANT_ID`, `OPEN_COMPLIANCE_INTUNE_CLIENT_ID`, and either `OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE` or `OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE`.
3. Call `GET /api/connectors/intune` as a workspace operator to verify configuration.
4. Set `max_days_since_last_sync`, `included_owner_types`, `included_platforms`, `selected_compliance_policy_ids`, and any `excluded_device_ids` on the four Intune tests under **Tests** > **Settings**.
5. Trigger `POST /api/connectors/intune/runs`, verify all four checks appear with per-device observations and pass offline portable replay (`POST /api/checks/{id}/connector-record`), and confirm that removing `DeviceManagementConfiguration.Read.All` produces `insufficient_evidence` naming `DeviceManagementConfiguration.Read.All` while `microsoft-intune.disk-encryption`, `microsoft-intune.defender-protection-state`, and `microsoft-intune.defender-tamper-protection` remain unaffected.

## Sources

Official Microsoft Learn references (re-verified on 2026-12-08):

- [Register an application in Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-register-app)
- [Intune Graph API overview](https://learn.microsoft.com/en-us/graph/api/resources/intune-graph-overview?view=graph-rest-1.0)
- [List managedDevices](https://learn.microsoft.com/en-us/graph/api/intune-devices-manageddevice-list?view=graph-rest-1.0)
- [managedDevice resource type](https://learn.microsoft.com/en-us/graph/api/resources/intune-devices-manageddevice?view=graph-rest-1.0)
- [deviceType enum (Graph beta reference used solely for OS-string normalization; runtime calls stay Graph v1.0)](https://learn.microsoft.com/en-us/graph/api/resources/intune-shared-devicetype?view=graph-rest-beta)
- [Operating systems and browsers supported by Microsoft Intune](https://learn.microsoft.com/en-us/intune/fundamentals/ref-supported-platforms)
- [List deviceCompliancePolicies](https://learn.microsoft.com/en-us/graph/api/intune-deviceconfig-devicecompliancepolicy-list?view=graph-rest-1.0)
- [windows10CompliancePolicy resource type (v1.0)](https://learn.microsoft.com/en-us/graph/api/resources/intune-deviceconfig-windows10compliancepolicy?view=graph-rest-1.0)
- [windows10CompliancePolicy resource type (beta reference for setting names)](https://learn.microsoft.com/en-us/graph/api/resources/intune-deviceconfig-windows10compliancepolicy?view=graph-rest-beta)
- [Windows 10/11 device compliance settings in Microsoft Intune](https://learn.microsoft.com/en-us/intune/device-security/compliance/ref-windows-settings)
- [deviceComplianceDeviceStatus resource type](https://learn.microsoft.com/en-us/graph/api/resources/intune-deviceconfig-devicecompliancedevicestatus?view=graph-rest-1.0)
- [List deviceComplianceDeviceStatuses](https://learn.microsoft.com/en-us/graph/api/intune-deviceconfig-devicecompliancedevicestatus-list?view=graph-rest-1.0)
- [List settingStateDeviceSummaries](https://learn.microsoft.com/en-us/graph/api/intune-deviceconfig-settingstatedevicesummary-list?view=graph-rest-1.0)
- [windowsProtectionState resource type](https://learn.microsoft.com/en-us/graph/api/resources/intune-devices-windowsprotectionstate?view=graph-rest-1.0)
- [windowsDefenderProductStatus enum](https://learn.microsoft.com/en-us/graph/api/resources/intune-devices-windowsdefenderproductstatus?view=graph-rest-1.0)
- [Get windowsProtectionState](https://learn.microsoft.com/en-us/graph/api/intune-devices-windowsprotectionstate-get?view=graph-rest-1.0)
- [Prevent changes to security settings with tamper protection](https://learn.microsoft.com/en-us/defender-endpoint/tamper-protection-overview)
- [Intune device compliance overview](https://learn.microsoft.com/en-us/intune/device-security/compliance/overview)
- [Microsoft Graph permissions reference](https://learn.microsoft.com/en-us/graph/permissions-reference)
- [Microsoft Graph error responses and resource types](https://learn.microsoft.com/en-us/graph/errors)
- [Microsoft Graph throttling guidance](https://learn.microsoft.com/en-us/graph/throttling)
- [Microsoft Graph service-specific throttling limits](https://learn.microsoft.com/en-us/graph/throttling-limits)
- [OData v4.01 Part 1 §11.2.6 Requesting Related Entities](https://docs.oasis-open.org/odata/odata/v4.01/odata-v4.01-part1-protocol.html#sec_RequestingRelatedEntities)
