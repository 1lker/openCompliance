# Qualys VMDR setup

The Qualys VMDR connector reads host inventory (`GET /api/2.0/fo/asset/host/?action=list&truncation_limit=1000&details=Basic`) and host VM detections (`GET /api/2.0/fo/asset/host/vm/detection/?action=list&truncation_limit=1000&show_qds=1&show_results=0&status=New,Active,Re-Opened,Fixed`) from one official Qualys regional platform pod using read-only **`Reader`** API credentials (`Authorization: Basic` + `X-Requested-With: Open Compliance`). Each run evaluates **In-scope hosts recently scanned by Qualys VMDR** (`qualys-vmdr.hosts-scanned@1`) and **Critical and high Qualys VMDR findings fixed within deadline** (`qualys-vmdr.critical-high-within-sla@1`), feeds open Confirmed and Potential detections (`critical`, `high`, `medium`, `low` via QDS or Qualys severity 1–5; skipping `Info`, `Information Gathered`, and `Practice`) into Open Compliance's single vulnerabilities register (`vulnerabilities`), and stores an offline-replayable receipt (never storing credentials, secret paths, or raw XML). Qualys `IS_IGNORED=1` is recorded as informational audit metadata (`upstream_ignored`) and never waives SLA without an approved Open Compliance dual-control disposition. Open Compliance issues strictly HTTP `GET` requests with redirects disabled, enforces same-origin and exact-path validation on `CODE 1980` pagination URLs, ignores Qualys's standard external prolog `<!DOCTYPE ... SYSTEM "...">` without fetching external URLs while rejecting internal DTD subsets and `<!ENTITY` XML payloads fail-closed (XXE protection), and handles HTTP `409 Conflict` (`X-RateLimit-ToWait-Sec` and XML `1960`/`1965`) and HTTP `429` rate limits. In public demo or approval example mode, or when a setting is refused, only the Qualys VMDR connector stays off and the startup log names the reason while the server and other connectors keep running. See [Qualys VMDR setup](../qualys-vmdr-setup.md) for the complete guide.

## Connect Qualys VMDR step by step

The **Connect Qualys VMDR** form asks for **Platform**, **Username** and **Password**.

1. **Platform:** identify your [Qualys platform](https://www.qualys.com/platform-identification) from the platform URL in the registration email: `qualysguard.qualys.com` is `US1`, `qualysguard.qg2.apps.qualys.com` is `US2`, `qualysguard.qualys.eu` is `EU1`, and so on.
2. A [Manager, User Administrator or Unit Manager](https://docs.qualys.com/en/vmdr/latest/user_accounts/win_user.htm) can add the account in [**VM/VMDR** > **Users** > **Users** > **New** > **User**](https://docs.qualys.com/en/admin/portal/latest/user/add_new_user_from_vm.htm). Give it the **Reader** role, turn on **API access**, and give it every host or tag in scope. Never use **Auditor**: it cannot see scanned hosts.
3. Open the [registration email](https://docs.qualys.com/en/vm/qweb-all-api/mergedProjects/qapi-user/users/user_registration.htm) for the new account. For API-only access, use the platform URL and the account’s credentials with HTTP Basic authentication to [accept the Qualys license agreement via `/msp/acceptEULA.php`](https://docs.qualys.com/en/vm/qweb-all-api/mergedProjects/qapi-user/users/accept_eula.htm) before connecting. This completes the first login and activates the account. If the account has web access, sign in and complete the **First Login** form instead. Set a password if prompted.
4. In Open Compliance, open **Connectors** > **Qualys VMDR**, choose **Connect Qualys VMDR**, fill the values and choose **Save and connect**.

Connected looks like this: the **Qualys VMDR** row on **Connectors** reads **Connected** and the checks show results. Set **scan window** under **Tests** > **Settings**.

## Narrowest read-only role and `Auditor` warning

- **Required role:** Assign **`Reader`** with **API access enabled**, scoped to all in-scope hosts/tags, to read both `/api/2.0/fo/asset/host/` and `/api/2.0/fo/asset/host/vm/detection/`.
- **NEVER use `Auditor`:** Qualys primary documentation states that *"Auditors have no permission to view VM scanned hosts."* Using `Auditor` returns HTTP `403` or Qualys XML error code `1901` (`missing_permission`) and fails closed to `insufficient_evidence`. Never assign `Scanner`, `Unit Manager`, or `Manager` write/admin roles either.

## Qualys VMDR settings

| Setting | Required | Value |
| --- | --- | --- |
| `OPEN_COMPLIANCE_QUALYS_VMDR_WORKSPACE` | Yes (when enabled) | The private workspace ID that owns the connector (never `demo`) |
| `OPEN_COMPLIANCE_QUALYS_VMDR_PLATFORM` | Yes (when enabled) | Official Qualys regional pod: `US1`, `US2`, `US3`, `US4`, `EU1`, `EU2`, `EU3`, `IN1`, `CA1`, `AE1`, `UK1`, `AU1`, or `KSA1` |
| `OPEN_COMPLIANCE_QUALYS_VMDR_USERNAME_FILE` | Yes (when enabled) | Path to the regular server-side file holding the Qualys `Reader` API username (`<= 64 KiB`, read fresh per run, wiped on drop, never logged or returned to browsers) |
| `OPEN_COMPLIANCE_QUALYS_VMDR_PASSWORD_FILE` | Yes (when enabled) | Path to the regular server-side file holding the Qualys `Reader` API password (`<= 64 KiB`, read fresh per run, wiped on drop, never logged or returned to browsers) |

With Docker Compose, `compose.yaml` forwards all four variables and `deploy/compose/qualys-vmdr.yaml` mounts both credential files read-only at `/run/secrets/qualys_vmdr_username` and `/run/secrets/qualys_vmdr_password`. Configure `scan_window_days` (and optional `in_scope_hosts`) on **both** `qualys-vmdr.hosts-scanned` and `qualys-vmdr.critical-high-within-sla`, plus `critical_days` and `high_days` on `qualys-vmdr.critical-high-within-sla`, under **Tests** > **Settings** (all start unset). Operators trigger runs via `POST /api/connectors/qualys-vmdr/runs`, configure schedules (`1`–`168` hours) via `POST /api/connectors/qualys-vmdr/schedule`, read status via `GET /api/connectors/qualys-vmdr`, verify `qualys_vmdr_connection` and `qualys_vmdr_workspace` in **Setup check**, and disconnect/reconnect via **Connectors**.
