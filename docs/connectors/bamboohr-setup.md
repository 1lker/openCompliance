# BambooHR setup

The BambooHR connector reads one BambooHR company's unfiltered employee directory (`GET /api/v1/employees?fields=workEmail,hireDate,terminationDate,departmentName,reportsToId&page[limit]=2500`), publishes the people roster to the workspace's shared HR roster (`hr_rosters`) for all downstream offboarding and account-linking checks, lists joiners and leavers for any period an operator chooses, and runs **BambooHR people roster is complete and current** (`bamboohr.roster-complete@1`). It issues read-only `GET` requests only, keeps zero personal PII (`homeEmail`, `birthDate`, `addressLine1`, `payRate`, `ssn`), and is unavailable in public demo mode.

## Connect BambooHR step by step

The **Connect BambooHR** form asks for **Company subdomain** and an **API key** (or an OAuth access token).

1. **Company subdomain:** the part before `.bamboohr.com` in your BambooHR address.
2. Create a dedicated BambooHR user with a custom **View-only** access level that can see every field in [Credentials, scopes, and read-only verification](#credentials-scopes-and-read-only-verification).
3. For an API key, sign in as that user, [click your name in the lower left](https://documentation.bamboohr.com/docs/getting-started) and choose **API Keys** > **Add New Key**. Name it `Open Compliance` and copy the key (shown once). Skip key creation if you already have an OAuth access token for that user with the [`employee` scope](https://documentation.bamboohr.com/reference/list-employees).
4. In Open Compliance, open **Connectors** > **BambooHR**, choose **Connect BambooHR** and enter the company subdomain. Fill in only one of **API key** and **OAuth access token**, then choose **Save and connect**.

Connected looks like this: the **BambooHR** row on **Connectors** reads **Connected**, and the roster check shows a result. The roster then feeds the leaver checks of other connectors.

On a [shared installation](../self-hosting.md#deployment-mode) the steps are the same. Each workspace connects its own BambooHR company with its own API key or access token, and no other workspace can see or use it.

When you remove the settings, turn the connector off or disconnect it, the people it listed no longer count in the tests about people. After you connect it again, those tests wait for the next read.

## Combining multiple HR sources

A workspace may connect **one or more HR connectors** (`Rippling`, `BambooHR`, `Deel`, and `Personio`) at the same time — for example employees in BambooHR and contractors in Deel. Open Compliance composes all connected, non-disconnected HR rosters into one shared people roster (`hr_rosters`) for every downstream offboarding, account-linking, policy-distribution, and people-joins check:

- People with disjoint work emails are included with their HR source provenance; every check's evidence names which HR system(s) a person came from.
- When the same work email appears in two connected HR systems, a person is treated as a leaver only when **no** connected HR system shows them active (active overrides leaver across systems).
- Conflicting statuses (such as active vs not started), conflicting start dates, conflicting leaver end dates, unmapped statuses, or duplicate work emails are never guessed — they are recorded as conflicts so checks fail closed (`insufficient_evidence`) until resolved.
- If any connected HR connector has not yet collected a complete roster, downstream checks fail closed naming the incomplete HR source until it collects cleanly or is disconnected on **Connectors**.

To retire an old HR connector, disconnect it on **Connectors** (`POST /api/connectors/inventory/{provider}/disconnect`). Once disconnected, downstream checks immediately stop reading its roster rows while preserving historical checks and receipts.

## Credentials, scopes, and read-only verification

BambooHR supports two mutually exclusive authentication modes — configure strictly one:

- **API key (`OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE`):** Sent as HTTP Basic Auth (`Authorization: Basic base64("{api_key}:x")`). API keys must not contain `:`, whitespace, newlines, or control characters.
- **OAuth 2.0 access token (`OPEN_COMPLIANCE_BAMBOOHR_ACCESS_TOKEN_FILE`):** Sent as `Authorization: Bearer {access_token}`.

Setting both credential file variables at the same time is refused at startup and reported by `check-deployment --live` and **Setup check**.

| Scope | Status | What it lets the connector read |
| --- | --- | --- |
| `employee` | OAuth only | Each employee's ID, status, hire date, termination date, work email, department, job title, and manager ([GET /api/v1/employees](https://documentation.bamboohr.com/reference/list-employees)). |

The API key inherits the user's access. The connector reads no training, onboarding or user account endpoints and does not refresh OAuth tokens. It needs no additional scopes for those operations.

- **Read-only access-level caveat:** BambooHR's API documentation still lists plain `employee` on write endpoints (`POST /api/v1/employees/{id}`), and an API key inherits its BambooHR user's access level. Create a **dedicated BambooHR service user** with a **custom View-only access level** granting view access to every required roster field (`status`, `hireDate`, `terminationDate`, `workEmail`, `departmentName`, `jobTitleName`, `reportsToId`) and **no Edit permissions** on any employee field. Before production use, verify in your BambooHR tenant that employee update requests using this credential return HTTP `403` while `GET /api/v1/employees` succeeds.
- **Plan note:** BambooHR offers `Core`, `Pro`, and `Elite` plans; BambooHR does not publish a minimum plan tier for Open API access. Confirm Open API entitlement with BambooHR if your tenant returns HTTP `403` or `404`.

## Connect the server

Put only the API key or OAuth access token in a server file readable by the app container's UID 10001 and mount it read-only. The file is read fresh at the start of every run so credential rotation needs no restart.

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE` | Private workspace ID that owns the BambooHR connector (never `demo`). |
| `OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN` | BambooHR company subdomain (letters, digits, and hyphens only; used to build `https://{subdomain}.bamboohr.com`). |
| `OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE` | Path to a readable server file holding the BambooHR API key (mutually exclusive with `OPEN_COMPLIANCE_BAMBOOHR_ACCESS_TOKEN_FILE`). With Docker Compose and `deploy/compose/bamboohr.yaml`, set this in `.env` to the host path. |
| `OPEN_COMPLIANCE_BAMBOOHR_ACCESS_TOKEN_FILE` | Path to a readable server file holding the BambooHR OAuth 2.0 Bearer access token (mutually exclusive with `OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE`). |

```sh
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/bamboohr.yaml run --rm --no-deps app check-deployment
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/bamboohr.yaml up -d
```

## People roster, restricted fields, and offline replay

Each run reads the full cursor-paged listing (`page[limit]=2500`, following `meta.page.nextCursor` via `page[after]`, capped at 1,000 pages and the run lease deadline). If any employee row reports one of the 8 watched fields (`employeeId`, `status`, `hireDate`, `terminationDate`, `workEmail`, `departmentName`, `jobTitleName`, `reportsToId`) in `_restrictedFields`, the run stops with `insufficient_evidence` (`missing_permission`) and marks the roster incomplete; unwatched fields such as `photoUrl` are ignored. Empty listings (`0` employees), pagination gaps, cursor loops, and listings returning fewer distinct employees than `max(meta.total)` also record `insufficient_evidence` and mark the roster incomplete so downstream offboarding checks never decide on partial or empty data.

Every run stores a full receipt (`bamboohr_runs.receipt`, with no credentials or personal PII) that replays offline, and exports a portable `open-compliance.connector-check.v1` check record verified by `open-compliance-api verify-connector-check`.
