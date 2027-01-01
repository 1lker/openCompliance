# Deel setup

The Deel connector reads one Deel organization's unfiltered people directory (`GET /rest/people?offset={offset}` against `https://api.letsdeel.com`), publishes the people roster to the workspace's shared HR roster (`hr_rosters`) for all downstream offboarding and account-linking checks, lists joiners and leavers for any period an operator chooses, and runs **Deel people roster is complete and current** (`deel.roster-complete@1`). It issues read-only `GET` requests only, discards all personal PII (`personal` email addresses, `birth_date`, `addresses`, `payment`, `nationalities`, `additional_details`) immediately at decode time, and is unavailable in public demo mode.

## Connect Deel step by step

The **Connect Deel** form asks for one value: **Organization API token**.

1. Sign in as an [Org Admin or IT Developer Admin](https://help.letsdeel.com/hc/en-gb/articles/8801712601233-How-To-Use-Deel-API) with `developer_center.manage` after the organization completes Customer Due Diligence. Open [All Settings (gear icon) > Services > Developer > Tokens](https://developer.deel.com/api/authentication). Choose **Create token** (**Generate new token** in the earlier interface). Enter a **Token name** and select **Organization token**.
2. Under **Access**, choose **Read-only**. In **Limits and privacy**, turn on **Hide compensation data** and leave **Hide personally identifiable information** off so the roster includes work emails. Check **Expires**. The redesigned drawer defaults to 90 days.
3. Review the settings and choose **Create token**. Copy the token from **Token created** before choosing **Done**. Deel shows it only once.
4. In Open Compliance, open **Connectors** > **Deel**, choose **Connect Deel**, paste the token and choose **Save and connect**.

Creating a token needs Deel's Customer Due Diligence check to be complete and the `developer_center.manage` permission. Connected looks like this: the **Deel** row on **Connectors** reads **Connected** and the roster check shows a result.

On a [shared installation](../self-hosting.md#deployment-mode) the steps are the same. Each workspace connects its own Deel organization with its own token, and no other workspace can see or use it. To move to another organization, remove the token first and then save the new one.

When you remove the token, turn the connector off or disconnect it, the people it listed no longer count in the tests about people. After you connect it again, those tests wait for the next read.

## Combining multiple HR sources

A workspace may connect **one or more HR connectors** (`Rippling`, `BambooHR`, `Deel`, and `Personio`) at the same time — for example employees in BambooHR and contractors in Deel. Open Compliance composes all connected, non-disconnected HR rosters into one shared people roster (`hr_rosters`) for every downstream offboarding, account-linking, policy-distribution, and people-joins check:

- People with disjoint work emails are included with their HR source provenance; every check's evidence names which HR system(s) a person came from.
- When the same work email appears in two connected HR systems, a person is treated as a leaver only when **no** connected HR system shows them active (active overrides leaver across systems).
- Conflicting statuses (such as active vs not started), conflicting start dates, conflicting leaver end dates, unmapped statuses, or duplicate work emails are never guessed — they are recorded as conflicts so checks fail closed (`insufficient_evidence`) until resolved.
- If any connected HR connector has not yet collected a complete roster, downstream checks fail closed naming the incomplete HR source until it collects cleanly or is disconnected on **Connectors**.

To retire an old HR connector, disconnect it on **Connectors** (`POST /api/connectors/inventory/{provider}/disconnect`). Once disconnected, downstream checks immediately stop reading its roster rows while preserving historical checks and receipts.

## Organization API token, Read-only preset scopes, and CDD requirements

Create an **Organization API token** in Deel Developer Center using the **`Read-only`** preset (Organization tokens survive staff turnover and keep immutable scopes):

| Scope | Status | What it lets the connector read |
| --- | --- | --- |
| `people:read` | Required today | Lists every person in the organization with status, start and completion dates, work email, manager, department, and job title (`GET /rest/people`). |
| `worker:read` | Included in `Read-only` preset | [List of People](https://developer.deel.com/api/stable/hris-endpoints/people/get-people) lists this alongside `people:read` for the same roster request. |
| `contracts:read` | Included in `Read-only` preset (future) | Signed worker and client contracts; not read by the people roster check today. |
| `screenings:read` | Included in `Read-only` preset (future) | Identity verification (KYC) and AML screening records; not read by the people roster check today. |

- **Customer Due Diligence (CDD) requirement:** Creating Deel API tokens requires a completed **Customer Due Diligence (CDD)** check for the organization and the `developer_center.manage` permission. If Deel returns HTTP `403` when creating a token, contact your Deel representative to confirm CDD completion.
- **Privacy toggles:** Enable **Hide compensation data** when generating the token. Do **not** enable **Hide personally identifiable information** — hiding work emails causes the connector to detect redacted or omitted work emails and mark the roster incomplete (`insufficient_evidence`).
- **Token expiry:** Check the expiry shown in Deel and rotate the token before that date. The server reads the token file on each run.

The optional [`organizations:read` lookup](https://developer.deel.com/api/stable/endpoints/organizations/get-organizations) verifies the organization when you replace the credential later. Collection and the checks don't need it. Without it a new credential is saved unchecked, and earlier results stop counting until the next run has read the account.

## Connect the server

Put only the Organization API token in a server file readable by the app container's UID 10001 and mount it read-only.

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_DEEL_WORKSPACE` | Private workspace ID that owns the Deel connector (never `demo`). |
| `OPEN_COMPLIANCE_DEEL_TOKEN_FILE` | Path to a readable server file holding the Deel Organization API token. With Docker Compose and `deploy/compose/deel.yaml`, set this in `.env` to the host path. |

```sh
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/deel.yaml run --rm --no-deps app check-deployment
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/deel.yaml up -d
```

## Rate limits, offset pagination, and offline replay

Deel enforces **5 requests per second per organization** (rolling 1-second window) and does not return rate-limit headers on HTTP `429`. Open Compliance spaces consecutive page requests by at least 200 ms and retries HTTP `429` with `Retry-After` if present or exponential backoff within the run lease deadline.

Each run reads the full offset-paged listing (`GET /rest/people?offset={offset}`, sending `X-Version: 2026-01-01` and omitting `limit` so Deel applies its server page size, capped at 1,000 pages and the run lease deadline) and verifies `max(page.total_rows)` across all pages. Redaction sentinels (`***`, `[REDACTED]`, `REDACTED`), population-wide omission of required roster keys across every person, empty listings (`0` people), pagination gaps, and listings returning fewer distinct people than `max(page.total_rows)` record `insufficient_evidence` and mark the roster incomplete so downstream offboarding checks never decide on partial or empty data.

Every run stores a full receipt (`deel_runs.receipt`, with no API token or personal PII) that replays offline, and exports a portable `open-compliance.connector-check.v1` check record verified by `open-compliance-api verify-connector-check`.
