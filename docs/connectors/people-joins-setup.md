# People joins setup

People joins combines the workspace's shared HR people roster (`hr_rosters`, composed across one or more connected HR connectors such as Rippling, BambooHR, Deel, and Personio) with operator-uploaded structured pre-employment screening records and security awareness training completion records to run three automated checks:

- **Every joiner completed a pre-employment background check before starting** (`people-joins-background-check-before-start@1`, pinned to starter control `background-checks`)
- **Every joiner completed security awareness training within the onboarding window** (`people-joins-training-completed-on-hire@1`, pinned to starter control `awareness-training`)
- **Every tenured active person completed recurring security awareness training** (`people-joins-training-completed-annually@1`, pinned to starter control `awareness-training`)

> **No direct pre-employment screening connector exists until a vendor confirms a read-only credential.** Open Compliance never connects to background-check APIs using write-capable keys. For security awareness training, upload a KnowBe4 / HR training completion CSV export or connect the read-only [KnowBe4 Reporting API](knowbe4-setup.md#knowbe4-setup) for recurring annual training.

Pre-employment screening provider status:

- **Supported today:** Structured CSV import (`screening_csv` / `text/csv`, covering Checkr and every other vendor without write-capable keys) and HRIS screening fields (`hris_fields` / HR roster fields).
- **Direct connectors only after written vendor confirmation of a read-only credential:** Rippling Background Checks (`GET /background-check-reports`, no read-only scope listed yet), Certn (CertnCentric API; legacy API retired 5 Aug 2026), Sterling (First Advantage), HireRight, Accurate, and KarmaCheck.
- **Not offered as direct connectors:** Checkr (full-access keys only; customer MCP adds a write tool), Zinc (full-access keys only), and GoodHire (documentation returns 404).

People joins has no external credential or connection of its own; it reads only local PostgreSQL records for the operator's workspace and never marks connection health `degraded` or `revoked` when an HR roster or upload is missing (those runs record `insufficient_evidence` with `source_unavailable` while keeping people-joins health `verified`).

## People from an identity provider

A company with no HR system can take its people from Google Workspace, Okta or Microsoft Entra ID. Open **People**, **Source**, choose **Choose a source** and pick a connected one. From then on every people test reads that directory and no HR system, so there is one source at any time. Choosing **HR systems** again goes back.

| Source | Read permission used | Already asked for by the connector |
| --- | --- | --- |
| [Google Workspace](google-workspace-setup.md) | `https://www.googleapis.com/auth/admin.directory.user.readonly` | Yes |
| [Okta](okta-setup.md) | `okta.users.read` | Yes |
| [Microsoft Entra ID](microsoft-entra-id-setup.md) | `User.Read.All` | Yes |

- **What is kept:** the account's ID, name, work email, department, title, state and hire date where the directory holds one. Personal email addresses, phone numbers and home addresses are not kept.
- **Left out by default:** guests from another organisation, and addresses that name a role or a system (`support@`, `svc-backup@`). An operator can put an account back or leave another one out.
- **Leavers:** a suspended, deactivated or deleted account is listed under **To confirm** until an operator says whether the person left. Until then the tests that need the answer record insufficient evidence for that person.
- **Recorded leavers:** someone the people directory already records as having left stays a leaver, also when their account can still be used. That account is listed under **To confirm**, and only an operator's answer brings the person back.
- **Same address again:** when a suspended or deleted account's address belongs to another account in use, the question says so. **Still works here** moves the person to the newer account. **Has left** closes the person, and whoever has the address now is added separately.
- **Address of someone who left:** when a new account has the address of someone who left with another account, or who left before the account was created, it is listed under **To confirm** and the question is whose it is. **The same person, back at work** makes that person's record active again and moves it to the account. **Someone new** adds a separate person and leaves the old record as it is. Until then the account does not count as the leaver's, and the tests that need the answer record insufficient evidence.
- **Hire dates:** only Microsoft Entra ID gives one (`employeeHireDate`). Where there is none, a test that needs it records insufficient evidence; the day the account was created is never used instead.
- **Reads:** the directory is read when it is chosen, every 24 hours and with **Read now**. While the last read failed or the connector is disconnected, the tests have no people list and record insufficient evidence.

## Privacy and strict CSV whitelisting

Every upload is parsed strictly in memory (up to `3 MiB` / `BODY_LIMIT_3M`) and **only whitelisted metadata columns are kept**. Open Compliance never stores raw CSV bytes, screening report PDFs, report URLs, criminal history details, personal email addresses, dates of birth, SSNs, or home addresses in PostgreSQL, logs, HTTP responses, error payloads, or run receipts.

- **Pre-employment screening imports (`POST /api/people-joins/screening-imports`, `application/json` or `text/csv`):**
  - **Accepted whitelisted columns:** at least one match key (`work_email` / `email`, `candidate_id`, or `person_id` / `employee_id`), `status` (required: `completed`, `pending`, etc.), optional opaque `record_id` / `check_id` / `report_id` (URLs such as `http://` or `https://` are refused), optional normalized `outcome_category` / `outcome` / `adjudication` / `result`, and optional `completed_on` / `completion_date` / `completed_at` (`YYYY-MM-DD` or RFC3339 date).
  - **One column per whitelisted slot:** Each whitelisted slot accepts at most one column per CSV file. For example, Checkr CSV exports that include both `result` and `adjudication` must keep one outcome column rather than both so Open Compliance never guesses which column wins; repeated identical or duplicate synonym whitelisted headers are rejected (`duplicate_header`).
  - **Personal email policy:** Personal email columns (such as `personal_email` or `home_email`) are discarded immediately during decoding and never stored, matching Open Compliance's HR roster zero-personal-PII policy. Accordingly, `match_key` accepts `work_email`, `candidate_id`, or `person_id`.
  - **HRIS fields ingestion:** Pass `sourceKind: "hris_fields"` with structured `records` (or populate HRIS screening fields on the workspace HR roster) to ingest screening metadata exported from your HRIS without using a direct screening vendor API.
- **Training completion imports (`POST /api/people-joins/training-imports`, `application/json` or `text/csv`):**
  - **Accepted whitelisted columns:** `work_email` / `email` / `user_email` (required), optional `record_id` / `enrollment_id`, optional `content_name` / `campaign_name` / `course_name` / `module_name`, `status` (required: `completed` / `passed`, `past_due` / `overdue`, `not_started` / `in_progress` / `enrolled`, `cancelled` / `canceled`), and optional `completed_on` / `completion_date` / `completed_at`.
  - **API training snapshots:** `people-joins-training-completed-on-hire@1` joins against uploaded KnowBe4 or HR training exports, while `people-joins-training-completed-annually@1` combines uploaded training exports with any active [KnowBe4 Reporting API](knowbe4-setup.md#knowbe4-setup) completion snapshots recorded in `training_completion_snapshots`. If KnowBe4's latest run failed or was anonymized, its snapshot is marked incomplete and annual training fails closed (`insufficient_evidence`) rather than trusting stale completions. A snapshot read before KnowBe4 was disconnected, turned off, left without its settings or set to another account counts no more; the next complete run brings it back.
- **Bad-file handling:** Unsupported media types (such as `application/pdf`) return HTTP `415` (`unsupported_media_type`). Unparseable CSVs, missing required headers, repeated identical or duplicate synonym whitelisted headers (`duplicate_header`), ragged rows, invalid dates, URL-bearing `record_id` values, or control characters return HTTP `400` (`people_joins_import_invalid`) with only a structural `detail.reason` for file/header-level errors (`empty`, `invalid_utf8`, `missing_required_headers`, `duplicate_header`) and a `detail.reason` plus 1-based `detail.row` for row-level errors — never echoing cell contents and never overwriting an earlier valid import.

## API endpoints and operator access

All five routes require an authenticated workspace operator holding **Workspace administration** (`ADMINISTER`):

| Method & Path | Purpose |
| --- | --- |
| `GET /api/people-joins` | Read workspace people-joins health, composed HR roster summary, latest screening/training import metadata (no raw rows), active API training snapshots, latest run summary, and `setupNote`. |
| `POST /api/people-joins/screening-imports` | Upload sanitized pre-employment screening records via `application/json` (`sourceKind`: `screening_csv` or `hris_fields`) or raw `text/csv`. |
| `POST /api/people-joins/training-imports` | Upload sanitized training completion records via `application/json` (`sourceKind`: `knowbe4_csv`, `hris_training_csv`, or `hris_fields`) or raw `text/csv`. |
| `POST /api/people-joins/runs` | Evaluate all three people-joins rules synchronously against the current HR roster, latest imports, API training snapshots, and saved test settings; records three contract checks and an offline-replayable receipt. |
| `GET /api/people-joins/runs/{id}` | Read the sanitized run summary and offline-replayable receipt for one workspace run. |

## Operator test settings and offline replay

Every people-joins parameter starts **unset** (`default: None` — no invented thresholds, lookback windows, or outcome lists). Configure them on each test's **Settings** page under **Tests**:

| Rule | Parameters (all unset by default) |
| --- | --- |
| `people-joins-background-check-before-start@1` | `lookback_days` (`1..=65535`), `start_date_tolerance_days` (`0..=65535`), `accepted_outcomes` (e.g. `clear`, `approved`), `exempt_roles_or_countries` (`role:<val>`, `country:<val>`, or plain token; confirm **None** when nobody is exempt), `match_key` (`work_email`, `candidate_id`, or `person_id`), `max_unmatched_records` (`0..=u32::MAX`). |
| `people-joins-training-completed-on-hire@1` | `lookback_days` (`1..=65535`), `training_due_days` (`0..=65535`), `selected_training_content` (campaign/course/module names; confirm **None** to accept any non-cancelled completion), `exempt_roles_or_countries`, `max_unmatched_records`. |
| `people-joins-training-completed-annually@1` | `recurrence_days` (`1..=65535`; also defines minimum tenure), `selected_training_content`, `exempt_roles_or_countries`, `max_unmatched_records`. |

Every run persists a sanitized receipt (`people_joins_runs.receipt`) replayed offline by `Receipt::replay()` and three compact portable check records (`<= 64 KiB`) exported via `POST /api/checks/{id}/connector-record` and verified offline with `open-compliance-api verify-connector-check` (`portable::verify_judged`).
