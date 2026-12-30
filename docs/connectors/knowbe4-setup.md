# KnowBe4 setup

The KnowBe4 connector reads one KnowBe4 KSAT console over HTTPS using the read-only **KnowBe4 Reporting API**, joins non-archived training enrolments against the workspace's latest recorded HR people roster, and runs the **Every active person completed security awareness training in the window** check (`knowbe4-training-completion@1`). All 24 endpoints on the KnowBe4 Reporting API are `GET`-only; Open Compliance never writes to KnowBe4. The connector is unavailable in public demo mode.

## Connect KnowBe4 step by step

The **Connect KnowBe4** form asks for **Reporting API address** and **Reporting API key**. The Reporting API needs a Platinum, Diamond, SAT Foundations or SAT Advanced subscription.

1. **Reporting API address:** by your KnowBe4 region: `https://us.api.knowbe4.com`, `https://eu.api.knowbe4.com`, `https://ca.api.knowbe4.com`, `https://uk.api.knowbe4.com` or `https://de.api.knowbe4.com`.
2. In KSAT, select your email address in the upper right, then **Account Settings** > **Account Integrations** > **API**. Turn on **Enable Report API Access**. Open **Reporting API** and select **+ Create New API Token**. Enter a name, enable **Status** and select **Create Token**. [Click the token to copy it](https://support.knowbe4.com/hc/en-us/articles/115016090908-Reporting-API-Overview) before closing the window. You cannot view the full token again. Never use the User Event API key.
3. In Open Compliance, open **Connectors** > **KnowBe4**, choose **Connect KnowBe4**, fill both values and choose **Save and connect**.

The training check also needs a source of people, chosen under **People**, **Source**. Connected looks like this: the **KnowBe4** row on **Connectors** reads **Connected** and the training check shows a result.

On a [shared installation](../self-hosting.md#deployment-mode) the steps are the same. Each workspace connects its own KnowBe4 console with its own API key, and no other workspace can see or use them.

## Subscription requirement and Reporting API token

1. Confirm your KnowBe4 KSAT subscription is on **Platinum**, **Diamond**, **SAT Foundations**, or **SAT Advanced**. The KnowBe4 Reporting API is only included on those plans; lower plans refuse Reporting API requests with HTTP `403`, which records `insufficient_evidence` (`out_of_licence`).
2. Follow [step 2 above](#connect-knowbe4-step-by-step) to create and copy the **Reporting API** bearer token.
3. **Never use a User Event API key.** KnowBe4 issues a separate write-capable User Event API key (`POST /v1/events`); Open Compliance only authenticates with the read-only Reporting API Bearer token and issues strictly `GET` requests:

   | Endpoint | What it lets the connector read |
   | --- | --- |
   | `GET /v1/account` | Console name, subscription level, and account metadata. |
   | `GET /v1/users?cursor=0&per_page=500` | Active and archived KnowBe4 users (`id`, `email`, `aliases`, `status`, `department`) so active accounts match HR work emails and archived accounts never cause false duplicates. |
   | `GET /v1/training/campaigns?exclude_percentages=true&cursor=0&per_page=500` | Training campaigns (`campaign_id`, `name`, `status`) so `Cancelled` campaigns are ignored. |
   | `GET /v1/training/enrollments?exclude_archived_users=true&include_campaign_id=true&include_store_purchase_id=true&include_employee_number=true&cursor=0&per_page=500` | Training enrolment records (`enrollment_id`, `user`, `campaign_id`, `campaign_name`, `module_name`, `status`, `enrollment_date`, `completion_date`) for non-archived users. |

The Reporting API Bearer token stays in memory for each run only. It is never stored in PostgreSQL, logged, returned in HTTP responses, or written to receipts or checks, and redirects are disabled (`reqwest::redirect::Policy::none()`) so the `Authorization` header can never be forwarded elsewhere. A secret entered in the app's form is kept encrypted in the database instead, and the browser never gets it back.

## Connect the server

Store only the Reporting API Bearer token in a file on the server readable by the app container's UID 10001 (mode `0400` or `0600`) and mount it read-only. The file is read fresh at the start of each run, so rotating the token by replacing the file needs no restart.

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_KNOWBE4_WORKSPACE` | The workspace that owns the connector (never `demo`). |
| `OPEN_COMPLIANCE_KNOWBE4_BASE_URL` | One of the five official KnowBe4 HTTPS regional Reporting API origins with no path, query, fragment, port, or userinfo: `https://us.api.knowbe4.com` (US), `https://eu.api.knowbe4.com` (EU), `https://ca.api.knowbe4.com` (CA), `https://uk.api.knowbe4.com` (UK), or `https://de.api.knowbe4.com` (DE). |
| `OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE` | The container path of the file holding the KnowBe4 Reporting API Bearer token. With Docker Compose and `deploy/compose/knowbe4.yaml`, set this in `.env` to the host file path; the overlay mounts it read-only inside the container at `/run/secrets/knowbe4_api_key`. |

An operator starts a manual run with `POST /api/connectors/knowbe4/runs` and saves a recurring schedule of 1 to 168 hours with `POST /api/connectors/knowbe4/schedule`. Connected in the app, the server reads right after the save and then every 24 hours, and an operator can change that or turn it off. Connected with server settings, nothing runs on a schedule until an operator enables it. Disconnecting `knowbe4` in the connector inventory (`POST /api/connectors/inventory/knowbe4/disconnect`) stops manual and scheduled runs immediately while preserving all historical runs, checks, and receipts; `POST /api/connectors/inventory/knowbe4/reconnect` allows runs again.

## HR roster prerequisite and test settings

This connector reads no HR system directly. Each run reads the latest people roster recorded for the same workspace by a connected HR system (BambooHR, Deel, Personio or Rippling) or by the people directory chosen under **People** > **Source**. Without a recorded roster, when the latest roster is incomplete, or when no active people exist on the roster, the run records `insufficient_evidence` naming why.

Active HR people are matched case-insensitively by work email against active KnowBe4 users (`email` and `aliases`), falling back to non-cancelled enrolment emails when a user is absent from `/v1/users`. `Cancelled` campaigns are ignored. Any `Past Due` non-cancelled enrolment fails the person regardless of other completions; unrecognized enrolment statuses, expired completions alongside undated completions, missing work emails, collisions across multiple active people/users, or anonymized KnowBe4 consoles stay undecided (`insufficient_evidence`) rather than passing. Onboarding grace applies only to newly hired people with zero completions yet and never excuses `Past Due` or expired completions. Unmatched active HR people and unmatched active KnowBe4 users (with their HR status when known) are reported separately on the KnowBe4 screen.

Configure the three parameters for `knowbe4-training-completion@1` on the test's **Settings** page under **Tests**. Because no single compliance framework mandates one universal training window or onboarding grace period, all three start unset:

| Setting | Parameter name | Meaning | Default |
| --- | --- | --- | --- |
| Training completion window | `trainingWindowDays` (`training_window_days`) | Maximum whole days (`>= 1`) since a person's most recent qualifying training completion for it to count as current. | None (unset until an operator sets it) |
| Onboarding grace period | `onboardingGraceDays` (`onboarding_grace_days`) | Whole days (`>= 0`) after an active person's HR start date before an uncompleted hire fails; `0` means due the day after their start date. | None (unset until an operator sets it) |
| Excluded work emails | `excludedEmails` (`excluded_emails`) | Work email addresses of active people approved as exempt or out of scope for training. | None (unset until an operator sets it or confirms none) |

## Pagination, rate limits, health and replay

- Every list endpoint uses KnowBe4 cursor pagination (`cursor=0&per_page=500`, never legacy `page=` offset pagination) and follows next-cursor headers, same-origin `Link: rel="next"`, or JSON envelope cursors until complete. Repeated cursors, cross-origin or wrong-path `Link` URLs, full 500-item pages omitting a next cursor, and mid-pagination errors fail closed as `insufficient_evidence` (`pagination_gap`), never a pass.
- KnowBe4 publishes Reporting API limits of up to **4 requests per second**, **2,000 requests per day**, and a burst limit of 50 requests per minute. On HTTP `429`, Open Compliance retries up to its backoff budget honoring `Retry-After` when present and records `insufficient_evidence` (`rate_limit`) if throttling persists.
- HTTP `401` marks connection health `revoked` without reporting a missing permission. HTTP `403` indicating an excluded plan/subscription records `out_of_licence`; any other HTTP `403` records `missing_permission`.
- Each run stores a full receipt (including the HR roster snapshot read when the run started) and records a portable connector check mapped to the **Security awareness training** (`awareness-training`) starter control. Both replay deterministically offline within the 64 KiB portable check export budget (see [Replay a connector check](google-workspace-setup.md#replay-a-connector-check)).
