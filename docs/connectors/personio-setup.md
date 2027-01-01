# Personio setup

The Personio connector reads the people of one Personio account with a read-only API credential, and evaluates **Personio people roster is complete** (`personio.roster-complete@1`): every active person must have an email recorded, no person may have an unspecified status, and the listing must have been read in full. Each run exchanges the credential's client ID and secret for a short-lived access token (`POST https://api.personio.de/v2/auth/token`), then reads every page of `GET /v2/persons`. Redirects are disabled and nothing is written to Personio. It keeps only each person's ID, email, status, employment dates and supervisor ID: never names, salaries, absences, documents or custom attributes. Like the other enterprise connectors it refuses to start in public demo mode.

An administrator can connect it from **Connectors** > **Personio** > **Connect** in the app, or with the settings below.

## Connect Personio step by step

The **Connect Personio** form asks for **Client ID** and **Client secret**.

1. You need **Core Pro** and edit rights for **Marketplace Integration and API**. Go to [Marketplace > Connected Integrations > Create custom integration](https://support.personio.de/hc/en-us/articles/4404623630993-Generate-and-manage-API-credentials) and name it `Open Compliance`.
2. Under **Access rights**, select **Read** only for **Employees**. In **Readable employee attributes**, look for the English attributes corresponding to these API fields:
   - [Persons](https://developer.personio.de/reference/get_v2-persons) — person ID (`id`), work email (`email`) and person status (`status`). The documented scope is `personio:persons:read`.
   - [Latest employment](https://developer.personio.de/reference/get_v2-persons-person-id-employments) — employment status (`status`), start and end dates (`employment_start_date`, `employment_end_date`), termination date (`termination.termination_date`, used if the end date is missing) and supervisor ID (`supervisor.id`). Personio does not document a scope for this endpoint.
3. Copy the **Client ID** and **API secret**. Enter the API secret in **Client secret**.
4. In Open Compliance, open **Connectors** > **Personio**, choose **Connect Personio**, fill both values and choose **Save and connect**.

Connected looks like this: the **Personio** row on **Connectors** reads **Connected**, and the roster check shows a result. The roster then feeds the leaver checks of other connectors.

On a [shared installation](../self-hosting.md#deployment-mode) the steps are the same. Each workspace connects its own Personio account with its own API credential, and no other workspace can see or use them.

When you remove the settings, turn the connector off or disconnect it, the people it listed no longer count in the tests about people. After you connect it again, those tests wait for the next read. The same holds when you enter another client ID, also one of the same account.

## Personio settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_PERSONIO_WORKSPACE` | The private workspace ID that owns the connector (never `demo`) |
| `OPEN_COMPLIANCE_PERSONIO_CLIENT_ID` | The client ID of the API credential |
| `OPEN_COMPLIANCE_PERSONIO_CLIENT_SECRET_FILE` | Path to the regular file holding the credential's client secret (<= 64 KiB) |

With Docker Compose, `compose.yaml` forwards all three variables and `deploy/compose/personio.yaml` mounts the secret file read-only at `/run/secrets/personio_client_secret`. Use the [custom integration and readable attributes above](#connect-personio-step-by-step). People whose status is inactive are counted and left out of scope. A status the check does not recognize, a missing scope, a listing that stopped before its last page or a failed read keeps the result at insufficient evidence rather than passing.

Each run also reads the latest employment of every person (`GET /v2/persons/{id}/employments`, one request per person) for its status, start date, end date and supervisor, and publishes the people roster that the leaver and account-linking tests of other connectors read, as BambooHR, Deel and Rippling do. A person Personio calls inactive is a leaver; an active person is active, also while on leave; a person with no status of their own takes the status of their latest employment (onboarding counts as not started). Where the two disagree in a way the connector cannot settle, the person is neither active nor a leaver. The employments are read six requests at a time inside the run's three-minute budget, so a very large account may need more than one run's time; the roster is then not published. When any employment cannot be read, no roster is published for that run and those tests record insufficient evidence instead of deciding on part of the people. When more than one HR system is connected, their rosters are combined and people whose records disagree are reported, not guessed.
