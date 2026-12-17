# Capture of the Open Compliance example app for the Properties redesign

- **Origin used:** `http://127.0.0.1:4821` (host `127.0.0.1`, port `4821`). Every URL in `app.har` and `pages.json` starts with it. A replay must serve the app from this exact origin, or rewrite the origin in both files.
- **Commit:** `0e5bcc2e891264f3eb30b8758d733366ae01cefe` (main), built and served on dev-build-2 by `vm-preview.sh up <commit> props http://127.0.0.1:4821`: API with `APPROVAL_EXAMPLE=true`, a fresh database, the built web `dist`.
- **Captured:** 18 Dec 2026, about 02:00 to 02:17 GMT+3, signed in as the example operator (the "Operator" entry of the roster on the sign-in page; display name `ilker`, roles Administrator and Compliance manager). Light theme, `deviceScaleFactor: 1`, Chromium (headless shell build 1234; the repo's Playwright wanted build 1217, which is not installed on this Mac).

## Files

| File | What it is |
|---|---|
| `capture.cjs` | The script. `node capture.cjs http://127.0.0.1:4821`. One browser context for the whole run. |
| `compact-har.cjs` | Writes `app.har` from the full recording (see below). `capture.cjs` runs it at the end. |
| `app.har` | Every `/api/` request of the run with the response body embedded, 368 entries, 8 MB. |
| `pages.json` | One entry per shot, in the order taken: `name`, `url`, `title`, `heading` (the page's h1) and `facts`. |
| `shots/` | 243 PNG files: 233 at 1440 px (`<name>-1440.png`) and 10 at 360 px (`<name>-360.png`). |
| `failures.txt` | The 3 steps that failed. |

`facts` in `pages.json` lists every `<dl>` on the page at the time of the shot: `where` (`page`, `peek`, `detail-pane`, `dialog-or-drawer`), `heading` (the heading of its section, for example `Properties`), `labels` (the `dt` texts, in order) and `widthPx`. `propertiesPanel` and `heading: "Properties"` are set only for the Properties card of a peek (`section.oc-panel-properties`, 25 shots). The Properties card of a record or connector page is not inside a headed section, so it reads `where: "page"`, `heading: null`: find it by its labels (for example `Schedule`, `Latest run`) and its width (about 300 px). Use the list to find each variation without opening every image.

## What is odd

- **`app.har` is not the raw recording.** The raw HAR was 260 MB (4,046 entries), because every page load asks again for the same large lists (`/api/test-catalog` alone was 157 MB over 93 identical responses). `app.har` keeps the first entry of each method + URL + request body + status + response body, in the order recorded, and drops the 157 requests the browser cancelled on navigation (status -1). Where a URL answered differently over the run (for example `/api/my-work?scope=everyone`, 23 variants because of relative times) every variant is kept, so a replay that matches by URL gets the first one.
- **Cookies are removed from `app.har`.** `Cookie`, `Set-Cookie` and `Authorization` headers and the cookie lists are stripped, because the repository is public. The sign-in call (`POST /api/example/session`) is in the file, without its session cookie: a replay must treat every request as signed in.
- **Only `/api/` calls are in the HAR.** The page, its scripts, styles, fonts and images are not; they come from the web build of the commit above.
- **The shots are taller than 900 px.** The app scrolls inside its own panes, so the script grows the viewport until no pane scrolls and then takes the shot. Each image is the whole page at the stated width. The data calls made while the viewport grew are in the HAR like any other.
- **One write was attempted.** The step `drawer-policies-primary-action` clicked the policy record's primary action, which submits the revision for review at once (it opens no drawer). The server refused it (`policy_has_placeholders`), so nothing changed; the refused `POST` is in the HAR. No form was submitted anywhere else: drawers were opened and shot, never saved.
- **Dates move.** The example data is created when the preview starts, so "Latest run", "Checked" and the activity log read 18 Dec 2026, 01:22 GMT+3, and relative texts ("53 minutes ago") are those of the capture time.

## Coverage

- Home; Connectors list, its peek, coverage, and the own page of all 42 connectors (every one has a Properties card; Entra shows Tenant / Schedule / Latest run / Next run, GitHub, AWS, Google Workspace, Okta, Slack and Vercel the same shape with their own first fact), plus the tabs of the larger ones.
- Registers, each as `<name>-list`, `<name>-peek`, `<name>-record`, `<name>-record-<tab>` for every tab, and `<name>-2-record` for the second row: risks, controls, policies, vendors (its sections are in the side rail), people (peek only, and the Devices, Organisation chart, Trainings and Leavers tabs of the list), audit engagements, external findings, internal audits, nonconformities (Corrective actions), tests, vulnerabilities, incidents, changes, assets, processing activities, data subject requests, applicability statements.
- Evidence: the split view (list beside a check's detail pane) as `evidence-split`, a second check, the check with its Details block open, and the Documents, Requests and Exceptions sections.
- Frameworks: the catalogue, SOC 2, ISO/IEC 27001 and HIPAA with every tab, a requirement opened in the SOC 2 outline.
- Drawers and dialogs (`drawer-*`): 13, among them the pinned document reader on a control (read-only Properties), Reassess risk, Add evidence item, Mark vulnerability fixed, Record vendor review, Create redacted copy.
- Trust Center (every section and a published document's peek), every Settings pane (workspace, server health, audits, account, members and a member's peek, SCIM, API tokens, AI assistants, notifications, activity log and an event's peek, company, program scope and an entry, responsibilities, evidence retention with its tabs, import) and the About dialog.
- 360 px: GitHub and AWS connector pages, a risk, control, vendor and policy record, the risk and vendor peeks, the risk list, a check.

## Not in the example data, so not captured

- People have no record page: a person opens only as a peek. There is no device or training record page either (they are tabs of the People list).
- No access review, questionnaire, DPIA, transfer assessment, Prowler scan, frozen ISO risk snapshot or Statement of Applicability entry exists, so those pages show their empty state and the risk snapshot drawer and the SoA entry drawer could not be opened.
- Audits, external findings, nonconformities and applicability statements have one record each, so there is no second record for them.
- Changes, assets, data subject requests and audit engagements have no primary action in the record header, so no drawer was opened from them. The vendor record's primary action (Start review) is a link to the questionnaire section, not a drawer.

## Failures

See `failures.txt`: `people-record` (no record page exists), `drawer-policies-primary-action` and `drawer-vendors-primary-action` (the action opens no drawer, see above).
