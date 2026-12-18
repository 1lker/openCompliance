# Before shots: Controls, Evidence, Tests, Frameworks and Audits

- **Origin used:** `http://127.0.0.1:4831`. Every URL in `app.har` and `pages.json` starts with it. A replay must serve the app from this exact origin, or rewrite the origin in both files.
- **Commit built:** `293d2cff7f95690ce3bcd193e5aeb5af73c9766f` (origin/main on 18 Dec 2026, 18:10 UTC), served on dev-build-2 by `vm-preview.sh up <commit> lpce http://127.0.0.1:4831`: API with `APPROVAL_EXAMPLE=true`, a fresh database, the built web `dist`. The preview stays up under the tag `lpce` for the after shots.
- **Captured:** 18 Dec 2026, about 18:17 to 18:30 UTC, signed in as the example "Operator" from the sign-in roster (display name `ilker`). Light theme, `deviceScaleFactor: 2`, Chromium 147 (Playwright 1.59.1 from `apps/web`).
- **Viewports:** 1440 x 900 for every page; 360 x 780 for the pages marked (360) in the brief. Each shot is full page: the script grows the viewport until no pane scrolls. Before each shot it waits for network idle, no busy or skeleton element, then 1.5 s.

## Files

| File | What it is |
|---|---|
| `../shots/` | 69 PNG files: 62 at 1440 (`<name>-1440.png`) and 7 at 360 (`<name>-360.png`). |
| `pages.json` | One entry per shot in the order taken: `name`, `url`, `title`, `heading` (h1) and `facts` (every `<dl>` on the page: where, heading, labels, width). |
| `app.har` | Every `/api/` request of the run, response bodies embedded, 110 entries after compaction (973 raw). |
| `capture.cjs`, `compact-har.cjs` | The scripts, adapted from `previews/properties-redesign/capture/` on `claude/project-thread-gba1w4`. `node capture.cjs http://127.0.0.1:4831`. |

## HAR

- `app.har` keeps the first entry of each method + URL + request body + status + response body, in order, and drops requests the browser cancelled on navigation.
- `Cookie`, `Set-Cookie`, `Authorization` and CSRF headers and cookie lists are removed. The sign-in call is in the file without its cookie: a replay must treat every request as signed in.
- No write was attempted: no drawer was opened, no form submitted.

## Coverage

- **Controls:** list, the first row's peek (control 21), the record `/controls/21` and its Details, Mappings, History, Activity and Comments tabs. 360: list and record.
- **Evidence:** the split view, the second check, Documents, Requests, Exceptions. 360: split view and Documents. At 360 the split view shows the list only.
- **Tests:** list, the first test's peek (`github.change-approval`), its own page and its Details and Mappings tabs, Custom rules. 360: list.
- **Frameworks:** catalogue; SOC 2 with its Applicability statements tab and a requirement (CC1.2); ISO/IEC 27001 with Overview, Statement of Applicability, Risk assessment, Clauses 4-10, Traceability, Gaps and Requirements, and a requirement opened in the Requirements outline; `/frameworks?tab=applicability` with the first statement's peek and record. 360: catalogue.
- **Audits:** engagements (list, peek, record and every section: audit team, selected evidence, policies scope, governance records, requests, samples, feedback, details); internal audits (list, peek, record, Findings and History tabs); findings (list, peek, record, Remediation and Details tabs); questionnaires (empty in the example data); management reviews (`/audits/internal?section=reviews`: list, peek, record, Decisions and actions and History tabs). 360: engagements list.

## Odd

- `audits-internal-list-management-reviews-1440` and `audits-management-reviews-list-1440` are the same page reached two ways (a tab of the internal audits list and the direct address).
- Dates and relative times are those of the capture: the example data is created when the preview starts.

## Failures

None in the final run. A first run failed to open an ISO 27001 requirement from the Overview tab (the outline is on the Requirements tab); the script now opens it there.
