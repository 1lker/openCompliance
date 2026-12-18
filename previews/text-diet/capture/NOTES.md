# Capture of the Open Compliance example app for the text-diet pass

- **Origin used:** `http://127.0.0.1:4822` (host `127.0.0.1`, port `4822`). Every URL in `app.har` and `pages.json` starts with it. A replay must serve the app from this exact origin, or rewrite the origin in both files.
- **Commit:** `b75e5b681b4093236cc8c8329afcc81a13fd4d0d` (main on 18 Dec 2026), built and served on dev-build-2 by `vm-preview.sh up <commit> textdiet http://127.0.0.1:4822`: API with `APPROVAL_EXAMPLE=true`, a fresh database, the built web `dist`. The web build of this commit is what a replay serves the pages from.
- **Captured:** 18 Dec 2026, about 18:42 to 19:00 GMT+3, signed in as the example operator (the "Operator" entry of the roster on the sign-in page). Light theme, Chromium 1217 (Playwright from `apps/web`), `deviceScaleFactor: 1`.
- **Script:** `capture.cjs` and `compact-har.cjs` from `previews/properties-redesign/capture/` on `claude/project-thread-gba1w4`, extended with a `textDiet()` step (below). The scripts and the shots are not in this folder; only the HAR, `pages.json` and these notes are.

## Files

| File | What it is |
|---|---|
| `app.har` | Every `/api/` request of the run with the response body embedded, 380 entries, 8.4 MB. |
| `pages.json` | One entry per page state, in the order taken: `name`, `url`, `title`, `heading` (the page's h1) and `facts` (every `<dl>` on the page: where, section heading, `dt` labels, width). 256 entries, 10 of them at 360 px. |

`app.har` is compacted the same way as the Properties capture: the first entry of each method + URL + request body + status + response body is kept, in recorded order, and cancelled requests (status -1) are dropped (4,259 raw entries, 283 MB, down to 380). Where a URL answered differently over the run (for example `/api/my-work?scope=everyone`, because of relative times) every variant is kept, so a replay matching by URL gets the first. `Cookie`, `Set-Cookie`, `Authorization` and CSRF headers and all cookie lists are removed; a replay must treat every request as signed in. A scan of the bodies for secret, token, password and key fields found only empty or false flags.

## What was captured

Everything the Properties capture covered (Home, Connectors list, peek, coverage and the own page of all 42 connectors, every register with list, peek, record and tabs, Evidence, Frameworks with SOC 2, ISO/IEC 27001 and HIPAA and their tabs, Trust Center, every Settings pane, the About dialog, and the 360 px set), plus these `textDiet()` steps, each in `pages.json` under its name with `-1440`:

| Name | What |
|---|---|
| `drawer-risks-add-common-risks` | Risk register, "More risk register actions" menu > "Add common risks" drawer (starter risks; `GET /api/starter-risks` in the HAR). |
| `drawer-audit-requests-add-from-starter-list` | The example audit engagement's Requests section > "Add from starter list" drawer. |
| `my-work-everyone`, `my-work-no-owner` | My work with `?scope=everyone` and `?scope=no_owner`. |
| `settings-notifications`, `settings-notifications-again` | Settings > Notifications. |
| `frameworks-list`, `frameworks-catalogue-again` | The Frameworks catalogue. |
| `connectors-list`, `connectors-list-again` | The Connectors list. |
| `connector-azure`, `connector-aws`, `connector-google-cloud`, `connector-digitalocean` (and `-again`) | Those connector pages (none of them has a second tab at this commit). |
| `evidence-split`, `evidence-checks` | Evidence checks (list beside a check's detail pane). |
| `tests-list`, `tests-all`, `tests-default` | Tests, with `?show=all` and without. |

Drawers were opened, never submitted.

## What went wrong, and what is odd

- **The SSH forward dropped for a moment** during the first run, so 10 steps failed with `ERR_CONNECTION_REFUSED` (Evidence Exceptions, two check-detail states, the Frameworks catalogue, the three framework pages with their tabs, a requirement, the HIPAA risk assessment) and the redacted-copy drawer could not be opened. A second, short pass (`ONLY=gap`) ran those steps again against the same server a few minutes later and succeeded; its recording and its 17 `pages.json` entries are merged in after the first run's. The forward was healthy for the rest of the run.
- **Still failed:**
  - `people-record`: people have no record page (a person opens only as a peek), as in the Properties capture.
  - `drawer-policies-primary-action`: the policy record's primary action submits the revision for review at once. The server refused it (`422 policy_has_placeholders`), so nothing changed; the refused `POST /api/program/policies/4/revisions/1/submit` is in the HAR. It is the only write besides the example sign-in.
  - `drawer-vendors-primary-action`: the vendor record's primary action is a link, not a drawer.
  - `drawer-prowler-set-aws-account`: no "Set AWS account" button on the Prowler scans page at this commit (failed in both passes).
- **Not in the example data:** audit engagements, external findings, nonconformities and applicability statements have one record each, so there is no second record; changes, assets, data subject requests and audit engagements have no primary header action.
- **Dates move.** The example data was created when the preview started (about 18:40 GMT+3), and relative texts are those of the capture time.
