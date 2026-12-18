# Filter bar: before and after pairs

Before (left): main 3e47b79. After (right): claude/project-thread-4pn9p1 at b40577f5322f; the five Controls pairs are reshot at 6a8f1ef5a842 (measurements in `checks-controls-6a8f1ef5.json`).
Sizes: 1440x1000, 1100x1000, 360x780 (touch, mobile). Example data. `checks.json` holds the measurements per shot
(`appliedTokens`, `appliedLines`, `rowLines`, `endLines`, bar height, control heights, date panel bounds, console errors).

## Expected changes

| Case | Result |
|---|---|
| Controls at 1440, Framework + Owner + Evidence type | Confirmed. Framework and Owner stay in the row, "Evidence type: Automated test" is a removable chip on a line under it. Row stays one line; count and sort not wrapped. Bar 32 -> 64 px. |
| Activity at 1440, Actor + date | Confirmed. "Actor: ilker" and "Date: Last 90 days" are chips under the row, on one line. Row stays one line; the count is not wrapped. Bar 64 px. |
| Vulnerabilities at 1100, Status + Severity | Confirmed. "Status: Open" and "Severity: High" under the row, one line. Row stays one line; count and sort not wrapped. Bar 64 px. |
| Controls at 1100, Framework + Owner | Confirmed. "Framework: GDPR" and "Owner: ilker" under the row, one line. Row stays one line; count and sort not wrapped. Bar 64 px. |
| Changes at 360, Period + State | Confirmed. "Period: This year" and "State: Draft" share one line. Bar 128 px (was 160). |

Also at 360: Activity and Risks put their two chips on one line (128 px). Controls puts three chips on two lines (160 px, was 192).
Vulnerabilities keeps "Severity: High" and "Found: Last 30 days" on two lines because the two together are wider than the bar (160 px).

## Unchanged and still right
- One date chip on Vulnerabilities, Changes and Activity; the panel stays inside the viewport at 1440 and 360.
- Vulnerabilities at 1440 with Severity and Found applied: both chips in the row, no chips line.
- No console error, no sideways page scroll, no control outside the viewport in any of the 50 shots. Control heights unchanged (32 px desktop, 44 px phone).

## What looks wrong
- Changes at 360: the sort button still sits alone on its own line between the search and the chips.
- Changes with any date preset shows an empty list: the example changes are planned after today (example data, not the bar).

## Controls tabs at 6a8f1ef5 (vertical centre, px from the top of the page)

| Shot | Tabs, main | Search, main | Tabs, after | Search, after |
|---|---|---|---|---|
| rest 1440 | 145 | 145 | 145 | 145 |
| three filters 1440 (chips line) | 145 | 145 | 143 | 145 |
| two filters 1100 (chips line) | 145 | 145 | 143 | 145 |
| rest 360 | 132 | 178 | 132 | 178 |
| three filters 360 | 132 | 178 | 132 | 178 |

With the chips line the tabs are on the search row's line: top-aligned, so their centre is 2 px above the search's
(at b40577f5 they sat about 8 px below it). Without the chips line, and at 360, the tabs are the same as on main.
