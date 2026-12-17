# Filter bar options, round 2: what the shots show

Prototype `067fc820` (branch `claude/project-thread-4pn9p1`) next to main `0e5bcc2e`, both with the example workspace, signed in as Operator, headless Chromium, light theme, `deviceScaleFactor` 2. The 360 shots use a phone context (`hasTouch`, `isMobile`). Round 1 (prototype `8e2f1678`) is in commit `48c4ea7a0c`.

- Files: `<page>-<variant>-<width>-<rest|applied|open|date>.png`. Variants: `main`, `a` (chips + date chip), `b` (Filters button + applied chips), `c` (two rows), `d` (one search field with tokens).
- `sheets/<page>-<width>.png`: one contact sheet per page and width (rows = main, a, b, c, d; columns = rest, applied, open, date). Start here.
- `checks.json`: per shot, the bar's height, whether the page or the bar scrolls sideways, controls outside the viewport, console errors, what the `open` shot opened and where the date panel sat.
- Scripts: `shoot-options.cjs`, `smoke-options.cjs`, `sheets.cjs` (copies; they run from outside the repository).

## How the filters were applied

- Through the UI once, in variant a at 1440. Every other shot opens the URL query that produced:
  - `/vulnerabilities?severity=high&foundFrom=2026-11-18&foundTo=2026-12-17` (Severity = High, Last 30 days; 1 of 2 left)
  - `/controls?framework=3&owner=example-operator` (Framework = GDPR, Owner = ilker)
  - `/changes?state=draft` (one facet only: every date preset empties that list; 1 change left)
  - `/risk-register?owner=example-operator&treatment=mitigate`
  - `/settings/activity?recordType=control&from=2026-09-19&to=2026-12-17` (Record type = Control, Last 90 days)
- A separate run (`smoke-options.cjs`) set Severity = High on `/vulnerabilities` through each variant's own UI. a, b and c worked at both widths, and d at 1440. d at 360 is a different flow, which I walked by hand and it works: tap the field, a sheet lists the filters, tap "Severity", tap "High", tap "Add filter", tap "Done". The filter applies on "Done".
- No console errors, no page errors, and no page scrolls sideways in any of the 163 shots. Every date panel sits inside the viewport.

## What `open` and `date` show

| Variant | `open` at 1440 | `open` at 360 | `date` (nothing chosen) |
|---|---|---|---|
| main | not shot | "Filters" popover | not shot |
| a | date range popover with the range applied; first filter's menu on `/controls` and `/risk-register` | "Filters" popover | from the chip in the row (`/vulnerabilities`, `/changes`) or from inside "Filters" (`/settings/activity`, and all three at 360) |
| b | "Filters" popover | "Filters" popover | from inside "Filters" |
| c | date range popover with the range applied; first filter's menu where there is no date | same | from the chip in row two |
| d | a click in the field; with tokens in it the click lands on the first token and opens its editor (field, "is", value, Delete / Cancel / Apply) | the "Filters" sheet: applied filters with a remove button each, and "+" | not shot (no date chip in d) |

## Bar height in px (five pages; the last is `/settings/activity`)

| Variant | 1440 rest | 1440 applied | 360 rest | 360 applied |
|---|---|---|---|---|
| main | 32 | 32 | 44, 72 on activity | 96 |
| a | 32 | 32 | 44, 72 on activity | 96 |
| b | 32 | 64 to 72 | 44, 148 on activity | 128 to 212, 264 on activity |
| c | 72 | 72, 108 on activity | 96 | 98, 104 on activity |
| d | 32 | 32, 59 on activity | 110, 142 on activity | 88 to 115, 171 on activity |

## Fixed since round 1

- The date range is one chip with its own popover: four preset buttons above a one-month calendar. At 1440 it opens under the chip and fits. At 360 it opens as a bottom sheet and fits (round 1: wider than the screen in c).
- The chip names the preset when one matches ("Found | Last 30 days"), and b's applied chip says the same ("Found: Last 30 days"). Round 1 showed two date formats.
- d at 360 is usable: the field takes the full width and its tokens read in full ("Severity: is High"). Round 1 cut them to "Seve", "Foun" and squeezed the field to a sliver on `/settings/activity`.

## Still looks wrong, per variant and width

### main (today)

- 1440: the two date fields are always inside "Filters". An applied range is not readable in the bar; it only raises the count.
- 360: "Filters (3)" for two filters on `/vulnerabilities`, because from and to count as two.

### a (chips + date chip)

- 1440, `/vulnerabilities`: the date chip is in the row at rest, but once Severity has a value the row runs out of room and the chip moves into "Filters (1)". The applied range is then not readable in the bar, the same as main. On `/settings/activity` the date chip is inside "Filters" from the start.
- 1440, `open` on those two pages: the date popover opens on top of the "Filters" popover (a popover on a popover). It fits.
- 360: "Filters (3)" on `/vulnerabilities` for two filters; b shows "(2)" for the same query.
- 360: rest and applied look the same as main. The gain is inside "Filters": one "Any time" chip and a date sheet in place of two date fields.

### b (Filters button + applied chips)

- 1440: clean at rest (search + "Filters"). Applied adds a line of chips: 64 to 72 px.
- 360: the applied bar is still tall, 128 to 264 px. The sort button, each chip and "Clear filters" take a line each.
- 360, `/settings/activity`: 148 px at rest, because Changes / All / Viewed and "Filters" take a line each under the search.
- The date is two taps away at every width ("Filters", then the date chip).

### c (two rows)

- 1440: always 72 px, also with nothing applied. On `/settings/activity` applied the second row wraps to a third line (108 px).
- 360: the chip row scrolls sideways (meant), with nothing to mark that there is more: the last chip is cut mid-word ("So", "Ty").
- 360, applied: the applied chip can be out of view. On `/vulnerabilities` the date chip and "Clear filters" are off-screen to the right; on `/controls` the Owner chip is.
- 360, `/changes` applied: "Clear filters" moved up beside the search, runs into the right edge, and pushes the sort button off-screen.
- 360, `/settings/activity`: in row one Changes / All / Viewed is cut after "Changes"; "All" and "Viewed" are off-screen and the event count is gone.

### d (one search field with tokens)

- The date token still reads "Found: between date range" (also "Date: between date range" and, in the phone sheet, "Found between date range"). It never shows the dates or the preset.
- d has no date chip, so no presets: a date is picked through the builder.
- The menu's first entry is "Text", above the real filters.
- 1440: a click in a field that holds tokens opens the first token's editor, not the menu of filters.
- 1440, `/settings/activity` applied: two tokens wrap to two lines inside the field (59 px), because the field shares the row with Changes / All / Viewed.
- 360: the bar is the tallest at rest of all variants (110 px; 142 on `/settings/activity`), because the sort button always drops to its own line under the field.
- 360: one filter takes five taps (field, filter, value, "Add filter", "Done").
