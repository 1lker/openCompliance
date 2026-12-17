# Filter bar options: what the shots show

Prototype `8e2f1678` (branch `claude/project-thread-4pn9p1`) next to main `0e5bcc2e`, both with the example workspace, signed in as Operator, headless Chromium, light theme, `deviceScaleFactor` 2.

- Files: `<page>-<variant>-<width>-<rest|applied|open>.png`. Variants: `main`, `a` (chips + date chip), `b` (Filters button + applied chips), `c` (two rows), `d` (one search field with tokens).
- `sheets/<page>-<width>.png`: one contact sheet per page and width (rows = main, a, b, c, d; columns = rest, applied, open). Each cell shows the top of the shot. Start here.
- `checks.json`: per shot, the bar's height, whether the page or the bar scrolls sideways, controls outside the viewport, console errors, and what the `open` shot opened.
- Scripts: `shoot-options.cjs`, `smoke-options.cjs`, `sheets.cjs` (copies; they run from outside the repository).

## How the filters were applied

- Through the UI once, in variant a at 1440. Every other shot opens the URL query that produced:
  - `/vulnerabilities?severity=high&foundFrom=2026-11-18&foundTo=2026-12-17` (Severity = High, Last 30 days; 1 of 2 left)
  - `/controls?framework=3&owner=example-operator` (Framework = GDPR, Owner = ilker)
  - `/changes?from=2026-09-19&to=2026-12-17&state=implemented_without_approval` (Last 90 days)
  - `/risk-register?owner=example-operator&treatment=mitigate`
  - `/settings/activity?recordType=control&from=2026-09-19&to=2026-12-17` (Last 90 days)
- `/changes` is empty in every applied shot. The example's two changes are planned for 19 and 22 Dec 2026, and every preset ends today, so any date preset empties the list ("This year" too). The state left by the retry loop, "Implemented without approval", is the longest label, so it also shows how each variant handles a long value.
- On main the same query fills the two separate date fields (from and to), not only "from".
- A separate run (`smoke-options.cjs`) set Severity = High on `/vulnerabilities` through each variant's own UI at both widths. All eight worked: a and c from the chip in the row (a at 360 from "Filters"), b from "Filters", d from the field: pick "Severity" in the menu, then a small builder shows (field, "is", value) and choosing the value applies it.
- No console errors and no page errors in any shot. No page scrolls sideways.

## What `open` shows

| Variant | 1440 | 360 |
|---|---|---|
| main | not shot (not asked) | "Filters" popover |
| a | date range popover; on `/controls` and `/risk-register` (no date filter) the first filter's menu | "Filters" popover |
| b | "Filters" popover | "Filters" popover |
| c | date range popover; first filter's menu where there is no date | same |
| d | the field's menu of filter names | same |

## Looks wrong, per variant and width

### main (today)

- 1440: the two date fields are always inside "Filters", never in the row. An applied date range is not readable in the bar: it only raises the count on "Filters (2)".
- 360: "Filters (3)" for two filters, because from and to count as two.
- 360, `/changes` applied: the bar shows no "Clear filters" and no count (the empty state has its own button).

### a (chips + date chip)

- 1440, `/vulnerabilities` and `/settings/activity`: at rest the date chip sits in the row on `/vulnerabilities`, but once Severity has a value the row runs out of room and the date chip moves into "Filters (1)". The applied date is then not readable in the bar, same as main. On `/settings/activity` the date chip is in "Filters" from the start.
- 1440, `open`: where the date chip is in "Filters", its calendar opens as a second popover below the first one. It fits at 900 px height on `/settings/activity` (ends about 80 px above the bottom) but it is a popover on a popover.
- 360: "Filters (3)" on `/vulnerabilities` and `/changes` with two filters applied; b shows "(2)" for the same query.
- 360: looks the same as main at rest and applied. The only change is one date field in place of two inside "Filters".
- 360, `/changes`: "Implemented without approval" is cut to "Implemented without ..." in the popover.

### b (Filters button + applied chips)

- 1440: clean at rest (search + "Filters"). Applied adds a second line of chips: bar 64 to 72 px.
- 360: the applied bar is tall, 160 to 264 px. Each chip takes its own line, "Clear filters" takes another, and the sort button drops to a line of its own under the search.
- 360, `/settings/activity`: 120 px at rest and 264 px applied, because the Changes / All / Viewed control and "Filters" also take a line each.
- The applied date chip reads "Found: 18 Nov 2026 to 17 Dec 2026", with the year twice; the field in the popover reads "Nov 18 – Dec 17". Two date formats for one value.

### c (two rows)

- 1440: always 72 px, also with nothing applied.
- 1440, `/settings/activity` applied: the second row wraps, so the bar is three lines (108 px); Changes / All / Viewed and "Clear filters" land on the third.
- 360: the chip row scrolls sideways (meant). Nothing marks that there is more to the right: the last chip is cut mid-word ("Tin", "Sourc").
- 360, applied: the applied chip is not always in view. On `/vulnerabilities` the date chip and "Clear filters" are off-screen to the right; on `/controls` the Owner chip is.
- 360, `/settings/activity`: in row one the Changes / All / Viewed control is cut after "Changes"; "All" and "Viewed" are off-screen, and the event count is gone.
- 360, `open`: the date range popover is wider than the screen. The Saturday column is cut ("Sa", "7", "14").

### d (one search field with tokens)

- The date token reads "Found: between date range" (and "Period: between date range", "Date: between date range"). It never shows the dates.
- The menu's first entry is "Text", above the real filters.
- 1440, `/settings/activity` applied: two tokens already wrap to two lines inside the field (bar 59 px), because the field shares the row with Changes / All / Viewed.
- 360, applied: broken on every page. The field grows to about 122 px high and its tokens are cut: "Seve", "Foun" on `/vulnerabilities`; "Period: t date range", "State: is Implemented withou" on `/changes`.
- 360, `/settings/activity`: broken at rest too. The search field is squeezed to a sliver right of Changes / All / Viewed, the event count is drawn on top of it, and "Clear filters" runs off the right edge when applied.
