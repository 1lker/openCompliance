---
name: data-viz
description: Use when you show a number, percentage, stat tile, progress bar, part-to-whole bar, risk matrix, timeline, stepper, chart over time or relative time in apps/web.
---

# Figures, bars and timelines

Rules: DESIGN.md "Page header and wording" (percentages, "Stat tiles and figures", "Bars", "Steppers"), "Severity
colour", §4.9 (count tiles), "People, identifiers, dates and statuses" (dates), pattern 1 (history). Code:
`apps/web/src/ui/layout/Grids.tsx`, `ui/SegmentedBar.tsx`, `layout/SeverityGrid.tsx`, `layout/SeverityCell.tsx`,
`layout/TimelineEntry.tsx`, `ui/DateText.tsx` (`RelativeTime`), `ui/format.ts` (`formatCount`, `formatFigure`).

## The test for every figure

Would the reader do anything differently if this number changed? If not, delete it. No workspace-wide score, no
verdict wording, a percentage only as an active framework's readiness and never without its count.

## Stat tiles

- `TileGrid` (tiles only, `gap={4}`, two per row below 40rem) of `StatTile`: `label` plain noun, `value` the figure,
  `unit` what it counts (`open`, `38 of 95 met`), `progress` only with a real max, `facts` at most two, problems only,
  only when the count is above zero (`1 past deadline`; never `0 past deadline`).
- When nothing is wrong: one phrase (`None past deadline`) or nothing. Empty register list: `Nothing recorded`; a tile whose answer is zero shows `0`.
- A tile links (`href` + `linkLabel` as a sentence) when records sit behind its figure; the chevron shows it.
- Every count and figure goes through `formatCount` / `formatFigure` (thousands separators, tabular figures).

## Bars

- One ratio: `ProgressBar` with `max` (lint) and a counted label, or `StatTile progress`. Never a ring or donut on a new
  screen; `RingStatCard` is legacy (lint refuses it in screens).
- Part-to-whole: `SegmentedBar`, at most four parts (lint), parts sum to at most the total, the rest is track; 8 px
  track, rounded outer ends, 2 px gaps; the acted-on part in full ink, a neutral part light gray (dark mode keeps failed
  parts solid); zero parts not drawn; legend of 8 px swatches, label, count; the total said once.

## Charts over time

- Recorded history only: `ResultColumns` (tests by result) and `ProgressTrend` (one framework's requirements met), from
  `ui/charts`; the figures again as a `ChartTable`, a row's small picture as `ResultSpark`. Never a chart library.
- A step without data is an empty slot or a broken line and says `Not collected`; never a zero, never a pass, never a
  line drawn across it. Steps come from the server: days up to a month, weeks up to half a year, then months.
- The counts above the plot are legend and readout in one; the plot is one slider (pointer, arrow keys, Home, End).
- Solid hairlines, at most three; text in text inks; result hues only on marks. No workspace-wide figure.

## Risk matrix

- `SeverityGrid` with the rows' axis in its corner and `columnAxis` (lint) over the columns; `SeverityCell` steps:
  empty gray 2, low gray 5, medium amber (4 light, 6 dark), high red (6 light, 7 dark), so a low cell never looks
  empty and high is the strongest. Dark: empty cells outlined. Legend swatches 12 px at radius 3. `SeverityLegend` always present; each cell's name says
  its band. No other screen tints by severity.

## Timelines and time

- History: `TimelineEntry` rows in `DividerRows`, one rail with a node per entry, no rules between them; meta = who ·
  `DateText` with time; only the changed fields, label beside value, `old → new`; lifecycle events are entries too.
- `RelativeTime` only in lists read by recency (Inbox, a latest check, a latest run): `8 min ago`, `3 h ago`,
  `2 d ago`, then the date from seven days; the exact time as its title. Times show in the viewer's zone with the zone named (`12:00 GMT+3`), UTC in the tooltip. Governing dates use `DueText`, logs `DateText`.
- Never raw ISO; a relative phrase never stands alone beside a governing date.

## Steppers

- `Stepper` with 3 to 6 steps of one or two words, horizontal only (lint); under 40rem one line
  `Step 2 of 4 · Frameworks`; a two-step flow shows `Step 1 of 2` as the header subtitle instead.

## Phase plans

- A dated plan in phases (an audit engagement's plan): `PhasePlan` with each phase's name, date range, `PhaseStatusText`
  and at most one line of what it waits for; never a `Stepper`. Done comes from the record's own work, days from the
  server's day. On Home the same plan is the `PhaseTrack` of the Next audit tile (`states` per phase, `note` for what
  starts next).

## Check

Light and dark at 1440 and 360: colour is never the only sign (words in the legend and accessible names), bars keep
their height, and tiles wrap two per row on a phone. For any new chart, read the bundled `dataviz` skill first.
