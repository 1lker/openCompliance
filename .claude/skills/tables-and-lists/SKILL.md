---
name: tables-and-lists
description: Use when you build or change a register table, a row list, list groups, filters, sorting, selection or paging in apps/web.
---

# Tables and lists

Rules: DESIGN.md §4.3, §4.4 (row titles and row actions), §4.9 rhythm, §1.5 (current row), pattern 10 (bulk actions).
Code: `apps/web/src/ui/layout/RegisterTable.tsx`, `Rows.tsx` (`Rows`, `ListRow`, `RowSummary`, `DividerRows`,
`FoldedRows`, `RowSection(s)`, `RowHoverActions`), `ItemLines.tsx`, `FilterBar.tsx` (`FilterBar`, `FilterSelector`,
`NarrowFilters`), `ui/SortMenu.tsx`, `ui/states/Pager.tsx`, `RecordPages.tsx`, `SelectAllRow.tsx`.

## Which wrapper

- Records with columns: `RegisterTable kind="records"`; logs and run histories: `kind="log"`. One line per record:
  `Rows` + `ListRow` / `RowSummary`. Static entries: `DividerRows`. Never Astryx `Table` (lint) or `List` in a screen.
- For test runs, use `RegisterTable kind="log" frameRows` inside the Runs region. Keep the timestamp, target and result in each frame. Pass the pagination failure to `Region notice` so it spans the same width as the rows. See [DESIGN §4.1](../../../DESIGN.md#result-cards-and-actions).
- The wrapper owns density, dividers, hover, control size and stacking; a screen passes no `density` or `size`.

## Rows

- A register sits in the 1200 column. Below a 1040 px box, or while any fact or status would be cut in its place
  (`RegisterTable` measures it; all tables of a page agree), a row is two lines (`RowSummary meta` / `date`). Otherwise
  it is one line with each fact in its own aligned place: pass the same facts as `RowSummary columns`
  (`{ key, size, content }`, sizes `short`, `person`, `reference`, `text`, `date`, `time`, `long-time`; `statusSize="long"` where the
  longest chip is a phrase). No header row, so word each fact to read alone (`Review 17 Jan 2027`); add a place only
  while a row of the list can fill it; never pass a width.
- No line between rows (product owner, 17 Dec 2026), in a list, a log, a checkbox list and a table with column
  headers alike: rows are told apart by space and the hover fill; a table has no rule under its column names either (Linear, 18 Dec 2026).
  Pass no `hasDividers`, and never put an interactive Astryx `ListItem` or a raw `Table` in a screen. Never add a
  hairline between rows. Only the shared `frameRows` option frames individual runs. Hover uses `--color-overlay-hover` and selected rows use `--oc-selected-bg`.
- A row's fill (hover, focus, selected) is a rounded box that never sticks out of what holds the list. On the page it
  runs from content edge to content edge, level with the tab row and the hairlines, and the text sits `--spacing-3`
  inside; inside a card the text stays on the card's content line and the fill reaches `--spacing-3` past it. Never
  give a row a negative margin, a square fill or a fill wider than its column (`--oc-row-reach`, `--oc-row-inset`).
- Row title: medium weight, primary ink, a `Link` with `href` (peek or record); never semibold, never accent.
- Use secondary ink for metadata. Wrap when needed to keep names, dates and identifiers visible. Keep the status at the end of the title line.
- Log rows have `--spacing-3` block padding. No page CSS on `.oc-register-table`.
- Row actions: one ghost `⋯` (`RowHoverActions`), always there in secondary ink, in its own place after the status.
  Never draw anything over a row's status and never hide the status on hover.

## Columns

- Headers 12 px (`--text-supporting-size`) normal weight, secondary ink, no rule under them (Linear, 18 Dec 2026), may wrap; never louder than a row title.
- Number columns right-aligned with tabular figures (`hasTabularNumbers`). A status column only when rows can differ.
- At 360 px (or when columns would scroll) registers stack to `narrowColumns`: title, then `reference · owner · status`.

## Groups

- `RowSections` > `RowSection`: a filled bar with no line under it, as Linear's (rounded muted fill, no border, medium label, count as
  tabular secondary text, subtle hover). Put groups needing action first. Preserve existing open groups.
- Avoid adding duplicate chips. Keep existing row chips even when a group names the state. `Show all <n>` under a cut group is an `ActionLink`
  inside `Actions isFlush`. One `SelectAllRow` above all groups; sections pass `hasSelectAll={false}`.
- `FoldedRows`: one quiet trigger at the list end, never a band.
- My work's queue is the one dense list: `WorkGroup` bands (sticky, muted, tone dot, count, chevron, select-all) over
  40 px `WorkListRow` lines without hairlines (`src/ui/MyWorkLayout.tsx`, DESIGN.md "My work's queue is a dense list").
  Lateness always sits beside its due date. Do not copy the band to a register.

## Filters, sort, paging, selection

- `FilterBar`: search (hairline box, no fill), facet buttons (pills, like the search and `Filters`, always a
  solid hairline, never a dashed edge or a plus): unapplied `Field ⌄` in secondary ink, applied tinted
  `Field | value ×`, default-valued primary ink with a chevron; `SegmentedControl` for a mode, count, then
  `SortMenu` last. Pages pass no `variant`. Below 40rem facets fold into `NarrowFilters`.
- A first and a last day are one `DateRangeFilter` chip (quick ranges above a range calendar), never two date
  fields. An applied filter is never hidden: in a full row the unapplied facets fold into `Filters` first, and
  `NarrowFilters` lists two or more applied filters as removable tokens under the search.
- Paging: `Pager` via `RegisterTable pagination` (`26–50`, `1–25 of 143`, en dash; outlined `Previous page` /
  `Next page`), never a guessed total. Cursor lists: `RecordPages` / `CursorPagination` (`Page 3`). "Load more" only on
  newest-first logs. Never Astryx `Pagination` (lint).
- Selection: on wide fine-pointer screens checkboxes sit inside the row before the title, show on row hover or focus and on every row
  once one is selected; select-all stays hidden until a row is selected, and shows on its own focus. The selection
  toolbar (`SelectionToolbarFrame`) replaces the filter bar in place; sticky at the bottom below 40rem.

## Check

At 1440: do titles line up with the page title, and do hairlines stop at the content edge? At 360: stacked rows,
`⋯` on the title line, no horizontal scroll. Then `pnpm exec eslint src`.
