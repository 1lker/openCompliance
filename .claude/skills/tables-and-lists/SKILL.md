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
- For test runs, use `RegisterTable kind="log" frameRows` inside the Runs region. Keep the timestamp, target and result in each frame. Pass the pagination failure to `Region banner` so it spans the same width as the rows. See [DESIGN §4.1](../../../DESIGN.md#result-cards-and-actions).
- The wrapper owns density, dividers, hover, control size and stacking; a screen passes no `density` or `size`.

## Rows

- A register sits in the 1200 column. Below a 1040 px box, or while any fact or status would be cut in its place
  (`RegisterTable` measures it; all tables of a page agree), a row is two lines (`RowSummary meta` / `date`). Otherwise
  it is one line with each fact in its own aligned place: pass the same facts as `RowSummary columns`
  (`{ key, size, content }`, sizes `short`, `person`, `reference`, `text`, `date`, `time`, `long-time`; `statusSize="long"` where the
  longest chip is a phrase). Name every column once per page with `factHeaders` (keys in the columns' order; on a grouped list the first open group's table),
  never one for a column no row fills, and word each fact to read alone in the two-line row (`Review 17 Jan 2027`); add a place only
  while a row of the list can fill it; never pass a width.
- No line between rows (product owner, 17 Dec 2026), in a list, a log, a checkbox list and a table with column
  headers alike: rows are told apart by space and the hover fill; a table has no rule under its column names either (Linear, 18 Dec 2026).
  Pass no `hasDividers`, and never put an interactive Astryx `ListItem` or a raw `Table` in a screen. Never add a
  hairline between rows. Only the shared `frameRows` option frames individual runs. Hover uses `--color-overlay-hover` and selected rows use `--oc-selected-bg`.
- A row's text starts on the content line, level with the page title, tabs and section titles, and its rounded fill
  (hover, focus, selected) reaches `--spacing-3` past it on both sides (product owner, 22 Dec 2026). Never
  give a row a negative margin, a square fill or a fill wider than its column (`--oc-row-reach`, `--oc-row-inset`).
- Row title: 15 / 22 (`--oc-text-row-size`), medium weight, primary ink, a `Link` with `href` (peek or record); never semibold, never accent.
- A person in a column is `PersonCell`, as a row's title `PersonTitle`; requirement codes are `CodeTags`; a passed date is `LateFact` or `DueText`;
  a leading tile is `RowTile` (`ui/layout/RowFacts.tsx`). Tinted tiles belong to the work queue only.
- Use secondary ink for metadata. Wrap when needed to keep names, dates and identifiers visible. Keep the status at the end of the title line.
- Log rows have `--spacing-3` block padding. No page CSS on `.oc-register-table`.
- Row actions: one ghost `⋯` (`RowHoverActions`), always there in secondary ink, in its own place after the status.
  Never draw anything over a row's status and never hide the status on hover.

## Columns

- Headers 13 px (`--oc-text-meta-size`) normal weight, secondary ink, no rule under them (Linear, 18 Dec 2026), may wrap; never louder than a row title.
- Number columns right-aligned with tabular figures (`hasTabularNumbers`). A status column only when rows can differ.
- At 360 px (or when columns would scroll) registers stack to `narrowColumns`: title, then `reference · owner · status`.

## Groups

- `RowSections` > `RowSection`: a 15 px semibold heading on the page with its chevron and count, no fill at rest and no
  line under it (product owner, 22 Dec 2026); the hover fill shows it can be pressed. Put groups needing action first. Preserve existing open groups.
- Pass `mark={<GroupMark tone=… />}` where the group is a state.
- Avoid adding duplicate chips. Keep existing row chips even when a group names the state. `Show all <n>` under a cut group is an `ActionLink`
  inside `Actions isFlush`. One `SelectAllRow` above all groups; sections pass `hasSelectAll={false}`.
- `FoldedRows`: one quiet trigger at the list end, never a band.
- My work's queue is the one dense list: `WorkGroup` headings (sticky, on the page's surface and the content edge, select-all, chevron, `GroupMark`, title, count) over
  44 px `WorkListRow` lines without hairlines (`src/ui/MyWorkLayout.tsx`, DESIGN.md "My work's queue is a dense list").
  Lateness is the due date's tooltip. Do not copy it to a register.

## Filters, sort, paging, selection

- `FilterBar`: search (a soft-filled pill), facet buttons (pills with no edge at rest, never a dashed edge or a
  plus; product owner, 22 Dec 2026): unapplied `Field ⌄` in secondary ink, applied tinted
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
