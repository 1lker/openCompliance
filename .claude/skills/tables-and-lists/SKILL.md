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
- The wrapper owns density, dividers, hover, control size and stacking; a screen passes no `density` or `size`.

## Rows

- One 1 px `--color-border` hairline between rows, none above the first or below the last; square fill, no radius,
  no bar. Hover `--color-overlay-hover`; checked or current `--color-overlay-pressed`.
- Rows, hairlines and the header rule sit on the content edge; only the hover and focus fill reaches `--spacing-3`
  past it, drawn behind the row. The gutter checkbox sits outside.
- Row title: medium weight, primary ink, a `Link` with `href` (peek or record); never semibold, never accent.
- Meta line: one line, secondary, ellipsis; at most three facts. Status at the end of the title line.
- Log rows have `--spacing-3` block padding. No page CSS on `.oc-register-table`.
- Row actions: one ghost `⋯` (`RowHoverActions`); on wide hover screens it overlays the status instead of a column.

## Columns

- Headers 13 px (`--oc-text-meta-size`) medium, secondary ink, may wrap; never louder than a row title.
- Number columns right-aligned with tabular figures (`hasTabularNumbers`). A status column only when rows can differ.
- At 360 px (or when columns would scroll) registers stack to `narrowColumns`: title, then `reference · owner · status`.

## Groups

- `RowSections` > `RowSection`: a plain header on a hairline (transparent, 1 px bottom border, medium label, count as
  tabular secondary text, subtle hover). Needs-action group first and open; groups with nothing to do folded.
- The group label names the state, so its rows drop that chip. `Show all <n>` under a cut group is an `ActionLink`
  inside `Actions isFlush`. One `SelectAllRow` above all groups; sections pass `hasSelectAll={false}`.
- `FoldedRows`: one quiet trigger at the list end, never a band.

## Filters, sort, paging, selection

- `FilterBar`: search (hairline box, no fill), facet chips (`--radius-element`, never pills): unapplied dashed `+ Field`,
  applied solid `Field | value ×`, default-valued solid with a chevron; `SegmentedControl` for a mode, count, then
  `SortMenu` last. Pages pass no `variant`. Below 40rem facets fold into `NarrowFilters`.
- Paging: `Pager` via `RegisterTable pagination` (`26–50`, `1–25 of 143`, en dash; outlined `Previous page` /
  `Next page`), never a guessed total. Cursor lists: `RecordPages` / `CursorPagination` (`Page 3`). "Load more" only on
  newest-first logs. Never Astryx `Pagination` (lint).
- Selection: on wide fine-pointer screens checkboxes hang in the gutter, show on row hover or focus and on every row
  once one is selected; select-all stays hidden until a row is selected, and shows on its own focus. The selection
  toolbar (`SelectionToolbarFrame`) replaces the filter bar in place; sticky at the bottom below 40rem.

## Check

At 1440: do titles line up with the page title, and do hairlines stop at the content edge? At 360: stacked rows,
`⋯` on the title line, no horizontal scroll. Then `pnpm exec eslint src`.
