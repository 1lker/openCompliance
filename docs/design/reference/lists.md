# Lists, tables and filters

Rows, columns, groups, filters, sorting, paging and selection. The guide in [DESIGN.md](../../../DESIGN.md) comes first: where a line here disagrees with it, the guide wins.

## In short

Rules: DESIGN.md §4.3, §4.4 (row titles and row actions), §4.9 rhythm, §1.5 (current row), pattern 10 (bulk actions).
Code: `apps/web/src/ui/layout/RegisterTable.tsx`, `Rows.tsx` (`Rows`, `ListRow`, `RowSummary`, `DividerRows`,
`FoldedRows`, `RowSection(s)`, `RowHoverActions`), `ItemLines.tsx`, `FilterBar.tsx` (`FilterBar`, `FilterSelector`,
`NarrowFilters`), `ui/SortMenu.tsx`, `ui/states/Pager.tsx`, `RecordPages.tsx`, `SelectAllRow.tsx`.

### Which wrapper

- Records with columns: `RegisterTable kind="records"`; logs and run histories: `kind="log"`. One line per record:
  `Rows` + `ListRow` / `RowSummary`. Static entries: `DividerRows`. Never Astryx `Table` (lint) or `List` in a screen.
- For test runs, use `ProofList` with a `ProofRow` for each run inside the Runs region. Pass the pagination failure to `Region banner` so it spans the same width as the rows. See [DESIGN §4.1](pages.md#result-cards-and-actions).
- The wrapper owns density, dividers, hover, control size and stacking; a screen passes no `density` or `size`.

### Rows

- A register sits in the 1200 column. Below a 1040 px box, or while any fact or status would be cut in its place
  (`RegisterTable` measures it; all tables of a page agree), a row is two lines (`RowSummary meta` / `date`). Otherwise
  it is one line with each fact in its own aligned place: pass the same facts as `RowSummary columns`
  (`{ key, size, content }`, sizes `short`, `person`, `owner`, `level`, `reference`, `text`, `phrase`, `date`, `due`, `deadline`, `time`,
  `long-time`; `statusSize="long"` where the longest chip is a phrase).
  Name every column once per page with `factHeaders` (keys in the columns' order; on a grouped list the first open group's table, which draws them above that group's heading),
  never one for a column no row fills, and word each fact to read alone in the two-line row (`Review 17 Jan 2027`); add a place only
  while a row of the list can fill it; never pass a width.
- No line between rows (product owner, 17 Dec 2026), in a list, a log, a checkbox list and a table with column
  headers alike: rows are told apart by space and the hover fill; a table has no rule under its column names either (Linear, 18 Dec 2026).
  Pass no `hasDividers`, and never put an interactive Astryx `ListItem` or a raw `Table` in a screen. Never add a
  hairline between rows. Hover uses `--color-overlay-hover` and selected rows use `--oc-selected-bg`.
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

### Columns

- Headers 13 px (`--oc-text-meta-size`) normal weight, secondary ink, no rule under them (Linear, 18 Dec 2026), may wrap; never louder than a row title.
- Number columns right-aligned with tabular figures (`hasTabularNumbers`). A status column only when rows can differ.
- At 360 px (or when columns would scroll) registers stack to `narrowColumns`: title, then `reference · owner · status`.

### Groups

- `RowSections` > `RowSection`: a 15 px semibold heading on the page with its chevron and count, no fill at rest and no
  line under it (product owner, 22 Dec 2026); the hover fill shows it can be pressed. Put groups needing action first. Preserve existing open groups.
- Pass `mark={<GroupMark tone=… />}` where the group is a state, except where each row leads with its own mark (Controls).
- Avoid adding duplicate chips. Keep existing row chips even when a group names the state. `Show all <n>` under a cut group is an `ActionLink`
  inside `Actions isFlush`. One `SelectAllRow` above all groups; sections pass `hasSelectAll={false}`.
- `FoldedRows`: one quiet trigger at the list end, never a band. Several folds below each other take `isIndented`, so their rows do not read as siblings of the triggers.
- My work's queue is the one dense list: `WorkGroup` headings (sticky, on the page's surface and the content edge, select-all, chevron, `GroupMark`, title, count) over
  44 px `WorkListRow` lines without hairlines (`src/ui/MyWorkLayout.tsx`, DESIGN.md "My work's queue is a dense list").
  Lateness is the due date's tooltip. Do not copy it to a register.

### Filters, sort, paging, selection

- `FilterBar`: search (a soft-filled pill), facet buttons (pills with no edge at rest, never a dashed edge or a
  plus; product owner, 22 Dec 2026): unapplied `Field ⌄` in secondary ink, applied tinted
  `Field | value ×`, default-valued primary ink with a chevron; `SegmentedControl` for a mode, count, then
  `SortMenu` last. Pages pass no `variant`. A row with more than two facets keeps them all behind one `Filters`
  button at every width (product owner, 23 Dec 2026); below 40rem any facet folds into `NarrowFilters`.
- A first and a last day are one `DateRangeFilter` chip (quick ranges above a range calendar), never two date
  fields. A filter whose switch stands on the row with its choice in view needs no token: `Changes`, `All`, `Viewed` in the activity log, which gets one on a phone, where the switch waits behind `Filters` (product owner, 24 Dec 2026). An applied filter is never hidden: in a full row the unapplied facets fold into `Filters` first, and
  `NarrowFilters` lists two or more applied filters as removable tokens under the search.
- Paging: `Pager` via `RegisterTable pagination` (`26–50`, `1–25 of 143`, en dash; outlined `Previous page` /
  `Next page`), never a guessed total. Cursor lists: `RecordPages` / `CursorPagination` (`Page 3`). "Load more" only on
  newest-first logs. Never Astryx `Pagination` (lint).
- Selection: on wide fine-pointer screens checkboxes sit inside the row before the title, show on row hover or focus and on every row
  once one is selected; select-all stays hidden until a row is selected, and shows on its own focus. The selection
  toolbar (`SelectionToolbarFrame`) replaces the filter bar in place; sticky at the bottom below 40rem.

### Check

At 1440: do titles line up with the page title, and do hairlines stop at the content edge? At 360: stacked rows,
`⋯` on the title line, no horizontal scroll. Then `pnpm exec eslint src`.

## 4.3 Lists and tables

> **Changed by the guide (22 Dec 2026).** The Controls list follows [DESIGN.md](../../../DESIGN.md#the-list): a mark and words in place of the row's chip, a bar whose legend filters, one `Filters` button. On the other registers the filters also stand behind one `Filters` button (product owner, 23 Dec 2026); they keep the chips described here until the product owner decides about those.

| Region | Density | Control size in the row | Wrapper |
| --- | --- | --- | --- |
| Register tables of records (controls, risks, vendors, policies, tests, members, findings, engagements, scope, connectors, tokens, email domains, incidents, processing activities, data subject requests, changes, internal audits, Trust Center, vulnerabilities) | `balanced` | default (`md`) | `RegisterTable kind="records"` |
| Logs and run histories (Activity, evidence checks, test runs, delivery history, connector run lists) | `compact` | `sm` | `RegisterTable kind="log"` / `Rows kind="log"` |
| Settings rows and short selection lists | `spacious` (`List`) | default (`md`) | `Rows kind="settings"` |
| Page header | — | default (`md`, 32 px at a fine pointer, §4.8 "Control sizes"), as tall as the filter row under it; one size per row | `PageHeader` |
| Region heading row | — | as the page header: default (`md`) | `Region` |
| Filter row, pager | — | default (`md`): search, chips, `Filters`, `SortMenu`, segmented control and pager steps one height; a form field keeps claude.ai's 40 px | `FilterBar`, `Pager`, `ui/forms/fields.css` |
| Peek and drawer footers | — | default (`md`), one size per row | `Actions` |
| Pickers and menus | `compact` | `sm` | `RecordPicker`, menus |

`RegisterTable` and `Rows` own `dividers="rows"` / `hasDividers`, `hasHover`, density and in-row control size (`SizeProvider`); no screen passes `density` or a control `size`.

| Thing | Setting |
| --- | --- |
| Column widths | Proportional or shared presets inside `RegisterTable`. A screen never passes layout spacing or scroll wrappers |
| Scroll | The `Table` owns its overflow. No wrapper `div` with `overflow-x` |
| Paging on a page | `Pager` (`src/ui/states`) passed through `RegisterTable`'s `pagination` slot: the rows on screen (`26–50`, or `1–25 of 143` when the server sends a total, an en dash) and two outlined steps, `Previous page` and `Next page`, linked with `getPageHref` where the page lives in the URL, with the count text beside the filters (`30 controls · next review first`). Never a total we do not have. A register its API pages by cursor (risks, policies, access reviews, documents, assigned policies) passes `RecordPages` there instead, which draws the same `Pager` (`CursorPagination`, showing `Page 3` when there is no range): `usePagedRecordsQuery` with `numbered` and the URL's `page` reads the pages before it (`usePageInUrl`), and Previous and Next replace the address |
| Paging a list inside a record or a drawer | `RecordPages` (`src/ui/layout`), which draws `Pager` with the list's `pageSize` and `itemCount` under the last row, one page at a time, no pager for a single page, and a page that fails shows its failure and Retry where the pager is while the rows read last stay. The page is kept in the URL where the list owns one; a section of a record keeps it while the record is open. Data comes from `usePagedRecordsQuery` with `numbered`, or `useNumberedPages` for a section that reads its own list |
| Paging inside a picker | The Table's `useTableInfiniteScroll` plugin |
| "Load more / older" buttons | Only on time-ordered logs and feeds read newest first (activity, audit timelines, revision history, delivery log, connector run history), where new entries shift what a numbered page holds. Record lists page by number |
| Stacked rows | `RegisterTable` measures the box it sits in and swaps automatically to `narrowColumns` (stacked rows: title, then `reference · owner · status`, then result and due text) when the box is narrower than 640 px, when the columns would scroll sideways, or when a word does not fit its column. Wide cells never break a word. The register tries its columns again when the box grows wider than where they did not fit |
| Columns on a wide register (issue #1050, 17 Dec 2026) | A register row is two lines (title and status, over one meta line) until the box the table sits in is 1040 px wide (a 1366 px window with the sidebar open) and every fact fits its place. Then `RowSummary columns` draws one line: the title, then each fact in its own place, then the status and `⋯`. A place has a named size (`short` 6.5rem, `person` 7.5rem, `owner` 10.5rem for a person the row can change, `level` 9rem for one word on a scale under a sortable heading, `due` 9.75rem for a day that takes a second line under its `Overdue` chip, `reference` and `text` 9rem, `phrase` 9rem for a few words that wrap (only a word longer than the place counts as cut), `date` 12rem, `deadline` 15.5rem for a named deadline with its time, or two of them, that wraps in a longer language, `time` 15.5rem, `long-time` 18rem for longer labels such as `Requested until`), never a width a screen passes, so the same fact stands at one x down the list and across the tables of a grouped list. A header row names every column once per page (`factHeaders`, 22 Dec 2026), with no line under it; each fact is still worded so it reads alone in the two-line row. The status keeps one width (9rem; `statusSize="long"` 13.5rem where the longest chip is a phrase) and ends at the same x as before. The title keeps 15rem and wraps; past that the fact places narrow together, except `level` and `due`, which keep their width, and `owner`, which keeps 8.75rem. **No fact is ever cut:** `RegisterTable` measures every place and the status before paint, and when one does not hold its text (a long owner, a German date, `Certificate valid until 18 Oct 2027` at 1366 px) the register keeps its two-line rows, and so does every other table of the page (`RowColumnsScope`, set by `Page`), so a grouped list never mixes the two. It tries again in a wider box or when it holds other records. A place exists only while a row of the list can fill it (open threads, an incident's breach clock). `meta` and `date` still draw the two-line row below 1040 px, in a `ListRow` and on a phone. Done for Controls, Risks, Vendors, Policies, Incidents, Changes, Access reviews, Applicability statements, Assets, Exceptions, Custom rules, Data subject requests, Evidence documents and requests, External findings, HIPAA assessments, safeguards, threats and versions, Incident follow-ups, Internal audits, Management reviews, Corrective actions, Devices, Leavers, People, Trainings, Processing activities, Prowler scans, Answer library, Questionnaires and their questions, Tests, Trust Center documents and Vulnerabilities; a register without `columns` keeps two lines at every width |
| Filters | One row above the table via `FilterBar` (R4): search `TextInput` first (a soft-filled pill, no edge), then, where the list has at most two facets, one chip per facet (more than two stand together behind `Filters`, and every applied one is a removable `Token` on the line under the row; product owner, 23 Dec 2026) (`Selector` / `MultiSelector`; `FilterBar` draws them as pills, like the search, `Filters` and applied tokens, and pages pass no `variant`): no edge at rest (never dashed, never a leading plus; product owner, 22 Dec 2026): the facet name in secondary ink with a chevron when unapplied, tinted `Facet | value` with `×` when applied (a `MultiSelector` too: `Owner | Priya Shah`, `State | 2 selected`), primary ink with a chevron when it has a default value; `SegmentedControl` for a two- or three-way mode, then muted count text, and the sort (`SortMenu`, an outlined button with the current order as its label, icon-only below 640 px) last. Below 640 px the facets fold into one button (`NarrowFilters` in `ui/layout/FilterBar.tsx`): `Filters` with none applied; with exactly one facet applied to one value, that facet and value in the text the wide chip shows (`Result: Failed`, the pattern translated as `namedFilter`), cut with an ellipsis where the row has no room, and announced as `Filters, Result: Failed`; the count otherwise (`Filters (2)`, also for a custom picker or a changed scope switch, which have no short name), and from two applied filters on each one is also a removable `Token` (`Severity: High`, `Found: Last 30 days`) on a line under the search, so none is hidden behind the button. A date range is one filter (`DateRangeFilter` in `ui/layout/DateRangeFilter.tsx`), never a first-day and a last-day field: a chip in the row's shape with a calendar icon, `Found ⌄` unapplied and tinted `Found | Last 30 days ×` applied, that opens four quick ranges (last 7, 30 and 90 days, this year, in UTC days) above a one-month range calendar, under the chip at a fine pointer and as a sheet on a phone; it names a quick range by its name and any other range by its two days, and counts once in `Filters (N)`. On a wide row without room for every facet the applied ones keep their place and the unapplied ones fold into `Filters` first, and an applied one the row still has no room for is a removable `Token` on a line under the row; a facet chosen inside the open popover moves into the row when the popover closes. A scope item (a `SegmentedControl`, an `isScope` picker) is never the named filter. A search that also reads a field the row does not show (a request's summary) shows the text from the match on as one muted line under the row's facts (`RowSummary` `note`, cut at its end, with a leading ellipsis when the field began earlier), only while that term is in the search; it is the one exception to the two-line row |
| Groups in a list | `RowSection` (`src/ui/layout/Rows.tsx`): one group of a list as a section that folds, its label and count as the trigger (`Failed 49`). Every group that folds, on every screen, keeps one order: the chevron, the group's mark (none where each row leads with its own, as on Controls), the label, the count (left out where the lead bar above the list already counts the groups, as on Controls and a connector's page); a select-all box, where there is one, stands before the chevron. The trigger is a filled bar with no line under it, as Linear's group headers (product owner, 18 Dec 2026): a rounded muted fill (`--color-background-muted`) in the place a row's fill has, no border, the label at medium weight, the count as secondary supporting text in tabular figures, and on hover the hover overlay over the fill (on the page the header is as wide as the content column and its chevron sits `--spacing-3` inside). The group that needs action comes first and starts open; groups that need nothing start folded. A section holds its own `RegisterTable` of the first rows and a `Show all <n>` link that sets the matching filter and keeps the order the section had, with the section's name in its accessible name (`Show all 45 in Past due`); the click moves focus to the first row of the list it opens. A group cut at its first rows under a filter the counts do not follow shows its label with no count, never the number of rows it happens to show. A list whose rows can be selected keeps one select-all, `SelectAllRow` above its sections, and each section's `RegisterTable` takes `hasSelectAll={false}`; it selects the rows of the open sections, never those of a folded one. A section that groups by a state names it once, in its label: its rows do not repeat that state's chip (2.6), and keep every other state |
| Column headers | 12 px (`--text-supporting-size`) normal weight, secondary ink, no rule under them (Linear, 18 Dec 2026), may wrap; number columns right-aligned with tabular figures; never louder than a row title |
| Selection checkboxes | With a fine pointer from 1024 px up, the selection column holds the row's start padding and the checkbox only, the register moves out by the checkbox (`--spacing-6`), and the titles line up with the page title. A row's checkbox shows on the row's hover and focus, and on every row once one is selected; the select-all checkbox shows once a row is selected, and on its own focus (pattern 10). On touch and below 1024 px the column and checkboxes show as before |
