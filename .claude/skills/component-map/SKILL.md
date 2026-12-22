---
name: component-map
description: Use when you must choose which shared component (apps/web/src/ui or Astryx) to use for a job, when you are about to import an Astryx component into a screen, or when you are unsure whether a wrapper already exists.
---

# Picking a component

The map is `docs/design/component-map.md`. Open its "Which component do I use for…" table first, then the row of the
component you picked for its rules and its "Use instead / never" column.

## How to choose

1. Describe the job in words ("a step that stands on its own", "a count the reader acts on", "nothing to show yet").
2. Find the job in the chooser. Use the component it names, from `apps/web/src/ui`, before any Astryx component.
3. Read that component's row: file path, rules, where it is used. Open one existing use (`rg -l '<Name' apps/web/src`)
   and copy its props, not its surroundings.
4. If no wrapper fits and the job will repeat, add or extend the wrapper in `src/ui` (with its CSS there) and add a row
   to the map in the same PR. A screen never styles around a gap in the shared layer.

## Fast answers

| Job | Component |
| --- | --- |
| Inline link / standalone step / row title | `TextLink` / `ActionLink` / row `Link` |
| Header actions | `PageHeader` `actions` with `PageHeaderMenu` |
| Result and its actions | `ResultSection` + `ResultActions` on a record, `ResultCard` in a peek ([DESIGN §4.1](../../../docs/design/reference/pages.md#result-cards-and-actions)) |
| Test summary and run history | `Tile variant="record"` followed by `Region` and `RegisterTable kind="log" frameRows` |
| Row actions | `RowHoverActions` (`⋯`) |
| State of a record | `LifecycleText`, `CheckResultBadge`, `DueText`, `CoverageText`, `ConnectorHealthText`, `DispositionText` |
| Titled part of a page | `Region` |
| Record facts | `Facts` |
| Figures | `TileGrid` + `StatTile` |
| Records | `RegisterTable`, `Rows` + `ListRow`, `RowSection` for groups |
| Filters, sort, paging | `FilterBar`, `SortMenu`, `Pager` / `RecordPages` |
| Create / edit / confirm | `FormDrawer`, `FormDialog`, `ConfirmDialog`, `ReasonDialog` |
| Read without leaving the list | `PeekPanel` + `PeekBlock` |
| Empty / failed / missing / not set up | `EmptyState`, `PageFailure` / `Notice`, `RecordNotFound`, `NotSetUp` |
| Loading | `PageSkeleton`, `RegionSkeleton`, `PeekSkeleton`, `InlineTextSkeleton`, `CellPendingSkeleton` |
| Feedback after an action | `useActionToast` (`ui/feedback.ts`) |
| Person, date, identifier | `Person` / `PersonFact`, `DateText` / `RelativeTime`, `Identifier` / `MachineText` |

## Never in a screen

- Astryx `Badge`, `StatusDot` (only `src/ui/status`), `Drawer`, `Dialog`, `AlertDialog`, `Card`, `Table`, `Pagination`,
  `Skeleton`, `MetadataList`, `ResizeHandle`, `useToast`, layout primitives (`VStack`, `HStack`, `Grid`, …).
- `hasUnderline` or a stylesheet underline, a ghost `Button` with `href`, `Button variant="destructive"`, `RingStatCard`.
- New uses of Astryx `EmptyState` or a bare `Banner` for a page condition: use `ui/states`.

Lint refuses most of these (component map, "What lint enforces"). The rest are in the map's "Follow-ups"; do not add new
sites, and move an old one when you touch its file.
