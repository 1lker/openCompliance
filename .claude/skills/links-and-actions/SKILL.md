---
name: links-and-actions
description: Use when you add or change a link, button, menu, toggle, sort control or overlay footer in apps/web, or decide whether something is a link or a button.
---

# Links and actions

Rules: DESIGN.md §4.4, §4.6, §4.10, §1.6 Footer, §1.8. Components: `apps/web/src/ui/layout/TextLink.tsx`,
`ActionLink.tsx`, `ArrivalBackLink.tsx`, `menuOrder.ts`, `Rows.tsx` (`RowHoverActions`), `ui/PageHeader.tsx`,
`ui/pageHeaderActions.tsx`, `ui/SortMenu.tsx`, `ui/overlay/OverlayFooterActions.tsx`.

## Links: nothing is underlined, at rest or on hover

| What it is | Use |
| --- | --- |
| Words inside a sentence or a fact | `TextLink` (semibold, text colour, never underlined; hover shows the faint hover fill, focus the ring). Pass no `weight` or `hasUnderline` (lint). |
| A step on its own: `View all`, `Show all 27`, `Review gaps`, `Back to vendors`, an empty state's way out | `ActionLink`. `href` → arrow after; label `Back to …` → arrow before; `isExternal` → `↗`; `onClick` without `href` → `⌄`. Under a list: `<Actions isFlush>`. Give `aria-label` when the label needs its section (`Show all 45 in Past due`). |
| A row title | the row's `Link`, primary ink, `href` to the peek or record; the row paints the hover |
| The way back after a cross-area link | `ArrivalBackLink`, drawn by `Page` on the wayfinding line |
| A whole card that goes somewhere | `Tile href` / the card itself; nothing inside it is a second link |
| A catalogue card that opens a preview | `CatalogueCard onOpen`: the whole card is the target, its one action stays on top |

- Never `hasUnderline` and never `text-decoration: underline` (lint in every file, `scripts/no-underline-check.mjs` for
  stylesheets; only `@media (forced-colors: active)` underlines). `ui/ui.css` strips Astryx's hover underline from every
  `Link` and gives it the hover fill; a row, card or tab that owns its hover turns that fill off.
- A `Link` never has `onClick` without `href`. Use `ActionLink` for standalone steps. A labelled destination in `ResultActions` or the peek footer can use `Button href`. Lint refuses a ghost `Button` with `href` in screens.

## Buttons: four variants, one job each

- `primary`: the one main action of the view, in the header, footer or result it acts on. Label = verb + object
  (`Save control`, `Add risk`), never `Submit` or `OK`. A create primary (`New …`, `Add …`, `Record incident`)
  carries `data-create-action="true"` and gets a plus from `withCreateIcon`; add no other decorative icon.
- `secondary` (outlined): every other text action, `Cancel` and `Back` included.
- `ghost`: icon buttons (with `label`, lint), text buttons that carry an icon (`✕ Clear filters`), actions inside a row.
  A ghost text button with no icon is wrong: make it secondary, or an `ActionLink` if it goes somewhere.
- `destructive`: only the confirm button of `ConfirmDialog` (lint refuses it in screens).
- On/off: `ToggleButton`, never `Button aria-pressed`. Two or three views of a list: `SegmentedControl`, never a form value.

## Where actions go

- Result actions follow [DESIGN §4.1](../../../DESIGN.md#result-cards-and-actions). Pass the full labelled buttons to `ResultActions` inside the result section. Keep their order when they stack. Use an outlined secondary beside the primary. Check that `Open check` and `Propose exception` target the displayed check. Verify connector and settings links separately for each role.
- Page header: `[one secondary] [⋯ PageHeaderMenu] [+ Primary]`; pass buttons and `PageHeaderMenu` to `PageHeader`
  `actions`. `PageHeaderMenu` takes no `variant` (lint); never a raw `MoreMenu` in a header.
- Rows: one ghost `⋯` in `RowHoverActions`, secondary ink until hover, focus or an open menu; in its own slot beside the status. No per-row button that repeats the row click.
- Menus: a destructive item is last, after a divider (`withDestructiveLast`), and opens `ConfirmDialog`.
- Sort: `SortMenu`, outlined, current order as its label, icon-only below 640 px, last in `FilterBar`; no `variant`.
- Overlay footers: `OverlayFooterActions` (via `FormDrawer`, `Dialogs`): `Cancel`, secondaries, the primary last from
  640 px. Below 640 px use the paired action rule in DESIGN §4.4. Two related text buttons share the row,
  secondary then primary. Start equal, accommodate the longer label, and stack only when both cannot fit.
  Keep 44 px touch targets and complete labels. The disabled reason sits above the buttons on phones.
- Sizes (DESIGN.md §4.8 "Control sizes"): one density. Every button, the header `⋯`, `SortMenu`, toggles, segmented
  controls and pager steps take the default `md`, 32 px at a fine pointer (icon-only: a 32 px square), in the header,
  region rows, the filter row and footers alike, so header actions line up with the filter row. `sm` (28 px) only in
  log rows, pickers, menus, tab pills and inline copy buttons. Below 640 px and on touch: 44 px. Screens never pass a
  `size`, and no wrapper repoints `--size-element-md`.

## Check

`pnpm exec eslint src`; look at `/ui-gallery.html` "Actions" and the changed screen at 1440 and 360.
