# Links and buttons

What is a link, what is a button and where each stands. Nothing is underlined. The guide in [DESIGN.md](../../../DESIGN.md) comes first: where a line here disagrees with it, the guide wins.

## In short

Rules: DESIGN.md §4.4, §4.6, §4.10, §1.6 Footer, §1.8. Components: `apps/web/src/ui/layout/TextLink.tsx`,
`ActionLink.tsx`, `ArrivalBackLink.tsx`, `menuOrder.ts`, `Rows.tsx` (`RowHoverActions`), `ui/PageHeader.tsx`,
`ui/pageHeaderActions.tsx`, `ui/SortMenu.tsx`, `ui/overlay/OverlayFooterActions.tsx`.

### Links: nothing is underlined, at rest or on hover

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

### Buttons: four variants, one job each

- `primary`: the one main action of the view, in the header, footer or result it acts on. Label = verb + object
  (`Save control`, `Add risk`), never `Submit` or `OK`. A create primary (`New …`, `Add …`, `Record incident`)
  carries `data-create-action="true"` and gets a plus from `withCreateIcon`; add no other decorative icon.
- `secondary` (outlined): every other text action, `Cancel` and `Back` included.
- `ghost`: icon buttons (with `label`, lint), text buttons that carry an icon (`✕ Clear filters`), actions inside a row.
  A ghost text button with no icon is wrong: make it secondary, or an `ActionLink` if it goes somewhere.
- `destructive`: only the confirm button of `ConfirmDialog` (lint refuses it in screens).
- On/off: `ToggleButton`, never `Button aria-pressed`. Two or three views of a list: `SegmentedControl`, never a form value.

### Where actions go

- Result actions follow [DESIGN §4.1](pages.md#result-cards-and-actions). Pass the full labelled buttons to `ResultActions` inside the result section. Keep their order when they stack. Use an outlined secondary beside the primary. Check that `Open check` and `Propose exception` target the displayed check. Verify connector and settings links separately for each role.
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

### Check

`pnpm exec eslint src`; look at `/ui-gallery.html` "Actions" and the changed screen at 1440 and 360.

## 4.4 Links and buttons

**Paired actions on phones (owner decision, 20 Dec 2026).** Below 640 px, two related text buttons in a page header, panel or form footer share the available row with the standard gap. Place the secondary action first and the primary last, in the same visual and keyboard order. Start with equal widths. If one translation needs more room, let it borrow space from the shorter button. Stack the pair only when the two complete labels, icons, padding and gap cannot fit together. Keep normal typography, visible labels and a touch target at least 44 px high. Leave single actions, menu triggers, icon navigation and destructive confirmations to their own patterns.

Use `Actions sharePair` for the header or peek footer and `FormDrawer inlineFooterActions="share"` for a cancel and submit pair. Check every related pair in the screens you change at 360 px, including Turkish and a longer translation. Verify that widening the screen preserves focus and restores desktop alignment.

- **A row title is a `Link`** in primary ink (`--color-text-primary`) with no underline and no accent link colour (R5), whose `href` is the peek or record URL so it can be opened in a new tab and copied. The whole register row is clickable, with a rounded (`--radius-element`) `--color-overlay-hover` fill and a visible focus ring in the same shape. **The fill never sticks out of what holds the list** (product owner, 16 Dec 2026): the text stays on the content line, level with the page title, the tabs and the section titles, and the fill reaches `--spacing-3` past it on both sides (`--oc-row-reach`), into the page's own padding or short of a card's edge (product owner, 22 Dec 2026). A filled row hides the hairline above and below it. A list none of whose rows can show a fill keeps its text on the content line. The title is medium weight; no link is underlined. No per-row button repeats the row click; extra row actions live in a `⋯` `MoreMenu` at the row end, in `RowHoverActions`: a ghost `⋯` that is always there, in secondary ink until hover, focus or an open menu, in its own place after the status (it never sits over the status, and the status never fades for it; a row without a `⋯` among rows that have one keeps the slot, so every status ends at one x). `isBusy` shows its progress on the trigger (`aria-busy`) until a running action settles (a row without a page of its own, such as Required policies, may show its one most-used action as a quiet ghost button on hover beside `⋯`). List collections (`Rows`) use `ListRow` so whole-row clicks open the row's single target, `⋯` sits on the title line rather than in a fixed `endContent` side column that starves narrow viewports, the meta line stays on one line with ellipsis and hover tooltip, and in-row links render in primary ink without underlines or mid-word breaks. A row that only goes somewhere (a peek's `Record sections`) ends with a quiet chevron after its count. Use `ActionLink` for standalone navigation. Grouped result destinations use `Button href` inside `ResultActions`.
- **Links read as a list** (`A, B, C`: requirement codes, control titles) go through `CommaList` (`layout/TextHelpers`): its links are drawn inline, so each comma is plain text after the link's last word and a line wraps between links or inside a long title, never before a comma (an Astryx `Link` alone is an inline-flex box a browser may break away from its comma). Plain text and `RequirementCode` lists need no helper.
- No Back buttons on pages. The wayfinding is quiet, at every width: the ancestors joined by `›` (`Breadcrumbs`, never with a `separator` prop) in the shell's top row, after the workspace's name (`TopBarTrail`; product owner, 18 Dec 2026: one place on every page, never above the title on some and in the top row on others), and `‹ <origin>` (`ArrivalBackLink`, only after a cross-area link) on a line above the title. Secondary ink, never underlined, primary ink on hover. Below 640 px the trail stands alone in the top row, without the workspace's name, on one line: a long trail shortens its crumbs with an ellipsis. A page outside the shell's own frame (in a dialog, a pane or another page, or a public page) keeps its trail above its title. `Back` exists only between the steps of a stepped drawer or setup page.
- At most one primary button per view. Place it in `PageHeader`, a footer or the result section that owns the action. Other header actions are secondary: at most one stays visible beside the primary and the rest are items of the header's one `MoreMenu` (a header with no primary keeps its buttons). `Cancel` and every other text action are secondary (outlined); ghost is for icon buttons, text buttons that carry an icon (`✕ Clear filters`) and actions inside a row. A create primary (`New …`, `Add …`, `Create …`, and `Record incident`, `Record exercise`, `Define custom rule`) leads with a plus, which `PageHeader` adds (`withCreateIcon` in `ui/pageHeaderActions.tsx`). Destructive is only the confirm button of a `ConfirmDialog` (lint refuses `variant="destructive"` in a screen).
- **One secondary-action style.** An action that changes something in place, in a page header or at the end of a region's title row, is `Button variant="secondary"` at its region's control size. A standalone step outside a result action group is an `ActionLink` (`ui/layout/ActionLink.tsx`): a ghost `Button` at the row's control size, label in primary ink, never underlined, with a secondary-ink mark that names the move: an arrow after the label, before it for `Back to …`, `↗` for an outside page (`isExternal`), `⌄` for an in-place step without `href` (`Show all 27`). It is used at the end of a region's title row (`View all`), under a list (`Show all <n>`, inside `Actions isFlush`), as a row's one next step, as an empty state's way out and beside other buttons. The theme's link colour is the text colour, so a bare `Link` there reads as plain text. A `Link` stays for a row title; words inside a sentence or a fact are a `TextLink`, never underlined at rest, and `hasUnderline` is never used (4.10). Apart from `ActionLink`, whose mark names it, `ghost` is only for icon buttons, text buttons that carry an icon and in-row actions, never for a region action beside a secondary one, and never with `href` in a screen (lint). An empty state's in-place action is a secondary `Button`, never ghost. A button that stays on or off is a `ToggleButton`, never a `Button` with `aria-pressed`. A choice between two or three views of one list is a `SegmentedControl`, not a pair of buttons, and never a form value.
- **Result actions (§4.1).** Use `ResultActions` with one clear primary when appropriate and outlined secondary buttons. Keep button heights, gaps, text baselines and icon centres aligned. On desktop, use equal widths for adjacent record actions, sized to fit the longest label. In a desktop peek with three actions, put the primary across the first row and give the two secondary actions equal space below. Below 40rem stack full-width buttons with at least 44 px touch targets. Let the row grow for translations. Keep the visual and keyboard order the same.
- Touch targets: one rule in `ui/ui.css` on `var(--spacing-11)`, below 40rem and on a coarse pointer, for every button, tab, menu item and link outside running text (a link inside a sentence keeps its line, as WCAG 2.5.8 allows). The 12 CSS copies and 14 inline styles go.
- No inline `style` objects for size or spacing.
