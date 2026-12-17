# Design language

Decided 4 Dec 2026 for `main` `b4e2694`. This section is canonical. Where it differs from an older line in this file, this section wins; each such difference is listed in "What this changes in the older text" at the end.

Open Compliance has one design language of its own. It is built on [Astryx](https://github.com/meta/astryx) (`@astryxdesign/core` 0.7.17, theme Neutral, by Meta Open Source, MIT; [documentation](https://astryx.atmeta.com/storybook/)). Credit: this paragraph, the README, and `About` in the account area, which opens a dialog headed `Interface built with Astryx` (today a button in the rail dock and in the participant top bar; the decided account menu will hold it).

Sources used: the component inventory and interaction census of 4 Dec 2026, the twelve contact sheets, UX-FOUNDATION.md (approved 3 Dec), and each Astryx component's own `*.doc.mjs`. Astryx facts below were read from those docs, not from memory.

## 0. The five rules everything else follows

1. **One implementation per job.** Every job is done by an Astryx component or by one wrapper in `apps/web/src/ui`. A module never builds its own.
2. **Screens own no layout.** A screen passes no gap, padding, width, density or className, renders no raw layout element and imports no stack, grid, section, card or layout component; the wrappers in `src/ui` own every frame and every space (§4.9). There is no module CSS.
3. **Stay in context.** Opening a record from a list opens a side panel over the list. A new page is the exception and has to earn it (section 1.2).
4. **Quiet by default.** Every status is an Astryx badge drawn as a status chip with its own shape icon (section 2): normal states are an uncoloured outline chip whose icon alone carries the hue, and only states someone must act on (Attention, Failure) are tinted. A chip never repeats what its section, tab, filter or heading already says (2.6). Non-state values (governing dates, counts, roles, categories, "No review date", "No policy linked") stay plain text.
5. **The URL says what is open.** Reload, Back and a copied link all give the same screen.

`pnpm --dir apps/web lint` enforces the layout, stylesheet, inline-`style`, drawer and feedback rules. `oc-layout/screen-owns-no-layout` runs in its own ESLint namespace on every script file under `src` outside `src/ui/**` and `src/main.tsx` so `eslint-suppressions.json` cannot hide layout violations: it refuses spacing and sizing props (`gap`, `padding*`, `margin*`, `width`, `minWidth`, `maxWidth`, `height`, `contentWidth`, `density`, `className`, `xstyle`), raw HTML layout elements, direct imports of Astryx layout/dialog components (`VStack`, `HStack`, `Stack`, `StackItem`, `Grid`, `GridSpan`, `Center`, `Section`, `Card`, `Layout*`, `Toolbar`, `Dialog`, `AlertDialog`), and `type="body"` or `size` on `Text`. Outside `src/ui` and `src/main.tsx`, lint also refuses every stylesheet import (zero module CSS files remain outside `src/ui`), any new inline `style`, direct `useToast` / `Drawer` imports, `role="alert"` on anything but a `Banner`, and `status="success"` on any element. A reviewer refuses any `oc-layout/*` suppression or raised `no-restricted-syntax` count in `eslint-suppressions.json`, any `*.css` file outside `src/ui`, and `@import` inside a stylesheet under `src`.

## Component rules (design system, Dec 2026)

Decided 16 Dec 2026 in the design-system review: every shared component was researched against shadcn/ui, Radix, Linear, Vercel Geist, Stripe and Primer ([docs/design/research.md](docs/design/research.md)), redesigned in `apps/web/src/ui`, and corrected once more after an independent critique. These are the rules that matter most; where an older line in this file disagrees, these and the sections they cite win. Which shared component does which job, and the rules that govern each one, is in [docs/design/component-map.md](docs/design/component-map.md). Before any UI change, run the checklist in `.claude/skills/design-rules/SKILL.md`.

1. **No description under a page title**, on any page (§4.7). `PageHeader` has no `description` prop.
2. **Nothing is ever underlined, at rest or on hover** (product owner, 16 Dec 2026). Words inside a sentence or a fact are a `TextLink` (semibold); a link that stands alone as a step is an `ActionLink` (a quiet button whose mark says where it goes: `→`, `←` for `Back to …`, `↗` outside, `⌄` in place); a row title is a plain `Link` on the row's hover; a catalogue card that opens a preview is a target as a whole. On hover a link takes the faint hover fill, and keyboard focus the focus ring. Never `hasUnderline`, never `text-decoration: underline` outside forced colours (§4.4, §4.10).
3. **Four button variants, one job each.** `primary`: the one main action of a view; a create primary (`New …`, `Add …`, `Create …`, `Record incident`) leads with a plus, which `PageHeader` adds. `secondary` (outlined): every other text action, `Cancel` and `Back` included. `ghost`: icon buttons, a text button that carries an icon (`✕ Clear filters`) and actions inside a row. `destructive`: only the confirm button of a `ConfirmDialog` (§4.4).
4. **One primary per view.** The header reads `[one secondary] [⋯] [+ Primary]`: further actions fold into the one outlined `PageHeaderMenu`. A row's extra actions are one ghost `⋯` in `RowHoverActions`, destructive items last after a divider (§4.4, §4.6).
5. **A status is a chip from `src/ui/status`, placed by context.** Only the families (`LifecycleText`, `CheckResultBadge`, `DueText`, …) draw a status; `Badge` and `StatusDot` are imported in `ui/status` alone. Normal states are a quiet outline chip whose icon carries the hue; only Attention and Failure are tinted. No chip repeats its page title, tab, filter or heading; one chip per row (§2.1, §2.6).
6. **One tab style.** A page's or an area's tabs are 28 px pills on a hairline, the current one the current marker, the accent's soft fill (`--oc-current-bg`) with its strong ink (`--oc-current-ink`) at medium weight (`record-page.css`; Indigo direction, 16 Dec 2026), its count at 85% opacity (AA on the current fill). A secondary row (a list's views under the area's tabs, tabs inside content) is a segmented control. Screens never style tabs ("Areas with section tabs").
7. **One page title, one quiet wayfinding line.** `PageHeader` alone draws the `h1`: 24 / 32 semibold (22 / 28 below 640 px). Above it, one line: `‹ Origin` (`ArrivalBackLink`), a hairline, the ancestors joined by `›`, in secondary ink, never underlined. A region title is 15 / 20 semibold, from `Region` (§4.2, §4.4).
8. **Cards come from the shared layer.** On record and connection pages each titled region is a card with a tinted title bar, drawn by `src/ui` CSS; Astryx `Card` is used only inside `src/ui` (`Tile`, `StatTile`, `WideTile`, `CatalogueCard`, `SecretCard`). Nothing bordered sits inside a card, and every card keeps one anatomy (§4.1, §4.10).
9. **A row's fill stays inside what holds the list** (product owner, 16 Dec 2026). No line between rows (product owner, 17 Dec 2026): a row is told apart by its two lines, the space around them and the fill under the pointer; a table with column headers and a log carry none either (product owner, 17 Dec 2026, evening); a table keeps only the one rule under its column names. Title medium weight. The hover, focus and selected fill is a rounded box (`--radius-element`): on the page it runs from content edge to content edge, level with the tab line, the search field and the hairlines, and the row's text sits `--spacing-3` inside it; inside a card the text stays on the card's content line and the fill reaches `--spacing-3` past it, short of the card's edge. The checkbox sits inside the row. The status never gives way to anything: the row `⋯` has its own place after it and is always there, in secondary ink (§4.3, §4.4).
10. **A filter row is one control shape.** `FilterBar`: search, facet buttons (a solid hairline like the search and the sort: `Field ⌄` in secondary ink until applied, then tinted `Field | value ×`; never a dashed edge or a plus, product owner, 16 Dec 2026), `Filters`, the count, then `SortMenu` last. Pages pass no `variant`; below 40rem facets fold into `NarrowFilters` (§4.3).
11. **A side panel is a floating card with three zones.** `FormDrawer`, `PeekPanel` and `InfoDrawer` float 8 px clear of the top, end and bottom edges from 640 px (dialog radius, one hairline border; full screen below 640 px): a header bar with a hairline under it, a body on the page ground whose content sits in primary-surface section cards, and a footer bar with a hairline above it that holds the disabled reason at the start, then `Cancel` (outlined), any secondary and the one primary. Dialogs keep no header or footer rules (§1.6).
12. **A form keeps one rhythm.** 28 px between fields, 12 px from label to field, titled sections inside the same rhythm; a `MultiSelector` in a form shows the chosen labels; date and number fields are short (§1.6).
13. **A state's look comes from where it stands.** Empty on a page is a blank slate in a solid hairline frame (the cards' hairline, never dashed: product owner, 16 Dec 2026), centred; inside a region, peek, drawer or dialog it is quiet and start-aligned; one sentence at most and one secondary action at most. A failure is a `Notice` / `PageFailure` callout (tone only in the icon, border and a faint tint). Loading is the companion skeleton with text-height lines (§4.5).
14. **No meaningless data.** A figure appears only when the reader would act on a change in it. A stat tile is a plain label, the figure with its unit, at most a bar of a real maximum and at most two facts that name non-zero problems. An empty register list reads `Nothing recorded`; a tile whose answer is zero shows `0` (the GDPR and ISO 27001 overview tiles keep their counts as they are, and a change to their content is shown to the product owner first). Counts are grouped in thousands (`formatCount`) (§4.9 "Stat tiles and figures").
15. **Foundations are tokens.** Three inks, five backgrounds, two border tokens, radii 6 / 8 / 12 / 14–16 px, three shadows and only floating layers cast one; every heading is semibold from the theme; no hex colour, radius, shadow or font metric outside the shared stylesheets in `src/ui` (§4.2 "Foundations"). Every colour is a step of one of five 12-step scales (gray, green, amber, red, blue: `--oc-<scale>-<step>`), each step with one job as in Radix Colors: 1–2 backgrounds, 3–5 a component's fill, hover and pressed state, 6–8 subtle, interactive and strong borders, 9–10 solid fill and its hover, 11–12 low- and high-contrast text. A hover, pressed state, border or tint takes its step; it is never a `color-mix` or an opacity of another colour (§4.2 "Colour scales").
16. **Prove it on screen.** Every frontend pull request shows before and after screenshots at 1440 and 360 px (`.claude/skills/before-after-screenshots/SKILL.md`), in light mode, and in dark mode where colour changed.

`pnpm --dir apps/web lint` enforces the mechanical part of these rules (`apps/web/eslint.config.js`, listed in the component map): no Astryx `Badge` or `StatusDot` outside `src/ui/status`; no `hasDivider` on an overlay header or footer in `src/ui/overlay`; in a screen, no destructive `Button`, ghost `Button` with `href`, `Text as="h1"`, `h2` or `h3`, `weight`, `size` or `type` on a `Heading`, `variant` on `PageHeaderMenu`, `SortMenu` or `ActionLink`, a ghost `Cancel`, a `Token` without `onRemove`, and no Astryx `Table`, `Pagination`, `Skeleton`, `MetadataList`, `ResizeHandle` or `useResizable`, or `RingStatCard`; anywhere under `src`, no `hasUnderline` (but `false`) on any element and no underline in a style object, no `Breadcrumbs separator`, `weight="bold"`, colour literal on `color`, raw `role="tablist"`, icon-only `Button` without `label`, `hasUnderline` or `weight` on `TextLink`, vertical `Stepper`, `ProgressBar` without `max`, `SeverityGrid` without `columnAxis` or `SegmentedBar` of more than four parts. The same script runs `apps/web/scripts/no-underline-check.mjs`, which fails any stylesheet that sets `text-decoration: underline` outside an `@media (forced-colors: active)` block.

---

## 1. Interaction model

### 1.1 The four surfaces

| Surface | Astryx | Use it for | Never for |
| --- | --- | --- | --- |
| **Peek** | `Drawer hasScrim={false}`, end side | Looking at one record from a list, a queue or a link inside another record | Forms; long text that is read in full |
| **Form drawer** | `Drawer purpose="form"` (modal) | Every create and edit, and every picker of several records | Showing a record |
| **Page** | route + `PageHeader` + tabs | Heavy records, long reading, setup that saves step by step | A record you only glance at |
| **Dialog** | `AlertDialog`, or `Dialog` with one reason field | Confirming something destructive or hard to undo; a form of one or two fields; the one-time secret (pattern 12); export options (pattern 13) | Anything reversible; any success message |

**One rule for the dim behind a side panel** (product owner, 17 Dec 2026). A panel that takes input and must be finished or cancelled (`FormDrawer`: every create, edit and picker) is modal and dims the page with the soft scrim (`--color-overlay` at 60%, `ui/overlay/panel.css`). A panel that only shows something (`PeekPanel`, `InfoDrawer`) never dims: the list behind it stays live, so the next row can be opened without closing the panel. A dialog dims with the full `--color-overlay`. Inside the Settings dialog the Settings dim is the only one. Every panel and dialog casts `--shadow-high`. No screen sets a scrim or a shadow of its own.

The Astryx Drawer doc names the peek use directly: the "click a table row, see its details" pattern, with `hasScrim={false}` "for master-detail flows", and `purpose="form"` "when a stray scrim click would discard unsaved input".

Inline forms, inline confirm panels, "View … / Hide …" toggle buttons and detail drawn below a list are removed. Nothing is ever inserted above, inside or below a list.

### 1.2 Peek, page or split

A row title always opens the **peek** first. The record's weight decides what the peek is.

| | Light record | Heavy record |
| --- | --- | --- |
| Test | No tabs needed; fits one panel | Has revisions and at least two tabs of related records |
| The peek | **Is** the record. All facts and actions are in it. | A summary: status, owner, governing date, description, the next action, and one line per tab with its count, each a link to that tab |
| `Open full record` | Not shown | Shown in the peek footer; goes to the page |
| Records | Scope entry, evidence request, document, member, activity event, test run, exception, notification destination | Control, risk, policy, audit engagement, finding, framework, test, applicability statement |

A connector opens in a peek from a list; `Open connection` in the footer goes to its page (pattern 18).

A **page** opens directly, with no peek, in four cases only:

- The user pressed `Open full record` in a heavy record's peek.
- The link comes from outside the app (email, notification, pasted URL) and names a heavy record.
- The content is read in full: the participant's policy revision (`/tasks/policies/$policyId`).
- Multi-step setup that saves on each step (pattern 3).

A **split** (list and detail side by side) exists on three screens, where comparing is the task. They are all built from one wrapper, `SplitView`.

| Screen | Left | Right |
| --- | --- | --- |
| Evidence inspector (`/evidence`) | Checks list | The open check |
| Audit evidence review (`/audits/$auditId/evidence/$itemId`) | Pinned items | The item and its disposition |
| Framework requirement tree (`/frameworks/$frameworkId`, pattern 14) | Tree | The requirement |

Findings, Program scope, Documents and the Engagements list lose their splits and become list plus peek.

**Links between records** (a mapped control inside a requirement, a treatment control on a risk, a check on a queue row) open that record's peek over the current screen. They never navigate away. Only one peek is open at a time; a link inside a peek replaces its content.

Below 1024 px the peek fills the width, because beside it only a strip of the list would remain. From 1024 px the peek sits beside the page: while it is open, the page's centred column moves left out from under it, as far as the column fits without narrowing, so the list it was opened from stays readable (`usePeekReservesPage`; at 2560 px the whole list clears the peek, at 1728 px the titles do). Below 640 px a heavy record's title links straight to its page, so the user does not pass through two full screens.

Public guidance agrees on the split of duties, with one difference we accept on purpose:
- Primer: a right side sheet suits "quick previews in full-width pages"; it prefers a full page for create and edit forms. We keep forms in a drawer (approved pattern 2) because our forms are short and the list behind them is the context. The one long form, the policy editor, opens the drawer at `size="page"` (§1.6). https://primer.style/product/components/dialog/guidelines
- Atlassian: drawers suit secondary tasks while staying on the page, "should be used sparingly", and extended content should become a page. https://atlassian.design/components/drawer/usage

### 1.3 Peek anatomy

One component, `PeekPanel` (`apps/web/src/ui/overlay/PeekPanel.tsx`), for every register's record peek. Standalone non-register read-only panels (licence notes, one-time setup instructions, export panels, receipt readers) stay on `InfoDrawer`. Both accept `size?: "default" | "wide"` and default to `"wide"` (§1.6). `PeekPanel` fills the width below 1024 px, `InfoDrawer` below 640 px.

| Region | Content |
| --- | --- |
| Header (`DrawerHeader`) | Title (`<h2>` focus target, optional `mark`); optional subtitle (`<reference> · <kind>`); end content: `Previous` (`K`) and `Next` (`J`) ghost `IconButton`s with tooltips, optional `MoreMenu` (`headerEndContent`), and the single close control (`isBusy` blocks dismissal and stepping) |
| Body | Stacked `PeekBlock`s (optional `wholeTimes`): the untitled facts block first, separated by space; each titled block starts with a hairline and `--spacing-5`, its heading at the label step in semibold: lifecycle mark, vertical `Facts placement="peek"` (`placement="stack"` for wide or multi-line values), description as body-size `<Text color="secondary">`, then sections or tab summaries |
| Footer (`LayoutFooter`, end-aligned) | Rendered only when `footer` is passed: `Open full record` / `Open connection` (heavy records) and the record's one primary action; never duplicate the header's Close button. Below 640 px two actions stay side by side where they fit, otherwise the row wraps; three or more keep the primary and move the other buttons into a `MoreMenu` named after the record (`Other actions for <title>`, apart from the header's record menu) |

A peek's body is section cards on the tinted body (`ui/overlay/panel.css`): the facts (`Facts placement="peek"`) draw the `Properties` card, label over value in two columns (one in a narrow panel), and every titled `PeekBlock` draws its own card with a heading row, so a peek reads as a small record page (the Properties panel and section cards of the record page template). Never put a `Section` or `Card` inside one of these cards: one border weight, no shadow on a card, no card in a card.

### 1.4 URL and Back

Record pages stay path segments and view state stays in search params, as UX-FOUNDATION §2 decided. This adds the peek.

| State | In the URL | History |
| --- | --- | --- |
| Search, filters, sort, page of a list | `q`, repeated filter keys, `sort`, `page` | replace |
| Open peek | `peek=<kind>:<id>` (or view-scoped `entry`, `document`, `finding`), for example `/controls?status=active&peek=control:14` | **push** on open; replace when switching rows (`Previous`/`Next` or clicking another row); **unwind** on close when pushed from the same list (`unwindPeek`), falling back to replace on direct deep-links or cross-view arrivals |
| Record page | path: `/controls/14` | push |
| Tab on a page | `tab=` | replace |
| Selected item in a split | path or param as today (`check`, `requirement`, `item`) | **push** (Evidence and Engagements stop using replace) |
| Create drawer, when linked from elsewhere | `new=<kind>` opens the drawer on arrival and is then removed | replace |
| The starter controls flow, when linked from elsewhere | `starter=frameworks`, `controls`, `owner` or `review` opens the flow on that step on arrival and is then removed, as `new=<kind>` is. A step without a chosen framework starts at the first. Opening and closing the flow from the page change no address, so the screen is not rebuilt and focus returns to the opener | replace |
| Any other drawer or dialog | not in the URL (UX-FOUNDATION: "Forms are not routes") | none |

- **Back** closes the peek and lands on the same list with the same filters, page and scroll. Back from a page reached through a peek returns to the list with that peek still open. Closing a peek opened from its own list via `Escape` or `Close` unwinds that single history entry (`useWorkspaceNavigation` `unwindPeek`) while keeping the list mounted and settled, so the next Back leaves the list in one step rather than repeating it or reopening the peek; direct deep-links and cross-view arrivals fall back to `replace` so closing stays on the list.
- **Reload** and a copied link reopen the same list, peek, page and tab.
- The list stays mounted under a peek, so its scroll, filters and loaded rows are untouched. Scroll is restored per history entry on Back.
- Breadcrumbs on a page link to the register with the search params the user came from.
- A route UX-FOUNDATION listed for a light record (`/settings/members/$memberId`) resolves to its list with the peek open.
- Until the router lands, the same params sit beside `view=`: `?view=controls&peek=control:14`.

### 1.5 Keyboard and focus

| Key | Does |
| --- | --- |
| `Enter` on a row title | Opens the peek; focus moves to the peek heading (`<h2>`) |
| `Esc` | Closes the topmost thing: dialog, then form drawer, then peek. Focus returns to the control that opened it (`PeekPanel` owns opener capture and safe focus return on close or unmount across Chromium and WebKit, without stealing focus from newly opened modal drawers or sibling panels; do not add per-screen focus return) |
| `J` / `K` | With a peek open, not busy, and focus outside editable controls, open modal dialogs, and open menus/listboxes: next / previous record in the list. The same as the `Next` and `Previous` buttons, whose tooltips name the keys; changing `focusKey` moves focus to the updated heading without remounting `PeekPanel` |
| Arrow keys | Move between tabs, tree nodes and menu items as Astryx provides |
| `Tab` | From 1024 px up a peek does not trap focus, the list beside it stays usable. Below 1024 px the peek covers the list, so Tab and Shift+Tab stay inside it. A form drawer and a dialog trap focus |

The opened row's title link carries `aria-current="true"`; `RegisterTable` (`.oc-register-table`) draws the shared current-row highlight (`--color-overlay-pressed`, the same fill as a checked row, square, between the row hairlines, with no bar, excluding split-view `.oc-row-trigger` buttons) with no per-register CSS or table plugin. After an action removes a row (queue item done, record retired), focus moves to the next row's title.

**A focus ring is never cut.** A container that clips (a rounded frame with `overflow: hidden`, a table cell, a list) either leaves room for the ring or the control draws it on its own edge (`outline-offset: -2px`, with the frame's inner radius): `Rows` lists do not clip the inline axis, a link's ring is rounded like its hover fill, Home's summary tiles ring inside the band's corners and the owner selector rings on its own edge inside a table cell.

An element that script focuses so a screen reader announces it (a record's title, a status line, a section heading) is not a control: it carries `tabIndex={-1}`, is never in the Tab order, and draws no focus ring, however the page was reached: from a pointer, the keyboard or a link. A ring around it reads as a selected text field. One rule in `ui/ui.css` covers every such element; a page does not add its own, and it never moves focus to a control just to announce something. Controls that hold `tabindex="-1"` while they wait for an arrow key (tabs, menu items, options) keep their ring. The next `Tab` goes to the first control after the focused element, and that control shows its own ring.

### 1.6 The form drawer

One component, `FormDrawer`, for every create and edit.

**Width.** Astryx has no width tokens and `Drawer` has no size names: `width` is a number or a CSS length, default `400`. All three side-panel wrappers (`PeekPanel`, `InfoDrawer`, `FormDrawer`) accept `size?: "default" | "wide"` and use these two options and nothing else (no new width value; content that needs more room than `wide` belongs on a page or a tab). `FormDrawer` alone has a third, `page`, for a form that is one long document:

| Size | `width` | Used for |
| --- | --- | --- |
| `wide` | `WIDE_DRAWER_WIDTH` = `clamp(40rem, 50%, var(--oc-panel-wide-max))`: half the viewport, pattern 9's "about half the viewport", never narrower than 40rem (`WIDE_DRAWER_MIN_WIDTH_REM`) and never wider than the cap of 760 px (47.5rem, `--oc-panel-wide-max` in `appearance.tsx`, set by the product owner on 12 Dec 2026), both in `src/ui/overlay/widths.ts` | Every record peek (`PeekPanel`, defaults to `wide`); every read-only info panel (`InfoDrawer`, defaults to `wide`); every `FormDrawer` with a table, a picker or checkbox list, a timeline, long text (policy body, evidence notes, summaries or rationales), a stepped form, or more than a few short fields |
| `default` | prop omitted, so Astryx's default (`400`) applies and follows upgrades | `FormDrawer`s with only a few short fields (defaults to `default`) |
| `page` (`FormDrawer` only) | `PAGE_DRAWER_WIDTH` = `100dvw`: the whole window | A form that is one long document: the policy editor (new policy, edit draft, new draft revision; issue #1413, 17 Dec 2026). The header bar holds the title at its start and, from 640 px, the reason and `Cancel` and the primary at its end, so they stay in view while the document scrolls; below 640 px it keeps the footer every drawer has. The content is one centred column (46rem, a 42rem line of text inside the document's 32 px inset) on the surface, with no card around the fields; the document grows with its text and the page scrolls, with the formatting bar held under the header bar from 640 px. From 896 px the column is an A4 sheet's width (210 mm) on a muted page, and the policy document is that sheet (at least 297 mm tall, the 20 mm margins of the PDF the policy downloads as); it does not show where the PDF's pages break. It is the same `FormDrawer`, so discarding typed text is confirmed, focus returns to the opener and a refused save keeps what was typed. A save that fails brings its banner into view. The caret, a section or placeholder jumped to stop clear of the held formatting bar (the editor's scroll margin), and the `@` member list is held at the bottom of the window. The editor has an address of its own (`/policies?new=policy`, `/policies/<id>?edit=draft`, `?edit=revision`; `usePolicyEditorRoute`): its buttons navigate there, a link or a reload opens it, Back closes it, and Back with unsaved text keeps the address and asks before discarding |

In short:
- **Open `wide`:** `PeekPanel`, `InfoDrawer`, and any `FormDrawer` holding a table, picker or checkbox list, timeline, long text, stepped flow, or more than a few short fields.
- **Stay `default`:** `FormDrawer`s with only a few short fields (such as adding a domain, editing a schedule, or rotating a secret).
- **Fields stop at 40rem.** Inside a `wide` `FormDrawer` the drawer keeps its width for tables, pickers and long text, but each field (`.astryx-field`) is at most 40rem (640 px) wide, so a name or email box never stretches across a 760 px drawer. `.oc-form-drawer-content` in `ui/ui.css` sets `--oc-field-max: 40rem`, which the theme's `field` style in `appearance.tsx` reads; nothing selects Astryx classes.

No screen passes a width; the wrapper alone sets it. Half the viewport is 384 px at 768, too narrow for a record picker's tabs or a wide facts list, so `wide` never goes below 40rem, the width the stepped "Add starter controls" drawer already had. `src/ui/overlay/widths.ts` holds `WIDE_DRAWER_MIN_WIDTH_REM = 40` and `WIDE_DRAWER_WIDTH`, which stops growing at the cap of 760 px so a peek on a large screen never covers the list titles beside it (the panel is 760 wide from 1520 px up). The other old values (400, 480 ×4, 520, `36rem`) are deleted. Below 640 px every panel (`PeekPanel`, `InfoDrawer`, `FormDrawer`) fills the width (`experimental.isFullWidthOnMobile`, set in the wrappers only, so a change in Astryx is a one-file fix). `PeekPanel` already fills it below 1024 px (`useIsCompact`).

**Composition.** `Drawer purpose="form"` → `Layout` with slots → `DrawerHeader` (title; subtitle says what is saved: `Saves revision 5 of CTL-01`, or, in a drawer that opens work on another record and is reached away from it, the record's title, as `Assign remediation` names the finding) → `LayoutContent` with `FormLayout defaultOptionality="required"` → `LayoutFooter`. The footer only pins when the content is a `Layout` with slot props.

**Chrome.** Every side panel is the floating card of rule 11 (`ui/overlay/panel.css`, class `oc-panel` set by the three wrappers; a peek inside the Settings pane does not float). The header bar and footer bar sit on the primary surface with a permanent hairline; the body between them is the only scroller and has the page ground (`--color-background-body`). A `page` form drawer's body is the surface itself with no card around its fields, and from 640 px it has no footer bar (its buttons are in the header bar, see Width). A form's scrim is soft (60% of the overlay colour). The title is the heading-3 step; the reference line and, in a peek, the status sit under it. Inset 24 px from 640 px up and 16 px below. Dialogs are unchanged: no header or footer rule, a hairline only while content scrolls under them (`useScrollEdges`); `hasDivider` stays refused in `src/ui/overlay` (the panel bars draw their rules in CSS).

**Sections.** A form's fields sit in titled cards: `FormSection title` (`ui/forms/FormSection.tsx`), named for what the group is (`Basics`, `Ownership`, `Review schedule`, `Assessment`, `Evidence`), the identifying fields first. A section's one action ("Add attendee") goes in `actions`, at the end of its heading row, never under the list. A form that uses sections puts every field in one; a form without sections is drawn as one card. Two short fields that belong together (date and interval, likelihood and impact) share a row with `FieldPair`; long text is full width. A stepped drawer puts its `Stepper` in the header bar with `FormDrawerHeaderContent`.

**Footer.** End-aligned (Drawer and Dialog docs: footer actions "aligned to the end"). A `page` form drawer draws this same row at the end of its header bar from 640 px, on one line, and keeps the footer below 640 px. From 640 px the footer is one row: the disabled reason at the start in secondary ink (`role="status"`, its own column that wraps, at least 12rem), the buttons at the end. Below 640 px the buttons stack full width (primary on top, `Cancel` last) and the reason sits above them. The buttons are in this order: `Cancel`, any secondary action (`Back` in a stepped drawer, `Save changes` beside `Approve`), the one primary. Every button but the primary is the outlined secondary button (`OverlayFooterActions` outlines a ghost one); a destructive confirm is solid destructive. The primary is a verb plus object: `Save control`, `Add risk`, `Upload document`. Never `Submit`, never a secondary-styled submit.

**Fields.** Mark only optional fields. Validate on blur and on submit. Each message sits under its own field through the input's `status`. On submit, focus moves to the first invalid field. An error that belongs to no field is an error `Banner` at the top of the drawer. Between two fields: 28 px (`--oc-field-gap`); label to field: 12 px. A titled group inside a form is `ContentStack as="section"` with its heading first: its fields keep the 28 px gap, its heading sits 12 px above its first field. A `MultiSelector` in a form shows its choices (`triggerDisplay="labels"`); `count` is for filter bars. A date or number field outside a `FormRow` is at most 16rem wide. Links in an error summary have no resting underline. A field's focus ring is a 1 px ring-colour border plus a 3 px halo at 30%; buttons and links keep the 2 px outline.

**Dirty close.** `Esc`, `Cancel`, the close button, Back and any link, while input has changed, open an `AlertDialog`: title `Discard changes?`, description `What you entered in <form title> will be lost.`, action `Discard changes`, cancel `Keep editing` (focus starts there). With no change, the drawer just closes. (The Dialog doc allows exactly this nesting: an `AlertDialog` over a dialog.)

**Read-only panels.** Every register record peek uses `PeekPanel` (`purpose="info"`, `hasScrim={false}`); standalone non-register panels that take no input (licence notes, one-time setup details, export panels, receipt readers) use `InfoDrawer`. Astryx's `Drawer` is imported only by `FormDrawer`, `PeekPanel` and `InfoDrawer` in `apps/web/src/ui/overlay`.

**Peek plus form.** Editing from a peek hides the peek and shows the form drawer in its place; saving or cancelling brings the peek back. Two drawers are never visible at once.

**After save.** The drawer closes, a toast confirms, and the saved record is open in the peek (create) or refreshed in place (edit). Denied and conflict (`The record changed since you opened it`) keep the input.

**Single facts.** The owner is changed in place: it shows through the shared owner field (`ui/people/OwnerField.tsx`), clicking it opens the person picker, and choosing a person saves at once through the record's own owner write. That write records the change as the record's other edits do: a privacy request event, a vulnerability history entry, a processing activity revision, or a policy governance revision and activity entry. While a save runs the field is disabled, so a second choice is never dropped silently. A failed save offers Retry, which does nothing once the record has a newer owner. When the record changed or closed since it was opened, the field says so and offers to reload the record, not a retry. Read-only viewers see the owner as text. Changing only a due date or a role is a `MoreMenu` item that opens a `Dialog` with that one field. There is no other click-to-edit text in v1: every other edit writes a revision and should look like one.

### 1.7 Multi-step flows

| Flow | Host | Why |
| --- | --- | --- |
| Saves on each step, can be left and resumed: connector setup, first run, framework activation with its starter program | **Page** with `Stepper` (pattern 3 as written) | Reload must resume from server state |
| Creates one thing at the end, three steps at most: new audit engagement (details → evidence), new applicability statement (details → controls) | **`FormDrawer size="wide"`** with `Stepper` in the header area, `Back` (secondary) and `Continue` / final verb in the footer | Nothing is created until the last step; the list behind is the context |
| Starter controls: four steps, frameworks → controls → owner → review | The same stepped `FormDrawer` | The one exception to "nothing is saved": its first step activates the chosen frameworks, after a confirmation, because adoption needs them active. The controls are created on the third step. The fourth is a review of the result and ends on the Controls list |

A stepped drawer keeps every step's input when moving back, validates a step on `Continue`, and uses the same dirty-close confirm. It passes `FormDrawer` its `stepKey` (a double-click on `Continue` never presses the next step's primary) and its `onBack`: the drawer draws `Back` (secondary, first after `Cancel`), which waits while a save runs or a refused save (401 or 403) holds the drawer, with a note above the buttons that says why, because leaving the step would settle the refusal and close the drawer with what was entered. A retry that ends without saving and without a new refusal leaves the refusal standing, so `Back` keeps waiting; once a session check ends the refusal, `Back` returns. Its `Stepper` reopens a step already passed and never opens a later one, so every step is reached through `Continue`'s check. A save the server refuses for a named field opens that field's step with the message on the field, and the field shows it again whenever its step opens until it is edited or the next save; a refusal that names no field stays in the drawer's banner on every step until the next save or an edit. Moving to a step focuses its heading; where the `Stepper` just above already shows the step's name, that heading is `VisuallyHidden as="h3"` so the name is not said twice. The Stepper doc asks for at least three steps; a two-step flow shows `Step 1 of 2` as the header subtitle instead of a `Stepper`. `SegmentedControl` is never used to move between steps or pickers.

### 1.8 Confirm, undo, or just do it

| The action | What happens | Examples |
| --- | --- | --- |
| Destructive or hard to undo | `AlertDialog`. Title names the record. Description states the consequence and what stays. The action button repeats the verb. Focus starts on `Cancel`. The dialog stays open with a busy button until the work settles. | Revoke engagement access, retire a control / risk / policy / scope entry, deactivate a framework, remove or deactivate a member, withdraw document access, delete a document, approve your own revision |
| Destructive and a reason is recorded | `Dialog purpose="form"` with the one reason field, an error `Banner` on failure, destructive button | Retire scope entry |
| Reversible | Runs at once. Toast with `Undo` in `endContent`. The user stays where they were. | Activate a framework, map or unmap a control, pin or unpin a selection, dismiss a queue item |
| A recorded act the screen exists for | Runs at once from the primary button. One line of supporting text beside the button says what is recorded. Toast after. No confirm. | `Acknowledge revision`, `Submit evidence`, `Record disposition` |

- Activating a framework is reversible, but it makes every requirement of the framework a visible gap, so it asks once. An `AlertDialog` titled `Activate <framework>?` says what activation does (it lists the requirements and shows which have no control; it creates no controls and changes none; it can be deactivated later and mappings stay). The same dialog serves the Frameworks list and the first step of the starter controls flow. Activation never moves the person into the requirement tree: the toast links to it.
- **A framework with parts is one framework.** SOC 2 ships as five packs (Security, the Common Criteria, and the Trust Services Categories Availability, Confidentiality, Processing Integrity and Privacy), so requirements, mappings and readiness stay per category, but the Frameworks page lists it once (`frameworkFamilies.ts`). Adding SOC 2 asks once, in a dialog where Security is ticked and cannot be unticked and the other categories are chosen; on the active list its row carries one figure summed over its categories, a row per category in scope, and an add button for each category left out. `Remove <category>` and `Deactivate SOC 2` are items of its row menu, each behind the deactivation confirmation. Lists that name packs one by one (the company profile, the starter controls flow) name a category `SOC 2 · Availability`.
- **No framework is split on any screen.** A framework shipped in parts is shown once wherever frameworks are listed, picked, filtered, counted or named: Frameworks, Home, pickers (audit framework, internal audit frameworks, requirement mapping), filters (the test catalog), counts (connector coverage, the starter controls summary), requirement references on controls, policies and tests (`SOC 2: CC6.1, A1.2`), and the Trust Center, whose public page the server folds the same way. Where a step must act on one part, such as mapping a requirement, the framework is picked once and the part in a second field (`Trust Services Category`); a part's own page is titled `SOC 2 · Security`. A new framework shipped in parts is added to `FAMILIES` in `frameworkFamilies.ts` (and to `SHIPPED_FAMILIES` in the API's `framework_packs/families.rs`, which the Trust Center, the setup checklist and the controls filter use), never listed pack by pack. The packs that ship today: only SOC 2 is in parts; every other framework, its levels, annexes, functions or implementing acts included, is one pack.
- The active frameworks are one list (`ReadinessRows`): mark, name over `edition · <n> of <total> have a control`, a bar of met, due soon and not met requirements, `77% · 24 of 31`, the one next step as an `ActionLink` and `⋯`. No `Active` badge: the region says it. The catalogue under it is a grid of `CatalogueCard`s, each framework once under its first category, with `Add`; the name opens the preview.
- A destructive action lives in a `MoreMenu` (item `variant: "destructive"`), never as a visible button beside routine ones. It is the menu's last item, after a divider (`withDestructiveLast` in `ui/layout/menuOrder.ts`; `RowHoverActions` applies it). `Revoke engagement` moves out of the header; `Deactivate` on a framework row moves into the row menu and gains the confirm.
- `Undo` is offered only when the server can reverse the action without leaving a misleading trail. Otherwise the toast carries a `View` link instead.
- The undo toast uses Astryx's default duration (no custom number). The same reversal is always reachable on the record, so nothing is lost when the toast leaves.

### 1.9 Module by module

★ marks a flow that moves into a side panel.

| Module | Flow | Today | Decided |
| --- | --- | --- | --- |
| Controls | Open from list ★ | Detail 1,450 px below the list, no URL | Peek (`peek=control:<id>`); `Open full record` → `/controls/$controlId` |
| Controls | Sections | 8 "View …" toggles | Page tabs `Evidence`, `Details`, `Mappings`, `History`, `Activity` (pattern 1); the peek shows one line per tab |
| Controls | New / Edit ★ | Form above the list | `FormDrawer` |
| Controls | Request evidence ★ | Inline, third level | `FormDrawer` from the peek or page |
| Controls | Paging | "Load older controls" | `RegisterTable` with search, filters, count and `Pager` |
| Risk register | Open ★ | No list; every risk a stacked card | Table (title, owner, likelihood × impact, treatment, status) + peek; heavy, so `/risks/$riskId` exists |
| Risk register | Add / Reassess ★ | Inline at the top | `FormDrawer` |
| Program scope | Open ★ | Split | Peek (light). `Show` filter in the URL |
| Program scope | Add / Edit | Drawer 480 | `FormDrawer`. Retire keeps its reason dialog |
| Applicability | New statement ★ | Inline builder | Stepped `FormDrawer size="wide"` with the record picker; then the statement page |
| Policies | Open ★ | Body replaced, no URL | Peek; `Open full record` → `/policies/$policyId`, tabs in the URL |
| Policies | New / Draft / Review | Drawer 520 | New and Draft: `FormDrawer size="page"` (the policy editor, §1.6); Review: `FormDrawer size="wide"` |
| Policies | Acknowledgements | Toggle inside a tab; one participant by ID | The tab shows the list; `Assign` opens `FormDrawer` with the multi-person picker |
| Evidence | Open a check | Split, URL replaced | Split stays; URL **pushed** |
| Evidence | Upload document ★ | Drawer 480 | `FormDrawer`; a document opens in a peek |
| Audit engagements | Open ★ | Split, URL replaced | Peek (status, period, reviewer, counts); `Open full record` → `/audits/$auditId` |
| Audit engagements | New engagement ★ | Inline, replaces the detail | Stepped `FormDrawer size="wide"`: details → evidence (record picker) |
| Audit engagements | Evidence item | In place, URL replaced | Operator: peek over the engagement page. Reviewer: the review split, pushed |
| Audit engagements | Revoke | Visible red button beside Export | `MoreMenu` item → `AlertDialog` (the reference dialog) |
| External findings | Open ★ | Split | Peek; heavy, so `/findings/$findingId` exists |
| External findings | New finding / Record report ★ | Inline panels | `FormDrawer` (`wide` for the report) |
| Members | Open ★ | Not openable | Peek (role, sign-in, what they own) |
| Members | Add | Drawer, footer inline | `FormDrawer` |
| Activity | Open ★ | Not openable | Peek with the event, names, and a link to the record |
| Tests | Open ★ | Page replaced, search lost | Peek with the latest runs; `Open full record` → test page; search in the URL |
| Frameworks | Activate | No confirm, jumps away | Stays on the list; toast `SOC 2 activated` with `Open` and `Undo` |
| Frameworks | Deactivate | No confirm, grey button | Row `MoreMenu` → `AlertDialog` |
| Frameworks | Open while inactive | Nothing happens | Peek with edition, counts and `Activate` |
| Frameworks | Requirement → control ★ | Full page jump | Control peek over the framework page |
| Frameworks | Map control | Drawer 400, select + "Load more" | Record picker (`FormDrawer size="wide"`) |
| Frameworks | Add starter controls | Stepped drawer ~640 | Same flow, `size="wide"` |
| Home (Overview) | Count links | Unfiltered lists | The list filtered to what was counted (`/evidence?result=failed`); a link that names one record opens it |
| Home | `Prepare audit engagement` | Bare list | `/audits?new=engagement` (opens the create drawer) |
| Home | `Assign failed run` ★ | Inline form 900 px down | `FormDrawer` |
| My work / queue | Row title ★ | Leaves for a focused page, scroll lost | Peek over the queue |
| My work / queue | Row action ★ | Leaves for a focused page | The action's `FormDrawer` over the queue; on success the row leaves and focus moves to the next |
| Assigned policies (participant) | Open | Body replaced, Back leaves the app | Page `/tasks/policies/$policyId` (long reading), `Acknowledge revision` primary |

The census proposed a two-pane inbox for My work; we use the standard peek instead, so there is one way to look at a record. It proposed a peek for Evidence checks; we keep the approved split because observations are long and comparing checks is the task.

---

## 2. Status and badge vocabulary

### 2.1 Seven forms, one status chip

Every status in the product is drawn through `StatusMark` (`apps/web/src/ui/status/StatusMark.tsx`) as one Astryx `Badge` (a status chip) carrying its own semantic tone and leading shape icon, so states read apart in greyscale as well as by colour. The word is always present; the icon never stands alone. Values that are not states (governing dates, "No review date", "Not tracked", "No policy linked", "Not available", "Not set", "Unknown member", "Former member") stay plain text, with no decorative calendar or clock icon before them.

| Form | Means | Shape icon | Badge tone |
| --- | --- | --- | --- |
| **On** | A fact in effect: active, enabled, published, in use | `Icon` `oc:statusOn` (check badge) | `success` |
| **Done** | A good outcome or finished state: in force, compliant, encrypted, connected, passed, current, collected, covered | `Icon` `check` (bare check) | `success` |
| **In progress** | Work is under way or waits on someone | `StatusDot variant="accent"` (`--color-on-info-muted`) | `info` |
| **Attention** | Someone must act | `Icon` `warning` (triangle) | `warning` |
| **Failure** | Something failed and someone must act | `Icon` `error` (cross in a circle) | `error` |
| **Plain** (state) | Off, not yet, ended, retired, superseded, draft, withdrawn, disabled, not connected, or a neutral conclusion | caller `icon` or `oc:notRun` (dashed circle) | `neutral` |
| **Badge** | Explicit tone (`success`, `info`, `warning`, `error`, `neutral`), e.g. check results and connection health | tone's icon (`error` circled cross for `error`, `warning` for `warning`, `check` for `success`, `StatusDot` for `info`, `oc:notRun` for `neutral`) | explicit tone |

- **Each form keeps its own shape and tone.** Check/check-badge (`success`), dot (`info`), triangle (`warning`), cross in a circle (`error`), and dashed-circle/clock (`neutral`) read apart in greyscale and with colour-vision deficiency, not by hue alone.
- **Never the Appearance accent.** All five semantic badge tones (`success`, `info`, `warning`, `error`, `neutral`) and `StatusDot` (`--color-icon-info`) are fixed semantic hues defined once in `appearance.tsx` (`badgeComponents`, `statusDotComponents`). None inherit `--color-accent`, so badge colour and contrast never shift across the eight Appearance accents.
- **Two weights, one shape** (design-system review, 16 Dec 2026: calm lists, colour only where someone must act). Every chip is a pill (`--radius-full`), 20 px high (`--spacing-5`), `--spacing-1-5` before its `xsm` (12 px) icon and `--spacing-2` after its label, `--spacing-1` between them, 12 px medium text (`--text-supporting-size`, `--font-weight-medium`). **Quiet** (tones `success`, `info`, `neutral`; forms On, Done, In progress, Plain): no fill, a 1 px inset ring (gray alpha 7, `--oc-gray-a7`), primary text (secondary for `neutral`), and only the icon in the hue (`--color-icon-success` check, `--color-icon-info` dot, `--color-icon-secondary` dashed circle, each step 11 of its scale). **Loud** (tones `warning`, `error`; forms Attention, Failure, a failed or insufficient check): the hue's component fill (step 3), a 1 px inset ring in its subtle border (step 6) and its low-contrast text (step 11) for text and icon, Radix Themes' soft badge. No other fill exists, and no screen colours a chip. The ring is an inset shadow, so the chip keeps its box. Set once in `badgeComponents` (`appearance.tsx`) and `badgeIconOf` (`StatusMark.tsx`).
- **Contrast.** Chip text meets WCAG AA (≥ 4.5:1) and chip icons 3:1 in light and dark mode on the surface, the muted fill and a current row: quiet text is the theme's primary or secondary ink (≥ 8.2:1 / 5.6:1), icons `success` 5.12 / 7.95, `info` 5.48 / 8.94, `neutral` 5.41 / 5.65; loud text on its own fill `warning` 4.82 / 10.26, `error` 4.61 / 7.75 (colour roles, 16 Dec 2026); every status icon (step 11) keeps 4.1:1 or more on the surface, the muted fill and a current row, light and dark.
- **One line, never crushed.** A badge stays on one line and never truncates or crosses into the 32 px (`--spacing-8`) column gap of a wide register table. `RegisterTable` stacks the register whenever a badge would truncate or cross `contentRight`. Beside other content the badge keeps its whole width and the content around it wraps. The one exception is a badge wider than its whole box, as with 200% text on a narrow screen: it wraps between words inside itself, never inside a word, and is never cut off or scrolled sideways (WCAG 1.4.10).
- **Detail beside the badge.** Supporting detail (a revision, date, or reviewer name) sits as secondary text beside the badge in `.oc-status-facts`, separated by an evenly spaced `·` on the same line and wrapping cleanly below without a leading `·`. Governing dates paired with a lifecycle label (such as `Revoked 12 Dec 2026` or `Retires on 3 Dec 2026`) render as plain supporting text outside the chip.
- A `StatusDot` is never shown without its word, and never as an icon-only cell.
- Palette variants (`blue`, `green`, `orange`, `purple`, `teal`, `red`, `yellow` …) are never used directly on `Badge`, `Token` or `Card`; `Badge` and `StatusDot` are imported only inside `ui/status/StatusMark.tsx` (lint refuses either import outside `src/ui/status`).

### 2.2 Families: which fact gets which forms

Seven kinds of fact. They are different facts and are never merged into one word, column or mark.

| Family | Component | States → form |
| --- | --- | --- |
| Check result | `CheckResultBadge` | Failed → **Badge** error; Insufficient evidence → **Badge** warning; Passed → Done; Not applicable, Not run, Skipped → Plain |
| Connection health | `ConnectorHealthText` | Connected → Done; Needs attention, for a degraded or revoked connection → **Badge** warning; Needs attention, for a failing one (access refused, unreachable, a failed probe) → **Badge** error; Not connected, Paused → Plain. A connection nobody set up is `Not connected`; one that was set up and stopped working is `Needs attention` |
| Source coverage | `CoverageText` (new) | Covered → Done; Partly covered, Not covered, Not assessed, No control → Attention (warning) |
| Setup stage | `SetupStageText` (new) | Done → Done; In progress → In progress; Not started → Plain. A stage of Home's setup checklist, judged from the states of its steps |
| Reviewer disposition | `DispositionText` (new) | Pending review, Follow-up requested → In progress; Accepted, Follow-up resolved → Done; Exception noted → Plain. The reviewer's name follows as text: `Accepted · Daniel Okafor` |
| Record lifecycle and work state | `LifecycleText` | Active, In use, Enabled, Published → On; In force, Compliant, Encrypted, Enrolled, Granted, Reported → Done, the good answers to a judgement whose bad answer asks for attention; Draft, Not active, Disabled, Superseded, Ended, Revoked, Retired, Withdrawn, Dismissed, Not decided in time, Can no longer be decided, Rejected, Changed, a vulnerability's Accepted → Plain; Proposed, In review, Open, Awaiting original report, Waiting for retest → In progress; Approved, Resolved, Verified, Closed, Acknowledged, Submitted → Done; Finding confirmed, Still open → Attention (warning) |
| Time state | `DueText` | `Due 20 Dec 2026`, `Waiting since …`, `Period ended …` → Plain (no decorative clock icon); `Overdue · due …`, `Expired …`, `Stale …` → Attention (warning) |
| Ownership | `Person` | A person → avatar and name; `No owner` → Attention (warning); `Left the workspace` → supporting text |

Not statuses, so never a mark: roles (`Operator`), kinds (`System`), `Applicable` / `Excluded`, `Read-only`, counts, editions, "Latest 30". They are plain text. Selections a user can remove (picker tray, active filters) are neutral `Token`s; that is the only use of `Token`.

### 2.3 When a badge is used

Every status form in 2.1 renders as a status chip (one Astryx `Badge`, quiet or loud) via `StatusMark` (`Badge` is imported only inside `apps/web/src/ui/status/StatusMark.tsx`).

- **States are badges:** lifecycle states (`Active`, `In force`, `Draft`, `Retired`, `Disabled`, `Connected`, `Not connected`), check results (`Passed`, `Failed`, `Insufficient evidence`, `Not run`), work states (`Open`, `In review`, `Pending`, `Completed`), coverage (`Covered`, `Not covered`), and missed time states (`Overdue`, `Stale`, `Expired`, `outside period`).
- **Non-states stay plain text:** governing dates (`12 Mar 2027`, `Due 20 Dec 2026`, `Waiting since …`, `Period ended …`), missing-value labels (`No review date`, `No due date`, `No policy linked`, `Not tracked`, `Not available`, `Not set`, `Unknown member`, `Former member`), roles (`Operator`), kinds (`System`), categories (`Applicable` / `Excluded`), counts, and prose descriptions.
- A badge is one line and never truncates inside a wide register table. Only a badge wider than its whole box (200% text on a narrow screen) wraps, between words, rather than being cut off or scrolled sideways (2.1).

### 2.4 One fact, one mark

- A fact is drawn once per row and once per record view. The record header shows the lifecycle mark; the Properties panel does not repeat it.
- One fact has one form everywhere: list, peek, page, queue, export preview, light and dark.
- Two facts are never fused into one mark. Split them: the state is the mark, the rest is plain text beside it.
  - `Approved · revision 1` → Done `Approved`, then text `Revision 1`.
  - `Open · Due 2026-12-20 (UTC)` → `DueText` only: `Due 20 Dec 2026`. A due date already says it is open.
  - `Active Since 3 Dec 2026, 22:09` → On `Active`, then `DateText` `since 3 Dec 2026`.
- In a table column whose header names the fact, the cell shows the value's form with no extra label.
- A status never truncates; it wraps under the title on a narrow row.
- Unknown or denied reads `Not available`. A missing value reads `No due date`, `No owner`; never a blank cell.

### 2.5 Every mark on the status sheet, mapped

Tile numbers are those on `sheets/status-and-badges.png`.

| Seen today (tiles) | Family | Form after |
| --- | --- | --- |
| Failed: tinted pill (03, 26, 32, 37, 76), solid pill (51) | Check result | **Badge** error with icon, one tinted form |
| Insufficient evidence: pill with icon (02, 25, 31), small pill without icon (29, 30), solid pill (50, 55) | Check result | **Badge** warning with icon, one tinted form |
| Passed: grey pill (04, 27, 33, 52) | Check result | Done: success check + `Passed` |
| Skipped (69) | Check result (setup item) | Plain |
| Pending review: outlined pill with clock (36) | Reviewer disposition | In progress: dot + `Pending review` |
| Not configured: warning icon + text (06) | Connection health | Plain `Not connected` (4.5) |
| Not connected: text (68, 72, 75), icon-only dot (67, 71, 74) | Connection health | Plain `Not connected`. The icon-only cells are removed |
| Disabled, with "GitHub is not connected" (48, 49, 53, 54) | Lifecycle (test) | Plain `Disabled`; the reason stays as supporting text; no plug icon |
| Active: check + text (17, 46, 47), plain (18, 41, 56, 80), grey check (40, 79), circled check (58, 59) | Lifecycle | On: check badge + `Active`, one quiet success form |
| Not active: plain (57), empty box glyph (60) | Lifecycle | Plain. The box glyph, which reads as a checkbox, is removed |
| Active since 3 Dec 2026, 22:09 (58, 61) | Lifecycle + date | On `Active`, then `DateText` |
| Approved · revision 1 (19–22), Approved (23, 24) | Lifecycle (policy revision) | Done `Approved`; `Revision 1` as separate text |
| Awaiting original report: clock + text (43, 44) | Lifecycle (finding) | In progress: dot |
| Active + Period in progress (39, 78); Period in progress (42, 81) | Lifecycle + time state | On `Active`. The period is shown as its dates (`1 Jan 2026 – 1 Jan 2027`); "Period in progress" is dropped. After the end: `DueText` `Period ended 1 Jan 2027` |
| Audit engagement for its team: Draft, Released · access from 1 Apr 2027, Released, In review, Completed, Access ended, Reviewer removed | Lifecycle (engagement) | Plain `Draft`; plain `Released` with a clock and `access from <date>` while access has not started; On `Released`; In progress `In review`; Done `Completed`; plain `Access ended` and `Reviewer removed` |
| Exception: Waiting since, Pending decision, Approved, Rejected, Expired, Not decided in time, Can no longer be decided; remediation: Open, Verified, Needs a new owner | Lifecycle + time state | `Waiting since <proposed date>` when the proposal date is known, else In progress `Pending decision`; Done `Approved`; plain `Rejected`, with no expiry date, because a rejection never took effect; a pending proposal shows the date it asks for as `Requested until <date>`, never `Expires`, because it is not in force yet; `DueText` `Expired <date>` for an approved exception that ran out; plain `Not decided in time` for a proposal that reached its date with no decision, which was never in force, so its date reads `Requested until <date>`, never `Expires` and never `Expired`; it sits beside `Can no longer be decided`, both plain sentences; plain `Can no longer be decided` for a proposal nobody decided whose evidence changed afterwards, with supporting text that a new proposal is the way forward (pointing to the check's own `Propose exception` where the viewer may propose) and no expiry date. It is never counted or listed as pending decision work. Remediation: In progress `Open`, Done `Verified` (Done `Closed` for a vendor finding's item closed by decision with a note), Attention `Needs a new owner` |
| Open · Due 2026-12-20 (UTC) (13) | Time state | `DueText`: `Due 20 Dec 2026`, or `Overdue · due 20 Dec 2026` |
| No control (64), No control 0 (62) | Source coverage | A requirement with none: Attention (warning) `No control`. As a header count: plain number |
| Mapped (65), Mapped 33 (63) | Not a status | Plain count: `2 controls`, `33 mapped` |
| Applicable (09, 11, 66) | Category | Plain text |
| Active and upcoming (15, 16) | Not a status (filter value) | The `Selector` as it is |
| `1` (05) | Not a status (count) | Plain tabular number |
| Approved access requests (07); Required sign-in assurance level (70) | Not a status (label) | Plain text |
| `example-operator` chips (08, 10, 12, 14); You (45) | Person | `Person` (avatar + name; `You` after the name) |
| `1lker/opencompliance` (01, 28, 34, 38, 77) | Identifier | `Code`: a repository name is one of the two allowed monospace uses |
| `github…cdb7` (35) | Identifier | `Identifier`, on a Details tab only |
| `OPEN_COMPLIANCE_GOOGLE_WORKSPACE…` (73) | Identifier | `Code` in setup instructions only |

States the inventory found in code but the sheet did not capture:

| Seen today | Form after |
| --- | --- |
| Accepted (green Badge in review, neutral Badge in engagements), Follow-up resolved | Done, with the reviewer's name |
| Exception noted | Plain, with the reviewer's name |
| Follow-up requested (purple / orange Badge) | In progress |
| Finding confirmed (orange in findings, red in engagements), Still open | Attention (warning) |
| Resolved, Verified (teal / green Badge) | Done |
| Remediation Open (orange Badge) | In progress; lateness comes from `DueText` |
| Revoked (amber in engagements) | Plain |
| Notification delivery Failed (amber) | Failure `Delivery failed` |
| Role badge, Read-only, counts, "Latest 30 …" (neutral Badges) | Plain text |
| Owner removed (neutral Badge) | `Person` with `Left the workspace`, or Attention `No owner` |
| Overview metric tiles on red / yellow / grey palette backgrounds | Removed (section 3, question 5) |

### 2.6 Where a status chip goes (placement)

A chip is for a state the reader cannot already see. Each rule is mechanical; the first that applies wins.

1. **The context names it: no chip.** When the nearest page title, tab, segmented control value, active filter value, region or `RowSection` heading, or card group label names the state (or implies it: "Active frameworks", "Revoked tokens", filter `Result: Failed`), the rows and cards under it draw no chip for that fact. In a section whose heading already raises the alarm (`Needs attention`, `Overdue`), a row's more specific reason (`Stale`, `Required evidence missing`) stays, as the plain Attention form (warning icon and words, `appearance="plain"`), not as a chip.
2. **The resting state is not marked on rows without a status column.** In a `ListRow`, `RowSummary`, `Tile`, card or meta line, the resting state of a family draws nothing; only a departure from it does. Resting states: lifecycle `Active`, `In use`, `Enabled`, `Published`, `In force`, `Current`; coverage `Covered`, `Collected`, `Current`, `Assessed`; time state any plain date. Not resting, so always shown: every check result, every Attention and Failure, `Draft`, `Retired`, `Revoked`, `Expired`, `Overdue`. One exception, kept by the product owner: `Connected` stays on every connector row of Connectors.
3. **A status column exists only when its rows can differ.** When a filter, tab or section pins one value of the fact, the column goes. Where the column stays, every cell shows its chip (no blank cell, 2.4), and the quiet form keeps a column of normal states calm.
4. **One chip per row.** A row shows at most one chip: the loudest state (Failure, then Attention, then the rest). Every other fact of the row is plain text in its meta line.
5. **Once per record.** A record's lifecycle chip appears once: in the page header's `status` slot, or as the `Status` fact of its Properties panel, never both and never again in the content.
6. **Where it sits.** In a table, in the status column. On a list row or card, at the end of the title line, never under the description or at the card's foot. Never inside a heading, a link or a button label.
7. **Not for non-states.** Roles, kinds, categories, counts, `Read-only`, editions and "Latest 30" are plain text (2.2). A count is never a chip.
8. **Static.** A chip is never a link or a button, never carries a tooltip that holds information the row does not, and never holds two icons or a second chip.

---

## 3. The eleven product-owner questions, answered

1. **Widths.**
   - Drawers: `default` (Astryx default, prop omitted) and `wide` (`WIDE_DRAWER_WIDTH`, 40rem to 760 px). Dialogs are 520 wide (`--oc-dialog-width`); menus take the Astryx width, prop omitted (menu widths 192 and 240 go).
   - Astryx ships no width tokens (the theme has spacing, radius, font-size and element-size only). The app therefore names exactly two layout constants in `ui/layout.css`, both taken from values already in the code, and no other width literal is allowed:
     - `--oc-page-max: 80rem` for every page (72 and 76rem go).
     - `--oc-measure: 42rem` for prose read in a column (policy text, observations). The 40rem variant goes.
   - Forms have no max width of their own: the drawer is the width.
2. **Splits.** Three keep it: Evidence inspector, audit evidence review, framework requirement tree. Findings, Scope, Documents and Engagements lose it and use list plus peek.
3. **Finding outcome and remediation state.** They are work state, in the lifecycle family, rendered through the shared status kit (`StatusMark` / `LifecycleText`) rather than hand-rolled chips or palette orange, teal or green. Mapping in 2.2.
4. **Reviewer disposition as `Token`.** No. It is `DispositionText`: a dot plus the state, then the reviewer's name, with no tone. `Token` is kept for things a user can remove (selections, filters), which is what its doc describes. This replaces the `Token` line in pattern 7.
5. **Overview metric tiles.** Removed. Coverage is one line of counts, each a link to the filtered list: `11 controls with checks: Failed 2 · Insufficient evidence 2 · Passed 5 · Not run 2`. Non-zero check results render through `CheckResultBadge`; zero counts stay plain text. No `Card` tiles, no tinted backgrounds, no "Compliance workflow" strip. (Pattern 4 and UX-FOUNDATION §3 already say this; the older "framed neutral result cards" line goes.)
6. **Primary action per view.** Table in 4.6. Create is the primary on every register. A record's primary follows its state. A view whose rows carry their own action has none.
7. **Inline confirmation.** Not used. The three outcomes in 1.8 cover every case. Acknowledging a policy and submitting evidence run from the primary button with one line saying what is recorded.
8. **No page descriptions.** No page carries a description sentence under its title (product owner, 16 Dec 2026; DESIGN-GATE Check 17; R3). A record page keeps the record's own text that is data (objective, risk statement, purpose, summary) as the first line of its content through `Page`'s `summary` prop. See 4.7.
9. **Account area.** One row at the foot of the rail: `Person` (name; role and workspace name as supporting text). It opens a menu: `Appearance`, `Switch role` (example workspace only), `About`, `Sign out`. `Settings` stays a nav item above it. Roles on `TopNav` get the same menu. The separate Appearance, Switch role and Sign out rows, their three icon sources and the menu-height measuring code go.
10. **Multi-step host.** Both, by rule (1.7): a page when each step saves, a wide form drawer when the flow commits once and has three steps at most. Starter controls stays in a drawer with four steps (frameworks, controls, owner, a review of the result); it saves the activation at the first step, after a confirmation, and creates the controls at the third.
11. **Success banners.** None. Every success is a toast, and the new or changed record is shown (peek opens, row updates). Results the user must read stay as content, not as success banners: per-item bulk results (pattern 10), the one-time secret (pattern 12), the finished export (pattern 13).

---

## 4. Layout rules

### 4.1 Frames

- A region is a `Region` (`ui/Region.tsx`). On a register, overview, settings or form page it sits on the page line, 32 px from the next, with no divider or frame. On a record page (PR #1048) and a connection page each titled top-level region is a card: 1 px border, container radius, a tinted title bar (a connection page drops the tint below 640 px), 16 px between cards. `Page` and `src/ui` CSS own this; screens pass nothing. Collections are rows (`RegisterTable`, `Rows`, `DividerRows`). Astryx `Card` is imported only inside `src/ui`: count and stat tiles (`TileGrid`, `Tile`, `StatTile`, `WideTile` in `ui/layout/Grids.tsx`), the one-time secret display (`SecretCard`), `CatalogueCard` and the legacy `RingStatCard`; Home's cards (`HomeCard`, without the tinted title bar) and the record and connection section cards are `src/ui` CSS, never a screen's `Card` (4.10). Bordered `Panel` frames are removed.
- **One frame level.** Nothing with a border sits inside something with a border.
- A register's main table (`RegisterTable`) sits directly on the page with no outer frame.
- `muted` is not used. Attention is a `Banner`'s job.
- Inside a drawer, peek or dialog there are no frames at all (except `SecretCard` around a one-time secret value, and the Appearance dialog's picture cards, which are the choices themselves).
- **Record page template (product owner, 16 Dec 2026, "Properties panel"; supersedes the record half of the next item).** On a `Page type="record"` or `"connection"` (`.oc-detail-page`; never a page hosted in a dialog, such as a Settings pane, whose sections stay unframed) the arrival back link and the breadcrumb share one quiet line above the title (`‹ My work | Program › Controls`: secondary ink, no underline, `›` between crumbs); the title is the one page title (24 / 32 semibold, 4.2); the tabs are the one tab style (28 px pills on a hairline, the current one on the muted fill in primary ink; see "Areas with section tabs"); each top-level `Region` of the content, and each row of a row list that sits straight in a tab, is a card (1 px border, container radius) whose heading row is a tinted title bar with the region title at semibold weight; and the record's `facts` (a connection's too) sit in a `Properties` card, first in reading order: beside the content (340 px, sticky) while the page column is at least 50rem wide (a container query on the column, not the window), above the content below that, label beside value as in a peek, one unbroken hairline between facts (the label's padding keeps it off the value, never a column gap), the same on every tab; a card whose facts are all blank is not drawn. Above the content, in a column of at least 44rem, the facts sit two on a row (each still a label beside its value, read row by row, an odd last fact taking the whole row), so five facts take three rows; narrower, one on a row. A section card's tinted title bar starts at the card's top edge, and a card that holds its title bar alone (a section with nothing in it yet, only its action) ends on the bar with no rule under it. A page with a Properties panel uses a 1200 px column. The wayfinding line, the title and the tabs are the same on every page type (also `AreaNav` rows such as Audits, Settings and a framework's sections); only the cards and the Properties panel are record-specific. `factsOnTab` keeps its facts on that one tab as before. The styles live in `src/ui/layout/record-page.css`; screens change nothing.
- **Reading pane of a split view (`DetailPane`, 16 Dec 2026).** The record a `SplitView` shows beside its list uses the record page's parts in one column: `PaneHeader` (the title wraps in its own column, `[one secondary] [⋯]` stay top right, the status mark sits under the title; under 30rem the actions take the last line), then, for a record that needs attention, its reason as the one `Notice` (a record in a normal state says it in one quiet sentence in the header), then `PaneProperties` (the facts as label beside value in compact rows with an unbroken hairline, no caption), then the sections. Every section is a card with the tinted title bar, also one that draws its own heading; what the reader acts on (remediation) comes before the rule and the observations, and observations are `TimelineEntry` rows on one rail, oldest first. The styles live in `src/ui/layout/record-page.css`; a screen composes the three components and sets nothing.
- A record or connection page's facts are `Facts` in the Properties panel (record page template above). A record that shows its facts on one tab only passes `factsOnTab`, and they open that tab's content. Elsewhere (a split detail pane, a settings page) `Facts` keeps its placements: one row while it fits its own box, else label and value pairs; two by two below 640 px. Inside a peek or split detail pane, `Facts placement="peek"` renders vertically (`columns="single" label={{ position: "start" }}`, the label column as wide as the longest label so the values share one edge) with no frame; below 640 px a list whose longest label takes more than three tenths of its width puts every label over its value, so one long label never squeezes the values (product owner, 15 Dec 2026). A fact with no value (`null`, blank text, an empty fragment) is not drawn.
- Module CSS does not exist outside `src/ui`.
- **The page is one inset panel.** From 1024 px wide and 640 px tall the rail colour is the app's canvas and the page (`.astryx-layout-content[role="main"]`) sits on it with a `--spacing-2` margin, a hairline `--color-border` edge and a `--radius-container` corner, and no shadow (it sits in the app, it does not float over it: the hairline and the step from canvas to surface are its edge); the rail draws no rule of its own beside it. Narrower or shorter windows keep the full-bleed page. `ui/shell.css` alone sets this; it is the shell's frame, not a frame inside the page, so "one frame level" still holds for everything the page draws.
- **The public Trust Center is a portal, not a workspace page.** `PublicTrustCenterFrame` (`ui/layout/StandalonePage.tsx`, `ui/layout/public-portal.css`) draws, top to bottom: a top bar that stays at the top of the window (the organisation's logo, or a letter tile with its name, over `Trust Center`; links to the page's sections; the visitor's language as a globe with the language code; the theme as an icon); an intro band on the surface (the title with its actions, the organisation's summary, then one line of facts behind icons: the contact address, the privacy notice, the last update); the sections on the page's ground in the 960 px column, 40 px apart, each list in one hairline frame at the container radius (`PublicPanel`); a quiet `Powered by Open Compliance` footer. Frameworks are tiles (`PublicTileGrid`, `PublicFrameworkTile`): the framework's emblem (`MarkEmblem`) on a dotted band, then its name, stated status and proof; two to a row below 640 px. A document row (`PublicDocumentRow`) starts with an icon tile, a file for a public document and a lock for one shared on request, and ends with its one action, which takes its own line below 640 px. Below 1024 px the section links leave the bar's line and scroll sideways under it. The layout follows Probo's compliance portal (MIT), redrawn with our tokens; no frame carries a shadow. The visitor's language is theirs alone (`VisitorLanguageMenu`, `visitorLanguage` in `i18n/index.ts`): the browser's language, a remembered choice, or `?lang=`. Security commitments (`PublicCardGrid`, `PublicCard`) are cards under the frameworks, three to a row and one to a row on a phone, each an icon the operator picks, an optional small label, a title and a few lines; neighbouring cards that name the same group sit under one heading (`PublicCardGroup`). The organisation states them and nothing confirms them, so a card never carries a check mark or a status.
- **Sign-in is split from 1024 px.** `SignInFrame` (`ui/layout/StandalonePage.tsx`) puts a quiet brand panel on the start side (the mark, one line on what Open Compliance is, one supporting sentence, and `Open source · Self-hosted · Apache 2.0`, on the canvas colour with a faint grid that fades out) and the unchanged form column beside it. Narrower, the top bar carries the one line under the product name and the form follows.

### 4.2 Headings

Astryx `Heading` takes its size from `level`. Its `type` prop only offers display sizes, so the inventory's "set `type` per role" is not possible; the role fixes the level instead.

| Role | Component |
| --- | --- |
| Page title; on a record page this is the record's title | `Heading level={1}`, from `PageHeader` only: 24 / 32 semibold (22 / 28 below 640 px, `--oc-page-title-size` in `ui/ui.css`) on every page type; a Settings pane title is 20 / 28 semibold |
| Region title | 15 / 20 semibold in primary ink as an `h2` (`h3` for `level={3}`), from `Region` only (`ui/layout/page.css`). A region whose title only repeats the selected tab passes `isTitleHidden`: the heading stays for screen readers and is not drawn; keep it drawn when it is the only thing separating the region from the content above it |
| Sub-region title | A `Region level={3}`, a region inside another region, is one step under its parent: `Text type="supporting"` (13 / 17), medium weight, secondary colour, as an `h3` (product owner, 15 Dec 2026); outside `Region`, `Heading level={3}` |
| Anything smaller | `Text type="label"`; never a fourth heading size |
| Title of a peek, drawer or dialog | `DrawerHeader` / `DialogHeader` title |
| Section title inside a peek (`PeekBlock`) | `Text as="h3" type="label" weight="semibold"` with `aria-level={2}`: 14 / 20 semibold, after the block's hairline |
| Section title inside a drawer form | `Heading level={3}` with `accessibilityLevel={2}`; under a stepped drawer's step heading (an `h3`) `accessibilityLevel={4}` |

**Type scale.** Five steps, each an Astryx text token; no other size appears on a page.

| Step | Token | Neutral | Used for |
| --- | --- | --- | --- |
| 1 | `--text-heading-1-size` | 24 px | `Heading level={1}` outside `PageHeader` (sign-in and unsubscribe pages). The page title is 24 / 32 through `--oc-page-title-size`, from `PageHeader` only |
| 2 | `--text-heading-2-size` | 20 px | `Heading level={2}` outside `Region` (a peek or drawer section title) |
| 3 | `--text-heading-3-size` | 17 px | `Heading level={3}` outside `Region`; a count that leads a cell (`Text type="large"`) |
| 4 | `--text-body-size` | 14 px | Body, labels, links, buttons and machine identifiers (`body`, `label`, `code`) |
| 5 | `--text-supporting-size` | 12 px on a 16 px line | Supporting lines: counts, "as of" times, column headings, navigation group labels |

- Two named exceptions sit outside the five steps, each set once in `src/ui` CSS: the page title (24 / 32, 22 / 28 below 640 px; `ui/ui.css`) and the region title (15 / 20; `ui/layout/page.css`). Column headers use `--oc-text-meta-size` (13 px).
- No display size, and nothing below 12 px: `--font-size-xs` (10 px) and the `heading-6` size are not used.
- Module CSS never sets `font-size`, `line-height` or `letter-spacing`; a size comes only from `Text type` and `Heading level`. A machine identifier in a list or summary is monospace text at its step's size (`--font-family-code` on a `Text`), not a `Code` chip; the chip stays for values copied from a receipt or from a connection page's Access facts.
- The number of steps and the smallest size are a product owner decision; five steps and 12 px are the proposal in use.

- Body text is plain `<Text>` with no `type`, `size` or `color` prop (`type="body"` and `size` on `Text` are forbidden).
- A sentence that supports something is `<Text color="secondary">` at body size: page, region and settings descriptions, test statements and explanations. Descriptions are never `type="supporting"`.
- `type="supporting"` (12 px) is only for metadata: timestamps, counts, "as of", captions, the supporting line of `ItemLines` and column headings.
- One lead per region: the title from `Region`, or `Text weight="medium"` as an item's lead (a row title is medium too; semibold is for headings; `ItemLines` already draws its lead medium, and a screen still passing `semibold` moves when it is next touched). No bold run-ins before a value; a label is a `MetadataList` label.
- Never set `type`, `weight`, `size`, letter spacing or line height on a heading, the page title included (`PageHeader` alone draws it, 24 / 32 semibold); every heading level is semibold (600) from the theme, which tracks 24 px titles at -0.015 em and 20 px titles at -0.01 em (`appearance.tsx`, `headingComponents`). Lint refuses `weight`, `size` and `type` on a `Heading` and `Text as="h1"`/`"h2"`/`"h3"` outside `src/ui`.

**Foundations** (`appearance.tsx`, `foundationTokens`; every accent):

| Concern | Token | Light | Dark |
| --- | --- | --- | --- |
| Primary ink | `--color-text-primary`, `--color-icon-primary` | gray 12 `#1b1b1b` | gray 12 `#f1f1f1` |
| Secondary ink | `--color-text-secondary`, `--color-icon-secondary` | gray 11 `#5e5e5e` (6.5:1) | gray 11 `#9e9e9e` (6.4:1) |
| Canvas | `--color-background-body` (and the rail) | gray 2 `#f7f7f7` | gray 1 `#111111` |
| Page, card, dialog, drawer | `--color-background-surface`, `-card` | gray 1 white | gray 2 `#1b1b1b` |
| Popover, menu | `--color-background-popover` | gray 1 + 7% hairline ring | gray 3 `#262626` |
| Tinted bar, component fill | `--color-background-muted` | gray 3 `#f1f1f1` | gray 3 |
| Hover, pressed and selected | `--color-overlay-hover`, `-pressed` | gray alpha 4, 5 (7.5%, 10% black) | gray alpha 4, 5 (7%, 10% white) |
| Hairline | `--color-border` | gray alpha 6 (11% black) | gray alpha 6 (12% white) |
| Outlined button, chip ring, filter chip | `--oc-gray-a7` | 14% black | 18% white |
| Control edge | `--color-border-emphasized` | gray 8 `#878787` (3.2:1 on the muted fill) | gray 8 `#777777` (3.4:1) |
| Container radius | `--radius-container` | 12 px | 12 px |
| Focus | `--focus-outline-offset` | 2 px | 2 px |
| Elevation (floating layers only) | `--shadow-low/med/high` | 7% hairline ring + contact + ambient, 5–12% black | 30–60% black + 10–12% white inner ring |

**Colour scales** (`appearance.tsx`, `grayScale`, `grayAlpha`, `statusScales`; written as `--oc-<scale>-<step>` local tokens for `src/ui` CSS). Five scales of twelve steps, light and dark, one job per step as Radix Colors defines it; Vercel Geist (100–1000) and shadcn/ui (`muted`, `border`, `input`, `ring`) map their semantic tokens onto a scale the same way. Gray is the app's neutral; green (success), amber (warning), red (error) and blue (info) are Radix's grass, amber, red and blue, one design language with the severity ramp.

| Step | Job | Gray (neutral) | Status hues |
| --- | --- | --- | --- |
| 1 | App background | Light page, card, dialog; dark canvas | |
| 2 | Subtle background | Light canvas; dark page | Callout tint (`Notice`, `PageFailure`) |
| 3 | Component fill | Tinted bar, muted fill; dark popover | Loud chip fill, `--color-<status>-muted` |
| 4, 5 | Hover, pressed or selected fill | Overlays (alpha 4, 5), pressed toggle, low risk, progress track (5) | Medium and high risk cells, muted bar parts |
| 6 | Subtle border | Hairline (alpha 6) | Callout border, loud chip ring |
| 7 | Border of an interactive component | Outlined button and toggle, quiet chip ring, filter chip | |
| 8 | Strong border | Control edge, pressed toggle edge (3:1 on steps 1–3) | `--color-border-<status>` |
| 9, 10 | Solid fill, its hover | A neutral part of a bar | `--color-<status>`, bar parts (white text 4.6:1; amber takes dark text) |
| 11 | Low-contrast text and icons | Secondary ink | Status text and icons, loud chip text (4.6:1 or more on step 3) |
| 12 | High-contrast text | Primary ink | |

- Text steps 11 and 12 keep WCAG 4.5:1 on steps 1–3 of their scale in both modes (measured on the rendered app: gray 11 5.7–6.5:1 light, 5.7–7.1:1 dark; status 11 5.4–6.2:1 light, 7.1–12.2:1 dark; every 12 at 10.5:1 or more). Steps 8, 9 and 11 are deepened from Radix, which measures APCA, to hold WCAG. Light status 11 is deep enough to keep 4.5:1 as text on a hovered or current row too (`--color-overlay-hover` and `--color-overlay-pressed` over the surface or the canvas: 4.6:1 at the darkest).
- A component takes a step, never a `color-mix`, an opacity of an ink or a hue's fill at a percentage. A hover or pressed fill over a surface it does not know uses the gray alpha twin of its step.
- The accent colours only the primary button, focus, selection, progress and the current marker. The default is **Green** (product owner, 17 Dec 2026; the logo's own green, which the website shares): solid `#1d6b45` light and `#2a7f57` dark under white text (6.5:1 and 4.9:1), tint `#e2eee5` / `#193626`, accent text and icons `#1d6b45` / `#6cc896`. **Indigo**, the default before it (16 Dec 2026), stays a choice: solid `#5753c9` light and `#6562d8` dark under white text (6.0:1 and 4.9:1), tint `#e6e7ff` / `#262a65`, accent text and icons `#5450c4` / `#b1a9ff`. It never stands for a status: green, amber, red and blue stay the status hues. Monochrome (gray 12) and six more accents stay in Appearance; Violet remains only for public pages whose organisation chose it.
- **The current marker** (the current tab, the current page in the sidebar and its flyout) is one pair of tokens per accent, `--oc-current-bg` and `--oc-current-ink`: Green's tint with a deep green ink `#0f4a2e` / `#b4e8cc` (8.6:1 and 9.6:1), Indigo's tint with its step 12 ink `#3f3c9a` / `#c9c4ff` (7.4:1 and 8.0:1), gray 5 with primary ink for Monochrome, the accent's tint with primary ink for the rest. The product mark stands on the page itself: its ring is primary ink and its dot the accent's icon colour (`--color-icon-accent`), so the dot follows the accent the member chose.
- Gray is a cool slate, tinted toward the accent (light 2 `#f8f9fb`, 11 `#5c606b`, 12 `#1a1d26`; dark 1 `#0d0e12`, 2 `#14151a`, 12 `#eceef2`); its alpha twins are a tinted ink, not black.

- Three inks only (primary, secondary, placeholder); no hex colour, radius, shadow or font metric in module CSS, and no colour literal on a `color` prop (lint).
- Dark surfaces climb with elevation: canvas < page < popover.
- **Only what floats casts a shadow** (Vercel Geist "no ornamental shadows", shadcn, Linear, Radix). A surface over the page takes one of three heights: `--shadow-low` for a popover, menu, combobox list, tooltip or hint, and the selection toolbar while it is held over scrolling rows; `--shadow-med` for a toast; `--shadow-high` for a dialog, drawer, peek, sheet, the command menu and the Settings dialog. Each token carries the surface's edge too (a 7% hairline ring in light mode, a white inner ring in dark), so no floating surface adds a border. Everything that sits in the page (the page panel, the rail and its current tile, cards, stat tiles, region cards, the Properties panel, notices, settings rows, tab scroll arrows, empty states) casts none: its edge is a 1 px hairline or a step between surfaces, never a shadow plus a border plus a fill change. Not elevation, and kept: focus rings and the field halo, inset hairline rings (chips, outlined buttons), and the 1 px contact shadow that is part of a control's shape (buttons, the chosen segment of a segmented control, a switch thumb lifted on touch). `appearance.tsx` (`foundationTokens`, `overlayComponents`) and `ui/shell.css` set this; module CSS names no other shadow.
- Headings are semibold at every level; 700 is not used (`weight="bold"` is refused by lint).
- Focus: buttons, links and tabs keep the 2 px outline at a 2 px offset; a field (text input, selector, text area) shows a 1 px ring-colour border plus a 3 px halo at 30% instead.
- A record page shows no module title above the record title; the breadcrumb names the module. This removes the "Policies / Policies / Access control policy" stack.
- `EmptyState headingLevel` is one below its host region.

### 4.3 Lists and tables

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
| Columns on a wide register (issue #1050, 17 Dec 2026) | A register row is two lines (title and status, over one meta line) until the box the table sits in is 1040 px wide (a 1366 px window with the sidebar open) and every fact fits its place. Then `RowSummary columns` draws one line: the title, then each fact in its own place, then the status and `⋯`. A place has a named size (`short` 6.5rem, `person` 7.5rem, `reference` and `text` 9rem, `date` 12rem, `time` 15.5rem, `long-time` 18rem for longer labels such as `Requested until`), never a width a screen passes, so the same fact stands at one x down the list and across the tables of a grouped list. There is no header row: each fact is worded so it reads alone (`Review 17 Jan 2027`, `High risk (3 × 5)`, a person, reference codes), which also keeps the list free of lines (rule 9). The status keeps one width (9rem; `statusSize="long"` 13.5rem where the longest chip is a phrase) and ends at the same x as before. The title keeps 15rem and wraps; past that the fact places narrow together. **No fact is ever cut:** `RegisterTable` measures every place and the status before paint, and when one does not hold its text (a long owner, a German date, `Certificate valid until 18 Oct 2027` at 1366 px) the register keeps its two-line rows, and so does every other table of the page (`RowColumnsScope`, set by `Page`), so a grouped list never mixes the two. It tries again in a wider box or when it holds other records. A place exists only while a row of the list can fill it (open threads, an incident's breach clock). `meta` and `date` still draw the two-line row below 1040 px, in a `ListRow` and on a phone. Done for Controls, Risks, Vendors, Policies, Incidents, Changes, Access reviews, Applicability statements, Assets, Exceptions, Custom rules, Data subject requests, Evidence documents and requests, External findings, HIPAA assessments, safeguards, threats and versions, Incident follow-ups, Internal audits, Management reviews, Corrective actions, Devices, Leavers, People, Trainings, Processing activities, Prowler scans, Answer library, Questionnaires and their questions, Tests, Trust Center documents and Vulnerabilities; a register without `columns` keeps two lines at every width |
| Filters | One row above the table via `FilterBar` (R4): search `TextInput` first (a hairline box, no fill), then one chip per facet (`Selector` / `MultiSelector`; `FilterBar` styles them at `--radius-element`, never a pill, and pages pass no `variant`): always a solid hairline, the same as the search and the sort (never dashed, never a leading plus): the facet name in secondary ink with a chevron when unapplied, tinted `Facet | value` with `×` when applied (a `MultiSelector` too: `Owner | Priya Shah`, `State | 2 selected`), primary ink with a chevron when it has a default value; `SegmentedControl` for a two- or three-way mode, then muted count text, and the sort (`SortMenu`, an outlined button with the current order as its label, icon-only below 640 px) last. Below 640 px the facets fold into one button (`NarrowFilters` in `ui/layout/FilterBar.tsx`): `Filters` with none applied; with exactly one facet applied to one value, that facet and value in the text the wide chip shows (`Result: Failed`, the pattern translated as `namedFilter`), cut with an ellipsis where the row has no room, and announced as `Filters, Result: Failed`; the count otherwise (`Filters (2)`, also for a date, a custom picker or a changed scope switch, which have no short name). A scope item (a `SegmentedControl`, an `isScope` picker) is never the named filter. A search that also reads a field the row does not show (a request's summary) shows the text from the match on as one muted line under the row's facts (`RowSummary` `note`, cut at its end, with a leading ellipsis when the field began earlier), only while that term is in the search; it is the one exception to the two-line row |
| Groups in a list | `RowSection` (`src/ui/layout/Rows.tsx`): one group of a list as a section that folds, its label and count as the trigger (`Failed 49`). The trigger is a plain header on a hairline: transparent, a 1 px bottom border, the label at medium weight, the count as secondary supporting text in tabular figures, and on hover a subtle rounded fill in the place a row's fill has (on the page the header is as wide as the content column and its chevron sits `--spacing-3` inside). The group that needs action comes first and starts open; groups that need nothing start folded. A section holds its own `RegisterTable` of the first rows and a `Show all <n>` link that sets the matching filter and keeps the order the section had, with the section's name in its accessible name (`Show all 45 in Past due`); the click moves focus to the first row of the list it opens. A group cut at its first rows under a filter the counts do not follow shows its label with no count, never the number of rows it happens to show. A list whose rows can be selected keeps one select-all, `SelectAllRow` above its sections, and each section's `RegisterTable` takes `hasSelectAll={false}`; it selects the rows of the open sections, never those of a folded one. A section that groups by a state names it once, in its label: its rows do not repeat that state's chip (2.6), and keep every other state |
| Column headers | 13 px (`--oc-text-meta-size`) medium, secondary ink, may wrap; number columns right-aligned with tabular figures; never louder than a row title |
| Selection checkboxes | With a fine pointer from 1024 px up, the selection column holds the row's start padding and the checkbox only, the register moves out by the checkbox (`--spacing-6`), and the titles line up with the page title. A row's checkbox shows on the row's hover and focus, and on every row once one is selected; the select-all checkbox shows once a row is selected, and on its own focus (pattern 10). On touch and below 1024 px the column and checkboxes show as before |

### 4.4 Links and buttons

- **A row title is a `Link`** in primary ink (`--color-text-primary`) with no underline and no accent link colour (R5), whose `href` is the peek or record URL so it can be opened in a new tab and copied. The whole register row is clickable, with a rounded (`--radius-element`) `--color-overlay-hover` fill and a visible focus ring in the same shape. **The fill never sticks out of what holds the list** (product owner, 16 Dec 2026): on the page the register is as wide as the content column, so the fill, the 1 px hairlines and the header rule run from content edge to content edge, level with the tab line and the search field, and the edge cells keep their text `--spacing-3` inside (`--oc-row-inset`); inside a card (a record's section card, a Home card, a peek's or a form drawer's section card) the text stays on the card's content line and the fill reaches `--spacing-3` past it (`--oc-row-reach`), short of the card's edge. A filled row hides the hairline above and below it. A list none of whose rows can show a fill keeps its text on the content line. The title is medium weight; no link is underlined. No per-row button repeats the row click; extra row actions live in a `⋯` `MoreMenu` at the row end, in `RowHoverActions`: a ghost `⋯` that is always there, in secondary ink until hover, focus or an open menu, in its own place after the status (it never sits over the status, and the status never fades for it; a row without a `⋯` among rows that have one keeps the slot, so every status ends at one x). `isBusy` shows its progress on the trigger (`aria-busy`) until a running action settles (a row without a page of its own, such as Required policies, may show its one most-used action as a quiet ghost button on hover beside `⋯`). List collections (`Rows`) use `ListRow` so whole-row clicks open the row's single target, `⋯` sits on the title line rather than in a fixed `endContent` side column that starves narrow viewports, the meta line stays on one line with ellipsis and hover tooltip, and in-row links render in primary ink without underlines or mid-word breaks. A row that only goes somewhere (a peek's `Record sections`) ends with a quiet chevron after its count. A `Button` never navigates, except as `ActionLink` below.
- **Links read as a list** (`A, B, C`: requirement codes, control titles) go through `CommaList` (`layout/TextHelpers`): its links are drawn inline, so each comma is plain text after the link's last word and a line wraps between links or inside a long title, never before a comma (an Astryx `Link` alone is an inline-flex box a browser may break away from its comma). Plain text and `RequirementCode` lists need no helper.
- No Back buttons on pages. Above the title, at every width, one quiet wayfinding line: `‹ <origin>` (`ArrivalBackLink`, only after a cross-area link), a short hairline, then the ancestors joined by `›` (`Breadcrumbs`, never with a `separator` prop). Secondary ink, never underlined, primary ink on hover. `Back` exists only between the steps of a stepped drawer or setup page.
- One primary button per view, in `PageHeader`, a peek footer or a drawer footer. Other header actions are secondary: at most one stays visible beside the primary and the rest are items of the header's one `MoreMenu` (a header with no primary keeps its buttons). `Cancel` and every other text action are secondary (outlined); ghost is for icon buttons, text buttons that carry an icon (`✕ Clear filters`) and actions inside a row. A create primary (`New …`, `Add …`, `Create …`, and `Record incident`, `Record exercise`, `Define custom rule`) leads with a plus, which `PageHeader` adds (`withCreateIcon` in `ui/pageHeaderActions.tsx`). Destructive is only the confirm button of a `ConfirmDialog` (lint refuses `variant="destructive"` in a screen).
- **One secondary-action style.** An action that changes something in place, in a page header or at the end of a region's title row, is `Button variant="secondary"` at its region's control size. An action that goes somewhere, or a step that stands on its own, is an `ActionLink` (`ui/layout/ActionLink.tsx`): a ghost `Button` at the row's control size, label in primary ink, never underlined, with a secondary-ink mark that names the move: an arrow after the label, before it for `Back to …`, `↗` for an outside page (`isExternal`), `⌄` for an in-place step without `href` (`Show all 27`). It is used at the end of a region's title row (`View all`), under a list (`Show all <n>`, inside `Actions isFlush`), as a row's one next step, as an empty state's way out and beside other buttons. The theme's link colour is the text colour, so a bare `Link` there reads as plain text. A `Link` stays for a row title; words inside a sentence or a fact are a `TextLink`, never underlined at rest, and `hasUnderline` is never used (4.10). Apart from `ActionLink`, whose mark names it, `ghost` is only for icon buttons, text buttons that carry an icon and in-row actions, never for a region action beside a secondary one, and never with `href` in a screen (lint). An empty state's in-place action is a secondary `Button`, never ghost. A button that stays on or off is a `ToggleButton`, never a `Button` with `aria-pressed`. A choice between two or three views of one list is a `SegmentedControl`, not a pair of buttons, and never a form value.
- Touch targets: one rule in `ui/ui.css` on `var(--spacing-11)`, below 40rem and on a coarse pointer, for every button, tab, menu item and link outside running text (a link inside a sentence keeps its line, as WCAG 2.5.8 allows). The 12 CSS copies and 14 inline styles go.
- No inline `style` objects for size or spacing.

### 4.5 Feedback

| Situation | Form |
| --- | --- |
| An action succeeded | `Toast` (info), a few words in the past tense naming the object: `Control saved`, `SOC 2 activated`. `Undo` or `View` in `endContent` where 1.8 says so |
| An in-place action failed (no form open) | `Toast type="error"`; it stays until dismissed, a form opens or the screen closes |
| A form field is wrong | The input's `status`, under that field |
| A form failed for a reason no field owns | Error `Banner` at the top of the drawer, `collapsible={false}` |
| A lasting condition of the page | `Notice` / `PageFailure` (`ui/states`) in the `Page notice` slot: denied (warning, says who can grant access), refresh failed (warning, keeps the last result with its load time and `Retry`), load failed (error with `Retry`), a lasting fact (info, neutral). One per place; when several conditions hold, the most severe shows and the rest fold into its description. Every Banner is the same callout: tone border, faint tint, tone only in the icon, primary title at medium weight, secondary description, 12 px corners (`ui/states/states.css`) |
| The whole page cannot show anything (an address that matches no page, a first load that failed, a view the role does not include) | `FullPageState` (`ui/states/FullPageState.tsx`) in the middle of the content area: `not-found` (a muted `404`, `Go back`, `Go to <start page>`), `load-failed` (`Retry`, `Go back`, and the server's request ID as `Reference` with a copy button), `no-access` (titled "View unavailable", says who can change the role, `Go back`, `Go to <start page>`). A state that replaces the page the reader asked for (no-access, load-failed) sets `isAlert`. No HTTP status other than the 404 is written. The `404` numeral is only for an address; every other mark is a 40 px icon tile |
| A capability the server is not set up for (document storage, follow-up drafting, Prowler import) | `NotSetUp`, in place of the action it makes impossible. Never a `Banner`, never a warning, never `Retry` |
| A record page whose record does not exist or is not shared with the reader | `RecordNotFound` (`ui/states/FullPageState.tsx`): `FullPageState kind="not-found" isRecord` (the search tile, not the `404`) inside the record's own `Page`, so the record kind stays the title and the breadcrumbs stay; `<Kind> not found`, one line that it may not exist or may not be shared, `Go back` and `Back to <list>`. A peek or drawer keeps its compact line (`EmptyState isCompact headingLevel={3}`) under its own title and Close |
| A screen whose read was refused for its workspace scope, or whose role does not include it | `PageUnavailable` (`routes/ViewUnavailable.tsx`): the same "View unavailable" `FullPageState` the router shows. A scope refusal says the access changed while the page was open and offers `Recheck access`; a record page leads `Back to <list>`. No screen draws an "… unavailable" state of its own |
| An async result with no visible change | `useAnnounce` |

- A page with several parts that load on their own still shows one banner. It names the parts that could not be read, its `Retry` reads them again, and each part's heading row carries its own load time.
- `LayerProvider`, the Astryx app-level host that mounts the `ToastViewport`, is mounted once in `App.tsx`.
- A form drawer closes every toast on screen as it opens (`clearToasts` in `feedback.ts`), because a toast sits in the corner where the drawer's pinned footer is and would cover `Cancel` and the primary. The confirmation has done its job once the person starts the next task, and the result stays on the page.
- Text is never coloured to signal an error and never carries `role="alert"` as a bare paragraph. The 33 alert paragraphs and about 20 success paragraphs go.
- `role="alert"` only on a banner the person must act on now.
- A banner that holds the screen's only next step (`Retry`, `Search older remediations`) cannot be dismissed. Only a purely informational banner, one with no action, is `isDismissable`. The action keeps its whole label: on a narrow row it wraps onto a second line and never ends in an ellipsis.
- Toasts confirm actions; they never hold results. A result the person needs to read later stays on the page as status-kit text (the downloaded file and its fingerprint match, a verified connection), and the toast only says the action happened (`File downloaded`).
- Loading a known layout is its companion skeleton from `ui/states/PageSkeleton.tsx` (lint refuses Astryx `Skeleton` in a screen). A line of text loads as a 12 px bar in its 20 px line box. No skeleton draws a full-width slab. `Spinner` appears only inside a busy button or where the size is unknown.
- A page's skeleton has the shape of the page that replaces it, so nothing moves when the data arrives: the same page type and width (register 1200, record with Properties 1200, dashboard 1200, form 640), the header with the title bar at the title's height and the actions where they will stand, a record's tab row and a register's filter row, rows at the real row height in a count that fills the window, a record's Properties panel beside the content from the same breakpoint, an overview's tiles in its `TileGrid`, Home's two columns. Each view's choice is in `skeletonKind` (`WorkspaceFeedback.tsx`).
- A failure toast is the same inverted card as a success, marked by its error icon; never a red card (`useActionToast` in `ui/feedback.ts`).
- A banner's place: a page condition goes in `Page notice`, a region's condition is its first child, a form's condition is at the top of the drawer body. Never in a table cell or under content.
- Empty is an `EmptyState` (`ui/states/EmptyState.tsx`): a title saying what is missing, at most one sentence naming what will appear or what to do, and at most one secondary action. Its look comes from where it stands (`placement`, `ui/states/states.css`): on the page, a blank slate in a solid hairline frame (`--color-border`, as a card) with centred text; inside a `Region`, peek, drawer or dialog, a quiet start-aligned block with no frame. An empty Settings pane is framed and centred. A denied part of a page (a region, a drawer, a picker) is the denied `Banner` (`PageFailure kind="denied"`), not an "unavailable" empty state; a whole screen that may not show is `PageUnavailable`.
- A polite notice (`role="status"`) mounts with its text hidden from assistive technology and shows it a moment later, so screen readers announce it.
- One retry label: `Retry`.
- A capability the server is not set up for is not a fault and not a warning. `NotSetUp` shows it before the person starts the work: the capability's name with the plain `Not connected` status (connection health, 2.2), one sentence on what cannot be done yet, and who can change that. On a page whose title is the capability, the name is not repeated: the block starts with the status. An operator reads that their server administrator sets it up, as one bordered panel (plug tile, name and status, consequence, who sets it up) with an `Open Workspace settings` link in medium weight and no underline at rest; every other role is told to ask an operator. On a connector's own page (`ConnectorNotSetUp`), the operator's link is `Open setup guide`, to that connector's section of the setup guide, where its connect steps are. Below the block, a private workspace's operator also reads `How to turn it on`: numbered steps (`Rows listStyle="decimal"`) with only what a person copies in a `CodeBlock` (this server's redirect address, the Compose files to add), never a whole command that would replace the files the server already uses. The permissions it needs (scopes, roles, policies) stay on the page, folded behind one closed `Permissions it needs` trigger. It never says `deployment`, `model provider`, an environment variable name or an HTTP status. The action it replaces is not drawn (no `Upload document` that opens a form which then fails), the page's own empty state is not drawn beside it (one empty state per empty fact), and what is already stored stays readable.

### 4.6 Primary action per view

| View | Primary | Notes |
| --- | --- | --- |
| Home, Activity | none | Rows carry their own action |
| My work / queue | `New task` | The rows carry their own action |
| Evidence (checks) | none | `Download evidence` secondary; `Download verification bundle` and `Place legal hold` in the `MoreMenu`, also when only one applies: a second text button beside `Download evidence` wraps the header in the check pane |
| Evidence, an open check | `Assign failed run` when the check failed; otherwise none | Never two primaries |
| Evidence (documents) | `Upload document` | Not drawn while private storage is not set up: `NotSetUp` says so in its place |
| Controls / a control | `New control` / `Edit control` | The empty register also offers `Add starter controls`, secondary |
| Risks / a risk | `Add risk` / `Reassess risk` | |
| Program scope / an entry | `Add scope entry` / `Edit` | `Retire` in the menu |
| Applicability / a statement | `New statement` / `Export statement` | |
| Policies / a policy | `New policy` / by state: `Submit for review`, `Review revision`, `New draft revision` | |
| Audits / an engagement | `New engagement` / `Export handoff` | `Revoke access` in the menu. Reviewer: `Record disposition` on the item |
| Findings / a finding | `New finding` (operator) / `Record report` (tester, by state); operator, by remediation state: `Assign remediation`, `Record fix` or `Verify fix`, the same in the finding's peek | `Edit finding` secondary (operator). `Send back` and `Replace fix` beside the Remediation region, `Change owner` in its menu |
| A finding's Remediation tab | the record's header primary, by remediation state: `Assign remediation`, `Record fix` or `Verify fix` | The tab adds no primary of its own. `Send back` and `Replace fix` beside the Remediation region's heading, `Change owner` in its menu |
| Frameworks / a framework | `Add starter controls` / `Map control` | `Import custom pack` secondary. The `Map control` inside the requirement panel is secondary |
| Tests | none | |
| Members | `Add member` | |
| Notifications | None: each choice saves on change | `Send test` secondary for administrators: per destination once destinations exist, in the header until then |
| Setup check | `Run again` | |
| A connection | `Connect <provider>` until connected; then none | `Run again` secondary |
| Participant: tasks / a policy | none / `Acknowledge revision` | |

### 4.7 Page descriptions

**No page shows a description line under its title** (product owner, 16 Dec 2026). This holds on every page type: register, overview, split, settings, connection, form and the page header of a record. `PageHeader`, `Page`, the workspace shell and the page host have no `description` prop. What a page is for is said by its title, its navigation label (which equals the title) and its content: an empty state says what goes there, a region title says what the region holds. Never add a subtitle, tagline or "what this page does" sentence under a title, in a page header or as the first line of the content. A record's own text that is data (a control's objective, a risk statement, a processing purpose, an incident summary) is part of the record, not a page description: a record page passes it as `Page`'s `summary`, which draws it as the first line of the content. The public Trust Center draws the organisation's written summary as body prose under the title, and an access-grant page says whom the documents are shared with in its body.

### 4.8 Breakpoints and sizes

- **Two breakpoints**, the two Astryx itself uses: **640 px** (`40rem`) and **1024 px** (`64rem`, `AppShell mobileNav.breakpoint="lg"`). The side rail collapses into the mobile drawer at 1024 px.
- Responsive contract (owned by `Page`, `PageHeader`, `RegisterTable`, `SplitView`, `Facts`, `TileGrid`, `SettingsGroup`, and `ui/breakpoints.ts`):

  | Region | Above 1024 | 640–1024 | Below 640 | Mechanism |
  | --- | --- | --- | --- | --- |
  | Navigation | Sidebar: 256 px, or a 48 px icon column when collapsed | The same sidebar in a sheet from the start edge, opened by the sidebar trigger in the page's header row | The same sheet (288 px), with 44 px rows; no bottom bar | `AppShell mobileNav.breakpoint` (1024 px) |
  | Page header actions | On the title row: the secondary, the `MoreMenu`, the primary last | On the title row, same order | The title and the `MoreMenu` share the first line; the primary fills the line under it; secondaries are items of the menu (one secondary alone stays beside the primary rather than leave a one-item menu) | `useIsNarrow` (`useMediaQuery`) in `PageHeader` |
  | Region heading row | Title with its count beside it, the action at the end | Same | The action (a button, several, a `SegmentedControl`) stays at the end of the title's row when it fits and takes its own line under the title, start-aligned, when it does not; the count goes under the title and no label is cut | `Region` wrapping flex in `ui.css` |
  | Register table | Columns where they fit its box, else stacked rows | Columns where they fit its box, else stacked rows | Stacked rows | `RegisterTable` (`narrowColumns`) measures its own box (§4.3) |
  | Content column (every workspace page, R1) | Centred `960` (`1200` for a register, a record with Properties and Home; `640` for short forms) | Fills | Fills | `Layout contentWidth` by page type in `Page` |
  | `Facts` | In a record or connection page's Properties panel, label beside value, one fact per row; elsewhere label and value pairs | Same; the panel stacks above the content while the page column is under 50rem, two facts on a row while that column is at least 44rem | Two by two, label over value; a fact that does not fit its column takes the row (Properties panel: label beside value) | `Facts` measures its own box and whether a value wraps; the panel follows a container query on the page column |
  | `TileGrid` | Reflow by themselves | Reflow | Reflow | `Grid columns={{ minWidth, max }}` |
  | Split reading pane | Side by side, resizable (`table-inbox`, 58% reading pane clamped so the list keeps its floor), while the split's own width holds both 320 px pane floors; stacked when it does not | Stacked with `Divider`, or the detail in place of the list | Stacked with `Divider`, or the detail in place of the list | `useIsCompact` (`useMediaQuery`) and the split's measured width in `SplitView` |
  | Peek | 400 / wide | Full width | Full width | `useIsCompact` in `PeekPanel` |
  | Drawer form, info drawer | 400 / wide | 400 / wide | Full width | `experimental.isFullWidthOnMobile` |

- Media queries live only in `ui/*.css`, written as `40rem` and `64rem`. `ui/breakpoints.ts` exports `useIsNarrow` and `useIsCompact` for wrappers. Module CSS does not exist.
- **Sizes come from tokens or component defaults, never numbers.** Spacing: `--spacing-*` on the theme scale (`0`, `0-5`, `1`, `1-5`, `2`, `3` … `12`). Radius: Astryx's "Extra rounded" scale (`{ base: 4, multiplier: 1.5 }`) set once in `appearance.tsx`, read through components and `--radius-*` tokens only (see "Motion"). Type: only through `Text type` and `Heading level`. Skeleton heights: spacing tokens.
- **Control sizes: one density (16 Dec 2026).** Every control a person presses or types in takes Astryx's default size, `md`: 32 px (`--size-element-md`) at a fine pointer. That holds for page-header actions and the header `⋯` (`PageHeaderMenu`), region heading actions, the filter row (search, facet chips, `Filters`, `SortMenu`, a `SegmentedControl`), `ToggleButton`s, pager steps and overlay footers; an icon-only button is a 32 px square. A single-line form field keeps the 40 px claude.ai field the product owner chose (12 Dec 2026). So a header's actions are as tall as the filter row under them (shadcn `h-8`, Linear, Primer's medium, Vercel Geist's small). The size comes from Astryx's size token and component defaults: no wrapper points `--size-element-md` at another size, no screen passes a control `size`, and outside the touch rules below (`ui/ui.css`, `ui/forms/fields.css`) no stylesheet sets a control's height or block padding. `sm` (28 px) is kept only for tab pills (one tab style), controls inside the rows of a log (`RegisterTable kind="log"`, `Rows kind="log"`), pickers and menus, the inline copy button of an identifier or fingerprint, the buttons inside the bulk-selection bar's 44 px band and the Markdown editor's own bar inside its field. A textarea keeps its rows.
- **Touch keeps touch targets.** Below 640 px and on a coarse pointer (Neutral's touch adaptation, which also sets body text to 16 px), every button, link outside running text, filter chip and toolbar search is 44 px (`--spacing-11`, §4.4), a single-line form field is 40 px, and a segmented control is one 44 px track with 36 px segments, so touch targets stay between 36 and 44 px and a filter row still lines up on one height (the search and chips are 44 px including their 1 px edge).
- Page inset is owned by `Page` (`LayoutHeader padding={6}`, `LayoutContent padding={6}`); `AppShell` keeps `contentPadding` at `0`. No selector reaches into Astryx internals (atomic classes, `[data-testid]`, `> div:first-child`). Astryx's stable theme targets (`.astryx-<part>` and the `data-*` attributes Astryx sets for theming) may be styled only in the shared stylesheets of `src/ui` (`ui/states/states.css`, `ui/forms/fields.css`, `ui/layout/page.css`, `ui/layout/record-page.css`, `ui/ui.css`, and the documented shell exceptions in `ui/shell.css`), never in a screen.
- The split is `SplitView` (`Layout` with `LayoutContent` for the list and an `end` `LayoutPanel` sized with `useResizable({ defaultSize: "58%" })` and `ResizeHandle isReversed hasDivider`, matching Astryx's `table-inbox` template), side by side from 1024 px while its own width holds both 320 px pane floors, and stacked otherwise. A pane narrower than 640 px shows registers as stacked rows, and the list pane's box is a size container (`oc-pane`): a `ListRow` in a list pane whose content is under 20rem wide puts its status under its title, as it does below 640 px of window, so a title beside an open reading pane keeps its whole line (a 1024 px window leaves the list about 270 px of content; a wider list keeps the status beside the title). With `compactLayout="replace"` the stacked detail replaces the whole list pane (pattern 14).
- **One scroller per view (16 Dec 2026).** A view has one thing that scrolls down the page. At a desktop width that is the page's own content (`Page`'s `LayoutContent`), under a header that stays put; where pages take their natural height (a phone) it is the shell's panel. The two never scroll together: the shell gives the page the panel's height under its slim top row (`.oc-inset-body` in `ui/shell.css`), so the panel has nothing left to scroll. A screen adds no scroll container of its own (`overflow: auto` on a page region is a nested scrollbar); the exceptions are the two panes of a split, an overlay's body and a table that owns its horizontal overflow.
- **A split keeps the detail in view.** Side by side, a `SplitView` that is the page (Evidence) scrolls its list and its reading pane separately, and the page does not scroll. An `embedded` split (the requirement tree) scrolls its list with the page, and its reading pane is sticky beside it, no taller than what the page shows, scrolling on its own when its content is longer. In both, pass `detailKey`: the reading pane returns to its top when the record changes, so a row picked far down a list is read where it was picked.
- **Scrollbars.** One style, set once in `ui/ui.css`: thin, no track, in the control-edge colour (`--color-border-emphasized`, 3:1 on the surface in both themes). Where a pointer can hover, a bar shows only while the pointer is over its scroller or the scroller is moving (`data-oc-scrolling`, set by `ui/scrollbars.ts`). No screen and no other stylesheet styles a scrollbar; the sidebar and the tab strips, which hide theirs, are the listed exceptions.

### 4.9 Page frames and rhythm

#### The one rhythm

Every page, in every page type, uses these steps and no others. A screen never passes any of them; the wrapper in the third column owns each one.

| Space | Value | Owner (`src/ui`) | Source |
| --- | --- | --- | --- |
| Page inset (the content line) | `6` (`--spacing-6`) on every edge, at every width | `Page` → `LayoutHeader padding={6}`, `LayoutContent padding={6}` | `shell-side-nav`, `work-item-detail`, `dashboard`, `library` |
| Page header → first region | The header's own `padding={6}` (`paddingBlockEnd={3}`), no rule at rest (opaque canvas surface and quiet 1 px bottom hairline only while scrolled), then `LayoutContent` compact top handoff (`--spacing-1` under a toolbar or tabs, `--spacing-4` otherwise) (R2, R3, R6) | `Page` | `library`, `work-item-detail`, `headers-and-footers` |
| Between top-level regions | `gap={6}` with space (`--spacing-2` block-start padding), no full-bleed rules between regions (R6) | `Page` body | `work-item-detail`, `dashboard`, `layout` |
| Region heading row → region content | `gap={3}` | `Region` | `work-item-detail`, `settings`, `detail-page` |
| Region title → its description | `gap={1}` | `Region` | `settings`, `layout-spacing` |
| Inside a heading row (title, meta, actions) | `gap={2}`, `justify="between"`, `wrap` | `Region`, `PageHeader` | `work-item-detail` |
| Buttons in one row | `gap={2}` | `Actions`, `PageHeader`, drawer and dialog footers | `DrawerForm`, `detail-page` |
| Filter row | Single desktop row (facet chips (`gap={1}`) between search and `Filters`, overflow into one `Filters` popover, quiet trailing sort and non-wrapping count); stacks below `40rem` | `FilterBar` | `table-page`, `incident-console` |
| Records in a collection | Rows with no line and no gap between them, in a list, a log and a table with column headers alike (the header keeps its one rule); the rounded fill stays inside what holds the list (content edge to content edge on the page with the text `--spacing-3` inside, `--spacing-3` past the text inside a card): `Table dividers="rows"` or `List hasDividers`. Log rows take `--spacing-3` block padding | `RegisterTable`, `Rows`, `DividerRows` | `layout/structure` |
| Inside one item (title line, supporting line, body) | `gap={1}` | `ItemLines`, `TightStack` | `layout-spacing`, `work-item-detail` |
| Facts on one line | `gap={2}`, `wrap` | `InlineFacts`, `InlineRow` | `layout/structure` |
| Count tiles | `Grid columns={{ minWidth: 240, max: 4 }} gap={4}`; two per row below 40rem (12 px padding, 20 px figure) | `TileGrid` | `layout/responsive` |
| Settings group: heading above its rows or fields | the shared section heading (`Region`), rows under it | `SettingsGroup` | `settings` |
| Peek: between blocks | The untitled facts block first, separated by space; each titled block after it starts with a hairline and `--spacing-5` | `InfoDrawer`, `PeekPanel` | `incident-console` |
| Peek: block heading → block content | `gap={2}` | `PeekBlock` | `incident-console` |
| Form fields (drawer, dialog, settings) | `FormLayout` owns them; no gap | `FormDrawer`, `FormDialog`, `SettingsGroup` | `layout-spacing` |
| Drawer and dialog content inset | 24 px (`--spacing-6`) from 640 px up, 16 px below; the title centred on the close button | `FormDrawer`, `InfoDrawer`, `PeekPanel`, `FormDialog`, `InfoDialog` | `DrawerForm`, `LayoutContent` |

Squint check: with every border removed, you can still name the groups. Gaps of 6 separate regions, 4 separate a heading from its content, and 1–2 bind the lines of an item.

#### Frames by page type

Every workspace page sits in one centred column (`Layout contentWidth={960}`; `1200` for a register, whose rows put their facts in columns on a wide screen, as for a record with a Properties panel and Home; `640` for short forms) right of the sidebar so page titles share one left edge across the entire app (R1, superseding earlier full-width registers/overviews and start-aligned PO-13a capped pages). Headers draw no full-bleed rule beneath them (R3), and top-level regions separate by generous space rather than full-bleed rules (R6).

| Page type | Start from (`astryx build`) | Frame | Width | Inside |
| --- | --- | --- | --- | --- |
| **Register**: Controls, Risks, Vendors, Policies, Tests, Members, Activity, Findings, Engagements list, Scope, Applicability, Frameworks list, Connectors, API tokens, Incidents, Processing activities, Data subject requests, Changes, Internal audits, Trust Center, Vulnerabilities | `table-filter` | `Layout height="fill" contentWidth={1200}`. `header`: `LayoutHeader padding={6}` (`paddingBlockEnd={3}`, no divider) holding title-only `PageHeader`, then `FilterBar`. `content`: `LayoutContent padding={6}` holding `RegisterTable`, then its `Pager` (`src/ui/states`) | Centred `1200` | `RegisterTable` fits the column: two-line rows (facts in the title's meta line, R2) below a 1040 px box, one-line rows with the facts in columns from there (§4.3). Empty state: `EmptyState` in place of the table |
| **Record page**: control, risk, policy, engagement, finding, statement, test, vendor, evidence request, custom rule, migration report, incident, processing activity, data subject request, change, internal audit, management review, nonconformity, vulnerability | `detail-page`; facts per `table-page` | `Layout height="fill" contentWidth={1200}` (`960` without facts). `header`: `LayoutHeader padding={6}` (`paddingBlockEnd={3}`, no divider) holding the back link and `Breadcrumbs` (ancestors only) on one line, title row (title, status, actions) and the pill `RecordTabs`. `content`: `LayoutContent padding={6}` holding the record description, then the Properties panel and the tab's regions as cards | Centred `1200` | The record's `Facts` are the Properties panel (record page template, §3); a record whose facts belong to one tab keeps them at the top of that tab |
| **Connection page**: GitHub, Google Workspace, Google Cloud, Slack, AWS, Azure, Entra, Okta, Rippling, Email domains | `table-page` | `Layout height="fill" contentWidth={1200}` (`960` without facts). `header` holds `Breadcrumbs` and `PageHeader` (mark, status, actions) | Centred `1200` | `Facts` as the Properties panel, then regions as cards with a tinted title bar (untinted below 640 px): Tests (`RegisterTable kind="log"`), Access, Schedule…, 16 px apart |
| **Settings dialog**: Workspace, Members, Program scope, Notifications, Evidence retention, API tokens | `settings-dialog` | `SettingsDialog`: header row (`Settings`, close), `SideNav` section list, and the pane holding the section's `Page type="settings"` with its title at the pane-title step (20 / 28 semibold) and no breadcrumb | 1120 x `min(800px, 100dvh - 2rem)`; full-screen sheet below 640 | `SettingRows` as one bordered group (1 px border, container radius, surface fill, hairlines between rows) under each `SettingsGroup` / `Region` heading; a setting row's button never shrinks; an empty pane is framed and centred; lists as `RegisterTable`; records open in the pane |
| **Settings or form page**: Import, Activity log, Setup check | `settings` | `Layout height="fill" contentWidth={960}` (`640` for a pure short form). `header`: `LayoutHeader padding={6}` (`paddingBlockEnd={3}`, no divider) holding `Breadcrumbs` and title-only `PageHeader`. `content`: `LayoutContent padding={6}` holding `SettingsGroup`s / `Region`s separated by space | Centred `960` (short form `640`) | `SettingsGroup`, destinations or history lists as `Rows` or `RegisterTable kind="log"` |
| **Overview**: My work, Connector coverage | `dashboard` | `Layout height="fill" contentWidth={960}`. `header`: title-only `PageHeader` in `LayoutHeader padding={6}` (`paddingBlockEnd={3}`, no divider). `content`: `LayoutContent padding={6}` holding bands separated by space | Centred `960` | Counts in `TileGrid`; work queue and recent activity as `Rows`, `DividerRows` or `RegisterTable`. `Tile` (`Card`) is used only for count tiles |
| **Dashboard**: Home | `dashboard` | Same frame as Overview with `contentWidth={1200}` (`.oc-page-layout-dashboard`) | Centred `1200` | Cards from `layout/HomeCards` (`HomeSummary`, `HomeCard`, `HomeGroup`, `HomeFocus`); pattern 4 |
| **Split**: Evidence inspector, framework requirement tree | `table-inbox` | `Page type="split"` wraps `SplitView` in `.oc-page-split-frame` (`max-inline-size: 960px`, centred): list on the left and resizable `LayoutPanel` reading pane on the right (`ResizeHandle isReversed hasDivider`, 58% default share clamped to preserve list width) | Centred `960` | Stacks with `Divider` below 1024 px |
| **Drawer form** | `DrawerForm` block | `FormDrawer`: `Drawer purpose="form"` → `Layout` with `DrawerHeader`, `LayoutContent` (default inset) holding `FormLayout`, and `LayoutFooter` holding `Actions` end-aligned | `default` (400) / `wide` / `page` (the whole window, policy editor only, §1.6) | Screens pass fields only. Side-by-side pairs use `FormRow` (`FormLayout direction="horizontal"`) |
| **Peek** | `incident-console` inspector | `InfoDrawer` and `PeekPanel` with `hasScrim={false}` | `wide` (default) / `default` (400) | Body: `PeekBlock`s, each titled block after the first starting with a hairline; facts via `Facts placement="peek"` (`columns="single" label={{ position: "start" }}`); Record sections as clickable `ListItem href` rows with no underline |
| **Dialog** | `DialogFormDialog` block | `FormDialog` / `ReasonDialog` (`Dialog purpose="form" width="var(--oc-dialog-width)"`), `InfoDialog` (same width), `ConfirmDialog` (`AlertDialog`, same width) | `520` | Built only by `FormDialog`, `ConfirmDialog`, `ReasonDialog` and `InfoDialog` in `src/ui/overlay/Dialogs.tsx` |

- The column stays 960 for registers, overviews, splits and connection pages without facts; only a page with a Properties panel or Home's dashboard widens (1200). Row checkboxes sit inside the row, so the register column can widen without a new selection placement.

**Header slot.** Every page type pins its header in `Layout`'s `header` slot so every screen shares one `Page` wrapper.
**The shell.** `AppShell` keeps `contentPadding` at `0` and renders the page's `Page` under one 48 px header row (the sidebar trigger, a hairline, and where the page sits: the workspace's name, then `Overview`, the section's name or `Workspace`; on a page that draws its own breadcrumbs, the workspace's name alone). The sidebar (`AppSidebar`) takes 256 px, a 48 px icon column collapsed, and moves into a sheet at 1024 px, where the header row is the top bar.

---

### 4.10 Links, badges and cards (decided 16 Dec 2026)

A review on 16 Dec found underlined text that looked dated, `Active` badges that repeated what the page already said, and cards whose parts sat in no fixed order. These three rules settle it for every screen.

**Links: nothing is underlined, at rest or on hover.**

| What the link is | How it is drawn |
| --- | --- |
| A row title | `Link` in primary ink (as before, R5); the row is the target and paints the hover fill, so the title takes none of its own |
| Words inside a sentence or a fact (`Link one from Policies`, a document name, a vendor's DPA) | `TextLink` (`src/ui/layout`): semibold, in the text colour, never underlined. On hover the words take the hover fill (`--color-overlay-hover`, 2 px past the words, `--radius-inner`), as Notion and Linear mark an inline link; keyboard focus draws the focus ring. Weight is the cue that is not colour (WCAG 1.4.1); an accent colour is not used because not every Appearance accent reaches 4.5:1 on text. Forced-colours mode underlines it, because the weight and the fill are lost there |
| A step on its own: `Review gaps`, `View all`, an empty state's way out, a row's next step, `Open check` under a date | `ActionLink`: ghost button with an arrow. Where it starts a line of a stack, `isFlush` lines its label up with the text above |
| The way back to where the person came from (`‹ My work`, `‹ Settings · Server health`) | `ArrivalBackLink`: a quiet link in secondary ink with a chevron, at the start of the wayfinding line, never underlined; primary ink on hover |
| Going somewhere from a whole card | The card is the link (`Tile href`, `ClickableCard`); nothing inside it is a second link |
| Opening an item's preview from a catalogue card (Frameworks, Add connector) | `CatalogueCard onOpen`: the name is a button whose hit area covers the card, so a press anywhere on the card opens the preview; the card takes the hover fill, focus rings the card, and the card's one action stays above that layer |

Every Astryx `Link` is drawn without an underline by one unlayered rule in `ui/ui.css` (it wins over Astryx's own hover underline and over `hasUnderline`), and every link takes the hover fill there; rows, cards and tabs that paint their own hover turn the link's fill off. Lint refuses `hasUnderline` in every file and `no-underline-check.mjs` refuses an underline in any stylesheet. The 16 Dec review had left five screen links (Home, Frameworks, the Overview fallback) for their page redesigns; they are `TextLink`s now. A link that would sit alone on a line, or at the end of a title row, is an `ActionLink`, not a `TextLink`.

**Badges: a status badge only when it tells the reader something.**

- A badge never repeats the section, tab, filter or heading it sits under. Cards under `Active` carry no `Active` badge; a list filtered to `Open` carries no `Open` badge per row. Show the badge only for the states that differ from the group's (an `Active` list shows `Paused` on the one paused item).
- A badge never repeats the normal state of a thing that has only one useful state on that screen (every activated framework is active). The exception stays: connection health (`Connected`) is always shown, because people look for it.
- One position per surface. Card or tile: at the end of the title line, before the `⋯` menu, never between the title and an action. Register row: its own column, or on narrow screens under the title. Record page: in the header after the title. Peek: after the title in the panel header. Never in a meta line, never beside a count.
- At most one status badge per card or row. A second fact is plain text (§2.4).

**Cards: one anatomy.**

Every card (a `Tile`, `StatTile`, `CatalogueCard` or a record card) is built top to bottom from these parts, each optional but never reordered:

1. **Header row:** mark (logo or icon, fixed size), title (one line, medium weight) with one muted meta line under it (an edition, a category), then at the end the badge (only under the rules above) and the `⋯` menu.
2. **Primary metric:** one number or one bar with at most two facts on one muted line (`ProgressFigure`). Never a table of labels and numbers; a third figure moves to the record page.
3. **Actions:** at most one, at the bottom right as an `ActionLink`, or the whole card is the link. Secondary actions go in `⋯`.

No underlined link, no two badges and no free-floating text inside a card. Cards in one grid share their height and padding (`padding={4}`).

One share and its parts are one `BreakdownTile` (the share large with its count, one bar the width of the tile, each part a small meter under a hairline), never several bar-only tiles; counts of one whole inside a card are a `StackedBar` with its `StatLegend`, never a table of labels and numbers; on a phone an odd last stat tile takes the whole row, and a page header's primary that wraps under the title takes the whole line with the header's gap above it (product owner, 17 Dec 2026).

Inside a record card's body (screen-level audit, 17 Dec 2026): a heading that names a part of the card takes the label step, semibold, so it never reads larger than the card's own title; a list of plain items has no hairline between its rows, like every other list (4.3); and an open point is a `ListRow`, its state chip at the end of the title line and its reason on the meta line, never a chip in front of the title.

### Command menu

`Mod+K` (⌘K on Apple platforms, Ctrl K elsewhere) or the Search control opens the command menu, one Astryx `CommandPalette` that `WorkspaceShellFrame` owns. It lists, under `Go to`, exactly the pages the member's rail offers: every section's pages, open or closed, the inbox, `Settings`, or the public shell's links; the current one noted `Current page`; under `Theme`, the three modes of the Appearance menu; and under `Layout`, `Collapse sidebar` / `Expand sidebar` on desktop. From two typed characters, after a 200 ms pause, it also finds records: up to four each of controls, risks, policies and vendors, under their register's name after the matching pages, through each register's own list search (`command-search/recordSearch.ts`). A register the member's role cannot open is not searched. A record opens as a click on its register row does (its peek, or the policy's page). It holds no page actions, so it adds a faster way to places the rail, the registers and the account menu already reach and no new place (Check 16 holds). A page opens as a click on its row in the sidebar does (`followRailHref`), through the shell's one document click listener, with the rail's rules (its canonical address and no arrival back link); so do the rows of the collapsed sidebar's section menus, which sit in the same rail scope. Typing narrows the list; `Enter` with no highlighted row takes the first one. The shortcut does nothing while the menu itself or another modal (a form drawer or a dialog) is open; `Escape` closes the menu. Opening the menu from the navigation sheet closes the sheet first, so a chosen page is never left under it.

Search is a field with its shortcut in the sidebar's header, under the workspace block. In the collapsed sidebar it is an icon in the same place. The navigation sheet shows the same field. On a touch screen the shortcut and the palette's key hints are not shown.

## Navigation map

The sidebar has a fixed order. An operator with full access reaches 20 pages: Home and My work, three sections (Evidence, Program, Audits) and Settings at the foot above the account. Privacy adds one more page in Program. The section that holds the current page is open and the others are closed until the member opens them, so at 1440 × 900 the list fits without scrolling; on a shorter window the list scrolls.

### Outer rail (canonical order)

| Group | Header | Item | Label | Canonical URL | Active while viewing |
| --- | --- | --- | --- | --- | --- |
| Primary (`Workspace`) | hidden | `my-work` | `My work` | `/my-work` | `my-work` |
| Primary (`Workspace`) | hidden | `overview` | `Home` (operator) / `Overview` (public demo) | `/` | `overview` |
| `Evidence` | visible | `evidence` | `Evidence` | `/evidence` | `evidence` |
| `Evidence` | visible | `tests` | `Tests` | `/tests` | `tests` |
| `Evidence` | visible | `connectors` | `Connectors` | `/connectors` (or `/connectors/coverage` / `/connectors/prowler-scans` when restricted from earlier connector views) | `connectors`, `connector-coverage`, `prowler-scans`, and all connector pages |
| `Evidence` | visible | `vulnerabilities` | `Vulnerabilities` | `/vulnerabilities` | `vulnerabilities` |
| `Program` | visible | `controls` | `Controls` | `/controls` | `controls` |
| `Program` | visible | `frameworks` | `Frameworks` | `/frameworks` | `frameworks`, `iso27001-isms`, `applicability-statements` |
| `Program` | visible | `policies` | `Policies` | `/policies` | `policies` |
| `Program` | visible | `assigned-policies` *(participant only)* | `Assigned policies` | `/assigned-policies` | `assigned-policies` |
| `Program` | visible | `people` | `People` | `/people` | `people` (its `People`, `Devices`, `Organisation chart`, `Trainings` and `Leavers` tabs) |
| `Program` | visible | `risk-register` | `Risks` | `/risk-register` | `risk-register` |
| `Program` | visible | `governance` | `Governance` | `/governance` | `governance` |
| `Program` | visible | `vendors` | `Vendors` | `/vendors` | `vendors` |
| `Program` | visible | `incidents` | `Incidents` | `/incidents` | `incidents` |
| `Program` | visible | `changes` | `Changes` | `/changes` | `changes` |
| `Program` | visible | `access-reviews` | `Access reviews` | `/access-reviews` | Access review lists and records |
| `Program` | visible | `internal-audits` | `Corrective actions` | `/corrective-actions` | Corrective action lists and records |
| `Program` | visible | `privacy` *(conditional)* | `Privacy` | `/privacy` | `privacy`, `data-subject-requests`, `processing-activities` |
| `Audits` | visible | `audits` | `Audits` | `/audits` | `audits`, `engagements`, internal audits and management reviews, `questionnaires`, `findings` |
| `Audits` | visible | `trust-center` | `Trust Center` | `/trust-center` | `trust-center` |
| Foot *(pinned above account row)* | hidden | `settings` | `Settings` | `/settings` | `settings` and all 9 Settings sections (the dialog's seven and its two pages) |

- **Privacy in Program** is the last link in that group for members who can open Data subject requests or Processing activities. It stays visible and selected on Privacy pages. Elsewhere, operators who can read framework packs see it when a privacy framework (`eu-gdpr`, `uk-gdpr` or `tr-kvkk`) is active or the workspace has privacy records. Other members with Privacy access see it without a framework lookup. The public demo omits it.
- **`Connectors` visibility:** Shown when the member can open `connectors`, `connector-coverage`, or `prowler-scans` (linking to `/connectors`, `/connectors/coverage`, or `/connectors/prowler-scans` respectively, so `control_owner` sees `Connectors` → `/connectors/prowler-scans` and sees it selected on `/connectors/prowler-scans`; hidden for `contributor`, `reviewer`, `tester`, and `participant`).
- **`People` (added 17 Dec 2026, product owner's call)** has its own item in Program, after Policies, for operators outside the demo workspace who can open it. Policies has no `People` tab (removed 17 Dec 2026, product owner's call): the sidebar item is the one way in.
- **`Inbox` (added 15 Dec 2026, product owner's call) is not a section:** it is a row of its own in the sidebar's `Overview` group, under Home and My work (`/inbox`). Every signed-in member outside the demo workspace has it. While anything is unread its count is a plain tabular number at the end of the row, with no pill and no fill (`999+` past 999); in the collapsed sidebar a 6 px dot sits on the icon instead. The count is part of its name (`Inbox, 3 unread`). The count is read every minute and when the window regains focus. The command menu lists it under Go to.
- **Foot-pinned `Settings`:** A row at the sidebar's foot directly above the account (never scrolling away), shown only when the member can open at least one of the 9 Settings sections (hidden only in the demo workspace: every member, reviewers, testers and participants included, reaches `Notifications` (their own choices) and `AI assistants`, the two sections of an external member's Settings).
- **Non-operator rails (same groups and order):**
  - **Reviewer (non-demo):** `My work` · **Evidence:** `Evidence`, `Tests`, `Vulnerabilities` · **Program:** `Vendors`, `Incidents`, `Changes`, `Corrective actions`, `Privacy` (`/privacy` → DSR tab only) · **Audits:** `Audits` (`/audits` → `Audit engagements`, `Internal audits` and `Management reviews`) · **Foot:** `Settings` (`Notifications`, `AI assistants`).
  - **Tester (non-demo):** `My work` · **Audits:** `Audits` (`/audits` → redirects to `/audits/findings`) · **Foot:** `Settings` (`Notifications`, `AI assistants`).
  - **Participant (non-demo):** `My work` · **Program:** `Assigned policies`, `Changes` · **Foot:** `Settings` (`Notifications`, `AI assistants`).
  - **Public / unauthenticated shell:** `Overview`, `Evidence` (no `Settings`).

### Settings sections (`/settings`)

Opening `/settings` redirects (`replace: true`) to the first section the signed-in member is allowed to open. Settings is a dialog over the page the person was on (IAN-897): the Astryx settings-dialog template's size (1120 wide, `min(800px, 100dvh - 2rem)` high), a header row with `Settings` and the close button, the section list on the left (an Astryx `SideNav` at its default width, with search, three groups split by short dividers, and the pages that leave the dialog pinned at its foot with an arrow), and the section's own `Page type="settings"` in the pane, its title at the pane-title step (20 / 28 semibold) and no breadcrumb. Each group of setting rows is one bordered group (`SettingRows`), and an empty pane is framed and centred. Every section keeps its address; closing returns to the page behind, or to the member's start page when the address was loaded directly, which is drawn live behind the dialog. A record a section opens shows inside the pane with a `‹ <Section>` back row. Drawers and confirms open over Settings with the Settings dim as their only backdrop. Below 640 px Settings is a full-screen sheet: the list first, then the section with a `‹ Settings` back row; a link that names a section opens that section.

| # | Section | Label | Canonical URL | Opens |
| --- | --- | --- | --- | --- |
| 1 | `workspace` | `Workspace` | `/settings/workspace` | dialog |
| 2 | `members` | `Members` | `/settings/members` | dialog |
| 3 | `program-scope` | `Program scope` | `/settings/program-scope` | dialog |
| 4 | `responsibilities` | `Responsibilities` | `/settings/responsibilities` | dialog |
| 5 | `notifications` | `Notifications` | `/settings/notifications` | dialog |
| 6 | `evidence-retention` | `Evidence retention` | `/settings/evidence-retention` | dialog |
| 7 | `api-tokens` | `API tokens` | `/settings/api-tokens` | dialog |
| 8 | `ai-assistants` | `AI assistants` | `/settings/ai-assistants` | dialog |
| 9 | `import` | `Import` | `/settings/import` | page, from the list foot (`Settings / Import`) |
| 10 | `activity` | `Activity log` | `/settings/activity` | page, from the list foot (`Settings / Activity log`) |

Groups: 1–2, 3–5 and 6–8, split by short dividers; 9–10 at the foot. `Responsibilities` names who is accountable for each part of the program (operators only); changing a holder offers to move their open items through the member handover. `AI assistants` opens to every member, internal or external (each connects their own assistant, which reads with that member's own access; an administrator turns the MCP server on), and `Notifications` opens to every member too, for their own choices of which events reach them (the channels, defaults for members and delivery log below them are the administrator's), so a pure contributor's, a reviewer's, a tester's and a participant's rail shows `Settings` with those two sections. A page's `Settings` breadcrumb opens the dialog over it.

### Areas with section tabs

No page shows a section list beside it, and the rail keeps its width on every page. An area with more than one section shows its sections as tabs under the page title at every width, in one row that scrolls sideways when it does not fit; a member with one section sees its title and no tabs. Every tab row is one style (`TabList`, `AreaNav`, header `ViewTabs`): 28 px pills (`--size-element-sm`, at least `--spacing-12` wide, `--spacing-3` padding) in secondary ink at regular weight on a hairline; the current tab is the current marker, the accent's soft fill (`--oc-current-bg`) with its strong ink (`--oc-current-ink`) at medium weight (Indigo direction, chosen by the product owner 16 Dec 2026, drawn by `record-page.css`), with its count at 85% opacity (AA on the current fill). The row starts at the content edge and fades out at an overflowing end. On touch and below 640 px a tab is 32 px with a 44 px hit area. A secondary row (`ViewTabs level="secondary"`, or one inside the page's regions) is a segmented control: a muted track with the current segment on the surface, raised by a shadow. A `TabList` inside a drawer or the content is the same quieter pill, at least 32 px. Tabs are never underline-only, and no screen draws a `role="tablist"` of its own.

1. **Audits** (`/audits/*`) — the `Audits sections` tabs are `Audit engagements`, `Internal audits`, `Management reviews`, `Questionnaires` and `External findings`, subject to access. Members with no remaining section see no Audits link. For those members, `/audits` opens Corrective actions or, if only that register is available, Access reviews. Old links to either register redirect to its Program page with filters and record selections intact. Each list's search and filters sit at the end of the tabs row, or on the line under the tabs when the two cannot share the row.
2. **Audit engagement** (`/audits/engagements?engagement=<id>`) — record tabs `Overview`, `Audit team`, `Selected evidence`, `Policies & scope`, `Reviewer feedback`, and `Details`.
3. **Connectors** (`/connectors`, `/connectors/coverage`, `/connectors/assets`) — `All connectors`, `Connector coverage` and `Assets`, each for the roles that may open it. A connected connector is reached from `All connectors` with Status set to Connected; a connector's page, Prowler's page and a Prowler scan record show none of these tabs. Prowler is a row of `All connectors`, listed with the connected ones and marked `File import` in place of a connection health (`Last scan <date>`, or `No scans imported` before a first import); a member who may open Prowler's page and not `All connectors` keeps a `Prowler` tab in this row instead: its page (`/connectors/prowler-scans`) lists the imported scans and holds `Import scan`, with its own tabs `Imported scans` and `Import settings`.
4. **ISO/IEC 27001 framework workspace** (`/frameworks?pack=shipped%2Fiso-iec-27001%2F2022`) — shown **only while the ISO/IEC 27001 pack is active**, as the framework pages' tabs: `Overview`, `SoA`, `Risks`, `Clauses 4–10`, `Traceability`, `Gaps`, and `Requirements`.

Settings lists its sections in the Settings dialog.

### Wayfinding rules

- **Where am I:** The current page's row stays selected (`aria-current="page"`) in the sidebar, whose section opens for it; a section the member closed over the current page carries the fill itself, as its icon does in the collapsed sidebar; the header row names the section; the current tab stays selected; pages below a top-level page with a navigable ancestor (records, connector pages, and the Settings pages Import and Activity log) render area-down breadcrumbs of their ancestors only, so the trail ends at the parent and never repeats the `h1` under it with a crumb that links nowhere; a crumb that links back always stays, even when it reads like the `h1` (a framework's name leading back to its requirements above a requirement with nothing above it) (`Program / Controls` above the control's title, `Audits / Audit engagements` above an engagement's, `Evidence / Connectors` above `GitHub`, `Settings` above `Activity log`; no crumb is marked `aria-current`, the `h1` names the page); sections in the Settings dialog have none, while top-level pages and top-level section pages (audits sections included) show no breadcrumb (R3).
- **Why am I here:** Following a cross-area link records the origin on `window.history.state.ocArrivalOrigin` and renders an `ArrivalBackLink` at the start of the wayfinding line, before the breadcrumbs, naming where the reader came from (for example `Home · Needs attention` or `Controls`), returning to the exact origin URL, filters, page, and scroll position. Deliberate outer rail clicks and returning to the origin area clear it.
- **Stay in place:** Work-list items on Home (`Needs attention`), `My work`, and registers open in a record peek (`PeekPanel`) over the list; the reader leaves the list only via `Open` / `Open full record` in the peek.

### DESIGN-GATE Check 16 — No new rail item

Every new screen opens from an existing item: a tab or section of an existing page, a Settings section, or a framework's own page. Adding a rail item or rail group requires product owner approval and an update to this navigation map. `workflowNavGroups` and `pinnedFooterItem` in `src/workspace-nav.ts` hold this map.

---

## 5. The shared layer in `apps/web/src/ui`

### 5.1 Wrappers

Existing and kept as they are: `format.ts`, `DateText`, `DateField`, `Identifier`, `Person`, `icons.tsx`, `truncate.ts`.

| Wrapper | Composes | Props | Replaces |
| --- | --- | --- | --- |
| `status/StatusMark` (internal) | `Icon`, `StatusDot`, `Text`, `Badge` | `form: "on" \| "plain" \| "done" \| "progress" \| "attention" \| "failure" \| "badge"`, `label`, `detail?` | Every hand-made icon-plus-text status |
| `status/CheckResultBadge` (exists) | `StatusMark` | `result` | Local `CheckResult` (20 sites), all tint CSS |
| `status/ConnectorHealthText` (exists) | `StatusMark` | `health`, `reason?` | Two local dot copies |
| `status/CoverageText` (new) | `StatusMark` | `coverage`, `count?` | Three coverage drawings |
| `status/SetupStageText` (new) | `StatusMark` | `state` | The setup checklist's own stage marks |
| `status/DispositionText` (new) | `StatusMark`, `Text` | `disposition`, `reviewer` | `ReviewBadges`, engagement disposition badges |
| `status/LifecycleText` (exists, widened) | `StatusMark` | `kind` (record type), `state` | `PolicyStatus`, `ScopeStatus`, `EngagementStates`, `pack-display`, finding and remediation badges; `ExceptionStateText` and `RemediationStatusText` become thin maps onto it |
| `status/DueText` (exists) | `StatusMark`, `DateText` | `state`, `date` | "Open · Overdue", raw ISO due dates |
| `layout/Page` | `Layout`, `LayoutHeader`, `LayoutContent`, `PageHeader`, `Divider` | `type: "register" \| "record" \| "connection" \| "settings" \| "form" \| "overview" \| "split"`, `title`, `summary?` (a record's own text, record pages only), `breadcrumbs?`, `status?`, `actions?`, `toolbar?`, `tabs?`, `tabPanel?` (the current tab's panel when `tabs` is a `TabList role="tablist"`; ids from `useTabPanelIds`), `facts?`, `notice?`, `overlays?`, `children` | `PageWithHeader`, per-screen shell padding and width CSS |
| `PageHeader` | `Breadcrumbs`, `Heading`, `Text`, `Actions`, `MoreMenu`, `marks/Mark` | `title`, `mark?`, `breadcrumbs?`, `status?`, `primaryAction?`, `secondaryActions?`, `actions?`, `headingId?`, `headingRef?` | `WorkspacePageHeader`, in-body record headers, `.oc-page-header*` CSS |
| `Region` | `HStack`, `VStack`, `Text`, `Actions`, `marks/Mark` | `title`, `mark?`, `headingId?`, `level?: 2 \| 3`, `meta?`, `description?`, `actions?`, `menu?`, `isFocusTarget?`, `children` | Each module's region header row, `ActionRegion` |
| `layout/Facts` | `MetadataList` | `placement?: "page" \| "peek" \| "stack"`, `items?`, `children?` | `Panel layout="columns"`, `ConnectionFacts`, per-screen `MetadataList` |
| `layout/RegisterTable` | `Table`, `SizeProvider`, `Pager` | `kind?: "records" \| "log"`, `data`, `columns`, `narrowColumns?`, `idKey`, `plugins?`, `pagination?`, `emptyState?`, `recentlySavedRowId?`, `onRecentlySavedEnd?` | Per-screen `Table`, density props, narrow hooks, bespoke current-row plugins/CSS (`.oc-register-table` highlights `aria-current="true"` and `data-oc-recently-saved="true"` rows) |
| `layout/Rows`, `DividerRows`, `DividerRow` | `List`, `SizeProvider`, `VStack` | `kind?: "records" \| "log" \| "settings"`, `as?: "ul" \| "ol"`, `listStyle?`, `aria-label?`, `aria-labelledby?` | `Panel layout="rows"`, raw `<ul>`/`<li>` lists |
| `layout/ItemLines`, `InlineFacts`, `InlineRow`, `TokenList` | `VStack`, `HStack`, `Text` | `lead`, `supporting?`, `body?` / `items`, `tone?`, `separator?` / `as?`, `wrap?`, `fill?` | `Fact`, manual metadata lines |
| `layout/Actions`, `FilterBar`, `SettingsGroup` | `HStack`, `Grid`, `FormLayout` | `align?`, `stretchBelow?` / `search?`, `filters?`, `actions?`, `selection?` / `title`, `description?`, `children` | Per-screen action rows, filter bars, settings layouts |
| `layout/TileGrid`, `Tile`, `StatTile`, `SecretCard` | `Grid`, `Card`, `ClickableCard`, `ProgressBar`, `VStack`, `InlineFacts` | `maxColumns?`, `aria-label?`, `children` / `href?` + `linkLabel?` / `label` (plain text), `value` (the figure, through `formatCount`/`formatFigure`) + `unit?` (what it counts), `progress?` (a bar of a real max), `facts?` (at most two, problems with a non-zero count only); the tile styles its own label and figure, and a linked tile is wholly the link with a chevron | Hand-built stat grids, styled `<Text>` passed as label or value, a percentage without its count, `0 …` facts, a link inside a tile, secret boxes |
| `layout/HomeCards` (`HomeFocus`, `HomeSummary`, `HomeSummaryTile`, `HomeCard`, `HomeGroup`, `HomeStack`, `HomePanel`, `UrgencyText`, `StackedBar`, `StatLines`, `PhaseTrack`, `MeterList`) | `Text`, `Link`, `Icon`, `VisuallyHidden` | `HomeFocus`: `summary?`, `main?`, `coverage?`, `coverageLabel`, `setup?`, `activity?`; `HomeSummaryTile`: `label`, `value?`, `unit?`, `tone?`, `details?`, `chart?`, `href?`; `HomeCard`: `title`, `meta?`, `actions?`, `footer?`; `HomeGroup`: `label`, `count?`, `tone?`, `footer?` | Home (pattern 4): the summary band, then the work card beside a rail of program cards, hairline frames with no tinted title bar (`home-cards.css`) |
| `layout/SplitView` | `Layout`, `LayoutContent`, `LayoutPanel`, `ResizeHandle`, `useResizable`, `Divider` | `list`, `detail?`, `detailLabel`, `resizeLabel?`, `notice?` | All custom split CSS |
| `layout/TextHelpers` (`MachineText`, `RequirementCode`, `CommaList`, `ContentStack`, `TightStack`, `FormRow`, `IndentedRow`, `SelectionToolbarFrame`, `TableRowButton`, `AccentSwatch`, `NavigationRoot`) | `Text`, `VStack`, `HStack`, `FormLayout`, `Button` | Semantic layout/text props only (no spacing/width props) | Raw `<div>`/`<span>`, `VStack`/`HStack` in screens |
| `RowWithAction` | `HStack`, `VStack`, `Actions`, `useIsNarrow` | `summary`, `action?` | `.oc-row-with-action*` CSS |
| `overlay/PeekPanel` | `Drawer hasScrim={false}`, `Layout`, `DrawerHeader`, `IconButton`, `Actions` | `title`, `mark?`, `subtitle?`, `size?: "default" \| "wide"`, `isOpen`, `onClose`, `isBusy?`, `wholeTimes?`, `onPrevious?`, `onNext?`, `hasNavigation?`, `headerEndContent?`, `footer?`, `focusKey?`, `children` | Every register's record peek drawer, custom J/K listeners, and per-screen focus/history shims |
| `overlay/InfoDrawer`, `overlay/PeekBlock` | `Drawer hasScrim={false}`, `Layout`, `DrawerHeader`, `Text`, `VStack` | `title`, `mark?`, `subtitle?`, `size?: "default" \| "wide"`, `isOpen`, `onClose`, `isBusy?`, `wholeTimes?`, `footer?`, `children` | Standalone non-register read-only info panels and shared peek content blocks |
| `overlay/FormDrawer` | `Drawer purpose="form"`, `Layout`, `DrawerHeader`, `FormLayout`, `Banner`, `LayoutFooter`, `Actions`, `Stepper`, `AlertDialog` | `title`, `subtitle?`, `size?: "default" \| "wide" \| "page"`, `isOpen`, `onClose`, `onSubmit`, `submitLabel`, `isSubmitting`, `isDirty`, `error?`, `disabledReason?`, `steps?` | Inline forms, form shells |
| `overlay/Dialogs` (`FormDialog`, `ConfirmDialog`, `ReasonDialog`, `InfoDialog`) | `Dialog width="var(--oc-dialog-width)"` (520), `AlertDialog`, `Layout`, `FormLayout`, `Actions` | `title`, `subtitle?`, `isOpen?`, `onClose`, `onSubmit?` / `onConfirm`, `children` | Direct `Dialog` and `AlertDialog` imports in screens |
| `overlay/OverlayPresence`, `overlay/useDialogExitTransition`, `overlay/useRestoreOverlayFocus` | Context + `<dialog>` lifecycle & top-layer helpers (`watchDialogClose`, `focusAfterClosingModals`, `raiseToastViewport`, `getOverlayPortalContainer`) | `value`, `children` (node or `(active) => ReactNode`) | Conditional overlay unmounting, blank exit flashes, region DOM pollution, and premature focus return |
| `motion/useRecentlySavedRow` | `useState`, `matchMedia` | returns `{ recentlySavedRowId, markSaved, clearSaved }` | Ad-hoc row flash timers |
| `layout/TimelineEntry` | `Text`, `InlineFacts`, `Facts`, `Collapsible`, the status kit | `title`, `headingLevel?` (the title as a heading, for a history whose entries are sections: vendors), `status?` (its status mark), `actions?` (one quiet action at the end of the title row), `meta` (one supporting line: who, then when, then at most one more fact), `changes?` (only the changed fields: label beside value, `old → new` on one line, or `Was` and `Now` lines for long text), `noChanges?`, `children?` (the body: a reason, a note), `full?` + `fullLabel?` (the rest behind a closed `Show full revision`), `items?` later (nested rows, `layout/NestedWorkItemRow`) | Each history's own entry markup. Control, risk, vendor, processing activity, internal audit, management review and corrective action revisions use it, and so do the independent review's disposition history, follow-ups, operator responses and snapshot observations, and a finding's report history. In a `DividerRows` the entries hang on one rail with a node per entry, and no rules between them. Activity is a `Table` (pattern 17) |
| `layout/NestedWorkItemRow` | `InlineRow`, `TightStack`, `Person`, `DueText`, `MoreMenu`, the status kit | `name?` (the item's name, a link that opens its peek where it has one), `state` (dot plus text), `person` (`Person` with its relationship label, or the visible step `Assign owner`), `due?`, `menu?` (the row `MoreMenu`), `children?` (a short note), `factsRef?` (focus target after the menu's dialogs). The indent is `--spacing-4`, set once in the wrapper; no screen sets its own. Below 40rem the facts stack (state, then the person, then the due text) and the `MoreMenu` stays at the end of the first line | Each screen's own indented row. Incident follow-up items and the remediation item under a vendor finding or a control review use it |
| `pickers/PersonPicker` | `Typeahead` (`searchSource`, `hasEntriesOnFocus`), `Person` | `label`, `value`, `onChange`, `eligible?`, `status?` | `AssignmentMemberSelector` (13 sites) |
| `people/OwnerField` | `ComplexSelector` (ghost), `PersonPicker`, `Person`, `useActionToast` | `access`, `owner`, `operator?`, `canChange`, `onSave`, `onReload`, `role?`, `size?`, `onAuthFailure?`; one save per record type, each next to its record's own code (`ownerSave.ts` in `data-subject-requests`, `policies`, `processing-activities`, `vulnerabilities`), so a screen loads only its own | Owner text and the per-screen "Change owner" dialogs on the screens that use it |
| `pickers/PeoplePicker` | `Tokenizer`, `Person` | as above, many | One-at-a-time acknowledgement assignment |
| `pickers/RecordSelect` | `Typeahead` | `kind`, `value`, `onChange` | `Selector` over unbounded lists |
| `pickers/RecordPicker` | `FormDrawer size="wide"`, `FilterBar`, `Table` selection, `Token` tray, infinite scroll | `kind`, `limit`, `selected`, `onSubmit`, `submitLabel` | 13 picker variants, per-row Select buttons |
| `DateTimeField`, `DateRangeField` | `DateTimeInput`, `DateRangeInput` with the shared format | field props | Native date inputs, the `datetime-local` shim |
| `states/PageSkeleton` | `Skeleton` | `kind: "register" \| "record" \| "connection" \| "overview" \| "dashboard" \| "split" \| "settings" \| "form"`, `label`, `rows?`, `toolbar?`, `filters?`, `hasSummary?`, `breadcrumbs?`; also `RegionSkeleton`, `DividerRowsSkeleton`, `PeekSkeleton`, `InlineTextSkeleton`, `CellPendingSkeleton`, `PendingBox` | Bespoke skeletons, spinner panes, Astryx `Skeleton` in screens |
| `marks/Mark` | `HStack`, `Icon`, `Text` | `kind`, `id`, `size?: "md" \| "lg"`, `inline?`, `lazy?` (the browser loads the file when the row scrolls near; only long pickers pass it), `children` (the name) | Logos drawn per screen; see "Marks" |
| `NotSetUp` | `ConnectorHealthText`, `Heading`, `Text`, `Link`, `Icon` | `capability`, `consequence`, `access`, `headingLevel?: 2 \| 3`, `labelledBy?` (the page heading, when the name is not drawn) | The "Not configured" banner, "configure … in your deployment" and "connect a model provider" texts, an upload form that fails after it is filled |
| `states/PageFailure` (named in UX-FOUNDATION) | `Banner`, `DateText`, `Button` | `kind: "denied" \| "refresh" \| "load"`, `loadedAt?`, `onRetry?`, `grantedBy?` | 28 "unavailable" empty states, mixed banners |
| `feedback.ts` → `useActionToast` | `useToast` | `done(message, {undo?, href?})`, `failed(message, {retry?, reload?})` | Inline success text, success banners |
| `url.ts` | router | `usePeek()`, `peekHref(kind, id)`, `useListState()` | Per-module URL code, `replaceState` selection |
| `CommandMenu`, `CommandMenuTrigger` (`ui/CommandMenu.tsx`) | `CommandPalette`, `createStaticSource`, `Kbd`, `Button` | `commands` (`ShellCommand[]`: `id`, `label`, `group`, `icon?`, `keywords?`, `hint?`, `run`), `isOpen`, `onOpenChange`, `searchRecords?` / `compact`, `onOpen` | See "Command menu" below |
| `states/FullPageState` | `Heading`, `Text`, `Button`, `ActionLink` | `kind` (`not-found`, `load-failed`, `no-access`), `title?`, `description?`, `onRetry?`, `reference?`, `home?`, `isAlert?`, `isRecord?` (the search tile instead of the `404`, for `RecordNotFound`) | Hand-built 404 and whole-page error views (4.5) |
| `layout/ProgressRing`, `RingStatCard` | SVG, `Card`, `ClickableCard` | `ProgressRing` takes `value`, `max`, `centre`, `caption?` and `label`. `RingStatCard` wraps a `ring` with a label, optional context and optional whole-card link. | Kept for existing screens only; a single ratio on a new screen is a `StatTile` with `progress` (a meter, not a ring). Lint refuses `RingStatCard` in a screen. |
| `AppearanceDialog` (`ui/AppearancePicker.tsx`) | `InfoDialog`, `PeekBlock` | `modes`, `mode`, `accents`, `accent`, change handlers | Mode and accent as picture cards, opened from the account menu's Appearance `Show previews…`; the quick radios and accent dots stay |
| `AccountMenu` | `Person`, `DropdownMenu` | `person`, `role`, `workspace` | Dock rows, monogram CSS |
| `breakpoints.ts`, `shell.css`, `ui.css`, `motion.css` | `useMediaQuery`, tokens | breakpoints (`640` / `1024`), shell rail & top bar, touch target, structural primitives, shared motion & reduced-motion rules | All module CSS, per-screen media queries, ad-hoc animations |

Lint enforces the layout, stylesheet, drawer, feedback and inline-`style` guardrails described in section 0.

### 5.2 Migration order

Smallest risk and largest visible gain first. Steps 1 to 6 change no behaviour and need no API or router work.

| # | Step | Gain | Size | Depends on |
| --- | --- | --- | --- | --- |
| 1 | Status kit: `StatusMark`, widen the families, theme the two badges, swap all 25 `Badge` sites and the 7 icon-plus-text families | Every list and record; removes the colours and the dark-mode glare | S | — |
| 2 | Feedback: mount `ToastViewport`, `useActionToast`, replace success text, success banners and bare alert paragraphs | Every action | S | — |
| 3 | Dates and identifiers: `CheckTimestamp` (92 sites) reads through `DateText`'s format; `DigestCell` / `DigestValue` → `Identifier` | Microseconds and hex walls disappear | S–M | — |
| 4 | `PageHeader` everywhere, primary action per 4.6, no descriptions (4.7) | Every view | S | — |
| 5 | Frames and headings: `Region`, heading levels, delete the 37 frame rules, module by module | The boxes-in-boxes look | S–M | — |
| 6 | States: `PageSkeleton`, `PageFailure`, empty-state rules | Loading and denied screens | S | — |
| 7 | `FormDrawer`: move the 28 inline forms, starting with Controls, Risks, Applicability, then Findings and Engagements; add `ConfirmDialog` and fix the destructive placements | Forms stop moving the page | M | 2 |
| 8 | `PeekPanel`, `RecordPeek`, `url.ts`: first where a split exists today (Scope, Findings, Documents), then Controls (removes the inline detail), Risks (table + peek), Members, Activity, My work | The headline change: one way to open a record | M | 1, 3, 5 |
| 9 | `RegisterTable`, `FilterBar`, `Pagination` on every register | Consistent rows, no "Load more" | M | 1, 3, 8 |
| 10 | Record pages, `RecordTabs`, breadcrumbs, `SplitView` for the three splits | Heavy records | L | Router (UX-FOUNDATION PR 0), 4, 5, 9 |
| 11 | People: `Person` everywhere, `PersonPicker`, `PeoplePicker` | Names instead of IDs | M–L | API returns names (UX-FOUNDATION §5.1) |
| 12 | `RecordPicker`, `RecordSelect` | One picker | L | Record search endpoints, 7, 9 |
| 13 | Shell: `AccountMenu`, `oc:*` icons with `selectedIcon`, `contentPadding`, remove internal selectors | Rail and account | M | UX-FOUNDATION PR 3 |
| 14 | Delete emptied module CSS files; turn the guard rails on as errors | Keeps it that way | S | all |

Step 8 does not wait for the router: the `peek` param works beside today's `view=`.

To verify while building (engineering checks, not product decisions):
- That the `astryx-badge` theme target accepts the muted token pair for `warning` and `error` in both modes, with measured contrast.
- That a non-modal `Drawer` over a `Table` leaves the row under the pointer clickable at 1024 px with the default width.
- `experimental.isFullWidthOnMobile` on each Astryx upgrade.

---

## Motion

Open Compliance uses one motion language and one corner-radius scale, driven directly from Astryx's documented theme options and CSS tokens. No screen invents durations, easing curves, keyframes, or corner radii.

### Theme motion and corner radius

`apps/web/src/appearance.tsx` applies the same `radius`, `motion`, and `components` configuration in `defineTheme` for every accent (`open-compliance-green`, the default, `open-compliance-indigo`, `open-compliance-monochrome` and seven more colour accents: `blue`, `violet`, `teal`, `cyan`, `pink`, `orange`, `amber`; the picker leaves out `violet` and `teal`, which stay for public pages), extending `neutralTheme`:

- **Corner radius ("Extra rounded"):** Every accent sets Astryx's documented "Extra rounded" scale `radius: { base: 4, multiplier: 1.5 }` (`appRadius`), which resolves the seed radius tokens to:

  | Token | Value |
  | --- | --- |
  | `--radius-none` | `0px` |
  | `--radius-inner` | `6px` |
  | `--radius-element` | `8px` (the scale gives 12px; `appearance.tsx` sets it to `--oc-radius-control`, the 8px claude.ai draws on controls) |
  | `--radius-container` | `12px` (the scale gives 18px; `foundationTokens` sets 0.75rem) |
  | `--radius-page` | `42px` |
  | `--radius-full` | `9999px` |

  No corner radius is set by hand in screens or module CSS. Shared UI stylesheets (`apps/web/src/ui/shell.css`, `apps/web/src/ui/ui.css`) read Astryx radius tokens (`var(--radius-inner)`, `var(--radius-element)`, `var(--radius-full)`, `var(--radius-none)`) only, so every button, input, menu, badge, card, drawer, peek, and dialog follows the theme scale.

- **Theme motion settings:** Every accent sets Astryx's documented motion knobs `motion: { tempo: 1, character: "crisp" }` (`appMotion`).
  - Keeping `tempo: 1` on `neutralTheme` preserves Neutral's documented duration scale (`{ fast: 125, medium: 300, slow: 700, ratio: 0.75 }`): `--duration-fast-min` (`95ms`), `--duration-fast` (`125ms`), `--duration-fast-max` (`165ms`), `--duration-medium-min` (`225ms`), `--duration-medium` (`300ms`), `--duration-medium-max` (`400ms`), `--duration-slow-min` (`525ms`), `--duration-slow` (`700ms`), `--duration-slow-max` (`935ms`), and `--duration-exit` (`var(--duration-fast)`, `125ms`).
  - `character: "crisp"` sets `--ease-entrance` and `--ease-move` to `cubic-bezier(0, 0, 0.2, 1)` (no overshoot), alongside Astryx's `--ease-standard` (`cubic-bezier(0.24, 1, 0.4, 1)`) and `--ease-exit` (`cubic-bezier(0.3, 0, 0.6, 0.6)`).
  - Every transition and keyframe in `apps/web/src/ui/motion.css` consumes these Astryx CSS tokens. `motion: { tempo: 1, character: "crisp" }` is the decided setting across every accent; no screen or stylesheet invents its own duration or easing curve.

### Theme change

A change of mode (Light, Dark, System) or accent, from the Appearance menu, the public Trust Center's theme menu or the command menu, reveals the new theme in a circle that grows from the point the reader last pressed (the middle of the window after a keyboard choice) until it covers the window. `apps/web/src/ui/motion/themeTransition.ts` runs it through the View Transitions API: it marks `<html>` with `data-oc-theme-transition` for the transition's length, so no other view transition picks the rules up, and `appearance.tsx` writes the theme and renders it synchronously (`flushSync`) inside the transition's update. `apps/web/src/ui/motion.css` plays `@keyframes oc-theme-reveal` (a `clip-path` circle) over `--duration-medium-max` (`400ms`) / `--ease-standard`. The change is instant where the browser has no `document.startViewTransition`, under `prefers-reduced-motion: reduce`, and while the document is hidden. Page changes stay instant (below).

### Overlays

Each kind of overlay has one way in and one way out, the same on every screen:

| Overlay | Shared wrapper | Enter | Exit |
| --- | --- | --- | --- |
| **Form drawer** | `FormDrawer` (`src/ui/overlay/FormDrawer.tsx`) | Astryx `Drawer` (`purpose="form"`, `side="end"`, `@starting-style`) | Slide-out `transform` + `::backdrop` `opacity` over `--duration-medium` (`300ms`) / `--ease-standard`; `useDrawerClosingState` sets `data-oc-drawer-closing="true"`, `inert = true`, and `pointer-events: none` while exiting; nested Discard `ConfirmDialog` stays mounted and toggles `isOpen` |
| **Peek and info panel** | `PeekPanel`, `InfoDrawer` (`src/ui/overlay/PeekPanel.tsx`, `InfoDrawer.tsx`) | Astryx `Drawer` (`purpose="info"`, `hasScrim={false}`, `side="end"`, `@starting-style`) | Same slide-out `transform` over `--duration-medium` (`300ms`) / `--ease-standard`; `useDrawerClosingState` sets `data-oc-drawer-closing="true"`, `inert = true`, and `pointer-events: none` while exiting |
| **Dialog and alert dialog** | `FormDialog`, `ConfirmDialog`, `ReasonDialog`, `InfoDialog` (`src/ui/overlay/Dialogs.tsx`) | Astryx `Dialog` / `AlertDialog` native enter animation (`--duration-medium-max` / `--ease-standard`) | `useDialogExitTransition` (`src/ui/overlay/useDialogExitTransition.ts`) holds `renderedOpen = true`, immediately exits modal mode (`dialog.close()`) and promotes the `<dialog>` to an inert non-modal top-layer popover (`popover="manual"` + `showPopover()`) with `data-oc-dialog-closing="true"` so `motion.css` plays `@keyframes oc-dialog-exit` (panel and `::backdrop` opacity `1 -> 0`) over `--duration-exit` (`125ms`) / `--ease-exit` without keeping the page or parent drawer behind inert on frame 0, then hides/closes synchronously before removing `data-oc-dialog-closing` on `animationend` / `toggle` (with a computed-duration backstop; closes synchronously under reduced motion) and notifies `OverlayPresence` after `renderedOpen = false` commits |
| **Menu** | `DropdownMenu`, `MoreMenu`, `AccountMenu` | Astryx `layerAnimations` (`--duration-fast-max` / `--ease-standard`) | Astryx immediate close |
| **Toast** | `useActionToast` (`src/ui/feedback.ts`) | Astryx `Toast` / `ToastViewport` (`@starting-style`) | Astryx collapse (`grid-template-rows`, `opacity`, `transform` over `--duration-fast` / `--ease-standard`, finishing on `transitionend`); `useActionToast` runs synchronously and schedules `raiseToastViewport` (`src/ui/overlay/OverlayPresence.tsx`, also called by `InfoDrawer` and `PeekPanel`) so Astryx's top-layer `ToastViewport` (`[role="region"][aria-label="Notifications"]`) stays above non-modal drawers when no active modal `<dialog>` is open |

- **Never unmount before exit finishes.** Overlays are never conditionally unmounted when closing. Callers either keep the overlay mounted and toggle `isOpen`, or wrap conditional mounts in `OverlayPresence` (`apps/web/src/ui/overlay/OverlayPresence.tsx`), which splits open state from its stable dialog registry, keeps the subtree mounted with its last truthy value and `isOpen = false` until `watchDialogClose` observes the registered `<dialog>` finish exiting (`close`, `toggle`, or `MutationObserver` on `open` / detachment), then unmounts cleanly and starts a fresh session on reopen.
- **DOM isolation, retained content, and focus return.** Shared overlays (`FormDrawer`, `InfoDrawer`, `PeekPanel`, `ConfirmDialog`, `InfoDialog`) portal into `getOverlayPortalContainer()` (`document.body.querySelector("[data-astryx-theme]")`, falling back to `document.body`) so exiting or closed overlays stay inside `document.body` and never pollute `<Region>` subtrees while inheriting `[data-astryx-theme]` tokens from `<html>` (`FormDialog` stays inline so region-scoped form banners stay inside their hosting `<Region>`, rendering children only while `renderedOpen` is true). All shared wrappers retain their last open title, subtitle, body, and footer during exit via `useRetainedWhileOpen`; `OverlayPresenceReset` isolates nested overlays (such as `FormDrawer`'s discard `ConfirmDialog`) from an enclosing presence; `useRestoreOverlayFocus` (`apps/web/src/ui/overlay/useRestoreOverlayFocus.ts`) waits on `watchDialogClose` before returning focus to the opener (including back into a still-open parent modal), and `focusAfterClosingModals` (`OverlayPresence.tsx`) lets screens schedule explicit post-close focus targets after exiting modal drawers finish.

### Page changes

Page changes are instant, with no page animation or view transition. `apps/web/src/routes/router.tsx` configures TanStack Router with `defaultPendingMs: 0`, `defaultPendingMinMs: 0`, and no `viewTransition`; `WorkspaceRouteOutlet.tsx` swaps `<Outlet />` directly with no transition wrapper, and `Page.tsx` aligns tab strips with `behavior: "instant"`.

### Skeletons and loading states

Skeletons and loading placeholders pulse slowly, all together, and only once a load has taken longer than `--duration-medium`, so a quick load never flickers.

- Text lines are `Line` (a `--spacing-3` bar centred in a `--spacing-5` line box); a peek loads as label and value pairs.
- `PageSkeleton`'s containers and the rail skeletons carry `oc-skeleton-pulse`; `apps/web/src/ui/motion.css` plays `@keyframes oc-skeleton-pulse` (opacity `1 → 0.45 → 1`) over `calc(var(--duration-slow) * 2.5)`, `ease-in-out`, after a `--duration-medium` delay. The whole placeholder dims as one; rows never shimmer or stagger. Reduced motion stops it.

- `apps/web/src/appearance.tsx` sets Astryx's `components.skeleton.base.animation = "none"` in `defineTheme` for every accent. Because every entry point (`App.tsx` and `src/ui/gallery/Gallery.tsx`) renders inside `<Theme>` (which syncs `data-astryx-theme` to `<html>`), `@layer astryx-theme` overrides Astryx's `@layer astryx-base` pulse animation (a fast stepped flicker) across all `PageSkeleton` (`apps/web/src/ui/states/PageSkeleton.tsx`) and standalone `<Skeleton>` (`apps/web/src/ui/pickers/RecordPicker.tsx`) placeholders — including inside top-layer overlays — with no `.astryx-*` CSS selectors.
- **The first paint is the workspace's frame, never a blank window.** While the session is still being read on a full load, a browser that was signed in last time shows the sidebar with placeholder links, the slim header row and the page's companion skeleton under its title (`WorkspaceShellPending` in `WorkspaceShell.tsx`, chosen by `EntryPending` in `App.tsx`), exactly where the signed-in shell draws them, so Home and Evidence no longer wait behind an empty canvas. The flag that says so (`workspace-session/sessionHint.ts`) holds only `operator` or `member`, is never a credential, and is cleared when the session ends; a visitor without it keeps the quiet canvas and then meets the sign-in, never a workspace frame. A Settings section opens in a dialog, so its frame stays empty until the session answers.
- A header action the screen adds itself once it has loaded (`New policy`, `Add risk`, `Record incident`, `New task`) has a placeholder level with the title from 640 px (`headerActions` per view in `skeletonKind`, `WorkspaceFeedback.tsx`); an action the shell already draws needs none.
- A peek or drawer whose record is missing shows `PeekNotFound` (`ui/states`): the one compact not-found line, with the shared second sentence unless the peek has a more exact one.
- A page's own list loads as register rows at the real row height (`PageSkeleton kind="register"` inside the screen's `Page`), not as a `RegionSkeleton`, which is for a region or a card.
- A skeleton has its page's shape and nothing the page around it already draws (§4.5): the record skeleton has the trail, a title bar with the actions level with it, the tab row, the section cards and the Properties panel beside them in the 1200 frame (stacked above them where the page is narrower than 50rem, as the loaded record does); the register skeleton has its filter row (tabs, search, chips, sort on one line) and 63 px rows (104 px below 640 px) to the foot of the window; the overview skeleton draws its tiles in `TileGrid`; the dashboard skeleton is Home's `HomeFocus` with the summary band, the queue card and the rail's cards; the split skeleton (Evidence) puts list and detail side by side from 1024 px, like `SplitView`.
- `StatusDot` never pulses, and `oc-skeleton-pulse` is the only loading `@keyframes` under `apps/web/src/`. `Spinner` is restricted to busy buttons and unknown-size regions (§4.5) and stops under `prefers-reduced-motion: reduce`.

### Saved or added rows

A register row that was just saved or added gets one brief highlight after the form drawer closes:

- `useRecentlySavedRow` (`apps/web/src/ui/motion/useRecentlySavedRow.ts`) tracks the saved row ID (`markSaved` / `clearSaved`), clears automatically on filter/page/scope changes, dynamic reduced-motion changes, or a bounded fallback timeout, and passes `recentlySavedRowId` and `onRecentlySavedEnd` to `RegisterTable` (`apps/web/src/ui/layout/RegisterTable.tsx`), whose `ocRecentlySaved` plugin sets `data-oc-recently-saved="true"` on the matching `<tbody> <tr>` and clears it on `animationend`, `animationcancel`, or mid-animation row removal.
- `apps/web/src/ui/motion.css` plays `@keyframes oc-row-saved-highlight` once (`1`), fading from `var(--oc-row-saved-bg)` (set in `apps/web/src/appearance.tsx`: `var(--color-accent-muted)` in light mode and dark palette step `20` in dark mode for `>= 4.5:1` AA contrast on primary and secondary text across all eight accents) over Astryx's `var(--duration-slow)` (`700ms`) and `var(--ease-standard)`. Omitting the `to` stop lets the row settle into its normal fill.
- Under `prefers-reduced-motion: reduce`, `useRecentlySavedRow` skips marking (or clears) the row and `motion.css` disables the animation.

### Reduced motion

`prefers-reduced-motion: reduce` turns all motion off:

- `apps/web/src/ui/motion.css` (imported in `apps/web/src/main.tsx` and `apps/web/src/ui/gallery/main.tsx`) sets `animation-name: none !important`, `animation-duration: 0ms !important`, `animation-delay: 0ms !important`, `animation-iteration-count: 1 !important`, `transition-duration: 0ms !important`, `transition-delay: 0ms !important`, and `scroll-behavior: auto !important` across `*, *::before, *::after, ::backdrop`, stopping every transition, dialog or row animation, `Spinner` rotation, and coarse-pointer fade.
- Because Astryx's `Drawer` (`dialog[data-side]`) and `ToastViewport` (`[data-toast-id]`) rely on `transitionend` to complete closing and unmounting, `motion.css` keeps Astryx's own sub-frame `transition-duration: 0.01ms !important` on those two hosts only so dismissal still finishes cleanly with no visible motion.
- Programmatic motion also honours `prefers-reduced-motion: reduce`: `useDialogExitTransition` closes synchronously, `useRecentlySavedRow` skips marking rows, and `apps/web/src/prowler-scans/ProwlerScanRecordPage.tsx` switches `scrollIntoView` to `"instant"`.

---

## What this changes in the older text of this file

- **Pattern 1:** a row title opens the peek first; the record page stays as written and is reached from the peek. Lists that had a split (other than the three named) use the peek.
- **Pattern 2:** drawer width is the Astryx default or `"50%"`; no 520.
- **Pattern 3:** adds the rule for flows that commit once (stepped form drawer).
- **Pattern 7:** five families become seven; forms are the seven in 2.1. Connector health no longer uses `StatusDot`; `StatusDot` now draws the dot forms of 2.1. Reviewer disposition is text, not a `Token`. Passed, Not applicable and Not run are no longer badges. "One icon per state" is replaced by one form per kind of state.
- **Pattern 9:** `Token` stays for the picker tray only.
- **Pattern 11:** unchanged, and now applied to Revoke engagement, Deactivate framework and Withdraw access.
- **"Workspace overview":** the "framed neutral result cards" and "framed audit ledger" lines are replaced by pattern 4's Home.
- **"Shared components", rail:** the bottom dock becomes one account row with a menu.
- **"Evidence workspace":** opening a check pushes history; `Older checks` / `Newest checks` become `Pagination`; a check opens from the `Link` on its title, not from a button.
- **Pattern 4, Coverage** uses `CheckResultBadge` for every positive count. Failed and Insufficient evidence use their alert badges, Passed uses the done mark and Not applicable uses plain text. Zero counts have plain labels.
- **Pattern 5:** a person opens in a peek over the list, not beside it.
- **"Rules by area", first two paragraphs:** the Astryx link is the repository, `https://github.com/meta/astryx`, the one the credit uses, where it was `https://astryx.atmeta.com/`. A check outcome is paired with its label in the form 2.2 gives it, not always with an icon.

---

# Rules by area

Open Compliance uses [Astryx](https://github.com/meta/astryx) with the Neutral theme. The default follows the device's light or dark mode with the Green accent. Appearance offers Light, Dark and System modes and the accents defined in [appearance.tsx](apps/web/src/appearance.tsx). Preferences stay on the current device. Optional accents extend Neutral's accent tokens with colors from its own palette. Inter, JetBrains Mono and the Neutral icon set ship with the app.

Use neutral surfaces, text, lines and badges for the base interface. Keep semantic outcomes independent of the selected accent. Use Astryx error red for failed checks and destructive actions, warning amber for insufficient evidence, and the success check for passed checks. Pair each check outcome with its text label, in the form section 2.2 gives it (a badge with an icon, a dot, or plain text).

## Shared components

- Start with the Astryx component for each control. Keep spacing and geometry on the theme scale, and use the component's role-based radius for controls, menus and dialogs. Add local CSS for layout, wrapping and scoped adjustments to existing tokens.
- Use Inter (variable, with its optical-size axis; `"Inter Variable"`) for interface text, JetBrains Mono for identifiers, and tabular figures for comparable counts. Body text is tracked at -0.006 em, 24 px titles at -0.022 em and 20 px at -0.017 em; weights are 400, 500 and 600 only. Use one icon family, keep hover neutral in both modes and draw the current navigation item as the current marker, and reserve semantic colors for results and actions. Pair icon-only controls with an accessible name and tooltip.
- **Severity colour.** A grid that ranks by severity (the risk matrix) is the one place outside statuses and notices where colour carries meaning. It uses one ramp, `SeverityCell` in `src/ui/layout`, built from the colour scales: an empty cell is gray 2, low is gray 5, medium amber and high red, so a low cell never looks empty (product owner, 15 Dec 2026). Medium and high climb their scales so the ramp also reads by lightness: amber 4 and red 6 in light, amber 6 and red 7 in dark, where an empty cell is outlined. Legend swatches are 12 px at radius 3. The grid names both axes, the rows in its corner and the columns in a header over them (`columnAxis`, which lint requires). The steps follow the product's bands, so a cell's colour and a risk's rating agree; body ink keeps its contrast on every step in both themes, and the colour is never the only sign: a `SeverityLegend` under the grid names each step in words, and each cell's accessible name carries its band (`High risk`) beside its count. The grid itself is `SeverityGrid`: a real table, a fixed row-name column and equal data columns. No other screen tints by severity until it reuses these.
- Use the same page heading and action alignment across views. On desktop (`>= 1024 px`), use the workspace sidebar (`AppSidebar` in `WorkspaceShellFrame`, labelled `Workspace navigation`), which follows shadcn/ui's Sidebar (inset variant, collapsible to icons; chosen by the product owner 16 Dec 2026): 256 px on the canvas beside the page's inset panel, 32 px rows with an 8 px radius, 16 px icons, body-size text, one quiet fill for hover and for the current page. Header: the workspace block (the brand mark, the workspace's display name, `Open Compliance` while it has none, over one supporting line such as `Example workspace`; it opens a menu with `Workspace settings` and `Collapse sidebar`), then the Search field with its shortcut. Group `Overview`: `Home`, `My work`, `Inbox`. Group `Workspace`: `Evidence`, `Program` and `Audits`, each a row that opens and closes its pages (`aria-expanded`), listed under it as text-only 28 px rows on a hairline; the section of the current page is open, the others closed until the member opens them. A section with no page the member may open is left out (`Members`, `Program scope` and workspace settings live under `Settings`, while `Connectors` stays in `Evidence`, so no section lists `GitHub connection`). Foot: `Settings`, then the account row (initials, name, role), whose menu holds `Appearance`, `About` (`Interface built with Astryx`) and `Sign out`; the example workspace adds `Switch role`. Collapsed (the member's own choice, remembered on the device; the trigger in the page's header row, `Mod+B` or the sidebar's edge), the sidebar is a 48 px icon column: each row is its icon with a tooltip, and a section's icon opens its pages as a menu beside it (Astryx `DropdownMenu`), so every page stays two clicks away. Collapsing and expanding move one layout and never swap two: the width eases over 220 ms, every icon keeps its place, names and counts fade under the narrowing row without rewrapping or shortening, and a group's name gives way to a hairline in the same place (`prefers-reduced-motion` switches the movement off). The inbox's unread count is a plain number at the end of its row, never a pill or an accent blob, and is part of the inbox's name. On narrow screens (`< 1024 px`), the page's header row is the top bar (the sidebar trigger and where the page sits) and the same sidebar opens in a 288 px sheet from the start edge with 44 px rows, a Close control beside the workspace block and Astryx's focus handling; there is no bottom bar. A chosen page closes the sheet. Keep view-specific actions (such as `Download evidence`) in the page header. Keep the rail mounted across ordinary navigation; on a fresh device the panel and the account hold one skeleton until the member's Privacy and account reads settle, so the rail paints once. Touch controls have at least 44 CSS px hit targets.
- Measure foreground and background contrast in the rendered app. Check room for focus, visible controls and long workspace names at 320 px with 200% text, in addition to the browser and viewport matrix. Wide tables own their horizontal overflow.

## Loading and refresh

- Use the companion layout when loading each page. Overview reserves its framed check-result cards and recent ledger rows. Evidence reserves its framed checks-list rail (header, column strip, and check rows) alongside its inspection detail sheet (header badges, metadata surface, rule, and numbered observations). GitHub preserves its own reading structure. Use Astryx Skeleton, a single accessible status and a busy region with static placeholders.
- Show a minimal loading header while the initial session is being checked. Ordinary navigation retains the confirmed workspace shell, including Back and Forward behavior. Scope or permission changes clear previously loaded evidence.
- Keep the last authorized results and their load time visible during a temporary refresh failure. Use the same banner and retry action across views, and show the loading, empty and denied states at their respective points in the request lifecycle.

## Workspace overview

- Use a standalone sign-in screen for protected workspace entry. Show the active workspace and real navigation in the signed-in shell. Keep the navigation reachable from the mobile layout and preserve visible focus when it opens or closes.
- Home follows pattern 4: the summary band, then the work queue beside the program's cards (two columns from 1024 px), which end with the setup checklist and recent activity. The Home summary uses the same authorized check scope as Evidence. Open an individual check through its Evidence URL.
- Use the shared loading, empty, permission and failure states for both check views.

## Evidence workspace

- Use the Astryx app shell, headings and stacks for page structure. Use theme spacing tokens for responsive gutters and keep local CSS to layout and wrapping.
- Open a check with the `Link` on its title in the checks table (section 4.4: a `Button` never navigates). Mark the current check with `aria-current`. A check ID in the Evidence URL opens that record when available. The list is one server page of checks, newest first, with `Pagination` under it; the footer says how many checks the page shows, never a total. The page cursor and the open check both live in the URL, and opening a check pushes a history entry. A check that is not on the open page loads by its ID and shows without a current row. While another check opens, the list stays and the detail shows its placeholder (signed in, the shell's loading state covers the page until that one read returns, as it does for any navigation); `Check unavailable` appears only after that check's own read answers 404. On mobile, opening a check moves focus to its detail heading. Back to checks restores focus to the active row.
- Put the repository and checked time in the metadata list, followed by the check rule and ordered observations. Every observation identifies its source and recorded time. Show times in the one timestamp form (`4 Dec 2026, 06:00 UTC` for a viewer in UTC, to the minute); the full recorded value stays in the `<time>` element's `dateTime`. Let long evidence text wrap and preserve its line breaks.
- Use Astryx spinner, banner and empty state for request feedback. Keep interface copy free of emoji and preserve imported evidence.
- Review at 360, 768 and 1440 CSS px in Chromium and WebKit. Check keyboard navigation, focus, long evidence strings and WCAG 2.2 AA contrast.

## Interaction and review rules

- Keep the current workspace and view visible. Use real links for views and keep the selected view in the URL. Keep the record and its sources together on wide screens. Stack them in reading order on narrow screens and restore focus to the exact control that opened the detail. [Codex desktop and review surfaces](https://openai.com/index/introducing-the-codex-app/) · [Codex mobile review](https://developers.openai.com/blog/mastering-codex-remote-for-engineering) · [Claude Projects](https://www.anthropic.com/news/projects)
- Separate work status, review state, and source freshness. Show dates and outcomes from observed data. Keep the last usable result visible through a temporary refresh failure and identify its age. [Claude Artifacts](https://www.anthropic.com/news/artifacts)
- Use Astryx typography, focus, density, and spacing. Use local layout CSS for breakpoint and wrapping behavior. Keep source IDs, exact timestamps, and keyboard labels readable. Show a word or icon plus a word for every status.
- Ship the Green default and verify each supported appearance mode. Check the actual foreground against the selected and hovered surfaces. Include 320 px reflow, 200% text scaling, visible keyboard focus, menu dismissal, and preference persistence when those behaviors change. [WCAG 2.2](https://www.w3.org/TR/WCAG22/)

## Astryx tooling

- Treat this file as the authoritative project design guide. When working in `apps/web`, use the project-scoped Astryx `0.7.17` component and CLI reference skill in [SKILL.md](apps/web/.agents/skills/astryx-project/SKILL.md) alongside these project rules.
- **Before building or changing any screen:**
  1. Name the screen's page type from §4.9 (`register`, `record`, `connection`, `settings`, `form`, `overview`, or `split`) and check the `astryx build` template it maps to.
  2. Read `astryx docs layout` (and the topic doc for the surface: `layout/scaffold`, `layout/structure`, `layout/layout-spacing`, `layout/responsive`, `layout/side-panels`, `layout/headers-and-footers`) before touching any frame or wrapper in `src/ui`.
  3. Compose only wrappers from `src/ui/layout` and `src/ui/overlay`; never invent spacing, padding, width, or density values in a screen. Any new wrapper value in `src/ui` must cite its Astryx template or doc source.
  4. Verify project setup and compiled output with `pnpm --dir apps/web astryx:doctor` and `pnpm --dir apps/web astryx:doctor:built`. See the [Astryx workflow and theme audit](docs/astryx-workflow-and-theme-audit.md).

## Page header and wording

- Every view opens with one header: the page title (24 / 32 semibold, drawn by `PageHeader`), no description under it, and the view's actions right-aligned on the heading's row at `>= 640 px`: at most one secondary, the `MoreMenu`, then the one primary last. Below `640 px` the heading and the `MoreMenu` share the first line and the primary fills the line under it; the secondaries are items of the menu (overflow menus stay compact). One primary action per view; everything else is secondary or in the header's one outlined `⋯` (`PageHeaderMenu`). The navigation label equals the page title.
- Never present a verdict of compliance or certification, and never the words certified, compliant or audit-ready about the workspace. The certification decision belongs to the independent auditor in every label and export.
- The audit opinion is stated where it could be mistaken for ours: every handoff package carries `opinionNotice` (`OPINION_NOTICE` in `apps/web/src/audit-engagements/opinionNotice.ts`, the same words in `handoff.rs`), the engagement screen shows it as the `Audit opinion` fact, and the reviewer's disposition choices say a disposition is about one record. `scripts/verdict-wording-check.mjs`, run by `pnpm --dir apps/web lint`, refuses verdict wording (audit-ready, ready for certification, a compliance score, `N% compliant`, "you are compliant", an attestation for a disposition) in interface text, export code, the Trust Center page and the README; a deliberate exception goes in its `ALLOWED` list with its reason.
- A percentage appears only as an active framework's readiness, and never without its count: `77%` as a stat tile's figure with `24 of 31 met` beside it and the readiness bar under it (`StatTile` with `unit` and `progress`), or the bar with `77% · 24 of 31` under it (`ProgressFigure`) in a list row or peek, on the framework page, the frameworks list's cards, the framework peek and Home, and `77% · 24 of 31` as text where a bar does not fit (the audit's peek and the engagement record). A tile that links names the figure in full for screen readers (`77% ready · 24 of 31 requirements met`). Its parts are counts with their denominators and no percent sign, each linked to the records behind it. Never a workspace-wide score. Everything else is counts with their denominators.
- **Stat tiles and figures (no meaningless data).** A number appears only when it answers a question the reader acts on. A stat tile shows, in this order: a plain-text label (what is counted), the figure large and semibold with its unit beside it (`2 open`, `3 of 14 untreated`), then at most a bar of a real max, then at most two facts that name problems with a non-zero count (`1 past deadline`). Zero problems are left out, not printed; a tile with none says so once (`None past deadline`) or says nothing. An empty register list reads `Nothing recorded`; a tile whose answer is zero shows `0`. The GDPR and ISO 27001 overview tiles keep their content as it is (zero counts included); a change to it is shown to the product owner first. On a new screen, prefer a fact to a tile for a count of artefacts (snapshots, versions). A tile links to the records behind its figure, shows a chevron when it does, and has none when it does not. Below 40rem tiles sit two per row (12 px padding, 20 px figure). Every count and figure goes through `formatCount` / `formatFigure` (`ui/format.ts`), which print thousands separators.
- **Bars.** A part-to-whole bar (`SegmentedBar`, at most four parts; lint) is one 8 px track with rounded outer ends, parts flush with 2 px gaps, the rest of the total as track; the part the reader acts on is in full ink and a neutral part in light gray (in dark mode failed parts stay solid); a legend of 8 px square swatches, label, then count, with the total said once. A single ratio is a `ProgressBar` with a `max` (lint), never a ring.
- **Steppers.** 3 to 6 steps of one or two words; under 40rem one line `Step 2 of 4 · Frameworks`, never a vertical list above the form (lint refuses `orientation="vertical"`).
- **Phase plans.** A dated plan in phases (an audit engagement's plan) is a `PhasePlan` (`ui/layout/PhasePlan.tsx`), never a `Stepper`, which is for a form's steps. From 46rem of its container the phases stand in one row of equal columns: a bar, the phase's name, its dates as a range, its status (`PhaseStatusText`: `Done`, `14 days left`, `7 days late`, `Starts in 12 days`, or `No requests made` for an evidence phase that ended without one) and one quiet line of what it still waits for (`6 of 8 requests waiting`). A done phase's bar is filled, a phase in progress is filled as far as the server's day, a late one is in the danger fill, an upcoming one is the empty track. The columns share one grid's rows, so a name on two lines keeps dates and statuses level. Narrower, the same phases are a list on one rail with a node each and the status at the end of the name's line. Whether a phase is done comes from the record's own work, never from a tick box, and days are counted from the server's day. Dates are edited in a `FormDrawer size="wide"`, one `FormSection` per phase with `First day` and `Last day` in a `FieldPair`.
- Connector health, source coverage, check result and reviewer disposition are separate facts with separate labels; never merge two into one word, color or column. Do not call a record-level reviewer disposition an attestation.
- Show people by display name. Labels name the relationship: `Owner`, `Reviewer`, `Assignee`, `Recorded by`, never `Member ID`. The ID follows as plain secondary text only where people can share a name.
- Name records by their human title, never by a digest. Middle-truncate identifiers longer than 16 characters in monospace and pair them with a copy `IconButton` whose accessible name says what it copies.

## People, identifiers, dates and statuses

These come from `apps/web/src/ui`. A screen does not print a member ID, a digest, an ISO date or a status of its own.

- People: `Person` shows an `Avatar` with initials and the display name on one line. A relationship label (`Owner`, `Reviewer`, `Assignee`, `Recorded by`), `You` and `Left the workspace` follow the name on that line as supporting text; a label is left out where a column header or a list label already says it. A second line (email, job title, or `Auditor, Halden & Co.`) is shown only where the person is the subject of the row: member tables, people lists and pickers. No owner is the Attention form of 2.1 (the warning mark and `No owner`), never a blank cell. A person who left shows their name with `Left the workspace` as supporting text. When a display name is known to be empty the label is `Name not set`, never the ID. A member ID the response sent no person for reads `Unknown member`: the server should always send the person, so that is a gap to close, and `Name not set` would claim a missing name the client cannot see. The ID is plain secondary text and only on request (`showId`); the member's own detail in Settings shows it with `Identifier`. Activity sentences start with the actor's name.
- Identifiers: `Identifier` is monospace `Code`, middle-truncated past 16 characters (`sha256:4be1a0…c09a`), with a ghost `IconButton` named `Copy <what it is>` (`Copy revision fingerprint`) that copies the full value. The chip is the muted fill with a hairline ring; monospace takes Inter's x-height (`font-size-adjust: 0.546`), so it is no taller than the words beside it; the copy icon is secondary ink. Use it only in a Details tab, a receipt, an export dialog or a connection page's Access facts (the identities an administrator copies into a cloud console), never in list rows, forms or summaries. On those Access facts every identity uses it, and a verify's identity is left out when it is the configured one. Say `revision fingerprint`, not `revision digest`, and `check`, not `check ID`. Monospace is only for things users copy: repository names (`northwind/payments-api`) and machine IDs; not requirement codes people read aloud (`CC8.1`, `A.5.1`: `RequirementCode`, in the face of the line they sit in), years, editions, people, roles or workspace names.
- Dates: `formatDate` gives `3 Dec 2026` and `formatDateTime` gives `3 Dec 2026, 12:00 GMT+3` (`apps/web/src/ui/format.ts`): day first, fixed month names, 24-hour clock, no seconds or fractions. **A time is shown in the viewer's own time zone and names it** (`GMT+3`, `GMT-5`, `UTC` for a viewer in UTC), so a screenshot of a time stays exact; `DateText` and `RelativeTime` carry the same moment in UTC as the element's tooltip (`3 Dec 2026, 09:00 UTC`) for a viewer outside UTC (issue #1050, 17 Dec 2026). The day of an instant is the viewer's day too, and lists grouped by day (Activity, Home's recent activity) group by it (`viewerDay`). A calendar date belongs to no zone and reads the same for everyone. Exports, files and emails the server writes stay in UTC, and a field where someone types a time still takes it in UTC and says so. `DateText` renders them inside `<time dateTime>` with the recorded value. `CheckTimestamp` is `DateText` with a time, the same text on every screen. A value the API sends as a calendar date (OpenAPI `format: date`, `2026-12-20`) has no time and reads as the date alone, `20 Dec 2026`; an instant that falls at midnight keeps its time (`20 Dec 2026, 00:00 UTC`), because its type does not say it is a date. Say the zone once: a time carries it, so the label beside a time never says `(UTC)` (`As of`, not `As of (UTC)`); a date alone carries no zone, so its label may (`Assessed on (UTC)`), and a form field where someone types a date the server compares with the current UTC day does (a due, review or expiry date, a date that may not be in the future). A date that is only recorded, checked against the person's own today, or checked against the latest day begun anywhere (UTC+14, as evidence dates are), says nothing about a zone. Forms use `DateField`, the Astryx `DateInput` with the format fixed, because `DateInput` shows `February 26, 2027` by default. It adds `(UTC)` after the label unless the label or its help already names the zone; a field whose date is not compared with a UTC day passes `utcSuffix={false}`. The Astryx `Timestamp` is not used for visible text: its output follows the browser's locale (`3 Sept 2026` in one engine, `3 Sep 2026 at 09:00` in another). Never print raw ISO. Relative phrases such as `5 days late` never stand alone beside a date that governs work; they follow the date. The one exception is `RelativeTime` (`ui/DateText.tsx`) in a list read by recency (Inbox, a latest check, a latest run): `8 min ago`, `3 h ago`, `2 d ago`, then the date from seven days on, with the exact time as the element's title. The UTC form is the time's tooltip, and a time that stands on its own takes keyboard focus, so the tooltip opens on hover, on focus and on a tap (`DateText`, `RelativeTime`). A time inside a link, a button, a table row or a list row that opens something is not a target of its own: it keeps the hover `title` and adds no tab stop. Where the record such a row opens shows the same time, it can be focused there (the activity log's event panel); not every record repeats it. A list row that opens nothing (Home's recent activity, a record's history) lets its time take focus. The activity log's tooltip is the value as recorded (`showsRecordedValue`). A deadline that may hold a time of day (an exception's expiry) is shown with it and its zone when it has one (`withTime="whenSet"`, `DueText isExact`). A value with no time of day (a calendar date, or an instant stored as midnight UTC and shown without a time, such as a token's or an exception's expiry) is a calendar day: it prints its UTC day in every zone, never the day before or after. Playwright runs with `timezoneId: "UTC"`.
- Statuses: `Badge` is drawn only inside `apps/web/src/ui/status/StatusMark.tsx`, rendering every status form of 2.1 as one status chip (quiet, or tinted only for Attention and Failure) with its shape icon while keeping non-state values (2.3) as plain text. Icons come from `apps/web/src/ui/icons.tsx`, which registers `oc:*` keys from `lucide-react` because Astryx ships too few glyphs for one icon per destination and state.
- Page headers: `PageHeader` implements the header below, with the title, one primary action and one `MoreMenu`; it has no description.
  The header sorts the actions it is given: the one primary button goes last, one secondary stays visible beside it, and every other secondary and every menu the view passes (`PageHeaderMenu`) become the one `MoreMenu`. A button that must keep its tooltip, description, accessible name or `id` stays visible where the view put it. The header can only sort `Button`s and `PageHeaderMenu`s: a view passes those, never a component that renders them, which the header would leave unsorted.
  Every view draws it through `Page` (`src/ui/layout/Page.tsx`), which uses the workspace shell's defaults on the view's page frame unless overridden. A screen never draws its own toolbar row above its content: it passes the view's actions through `Page` / `PageHeader` props (`primaryAction`, `secondaryActions`, `actions`), or portals nested actions with `PageHeaderActions`. No view has a description line (4.7).

## Marks

**The product's own logo** is an open ring that reads as both O and C, closed by a dot (chosen by the product owner, 17 Dec 2026). The files are in `docs/brand` (the mark and the mark with the name, light and dark, and the icon tile); the name beside it is set in Inter semibold. In the app it is `ProductGlyph` (`ui/layout/BrandMark.tsx`): on the page itself wherever the workspace has no logo of its own (`WorkspaceBrandMark`), the ring in primary ink and the dot in the accent the member chose, and all in the text's own ink before the public Trust Center's `Powered by Open Compliance`. Everywhere else (the website, the README, the favicon) the ring's ink follows the ground and the dot is the brand green (`#1d6b45` light, `#6cc896` dark); on an icon tile the tile is that green and the glyph white. Never redraw it or tilt it, and outside the app never set the dot in another colour. The website's icons and the app's are rendered by `website/scripts/images.mjs`.

A framework, a connector or a catalog vendor whose logo ships is recognised by its mark before its name. `Mark` (`apps/web/src/ui/marks/Mark.tsx`) draws it from `manifest.ts` beside it, which records for each framework, connector and catalog vendor the owner's logo file, or in one line why our own tile is shown. A screen never draws a logo of its own and never links to one on another site.

- **The name is always shown.** A mark never replaces the name, never stands alone in a cell and is never the only way to tell two rows apart. The screen passes the name as `Mark`'s child (text, a link or a heading), and the mark is hidden from assistive technology because the name is read. Where the name sits in phrasing content (an Astryx `label` of a checkbox or a list item, a drawer's title), pass `inline`, so the mark draws spans and no `div` stands inside a `span`.
- **Decisions.** Each id has one of four forms: the owner's own logo file (`file`), our own text tile (`monogram`, frameworks), our own glyph tile (`tile`, connectors), or, for an id the manifest does not know, a neutral tile (`fallback`). A framework or a connector shows its owner's logo where the owner publishes a file for it; where it publishes none, the manifest entry says why in one line and our own tile is shown. The glyph says what a connector reads (code, directory, cloud, chat, mail); two connectors of one kind share it, because the name tells them apart. A tile never imitates an owner's mark: its glyph is never a brand icon and never a shape an owner uses as a mark. A test carries the mark of the connector that runs it. A decision whose files are missing falls back to the neutral tile. A connector or framework is never drawn as a bare name where a mark belongs. A catalog vendor only ever uses an owner's logo file (`vendor` in `manifest.ts`, or the matching `connector` mark for connector-backed catalog vendors): a vendor without a logo carries no tile and no placeholder.
- **Where marks appear.** On every list and title that names a framework or a connector as a record of its own: the frameworks register, a framework's requirement view and the connectors that would test a requirement, connector coverage with its connector peek, the connector table, the test catalog, a test's heading and the test a control names, every connector screen's title, the starter controls' framework picker and review, the packs a control is mapped to, Home's active frameworks, a heading about one connector (a connector's validation result, its remediations on Home), and a framework named beside its requirement codes on a row of its own (the connector peek, a test record's mappings). Where a test is named beside its connector in a `Source` row, the mark is on the test and the row stays plain. A name inside a sentence, a selector's option (except the catalog vendor picker, below), a control's citation (a four-value list of frameworks that are not packs) and a framework cited in a table cell beside another record's row (the tests list's `Supports` column) show the name alone: that row is about the test, and a tile before each name in a cell that narrow breaks the name and its codes across lines.
- **Catalog vendors.** A catalog vendor's mark is found from `catalogVendorId` (matching a connector mark for connector-backed catalog vendors or a `vendor` mark in `manifest.ts`). Every shipped catalog vendor has a logo. Show the mark where the screen is about one vendor or lists catalog vendors to choose from: the vendor peek (`PeekPanel`'s `mark` prop), the vendor record header (`PageHeader`'s `mark` prop through `Page`), the catalog facts (`CatalogFacts`) and each option of the catalog picker, at `md` like any row. Vendors register rows stay name-only: a custom vendor has no logo, and a register where only some rows carry one reads unevenly. A custom vendor shows its name alone and no placeholder.
- **Placement.** The mark comes first, on the same line as the name, its middle on the middle of the name's first line, with `--spacing-2` between them. A long name wraps between its words beside the mark, which stays level with its first line and not with the middle of the block, and moves under the mark only when a single word would not fit beside it; the mark never shrinks, and a name never breaks inside a word that fits the line. A word wider than the whole line breaks inside the line, never past it, so a table cell does not clip it and a page does not scroll sideways. A title (`lg`) may break anywhere, because the boxes around a title take their minimum size from its longest word.
- **Slot.** Every framework, connector and vendor mark sits in one fixed square slot as wide and as high as its step, in list rows and page headers alike, so every name in the Frameworks and Connectors lists starts at the same place, and every owned framework, connector and vendor shows its owner's square symbol (never a wide wordmark squeezed into the square). A glyph tile fills the slot. An owner's file is fitted inside the slot one token step smaller (`--spacing-4` in `md`, `--spacing-5` in `lg`), centred, without changing its proportions and with nothing behind it, so it is never larger than the Open Compliance logo; a file wider than it is high is drawn as large as the slot's width allows. A framework text tile (`monogram`, for a framework with no pack on this release) stays as high as its step and as wide as its text.
- **Sizes.** Two steps, an icon's `md` and `lg`: `md` (`--spacing-5`) beside body text in a row, `lg` (`--spacing-6`) beside a record's heading.
- **States.** A mark has no loading state: tiles are drawn at once, and a file's slot keeps its size until the file arrives. A mark never shows connection or lifecycle state; it is drawn the same for a connector that is not connected or not enabled.
- **Dark theme.** Tiles are the gray fill (`--color-background-gray`, one step stronger than the muted fill a selected row takes, so a tile stays a tile there) with primary text, in both themes, with the inner radius (`--radius-inner`); the grey fill, never a status tone, keeps a tile from reading as a status badge. An owner that publishes a light and a dark version has both files in the asset set, each with its `theme`; the appearance shows one, in light, dark and system mode alike. A `file` decision draws only when its files cover both appearances: one file for `any`, or one for `light` and one for `dark`, each once. A file is never filtered to suit a theme, and a multi-colour symbol is never recoloured. A single-colour symbol whose owner publishes no dark version ships a dark file with its one ink colour set to white; every other colour and the shape stay as the owner made them.
- **No changes to a mark.** A file is drawn as its owner made it: no colour change, crop, outline, shadow, rotation or combination with another mark, and never more prominent than the Open Compliance name.
- **Fallback.** For frameworks and connectors, an id with no decision (a custom framework pack, a provider added before its decision) shows the neutral tile with the `oc:markFallback` icon and the name, never a broken image. A decision of `file` whose file is missing, or whose files do not cover both appearances, falls back the same way. For a vendor, a missing manifest entry omits `Mark` altogether and shows no placeholder.
- **Asset set and manifest.** Files live in `apps/web/src/ui/marks/assets`, taken from the owner's own brand, press, icon or public site pages (keeping only the symbol's own paths where an owner's logo file carries a wordmark beside it, never redrawn, and recoloured only as the dark theme rule above allows), and ship with the release. Each mark's file has a `markAssets` entry (frameworks from the same owner, such as ISO standards or EU regulations, may share one file) naming the owner, the page the file was fetched from, the owner's page on how it is shown, one line on what is shown, the day the page was read and the file's own size (an SVG's view box or a PNG's pixels: `width`, `height`), which the image carries so the name beside it does not move when the file arrives; each framework, connector and vendor decision records the same. Every file has an entry and every entry a file of the size it records; no SVG holds a script or an outside reference; every shipped framework and connector has a decision with its source; and a `file` decision's files cover each appearance once.

## Patterns

Each pattern names the Astryx `0.7.17` components it is built from. Shared states apply everywhere: loading is the view's companion `Skeleton` layout; empty is an `EmptyState` that names the next step (or, for roles that cannot act, who can); denied is the shared warning `Banner` used by `App.tsx`; failure is the shared error `Banner` with `Retry` that keeps the last good result and its load time. Loading, data and errors never shift the layout. Name the pattern you used in the pull request.

### 1. Register list and record detail

Use for every register of owned, revised records: controls, risks, policies, tests, documents, vendors, processing activities, requests, incidents, audits, scope, people.

- Components: `Table`, `TextInput` (search), `MultiSelector` (status and owner filters), `Pager`, `Link`, `Breadcrumbs`, `BreadcrumbItem`, `Heading`, `MetadataList`, `MetadataListItem`, `TabList`, `Tab`, `Collapsible`, `Button`, `MoreMenu`, and from `apps/web/src/ui`: `PageHeader`, `Person`, `CheckResultBadge`, `LifecycleText`, `DueText`, `DateText`, `Identifier`.
- List: search and filters sit in one row above the table and come before it in tab order, with the result count and the order at its end (`11 of 12 controls · next review first`). Columns, full width: title (a `Link` to the record, with the reference and frameworks as supporting text), owner (`Person`), status (`LifecycleText`), the register's own latest-result column (for controls `Latest check`, a `CheckResultBadge`), governing date with its time state (`DueText`; next review, effective, due or expiry, named in the header), then at most one more register-specific column, and a row `MoreMenu`. Paging is server-side; search and filters reset to page 1; the page, query, filters and sort live in the URL.
- Detail: a row title opens the peek first and the record page is reached from the peek (`Open full record`, 1.2); the page is its own route (`/controls/$controlId`, the record ID is a path segment), full width at every size. A breadcrumb of the record's ancestors (`Program / Controls`, the register linking back with its search params; the record itself is the `h1`, never a crumb) replaces a back button at every width. Header: title with its lifecycle status (`LifecycleText`) beside it, the one primary action and a `MoreMenu`; the control's objective opens the content (`Page` `summary`). Its facts (at most five: owner, governing date with its time state, latest result, current revision and who recorded it) sit in the Properties panel (Record page template). Then pill `TabList` tabs `Evidence`, `Details`, `Mappings`, `History`, `Activity` (omit a tab the record type does not have; keep the order; counts as tab end content).
- History: a vertical timeline of revisions, newest first: `TimelineEntry` rows in a `DividerRows`, hung on one rail with a node level with each title. Each revision shows number, who recorded it, `DateText`, and only the fields that changed, with old and new values; unchanged fields stay behind a `Collapsible` named `Show full revision`.
- The record replaces the list at every width. List and detail sit side by side (list about two fifths, the selected row keeping `aria-current`) only where comparing is the task: the Evidence inspector, the audit evidence review and the framework requirement tree (pattern 14), all built from `SplitView`. Every other list that had a split opens a peek instead. Below 640 px a register row is one stacked column: the title link, then `CTL-01 · Daniel Okafor · Active`, then the result badge and the due text; the default columns need no horizontal scroll.
- States: list and detail have separate skeletons; an empty register names the create action; an empty search says `No <records> match` with a `Clear filters` button; a record that is missing or in another workspace shows `RecordNotFound` (page) or the compact not-found `EmptyState` (peek).
- Focus: opening a record moves focus to its heading; the breadcrumb and the browser Back restore focus to the row's title link. Arrow keys move between tabs; the active tab is in the URL.
- Reference: the Evidence workspace (`apps/web/src/evidence/`) for URL selection, `aria-current` and focus return; search, filters, paging and revision diff: none yet, first built by IAN-59.

### 2. Create and edit forms

Use for every record form and every form longer than two fields.

- Components: `Drawer`, `DrawerHeader`, `Layout`, `LayoutContent`, `LayoutFooter`, `FormLayout`, `Field`, `FieldLabel`, `FieldStatus`, `TextInput`, `TextArea`, `Selector`, `RadioList`, `CheckboxInput`, `DateInput`, `DateRangeInput`, `DateTimeInput`, `NumberInput`, `FileInput`, `Typeahead`, `Dialog`, `Banner`, `Spinner`, `Button`, `Toast`.
- Open forms in a `Drawer` (`purpose` form) from the header action or the record's `Edit` action; never inline in the page. Use `Dialog` only for forms of one or two fields. Edit opens with the current revision's values and says which revision it changes.
- Mark only the exception (`defaultOptionality`). Field help states the rule (`UTC, first excluded date`), not the field name again. Conditional fields appear only once their condition is met. People fields use the member picker (pattern 9), never an ID input.
- Validate on blur and on submit; tie each message to its field with `FieldStatus`; on submit move focus to the first invalid field. Server errors that belong to no field go in an error `Banner` at the top of the drawer. The footer holds the primary submit and `Cancel`; a disabled submit says what is missing in supporting text beside it.
- 1440 px: drawer on the end side, the list stays visible behind it, at the Astryx default width or `"50%"` for a form with a paragraph-length field, a record picker or a stepped form; no pixel or rem width. 360 px: the drawer fills the width; the footer stays pinned.
- States: submitting disables the footer and shows a spinner in the submit button; success closes the drawer, shows a `Toast` and selects the saved record; denied and conflict (`The record changed since you opened it`) keep the user's input.
- Focus: focus starts on the first field; Escape and `Cancel` close with a confirm only when input changed, and return focus to the opener.
- Reference: none yet (current forms render inline); first built by IAN-58.

### 3. Multi-step setup and first run

Use for installs, connector setup, framework activation and starter programs.

- Components: `Stepper`, `Step`, `Section`, `FormLayout`, `Field`, `FieldStatus`, `Button`, `Banner`, `List`, `ListItem`, `Icon`, `Code`, `CodeBlock`, `EmptyState`.
- A page, not a modal: header, `Stepper` (horizontal at `>= 1024 px`, vertical at 360 px), one step's content, then `Back` and `Continue` in a footer row. Each step saves on `Continue`; reload resumes at the first incomplete step from server state.
- A flow that creates one thing at the end (three steps at most: new audit engagement, new applicability statement) is not a page. It is a stepped form drawer (`FormDrawer size="wide"`) with the `Stepper` in the header area and `Back` and `Continue` in the footer, and nothing is saved until the last step (1.7). Add starter controls is the one drawer with four steps (frameworks, controls, owner, a review of the result): it saves the activation at step 1, after a confirmation that says what activation does, and creates the controls at step 3. Only flows that save on each step and can be resumed are pages.
- Each verification step lists what was tested as rows with result text and icon (pattern 7) and the exact fix for each failure; `Continue` stays enabled when a failure can be fixed later, and the final step lists what is still open.
- The last step ends on a real destination (the configured view), never on a dead end.
- States: skeleton of the stepper and step body; denied for non-operators; a failed save keeps input and shows the error `Banner` inside the step.
- Focus: moving to a step focuses its heading; completed steps are reachable with `onStepClick`; future steps are not.
- Reference: none yet; first built by IAN-57.

### 4. Work queue and needs attention

Use for overdue, failed, expiring or unowned work across scopes, and for the Overview attention list.

- Components: `Table`, `MultiSelector` (kind, owner, scope), `SegmentedControl` (`Mine` / `Everyone`), `Link`, `Icon`, `Text`, `Pager`, `EmptyState`, and from `apps/web/src/ui`: `Person`, `DueText`, `DateText`, `CheckResultBadge`.
- One row per item: what needs attention (link to the record), why (time state or result per patterns 7 and 8), owner, governing date, and the record's own primary action as a secondary button. Order by urgency computed on the server: overdue, then waiting on you, then due soon, then by date, then undated; show the order in the header (`Most urgent first`).
- Home's Needs attention lists up to three rows in each open section, so a program issue is never pushed out of sight by a long overdue list. Program managers see the `Everyone` queue with owners; other operators see their own queue. The open audit request list is a card of its own. `All N open` (or `View all` when the total is not exact) opens My work in the same scope as the queue. Counts carry their denominator (`4 of 31 controls overdue`).
- `Mine` / `Everyone` is on My work.
- **My work's queue is a dense list (product owner, 16 Dec 2026).** Each urgency group is a `WorkGroup` (`src/ui/MyWorkLayout.tsx`): a muted band that stays at the top while its rows scroll, with the chevron that folds the group, a dot in the group's tone (danger for `Overdue`, attention for `Due today`, neutral otherwise), the title and the count (`5`, or `Showing 1–30 of 82` on a paged group); the group's select-all box sits in the band over the row checkboxes. A row (`WorkListRow`) is one 40 px line with no hairline between rows: the connector's mark or the glyph of its kind of work, the title, its source in secondary ink, then in fixed columns the kind (or the check result or connection health from its status family), the date, the owner's avatar and the `⋯` menu. An overdue row shows how late it is in the danger ink followed by its due date in secondary ink (`10 days late  6 Dec 2026`); the lateness never stands without the date. A row that stands for several failed checks of one account is titled by the connector, with the account beside it and the number of checks where a single record shows its date (`9 checks`). Below 640 px a row is two lines: glyph and title, then kind, date and owner; the source keeps a line of its own under the title, the band stops below the page's top bar, and the empty checkbox slot is given back to the title until a row is selected.
- Operator Home (`Page type="dashboard"`, 1200 px; "Focus" direction chosen 16 Dec 2026, summary band added by the product owner's choice the same day), in this order: the summary band at full width (`HomeSummary`), because "how do we stand" is answered before any list; then from 1024 px two columns (`HomeFocus`): the work queue (Needs attention) at the start as one card, most urgent group first, and beside it a rail of cards (`HomeCard`: a hairline frame on the surface, the title semibold on the card's own surface, no tinted bar and no rule under the title): the active frameworks with the people figures in the same card, the setup checklist, then recent activity. Then, at full width, `Get started` while a new workspace's setup is still open. Below 1024 px the columns are one, in the same order: the band (two tiles a row below 640 px), the work, then the rest. The source order is the reading order at every width. A Home card states one fact per line and no figure without its meaning: no bare totals, no badge that repeats its group's title. The header is `Home` alone, with no description and no primary button, because each row is its own action.
  - Summary band (`HomeSummary`, `HomeSummaryTile`): up to four tiles in one hairline frame with a hairline between them, each a quiet label, one figure with its unit and at most three quiet lines, which wrap rather than cut a fact; the tile's body is the link to the records counted. Every figure is a count with its noun, never a score and never a percentage. `Next audit`, when an open engagement has an upcoming date: the time left (`15 days left`, from the My work response's UTC day, `asOf`; the milestone date when that is not loaded), the engagement title, the named milestone (`Period ends 31 Dec 2026`), for members who can open it the review counts (`2 of 3 reviewed`) with the flagged items in the danger ink (`1 flagged`), and the audit's phases as a `PhaseTrack` with the current one named under it (`Audit period · 2 of 4`); the tile opens the engagement. Once the engagement's plan is read, the tile counts to the plan instead: the figure is the time left in the first phase whose work is open (`14 days left`), or, when a phase is late, how late it is in the danger ink (`7 days late`); the milestone line names that phase (`Audit period ends 31 Dec 2026`, `Evidence collection was due 10 Dec 2026`); the track draws every phase of the plan in its own state (done in gray 11, under way half filled, late in the danger fill, next; never the accent, which as Green would read as the checks' passed fill beside it), names the counted phase under it (`Evidence collection · 3 of 6`, always, since more than four names never fit) and says what starts next (`Next: Follow-ups from 29 Dec 2026`). `Overdue`, once the queue has answered: the late work's count in the danger ink, `1 due today` under it (`Nothing is overdue` instead of a zero); it opens My work filtered to overdue. The checks: the count that needs work is the figure with `of 1,329` (`Failed checks` in the danger ink; with none failed, `Insufficient evidence`; with neither, `Checks` and the passed count with `Every check passes`), the other results that have any on one line, never a zero (`Insufficient evidence 91 · Passed 967`, and `Not applicable` when present), `Checked 2 min ago` (`RelativeTime`) and one `StackedBar` of the results in the result tones; the tile opens Evidence filtered to the figure's result and `Open Evidence` under it opens all of it, for a member who can open Evidence. Before any check is recorded the tile says `No checks recorded yet.` with `Set up a connector`. `Audit requests`, for program management when an audit has open requests: `5 waiting`, the audit's title and `1 overdue` in the danger ink; it opens that audit's requests. A tile whose read has not answered or that the member may not see is left out; the band reads only the audit's request list itself, after the queue has answered, and observes the queue and the overview for the rest. The public demo has no band and keeps its `Checks` card.
  - Get started (pattern 3), at full width under the two columns, because its steps side by side need the width: only for a member who can rename the workspace and open the company profile and Members, and only while one of its three steps is open, each read from its record: the company profile has an open step, the workspace has no website, or the directory lists no one besides the administrator. It is drawn only once all three reads have answered, so a workspace that is set up never sees it, and a failed read leaves it out. Side by side on wide screens with the current step's sentence and action on one row under the steps; stacked on narrow screens with the action inside the current step. `Hide` is remembered on this device; Settings, Workspace then shows a `Get started` row with `Show on Home`.
  - Needs attention: the queue in sections as My work groups it, each a `RowSection` (its label and count as the trigger, chevron at the start): `Overdue`, `Due today` (`Due soon` when a due-soon window applies) `Connections` (a connection that needs a look), `Failed checks`, `Insufficient evidence` and `Auditor follow-ups` (each from the waiting group, so a folded section never hides a program issue) open; then `Waiting` and `Later` (upcoming and undated work) folded. The open audit request list is the summary band's tile, not a section. A section with no rows is left out. A section's count is its group's whole total less the issues listed apart; `Later` shows no count when the total of undated work is not known (program management's setup work is left out of the queue and only the first page of undated work is read), and an issue section shows none when the waiting group holds more than its first page, never a count that may be wrong. Each later open section lists what is left of the five, at least one row, and ends with `N more` for the rest; when only one row is left to due work, it is the due vendor certificate, else the due evidence request, else its first row; a folded section lists up to five when opened. A section that lists fewer records than it counts ends with `N more` (an `ActionLink` to My work filtered to that group, or to the issue's kind, or to Connectors). A folded section opens on arrival when the peek in the address is one of its rows. Rows are shared list rows (`ListRow`), no header row and no dividers. All sections are bands of one card (`HomePanel isFlush` holding `HomeGroup`s, a hairline between bands): `Overdue` with a danger rule down its start edge and its count in the danger tint, `Due today` with an attention rule and tint; each open band lists at most three rows and ends with `N more in My work`, never a link between rows. A row is the item's title (the whole row opens its peek, its form drawer or its record), one muted meta line with its kind and owner (at most three facts; a failed check shows its source's mark before the title and `MongoDB Atlas · account` as its meta, and a connection row has no meta line, because its band names the kind and neither belongs to a person), and at the end one urgency phrase on the title line with the date it counts from at the end of the meta line (`10 days late` in the danger tone with `Due 6 Dec 2026`, `Today` with `Due 16 Dec 2026`; `Due 2 Jan 2027`, `Waiting since 1 Dec 2026`; `Checked 3 Dec 2026` for a check or a connection, whose date is its latest run or health event). A row never repeats its group's state as a badge, and a relative phrase never stands alone. The title is one line from 640 px and at most two lines below it. The heading row's link names the exact open total (`All 194 open`) and goes to My work, whose `Everyone` view lists the team's late remediation tasks and evidence requests.
  - The rail's cards (`HomeCard`; the frameworks card under a region named `Coverage` that is read, not drawn):
    - `Frameworks`: each active framework as the Frameworks page lists it (`frameworkEntries`: SOC 2 once, its figure the sum of its active categories), as its mark and name (the link to it), readiness bar (the Frameworks page's bar: the met part in the success solid on the neutral track, named for a screen reader `9% · 3 of 33`), percentage and count (`77%`, `24 of 31 requirements met`), and at 0% what most of its unmet requirements lack.
    - `Policies acknowledged` and `Training completed`, lines of the frameworks card under the name `People` (`MeterList heading`, a hairline above it; one or two lines never get a card of their own, except where the frameworks card is left out), each shown when something is assigned: the count of the assigned ones done as the large figure (`6 of 10`, the link to Policies or People's trainings), then a `ProgressBar` whose value a screen reader reads as the same count, never a percentage. A figure whose read failed is left out; the setup checklist names the step that assigns it.
  - Setup checklist shows one `ProgressBar` (`Setup progress`, `3 of 9 stages done`). An unfinished company profile has its own row below the bar, separate from the stage count. By default, show the next unfinished stage only. Each `RowWithAction` shows the stage name, state and next action or who can take it. The heading action `Show all 9 stages` uses the number of available stages and reveals every stage in order, including completed stages, with up to three supporting facts per row. The URL fragment `#setup-stages` keeps the full list open across reloads and history navigation. `Show fewer details` restores the compact view. Counts come from workspace records. A step with nothing to count stays open. Unavailable steps and stages with no available steps are excluded. Only members with program management see the checklist. It disappears once all available steps are done. Skeleton rows follow the selected view while loading, unless the last read showed a complete workspace.
  - Recent activity: the five newest events under day labels (`Today`, `Yesterday`, `12 Dec 2026`; `RowGroup`), one row each: a sentence that starts with a name (`Priya Shah approved Access control policy, revision 4`) with its time at the end, in the viewer's zone (`19:40 UTC`, `22:40 GMT+3`), and `View all` to the activity log.
  - The program scope analysis lives in each scope entry's peek on Settings › Program scope; the GitHub schedule and recorded coverage live on the GitHub page (Home keeps them only for a member who cannot open that page).
- 1440 px: My work's dense list; Home's work card in the start column. 360 px: each row stacks title, then kind, urgency and owner.
- States: skeleton rows (as many as Needs attention last listed on this device, at most its most rows: three of each open section); denied for roles without the queue; failure keeps the last list and its load time; empty is one quiet line where the first row would be (`Nothing is waiting for you.`), with the next step as an inline link at its end where there is one (`No active framework. Activate a framework`); a missing owner is itself a row (`No owner`), never a blank cell. A new workspace's Home has one `EmptyState` per fact: an empty queue names what is watched, and empty coverage offers `Activate a framework` and, with no connector, `Connect GitHub` as the first-run setup (pattern 3), not warning cards.
- Focus: completing an action from the queue removes the row and moves focus to the next row's title.
- Reference: `apps/web/src/overdue-evidence/` (single kind, no filters); the cross-scope queue: none yet, first built by IAN-84.

### 5. People and member tables

Use for workspace members, the people directory, handovers, leavers, onboarding and training.

- Components: `Table`, `Avatar`, `Text`, `Code`, `TextInput`, `MultiSelector`, `Pager`, `MoreMenu`, `Drawer`, `DateText`.
- Columns: name (`Avatar` initials, display name, email as supporting text), role in plain text, source (identity provider or manual), status per pattern 7 (active, ended), last relevant date. Member IDs appear only in the detail, in monospace with copy.
- The people directory (People tab) is a one-column list grouped in sections by what each person owes: Overdue and In progress open, Complete, Nothing assigned, Excluded and Left folded behind their count. A row's supporting line is department (the email when there is none), role and source; its end names what is overdue or the progress. The email stays in the peek and in search.
- Row actions (`Change role`, `Hand over work`, `Remove`) live in a `MoreMenu`; `Remove` and `Revoke` follow pattern 11. The current user's row says `You` and cannot remove itself.
- 1440 px: full-width table inside the register layout (pattern 1), the person in a peek over it (section 1.2). 360 px: name and role on the first line, status and date as supporting text; the `MoreMenu` stays at the row end with a 44 px target.
- States: skeleton rows; denied for roles that cannot list members; failure keeps the last list; an empty directory names the identity provider sync or `Add person`.
- Focus: after a role change focus returns to the row's `MoreMenu`; after removal, to the next row.
- Reference: none yet; first built by IAN-79.

### 6. Role start screens

Use for what an auditor, tester or participant sees after sign-in.

- Components: `AppShell`, `TopNav` (tester and participant) or the workspace rail, `Heading`, `Text`, `List`, `ListItem`, `Link`, `Button`, `EmptyState`, `Banner`, and from `apps/web/src/ui`: `PageHeader`, `Person`, `DueText`, `DateText`.
- Start on the role's own work, not on Overview: auditor (`/audits`), the engagements they are invited to with workspace, period (`1 Jan–31 Dec 2026`), access end and the counts that need them (`12 items to review, 2 follow-ups answered`); tester (`/findings`), their assigned findings, oldest first, with due date and status; participant (`/tasks`), the policies, requests and training assigned to them. Each list item names the action (`Review`, `Record report`, `Acknowledge`, `Upload`, `Start`, `Respond`) and its due date (pattern 8).
- Each role's Home has the operator Home's order (pattern 4): coverage as counts with denominators (`Reviewed 31 of 43 items`, `3 open, 1 waiting for retest, 9 closed`, `Acknowledged 6 of 8 policies`), then the queue, then recent activity (answers to the auditor's follow-ups, newly pinned evidence). A role with one view has no sidebar: the tester and participant use `TopNav` with the workspace name, their view and the account menu. The participant's Home has no workspace ID bar.
- Show who invited them and the workspace name; never show workspace-wide counts the role cannot open.
- 1440 px: a single reading column with a sidebar only when the role has more than one view. 360 px: the same column; actions full width.
- States: skeleton of the list; failure keeps the last list with `Retry`; denied never applies to a role's own start screen. One `EmptyState` per empty fact: it says what will arrive and who sends it (`No audits yet. Northwind Payments invites you to an audit here.`, `Your compliance team assigns policies here`) and offers `Sign out`; expired access shows a warning `Banner` naming the end date and the inviting operator.
- Focus: after sign-in focus lands on the page heading; completing an item returns focus to the next open item.
- Reference: none yet (current reviewer and participant screens are empty dead ends); first built by IAN-128.

### 7. Status vocabulary

Every status is a word with, at most, a small mark, readable in greyscale. The seven forms (On, Plain, Done, In progress, Attention, Failure, Badge) are defined in 2.1 and the seven families and their states in 2.2; this pattern applies them. Quiet by default; warning only where someone must act or the evidence is insufficient; error only for failures. Done, Attention and Failure are the check, warning and error glyphs, In progress is the `StatusDot` and On the check badge: each has its own shape and tone, and none takes the accent.

- Every state is a chip in one of two weights (2.1); placement follows 2.6. Reviewer disposition is a `DispositionText` chip, not a `Token`.
- Not applicable is a neutral result: it counts as neither passed nor failed, and totals that list passed and failed list it on its own.
- A check with a single source shows that source by its own noun (repository, Google Workspace tenant) and the connector's health, without a coverage count; the count applies only to checks with more than one source.
- Dispositions and lifecycle are never loud unless 2.2 gives them Attention. The product does not judge an auditor's conclusion: only a conclusion that went well takes Done, and `Exception noted` and the other conclusions 2.1 lists are Plain. Revoked and retired are plain states, not failures.
- Use one form per kind of state across the product (2.4); do not reuse a result mark for a lifecycle state. No palette colours: green is the success check only, and there are no orange, teal, blue or purple statuses.
- 1440 and 360 px: the same form at both sizes; a status never truncates and wraps under the title on narrow rows.
- States: while loading, reserve the status width with a `Skeleton`; unknown or denied facts read `Not available`, never a guessed state; a failed refresh keeps the last status with its load time.
- Focus: statuses are text, not controls; a `StatusDot` tooltip is reachable from its labelled row, never the only place the meaning appears.
- Reference: check result badges in `apps/web/src/evidence/`; the other families: none yet as written here, first built by IAN-124 (one badge set), IAN-58 (health) and IAN-62 (lifecycle).

### 8. Time states and timestamps

Use wherever a date governs work.

- Components: `DueText`, `DateText`, `Icon`, `Text`.
- States: Due soon · neutral, clock icon; Waiting since (work that waits on a person and has no deadline, such as an exception decision) · neutral, clock icon; Overdue · warning; Expired · warning; Stale (evidence older than its collection schedule) · warning; Period ended · neutral. The server computes the state against its clock and a documented setting; the web renders the result and never recomputes it.
- Text pairs the state with the date: `Overdue · due 28 Nov 2026`, `Waiting since 3 Dec 2026`, `Expires 14 Jan 2027`. Do not use relative phrases alone.
- A statutory clock (a data subject request's queue state, `DsrQueueStateText`) is a status of the record, not a date cell, and its marks rise with the clock: On track · neutral, clock icon; Due soon · warning; Overdue · error, a missed legal deadline; Closed on time · done; Closed late · neutral, a past fact nobody can act on that keeps the word "late".
- Timestamps: one concise form in body text and tables, in the viewer's zone with the zone named, `3 Dec 2026, 05:48 GMT+3` (`DateText` with a time; UTC in its tooltip), dates alone as `3 Dec 2026`. The element carries the full recorded ISO value in `dateTime`; never print seconds or microseconds, in body text, tables, detail views or evidence observations.
- 1440 px: state and date share the governing-date column. 360 px: state and date wrap to their own line under the title.
- States: a missing date reads `No due date` (or `No review date`), never blank; loading, denied and failure follow the host pattern.
- Focus: statuses and dates are text, not controls; the visible text alone must carry the state and the date.
- Reference: Overview ledger timestamps (`apps/web/src/WorkspaceOverview.tsx`); time states: none yet, first built by IAN-84.

### 9. Member and record pickers

Use to choose a person (owner, reviewer, assignee) or records (evidence, samples, controls) for another record.

- Member picker: `Typeahead` with `hasEntriesOnFocus`, results showing display name, role and email; the chosen person shows as name with a clear control. Only eligible members are offered; ineligible ones appear disabled with the reason (`Already the operator`).
- Record picker: a `Drawer` with `TextInput` search, `MultiSelector` filters, a `Table` with `CheckboxInput` per row, and a tray of selected items as removable `Token` chips (the only use of `Token`) with a count and limit (`3 of <limit> selected`). Row warnings come from the server (`Outside the audit period`) and show as warning text with icon in the row and in the tray before submit.
- One primary button on the screen: `Add 3 records` in the drawer footer; per-row select buttons are not used.
- The tray is in the drawer footer above the button, so it never covers the form. It is one line of tokens and, whenever they do not fit one line at any width, it collapses to its count (`12 of 50 selected`), which expands into the list. 1440 px: drawer about half the viewport. 360 px: full-width drawer.
- States: skeleton rows; `No records match`; denied and failure inside the drawer; selections survive paging and filtering.
- Focus: Space toggles a row; Escape closes the drawer and returns focus to the field that opened it; removing a tray item focuses the next item.
- Reference: `apps/web/src/assignment-members/` (member choice); record picker: none yet, first built by IAN-112.

### 10. Bulk actions

Use when the same action applies to many rows: reassign, acknowledge reminders, revoke access, mark reviewed.

- Components: `Table` selection, `TableSelectionToolbar`, `Button`, `MoreMenu`, `AlertDialog`, `Toast`, `Banner`.
- On a wide screen with a fine pointer the row checkboxes sit inside the row, in its fill, before the title (a slim column, so the title starts 44 px into the row) and show on hover, focus or once a row is selected (4.3); the header checkbox shows once a row is selected, and on its own focus.
- Selecting rows shows the `TableSelectionToolbar` above the table with the count, actions and `Unselect all`; rows picked on one server page stay selected on the next, and only a register that can act on every row its filters match offers `Select all <n> matching` (below).
- A bulk action takes at most one page of rows (`BULK_SELECTION_MAX`). Select all and a Shift-click range select only as many rows as the limit leaves, the count says `<n> selected, the most at once`, and at the limit the other rows' checkboxes are disabled. The header checkbox follows the rows on screen: checked when every one is selected, mixed when some are, and disabled once the limit is reached while a row on screen is still unselected. The selection is kept by id across pages, searches and filters; only `Unselect all`, a finished action or a changed session empties it. `useBulkSelection` (`apps/web/src/ui/layout`) holds this; the Controls and Vulnerabilities registers use it, and the Vendors and Incidents registers through `useOwnerBatchSelection` (`apps/web/src/controls`), which adds `Reassign owner`, its dialog and the notice for skipped rows.
- Where a register can act on every row its filters match (the evidence register), selecting every selectable row of the page offers `Select all <n> matching` in the toolbar, and once taken it reads `Select only this page`. The action then sends the filters and `<n>`, not ids, and runs one page of rows per call until none remain: each call names how many rows it still expects and the fingerprint of the rows the previous call left, and the server reads the filters again in its transaction, refuses when it counts another number, finds other rows, or finds a row before the last call's that the run would pass over, and skips the rows it may not change. The dialog's button names `<n>`; while a run takes more than one call the dialog shows `<done> of <n>` in a `ProgressBar`. A run that stops part of the way says how many rows changed, and offers `Continue` only when sending the same call again can succeed (no answer arrived, or the server failed); a refusal ends the run, and the next try starts again from the count the register reads now. A call whose answer never arrived says the outcome is unknown and reads the register again. Leaving the screen or changing its filters or page stops the run before its next call.
- Every bulk action confirms with the count and the consequence; destructive ones follow pattern 11. Results report per item: `<n> updated, <m> skipped` with a `Banner` listing skipped rows and reasons.
- 1440 px: the toolbar replaces the filter row while rows are selected. 360 px: the toolbar sticks to the bottom of the viewport with the count and one action plus a `MoreMenu`.
- States: actions are disabled with a busy label while running; rows the user cannot change are not selectable and say why; denied hides the action; a failed request changes nothing and keeps the selection.
- Focus: the toolbar is reachable right after the table header; after the action, focus returns to the table and the result is announced.
- Reference: none yet; first built by IAN-72.

### 11. Confirmation and destructive actions

Use for revoke, remove, retire, reject, delete and any action that cannot be undone, including Revoke engagement, Deactivate framework and Withdraw access.

- Components: `MoreMenu`, `Section`, `AlertDialog`, `TextArea`, `Button`, `Toast`.
- Destructive actions live in a `MoreMenu` or a separated `Danger zone` section at the end of the detail; never beside export, edit or other routine buttons. The menu item is the only place error red appears before the dialog.
- The `AlertDialog` names the record and the consequence (`Revoke access to Synthetic November release audit? The reviewer loses access now. Recorded dispositions stay.`); the confirm button repeats the verb. Where a reason is recorded, the dialog holds the one reason field.
- 1440 px: the `MoreMenu` sits before the header's primary, which is last in the row; 360 px: it stays on the title line beside the heading with a 44 px target, and the dialog fits the width.
- States: the confirm button shows a busy label while running; denied removes the item from the menu; a failure keeps the dialog open with an error `Banner` and `Retry`.
- Default focus is on `Cancel`; Escape cancels; after confirming, focus moves to the record heading and a `Toast` confirms.
- Reference: the revoke `AlertDialog` in `apps/web/src/audit-engagements/EngagementDetailSheet.tsx` (its trigger must move into a `MoreMenu`); full pattern: none yet, first built by IAN-79.

### 12. One-time secret display

Use for tokens, invite links and signing secrets shown once.

- Components: `Dialog` (`purpose` required), `Banner` (warning), `InputGroup`, `TextInput` (read-only, monospace), `IconButton` (copy), `CheckboxInput`, `Button`.
- The dialog says the value is shown once, shows the full value without truncation, a copy control named `Copy <secret name>`, and `I stored this <secret name>` that enables `Done`. The value never enters a URL, log, toast or later view; afterwards only its name, creator, creation time and a non-secret hint remain.
- 1440 px: centered `Dialog` sized to the value. 360 px: the value wraps; the copy control stays beside it.
- Loading: the dialog opens only once the value exists; the opener shows a busy label meanwhile.
- States: a failed creation shows the error and no partial value; denied for roles that cannot create secrets.
- Focus: focus starts on the copy control; the dialog cannot be dismissed by Escape or scrim; `Done` returns focus to the opener.
- Reference: none yet; first built by IAN-83.

### 13. Export and handoff

Use for downloads of evidence, handoff packages and restricted exports.

- Components: `Button`, `Dialog`, `FormLayout`, `CheckboxList`, `CheckboxListItem`, `DateRangeInput`, `Banner`, `Spinner`, `Link`, `Code`, `IconButton`.
- `Export` is a secondary button in the page header (primary only when export is the view's purpose). A `Dialog` states what is included (scope, period, record count), what is redacted or excluded, and offers only allowed options.
- The export carries the auditor-decision wording of the page header rules; its header and file name never claim compliance. After creation show the file name, size, created time and digest (truncated with copy) and how to verify it offline.
- Long exports show progress text and stay downloadable from the record when ready.
- 1440 px: centered `Dialog`; 360 px: the dialog fills the width and the options stack. Loading: options show a `Skeleton` until the server returns what is allowed.
- States: empty scope disables export with the reason; denied hides the action; failure keeps the dialog with an error `Banner` and `Retry`.
- Focus: focus returns to the `Export` button after the dialog closes; the ready file's link receives focus.
- Reference: `Download evidence` in the Evidence header; handoff package: none yet, first built by IAN-114.

### 14. Framework requirement tree and gap view

Use to show a framework's requirements, the controls mapped to them, and requirements with no control.

- Components: `RequirementOutline` (`ui/layout`), a quiet `Selector` named `Status` (`No control` / `Mapped`; cleared, every requirement shows), `TextInput`, `Text`, `Icon`, `Link`, `ProgressBar`, `MetadataList`, `Table`, `Button`, `EmptyState`.
- **The requirements are an outline of sections that fold, never a tree with guide lines.** `RequirementOutline` draws a section as a heading with a chevron, its code, its title and the number of requirements it holds (a requirement that holds others counts itself and keeps its status), and a requirement as one line with its code in a column of its own (secondary ink) before its title. No level is drawn as a vertical rule and no rule separates sections; what a section holds steps in once, and the codes carry the rest of the depth. Top sections are semibold, the next level medium, deeper ones quiet labels. The list opens on its first section with the others folded, so a long framework starts as an overview; the sections that hold the open requirement open with it, a search or filter opens every section that still has a match, and the sections a person opened stay open while the page lives. The outline header offers `Expand all` until every section is open, then `Collapse all`. In a column narrower than 30rem the code leads the title's first line and the status sits under it. The framework preview (`InactivePackPreviewBody`) uses the same outline without statuses. Never import Astryx `TreeList` anywhere in the web app (lint).
- Each requirement node shows its reference (`CC6.1`), title and mapped-control count; requirements without a control show `No control` as warning text with icon; a mapped requirement shows its readiness (`Met`, `Met, due soon`, `Not met`, `Not applicable`) per pattern 7.
- Under the facts strip, a `Readiness` region states the one rule it counts by and shows the framework's figure as the bar Home's framework tile draws (`ProgressFigure`: `Requirements met`, the bar, `77% · 24 of 31`), how the other requirements stand (`5 due soon · 2 not applicable · Requirements not met (7)`) and four parts as counts in a `MetadataList`, horizontal from 768 px and stacked below it: controls with current evidence, checks passing, policies in force, evidence documents collected. Each part links to the list of exactly what it is missing, which replaces the Requirements section until `Show requirements`; the open list's link is marked current. Below 768 px a list row keeps three layers: its title, one supporting line, then its status with the requirements it holds back. The `Requirements` section that follows holds its heading row, the search and filters, and the tree.
- The mapped controls table adds each control's owner and its evidence today: freshness, then its pinned checks with a badge only on Failed and Insufficient evidence.

| Region | 1440 px | 360 px |
| --- | --- | --- |
| Header | Framework name, one supporting line under it (what the pack is adapted from, its edition and licence, and a `Licence note` link that opens the full licence and source notes in an `InfoDrawer`), version, `Map control` primary | Same, action full width |
| Filter row | Search + `Status` menu, one row | Stacked |
| Tree | Left column, about two fifths | Full width |
| Requirement detail | Right column: text, the levels the pack's source gives the requirement (a horizontal `MetadataList`, only when it gives any), mapped controls `Table`, cross-mapped requirements | Replaces the tree; `Back to requirements` |

```text
1440: [Header .................................... Map control]
      [Search requirements      ]  [Status v]
      [Tree: CC6 > CC6.1 (2) ...  ] [CC6.1 Logical access    ]
      [      CC6.2  No control    ] [Mapped controls table   ]
360:  [Header] [Filter] [Tree]  -> select -> [Back] [Detail]
```

- States: tree skeleton; a framework with no pack activated shows the activation step (pattern 3); shared denied and failure.
- Focus: every heading and requirement is a button in tab order; Up and Down also move between them, Right opens a folded section and Left folds an open one, Enter opens the detail; the selected requirement is in the URL; Back returns focus to its node.
- Reference: `apps/web/src/framework-packs/` (header strip with the counts and the primary `Map control`, `Map control` also on the requirement being read, `Map` on each unmapped citation).

### 15. Calendar-period evidence view

Use to show whether recurring evidence exists for each interval of an operating period.

- Components: `Table`, `Text`, `Icon`, `DateText`, `DateRangeInput`, `Selector` (interval source), `Link`, `Banner`.
- Rows are controls or collection sources; columns are the intervals defined by each source's schedule (a documented setting). Each cell shows coverage text and icon per pattern 7 (`Covered`, `Not covered`, `Not assessed`) and links to the evidence for that interval. Intervals outside the audit period are not shown.

| Region | 1440 px | 360 px |
| --- | --- | --- |
| Header | Period (`1 Jan–31 Dec 2026 UTC`), source selector | Period, selector below |
| Grid | Sources by intervals; table owns horizontal overflow; first column sticky | One source at a time: list of intervals with coverage |
| Cell detail | `Drawer` with evidence for the interval | Full-width `Drawer` |

```text
1440: Source          | Jan     | Feb         | Mar     | ...
      GitHub approval | Covered | Not covered | Covered |
360:  [Source: GitHub approval v]
      Jan  Covered / Feb  Not covered / Mar  Covered
```

- States: skeleton grid; a period with no evidence names the first collection setup; shared denied and failure.
- Focus: arrow keys move between cells; Enter opens the cell drawer; closing returns to the cell.
- Reference: none yet; first built by IAN-94.

### 16. Notification settings

Use for which events reach each member and how, the workspace's defaults for members, and the workspace's channels and delivery log.

- Components: `Region`, `SettingRows`, `SettingRow`, `Switch`, `Selector`, `Actions`, `DiscardChangesDialog`, `Banner`, `Toast`, `RegisterTable`.
- Each region's rows are one bordered group (`SettingRows`); the region's title and description sit above the box, never inside it.
- Each member sees one row per kind of event their role can receive (`Assigned to me`, `Approvals`, `Reminders`, `Auditor follow-ups`, `Failed checks`, `Connector health`, `Audit access`), with a one-line description and, at the row's end, one control per channel: a `Switch` for the in-app inbox (`In the app`) and a `Selector` for email (`Email as it happens`, `Email in the digest`, `No email`). What applies without the member's own choice carries `(default)`. A `Digest` region holds the digest's cadence (`Daily`, `Weekly`, `Off`), its schedule in the row's description. Kinds of events a role cannot receive are not listed. Email and the inbox are the two channels a member chooses; webhooks, Slack and Teams are the workspace's, set by administrators.
- The page is one form: changes wait until `Save changes` (primary, end-aligned under the last region, disabled while nothing changed), beside `Discard` and an `Unsaved changes` status once something changed. Saving reports with a `Toast` (`Notification choices saved`); a failed save keeps the edits and says so in a failure toast. Leaving the page, or closing the tab, with unsaved changes asks first (`DiscardChangesDialog`, 1.6).
- `Defaults for members` (administrators) is its own form with its own `Save changes` (`Defaults saved`).
- Administrators also see the channels with their health text (pattern 7), the reminder settings and the delivery log, whose rows name the choice that caused each message to a member (`As it happens, member's choice`; a message the member turned off is listed as not sent, `Turned off by the member`).
- The account menu holds `Notifications`, which opens this page, for every member who has it.
- Every email to a member ends with a link to this page and a `Turn off these emails` link (with the `List-Unsubscribe` and one-click headers mail apps use). That link opens a page outside sign-in that names the kind of email and changes nothing until `Turn off these emails` is pressed; it turns off email for that kind only, never the inbox. The link needs the server's encryption secret; without it, emails carry only the settings link.

| Region | 1440 px | 360 px |
| --- | --- | --- |
| Your notifications | One event per row, its `In the app` switch and email `Selector` at the row's end | The controls under the event's text, the switch first |
| Digest | One row, cadence `Selector`, then `Save changes` | Same, stacked; `Save changes` full width |
| Defaults for members (administrators) | As Your notifications, own `Save changes` | As Your notifications |

```text
1440: Assigned to me                     (o) In the app (default)  [Email as it happens (default) v]
      Evidence requests, tasks and policies given to you ...
                                                       Unsaved changes  Discard  [Save changes]
360:  Assigned to me
      Evidence requests, tasks and policies given to you ...
      (o) In the app (default)
      [Email as it happens (default) v]
```

- Inbox (`/inbox`, beside Search in the rail's heading row): a `register` page of `ListRow`s, newest first, in sections that fold (`RowSection`, 4.3): `New` holds every unread event and counts them as the rail does, then read events go by the day they happened on in the viewer's own time zone, `Earlier today`, `Yesterday` and `Older`. The first section starts open (`New`, or the newest day when nothing is unread) and the others start folded. A row is the event's line as the title (bold and marked `New` while unread), its kind as the meta line, and the time in the end slot (`RelativeTime`: `8 min ago`, `3 h ago`, `2 d ago`, then the date; the exact time is its title). The row is the link: opening it marks it read and goes to its record. The failed checks of one collection run are one row, `N checks failed`, that opens the failed results and marks each of them read, with a `Show checks` button that lists them under it; the row sits in `New` while any of its checks is unread and otherwise under the day of its newest check. `Mark all as read` is the page's one action while anything is unread; `Show older` loads the next 30 and opens the sections they land in. Empty: `Nothing here yet. Events you chose to see in the app will show here.`, with a link to this page. Items are kept 180 days.
- States: skeleton line per region while loading; a region that fails to load shows its own failure with Retry and leaves the rest of the page working; denied hides the administrator's regions for everyone else.
- Focus: each control is labelled with its event and channel (`Failed checks: in the app`, `Failed checks: email`; the defaults add `by default` / `default email for members`); focus stays where it was after a save.
- Reference: Linear's notification settings (one row per event, a control per channel) and inbox (kept beside Search rather than as a rail row, so the rail still fits at 1440 × 900).

### 17. Activity log

Use for the workspace activity, a record's Activity tab and sign-in and export trails.

- Components: `Table`, `TextInput`, `MultiSelector` (actor, action, record type), `DateRangeInput`, `Pager`, `Link`, `DateText`, `Text`, `Code`, `EmptyState`.
- Each row: the action as a short label (`Signed in`) in the row's ink, over the record as a link, with the actor by name and the time on one muted line at the row's end, and details behind a `Collapsible` when an event carries changed values. No header row sits over the rows; the column names stay for screen readers. Newest first, server paged, filters in the URL.
- 1440 px: the action over the record, and who did it and when at the row's end. 360 px: the action, then who and when, then the record, stacked; details collapse.
- Loading: skeleton rows in the same columns; paging keeps the filters.
- States: empty names the filters in effect; denied for roles without activity access; failure keeps loaded pages.
- Focus: filters precede the table; opening a record from the log and returning restores focus to the row.
- Reference: `apps/web/src/activity/` (no filters); full pattern: none yet, first built by IAN-80.

### 18. Connection page

Use for one connector's own page once it is connected. Setup before that is pattern 3. A connector the server is not set up for shows `NotSetUp` (4.5).

- Components: `PageHeader`, `Mark`, `ConnectorHealthText`, `MetadataList`, `Region`, `Table`, `CheckResultBadge`, `DateText`, `MoreMenu`, `Dialog`, `Banner`, `EmptyState`.
- Header: the title carries the connector's `Mark` (`lg`), with its connection health beside the title; no description line (4.7); no primary; `Run again` as a secondary action (`Run now` before the first run); a `MoreMenu` with the links that leave the page (`Open Workspace settings`, `Manage connectors`) and `Disconnect` (pattern 11).
- Facts: one horizontal `MetadataList` of at most five facts, in this order: what is connected, by the provider's own noun (organization, account, tenant, workspace, or a count of projects, subscriptions or domains); `Schedule`; `Latest run`; `Next run`; then at most one fact of the connector's own.
- Schedule is a fact, not a section. While it is off, `Enable schedule` is a visible secondary action in the header. Once it is on, `Edit schedule` is a `MoreMenu` item that opens a `Dialog` with the interval field alone, and `Disable schedule` is a `MoreMenu` item.
- Sections, each a `Region` whose own action sits at the end of its heading row:
  - `Tests`: a `Table` with one row per test this connector runs: the test's title (a link to the test's peek), its latest result (`CheckResultBadge`) and when it was checked. Before the first run each row reads `Not run`.
  - What the connector reads, where there are several (projects, subscriptions, repositories, domains, administrators), under the provider's noun in the plural: a `Table` with one row each, its own latest state, and a row `MoreMenu`. The section's action adds one (`Add domain`).
  - `Access`, where the connection holds named permissions: each permission and whether the latest run held it.
- One notice at most: a single `Banner` for the most pressing problem (disconnected, the last run failed, a permission is missing), under the header.
- No `Card` and no frame inside a frame. 360 px: the facts stack, each table stacks as a register row, and the header's primary is full width under the title.
- States: the page's `Skeleton`; a failed refresh keeps the last result with its load time and `Retry`; denied for roles that cannot open connections.
- **Example workspace (17 Dec 2026).** The example connects no real account, so every connector's page shows `ExampleConnectorSummary` (`connectors/`) as its content, and it is laid out as the connected page: health beside the title, the one notice (`Example data`), the facts in the Properties panel, each through `PageSlot` (`ui/layout/PageSlot.tsx`), then one `Tests` card: the title with the count (`6 tests`) and `Open on Tests`, no description; a `SegmentedBar` of the latest results with its legend; then the tests as one compact table (`RegisterTable kind="log"`, 18 Dec 2026): `Test`, `Result` and `Checked`, worst result first (failed, insufficient evidence, not run, passed), every row with its result mark. The title drops the connector's own name from its start (`Sensor coverage of managed computers`, not `CrowdStrike Falcon sensor coverage…`), because the page title says it once; `Checked` is how long ago (`RelativeTime`, the exact time as its title); the title opens the test on Tests. On a narrow box a row stacks to the title over its result and time.
- Reference: the Microsoft Entra ID connection (IAN-69) for the facts and the schedule; the whole pattern: none yet.
