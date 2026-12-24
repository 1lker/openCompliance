# Panels, pages and forms

Where a record opens, how panels, drawers and dialogs behave, the URL, keyboard and focus. The guide in [DESIGN.md](../../../DESIGN.md) comes first: where a line here disagrees with it, the guide wins.

## 1. Interaction model

### 1.1 The four surfaces

| Surface | Astryx | Use it for | Never for |
| --- | --- | --- | --- |
| **Peek** | `Drawer hasScrim={false}`, end side | Looking at one record from a list, a queue or a link inside another record | Forms; long text that is read in full |
| **Form drawer** | `Drawer purpose="form"` (modal) | Every create and edit, and every picker of several records | Showing a record |
| **Page** | route + `PageHeader` + tabs | Heavy records, long reading, setup that saves step by step | A record you only glance at |
| **Dialog** | `AlertDialog`, or `Dialog` with one reason field | Confirming something destructive or hard to undo; a form of one or two fields; the one-time secret (pattern 12); export options (pattern 13) | Anything reversible; any success message |

**One rule for the dim behind a side panel** (product owner, 17 Dec 2026). A panel that takes input and must be finished or cancelled (`FormDrawer`: every create, edit and picker) is modal and dims the page with the soft scrim (`--color-overlay` at 60%, `ui/overlay/panel.css`). A panel that only shows something (`PeekPanel`, `InfoDrawer`) never dims: the list behind it stays live, so the next row can be opened without closing the panel. A dialog dims with the full `--color-overlay`. A form drawer, a dialog or the command menu over Settings dims Settings softly, since both are the same colour (60%; 40% for a dialog in dark mode); a dialog over a form drawer there replaces the drawer's dim. Dialogs, Settings and the command menu stand in the middle of the window, both ways (24 Dec 2026). Every panel and dialog casts `--shadow-high`. No screen sets a scrim or a shadow of its own.

The Astryx Drawer doc names the peek use directly: the "click a table row, see its details" pattern, with `hasScrim={false}` "for master-detail flows". **A press outside a panel cancels it** (product owner, 18 Dec 2026): a press on the dim beside a `FormDrawer` or `FormDialog` closes it as `Cancel` does (Astryx `purpose="info"`), so typed input still asks before it is discarded; a press on a quiet spot of the page beside a `PeekPanel` or `InfoDrawer` (not a link, a control, a row or another layer) closes it (`useCloseOnOutsidePress`). A confirmation (`ConfirmDialog`) still waits for a button.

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

A **split** (list and detail side by side) exists on two screens, where comparing is the task. They are both built from one wrapper, `SplitView`.

| Screen | Left | Right |
| --- | --- | --- |
| Audit evidence review (`/audits/$auditId/evidence/$itemId`) | Pinned items | The item and its disposition |
| Framework requirement tree (`/frameworks/$frameworkId`, pattern 14) | Tree | The requirement |

Findings, Program scope, Documents, the Engagements list and Evidence checks (product owner, 18 Dec 2026) lose their splits and become list plus peek.

**Links between records** (a mapped control inside a requirement, a treatment control on a risk, a check on a queue row) open that record's peek over the current screen. They never navigate away. Only one peek is open at a time; a link inside a peek replaces its content.

Below 1024 px the peek fills the width, because beside it only a strip of the list would remain. From 1024 px the peek sits beside the page, and the page gives it its width (product owner, 18 Dec 2026): while a peek is open the page frame ends where the peek starts, so nothing of the list, its filters or the page's actions lies under the peek (`usePeekReservesPage`). The list narrows in one move with the peek (`--duration-medium`; at once under reduced motion); a column that still fits beside the peek only moves left. A tabs row that will not hold its filters at the new width gives them their own line as the peek starts to open, and the filter bar keeps folding into `Filters` on one line, so the list never jumps part-way. What stands above the list can grow when the page narrows (the filters' own line, two charts that stack): the page is scrolled by exactly that much while it moves, so the row the peek was opened from stays where it is, on open and on close. The decision follows the window: it is taken again when the window is resized with a peek open. A page that would keep less than 400 px beside the peek (1024 px with the rail open) is not narrowed: the peek lies over it, as before. Below 640 px a heavy record's title links straight to its page, so the user does not pass through two full screens.

Public guidance agrees on the split of duties, with one difference we accept on purpose:
- Primer: a right side sheet suits "quick previews in full-width pages"; it prefers a full page for create and edit forms. We keep forms in a drawer (approved pattern 2) because our forms are short and the list behind them is the context. The one long form, the policy editor, opens the drawer at `size="page"` (§1.6). https://primer.style/product/components/dialog/guidelines
- Atlassian: drawers suit secondary tasks while staying on the page, "should be used sparingly", and extended content should become a page. https://atlassian.design/components/drawer/usage

### 1.3 Peek anatomy

For test and evidence peeks, follow the spacious layout in [#1918](https://github.com/1lker/openCompliance/pull/1918). Start the body with the [result and its actions](pages.md#result-cards-and-actions), then use `PeekBand`, `PeekProperties` and `PeekDetails` for supporting information. Keep the footer for panel navigation such as `Open full record`. The general anatomy below applies to other record peeks.

One component, `PeekPanel` (`apps/web/src/ui/overlay/PeekPanel.tsx`), for every register's record peek. Standalone non-register read-only panels (licence notes, one-time setup instructions, export panels, receipt readers) stay on `InfoDrawer`. Both accept `size?: "default" | "wide"` and default to `"wide"` (§1.6). `PeekPanel` fills the width below 1024 px, `InfoDrawer` below 640 px. Below 640 px the only two buttons of an `InfoDrawer` footer share one row, as a form's do.

| Region | Content |
| --- | --- |
| Header (`DrawerHeader`) | Title (`<h2>` focus target, optional `mark`); optional subtitle (`<reference> · <kind>`); end content: `Previous` (`K`) and `Next` (`J`) ghost `IconButton`s with tooltips, optional `MoreMenu` (`headerEndContent`), and the single close control (`isBusy` blocks dismissal and stepping) |
| Body | Stacked `PeekBlock`s (optional `wholeTimes`): the untitled facts block first, separated by space; each titled block starts with a hairline and `--spacing-5`, its heading at the label step in semibold: lifecycle mark, vertical `Facts placement="peek"` (`placement="stack"` for wide or multi-line values), description as body-size `<Text color="secondary">`, then sections or tab summaries |
| Footer (`LayoutFooter`, end-aligned) | Rendered only when `footer` is passed: `Open full record` / `Open connection` (heavy records) and the record's one primary action; never duplicate the header's Close button. Below 640 px two text actions share the row according to §4.4; three or more keep the primary and move the other buttons into a `MoreMenu` named after the record (`Other actions for <title>`, apart from the header's record menu) |

A standard peek is one surface with titled sections (`ui/overlay/panel.css`): the facts (`Facts placement="peek"`) open it as `Properties`, label over value in two columns (one in a narrow panel), and every titled `PeekBlock` follows under its own 16 px heading. Space tells the sections apart: no card, no band, no line, and headings, labels and values share the panel's edge (product owner, 22 Dec 2026). Never put a `Section` or `Card` around a section.

#### File preview

A record that holds an uploaded file shows the file itself, not only its name, so the reader can see which file it is and whether it says what it should before relying on it (`FilePreview` in `apps/web/src/ui/preview`).

- In the peek, a `Preview` section comes right after Properties. The newest stored version sits on a tinted stage of at most 22rem: the top of the first page of a PDF, the first rows of a sheet, the first lines of a text file, the first paragraphs of a Word file, the first slides of a presentation. What does not fit fades out at the bottom, so the versions and details below stay in reach. The current file is named once, on its version row. Only when retention deleted the current file, so that an older version shows, does the preview name that version over it: the file name on its own line (a long generated name wraps), with its type (`PDF`, `Excel workbook`, …) and version under it. On the document's own page the name always stands over the file.
- `Full screen` (secondary, with its icon) sits in the stage's bottom corner. It shows while the pointer is over the file or the button has keyboard focus, and always on a touch screen, which has no hover. There a short file ends above the button, so the button never covers its words. A click anywhere on the stage opens the same full screen; that target is pointer-only, so keyboard users have one tab stop for it, the button.
- Each version row names the file, then its type (`PDF`, `Excel workbook`; `File` for a type the app does not preview), version and size, with `Preview` and `Download` under the name, so a long file name keeps the row's width.
- The panel reads the file only once the reader has stayed on a record for 400 ms, so stepping through the list with the arrow keys does not download every file on the way.
- Every version row keeps `Download` and gets `Preview` before it, which opens that version full screen. Below 640 px the two share one row as a pair of equal buttons.
- The full-screen preview is `InfoDialog size="fullscreen"`: the file name as the title, the record's title and the same file facts under it, the file in one centred column of up to 60rem, and `Download` and `Close` in the footer. PDF pages and pictures have zoom (50 to 300%), whose bar stays at the top while the reader scrolls; only the PDF pages near the visible area are drawn, so a 300-page file holds a few pages in memory; a sheet has a sheet picker and keeps its column letters and row numbers.
- The file is read as data and drawn as canvas, picture or plain text. It never becomes markup or a frame of the app's origin, and no script, macro or link in it runs. Word and PowerPoint show their text only and say so.
- A file type the app cannot show, a damaged file, a password-protected PDF and an Office file too large to read in the page each get an info `Notice` that says what happened and to download the file. A failed read is `PageFailure kind="load"` with `Retry`.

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
| `Tab` | From 1024 px up a peek does not trap focus, the list beside it stays usable. Below 1024 px the peek covers the list, so Tab and Shift+Tab stay inside it. An `InfoDrawer` lies over the page at every width, so they stay inside it too, while the pointer still reaches the page beside it. A form drawer and a dialog trap focus |

The opened row's title link carries `aria-current="true"`; `RegisterTable` (`.oc-register-table`) draws the shared current-row highlight (`--color-overlay-pressed`, the same fill as a checked row, square, between the row hairlines, with no bar, excluding split-view `.oc-row-trigger` buttons) with no per-register CSS or table plugin. After an action removes a row (queue item done, record retired), focus moves to the next row's title.

**A control that removes itself keeps the reader's place.** Pressed with the keyboard or a screen reader, `Clear filters`, an empty result's button and the selection bar's clear button leave the page with their press: focus goes to the list's search or filters, or back to the row checkbox the selection was started from. `useListKeyboard` does it for every list; do not add it per screen.

**A focus ring is never cut.** A container that clips (a rounded frame with `overflow: hidden`, a table cell, a list) either leaves room for the ring or the control draws it on its own edge (`outline-offset: -2px`, with the frame's inner radius): `Rows` lists do not clip the inline axis, a link's ring is rounded like its hover fill, Home's summary tiles ring inside the band's corners and the owner selector rings on its own edge inside a table cell.

An element that script focuses so a screen reader announces it (a record's title, a status line, a section heading) is not a control: it carries `tabIndex={-1}`, is never in the Tab order, and draws no focus ring, however the page was reached: from a pointer, the keyboard or a link. A ring around it reads as a selected text field. One rule in `ui/ui.css` covers every such element; a page does not add its own, and it never moves focus to a control just to announce something. Controls that hold `tabindex="-1"` while they wait for an arrow key (tabs, menu items, options) keep their ring. The next `Tab` goes to the first control after the focused element, and that control shows its own ring.

### 1.6 The form drawer

One component, `FormDrawer`, for every create and edit.

**Width.** Astryx has no width tokens and `Drawer` has no size names: `width` is a number or a CSS length, default `400`. All three side-panel wrappers (`PeekPanel`, `InfoDrawer`, `FormDrawer`) accept `size?: "default" | "wide"` and use these two options and nothing else (no new width value; content that needs more room than `wide` belongs on a page or a tab). `FormDrawer` alone has a third, `page`, for a form that is one long document:

| Size | `width` | Used for |
| --- | --- | --- |
| `wide` | `WIDE_DRAWER_WIDTH` = `clamp(40rem, 50%, var(--oc-panel-wide-max))`: half the viewport, pattern 9's "about half the viewport", never narrower than 40rem (`WIDE_DRAWER_MIN_WIDTH_REM`) and never wider than the cap of 760 px (47.5rem, `--oc-panel-wide-max` in `appearance.tsx`, set by the product owner on 12 Dec 2026), both in `src/ui/overlay/widths.ts` | Every read-only info panel (`InfoDrawer`, defaults to `wide`); every `FormDrawer` with a table, a picker or checkbox list, a timeline, long text (policy body, evidence notes, summaries or rationales), a stepped form, or more than a few short fields |
| `wide` peek | `WIDE_PEEK_WIDTH` = 480 px (30rem), in `src/ui/overlay/widths.ts`: a peek is read beside its list, so it is narrower than a drawer and the list keeps about 650 px beside it at 1440 px and about 490 px at 1280 px (product owner, 18 Dec 2026) | Every record peek (`PeekPanel`, defaults to `wide`) |
| `default` | prop omitted, so Astryx's default (`400`) applies and follows upgrades | `FormDrawer`s with only a few short fields (defaults to `default`) |
| `page` (`FormDrawer` only) | `PAGE_DRAWER_WIDTH` = `100dvw`: the whole window | A form that is one long document: the policy editor (new policy, edit draft, new draft revision; issue #1413, 17 Dec 2026). The header bar holds the title at its start and, from 640 px, the reason and `Cancel` and the primary at its end, so they stay in view while the document scrolls; below 640 px it keeps the footer every drawer has. The content is one centred column (46rem, a 42rem line of text inside the document's 32 px inset) on the surface, with no card around the fields; the document grows with its text and the page scrolls, with the formatting bar held under the header bar from 640 px. From 896 px the column is an A4 sheet's width (210 mm) on a muted page, and the policy document is that sheet (at least 297 mm tall, the 20 mm margins of the PDF the policy downloads as); it does not show where the PDF's pages break. It is the same `FormDrawer`, so discarding typed text is confirmed, focus returns to the opener and a refused save keeps what was typed. A save that fails brings its banner into view. The caret, a section or placeholder jumped to stop clear of the held formatting bar (the editor's scroll margin), and the `@` member list is held at the bottom of the window. The editor has an address of its own (`/policies?new=policy`, `/policies/<id>?edit=draft`, `?edit=revision`; `usePolicyEditorRoute`): its buttons navigate there, a link or a reload opens it, Back closes it, and Back with unsaved text keeps the address and asks before discarding |

In short:
- **Open `wide`:** `PeekPanel`, `InfoDrawer`, and any `FormDrawer` holding a table, picker or checkbox list, timeline, long text, stepped flow, or more than a few short fields.
- **Stay `default`:** `FormDrawer`s with only a few short fields (such as adding a domain, editing a schedule, or rotating a secret).
- **Fields stop at 40rem.** Inside a `wide` `FormDrawer` the drawer keeps its width for tables, pickers and long text, but each field (`.astryx-field`) is at most 40rem (640 px) wide, so a name or email box never stretches across a 760 px drawer. `.oc-form-drawer-content` in `ui/ui.css` sets `--oc-field-max: 40rem`, which the theme's `field` style in `appearance.tsx` reads; nothing selects Astryx classes.

No screen passes a width; the wrapper alone sets it. Half the viewport is 384 px at 768, too narrow for a record picker's tabs or a wide facts list, so `wide` never goes below 40rem, the width the stepped "Add starter controls" drawer already had. `src/ui/overlay/widths.ts` holds `WIDE_DRAWER_MIN_WIDTH_REM = 40` and `WIDE_DRAWER_WIDTH`, which stops growing at the cap of 760 px (the panel is 760 wide from 1520 px up), and `WIDE_PEEK_WIDTH`. The other old values (400, 480 ×4, 520, `36rem`) are deleted. Below 640 px every panel (`PeekPanel`, `InfoDrawer`, `FormDrawer`) fills the width (`experimental.isFullWidthOnMobile`, set in the wrappers only, so a change in Astryx is a one-file fix). `PeekPanel` already fills it below 1024 px (`useIsCompact`).

**Composition.** `Drawer purpose="form"` → `Layout` with slots → `DrawerHeader` (title; subtitle says what is saved: `Saves revision 5 of CTL-01`, or, in a drawer that opens work on another record and is reached away from it, the record's title, as `Assign remediation` names the finding) → `LayoutContent` with `FormLayout defaultOptionality="required"` → `LayoutFooter`. The footer only pins when the content is a `Layout` with slot props.

**Typed input outlives Back, a reload and the session.** `FormDrawer` and `FormDialog` (so `ReasonDialog` too) ask before Back, Forward, a reload or closing the tab drops typed input (`useHoldBack`); a form with nothing typed asks nothing. When the session ends while one holds typed input or saves, `SessionLock` covers and hides the whole page until the same member signs in again in another tab (`useRefusedSave`); another member's sign-in or a sign-out made on purpose drops the form, and a form that held a password, token, key or code is never kept. A secret in a plain or multi-line field says so with `data-oc-secret`. A step nested in a drawer (`cancelIsBack`) passes `isParentDirty`, so the form it came from is guarded too. A save refused for the member's role (403) keeps the form with a banner.

**Chrome.** Every side panel is the floating card of rule 11 (`ui/overlay/panel.css`, class `oc-panel` set by the three wrappers; a peek inside the Settings pane does not float). The header bar and footer bar sit on the primary surface and draw a hairline only while content scrolls under them (`useScrollEdges`); the body between them is the only scroller and is the same surface, with no card around its sections or fields. From 640 px a `page` form drawer has no footer bar (its buttons are in the header bar, see Width). A form's scrim is soft (60% of the overlay colour). The title is 20 px semibold; the reference line and, in a peek, the status sit under it. Inset 24 px from 640 px up and 16 px below. Dialogs do the same; `hasDivider` stays refused in `src/ui/overlay`.

**Sections.** A form's fields sit in titled sections on the drawer's own surface, with no card around them: `FormSection title` (`ui/forms/FormSection.tsx`), named for what the group is (`Basics`, `Ownership`, `Review schedule`, `Assessment`, `Evidence`), the identifying fields first. A section's one action ("Add attendee") goes in `actions`, at the end of its heading row, never under the list. A form that uses sections puts every field in one; a form without sections is one run of fields. Two short fields that belong together (date and interval, likelihood and impact) share a row with `FieldPair`; long text is full width. A stepped drawer puts its `Stepper` in the header bar with `FormDrawerHeaderContent`.

**Footer.** End-aligned (Drawer and Dialog docs: footer actions "aligned to the end"). A `page` form drawer draws this same row at the end of its header bar from 640 px, on one line, and keeps the footer below 640 px. From 640 px the footer is one row: the disabled reason at the start in secondary ink (`role="status"`, its own column that wraps, at least 12rem), the buttons at the end. Below 640 px the reason sits above the buttons. A missing or wrong field never disables the primary: pressing it saves nothing, puts the message under the first field that needs input and moves focus there (`useMissingInput` with the overlay's `onMissing`; product owner, 23 Dec 2026). The disabled reason is for what no field can fix: no permission, still loading, nothing changed. Use the shared row for a pair (§4.4). A destructive confirm keeps its pair on one line at natural widths, and gives each button a full line where the two labels do not fit. Larger stacks keep the primary on top and `Cancel` last. The buttons are in this order: `Cancel`, any secondary action (`Back` in a stepped drawer, `Save changes` beside `Approve`), the one primary. Every button but the primary is the outlined secondary button (`OverlayFooterActions` outlines a ghost one); a destructive confirm is solid destructive. The primary is a verb plus object: `Save control`, `Add risk`, `Upload document`. Never `Submit`, never a secondary-styled submit.

**Fields.** Mark only optional fields. Validate on blur and on submit. Each message sits under its own field through the input's `status`. On submit, focus moves to the first invalid field. An error that belongs to no field is an error `Banner` at the top of the drawer. Between two fields: 28 px (`--oc-field-gap`); label to field: 12 px. A titled group inside a form is `ContentStack as="section"` with its heading first: its fields keep the 28 px gap, its heading sits 12 px above its first field. A `MultiSelector` in a form shows its choices (`triggerDisplay="labels"`); `count` is for filter bars. A date or number field outside a `FormRow` is at most 16rem wide. Links in an error summary have no resting underline. A field's focus ring is a 1 px ring-colour border plus a 3 px halo at 30%; buttons and links take the 1 px outline.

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

A stepped drawer keeps every step's input when moving back, validates a step on `Continue`, and uses the same dirty-close confirm. It passes `FormDrawer` its `stepKey` (a double-click on `Continue` never presses the next step's primary) and its `onBack`: the drawer draws `Back` (secondary, first after `Cancel`), which waits while a save runs or a refused save (403) holds the drawer, with a note above the buttons that says why, because leaving the step would settle the refusal and close the drawer with what was entered. A retry that ends without saving and without a new refusal leaves the refusal standing, so `Back` keeps waiting; once a session check ends the refusal, `Back` returns. Its `Stepper` reopens a step already passed and never opens a later one, so every step is reached through `Continue`'s check. A save the server refuses for a named field opens that field's step with the message on the field, and the field shows it again whenever its step opens until it is edited or the next save; a refusal that names no field stays in the drawer's banner on every step until the next save or an edit. Moving to a step focuses its heading; where the `Stepper` just above already shows the step's name, that heading is `VisuallyHidden as="h3"` so the name is not said twice. The Stepper doc asks for at least three steps; a two-step flow shows `Step 1 of 2` as the header subtitle instead of a `Stepper`. `SegmentedControl` is never used to move between steps or pickers.

### 1.8 Confirm, undo, or just do it

| The action | What happens | Examples |
| --- | --- | --- |
| Destructive or hard to undo | `AlertDialog`. Title names the record. Description states the consequence and what stays. The action button repeats the verb. Focus starts on `Cancel`. The dialog stays open with a busy button until the work settles. | Revoke engagement access, retire a control / risk / policy / scope entry, deactivate a framework, remove or deactivate a member, withdraw document access, delete a document, approve your own revision, mark a management review complete |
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
