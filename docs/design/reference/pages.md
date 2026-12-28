# Page frames, titles and tabs

The frame of each page kind, the title row, the main action of each view, sections and result cards. The guide in [DESIGN.md](../../../DESIGN.md) comes first: where a line here disagrees with it, the guide wins.

## In short

Rules: DESIGN.md §4.1, §4.2, §4.4 (wayfinding line), §4.8, §4.9, "Areas with section tabs", "Wayfinding rules",
"Settings sections". Code: `apps/web/src/ui/layout/Page.tsx`, `ui/PageHeader.tsx`, `layout/WayfindingBreadcrumbs.tsx`,
`layout/ArrivalBackLink.tsx`, `layout/TopBarTrail.tsx`, `layout/ViewTabs.tsx`, `layout/AreaNav.tsx`, `ui/Region.tsx`, `layout/page.css`,
`layout/inner-nav.css`, `layout/record-page.css`, `ui/ui.css` (`--oc-page-title-size`).

### Page

- Every screen renders `Page type="register|record|connection|settings|form|overview|split|dashboard"` and passes
  `title`, `breadcrumbs`, `status`, `actions`, `tabs`, `facts`, `notice`; never spacing, width or a frame of its own.
- `Page` assigns 640 to short forms, entry and setup, 960 to settings, single-column records and the public portal,
  and 1200 to registers, overviews, dashboards, connections, splits and pages with Properties or area tabs.
  Settings under area tabs use the wide frame too, so the title and tabs do not move between tabs; their fields keep
  the standard width from the start edge. The Settings pane has the standard limit.
  Centre each frame in the available panel with equal margins and 24 px insets. Check both edges of the
  header, toolbar and body together. Setup and the public portal retain 16 px phone insets.
- Page-type looks are CSS on `oc-page-type-<type>` in `src/ui` only.

### Title and header

- `PageHeader` alone draws the one `h1`: 28 / 36 semibold, tight tracking, balanced; 24 / 32 below 640 px. A Settings
  pane title is 20 / 28 semibold. Never `Text as="h1"`–`"h3"` or a `Heading` with `weight`/`size`/`type` in a screen
  (lint); `Heading level={1}` stays inside `PageHeader`.
- Header actions: `[one secondary] [⋯ PageHeaderMenu] [+ Primary]`; below 640 px the title and `⋯` share the first
  line and the primary fills the line under it; buttons a screen draws through `PageHeaderActions` beside a `PageHeaderMenu` join that `⋯` below 640 px. No page has a description line under its title, on any page type (product owner, 16 Dec 2026); `PageHeader` and `Page` have no `description` prop. A record's own text (a processing purpose, a privacy request's description) goes in `Page`'s `summary`, drawn as the first line of the content.

### Wayfinding line

- Phone registers (DESIGN, “Phone register hierarchy”). Keep the full h1 in the content above the tabs.
  Reserve the shell bar for navigation. Prefer the nearest parent, omit distant ancestors first and keep
  breadcrumbs on one line. Check at 360 px in English, Turkish and a longer translation. Check the last
  row and keyboard focus above the action bar.
  The bar appears only when the page has an action with a label, a button or a link. When the "…" is the only
  action it stands at the end of the title's row, and there is no bar and no space kept for one. `PageHeader` decides
  this from what the page shows, so a screen passes its actions as usual.

- The ancestors joined by `›` (`Breadcrumbs`) sit in the shell's top row, after the workspace's name, on every page
  (`TopBarTrail`; `Page` puts them there, a screen only passes `breadcrumbs`). Never a trail above the title in the
  shell. `‹ Origin` (`ArrivalBackLink`, only after a cross-area link) sits in the same row, before the
  workspace's name (`TopBarBack`), never above the title in the shell. Secondary ink,
  never underlined, primary on hover.
- Ancestors only: the trail ends at the parent and never repeats the `h1`. No `separator` prop (lint). No Back buttons
  on pages; `Back` exists only between steps of a stepped drawer or setup page. The one way back is the top row's:
  `Page` draws a lone `‹` to the trail's parent when the user did not arrive from another area. Every step of the row
  links (workspace name to the start page, an area's name to its first page through `areaHref`).

### Tabs: one style

- Primary rows (`Page tabs` / `TabList`, `AreaNav`, header `ViewTabs`): 28 px pills (`--size-element-sm`, min width
  `--spacing-12`, `--spacing-3` padding) in secondary ink at regular weight, with no line under the row. The current tab is the
  current marker: `--oc-current-bg` (the accent's tint) with `--oc-current-ink` (its strong ink) at medium weight (product owner, 18 Dec 2026: the accent shows wherever it can); its count at 85% opacity.
- The row starts at the content edge and fades at an overflowing end from 640 px up. Below 640 px keep the current tab visible and fold overflow into one “N more” pill menu. On touch and below 640 px tabs are 32 px with a
  44 px hit area.
- Secondary rows (`ViewTabs level="secondary"` or inside the page's regions) are a segmented control: muted track,
  current segment on the surface with a shadow.
- A `TabList` in a drawer or the content: the same quieter pills, at least 32 px.
- Never underline-only tabs, never a hand-made `role="tablist"` (lint), never per-screen tab CSS.
- A tab and a heading with the same words never sit together: the region passes `isTitleHidden`.
- A tab that counts its list is the only place for that count: no "200 waiting" under "Access requests 200". Where a panel above the tabs counts them, the tabs carry no count.
- A heading's count is the bare number, "Domains 3", never "Domains, 3 domains". Under a group that states its count the button says "Show 17 more", not "Show all 25".

### Regions

- `Region`: title 18 / 26 semibold `h2` (`h3` for `level={3}`), count beside it, actions at the end of the title row
  (default `md` controls, 32 px at a fine pointer, as in the header; DESIGN.md §4.8), `gap={3}` to the content.
- Every page: regions 32 px apart on the page itself, title and content on one edge, no band, frame or divider, record
  and connection pages included (product owner, 22 Dec 2026). The page has no frame of its own either: it runs to the window's edges.
- `SplitView` only for the audit evidence review and the requirement tree (no `ResizeHandle` or
  `useResizable` in screens, lint).
- One scroller per view: the page's content at a desktop width, the shell's panel on a phone, never both. Do not put
  `overflow: auto` on a region of a page. In a split, pass `detailKey` so the reading pane returns to its top when the
  record changes; an `embedded` split keeps its reading pane sticky beside the list (DESIGN.md §4.8).

### Check

Open the page at 1440 and 360: one title size on every page type, the trail in the top row and on one line, the same width on every tab, the first
tab aligned with the title, the current tab on the current marker. New page: also add it to the navigation map (DESIGN-GATE Check 16).

## 4.1 Frames

> **Changed by the guide (22 Dec 2026).** A record page that has moved to the model has the opening panel and the facts beside the content with no box, in the widths of [DESIGN.md](../../../DESIGN.md#measures). The Properties panel below describes the pages that have not moved yet.

- A region is a `Region` (`ui/Region.tsx`). On a register, overview, settings or form page it sits on the page line, 32 px from the next, with no divider or frame. It is the same on a record page and a connection page (product owner, 22 Dec 2026): an 18 px title with its content under it on one edge, no band, frame or hairline; its rows' fills reach 12 px past that edge. `Page` and `src/ui` CSS own this; screens pass nothing. Collections are rows (`RegisterTable`, `Rows`, `DividerRows`). Astryx `Card` is imported only inside `src/ui`: count and stat tiles (`TileGrid`, `Tile`, `StatTile`, `WideTile` in `ui/layout/Grids.tsx`), the one-time secret display (`SecretCard`) and `CatalogueCard`; Home's regions (`HomeCard`, a title over its rows with no frame) and the record and connection sections are `src/ui` CSS, never a screen's `Card` (4.10). Bordered `Panel` frames are removed.
- **One frame level.** Nothing with a border sits inside something with a border.
- A register's main table (`RegisterTable`) sits directly on the page with no outer frame.
- `muted` is not used. Attention is a `Banner`'s job.
- Peeks use the shared sections in §1.3. Drawers and dialogs stay unframed except for `SecretCard` around a one-time secret and the Appearance dialog’s picture choices.
- **Record page template (product owner, 16 Dec 2026, "Properties panel"; supersedes the record half of the next item).** On a `Page type="record"` or `"connection"` (`.oc-detail-page`; never a page hosted in a dialog, such as a Settings pane, whose sections stay unframed) the arrival back link and the breadcrumb share one quiet line (`‹ My work | Program › Controls`: secondary ink, no underline, `›` between crumbs), in the shell's top row and above the title only where the page has no shell row (a page in a pane or outside the shell); the title is the one page title (28 / 36 semibold, 4.2); the tabs are the one tab style (28 px pills with no line under the row, the current one on the muted fill in primary ink; see "Areas with section tabs"); each top-level `Region` of the content is a section whose title sits on the page with no band and no frame (22 Dec 2026), each row of a row list that sits straight in a tab is a card (1 px border, container radius); and the record's `facts` (a connection's too) sit in the `Properties` column, first in reading order: beside the content (340 px, sticky) while the page column is at least 50rem wide (a container query on the column, not the window), above the content below that, label beside value as in a peek, the same on every tab. The column is one soft surface (`--oc-surface-soft`, 16 px corner, 20 px inside; product owner, 22 Dec 2026): no border and no hairline between facts, only compact rows (6 px above and below each); a column whose facts are all blank is not drawn. Above the content, in a column of at least 44rem, the facts sit two on a row (each still a label beside its value, read row by row, an odd last fact taking the whole row), so five facts take three rows; narrower, one on a row. A section with nothing in it yet, only its action, is its title row and nothing under it. A page with a Properties panel uses a 1200 px column. The wayfinding line, the title and the tabs are the same on every page type (also `AreaNav` rows such as Audits, Settings and a framework's sections); only the Properties panel is record-specific. `factsOnTab` keeps its facts on that one tab as before. The styles live in `src/ui/layout/record-page.css`; screens change nothing.
- A record or connection page's facts are `Facts` in the Properties panel (record page template above). A record that shows its facts on one tab only passes `factsOnTab`, and they open that tab's content. Elsewhere (a split detail pane, a settings page) `Facts` keeps its placements: one row while it fits its own box, else label and value pairs; two by two below 640 px. Inside a peek or split detail pane, `Facts placement="peek"` renders vertically (`columns="single" label={{ position: "start" }}`, the label column as wide as the longest label so the values share one edge) with no frame; below 640 px a list whose longest label takes more than three tenths of its width puts every label over its value, so one long label never squeezes the values (product owner, 15 Dec 2026). A fact with no value (`null`, blank text, an empty fragment) is not drawn.
- Module CSS does not exist outside `src/ui`.
- **The page is the window's ground** (product owner, 22 Dec 2026, replacing the inset panel of 16 Dec). The page (`.astryx-layout-content[role="main"]`) runs to the window's edges at every width, with no margin, border, corner or line under its top row. The rail's fill, one step darker, is the only boundary between the two. `ui/shell.css` alone sets this.
- **The public Trust Center is a standalone portal in one of three designs.** The organisation chooses the design in Trust Center > Branding and domain > Public page (`ChoiceCards` with a small picture of each, `PublicDesignThumb`); it is saved with the accent and reaches the page as `design`. `PublicPortalFrame` (`ui/layout/PublicPortal.tsx`, `ui/layout/public-portal.css`) draws all three from the same section components, and `data-design` on `.oc-portal` selects what differs. Every design has, top to bottom: a top bar that stays at the top of the window (the organisation's logo, or a letter tile with its name, over `Trust Center`; the visitor's language as a globe with the language code; the theme as an icon); the introduction (the title, the only `h1`, the organisation's summary, its actions, then one line of facts behind icons: the contact address, the privacy notice, the last update); the sections; a quiet `Powered by Open Compliance` footer. The page is the ground, as in the app ("The look"): white, with no band, frame or line between its parts; the bar shows a hairline only while the page runs on behind it. What stands apart does so on the one soft surface (`--oc-surface-soft`, `--oc-radius-surface`). While the title is still the server's `Trust Center`, the bar leaves out the line under the name, so the words are not said three times. **The first screen answers a buyer's two questions: what is this company certified for, and how do I get the report.** So `Request access` is the introduction's filled button whenever a document is shared on request (a questionnaire and a privacy request are outlined beside it), frameworks come first and published documents second. The order is the same in every design: frameworks, documents, commitments, updates, questions, links, subprocessors. A design never adds, hides or reorders a section; what it changes is its character.
  - **Classic** (the default), a letter: the introduction is centred on the page in the largest title of the three (`display-1`). The frameworks follow as seals on one wide soft surface: large emblems side by side, the statuses on one line, three to a row for five or six frameworks and four for more. From 1024 px every other section stands beside its title, titles in a 16rem column and text in the next, and groups of commitments stand side by side.
  - **Sidebar**, a handbook: from 1024 px a panel as tall as the window holds the organisation (its logo at up to the panel's width, `Trust Center` under it), the links to the sections with how many things each lists, and the visitor's language and theme at its foot, in a tint of the organisation's accent or on the soft surface when it chose none. It stays in view beside a denser column: a `display-3` title, frameworks as rows on one surface with the status at the end, the facts of each file in a column of their own and the actions in one as wide as the longest, a commitment's title beside its text. Below 1024 px the panel folds into the top bar with a strip of links under it.
  - **Cards**, a dashboard: every section is a soft card with no edge on a twelve-column grid. The introduction is the one strong surface of the page, filled with the organisation's accent (near black when it chose none, a quiet mix of it in the dark), its filled button in the ink of that surface. It stands beside the frameworks, commitments beside updates, and up to four questions beside links. Documents are tiles on the page's white, each with its action at the foot. Below 1024 px the cards stand one under the other.
  - **Shared rules.** Running text on the page takes the reading step (`--oc-text-reading-size` and `--oc-text-reading-leading`, 15 px on a 1.6 line), because a visitor reads sentences here; a section title is `heading-2` (`heading-3` in a card), and every title is `display-3` on a phone. The link of the section being read carries the current marker (`--oc-current-bg` / `--oc-current-ink`, `aria-current="location"`); the first section is the current one while its heading is in the window. Frameworks are tiles (`PublicTileGrid`, `PublicFrameworkTile`): the framework's emblem (`MarkEmblem`), its name, the document that proves it, as a link that downloads it or asks for it, and the status the organisation states, as a quiet chip. A document row (`PublicDocumentRow`) starts with an icon tile, a file for a public document and a lock for one shared on request, and ends with its one action, `Request` or `Download`, both the same outlined button (`PublicDownload`), which takes its own line below 640 px. Subprocessors are a list in columns (`PublicVendorList`, `PublicVendor`), each with its vendor's logo on a small tile (`MarkEmblem`: the logo of the catalog vendor with exactly the published name, never of the vendor a record was started from under another name; the neutral tile for a name the catalog or the manifest does not carry), its name, its processing role and its status chip. No list on the page draws a line between its rows (rule 9): documents, questions, subprocessors and the Sidebar design's commitments are told apart by the space around them. The organisation's links are tiles that open in a new tab (`PublicLinkGrid`, `PublicLinkTile`). Security commitments (`PublicCardGrid`, `PublicCard`) each carry an icon the operator picks on a tile in the accent, an optional small label, a title and a few lines; neighbouring commitments that name the same group sit under one heading (`PublicCardGroup`). The organisation states them and nothing confirms them, so a commitment never carries a check mark or a status. Below 1024 px the section links leave the bar's line and scroll sideways under it; below 640 px the introduction's main action takes the row and the quieter ones share the next. The visitor's language is theirs alone (`VisitorLanguageMenu`, `visitorLanguage` in `i18n/index.ts`): the browser's language, a remembered choice, or `?lang=`. The pages beside the Trust Center (an access link's page, a public document to read and sign, the loading and failure states) keep `PublicTrustCenterFrame` (`ui/layout/StandalonePage.tsx`), on the same white ground; the access link's page carries the organisation's name in the bar, its terms on the soft surface with the fields that sign them at a form's width (`PublicAgreement`), and its documents as the same rows. The classic layout follows Probo's compliance portal (MIT), redrawn with our tokens; the sidebar and cards designs follow the two layouts other vendors' trust centers share.
- **The pages before the app share one frame.** Sign-in, first setup, sign-up and turning off emails stand in `SignInFrame` (`ui/layout/StandalonePage.tsx`): one narrow column (26rem) with the page title step, a 16 px heading per way to sign in, and every action at the column's full width, one under the other (40 px high, 44 px on a phone). The one main action is filled, other ways in are outlined, and the way back or a forgotten password is a quiet button that closes the list. From 1024 px the column is centred in the window beside a soft rounded panel on the start side, whose picture and words stand in its middle while the mark and the last line keep its start: the mark, a picture of connected systems leading into the product and on to frameworks (owners' marks only, hidden from assistive technology, never a result or a check mark), one line on what Open Compliance is, one supporting sentence, and `Open source · Self-hosted · Apache 2.0`. No line, grid or pattern is drawn on either side. The words above the first field and the button under the last one keep the fields' own gap. Narrower, the top bar carries the one line under the product name and the form follows. These pages speak for the product, so they take its own accent, never an organisation's neutral one (`useProductAccent`).

### Result cards and actions

**Can the reader tell what each button acts on before pressing it?** Put page actions in the header and row actions in the row. When a button acts on a result, the panel or card that states the result must visibly enclose the button. Alignment alone leaves the target ambiguous when the next section starts just below the buttons. A peek states a result and its actions once: a test with one target has no second `Latest result` under the card, which then names a GitHub repository itself. The second one stays where the card cannot say what a failure found.

On the page of a test or a check the result opens the page as an `OutcomePanel` (product owner, 23 Dec 2026); in a peek it stays a `ResultCard`. Keep this reading order in the main column, including on phones.

1. **The result.** One sentence says what the last run found, why it could not decide, or when it passed. A test that reads several targets counts them there and shows their shares as a bar. Under it stand the target with its chip and date, what the sentence leaves out, and the permitted [result actions](links-and-actions.md#44-links-and-buttons). Distinguish `Not run`, failed and incomplete checks. Keep connection health and coverage separate.
2. **What happened and what to do.** Show only recorded, authorised counts and names. Explain a collection gap and how to resolve it. A failure says `How to fix` in the same words on the test and on the check, in the peek and on the page; on the check, an external auditor does not get it. Label any saved description that could be mistaken for the finding. A target that no run has read shows no date.
3. **Test results.** A test with several targets lists each as a `ProofRow`, the ones that need someone first.
4. **Supporting information.** `What it checks` and `Why it matters` stand as plain paragraphs, each under its label, with no frame. Omit an empty rationale and its label. Translate at render time so cached records follow language changes. In the peek, the rationale has its own band after the result. Owner, schedule and dates are plain facts on the right.
5. **Run history.** Keep the Runs heading visible. Each run is a `ProofRow` in a `ProofList`, with no frame and no line between rows. Its state is said in words beside the date.

**Review the target as well as the layout.** A scheduled run can cover several pull requests. If the first history row has insufficient evidence and the finding identifies a different, failed check, both `Open check` and `Propose exception` must use that failed check’s ID. Only offer an exception for an eligible failure. Check connector, roster and settings permissions independently.

## 4.6 Primary action per view

| View | Primary | Notes |
| --- | --- | --- |
| Home, Activity | none | Rows carry their own action |
| My work / queue | `New task` | The rows carry their own action |
| Evidence (checks) | none | `Download evidence` secondary; `Download verification bundle` and `Place legal hold` in the `MoreMenu`, also when only one applies: a second text button beside `Download evidence` wraps the header in the check pane |
| Evidence, an open check | `Assign failed run` when the check failed; otherwise none | Never two primaries |
| Evidence (documents) | `Upload document` | Not drawn while private storage is not set up: `NotSetUp` says so in its place |
| Controls / a control | `New control` / by state: `Record review`, `Connect <source>`, `Add evidence` (opens the form of the first item that waits for evidence), `Add evidence item` when no item waits, otherwise `Edit control` | The empty register also offers `Add starter controls`, secondary. While `Add evidence` is the primary, `Add evidence item` leads the `⋯` menu |
| Risks / a risk | `Add risk` / `Reassess risk` | |
| Program scope / an entry | `Add scope entry` / `Edit` | `Retire` in the menu |
| Applicability / a statement | `New statement` / `Export statement` | |
| Policies / a policy | `New policy` / by state: `Submit for review`, `Review revision`, `Assign policy` for a policy in force that nobody is asked to acknowledge, otherwise `New draft revision` | While `Assign policy` is the primary, `New draft revision` leads the `⋯` menu |
| Audits / an engagement | `New engagement` / `Export handoff` | `Revoke access` in the menu. Reviewer: `Record disposition` on the item |
| Findings / a finding | `New finding` (operator) / `Record report` (tester, by state); operator, by remediation state: `Assign remediation`, `Record fix` or `Verify fix`, the same in the finding's peek | `Edit finding` secondary (operator). `Send back` and `Replace fix` beside the Remediation region, `Change owner` in its menu |
| A finding's Remediation tab | the record's header primary, by remediation state: `Assign remediation`, `Record fix` or `Verify fix` | The tab adds no primary of its own. `Send back` and `Replace fix` beside the Remediation region's heading, `Change owner` in its menu |
| Frameworks / a framework | `Add starter controls` / `Map control` | `Export evidence` is the secondary, and moves into the `⋯` menu while `Add starter controls` stands beside `Map control`, and on a phone beside ISO 27001's long primary. `Import custom pack` in the `⋯` menu (product owner, 23 Dec 2026). The `Map control` inside the requirement panel is secondary |
| Tests register | none | Result actions belong to the opened test. |
| Test record or peek | `Open check` for a failure with an accessible check, or the relevant recovery action for a gap | Keep `Propose exception` secondary. If the header already has a primary, use secondary result actions. The record shows its result card on the first tab only (product owner, 24 Dec 2026); its other tabs name the result among the facts, as `Latest result`. |
| Members | `Add member` | |
| Notifications | None: each choice saves on change | `Send test` secondary for administrators: per destination once destinations exist, in the header until then |
| Setup check | `Run again` | |
| A connection | `Connect <provider>` during setup, then `Run now` or `Run again` | `Enable schedule` stays secondary |
| Participant: tasks / a policy | none / `Acknowledge revision` | |

## 4.7 Page descriptions

**No page shows a description line under its title** (product owner, 16 Dec 2026). This holds on every page type: register, overview, split, settings, connection, form and the page header of a record. `PageHeader`, `Page`, the workspace shell and the page host have no `description` prop. What a page is for is said by its title, its navigation label (which equals the title) and its content: an empty state says what goes there, a region title says what the region holds. Never add a subtitle, tagline or "what this page does" sentence under a title, in a page header or as the first line of the content. A record's own text that is data (a processing purpose, a privacy request's description) is part of the record, not a page description: a record page passes it as `Page`'s `summary`, which draws it as the first line of the content on every tab. A risk's statement is a section of its first tab instead, so the other tabs do not repeat it. The public Trust Center draws the organisation's written summary as body prose under the title, and an access-grant page says whom the documents are shared with in its body.

## 4.9 Page frames and rhythm

### The one rhythm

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
| Records in a collection | Rows with no line and no gap between them, in a list, a log and a table with column headers alike (no rule under the header either); the rounded fill stays inside what holds the list (content edge to content edge on the page with the text `--spacing-3` inside, `--spacing-3` past the text inside a card): `Table dividers="rows"` or `List hasDividers`. Log rows take `--spacing-3` block padding | `RegisterTable`, `Rows`, `DividerRows` | `layout/structure` |
| Inside one item (title line, supporting line, body) | `gap={1}` | `ItemLines`, `TightStack` | `layout-spacing`, `work-item-detail` |
| Facts on one line | `gap={2}`, `wrap` | `InlineFacts`, `InlineRow` | `layout/structure` |
| Count tiles | `Grid columns={{ minWidth: 240, max: 4 }} gap={4}`; two per row below 40rem (12 px padding, 20 px figure) | `TileGrid` | `layout/responsive` |
| Settings group: heading above its rows or fields | the shared section heading (`Region`), rows under it | `SettingsGroup` | `settings` |
| Peek: between blocks | The untitled facts block first, separated by space; each titled block after it starts with a hairline and `--spacing-5` | `InfoDrawer`, `PeekPanel` | `incident-console` |
| Peek: block heading → block content | `gap={2}` | `PeekBlock` | `incident-console` |
| Form fields (drawer, dialog, settings) | `FormLayout` owns them; no gap | `FormDrawer`, `FormDialog`, `SettingsGroup` | `layout-spacing` |
| Drawer and dialog content inset | 24 px (`--spacing-6`) from 640 px up, 16 px below; the title centred on the close button | `FormDrawer`, `InfoDrawer`, `PeekPanel`, `FormDialog`, `InfoDialog` | `DrawerForm`, `LayoutContent` |

Squint check: with every border removed, you can still name the groups. Gaps of 6 separate regions, 4 separate a heading from its content, and 1–2 bind the lines of an item.

### Frames by page type

**Three centred frames.** `Page` selects the frame for the page kind. The limits in `ui/layout/page.css` include the insets. Workspace pages use 24 px (`--spacing-6`) on each side. A screen supplies its content and actions. It never sets a width, centres its own column or changes the inset.

| Frame | Limit | Use |
| --- | ---: | --- |
| Form | 640 px | Sign-in, signup, unsubscribe, first-run questions and short forms keep fields and their actions close together. |
| Standard | 960 px | Settings, single-column records and the public Trust Center have room for labels, values and small groups of cards. |
| Wide | 1200 px | Registers, overviews, Home, connection pages, splits and records with Properties need columns or a second pane. Every page under area tabs uses this frame, settings included. |

Centre the selected frame in the space left by the rail and any reserved peek (§1.2). Split spare space equally between the two sides. Title, actions, tabs, toolbar, notices and content share the same column. With the rail open, a standard page has 131 px on each side at 1440 px and 371 px at 1920 px. A wide page has 24 px and 251 px respectively. Settings under area tabs (Cookie consent in Privacy) use the wide frame, so the title, actions and tabs stay where the other tabs have them. The fields start at the same edge and keep the standard frame's width (912 px). The Settings dialog pane also stops at the standard frame width (960 px including insets) or the space beside its navigation, whichever is smaller. Entry and setup centre the form within their own panels. A whole-page state without a header stays centred (§4.5). The public page centres its standard frame in the window. At 360 px the workspace and entry pages give content 312 px. Setup and the public portal keep 16 px insets (`--spacing-4`) and 328 px of content to preserve the visible questions, choices and footer. Keep the reading measure on long register prose. Record summaries and facts use the full column so later rows stay in view. Drawer widths and the policy editor’s paper size belong to the overlay (§1.6).

| Page type | Start from (`astryx build`) | Frame | Width | Inside |
| --- | --- | --- | --- | --- |
| **Register**: Controls, Risks, Vendors, Policies, Tests, Members, Activity, Findings, Engagements list, Scope, Applicability, Frameworks list, Connectors, API tokens, Incidents, Processing activities, Data subject requests, Changes, Internal audits, Trust Center, Vulnerabilities | `table-filter` | `Page type="register"`. `header`: `LayoutHeader padding={6}` (`paddingBlockEnd={3}`, no divider) holding title-only `PageHeader`, then `FilterBar`. `content`: `LayoutContent padding={6}` holding `RegisterTable`, then its `Pager` (`src/ui/states`) | Wide | `RegisterTable` fits the column: two-line rows (facts in the title's meta line, R2) below a 1040 px box, one-line rows with the facts in columns from there (§4.3). Empty state: `EmptyState` in place of the table |
| **Record page**: control, risk, policy, engagement, finding, statement, test, vendor, evidence request, custom rule, migration report, incident, processing activity, data subject request, change, internal audit, management review, nonconformity, vulnerability | `detail-page`; facts per `table-page` | `Page type="record"`. `header`: `LayoutHeader padding={6}` (`paddingBlockEnd={3}`, no divider) holding the back link and `Breadcrumbs` (ancestors only) on one line, title row (title, status, actions) and the pill `RecordTabs`. `content`: `LayoutContent padding={6}` holding the record description, then the Properties panel and the tab's regions as sections | Standard, wide with Properties or area tabs | The record's `Facts` are the Properties panel (record page template, 4.1); a record whose facts belong to one tab keeps them at the top of that tab |
| **Connection page**: GitHub, Google Workspace, Google Cloud, Slack, AWS, Azure, Entra, Okta, Rippling, Email domains | `table-page` | `Page type="connection"`. `header` holds `Breadcrumbs` and `PageHeader` (mark, status, actions) | Wide | `Facts` as plain facts beside the content, in every state of the page, then regions as sections: Tests (`RegisterTable kind="log"`), Access, Schedule…, 32 px apart |
| **Settings dialog**: Workspace, Members, Program scope, Notifications, Evidence retention, API tokens | `settings-dialog` | `SettingsDialog`: header row (`Settings`, close), `SideNav` section list, and the pane holding the section's `Page type="settings"` with its title at the pane-title step (20 / 28 semibold on desktop, 22 / 28 in a phone sheet) and no breadcrumb | 1120 x `min(800px, 100dvh - 2rem)`; full-screen sheet below 640 | `SettingRows` as one bordered group (1 px border, container radius, surface fill, hairlines between rows) under each `SettingsGroup` / `Region` heading; a setting row's button never shrinks; an empty pane is framed and centred; lists as `RegisterTable`; records open in the pane |
| **Settings or form page**: Import, Activity log, Setup check | `settings` | `Page type="settings"` or `type="form"`. `header`: `LayoutHeader padding={6}` (`paddingBlockEnd={3}`, no divider) holding `Breadcrumbs` and title-only `PageHeader`. `content`: `LayoutContent padding={6}` holding `SettingsGroup`s / `Region`s separated by space | Standard or form, wide with Properties. Under area tabs the frame is wide and the fields keep the standard width. | `SettingsGroup`, destinations or history lists as `Rows` or `RegisterTable kind="log"` |
| **Overview**: My work, Connector coverage | `dashboard` | `Page type="overview"`. `header`: title-only `PageHeader` in `LayoutHeader padding={6}` (`paddingBlockEnd={3}`, no divider). `content`: `LayoutContent padding={6}` holding bands separated by space | Wide | Counts in `TileGrid`; work queue and recent activity as `Rows`, `DividerRows` or `RegisterTable`. `Tile` (`Card`) is used only for count tiles |
| **Dashboard**: Home | `dashboard` | `Page type="dashboard"` (`.oc-page-layout-dashboard`) | Wide | Cards from `layout/HomeCards` (`HomeBoard`, `HomeHeadline`, `HomeTabs`, `HomeAuditPanel`, `HomeCard`); pattern 4 |
| **Split**: Inbox, framework requirement tree | `table-inbox` | `Page type="split"` wraps `SplitView` in `.oc-page-split-frame`: list on the left and resizable `LayoutPanel` reading pane on the right (`ResizeHandle isReversed hasDivider`, 58% default share clamped to preserve list width) | Wide | Stacks with `Divider` below 1024 px |
| **Drawer form** | `DrawerForm` block | `FormDrawer`: `Drawer purpose="form"` → `Layout` with `DrawerHeader`, `LayoutContent` (default inset) holding `FormLayout`, and `LayoutFooter` holding `Actions` end-aligned | `default` (400) / `wide` / `page` (the whole window, policy editor only, §1.6) | Screens pass fields only. Side-by-side pairs use `FormRow` (`FormLayout direction="horizontal"`) |
| **Peek** | `incident-console` inspector | `InfoDrawer` and `PeekPanel` with `hasScrim={false}` | `wide` (default) / `default` (400) | Body: `PeekBlock`s, each titled block after the first starting with a hairline; facts via `Facts placement="peek"` (`columns="single" label={{ position: "start" }}`); Record sections as clickable `ListItem href` rows with no underline |
| **Dialog** | `DialogFormDialog` block | `FormDialog` / `ReasonDialog` (`Dialog purpose="form" width="var(--oc-dialog-width)"`), `InfoDialog` (same width), `ConfirmDialog` (`AlertDialog`, same width) | `520` | Built only by `FormDialog`, `ConfirmDialog`, `ReasonDialog` and `InfoDialog` in `src/ui/overlay/Dialogs.tsx` |

Row checkboxes sit inside the row, so the register column can widen without a new selection placement.

**Header slot.** Every page type pins its header in `Layout`'s `header` slot so every screen shares one `Page` wrapper.
**The shell.** `AppShell` keeps `contentPadding` at `0` and renders the page's `Page` under one 48 px header row (the sidebar trigger, a hairline, and where the page sits: the workspace's name, then `Overview`, the section's name or `Workspace`; on a page with a breadcrumb trail, the workspace's name and then that trail, which names the section itself). The sidebar (`AppSidebar`) takes 256 px, a 48 px icon column collapsed, and moves into a sheet at 1024 px, where the header row is the top bar.
