# Component map

Which shared component does which job, the rules that govern it, where it is used and what to use instead. The rules
come from the design-system review of December 2026 ([The shared layer](reference/shared-layer.md), "Component rules (design system,
Dec 2026)", and the sections cited below); the sources behind them are in [research.md](research.md). Paths are under
`apps/web/src/`. `A` is Astryx (`@astryxdesign/core/<Name>`), `L` is our shared layer (`src/ui`). Usage counts are JSX
uses at main `16e5eb3` (the inventory the review started from): count, then the main areas.

Before a UI change, run the checklist in [`.claude/skills/design-rules/SKILL.md`](../../.claude/skills/design-rules/SKILL.md).

Sizes in this map are those of the pages that have not moved to a model. A page that moves takes the numbers in
[DESIGN.md, Measures](../../DESIGN.md#measures) instead: tabs 32 px, section titles 17 / 24, 48 px between sections
(40 on a phone), a panel corner of 20 px and a 12 px proportion bar.

## Which component do I use for…

| I need… | Use | Never |
| --- | --- | --- |
| Words inside a sentence or a fact that go somewhere | `TextLink` (`ui/layout/TextLink.tsx`) | `Link hasUnderline`, an accent-coloured link |
| A step that stands on its own (`View all`, `Show all 27`, `Open check`, an empty state's way out) | `ActionLink` (`ui/layout/ActionLink.tsx`) | A ghost `Button` with `href`, a lone `TextLink` on its own line |
| A row title | the row's `Link` (through `RegisterTable` / `ListRow`) | A button per row that repeats the row click |
| The way back after a cross-area link | `ArrivalBackLink` (drawn by `Page` in the shell's top row, before the workspace's name) | A `Back` button on a page |
| The view's main action | `Button variant="primary"` in the header, footer or result it acts on | Competing primaries |
| A finding and the actions that apply to it | [Result cards and actions](reference/pages.md#result-cards-and-actions) · `OutcomePanel` with `ResultActions` on a record, `ResultCard` in a peek | Buttons floating between the finding and the next section |
| A test description and optional risk sentence | `TightStack` with a label and `WrittenText`, no frame | A subtitle or a rule presented as a finding |
| A test’s run history | `Region` with `ProofList` and `ProofRow` | A card around the table or separators between ordinary list rows |
| Any other text action, `Cancel` and `Back` included | `Button variant="secondary"` | Ghost text buttons beside other buttons |
| An icon action, or actions inside a row | `Button variant="ghost"` (icon), `RowHoverActions` `⋯` | A visible destructive button |
| A destructive action | Last `MoreMenu` item after a divider (`withDestructiveLast`), confirmed by `ConfirmDialog` | `Button variant="destructive"` in a screen |
| More header actions than fit | `PageHeaderMenu` (the one outlined `⋯`) | A second `MoreMenu`, a `variant` on it |
| A state (active, failed, overdue, …) | A family from `ui/status` (`LifecycleText`, `CheckResultBadge`, `DueText`, …) | Astryx `Badge` / `StatusDot`, a coloured `Text`, a chip that repeats its heading |
| A removable selection or filter value | `Token` / `TokenList` | `Token` for a state |
| A titled part of a page | `Region` | `Card`, `Heading` plus a `Divider`, a hand-drawn header row |
| A count or figure the reader acts on | `StatTile` in a `TileGrid` | A ring, a percentage without its count, `0` facts |
| A record's facts | `Facts` (Properties panel on a page, `placement="peek"` in a peek) | Astryx `MetadataList` in a screen |
| A list of records | `RegisterTable` (columns) or `Rows` + `ListRow` (one line per record) | Astryx `Table`, a hand-built `<ul>` |
| Groups inside a list | `RowSection` / `RowSections` | A `Heading` per group, a nested table |
| Search, facets and sort over a list | `FilterBar` + `FilterSelector` + `SortMenu`, `NarrowFilters` below 40rem | Selectors with a `variant`, a separate sort row |
| Paging | `Pager` (via `RegisterTable pagination`) or `RecordPages` / `CursorPagination` | Astryx `Pagination`, "Load more" on a record list |
| Page frame, title, tabs | `Page` (`type`, `title`, `tabs`, `breadcrumbs`) and `PageHeader` | Hand-made headers, `Text as="h1"` |
| Tabs | `TabList` (via `Page tabs`), `AreaNav`, `ViewTabs` (`level="secondary"` for a segmented row). Below 640 px the current tab stays visible and overflow goes into “N more”. | `role="tablist"` on a `div`, underline-only tabs |
| Create or edit | `FormDrawer` (`size="wide"` for tables, pickers, long text; `size="page"` for one long document, the policy editor) | An inline form, a route for a form |
| One field or a reason | `FormDialog` / `ReasonDialog` | A drawer for one field |
| A choice between two to four looks (a theme, an accent, a page design) | `ChoiceCards` with a small picture in each card | A `Selector` whose options only name the looks |
| Confirm something hard to undo | `ConfirmDialog` | `window.confirm`, a destructive button on the page |
| Read a record without leaving the list | `PeekPanel` + `PeekBlock` | A split, a `Card` inside a peek |
| Read-only panel that is not a record | `InfoDrawer` / `InfoDialog` | Astryx `Drawer` in a screen |
| Show an uploaded file | `FilePreview` in a peek section, `InfoDialog size="fullscreen"` for the whole file | An `iframe`, a new tab, only a download |
| Pick a person / record | `PersonPicker`, `OwnerField`, `RecordPicker`, `ControlPicker` | A `Selector` over an unbounded list |
| Nothing to show yet | `EmptyState` (`ui/states`, `placement` from where it stands) | Astryx `EmptyState` in new code, a ghost action in it |
| A page or region could not load / is denied | `PageFailure`, `Notice` in the `Page notice` slot | A red `Text`, `role="alert"` on a paragraph |
| A record that does not exist | `RecordNotFound` | A `404` numeral on a record page |
| A capability the server is not set up for | `NotSetUp` | A warning `Banner`, `Retry` |
| Loading | `PageSkeleton`, `RegionSkeleton`, `PeekSkeleton`, `InlineTextSkeleton`, `CellPendingSkeleton`, `PendingBox` | Astryx `Skeleton` in a screen, `Spinner` outside a busy button |
| An action succeeded or failed | `useActionToast` (`ui/feedback.ts`) | A success `Banner`, `useToast` |
| A part-to-whole picture | `SegmentedBar` (≤ 4 parts) | A pie, a ring on new screens |
| Results or progress over time | `ResultColumns`, `ProgressTrend` with a `ChartTable` of the same figures | A chart library, a floating tooltip, a gap drawn as zero |
| A single ratio | `ProgressBar` with `max`, or `StatTile progress` | A ring or donut |
| History | `TimelineEntry` in `Timeline` | A table of revisions, `DividerRows` |
| What a record says in words, several parts | `RecordTexts` | Labels stacked over paragraphs |
| A date / age | `DateText`; `RelativeTime` only in lists read by recency | Raw ISO, a relative phrase standing alone |
| A person | `Person`, `PersonFact` | A member ID |
| A value people copy | `Identifier` (Details tabs, receipts), `MachineText` in rows | A `Code` chip in a list row |

## 1. Links and navigation actions

| Component | File | Rules | Used | Use instead / never |
| --- | --- | --- | --- | --- |
| `Link` (A) | `@astryxdesign/core/Link` | A row title in primary ink, `href` to the peek or record. Never underlined, at rest or on hover (`ui/ui.css` strips Astryx's hover underline; hover is the faint fill). Never `hasUnderline` (lint everywhere). | 551 · 92 areas | Inside a sentence: `TextLink`. Alone: `ActionLink`. |
| `TextLink` | `ui/layout/TextLink.tsx` | Semibold, text colour, never underlined; hover fill, focus ring (DESIGN 4.10). Pass no `weight` or `hasUnderline`. | new (replaces underlined `Link`) | Never on its own line; that is an `ActionLink`. |
| `ReferenceText` | `ui/ReferenceText.tsx` | Where a piece of evidence is, as a person typed it: a web address (http or https, no user name or password) is a `TextLink` that opens in a new tab with the whole address readable, everything else stays text (`plain` sets how). Nothing is fetched. | new | Never test a typed address in a screen. |
| `ActionLink` | `ui/layout/ActionLink.tsx` | Ghost button whose mark names the move: `→` forward, `←` for `Back to …`, `↗` with `isExternal`, `⌄` with `onClick` and no `href`. `isFlush` aligns it with text above. One per row or region end. | 43 · 26 | Never a ghost `Button href` (lint), never underlined. |
| `ArrivalBackLink` | `ui/layout/ArrivalBackLink.tsx` | Secondary-ink link with a chevron in the shell's top row before the workspace's name (`TopBarBack`), after a cross-area link only; primary ink on hover; never underlined. `Page` draws it. | 2 · internal-audits, ui | Never a `Back` button on a page. |
| `WayfindingBreadcrumbs`, `Breadcrumbs`, `BreadcrumbItem` (A) | `ui/layout/WayfindingBreadcrumbs.tsx` | Ancestors only, joined by `›`, secondary ink, on the line above the title; never `separator` (lint). | 22 / 42 / 85 · registers and records | Pass `breadcrumbs` to `Page`. |
| `CountLinks` | `ui/layout/CountLinks.tsx` | A line of counts, each linked to its filtered list; zero counts plain. | 4 · home, people-register, test-catalog | Not a tile row. |
| `NavigationLinkProvider` | `ui/layout/NavigationLink.tsx` | App-level router link adapter; mounted once in `App.tsx`. | 2 · App.tsx | — |
| `RowGoEnd` | `ui/layout/Rows.tsx` | The quiet chevron after a count on a row that only goes somewhere. | 3 · iso27001-isms | — |
| `TableRowButton` | `ui/layout/TextHelpers.tsx` | A whole-row trigger in split lists only. | 5 · iso27001-isms, policy-acknowledgements | A `Link` row title elsewhere. |

## 2. Buttons and menus

| Component | File | Rules | Used | Use instead / never |
| --- | --- | --- | --- | --- |
| `Button` (A) | `@astryxdesign/core/Button` | Four variants: `primary` (one per view; create primaries get a plus from `PageHeader`), `secondary` (every other text action, `Cancel`, `Back`), `ghost` (icon buttons, icon-plus-text like `✕ Clear filters`, in-row actions), `destructive` (only the `ConfirmDialog` confirm; lint in screens). A button never navigates except as `ActionLink`. No `aria-pressed`. Default `md` size everywhere (32 px at a fine pointer, 44 px on touch and below 640 px; DESIGN.md §4.8 "Control sizes"); no `size` in a screen. | 953 · 108 | On/off: `ToggleButton`. 2–3 views: `SegmentedControl`. |
| `IconButton` (A) | `@astryxdesign/core/IconButton` | Ghost, with an accessible name and tooltip. | 11 · 3 | — |
| `PageHeaderMenu` | `ui/PageHeader.tsx` | The header's one outlined `⋯`; no `variant` (lint). Header order: `[one secondary] [⋯] [+ Primary]`. A primary whose label is too long to share a phone's title line with the `⋯` takes `data-long-label="true"`: the `⋯` stays on the title line and the primary fills the line under it. | 68 · 52 | Never a second header menu. |
| `PageHeaderActions`, `withCreateIcon` | `ui/PageHeader.tsx`, `ui/pageHeaderActions.tsx` | Adds the plus to a primary its caller marks `data-create-action="true"` (the `C` key and its tooltip read the same mark, never the label). | 3 · controls, risk-register | Never add the icon by hand. |
| `Actions` | `ui/layout/Actions.tsx` | One row of buttons with `gap={2}`. Use `sharePair` for two related actions on phones (DESIGN §4.4), `inlineFooterActions="share"` on form drawers, and `isFlush` for an `ActionLink` under a list. | 158 · 48 | No `HStack` of buttons. |
| `MoreMenu` (A) | `@astryxdesign/core/MoreMenu` | Row and region overflow; destructive items last after a divider (`withDestructiveLast`, `ui/layout/menuOrder.ts`). Not inside a header `actions` slot. | 109 · 46 | Header: `PageHeaderMenu`. |
| `DropdownMenu`, `DropdownMenuItem` (A) | `@astryxdesign/core/DropdownMenu` | Menus with a visible label (account, appearance). | 10 / 9 · 5 | — |
| `SortMenu` | `ui/SortMenu.tsx` | Last in the `FilterBar`; one display popover for grouping, ordering and property visibility, icon-only below 640 px. | 6 · 6 registers | No separate sort row. |
| `ToggleButton` (A) | `@astryxdesign/core/ToggleButton` | A button that stays on or off. | 3 · connector-coverage, risk-register | Never `Button aria-pressed`. |
| `RegisterRowMenu` | `ui/layout/RegisterRowMenu.tsx` | Pass as `RowSummary menu` for a register row with the same actions on right-click and `⋯`. Links, controls and text selections keep their native menus. | Controls, Evidence requests, Risks | Omit when there are no actions. |
| `RowHoverActions` | `ui/layout/Rows.tsx` | Ghost `⋯`, always there, in secondary ink until hover, focus or an open menu, in its own place after the status (never over it); `isBusy` shows progress on it. | 16 · 9 | No per-row visible buttons. |
| `SubMenu` | `ui/overlay/SubMenu.tsx` | Nested menu inside the shell menus only. | 2 · ui | — |

## 3. Badges and status

| Component | File | Rules | Used | Use instead / never |
| --- | --- | --- | --- | --- |
| `FittingStatus` (internal) | `ui/status/FittingStatus.tsx` | The [phone exception](reference/status.md#21-seven-forms-one-status-chip) applies only to eligible badges on constrained static lines. | `StatusMark` via `CheckResultBadge` and `LifecycleText` | Never instantiate it in a screen or replace an action label. |
| `CollectionResult` | `ui/status/CollectionResult.tsx` | What one collection read: a summary with its status, at most a few facts and one action; only a coverage gap gets a wash. Coverage, never the checks' result. | 1 · github | Never for a check result: `CheckResultBadge`. |
| `StatusMark` (internal) | `ui/status/StatusMark.tsx` | The only place that draws Astryx `Badge` and `StatusDot` (lint everywhere else). Green soft chip for On, Done, Passed, Connected; quiet chip (neutral soft fill, icon carries the hue) for In progress, Plain; loud (tinted) for Attention and Failure. 20 px pill, 12 px medium text. | 208 · 22 | Screens use a family, not `StatusMark tone`/`form="badge"`. |
| `LevelMark` | `ui/status/LevelMark.tsx` | A rated level (low, medium, high, critical) as a chip: three rising bars, one to three of them full, a filled square with an exclamation mark for critical, and the words that say the level. | risk register; severity in vulnerabilities, incidents and corrective actions; vendor tier (`isQuiet`: neutral, a rank and not a warning) | A level is not a state: never the failure cross or the attention triangle on a rating. |
| `LifecycleText`, `CheckResultBadge`, `DueText`, `PhaseStatusText`, `CoverageText`, `ConnectorHealthText`, `DispositionText`, `ReadinessText`, `FreshnessText`, `RemediationStatusText`, `ExceptionStateText`, `EvidenceItemStateText` | `ui/status/<Name>.tsx` | One family per kind of fact (DESIGN 2.2). Placement (DESIGN 2.6): no chip when the page title, tab, filter or heading names the state; resting states unmarked on rows without a status column; one chip per row, the loudest; once per record; at the end of the title line; never a link. | 393 / 123 / 72 / 68 / 61 / 31 / 7 / 6 / 7 / 6 / 3 · nearly every area | Never a coloured `Text`, never two facts in one chip. |
| `MissingFactsText` | `ui/status/MissingFactsText.tsx` | How many facts a record of a register still lacks, as an attention chip; nothing at zero. The names of the facts stand in the opened row or under the record, never in the chip. | DORA register, a vendor's ICT contracts | A missing document: `DocumentsNotCollectedText`. |
| `Token` (A), `TokenList` | `@astryxdesign/core/Token`, `ui/layout/InlineFacts.tsx` | Removable selections and applied filters only (with `onRemove`). | 8 / 6 · change-records, incidents, people-register | Never for a state or a category. |
| `Badge`, `StatusDot` (A) | `@astryxdesign/core/Badge`, `/StatusDot` | Imported only in `ui/status` (lint). | 1 / 3 · ui | A status family. |
| `Mark` | `ui/marks/Mark.tsx` | Logos and record marks at fixed sizes; `lazy` only in long pickers. | 45 · 18 | No per-screen logos. |
| `RequirementCode` | `ui/layout/TextHelpers.tsx` | Requirement codes in the line's face, never monospace. | 31 · 8 | Not `Code`. |
| `ShortText` | `ui/layout/TextHelpers.tsx` | A few words in a narrow place whose whole sentence is the tooltip and what a screen reader hears. | 1 | Not for text that fits. |

## 4. Cards, stat tiles and facts

| Component | File | Rules | Used | Use instead / never |
| --- | --- | --- | --- | --- |
| `Card`, `ClickableCard` (A) | `@astryxdesign/core/Card` | Imported only in `ui/layout/Grids.tsx`, `CatalogueCard.tsx` (the layout lint refuses `Card` in screens). | 4 / 2 · ui | Record and connection sections and `HomeCard` are `src/ui` CSS. |
| `ResultActions`, `ResultCard` | `ui/overlay/ResultCard.tsx` | `ResultActions` lays out the buttons of a result, inside its panel or card. `ResultCard` composes the result and its actions for peeks. Use a neutral surface for mixed outcomes. | `test-catalog/LatestFinding.tsx`, `ResultPeek.tsx` | No local colour or button layout. |
| `PeekBand`, `PeekDetails`, `PeekProperties` | `ui/overlay/ResultCard.tsx` | Separate guidance, longer copy and labelled values below the result. | `test-catalog/TestPeek.tsx` | No nested cards. |
| `TileGrid`, `Tile`, `StatTile`, `WideTile` | `ui/layout/Grids.tsx` | `Grid columns={{ minWidth: 240, max: 4 }} gap={4}`, two per row below 40rem. Stat tile order: plain label, figure + unit, at most a bar of a real max, at most two non-zero problem facts. Whole tile is the link (chevron) or nothing is. Figures through `formatCount` / `formatFigure`. | 8 / — / 26 / — · WorkspaceOverview, gdpr, iso27001-isms, my-work | No styled `Text` as label or value, no `0 …` facts, no percentage without its count. |
| `StackedBar` with `StatLegend` | `ui/layout/HomeCards.tsx` | Counts of one whole inside a card: one bar and, under it, swatch, count and label in equal columns (one column on a phone); every count stays, zero included | A table of labels and numbers in a card |
| `ProgressFigure` | `ui/layout/Grids.tsx` | A bar with `77% · 24 of 31` under it, in list rows and peeks. | frameworks, peeks | — |
| `CatalogueCard` | `ui/layout/CatalogueCard.tsx` | One anatomy (DESIGN 4.10): mark, title (one line, medium), meta, badge only if it differs, `⋯`; one action at the bottom right. With `onOpen` the whole card opens the preview (the name is the button, never underlined) and the action stays on top. | framework catalogue | — |
| `SecretCard` | `ui/layout/Grids.tsx` | The one frame allowed inside an overlay: around a one-time secret. | 6 · ai-assistants, api-tokens, members | — |
| `SecretField` | `ui/forms/SecretField.tsx` | Every form field for a password, key, token or secret address. `isSaved` shows a fixed `••••••••••••` in the field and `Saved. Type a new one to replace it.` under its label; `savedAs` replaces the mask where the public part of the value stays readable, such as `hooks.slack.com/••••••`; `note` says why it has to be entered again. | connectors, email, webhooks, tickets, sign-in providers, AI drafting | A `TextInput` with `type="password"` for a stored secret, an empty box for a saved one, or a mask as long as the value. |
| `OptionFold` | `ui/onboarding` | First sign-in only: a group the flow filled in by itself. A tick for the whole group, one line on what comes in, how much of it is picked, and `Choose`, which unfolds its list. | onboarding | A drawer per register inside the flow, a list of every choice open at once. |
| `QrCode` | `ui/QrCode.tsx` | A QR code from rows of `1` and `0` the server sends, dark on white in both themes, with a label that says what it is for. | settings (authenticator setup) | An image built in the browser from a secret, or a third-party QR service. |
| `StartCard` | `ui/layout/HomeCards.tsx`, `home-cards.css` | The one record an outside auditor or tester starts with, or the policy a participant reads next, at the top of their My work: title link, facts, one primary button (`HomeLeadAction`), rows of what waits, then progress; `headline` (`HomeHeadline`) opens the page when it is all there is. Never on an operator screen. | my-work | — |
| `HomeBoard`, `HomeHeadline`, `HomeTabs`, `HomeLeadAction`, `HomeAuditPanel`, `HomeCard` | `ui/layout/HomeCards.tsx`, `home-cards.css` | Home only: the opening sentence, the work behind pill tabs with its first row as the page's one lead, the next audit beside it, and the program's cards under both, on the page with no frame. One fact per line. | home | — |
| `PhaseList` | `ui/layout/HomeCards.tsx`, `home-cards.css` | A process in time as a vertical list in a narrow column: a mark, a name and one date per phase. | home | `Stepper` for time |
| `Facts` | `ui/layout/Facts.tsx` | A record's facts: the Properties panel on a record or connection page; `placement="peek"` in a peek (label beside value, one column); `hasFigures` when every value is a short figure, so a phone keeps them beside their labels; blank facts not drawn. | 379 · 86 | Astryx `MetadataList` in a screen (lint); `MetadataListItem` stays. |
| `FactPills` (drawn by `Page`) | `ui/layout/FactPills.tsx` | A record's facts under its title where they have no room beside the content: state, the facts named in `leadFacts`, "N more". | every record page with `leadFacts` | Never drawn by a screen: pass `facts`, `plainFacts` and `leadFacts` to `Page`. |
| `InlineFacts`, `InlineFact`, `PersonFact` | `ui/layout/InlineFacts.tsx`, `ui/Person.tsx` | Facts on one line, `·` between, wrapping without a leading `·`. | 428 / 172 / 6 · 73 | No hand-built meta lines. |
| `TitleFacts` | `ui/layout/TitleFacts.tsx` | The two or three facts of a working screen on one line under its title; pills on a phone. | access reviews | A strip of labelled columns over a list to work through. |
| `Region` | `ui/Region.tsx` | A titled part: 18 / 26 semibold title, `gap={3}` to content, on the page itself on every page type, 32 px apart (22 Dec 2026). Keep a visible history heading after intervening content. Use `notice` for a short warning in the heading row and `banner` for a full-width element such as `PageFailure` outside the row inset. | 446 · 89 | Never `Card` + `Heading`. |
| `AsideSection`, `AsideSections` | `ui/layout/AsideSection.tsx` | A page that repeats the same kind of part several times (the clauses of ISO 27001): heading, state and `Facts` on the left, its rows on a soft surface on the right; one column below 1024 px. | 1 · iso27001-isms | One part on a page: use `Region`. Loose text on the soft surface. |
| `DetailRegion` | `ui/layout/RecordDetails.tsx` | A record's detail block inside a tab. | 17 · 6 | — |
| `PendingBox` | `ui/states/PageSkeleton.tsx` | A placeholder for a value that is still being computed. | 6 · 5 | — |

## 5. Tables and lists

| Component | File | Rules | Used | Use instead / never |
| --- | --- | --- | --- | --- |
| `RegisterTable` | `ui/layout/RegisterTable.tsx` | Owns density, dividers, hover, control size, stacking below its fit, the row fill (rounded, never wider than what holds the list: content edge to content edge on the page with the text `--spacing-3` inside; `--spacing-3` past the text inside a card). Headers 12 px normal weight secondary, no rule; numbers right-aligned tabular. | 177 · 77 | Astryx `Table` in a screen (lint). |
| `MessageEntry` | `ui/layout/MessageEntry.tsx` | One message of a conversation: initials, name and time, text, replies inside it. | Comments | A log of events is a `Timeline` with `kind="log"`. |
| `Rows`, `ListRow`, `RowSummary`, `DividerRows`, `DividerRow`, `FoldedRows` | `ui/layout/Rows.tsx` | One-line records: title line (medium) + one meta line; `⋯` on the title line; in a `RegisterTable` whose box is 1040 px or wider and holds every fact uncut (measured; the tables of one page agree through `RowColumnsScope`), `RowSummary columns` puts the facts in aligned places on the title line instead (sizes `short`, `person`, `owner`, `level`, `reference`, `text`, `phrase`, `date`, `due`, `deadline`, `time`, `long-time`; no header row). Also used for Access reviews, Applicability statements, Assets, Exceptions, Custom rules, Data subject requests, Evidence documents and requests, External findings, HIPAA assessments, safeguards, threats and versions, Incident follow-ups, Internal audits, Management reviews, Corrective actions, Devices, Leavers, People, Trainings, Processing activities, Prowler scans, Answer library, Questionnaires and their questions, Tests, Trust Center documents and Vulnerabilities. Log rows `--spacing-3` block padding. `DividerRows isNumbered` counts its entries in quiet ink, for a list somebody compares with another one (the questions read from a PDF). `DividerRows isLong` for a list of many hundred entries that changes while it is used. | 212 / 70 / 42 / 76 / 7 / 20 · 74 | No raw lists. |
| `WorkGroups`, `WorkGroup`, `WorkList`, `WorkListRow` | `ui/MyWorkLayout.tsx` | My work's queue only: sticky group headings over 44 px one-line rows on the content edge (tile, title, source, kind, date, owner, `⋯`), no hairlines. | 1 / 1 / 1 / 2 · 2 | Not for registers. |
| `InboxList`, `InboxRow`, `InboxReading`, `InboxReadingRow`, `InboxShowAll`, `InboxMessages`, `InboxMessage` | `ui/InboxLayout.tsx` | The Inbox only: a tile (logo or tinted icon), two lines and a time per notification, and the pane that reads one. | inbox | Not for registers. |
| `RowSection`, `RowSections` | `ui/layout/Rows.tsx` | A group: filled bar with no line under it, as Linear's (rounded muted fill, no border, medium label, tabular secondary count, hover overlay over the fill, in the place a row's fill has). Optional `add` places a separate ghost plus at the end for members who can create with that group value. Action group first and open. The label names the state, rows drop that chip. | 10 / 6 · connectors, controls, inbox, members | — |
| `ItemLines` | `ui/layout/ItemLines.tsx` | Lead (medium) + supporting + body, `gap={1}`. | 163 · 36 | — |
| `IndentedRow`, `NestedWorkItemRow` | `ui/layout/TextHelpers.tsx`, `ui/layout/NestedWorkItemRow.tsx` | Indent `--spacing-4`, set once. | 6 / 2 | — |
| `RowWithAction` | `ui/RowWithAction.tsx` | A summary with its one action; wraps below 640 px. `isOnFirstLine` keeps a small action (`⋯`, `Undo last change`) at the end of a long text's first line at every width. | 24 · 13 | — |
| `ListItem` (A) | `@astryxdesign/core/List` | Inside `Rows` only. | 146 · 60 | `ListRow`. |
| `Pager` | `ui/states/Pager.tsx` | `26–50` / `1–25 of 143` (en dash), two outlined steps `Previous page` / `Next page`, never a guessed total. | 53 · 24 | Astryx `Pagination` in a screen (lint). |
| `RecordPages`, `CursorPagination` | `ui/layout/RecordPages.tsx` | Cursor-paged lists; the same `Pager`, `Page 3` without a range. | 28 / 3 | No "Load more" outside newest-first logs. |
| `FilterBar`, `FilterSelector`, `NarrowFilters` | `ui/layout/FilterBar.tsx` | Search, up to two facet buttons (more stand together behind `Filters`), mode, count, then sort. Applied facets stay tinted. Each selected value has one removable token under the row, including choices folded into `NarrowFilters`. | Shared | No custom filter rows. |
| `FilterFooter` | `ui/layout/FilterBar.tsx` | At the end of the list, pass exact unfiltered and matching counts for the same scope across all pages and the screen’s clear action. Omit the action if the empty state already provides it. | Shared | Never infer a total from a partial page. |
| `DateRangeFilter` | `ui/layout/DateRangeFilter.tsx` | A first and a last day as one filter chip in a `FilterBar`: quick ranges above a range calendar, `Found \| Last 30 days ×` once set. | 1 · 3 registers | No pair of date fields in a filter row. |
| `DecisionGroup`, `DecisionRow` | `ui/layout/DecisionRows.tsx` | Records waiting for the same kind of decision, with the answers on each row. `selection` lets a row join one decision for several. | Access reviews | A register: use `RegisterTable`. |
| `SelectAllRow`, `SelectionTray`, `SelectionToolbarSlot`, `SelectionToolbarFrame`, `TableSelectionToolbar` (A) | `ui/layout/SelectAllRow.tsx`, `ui/pickers/RecordPicker.tsx`, `ui/layout/TextHelpers.tsx` | Checkboxes inside the row, shown on hover, on wide fine-pointer screens; select-all hidden until a row is selected (shows on focus); one select-all above sections. | 3 / 10 / 8 / 7 / 7 | — |

## 6. Tabs, headers and page frames

| Component | File | Rules | Used | Use instead / never |
| --- | --- | --- | --- | --- |
| Connection page | `connector-screen/ConnectorScreen.tsx` | One page frame and header for setup, failures and configured providers. | All connector pages | Pass `ConnectorActions` for commands and `results` (rows and the state of the connection) for the opening sentence and the tests by result. |
| `Page` | `ui/layout/Page.tsx` | Selects form (640 for entry, setup and short forms), standard (960 for settings, single-column records and the public portal) or wide (1200 for registers, overviews, dashboards, connections, splits, area tabs and Properties). Centre each column with equal side margins and 24 px workspace insets. The Settings pane and settings pages use the standard limit; under area tabs a settings page takes the wide frame and its fields keep the standard width. Setup and the public portal keep their 16 px phone inset. Owns wayfinding, tabs, notices and region spacing (§4.9). | 375 · 87 | No per-screen frame. |
| `PublicPortalFrame`, `PublicSection` and the `Public*` parts | `ui/layout/PublicPortal.tsx` | The public Trust Center in its three designs (`classic`, `sidebar`, `grid`; DESIGN.md §4, "The public Trust Center is a standalone portal in one of three designs"). The page passes its design, title, actions, summary, facts and sections; `data-design` on `.oc-portal` selects the layout. A section component never branches on the design. | 1 · trust-center/public | A layout of its own for a public page; `PublicTrustCenterFrame` stays for the pages beside the Trust Center. |
| `ProofRow`, `ProofList` | `ui/layout/ProofRows.tsx` | What a record rests on, row by row: mark, name, one quiet line, state and day. A row with a name alone is 48 px high, any other 64. On a phone a labelled button stands at the end of the state's line, or under it when the two do not fit; a menu alone stands beside the name. `dateLink` lets the day open something else than the row. | control page, connection pages | A table for a handful of proofs. |
| `PageSlot` | `ui/layout/PageSlot.tsx` | Lets a shared state drawn inside `Page` (the example workspace's connection) fill the page's own `status`, `notice` and `facts` (Properties panel) places. A screen that knows them passes the `Page` props instead; a `status` or `facts` prop wins, a slotted notice shows under the page's own. | 1 | Facts, a notice or a health mark drawn in the content of a record or connection page. |
| `ToggleRows`, `ToggleRow` | `ui/layout/SettingRow.tsx` | Several switches of one subject as one framed list with a hairline between them (Trust Center visibility); a `SettingRow` may sit among them. `ToggleRow`'s `note` states the setting's state in a few words under the name; what the setting is stays behind the (i). `ToggleCard` is a switch that stands alone. | 1 | One framed box per switch. |
| `PageHeader` | `ui/PageHeader.tsx` | The one `h1`: 28 / 36 semibold (24 / 32 below 640 px); actions `[secondary] [⋯] [+ Primary]`; no description line under any page title (no `description` prop; a record's own text is `Page` `summary`). | 5 direct (via `Page` everywhere) | Never `Text as="h1"` or a styled `Heading` (lint). |
| `TabList`, `Tab` (A), `TabPanel` | via `Page tabs`, `ui/layout/TextHelpers.tsx` | One tab style: 28 px pills, current on the current marker (`--oc-current-bg` / `--oc-current-ink`), medium, never black; count at 85%; no line under the row; 32 px with 44 px hit area on touch. In a drawer or content: quieter pills, min 32 px. | 21 / 69 / 15 · 18 | Never underline-only tabs, never a raw `role="tablist"` (lint). |
| `AreaNav` | `ui/layout/AreaNav.tsx` | An area's section tabs (Audits, Connectors, a framework); same pill style. | 8 · 6 | — |
| `ViewTabs` | `ui/layout/ViewTabs.tsx` | Header view tabs; `level="secondary"` (or inside the page's regions) is a segmented control. | 20 · 18 | — |
| `SegmentedControl` (A) | `@astryxdesign/core/SegmentedControl` | Two or three views of one list; never a form value, never steps. | 13 · 10 | `RadioList` in a form. |
| `Heading` (A) | `@astryxdesign/core/Heading` | Level 1 from `PageHeader` only; levels 2–3 outside `Region`; never `weight`, `size`, `type` in a screen (lint); never level 4+ (lint). | 108 · 35 | `Region`, `PeekBlock`. |
| `RequirementOutline` | `ui/layout/RequirementOutline.tsx` | A framework's requirements under sections that fold, with counts: framework preview and framework page (pattern 14). | 2 · framework-packs | Never Astryx `TreeList`; no guide lines, no rule between sections. |
| `SplitView` | `ui/layout/SplitView.tsx` | Audit evidence review, requirement tree only. | 1 · framework-packs | No `ResizeHandle` / `useResizable` in a screen (lint). |
| `PaneProperties` | `ui/layout/PaneProperties.tsx` | The facts of a reading pane that has no sections beside them (an Inbox notification), as label and value pairs in one column. | 1 · inbox | A record opened on its own is a `Page type="record"`. |
| `OriginScope` | `ui/layout/OriginScope.tsx` | Records the origin for `ArrivalBackLink`. | 22 · 9 | — |
| `ContentStack`, `TightStack`, `InlineRow`, `ProseMeasure` | `ui/layout/TextHelpers.tsx`, `ui/layout/InlineFacts.tsx` | The only stacks a screen uses; no spacing props. | 511 / 777 / 287 / 26 | No `VStack` / `HStack` in screens (layout lint). |

## 7. Forms, dialogs and drawers

| Component | File | Rules | Used | Use instead / never |
| --- | --- | --- | --- | --- |
| `FormDrawer` | `ui/overlay/FormDrawer.tsx` | Every create and edit. `size="wide"` for tables, pickers, long text, steps; `size="page"` fills the window for one long document (the policy editor): actions in the header bar from 640 px, one centred column (46rem, an A4 sheet's 210 mm on a muted page from 896 px), no card around the fields. A floating card from 640 px with header and footer bars and one plain body (`ui/overlay/panel.css`); fields in `FormSection` sections, short pairs in `FieldPair` (`ui/forms/FormSection.tsx`); 24 px inset (16 below 640). Footer: a missing field leaves the primary on and is named under the field after a press (`useMissingInput`, `onMissing`); a reason no field can fix at the start, `Cancel` (outlined), any secondary, the primary (verb + object). Dirty close asks `Discard changes?`. | 174 · 61 | No inline forms, no Astryx `Drawer` in a screen (lint). |
| `DateFieldPair`, `FixedDateField` | `ui/forms/FormSection.tsx` | A first and a last day side by side in a form, their boxes on one line also outside a drawer section; `FixedDateField` shows a recorded instant where a date would be edited, with one action back to the calendar. | 1 · github | A filter's range: `DateRangeFilter`. |
| `FormDialog`, `ReasonDialog`, `InfoDialog`, `ConfirmDialog` | `ui/overlay/Dialogs.tsx` | 520 wide. `ConfirmDialog` is the only place a destructive button is solid; focus starts on `Cancel`; `items` names the records when the title only counts them; `facts` shows labelled values to check. | 91 / 8 / 11 / 97 | No `Dialog` / `AlertDialog` in screens (layout lint). |
| `PeekPanel`, `PeekBlock` | `ui/overlay/PeekPanel.tsx`, `ui/overlay/PeekBlock.tsx` | Every record peek. Untitled facts block first; each titled block starts with a hairline and `--spacing-5`, heading at the label step, semibold. No `Card` or `Section` inside. | 53 / 175 · 37 | — |
| `InfoDrawer` | `ui/overlay/InfoDrawer.tsx` | Read-only panels that are not a register record. | 32 · 16 | — |
| `FilePreview`, `FileIdentity`, `FilePreviewColumn`, `PreviewPending` | `ui/preview/FilePreview.tsx` | An uploaded file itself (DESIGN.md "File preview"): `extent="summary"` (with `open`, on its click-to-open stage) in a peek's `Preview` section, under `FileIdentity` on a record's own page or when it shows an older version, `extent="full"` inside `InfoDialog size="fullscreen"`. PDF on canvas (PDF.js, loaded only when a PDF opens), pictures, text, CSV, xlsx sheets, docx and pptx text. | 1 · evidence-documents | Never an `iframe`, `object` or `embed`, never the file's HTML. |
| `OverlayFooterActions` | `ui/overlay/OverlayFooterActions.tsx` | Builds every footer; `outlinedFooterButtons` turns a ghost `Cancel` / `Back` into secondary. Stacks below 640 px. | all overlays | Never build a footer by hand. |
| `TextInput`, `TextArea`, `Selector`, `RadioList`, `CheckboxInput`, `CheckboxList`, `FileInput`, `NumberInput` (A) | `@astryxdesign/core/*` | 28 px between fields, 12 px label to field; mark only optional fields; errors under the field; focus ring = 1 px ring border + 3 px halo at 30%; single-line fields 40 px at every width (claude.ai's field); fields stop at 40rem; date and number fields at most 16rem outside a `FormRow`. | 322 / 222 / 196 / 79 / 60 / 23 / 23 / 12 | — |
| `DurationField` | `governance/DurationField.tsx` | A length of time: a number and its unit (minutes, hours, days) in one Astryx `InputGroup`, read and written as whole minutes. | 3 · governance | Three separate number fields, or a free-text duration. |
| `ChoiceCards` | `ui/forms/ChoiceCards.tsx` | A radio group of cards, each a small picture over its name; arrow keys move the choice; the chosen card has the accent outline and a check. `isField` puts a form field's label above it. Pictures come from the shared layer (`PublicDesignThumb`, the Appearance dialog's thumbnails). | 2 · appearance, trust-center | A text value: `RadioList` or `Selector`. |
| `CheckLines`, `KeptLines` | `ui/forms/CheckLines.tsx` | One item to take or leave with the text the decision rests on under its name: a checkbox, then its lines on the label's line. `KeptLines` shows text somebody wrote with its line breaks. | AnswerImportDrawer | A one-line help: `CheckboxInput` `description`. |
| `SplitPoint` | `ui/forms/SplitPoint.tsx` | A text to split in two: the person chooses the word the second part starts with, by a click or the arrow keys, and that part stands on the accent's wash. The buttons stand below it. | FoundQuestions | Editing the text: `TextArea`. |
| `ConditionRow` | `ui/forms/ConditionRow.tsx` | One condition of a rule built in a form: two to four short fields with hidden, numbered labels on one line (their own lines in a narrow panel), then the button that removes it. Each group's "Add" button sits in its `FormSection` `actions`. | CustomTestDrawer | A `Table` of inputs, or a free-text rule. |
| `OptionRows` | `ui/forms/OptionRows.tsx` | The answers of a question somebody writes: a radio that marks the right one, the text field, and a remove button while more than the minimum stand. The `MissingNote` (`note`) and "Add" follow the rows, and the focus stays in the form when a row is added or removed. `QuestionList` keeps several questions apart; `OptionLines` reads the answers back, one a line, the right one marked. | TrainingQuestionFields, TrainingQuestionsBlock | A choice the reader makes: `RadioList`. |
| `MultiSelector` (A) | `@astryxdesign/core/MultiSelector` | In a form `triggerDisplay="labels"`; `count` is for filter bars. | 50 · 20 | — |
| `FormLayout` (A), `FormRow` | `@astryxdesign/core/FormLayout`, `ui/layout/TextHelpers.tsx` | `FormLayout` owns field spacing; `FormRow` for side-by-side pairs. | 28 / 12 | — |
| `DateField`, `DateTimeField` | `ui/DateField.tsx`, `ui/DateTimeField.tsx` | The fixed date format; `(UTC)` suffix where the server compares with a UTC day. | 108 / 11 | Never a native date input. |
| `PersonPicker`, `OwnerField`, `RecordPicker`, `ControlPicker` | `ui/pickers/*`, `ui/people/OwnerField.tsx` | People by name; owner changes in place; pickers in a wide `FormDrawer`. | 55 / 17 / 9 / 6 | No `Selector` over unbounded lists. |
| `DescriptionTip` | `ui/DescriptionTip.tsx` | The (i) after a section title that holds its plain-text help (Astryx `InfoTip`); `Region` and `FormSection` draw it from `description`. A field's help is its `labelTooltip`. | Region, FormSection | No grey help line under a title. |
| `SettingRows`, `SettingRow`, `SettingFold`, `SettingsGroup` | `ui/layout/SettingRow.tsx`, `ui/layout/SettingsGroup.tsx` | One bordered group per region (1 px border, container radius, hairlines between rows); title and description above the box; buttons never shrink. `SettingFold` keeps the settings that all say the same behind one row at the end of the list; one that differs stays in view. | 9 / 17 / 5 · settings, notifications | — |
| `Switch`, `Collapsible` (A) | `@astryxdesign/core/*` | `Switch` saves on change in settings; `Collapsible` trigger as a quiet row, `Show full revision`. | 1 / 20 | — |

## 8. Empty, loading, failure and feedback

| Component | File | Rules | Used | Use instead / never |
| --- | --- | --- | --- | --- |
| `EmptyState` (L) | `ui/states/EmptyState.tsx` | Title says what is missing; at most one sentence; at most one secondary action (never ghost). `placement="page"`: blank slate in a dashed frame (1 px, 16 px radius, faint wash; Linear), centred; in a titled region or `"region"`: the same frame, compact; inside a card, peek, drawer or dialog: quiet, start-aligned, no frame. Empty Settings panes framed and centred. | 144 · 53 | Astryx `EmptyState` (212 · 40 legacy) moves when touched. |
| `PageFailure`, `Notice` | `ui/states/PageFailure.tsx`, `ui/states/Notice.tsx` | One callout per place in the `Page notice` slot: tone border, faint tint, tone in the icon only, medium title, 12 px corners. Most severe wins. `Retry` is the one retry label. | 590 / 25 | No bare `Banner` for page conditions; no `role="alert"` paragraph (lint). |
| `Banner` (A) | `@astryxdesign/core/Banner` | Form errors at the top of the drawer; dismissable only without an action. | 383 · 77 | `Notice` / `PageFailure` on pages. |
| `FullPageState`, `RecordNotFound` | `ui/states/FullPageState.tsx` | `404` numeral only for an address; other marks a 40 px icon tile; `RecordNotFound` uses `isRecord` inside the record's `Page`. | 3 / 27 | — |
| `NotSetUp` | `ui/NotSetUp.tsx` | One bordered panel: plug tile, name and `Not connected`, consequence, who sets it up; link medium, no underline. | 12 · 9 | Never a warning, never `Retry`. |
| `PageSkeleton`, `RegionSkeleton`, `PeekSkeleton`, `DividerRowsSkeleton`, `InlineTextSkeleton`, `CellPendingSkeleton` | `ui/states/PageSkeleton.tsx` | The page's shape; a text line is a 12 px bar in a 20 px line; no full-width slab; one slow pulse after `--duration-medium`. | 43 / 158 / 36 / 5 / 6 / 32 | Astryx `Skeleton` in a screen (lint). |
| `Spinner`, `ProgressBar` (A) | `@astryxdesign/core/*` | `Spinner` only in a busy button or an unknown-size region. `ProgressBar` always with `max` (lint). | 2 / 5 | — |
| `useActionToast` | `ui/feedback.ts` | Every success and in-place failure; failure is the same inverted card with an error icon. A form drawer clears toasts on open. | all actions | `useToast`, `Toast` imports (lint). |

## 9. Charts and timelines

| Component | File | Rules | Used | Use instead / never |
| --- | --- | --- | --- | --- |
| `SegmentedBar` | `ui/SegmentedBar.tsx` | 8 px track, rounded outer ends, 2 px gaps, at most four parts (lint); acted-on part in full ink, neutral part light gray; legend of 8 px swatches, label, count; total said once. | 2 · connector-coverage, home | No pie charts. |
| `ResultColumns`, `ResultSpark`, `ProgressTrend`, `ProgressTrendGrid`, `ChartTable` | `ui/charts` | Recorded history by day, week or month: result columns, one progress line per framework on its own soft tile, a small picture for a row, and the figures as a table. The plot is a slider whose value is the step read above it. | trends | Empty slot for a gap. No chart library. |
| `SeverityGrid`, `SeverityCell`, `SeverityLegend` | `ui/layout/SeverityGrid.tsx`, `ui/layout/SeverityCell.tsx` | The only severity tint: empty faintest, low gray, medium warning, high error; dark: empty outlined, medium/high at 40%; both axes named (`columnAxis`, lint); legend in words. | 1 · risk-register | No other severity colour. |
| `RegisterOverview` | `ui/layout/RegisterOverview.tsx`, `register-overview.css` | What a register adds up to, above its rows: one or two `SegmentedBar` figures on one soft surface, and one button that unfolds the detail behind them. | risk register | One per page; the detail is folded until asked for, and the choice is remembered. |
| `TimelineEntry` | `ui/layout/TimelineEntry.tsx` | In `Timeline`, one rail with a round mark per entry; changes as label beside value, `old → new`. | 15 · 9 | No revision tables. |
| `Stepper`, `Step` (A) | `@astryxdesign/core/Stepper` | 3–6 steps of one or two words; horizontal only (lint); below 40rem `Step 2 of 4 · <name>`; two steps use a subtitle instead. | 6 · 5 | Never `SegmentedControl` for steps. |
| `RelativeTime` | `ui/DateText.tsx` | Only in lists read by recency (Inbox, latest check, latest run): `8 min ago`, `3 h ago`, `2 d ago`, then the date; exact time as title. | 4 · home, inbox, test-catalog | `DateText` everywhere else. |

## 10. People, identifiers and text

| Component | File | Rules | Used | Use instead / never |
| --- | --- | --- | --- | --- |
| `PersonCell`, `PersonTitle`, `CodeTags`, `LateFact`, `RowTile` | `ui/layout/RowFacts.tsx` | A register row's facts with a shape: initials and name in a column or as the title, requirement codes as tags, a passed date, a neutral leading icon. | registers | A hand-made span; a tint for a state. |
| `GroupMark` | `ui/layout/GroupMark.tsx` | A list group's state as a solid glyph before its name. Not where each row leads with its own mark (Controls). | registers, Home, My work | A coloured dot. |
| `PersonAvatar` | `ui/PersonAvatar.tsx` | Initials on the person's own tint, always beside the name. | `Person`, `PersonCell` | Alone, without the name. |
| `personOption` | `ui/people/personOption.tsx` | A person as an option of an `Owner` filter: initials, then the name. | 6 registers | A bare name in a list of people. |
| `Person` | `ui/Person.tsx` | Avatar + display name; relationship label, `You`, `Left the workspace` as supporting text. | 193 · 53 | Never a member ID; Astryx `Avatar` only inside `Person`. |
| `Identifier` | `ui/Identifier.tsx` | Muted chip, hairline ring, `font-size-adjust: 0.5`, middle-truncated past 16 characters, secondary copy icon; Details tabs, receipts, export dialogs, Access facts only. | 122 · 41 | `MachineText` in rows. |
| `DateText` | `ui/DateText.tsx` | `3 Dec 2026`, `3 Dec 2026, 12:00 GMT+3` in `<time>`: a time in the viewer's zone, named, with UTC in the tooltip; never raw ISO. | 1081 · 95 | Astryx `Timestamp` for visible text. |
| `WrittenText`, `MachineText`, `BreakAtSeparators`, `TruncatedMachineValue`, `Fingerprint` | `ui/WrittenText.tsx`, `ui/layout/TextHelpers.tsx`, `ui/BreakAtSeparators.tsx`, `ui/Fingerprint.tsx` | Long text wraps; machine values monospace at the line's size; fingerprints named `revision fingerprint`. | 353 / 268 / 196 / 23 / 2 | — |
| `Code`, `CodeBlock` (A) | `@astryxdesign/core/*` | Only for what people copy: repository names, setup values. | 31 / 10 | `RequirementCode` for requirement codes. |
| `Text` (A) | `@astryxdesign/core/Text` | Body plain; `color="secondary"` for supporting sentences; `type="supporting"` only for metadata; lead `weight="medium"`; never `weight="bold"` (lint), never `type="body"` or `size` (layout lint), never `as="h1"`–`"h3"` in a screen (lint). | 2633 · 108 | — |
| `formatCount`, `formatFigure`, `formatDate` | `ui/format.ts` | Every count and figure grouped in thousands; dates day first; a time in the viewer's zone with the zone named (`viewerDay` for day groups). | — | No `toLocaleString` in screens. |

## What lint enforces

`apps/web/eslint.config.js` (`pnpm --dir apps/web lint`), on top of the layout, stylesheet, drawer and feedback rules in
DESIGN.md §0:

| Rule | Where | Message points to |
| --- | --- | --- |
| No `Badge` / `StatusDot` import (static or lazy) | everywhere but `src/ui/status` | a status family |
| No `text-decoration: underline` in a stylesheet outside `@media (forced-colors: active)` | `src/**/*.css` and CSS in `.ts`/`.tsx` (`scripts/no-underline-check.mjs`, run by `pnpm lint`) | the hover fill (`ui/ui.css`) |
| No `hasDivider` (except `={false}`) on `DialogHeader`, `DrawerHeader`, `LayoutHeader`, `LayoutFooter` | `src/ui/overlay` | DESIGN 1.6 Chrome |
| No `Button variant="destructive"`; no ghost `Button` with `href`; no `Text as="h1"`–`"h3"`; no `weight` / `size` / `type` on `Heading`; no `variant` on `PageHeaderMenu`, `SortMenu`, `ActionLink`; no ghost `Button` in `cancelAction`; no `Token` without `onRemove` | screens | `ConfirmDialog`, `ActionLink`, `Region` / `PageHeader`, a status family |
| No Astryx `Table`, `Pagination`, `Skeleton`, `MetadataList`, `ResizeHandle` / `useResizable` | screens | `RegisterTable`, `Pager`, `PageSkeleton`, `Facts`, `SplitView`, `StatTile` |
| No `Breadcrumbs separator`, `weight="bold"`, colour literal on `color`, raw `role="tablist"`, icon-only `Button` without `label`, `hasUnderline` (but `false`) on any element, an underline in a style object, `weight` on `TextLink`, vertical `Stepper`, `ProgressBar` without `max`, `SeverityGrid` without `columnAxis`, `SegmentedBar` with more than four parts | everywhere | DESIGN 4.2, 4.4, 4.9 |

## Follow-ups (rules not yet linted because screens still break them)

| Rule | Sites today |
| --- | --- |
| No `Button aria-pressed` (use `ToggleButton`) | `controls/ControlEvidenceSubmission.tsx:64` |
| No `MoreMenu` in a header `actions` slot | `settings/AiDraftingSettings.tsx:69` |
| No `Link onClick` without `href` | `email-domains/EmailDomains.tsx:284`, `framework-packs/PackLicence.tsx:22` (a `TextLink` with `onClick`) |
| No `Heading level={1}` outside `PageHeader` | `WorkspaceSignIn.tsx:170,179`, `unsubscribe/UnsubscribePage.tsx:98` |
| No ghost action in an `EmptyState` | `people-register/OrgChart.tsx:53,61` |
| No `Spinner` outside a busy button | `example-roles/ExampleRoleChooser.tsx:50`, `iso27001-isms/RisksSection.tsx:351` |
| No dismissable `Banner` with an action | `controls/ControlProwlerEvidence.tsx:601` |
| No `StatusMark tone` / `form="badge"` in a screen | `inbox/InboxView.tsx:149,167` |
| No Astryx `Avatar` outside `Person` | `settings/WorkspaceSettingsSection.tsx` |
| No `variant` inside `FilterBar`; `MultiSelector` in a form with `triggerDisplay="labels"` | 13 and 21 sites |
| Ghost text buttons become secondary | 114 sites |
| Astryx `EmptyState` / `Banner` move to `ui/states` | 116 and 139 imports |
| Lead `Text weight="semibold"` becomes `medium` | 150 sites |
