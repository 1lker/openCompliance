# Design language

Open Compliance uses [Astryx](https://astryx.atmeta.com/) with the Neutral theme. The default is Light and Monochrome. Appearance offers Light, Dark and System modes and the accents defined in [appearance.tsx](apps/web/src/appearance.tsx). Preferences stay on the current device. Optional accents extend Neutral's accent tokens with colors from its own palette. Figtree and the Neutral icon set ship with the app.

Use neutral surfaces, text, lines and badges for the base interface. Keep semantic outcomes independent of the selected accent. Use Astryx error red for failed checks and destructive actions, warning amber for insufficient evidence, and neutral for passed checks. Pair each check outcome with its text label and icon.

## Shared components

- Start with the Astryx component for each control. Keep spacing and geometry on the theme scale, and use the component's role-based radius for controls, menus and dialogs. Add local CSS for layout, wrapping and scoped adjustments to existing tokens.
- Use Figtree for interface text, a monospace face for identifiers, and tabular figures for comparable counts. Use one icon family, keep active navigation and hover neutral in both modes, and reserve semantic colors for results and actions. Pair icon-only controls with an accessible name and tooltip.
- Use the same page heading and action alignment across views. On desktop (`>= 1024 px`), use a full-height collapsible workspace rail with brand header, primary navigation, operator connector access (`GitHub connection`), and an anchored bottom dock containing workspace identity (monospace `<bdi>` workspace ID + neutral role badge), `Appearance`, and `Sign out`. On narrow screens (`< 1024 px`), keep the compact header minimal (`Open Compliance` + `"Open navigation"` toggle) and show the full rail and bottom dock inside the Astryx mobile drawer with its keyboard focus handling. Keep view-specific actions (such as `Download evidence`) in the page header. Keep the sidebar mounted across ordinary navigation. Touch controls have at least 44 CSS px hit targets.
- Measure foreground and background contrast in the rendered app. Check room for focus, visible controls and long workspace names at 320 px with 200% text, in addition to the browser and viewport matrix. Wide tables own their horizontal overflow.

## Loading and refresh

- Use the companion layout when loading each page. Overview reserves its framed check-result cards and recent ledger rows. Evidence reserves its framed checks-list rail (header, column strip, and check rows) alongside its inspection detail sheet (header badges, metadata surface, rule, and numbered observations). Roadmap and GitHub preserve their own reading structure. Use Astryx Skeleton, a single accessible status and a busy region with static placeholders.
- Show a minimal loading header while the initial session is being checked. Ordinary navigation retains the confirmed workspace shell, including Back and Forward behavior. Scope or permission changes clear previously loaded evidence.
- Keep the last authorized results and their load time visible during a temporary refresh failure. Use the same banner and retry action across views, and show the loading, empty and denied states at their respective points in the request lifecycle.

## Workspace overview

- Use a standalone sign-in screen for protected workspace entry. Show the active workspace and real navigation in the signed-in shell. Keep the navigation reachable from the mobile layout and preserve visible focus when it opens or closes.
- Show total, failed, insufficient-evidence and passed counts in framed neutral result cards. The Overview summary uses the same authorized check scope as Evidence.
- Show the five latest checks in API order inside a framed audit ledger with monospace repository slug, concise tabular UTC timestamp (preserving the full recorded ISO timestamp in `dateTime`) and outcome. Open an individual check through its Evidence URL.
- Use the shared loading, empty, permission and failure states for both check views.

## Evidence workspace

- Use the Astryx app shell, headings and stacks for page structure. Use theme spacing tokens for responsive gutters and keep local CSS to layout and wrapping.
- Open a check with a button in the primary cell of the checks table. Mark the current check with `aria-current`. A check ID in the Evidence URL opens that record when available. On mobile, opening a check moves focus to its detail heading. Back to checks restores focus to the active row.
- Put the repository and checked time in the metadata list, followed by the check rule and ordered observations. Every observation identifies its source and recorded time. Show UTC timestamps to the precision recorded. Let long evidence text wrap and preserve its line breaks.
- Use Astryx spinner, banner and empty state for request feedback. Keep interface copy free of emoji and preserve imported evidence.
- Review at 360, 768 and 1440 CSS px in Chromium and WebKit. Check keyboard navigation, focus, long evidence strings and WCAG 2.2 AA contrast.

## Interaction and review rules

- Keep the current workspace and view visible. Use real links for views and keep the selected view in the URL. Keep the record and its sources together on wide screens. Stack them in reading order on narrow screens and restore focus to the exact control that opened the detail. [Codex desktop and review surfaces](https://openai.com/index/introducing-the-codex-app/) · [Codex mobile review](https://developers.openai.com/blog/mastering-codex-remote-for-engineering) · [Claude Projects](https://www.anthropic.com/news/projects)
- Separate work status, review state, and source freshness. Show dates and outcomes from observed data. Keep the last usable result visible through a temporary refresh failure and identify its age. [Claude Artifacts](https://www.anthropic.com/news/artifacts)
- Use Astryx typography, focus, density, and spacing. Use local layout CSS for breakpoint and wrapping behavior. Keep source IDs, exact timestamps, and keyboard labels readable. Show a word or icon plus a word for every status.
- Ship the monochrome default and verify each supported appearance mode. Check the actual foreground against the selected and hovered surfaces. Include 320 px reflow, 200% text scaling, visible keyboard focus, menu dismissal, and preference persistence when those behaviors change. [WCAG 2.2](https://www.w3.org/TR/WCAG22/)

## Astryx tooling

- Treat this file as the authoritative project design guide. When working in `apps/web`, use the project-scoped Astryx `0.7.17` component and CLI reference skill in [SKILL.md](apps/web/.agents/skills/astryx-project/SKILL.md) alongside these project rules, and verify project setup and compiled output with `pnpm --dir apps/web astryx:doctor` and `pnpm --dir apps/web astryx:doctor:built`. See the [Astryx workflow and theme audit](docs/astryx-workflow-and-theme-audit.md).

## Page header and wording

- Every view opens with one header: heading, optional one-line description, and the view's actions right-aligned on the same row at `>= 1024 px`; below that, stack heading, description, then actions at full width. One primary action per view; everything else is secondary, ghost or in a `MoreMenu`. The navigation label equals the page title.
- Never present a verdict of compliance or certification, and never the words certified, compliant or audit-ready about the workspace. The certification decision belongs to the independent auditor in every label and export.
- Never show one readiness score or percentage. Show counts with their denominators and the records behind them.
- Connector health, source coverage, check result and reviewer disposition are separate facts with separate labels; never merge two into one word, color or column. Do not call a record-level reviewer disposition an attestation.
- Show people by display name. Labels name the relationship: `Owner`, `Reviewer`, `Assignee`, `Recorded by`, never `Member ID`. The ID follows in monospace as secondary text only where people can share a name.
- Name records by their human title, never by a digest. Middle-truncate identifiers longer than 16 characters in monospace and pair them with a copy `IconButton` whose accessible name says what it copies.

## Patterns

Each pattern names the Astryx `0.7.17` components it is built from. Shared states apply everywhere: loading is the view's companion `Skeleton` layout; empty is an `EmptyState` that names the next step (or, for roles that cannot act, who can); denied is the shared warning `Banner` used by `App.tsx`; failure is the shared error `Banner` with `Retry` that keeps the last good result and its load time. Loading, data and errors never shift the layout. Name the pattern you used in the pull request.

### 1. Register list and record detail

Use for every register of owned, revised records: controls, risks, policies, tests, documents, vendors, processing activities, requests, incidents, audits, scope, people.

- Components: `Table`, `TextInput` (search), `MultiSelector` (status and owner filters), `Pagination`, `Link`, `Heading`, `Badge` or status text per pattern 7, `Timestamp`, `MetadataList`, `MetadataListItem`, `TabList`, `Tab`, `Collapsible`, `Code`, `Button`, `MoreMenu`.
- List: search and filters sit in one row above the table and come before it in tab order. Columns: title (a `Link` to the record), owner, status, governing date (next review, effective, due or expiry, named in the header), then at most two register-specific columns. Paging is server-side; search and filters reset to page 1; the page, query and filters live in the URL.
- Detail: header with title, lifecycle status and actions; a `MetadataList` summary (owner, status, governing date, current revision and who recorded it); then `TabList` tabs `Evidence`, `Mappings`, `History`, `Activity` (omit a tab the record type does not have; keep the order).
- History: a vertical timeline of revisions, newest first. Each revision shows number, who recorded it, `Timestamp`, and only the fields that changed, with old and new values; unchanged fields stay behind a `Collapsible` named `Show full revision`.
- 1440 px: list and detail side by side (list about two fifths); the selected row keeps `aria-current`. 360 px: the detail replaces the list; a `Back to <register>` button sits above the detail heading. Columns beyond title and status move into the row as supporting text; the table owns any horizontal overflow.
- States: list and detail have separate skeletons; an empty register names the create action; an empty search says `No <records> match` with a `Clear filters` button; a record that is missing or in another workspace shows the same not-found `EmptyState`.
- Focus: the selected record ID is in the URL and opens on load. Opening a record on mobile moves focus to the detail heading; Back restores focus to the row's title link. Arrow keys move between tabs; the active tab is in the URL.
- Reference: the Controls register (`apps/web/src/controls/ControlRegister.tsx`) is the reference implementation: title links with `aria-current`, search and applicability filter before the table, the opened control beside the list at `>= 1024 px` and alone with `Back to controls` below it, the selected control and active tab in the URL, owner, evidence and next review columns with the overdue state as icon and text, a header strip of owner, applicability, next review, evidence and framework references above the tabs, and a revision history that names changed fields with old and new values. It has no `Activity` tab yet because activity cannot be read per control; server-side paging and search are still to come (IAN-59).

### 2. Create and edit forms

Use for every record form and every form longer than two fields.

- Components: `Drawer`, `DrawerHeader`, `Layout`, `LayoutContent`, `LayoutFooter`, `FormLayout`, `Field`, `FieldLabel`, `FieldStatus`, `TextInput`, `TextArea`, `Selector`, `RadioList`, `CheckboxInput`, `DateInput`, `DateRangeInput`, `DateTimeInput`, `NumberInput`, `FileInput`, `Typeahead`, `Dialog`, `Banner`, `Spinner`, `Button`, `Toast`.
- Open forms in a `Drawer` (`purpose` form) from the header action or the record's `Edit` action; never inline in the page. Use `Dialog` only for forms of one or two fields. Edit opens with the current revision's values and says which revision it changes.
- Mark only the exception (`defaultOptionality`). Field help states the rule (`UTC, first excluded date`), not the field name again. Conditional fields appear only once their condition is met. People fields use the member picker (pattern 9), never an ID input.
- Validate on blur and on submit; tie each message to its field with `FieldStatus`; on submit move focus to the first invalid field. Server errors that belong to no field go in an error `Banner` at the top of the drawer. The footer holds the primary submit and `Cancel`; a disabled submit says what is missing in supporting text beside it.
- 1440 px: drawer on the end side, the list stays visible behind it. 360 px: the drawer fills the width; the footer stays pinned.
- States: submitting disables the footer and shows a spinner in the submit button; success closes the drawer, shows a `Toast` and selects the saved record; denied and conflict (`The record changed since you opened it`) keep the user's input.
- Focus: focus starts on the first field; Escape and `Cancel` close with a confirm only when input changed, and return focus to the opener.
- Reference: none yet (current forms render inline); first built by IAN-58.

### 3. Multi-step setup and first run

Use for installs, connector setup, framework activation and starter programs.

- Components: `Stepper`, `Step`, `Section`, `FormLayout`, `Field`, `FieldStatus`, `Button`, `Banner`, `List`, `ListItem`, `Icon`, `Code`, `CodeBlock`, `EmptyState`.
- A page, not a modal: header, `Stepper` (horizontal at `>= 1024 px`, vertical at 360 px), one step's content, then `Back` and `Continue` in a footer row. Each step saves on `Continue`; reload resumes at the first incomplete step from server state.
- Each verification step lists what was tested as rows with result text and icon (pattern 7) and the exact fix for each failure; `Continue` stays enabled when a failure can be fixed later, and the final step lists what is still open.
- The last step ends on a real destination (the configured view), never on a dead end.
- States: skeleton of the stepper and step body; denied for non-operators; a failed save keeps input and shows the error `Banner` inside the step.
- Focus: moving to a step focuses its heading; completed steps are reachable with `onStepClick`; future steps are not.
- Reference: none yet; first built by IAN-57.

### 4. Work queue and needs attention

Use for overdue, failed, expiring or unowned work across scopes, and for the Overview attention list.

- Components: `Table`, `MultiSelector` (kind, owner, scope), `SegmentedControl` (`Mine` / `Everyone`), `Link`, `Timestamp`, `Icon`, `Text`, `Pagination`, `EmptyState`.
- One row per item: what needs attention (link to the record), why (time state or result per patterns 7 and 8), owner, governing date, and the record's own primary action as a secondary button. Order by urgency computed on the server (overdue before due soon, then by date); show the order in the header (`Oldest first`).
- Overview shows the first page of the same query with `View all` to the full queue; counts carry their denominator (`4 of 31 controls overdue`).
- 1440 px: table. 360 px: each row stacks title, reason, owner and date; the action sits on its own line at full width.
- States: skeleton rows; denied for roles without the queue; failure keeps the last list and its load time; empty says `Nothing needs attention` and names what is watched; a missing owner is itself a row (`No owner`), never a blank cell.
- Focus: completing an action from the queue removes the row and moves focus to the next row's title.
- Reference: `apps/web/src/overdue-evidence/` (single kind, no filters); the cross-scope queue: none yet, first built by IAN-84.

### 5. People and member tables

Use for workspace members, the people directory, handovers, leavers, onboarding and training.

- Components: `Table`, `Avatar`, `Text`, `Code`, `TextInput`, `MultiSelector`, `Pagination`, `MoreMenu`, `Drawer`, `Timestamp`.
- Columns: name (`Avatar` initials, display name, email as supporting text), role in plain text, source (identity provider or manual), status per pattern 7 (active, ended), last relevant date. Member IDs appear only in the detail, in monospace with copy.
- Row actions (`Change role`, `Hand over work`, `Remove`) live in a `MoreMenu`; `Remove` and `Revoke` follow pattern 11. The current user's row says `You` and cannot remove itself.
- 1440 px: full-width table inside the register layout (pattern 1), person detail beside it. 360 px: name and role on the first line, status and date as supporting text; the `MoreMenu` stays at the row end with a 44 px target.
- States: skeleton rows; denied for roles that cannot list members; failure keeps the last list; an empty directory names the identity provider sync or `Add person`.
- Focus: after a role change focus returns to the row's `MoreMenu`; after removal, to the next row.
- Reference: none yet; first built by IAN-79.

### 6. Role start screens

Use for what an auditor, tester or participant sees after sign-in.

- Components: `AppShell`, `TopNav` (participant) or the workspace rail, `Heading`, `Text`, `List`, `ListItem`, `Link`, `Button`, `Timestamp`, `EmptyState`, `Banner`.
- Start on the role's own work, not on Overview: auditor, the engagements they are invited to with period and access end; tester, their open findings; participant, the policies, requests and training assigned to them. Each list item names the action (`Acknowledge`, `Respond`, `Review`) and its due date (pattern 8).
- Show who invited them and the workspace name; never show workspace-wide counts the role cannot open.
- 1440 px: a single reading column with a sidebar only when the role has more than one view. 360 px: the same column; actions full width.
- States: skeleton of the list; failure keeps the last list with `Retry`; denied never applies to a role's own start screen. Empty says what will arrive and who sends it (`Your compliance team assigns policies here`) and offers `Sign out`; expired access shows a warning `Banner` naming the end date and the inviting operator.
- Focus: after sign-in focus lands on the page heading; completing an item returns focus to the next open item.
- Reference: none yet (current reviewer and participant screens are empty dead ends); first built by IAN-128.

### 7. Status vocabulary

Every status is a word plus an icon, readable in greyscale. Neutral by default; warning amber only for insufficient evidence and items needing attention; error red only for failed checks and destructive actions. The five families use different forms so they cannot be confused.

| Family | Form | States (text · tone) |
| --- | --- | --- |
| Connector health | `StatusDot` with `icon` and a visible label | Connected · neutral; Needs attention · warning; Not connected · neutral; Paused · neutral |
| Source coverage | `Icon` + `Text` with a count (`12 of 14 sources`) | Covered · neutral; Partly covered · warning; Not covered · warning; Not assessed · warning |
| Check result | `Badge` with icon (the only status `Badge`; category tags such as the role badge stay neutral) | Passed · neutral; Failed · error; Insufficient evidence · warning; Not run · neutral |
| Reviewer disposition | `Token` with icon, labelled with the reviewer's name | Pending review; Accepted; Exception noted; Follow-up requested; Follow-up resolved · all neutral |
| Record lifecycle | `Icon` + `Text` beside the title and in the Status column | Draft; In review; Approved; In force; Superseded; Active; Ended; Revoked; Retired; Withdrawn · all neutral |

- Dispositions stay neutral: the product does not tone an auditor's conclusion. Lifecycle stays neutral: revoked and retired are states, not failures.
- Use one icon per state across the product; do not reuse a result icon for a lifecycle state. No orange, teal, green, blue or purple statuses.
- 1440 and 360 px: the same form at both sizes; a status never truncates and wraps under the title on narrow rows.
- States: while loading, reserve the status width with a `Skeleton`; unknown or denied facts read `Not available`, never a guessed state; a failed refresh keeps the last status with its load time.
- Focus: statuses are text, not controls; a `StatusDot` tooltip is reachable from its labelled row, never the only place the meaning appears.
- Reference: check result badges in `apps/web/src/evidence/`; the other four families: none yet as written here, first built by IAN-124 (one badge set), IAN-58 (health) and IAN-62 (lifecycle).

### 8. Time states and timestamps

Use wherever a date governs work.

- Components: `Timestamp`, `Icon`, `Text`.
- States: Due soon · neutral, clock icon; Overdue · warning; Expired · warning; Stale (evidence older than its collection schedule) · warning; Period ended · neutral. The server computes the state against its clock and a documented setting; the web renders the result and never recomputes it.
- Text pairs the state with the date: `Overdue · due 28 Nov 2026`, `Expires 14 Jan 2027`. Do not use relative phrases alone.
- Timestamps: one concise UTC form in body text and tables, `3 Dec 2026, 02:48 UTC` (`Timestamp` with `timezoneID` UTC and the timezone shown), dates alone as `3 Dec 2026`. The element carries the full recorded ISO value in `dateTime`; never print microseconds in body text. Evidence observations keep the recorded precision in their detail view as the existing rules require.
- 1440 px: state and date share the governing-date column. 360 px: state and date wrap to their own line under the title.
- States: a missing date reads `No due date` (or `No review date`), never blank; loading, denied and failure follow the host pattern.
- Focus: a `Timestamp` hover card opens on keyboard focus and is copyable; the visible text alone must carry the state.
- Reference: Overview ledger timestamps (`apps/web/src/WorkspaceOverview.tsx`); time states: none yet, first built by IAN-84.

### 9. Member and record pickers

Use to choose a person (owner, reviewer, assignee) or records (evidence, samples, controls) for another record.

- Member picker: `Typeahead` with `hasEntriesOnFocus`, results showing display name, role and email; the chosen person shows as name with a clear control. Only eligible members are offered; ineligible ones appear disabled with the reason (`Already the operator`).
- Record picker: a `Drawer` with `TextInput` search, `MultiSelector` filters, a `Table` with `CheckboxInput` per row, and a tray of selected items as removable `Token` chips with a count and limit (`3 of <limit> selected`). Row warnings come from the server (`Outside the audit period`) and show as warning text with icon in the row and in the tray before submit.
- One primary button on the screen: `Add 3 records` in the drawer footer; per-row select buttons are not used.
- 1440 px: drawer about half the viewport; tray in the drawer footer above the button. 360 px: full-width drawer; the tray collapses to a count that expands into the list.
- States: skeleton rows; `No records match`; denied and failure inside the drawer; selections survive paging and filtering.
- Focus: Space toggles a row; Escape closes the drawer and returns focus to the field that opened it; removing a tray item focuses the next item.
- Reference: `apps/web/src/assignment-members/` (member choice); record picker: none yet, first built by IAN-112.

### 10. Bulk actions

Use when the same action applies to many rows: reassign, acknowledge reminders, revoke access, mark reviewed.

- Components: `Table` selection, `TableSelectionToolbar`, `Button`, `MoreMenu`, `AlertDialog`, `Toast`, `Banner`.
- Selecting rows shows the `TableSelectionToolbar` above the table with the count, actions and `Unselect all`; selection across server pages is explicit (`Select all <n> matching`).
- Every bulk action confirms with the count and the consequence; destructive ones follow pattern 11. Results report per item: `<n> updated, <m> skipped` with a `Banner` listing skipped rows and reasons.
- 1440 px: the toolbar replaces the filter row while rows are selected. 360 px: the toolbar sticks to the bottom of the viewport with the count and one action plus a `MoreMenu`.
- States: actions are disabled with a busy label while running; rows the user cannot change are not selectable and say why; denied hides the action; a failed request changes nothing and keeps the selection.
- Focus: the toolbar is reachable right after the table header; after the action, focus returns to the table and the result is announced.
- Reference: none yet; first built by IAN-72.

### 11. Confirmation and destructive actions

Use for revoke, remove, retire, reject, delete and any action that cannot be undone.

- Components: `MoreMenu`, `Section`, `AlertDialog`, `TextArea`, `Button`, `Toast`.
- Destructive actions live in a `MoreMenu` or a separated `Danger zone` section at the end of the detail; never beside export, edit or other routine buttons. The menu item is the only place error red appears before the dialog.
- The `AlertDialog` names the record and the consequence (`Revoke access to Synthetic November release audit? The reviewer loses access now. Recorded dispositions stay.`); the confirm button repeats the verb. Where a reason is recorded, the dialog holds the one reason field.
- 1440 px: the `MoreMenu` sits at the end of the header actions; 360 px: it stays in the stacked header row with a 44 px target, and the dialog fits the width.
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

- Components: `TreeList`, `SegmentedControl` (`All` / `No control` / `Mapped`), `TextInput`, `Text`, `Icon`, `Link`, `MetadataList`, `Table`, `Button`, `EmptyState`.
- Each requirement node shows its reference (`CC6.1`), title and mapped-control count; requirements without a control show `No control` as warning text with icon. Never show a framework-wide percentage.

| Region | 1440 px | 360 px |
| --- | --- | --- |
| Header | Framework name, version, `Map control` primary | Same, action full width |
| Filter row | `SegmentedControl` + search, one row | Stacked |
| Tree | Left column, about two fifths | Full width |
| Requirement detail | Right column: text, mapped controls `Table`, cross-mapped requirements | Replaces the tree; `Back to requirements` |

```text
1440: [Header .................................... Map control]
      [All | No control | Mapped]  [Search requirements      ]
      [Tree: CC6 > CC6.1 (2) ...  ] [CC6.1 Logical access    ]
      [      CC6.2  No control    ] [Mapped controls table   ]
360:  [Header] [Filter] [Tree]  -> select -> [Back] [Detail]
```

- States: tree skeleton; a framework with no pack activated shows the activation step (pattern 3); shared denied and failure.
- Focus: arrow keys move through the tree, Right and Left expand and collapse, Enter opens the detail; the selected requirement is in the URL; Back returns focus to its node.
- Reference: none yet; first built by IAN-92.

### 15. Calendar-period evidence view

Use to show whether recurring evidence exists for each interval of an operating period.

- Components: `Table`, `Text`, `Icon`, `Timestamp`, `DateRangeInput`, `Selector` (interval source), `Link`, `Banner`.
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

Use for email and webhook notifications about due, overdue and failed work, per workspace and per person.

- Components: `Section`, `Heading`, `Table`, `Switch`, `Selector`, `FormLayout`, `Field`, `FieldStatus`, `TextInput`, `Button`, `Banner`, `Toast`.
- Rows are events (`Evidence request overdue`, `Check failed`, `Access ends soon`); columns are channels (`Email`, `Webhook`) with a `Switch` each, labelled with event and channel. Webhook destinations are a separate section with `Send test` and their last delivery result as health text (pattern 7). Signing secrets follow pattern 12.

| Region | 1440 px | 360 px |
| --- | --- | --- |
| Header | `Notifications`, `Save` primary | Same |
| My notifications | Events by channels table | One event per row, switches stacked under it |
| Workspace webhooks (operators) | Destination list, `Add destination` | Same, actions full width |

```text
1440: Event                     | Email [x] | Webhook [ ]
      Evidence request overdue  |   on      |   off
360:  Evidence request overdue
        Email   [on]   Webhook [off]
```

- States: skeleton rows; denied hides the workspace section for non-operators; a failed save keeps the switches as edited with an error `Banner`.
- Focus: Space toggles; `Save` reports the result with a `Toast`; focus stays on `Save`.
- Reference: none yet; first built by IAN-83.

### 17. Activity log

Use for the workspace activity, a record's Activity tab and sign-in and export trails.

- Components: `Table`, `TextInput`, `MultiSelector` (actor, action, record type), `DateRangeInput`, `Pagination`, `Link`, `Timestamp`, `Text`, `Code`, `EmptyState`.
- Each row: time, actor by name, action as a sentence (`Alex Kim approved Access policy revision 3`), the record as a link, and details behind a `Collapsible` when an event carries changed values. Newest first, server paged, filters in the URL.
- 1440 px: columns time, actor, action, record. 360 px: time and actor on one line, sentence below; details collapse.
- Loading: skeleton rows in the same columns; paging keeps the filters.
- States: empty names the filters in effect; denied for roles without activity access; failure keeps loaded pages.
- Focus: filters precede the table; opening a record from the log and returning restores focus to the row.
- Reference: `apps/web/src/activity/` (no filters, actors as IDs); full pattern: none yet, first built by IAN-80.
