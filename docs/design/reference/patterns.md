# Patterns

The numbered patterns, one per kind of screen or task. The guide in [DESIGN.md](../../../DESIGN.md) comes first: where a line here disagrees with it, the guide wins.

## Patterns

> **Changed by the guide (22 Dec 2026).** The models lead for record pages and lists (patterns 1 and 4 to 6 as each screen moves). The behaviour below, such as URL, focus, paging, states and access, holds on every page.

Each pattern names the Astryx `0.7.25` components it is built from. Shared states apply everywhere: loading is the view's companion `Skeleton` layout; empty is an `EmptyState` that names the next step (or, for roles that cannot act, who can); denied is the shared warning `Banner` used by `App.tsx`; failure is the shared error `Banner` with `Retry` that keeps the last good result and its load time. Loading, data and errors never shift the layout. Name the pattern you used in the pull request.

### 1. Register list and record detail

Use for every register of owned, revised records: controls, risks, policies, tests, documents, vendors, processing activities, requests, incidents, audits, scope, people.

- Components: `Table`, `TextInput` (search), `MultiSelector` (status and owner filters), `Pager`, `Link`, `Breadcrumbs`, `BreadcrumbItem`, `Heading`, `MetadataList`, `MetadataListItem`, `TabList`, `Tab`, `Collapsible`, `Button`, `MoreMenu`, and from `apps/web/src/ui`: `PageHeader`, `Person`, `CheckResultBadge`, `LifecycleText`, `DueText`, `DateText`, `Identifier`.
- List: search and filters sit in one row above the table and come before it in tab order, with the result count and the order at its end (`11 of 12 controls · next review first`). Columns, full width: title (a `Link` to the record, with the reference and frameworks as supporting text), owner (`Person`), status (`LifecycleText`), the register's own latest-result column (for controls `Latest check`, a `CheckResultBadge`), governing date with its time state (`DueText`; next review, effective, due or expiry, named in the header), then at most one more register-specific column, and a row `MoreMenu`. Paging is server-side; search and filters reset to page 1; the page, query, filters and sort live in the URL.
- Detail: a row title opens the peek first and the record page is reached from the peek (`Open full record`, 1.2); the page is its own route (`/controls/$controlId`, the record ID is a path segment), full width at every size. A breadcrumb of the record's ancestors (`Program / Controls`, the register linking back with its search params; the record itself is the `h1`, never a crumb) replaces a back button at every width. Header: title with its lifecycle status beside it, the one primary action and a `MoreMenu`, then pill `TabList` tabs `Overview`, `Details`, `Mappings`, `History`, `Activity` (omit a tab the record type does not have; keep the order; counts as tab end content). The first tab opens with `OutcomePanel`: one sentence on where the record stands, from the server's own counts, and a `SegmentedBar isLead` when there are results to share out. Under it the work, as `ProofRow`s in a `DecisionGroup` (`Needs work`, then `In place`), and what the record is for comes last. Its facts (owner, governing date, requirements, revision) stand beside every tab (`Page` `plainFacts`); on a phone the owner and the date lead and the rest follows the content.
- History: a vertical timeline of revisions, newest first: `TimelineEntry` in a `Timeline`, hung on one rail with a round mark that shows what happened (DESIGN.md, Histories and texts). Each revision shows number, who recorded it, `DateText`, and only the fields that changed, with old and new values; unchanged fields stay behind a `Collapsible` named `Show full revision`.
- The record replaces the list at every width. List and detail sit side by side (list about two fifths, the selected row keeping `aria-current`) only where comparing is the task: the audit evidence review and the framework requirement tree (pattern 14), both built from `SplitView`. Every other list that had a split opens a peek instead. Below 640 px a register row is one stacked column: the title link, then `CTL-01 · Daniel Okafor · Active`, then the result badge and the due text; the default columns need no horizontal scroll.
- States: list and detail have separate skeletons; an empty register names the create action; an empty search says `No <records> match` with a `Clear filters` button; a record that is missing or in another workspace shows `RecordNotFound` (page) or the compact not-found `EmptyState` (peek).
- Focus: opening a record moves focus to its heading; the breadcrumb and the browser Back restore focus to the row's title link. Arrow keys move between tabs; the active tab is in the URL.
- Reference: the Evidence workspace (`apps/web/src/evidence/`) for URL selection, `aria-current` and focus return; search, filters, paging and revision diff: none yet, first built by IAN-59.

### 2. Create and edit forms

Use for every record form and every form longer than two fields.

- Components: `Drawer`, `DrawerHeader`, `Layout`, `LayoutContent`, `LayoutFooter`, `FormLayout`, `Field`, `FieldLabel`, `FieldStatus`, `TextInput`, `TextArea`, `Selector`, `RadioList`, `CheckboxInput`, `DateInput`, `DateRangeInput`, `DateTimeInput`, `NumberInput`, `FileInput`, `Typeahead`, `Dialog`, `Banner`, `Spinner`, `Button`, `Toast`.
- Open forms in a `Drawer` (`purpose` form) from the header action or the record's `Edit` action; never inline in the page. Use `Dialog` only for forms of one or two fields. Edit opens with the current revision's values and says which revision it changes.
- Mark only the exception (`defaultOptionality`). Field help states the rule (`UTC, first excluded date`), not the field name again. Conditional fields appear only once their condition is met. People fields use the member picker (pattern 9), never an ID input.
- Validate on blur and on submit; tie each message to its field with `FieldStatus`; on submit move focus to the first invalid field. Server errors that belong to no field go in an error `Banner` at the top of the drawer. The footer holds the primary submit and `Cancel`; a disabled submit says what is missing in supporting text beside it.
- 1440 px: drawer on the end side, the list stays visible behind it, at the default width or `wide` for a form with a paragraph-length field, a record picker or a stepped form (1.6); a screen names no width. 360 px: the drawer fills the width; the footer stays pinned.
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
- Home's Needs attention names every kind of open work as a tab with its count, so a program issue is never pushed out of sight by a long overdue list, and lists up to five rows of the chosen one. Program managers see the `Everyone` queue with owners; other operators see their own queue. `All N open` (or `View all` when the total is not exact) opens My work in the same scope as the queue. Counts carry their denominator (`4 of 31 controls overdue`).
- `Mine` / `Everyone` is on My work.
- **My work's queue is a dense list (product owner, 16 Dec 2026).** Each urgency group is a `WorkGroup` (`src/ui/MyWorkLayout.tsx`): a 15 px semibold heading that starts on the content edge, on the page's own surface, and stays at the top while its rows scroll. It holds, in the order of every group heading (`RowSection`), the chevron that folds the group, the group's mark (danger for `Overdue`, attention for `Due today`, neutral otherwise), the title and the count (`5`, or `Showing 1–30 of 82` on a paged group). The group's select-all box stands before the chevron, only where the group's rows can be selected. A row (`WorkListRow`) starts on the same edge and its fill reaches past it; the checkbox place exists only while rows are being selected. It is one 44 px line with no hairline between rows: the connector's logo or the kind's icon in a 28 px tile, the title, its source in secondary ink (beside the title, or under it in full where both do not fit on one line, never cut; a check names the resource alone, as Home does, and the row's tooltip gives the whole address), then in fixed columns the kind (or the check result or connection health from its status family), the date, the owner and the `⋯` menu. The owner is the avatar and the name where the list is 58rem wide or more, and the avatar alone below that. An overdue row shows its due date in the danger ink; how late it is is the date's tooltip and is read out. A row that stands for several failed checks of one account is titled by the connector, with the account beside it and the number of checks where a single record shows its date (`9 checks`). Below 640 px a row is two lines: tile and title, then kind, date and owner; the source keeps a line of its own under the title, and the heading stops below the page's top bar.
- Operator Home (`Page type="dashboard"`, 1200 px, `HomeBoard`) is laid out in the order of the decisions made there: is anything late, what do I do now, will we make the audit's dates, how does the program stand. The source order is the reading order at every width; below 1024 px it is one column.
  - The page opens with one sentence at display size in place of its title (`HomeHeadline`; 26/34 px semibold, 22/30 on a phone, at most 640 px wide): the late work (`6 tasks are late.`, else `1 task is due today.`, else `Nothing is late.`; with no work at all the queue's own line says so, and the page opens with the audit's date or its title), then in secondary ink the next audit's date (`Audit period ends in 9 days.`, `Evidence collection is 7 days late.`; the engagement's own milestone when it has no plan). Counts and dates only, never a verdict or a score. The `h1` stays for a screen reader, and the page shows it when the queue cannot be read.
  - Under it the work (Needs attention) and, from 1024 px, the next audit beside it in a 280 px column. The page has one lead surface (`--oc-surface-soft`, 20 px radius, 28 px padding, 20 px on a phone) and one primary button, both on the first row of the chosen tab (`HomeLeadAction`): the button names the next step (`Upload evidence`, `Review control`, `Check connection`) and the row's lateness moves to its meta line. While setup is open, the next setup step (`SetupLead`) is that row, above the tabs, unless work is overdue, due within 7 days or waiting on this member or on nobody in particular (a failed check, a broken connection); the first evidence leads the other open steps as soon as controls ask for documents and none is collected; it stops for good once an auditor has joined an engagement or 90 days after the first framework was activated; later work stays in its tab with no second lead row.
  - `Next audit` (`HomeAuditPanel`), when an open engagement has an upcoming date: its title (the link), its phases as a vertical `PhaseList` (checked when done, ringed in the accent when under way, in the danger ink when late, hollow when to come), each open phase with the date that matters to it (`Until 31 Dec 2026`, `From 1 Jan 2027`, `Was due 10 Dec 2026`), then a line for the review (`Auditor reviewed 2 of 3`, `1 flagged`) and one for the requests that wait (`6 requests waiting for you`, `1 overdue`), each a link. The time left is in the opening sentence and is not repeated. Without a dated audit it names the audit whose requests wait; with neither, the work takes the full width.
  - Under both, on the page with no frame, the program as quiet columns under a region named `Coverage` that is read, not drawn: `Tests`, `Frameworks` and, in the 280 px column, the setup checklist, with recent activity under the first two. Then, at full width, `Get started` while a new workspace's setup is still open. A card states one fact per line and no figure without its noun.
  - `Tests` (`HomeTests`): the failed tests (`47 failed · of 409`, the link to them), one thin `StackedBar`, a line for each other result that has any, and when they were last checked. Each test is counted once as the Tests page counts it. Before any test has a result it offers the step that runs them.
  - Get started (pattern 3), at full width under the columns, because its steps side by side need the width: only for a member who can rename the workspace and open the company profile and Members, and only while one of its three steps is open, each read from its record: the company profile has an open step, the workspace has no website, or the directory lists no one besides the administrator. It is drawn only once all three reads have answered, so a workspace that is set up never sees it, and a failed read leaves it out. Side by side on wide screens with the current step's sentence and action on one row under the steps; stacked on narrow screens with the action inside the current step. `Hide` is remembered on this device; Settings, Workspace then shows a `Get started` row with `Show on Home`.
  - Needs attention: one list behind pill tabs (`HomeTabs`; 32 px, 14 px medium, the current one in the page tabs' current marker, `--oc-current-bg` with `--oc-current-ink`; another tab's count in secondary ink, `Overdue`'s in the danger ink), in this order: `Overdue`, `Due today` (`Due soon` when a due-soon window applies), `Connections` (a connection that needs a look), `Failed checks`, `Insufficient evidence` and `Auditor follow-ups` (each from the waiting group), `Waiting` and `Later` (upcoming and undated work). A kind with no work has no tab. The first tab is chosen on arrival, or the one that holds the peek in the address. On a phone the tabs are one row that scrolls sideways. The server counts the waiting group by kind and sends each kind's first rows, so many failed checks never hide another kind. A tab's count is its whole total, and `Waiting`'s is less the issues listed apart; `Later` says so (`28+`) where only a first page is read, never a number that may be wrong. The list shows at most five rows and ends with `N more`, the link to My work filtered to that kind (or to Connectors). When only one row is left to due work, it is the due vendor certificate, else the due evidence request, else its first row. Rows are shared list rows (`ListRow`), no header row and no dividers. A row is the item's title (the whole row opens its peek, its form drawer or its record), one muted meta line with its kind and owner (at most three facts; a failed check shows its source's mark before the title and `MongoDB Atlas · account` as its meta, and a connection row says what is wrong (`Source unreachable`, from the connector inventory, for a member who may open Connectors) and never an owner, because neither belongs to a person), and at the end one urgency phrase (`10 days late` in the danger ink, `Today`; for a check or a connection, how many days ago its latest run or health event was, with the date as the element's title). A check's meta line names its source and, where the source ends in an ARN, the resource's own name alone (`AWS · example-reporting-replica`), with the whole line as its tooltip. The title is one line from 640 px and at most two lines below it; a check's or a connection's title, which carries its source's mark, takes two lines from 640 px and three below it. The heading row's link names the exact open total (`All 194 open`) and goes to My work, whose `Everyone` view lists the team's late remediation tasks and evidence requests.
  - The frameworks card (`HomeCard`):
    - `Frameworks`: each active framework as the Frameworks page lists it (`frameworkEntries`: SOC 2 once, its figure the sum of its active categories), as its mark and name (the link to it), readiness bar (the Frameworks page's bar: the met part in the success solid on the neutral track, named for a screen reader `9% · 3 of 33`), percentage and count (`77%`, `24 of 31 requirements met`), and at 0% what most of its unmet requirements lack.
    - `Policies acknowledged` and `Training completed`, lines of the frameworks card under the name `People` (`MeterList heading`, a hairline above it; one or two lines never get a card of their own, except where the frameworks card is left out), each shown when something is assigned: the count of the assigned ones done as the large figure (`6 of 10`, the link to Policies or People's trainings), then a `ProgressBar` whose value a screen reader reads as the same count, never a percentage. A figure whose read failed is left out; the setup checklist names the step that assigns it.
  - Setup checklist: the progress bar with the count of steps done, then only the open steps of the phase under way, each with its fact and its link. Where no step has an action for this member it lists the phases with their counts. `Show all stages` switches to stage order (`#setup-stages`) with every stage's name, status chip and steps, in a row of its own with three stages side by side from 1024 px, and `Show fewer details` returns. Vendor tiering belongs to the stage view. The step count covers every step in both views, also vendor tiering, so the total stays the same when the stages open; the stage view's bar counts stages. Only members with program management see setup. The server completion flag hides the finished card.
  - Recent activity: the five newest events under day labels (`Today`, `Yesterday`, `12 Dec 2026`; `RowGroup`), one row each: a sentence that starts with a name (`Priya Shah approved Access control policy, revision 4`) with its time at the end, in the viewer's zone (`19:40 UTC`, `22:40 GMT+3`), and `View all` to the activity log.
  - The program scope analysis lives in each scope entry's peek on Settings › Program scope; the GitHub schedule and its coverage live on the GitHub page (Home keeps them, with the recorded coverage, only for a member who cannot open that page).
- 1440 px: My work's dense list; Home's work beside the next audit. 360 px: each row stacks title, then kind, urgency and owner.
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
- A participant's My work leads with the policy to read next as a `StartCard`: its title as the link, what to do and its revision as facts, `Open policy` as the page's one primary button, then its first sentence. Their progress stands beside it.
- An auditor's and a tester's My work opens with one `StartCard` in place of the first row of their first group, on the lead surface: the engagement or finding as its title link, its facts (audit type, period, access end and who invited them; or the finding's status and fix owner; and that it has no due date), one primary button for the next step, a row for each kind of work that waits, non-zero only (a finding: its scope and its latest report), then how far the review is as a thin `StackedBar` whose empty rest is what still waits. When that is all there is, the page opens with a `HomeHeadline` in place of its title (`3 things are waiting for you.`, `1 finding is waiting for your retest.`). The answers sent to an auditor in that engagement are lines of its card, not rows under it. Any other engagement, answer or finding follows as a row. One item needs no search or filters, so the toolbar shows from two.
- Each role's Home has the operator Home's order (pattern 4): coverage as counts with denominators (`Reviewed 31 of 43 items`, `3 open, 1 waiting for retest, 9 closed`, `Acknowledged 6 of 8 policies`), then the queue, then recent activity (answers to the auditor's follow-ups, newly pinned evidence). A role with one view has no sidebar: the tester and participant use `TopNav` with the workspace name, their view and the account menu. The participant's Home has no workspace ID bar.
- Show who invited them and the workspace name; never show workspace-wide counts the role cannot open.
- 1440 px: a single reading column with a sidebar only when the role has more than one view. 360 px: the same column; actions full width.
- States: skeleton of the list; failure keeps the last list with `Retry`; denied never applies to a role's own start screen. One `EmptyState` per empty fact: it says what will arrive and who sends it (`No audits yet. Northwind Payments invites you to an audit here.`, `Your compliance team assigns policies here`) and offers `Sign out`; expired access shows a warning `Banner` naming the end date and the inviting operator.
- Focus: after sign-in focus lands on the page heading; completing an item returns focus to the next open item.
- Reference: none yet (current reviewer and participant screens are empty dead ends); first built by IAN-128.

### 7. Status vocabulary

Every status is a word with, at most, a small mark, readable in greyscale. The seven forms (On, Plain, Done, In progress, Attention, Failure, Badge) are defined in 2.1 and the seven families and their states in 2.2; this pattern applies them. Good states green, other normal states quiet; warning only where someone must act or the evidence is insufficient; error only for failures. Done, Attention and Failure are the check, warning and error glyphs, In progress is the `StatusDot` and On the check badge: each has its own shape and tone, and none takes the accent.

- Every state is a chip in one of three weights (2.1); placement follows 2.6. Reviewer disposition is a `DispositionText` chip, not a `Token`.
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
- States: Due soon · neutral, clock icon; Waiting since (work that waits on a person and has no deadline, such as an exception decision) · neutral, clock icon; Overdue · error, red like every late date; Expired · warning; Stale (evidence older than its collection schedule) · warning; Period ended · neutral. The server computes the state against its clock and a documented setting; the web renders the result and never recomputes it.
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
- A bulk action takes at most one page of rows (`BULK_SELECTION_MAX`). Select all and a Shift-click range select only as many rows as the limit leaves, the count says `<n> selected, the most at once`, and at the limit the other rows' checkboxes are disabled. The header checkbox follows the rows on screen: checked when every one is selected, mixed when some are, and disabled once the limit is reached while a row on screen is still unselected. The selection is kept by id across pages, searches and filters; only `Unselect all`, a finished action or a changed session empties it. `useBulkSelection` (`apps/web/src/ui/layout`) holds this; the Controls and Vulnerabilities registers use it, and the Vendors, Incidents and Assets registers through `useOwnerBatchSelection` (`apps/web/src/controls`), which adds `Reassign owner`, its dialog and the notice for skipped rows. Assets adds `Set scope` beside it and takes a whole page of 200 rows at once.
- Where a register can act on every row its filters match (the evidence register), selecting every selectable row of the page offers `Select all <n> matching` in the toolbar, and once taken it reads `Select only this page`. The action then sends the filters and `<n>`, not ids, and runs one page of rows per call until none remain: each call names how many rows it still expects and the fingerprint of the rows the previous call left, and the server reads the filters again in its transaction, refuses when it counts another number, finds other rows, or finds a row before the last call's that the run would pass over, and skips the rows it may not change. The dialog's button names `<n>`; while a run takes more than one call the dialog shows `<done> of <n>` in a `ProgressBar`. A run that stops part of the way says how many rows changed, and offers `Continue` only when sending the same call again can succeed (no answer arrived, or the server failed); a refusal ends the run, and the next try starts again from the count the register reads now. A call whose answer never arrived says the outcome is unknown and reads the register again. Leaving the screen or changing its filters or page stops the run before its next call.
- Where each row has its own answers (the open access review, `DecisionRow`), the checkbox takes the place of the figure, a press on the figure selects on a touch screen, a selected row hides its buttons, and the bar (`SelectionToolbarFrame hasChoices`) offers the same answers at every width. Rows that need a look of their own (a warning, high access) have no checkbox. The dialog names every selected record.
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
- 1440 px: centered `Dialog` sized to the value. 360 px: the value wraps; the copy control stays beside it. The checkbox stands in the footer (`InfoDialog confirmation`): before `Done` on its row from 640 px, above it below, so it stays in view while a long value scrolls.
- Loading: the dialog opens only once the value exists; the opener shows a busy label meanwhile.
- States: a failed creation shows the error and no partial value; denied for roles that cannot create secrets.
- Focus: focus starts on the copy control; the dialog cannot be dismissed by Escape or scrim; `Done` returns focus to the opener.
- Already delivered: when the server has emailed the value to the person it is for (`AccessLinkDialog`), the Banner is `info`, says so and keeps the warning that the value is not shown again. There is no checkbox, and the dialog closes like any other. When the email did not go out, the Banner says why and the rules above hold.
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
- Reference: `Download evidence` in the Evidence header; `Export evidence` on a framework's page (`EvidenceArchiveDialog`); handoff package: none yet, first built by IAN-114.

### 14. Framework requirement tree and gap view

Use to show a framework's requirements, the controls mapped to them, and requirements with no control.

- Components: `RequirementOutline` (`ui/layout`), a quiet `Selector` named `Status` (`No control` / `Mapped`; cleared, every requirement shows), `TextInput`, `Text`, `Icon`, `Link`, `ProgressBar`, `MetadataList`, `Table`, `Button`, `EmptyState`.
- **The requirements are an outline of sections that fold, never a tree with guide lines.** `RequirementOutline` draws a section as a heading with a chevron, its code, its title and the number of requirements it holds (a requirement that holds others counts itself and keeps its status), and a requirement as one line with its code in a column of its own (secondary ink) before its title. No level is drawn as a vertical rule and no rule separates sections; what a section holds steps in once, and the codes carry the rest of the depth. Top sections are semibold, the next level medium, deeper ones quiet labels. The list opens on its first section with the others folded, so a long framework starts as an overview; the sections that hold the open requirement open with it, a search or filter opens every section that still has a match, and the sections a person opened stay open while the page lives. The outline header offers `Expand all` until every section is open, then `Collapse all`. In a column narrower than 30rem the code leads the title's first line and the status sits under it. The framework preview (`InactivePackPreviewBody`) uses the same outline without statuses. Never import Astryx `TreeList` anywhere in the web app (lint).
- Each requirement node shows its reference (`CC6.1`), title and mapped-control count; requirements without a control show `No control` as warning text with icon; a mapped requirement shows its readiness (`Met`, `Met, due soon`, `Not met`, `Not applicable`) per pattern 7.
- **Every framework page opens the same way** (product owner, 25 Dec 2026), whether it is a plain framework, ISO 27001 or GDPR: `FrameworkOutcome` says in one sentence how many requirements are met, draws them as the lead bar, links to the ones that are not met and states the rule it counts by. Under it stand linked `StatTile`s with their own bars: controls with current evidence, checks passing, policies in force and evidence documents collected, or the framework's own parts (clauses and Annex A, records of processing). Never a percentage or a second panel. Each part links to the list of exactly what it is missing, which replaces the Requirements section until `Show requirements`. Below 768 px a list row keeps three layers: its title, one supporting line, then its status with the requirements it holds back. The `Requirements` section that follows holds its heading row, the search and filters, and the tree.
- The clauses of ISO 27001 are `AsideSection`s: the clause, its state and its facts on the left, its records on the right. The gaps are `ProofRow`s in one `DecisionGroup` per kind, five shown first, with `Link policy` on the row it answers.
- The tests of a requirement stand under their connection, one folded row each with its count and its health (`ConnectionTests`; product owner, 24 Dec 2026).
- The mapped controls table adds each control's owner and its evidence today: freshness, then its pinned checks with a badge only on Failed and Insufficient evidence.

| Region | 1440 px | 360 px |
| --- | --- | --- |
| Header | Framework name, `Map control` primary | Same, action full width |
| Page end | Source, edition and licence with a `Licence note` link to the full notes in an `InfoDrawer` | Same, wraps |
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

- Inbox (`/inbox`, a row of the sidebar's `Overview` group): a `split` page, newest notification first, drawn with the parts in `src/ui/InboxLayout.tsx`. A row is a 32 px tile, the event's line, its kind under it and the time in the end slot (`RelativeTime`: `8 min ago`, `3 h ago`, `2 d ago`, then the date; the exact time is its title). The tile is the connector's own logo when the event is about one, otherwise the event's icon on its kind's tint, never a red, amber or green one. An unread row is semibold with an accent dot in the space before the tile; a read row steps back to secondary ink. The failed checks of one collection run are one row, `N checks failed`, with a `Show checks` button that lists them under it on smaller tiles; those rows leave out the kind and the words `A check failed:`, which the run's row already says. No row or pane says `Failed checks` where its title already says that checks failed, such as `4 checks failed in AWS`. A run lists its first 10 checks, under its row and in the pane, and `Show all 114`, with the number of checks in the title, lists the rest (product owner, 24 Dec 2026). A later check that is open or matches the search lists the whole run. The pane opens on the newest notification, which stays unread until the reader opens it, and answers what the row could not: a run lists its checks, a connector event shows the connection as it is now (status, account, last and next run), and an auditor's follow-up shows the question and its answers as messages (`InboxMessage`). A preview that cannot be read leaves the notification and its link in place and claims nothing. `Open record` (`View failed checks` for a run) is the pane's primary. Below 1024 px there is no pane and a row opens its record. `Mark all as read` is the page's one action while anything is unread; `Show older` loads the next 30. Empty: `EmptyState` with a link to the notification settings. Items stay until the workspace chooses a period for **Notices** under Evidence retention.
- States: skeleton line per region while loading; a region that fails to load shows its own failure with Retry and leaves the rest of the page working; denied hides the administrator's regions for everyone else.
- Focus: each control is labelled with its event and channel (`Failed checks: in the app`, `Failed checks: email`; the defaults add `by default` / `default email for members`); focus stays where it was after a save.
- Reference: Linear's notification settings (one row per event, a control per channel) and inbox (kept beside Search rather than as a rail row, so the rail still fits at 1440 × 900).

### 17. Activity log

Use for the workspace activity, a record's Activity tab and sign-in and export trails.

- Components: `Table`, `TextInput`, `MultiSelector` (actor, action, record type), `DateRangeInput`, `Pager`, `Link`, `DateText`, `Text`, `Code`, `EmptyState`.
- Each row: the action as a short label (`Signed in`) in the row's ink, then the record as a link on the same line (product owner's pick, 18 Dec 2026; a long record name wraps under the action, and an event of the workspace itself shows the action alone), with the actor by name and the time on one muted line at the row's end, and details behind a `Collapsible` when an event carries changed values. An event done to a member names that member beside the action, and from 640 px on what it changed (`Contributor → Compliance manager`); on a phone the member takes a second line where both do not fit. No header row sits over the rows; the column names stay for screen readers. Newest first, server paged, filters in the URL.
- 1440 px: the action and the record on one line, and who did it and when at the row's end. 360 px: the action, then who and when, then the record, stacked; details collapse.
- Loading: skeleton rows in the same columns; paging keeps the filters.
- States: empty names the filters in effect; denied for roles without activity access; failure keeps loaded pages.
- Focus: filters precede the table; opening a record from the log and returning restores focus to the row.
- Reference: `apps/web/src/activity/` (no filters); full pattern: none yet, first built by IAN-80.

### 18. Connection page

Use for one connector's own page. Setup before a connection is pattern 3; a connector the server is not set up for shows `NotSetUp` (4.5). Model: [connector](../models/connector.webp).

- **The sentence comes first.** `ConnectorScreen` takes `results` and writes the panel from them: how many tests failed or have insufficient evidence, what the last run could not read, and when the next run is. It says the most limiting thing first: disconnected, then a run that read nothing, then a gap (`gap`), then the results. So a page has no banner for "disconnected" or "partly read"; the one notice left is for a cause the sentence does not name (a refused key, a missing permission, a setting that is not set).
- **The tests follow by result**: failed, insufficient evidence, not run, passed, not applicable. The group says the result, so a row does not repeat it. A row says what failed (`1 of 2 failed: alex`) or why the evidence falls short. A cause that every row of a group shares stands once, under the group's name. The name opens the test, the day opens the check behind it.
- **What the connector reads** (accounts, projects, subscriptions, repositories, domains) is a section after the tests, and before them while one of them needs work. With one project or subscription its name stands in the facts and its tests are not listed twice.
- **Reference text waits folded** at the end of the page (product owner, 24 Dec 2026): the permissions of a connected Microsoft Entra ID and the text of the optional AWS policy. The permissions of a test whose latest reads did not all work stay in view, and the whole list does when the run read nothing or its tests did not load.
- **Facts beside the content**, at most five: what is connected, by the provider's own noun; `Schedule`; `Latest run`; `Next run`; one of the connector's own.
- **Header:** the connector's `Mark`, its name and its connection health. The filled button is `Run now` or `Run again`, and `Reconnect` while the connector is disconnected. `Enable schedule` is visible while the schedule is off; editing, disabling and disconnecting are in the menu.
- **The example workspace** shows the same page from example results, with the notice `Example data`.
- **States:** the page's skeleton; a failed refresh keeps the last results with their time and `Retry`; before the first run every test stands under `Not run`; denied for roles that cannot open connections.
- **Build it** with `ConnectorActions` for the commands and `results` for the tests: map the provider's reading to `ConnectorTestRow`. `summarizeTargets` (`connectors/targetResults.ts`) makes one row of a test that ran on several targets, and `ConnectorTestList` lists the tests of one of them.
- Below 640 px the title may show a dashed circle for an unchecked connection only, with its full label on tap or focus. Warnings, failures and gaps keep their words at every width.

**The list of connectors** opens with a bar of the connection states, which filters the list: needs attention, finish connecting, working, not connected. A row says what is wrong or when the connector was last read, and keeps its `Connected` chip.
