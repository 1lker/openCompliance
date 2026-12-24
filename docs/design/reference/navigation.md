# Navigation

The sidebar, area tabs, wayfinding and the command menu. The guide in [DESIGN.md](../../../DESIGN.md) comes first: where a line here disagrees with it, the guide wins.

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
| `Program` | visible | `governance` | `Governance` | `/governance` | `governance` (its `Obligations`, `AI systems` and `Business impact` tabs) |
| `Program` | visible | `vendors` | `Vendors` | `/vendors` | `vendors` |
| `Program` | visible | `incidents` | `Incidents` | `/incidents` | `incidents` |
| `Program` | visible | `changes` | `Changes` | `/changes` | `changes` |
| `Program` | visible | `access-reviews` | `Access reviews` | `/access-reviews` | Access review lists and records |
| `Program` | visible | `internal-audits` | `Corrective actions` | `/corrective-actions` | Corrective action lists and records |
| `Program` | visible | `privacy` *(conditional)* | `Privacy` | `/privacy` | `privacy`, `data-subject-requests`, `processing-activities` |
| `Audits` | visible | `audits` | `Audits` | `/audits` | `audits`, `engagements`, internal audits and management reviews, `questionnaires`, `findings`, `trends` |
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

Opening `/settings` redirects (`replace: true`) to the first section the signed-in member is allowed to open. Settings is a dialog over the page the person was on (IAN-897): the Astryx settings-dialog template's size (1120 wide, `min(800px, 100dvh - 2rem)` high), a header row with `Settings` and the close button, the section list on the left (an Astryx `SideNav` at its default width, with search, three groups split by short dividers, and the pages that leave the dialog pinned at its foot with an arrow), and the section's own `Page type="settings"` in the pane, its title at the pane-title step (20 / 28 semibold on desktop, 22 / 28 in a phone sheet) and no breadcrumb. Each group of setting rows is one bordered group (`SettingRows`), and an empty pane is framed and centred. Every section keeps its address; closing returns to the page behind, or to the member's start page when the address was loaded directly, which is drawn live behind the dialog. A record a section opens shows inside the pane with a `‹ <Section>` back row. Drawers open over Settings with the Settings dim as their only backdrop; a window in the middle (a dialog, the command menu) dims Settings softly, since both are the same colour. Below 640 px Settings is a full-screen sheet: the list first, then the section with a `‹ Settings` back row; a link that names a section opens that section.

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

No page shows a section list beside it, and the rail keeps its width on every page. An area with more than one section shows its sections as tabs under the page title at every width, in one row; a member with one section sees its title and no tabs. Every tab row is one style (`TabList`, `AreaNav`, header `ViewTabs`): 28 px pills (`--size-element-sm`, at least `--spacing-12` wide, `--spacing-3` padding) in secondary ink at regular weight, with no line under the row (product owner, 18 Dec 2026); the current tab is the current marker, the accent's soft fill (`--oc-current-bg`) with its strong ink (`--oc-current-ink`) (product owner, 18 Dec 2026: the accent shows wherever it can), at medium weight (Indigo direction, chosen by the product owner 16 Dec 2026, drawn by `record-page.css`), with its count at 85% opacity (AA on the current fill). The row starts at the content edge. Below 640 px, keep the current tab visible and fold tabs that do not fit into one “N more” pill menu at the end of the row. Preserve tab order and counts in the menu. Selecting a menu item brings its tab into the row. At wider widths the row scrolls sideways and fades at an overflowing end. On touch and below 640 px a tab is 32 px with a 44 px hit area. A secondary row (`ViewTabs level="secondary"`, or one inside the page's regions) is a segmented control: a muted track with the current segment on the surface, raised by a shadow. A `TabList` inside a drawer or the content is the same quieter pill, at least 32 px. Tabs are never underline-only, and no screen draws a `role="tablist"` of its own.

1. **Audits** (`/audits/*`) — the `Audits sections` tabs are `Audit engagements`, `Internal audits`, `Management reviews`, `Questionnaires` and `External findings`, subject to access. Members with no remaining section see no Audits link. For those members, `/audits` opens Corrective actions or, if only that register is available, Access reviews. Old links to either register redirect to its Program page with filters and record selections intact. Each list's search and filters sit at the end of the tabs row, or on the line under the tabs when the two cannot share the row.
2. **Audit engagement** (`/audits/engagements?engagement=<id>`) — record tabs `Overview`, `Audit team`, `Selected evidence`, `Policies & scope`, `Reviewer feedback`, and `Details`.
3. **Connectors** (`/connectors`, `/connectors/coverage`, `/connectors/assets`) — `All connectors`, `Connector coverage` and `Assets`, each for the roles that may open it. A connected connector is reached from `All connectors` with Status set to Connected; a connector's page, Prowler's page and a Prowler scan record show none of these tabs. Prowler is a row of `All connectors`, listed with the connected ones and marked `File import` in place of a connection health (`Last scan <date>`, or `No scans imported` before a first import); a member who may open Prowler's page and not `All connectors` keeps a `Prowler` tab beside their other tabs (with no other tab there is no tabs row, and the sidebar's Connectors item opens Prowler's page): its page (`/connectors/prowler-scans`) lists the imported scans and holds `Import scan`, with its own tabs `Imported scans` and `Import settings`.
4. **ISO/IEC 27001 framework workspace** (`/frameworks?pack=shipped%2Fiso-iec-27001%2F2022`) — shown **only while the ISO/IEC 27001 pack is active**, as the framework pages' tabs: `Overview`, `SoA`, `Risks`, `Clauses 4–10`, `Traceability`, `Gaps`, and `Requirements`.

Settings lists its sections in the Settings dialog.

### Wayfinding rules

**Phone register hierarchy.** Keep the full page title as an `h1` in the content, above tabs and filters. The shell bar is for navigation only. Every full-screen phone view, including Home and Settings, uses the same 48 px navigation bar and 24 px content inset. The first heading line is 22/28. A leading mark shares the inset. Center a menu, help button or status selector on the title line without shifting the title down. Keep the full touch target. Show the workspace and section, or the nearest parent or return link on deeper pages. Omit distant ancestors before shortening a long breadcrumb. Keep the full destination accessible. Never break a breadcrumb onto two lines or strand a letter. A long page heading can wrap between words. Check at 360 px in English, Turkish and a longer translation.

On a top-level register, put the area tabs before any view switch, followed by search and filters. The tools scroll with the list. Keep the labelled page actions within reach at the bottom, respecting the device safe area. Reserve their measured height so the last row, pager and keyboard focus remain visible. A list with no actions needs no bar. Record and connector details, settings panes, embedded pages, and pages with a return path, mark or status keep their own heading and wayfinding.

- **Where am I:** The current page's row stays selected (`aria-current="page"`) in the sidebar, whose section opens for it; a section the member closed over the current page carries the fill itself, as its icon does in the collapsed sidebar; the header row names the section; the current tab stays selected; pages below a top-level page with a navigable ancestor (records, connector pages, and the Settings pages Import and Activity log) render area-down breadcrumbs of their ancestors only, so the trail ends at the parent and never repeats the `h1` under it with a crumb that links nowhere; a crumb that links back always stays, even when it reads like the `h1` (a framework's name leading back to its requirements above a requirement with nothing above it) (`Program / Controls` above the control's title, `Audits / Audit engagements` above an engagement's, `Evidence / Connectors` above `GitHub`, `Settings` above `Activity log`; no crumb is marked `aria-current`, the `h1` names the page); sections in the Settings dialog have none, while top-level pages and top-level section pages (audits sections included) show no breadcrumb (R3).
- **Why am I here:** Following a cross-area link records the origin on `window.history.state.ocArrivalOrigin` and renders an `ArrivalBackLink` in the shell's top row, before the workspace's name, naming where the reader came from (for example `Home · Needs attention` or `Controls`), returning to the exact origin URL, filters, page, and scroll position. Deliberate outer rail clicks and returning to the origin area clear it.
- **Stay in place:** Work-list items on Home (`Needs attention`), `My work`, and registers open in a record peek (`PeekPanel`) over the list; the reader leaves the list only via `Open` / `Open full record` in the peek.

### DESIGN-GATE Check 16 — No new rail item

Every new screen opens from an existing item: a tab or section of an existing page, a Settings section, or a framework's own page. Adding a rail item or rail group requires product owner approval and an update to this navigation map. `workflowNavGroups` and `pinnedFooterItem` in `src/workspace-nav.ts` hold this map.

## Command menu

`Mod+K` (⌘K on Apple platforms, Ctrl K elsewhere) or the Search control opens the command menu, one Astryx `CommandPalette` that `WorkspaceShellFrame` owns. It stands in the middle of the window, over the same dim as every dialog (product owner, 24 Dec 2026): 672 px wide and 544 px high, or what the window leaves. The height is fixed, so the menu never moves or resizes while results change; its list scrolls inside, without a scrollbar, and fades out over the footer. Below 640 px it stands 16 px from the top instead, 480 px high, because the keyboard takes the lower half of a phone.

**One row is filled: the one `Enter` opens.** The current page and the current theme say so in words (`Current page`, `Current`) and have no fill. Once typed words are answered the first result is filled. A mouse that rests while the list changes under it chooses nothing; it does when it moves. While records are still looked up the field shows a spinner, and the menu says that nothing matches only when every search has answered.

It lets the member act, not only go somewhere. In order:

1. **The open record's actions**, under the record's title (`This page` on a page that is no record): those of the open side panel, or else of the page. `readScreenActions` (`ui/commandActions.ts`) reads the controls on screen as the menu opens: the header's or the panel footer's buttons, a test's `Run now`, the choices of the status select, `Change owner`, and what the "..." holds. Choosing one presses that same control. **The menu never has an action, a permission rule or a shortcut around a form of its own**: what the member cannot press on screen (absent, disabled, still loading) is not listed, and the same form or confirmation opens. A label says what happens (`Set status to Resolved`): a status whose menu row only names the new state passes `commandLabel`. The primary comes first; what ends or removes a record comes last, in the error colour, and always asks first. The status and the owner come before `Open full record` and `Copy link`.
2. **`Create`**, on every page: what the member may create, by the register's own check (`command-search/createCommands.ts`), under the register button's own label. It opens the register and presses its create button, which carries the command's `data-command-id`. At rest only the common ones show (risk, vendor, policy, incident, access review); typing finds the rest, at most five while records match, so the records stay in sight. A press or key of the member's own while the register loads calls it off.
3. **`Go to`**, `Theme` and `Layout`, as below.

At rest the first two lists share six places, so `Go to` stays in sight on a desktop; while a record is open they are all its own, and `Create` waits for typing. Typing finds the rest.

Typed words may come in any order and without accents. The heading with the closest label leads, so `ris` still opens Risks before it adds a risk. `Enter` with no highlighted row takes the best match for the words as typed, even while the list still catches up; with nothing typed it does nothing, because the first row may act on the open record. A new page needs nothing for its header and panel actions to appear, as long as it draws them with the shared `Page`, `PeekPanel`, `RecordStatusSelect` and `OwnerField`; a menu drawn another way shares its rows with `shareMenu`.

It lists, under `Go to`, exactly the pages the member's rail offers: every section's pages, open or closed, the inbox, `Settings`, or the public shell's links; the current one noted `Current page`. Typing also finds the pages behind them (`command-search/pageCommands.ts`): the pages inside an area the rail shows, such as `Questionnaires`, under `Go to`, and every section of Settings the member may open, under `Settings`. It lists, under `Theme`, the three modes of the Appearance menu; and under `Layout`, `Collapse sidebar` / `Expand sidebar` on desktop. From two typed characters, after a 200 ms pause, it also finds records: up to four each of controls, risks, policies, vendors, evidence, people, incidents, findings, access reviews and open tasks, under their register's name after the matching pages, through each register's own list search (`command-search/recordSearch.ts`). Access reviews have no search of their own, so the newest page of open and of signed-off reviews is matched by the system's name. Tasks are the team's for a member who manages the program and the member's own for everyone else. A register the member's role cannot open is not searched. A record opens as a click on its register row does (its peek, or the policy's page). It adds a faster way to places the rail, the registers and the account menu already reach and no new place (Check 16 holds). A page opens as a click on its row in the sidebar does (`followRailHref`), through the shell's one document click listener, with the rail's rules (its canonical address and no arrival back link); so do the rows of the collapsed sidebar's section menus, which sit in the same rail scope. The shortcut does nothing while the menu itself or another modal (a form drawer or a dialog) is open; `Escape` closes the menu. Opening the menu from the navigation sheet closes the sheet first, so a chosen page is never left under it.

Search is a field with its shortcut in the sidebar's header, under the workspace block. In the collapsed sidebar it is an icon in the same place. The navigation sheet shows the same field. On a touch screen the shortcut and the palette's key hints are not shown, and a close button stands beside the search field.

**Keys look the same everywhere**: in the sidebar's search, menus, tooltips, the shortcuts list and this menu's footer a key is flat, 20 px high, with a hairline and no fill, in the ink of the text around it (`ui/shell.css`). Never a raised key.
