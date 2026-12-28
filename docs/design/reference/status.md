# Status words and marks

Every state, the family that draws it and where it stands. The guide in [DESIGN.md](../../../DESIGN.md) comes first: where a line here disagrees with it, the guide wins.

## In short

Rules: DESIGN.md §2.1 (forms and the three weights), §2.2 (families), §2.4 (one fact, one mark), §2.6 (placement),
§4.10 "Badges". Code: `apps/web/src/ui/status/` (`StatusMark.tsx` and the families).

### Which component

| Fact | Family |
| --- | --- |
| Record lifecycle, work state | `LifecycleText kind state` |
| Check or test result | `CheckResultBadge` |
| Due date, overdue, stale, expired | `DueText` |
| Source coverage | `CoverageText` |
| Connection health | `ConnectorHealthText` |
| Reviewer disposition | `DispositionText` (reviewer name follows as text) |
| A rated level (a risk's rating; the severity of a vulnerability, an incident or a corrective action; a vendor's tier with `isQuiet`) | `LevelMark`: rising bars, and a filled square for critical; never a state's glyph |
| Readiness, freshness, remediation, exception, evidence item | `ReadinessText`, `FreshnessText`, `RemediationStatusText`, `ExceptionStateText`, `EvidenceItemStateText` |

- Astryx `Badge` and `StatusDot` are imported only in `src/ui/status` (lint, static and lazy imports). A screen never
  passes `tone` or `form="badge"` to `StatusMark`; it uses a family.
- Never colour a chip or a `Text` yourself, never a palette variant (`green`, `orange`, …) on `Badge`, `Token` or `Card`.

### Three weights, one shape

- Good (On, Done, Passed, Connected): green soft fill (step 3), green ink (step 11) for text and
  check, so a good result reads at a glance (product owner, 18 Dec 2026).
- Quiet (In progress, Plain): neutral soft fill (gray a3), primary text (secondary for neutral), only the icon in the
  hue.
- Loud (Attention, Failure, a failed or insufficient check): soft fill, the hue's strong ink.
- The mark is a solid glyph from `statusGlyphs.tsx` (disc with a check, triangle, disc with a cross, half-filled disc, dashed ring),
  never an outline icon or a bare dot (product owner, 22 Dec 2026). A group's heading carries the same glyph (`GroupMark`),
  except where each row leads with its own mark (Controls).
- No chip has a ring (product owner, 22 Dec 2026).
- A single-line chip is a 20 px pill with 12 px medium text and a 12 px leading shape icon. Let long phone labels wrap.
- Styles live once in `appearance.tsx` (`badgeComponents`) and `badgeIconOf` in `StatusMark.tsx`.

### Placement for new status information

[Preserve existing chips and columns](../../../DESIGN.md#preserve-visible-information-and-actions) when grouping, filtering or resizing. With multiple targets, keep each target’s status visible beside its name.

1. The page title, tab, segmented value, filter value, region or `RowSection` heading or card group label names the
   state: no chip for it. Under an alarm heading (`Needs attention`, `Overdue`) a more specific reason is the plain
   Attention form (`appearance="plain"`), not a chip.
2. Rows without a status column (`ListRow`, `RowSummary`, `Tile`, card, meta line) do not mark the resting state
   (`Active`, `In use`, `Enabled`, `Published`, `In force`, `Current`, `Covered`, `Collected`, `Assessed`).
   Exception: `Connected` on Connectors. Always show check results, Attention, Failure, `Draft`, `Retired`, `Revoked`,
   `Expired`, `Overdue`.
3. Add a status column when rows can differ. Keep it visible under filters and give each cell its chip.
4. One chip per row, the loudest. Every other fact is plain text in the meta line.
5. A record's lifecycle chip appears once: the page header's `status` slot or the Properties `Status` fact.
6. Position: the status column in a table; the end of the title line on a row or card; never in a heading, link,
   button label, meta line or beside a count.
7. Not states, never chips: roles, kinds, categories, counts, `Read-only`, editions, "Latest 30". Plain text.
8. A chip is static: not a link, not a button, no tooltip that holds new information, no second icon or chip.

### Phone exception

Use the existing status families. Only their approved [compact phone states](#21-seven-forms-one-status-chip) may use `FittingStatus`. Verify the full translated label on focus and tap, Escape dismissal and label restoration when widened. Keep warnings, failures, missing evidence, dates and action labels written out.

### Related

- Supporting detail beside a chip is secondary text in `.oc-status-facts` joined by `·` (`Approved · Daniel Okafor`).
- `Token` / `TokenList` only for removable selections and applied filters (with `onRemove`, lint in screens).
- A missing value reads `No due date`, `No owner`, `Not available`; never a blank cell.
- A status never truncates: it wraps under the title on a narrow row (WCAG 1.4.10).

### Check

Read the screen top-down at 1440 and 360: does any chip repeat what a heading, tab or filter above it already says?
Is there more than one chip on a row? Then `pnpm exec eslint src`.

## 2. Status and badge vocabulary

> **Changed by the guide (22 Dec 2026).** On the model pages a row may say its state with the same mark and words instead of a chip ([DESIGN.md](../../../DESIGN.md#the-list)). The states, their words, tones and marks below are the same in both forms.

### 2.1 Seven forms, one status chip

Every status in the product is drawn through `StatusMark` (`apps/web/src/ui/status/StatusMark.tsx`) as one Astryx `Badge` (a status chip) carrying its own semantic tone and leading shape icon, so states read apart in greyscale as well as by colour. Keep the word visible except for the approved phone behaviour below. Values that are not states (governing dates, "No review date", "Not tracked", "No policy linked", "Not available", "Not set", "Unknown member", "Former member") stay plain text, with no decorative calendar or clock icon before them.

| Form | Means | Shape icon | Badge tone |
| --- | --- | --- | --- |
| **On** | A fact in effect: active, enabled, published, in use | `Icon` `oc:statusOn` (check badge) | `success` |
| **Done** | A good outcome or finished state: in force, compliant, encrypted, connected, passed, current, collected, covered | `Icon` `check` (bare check) | `success` |
| **In progress** | Work is under way or waits on someone | `StatusDot variant="accent"` (`--color-on-info-muted`) | `info` |
| **Attention** | Someone must act | `Icon` `warning` (triangle) | `warning` |
| **Failure** | Something failed and someone must act | `Icon` `error` (cross in a circle) | `error` |
| **Plain** (state) | Off, not yet, ended, retired, superseded, draft, withdrawn, disabled, not connected, or a neutral conclusion | caller `icon` or `oc:notRun` (dashed circle) | `neutral` |
| **Badge** | Explicit tone (`success`, `info`, `warning`, `error`, `neutral`, `gap`), e.g. check results and connection health | tone's icon (`error` circled cross for `error`, `warning` for `warning`, `check` for `success`, `StatusDot` for `info`, `oc:notRun` for `neutral`, `oc:evidenceGap` document with a question mark for `gap`) | explicit tone |
| **Insufficient evidence** | A check could not decide: evidence is missing or incomplete | `Icon` `oc:evidenceGap` | `gap`: blue fill and text (blue 3 and 11), never the amber of Attention (product owner, 18 Dec 2026); its part of a results bar is blue too |

- **Each form keeps its own shape and tone.** The marks are solid glyphs (`ui/status/statusGlyphs.tsx`, 22 Dec 2026): check in a disc (`success`), half-filled disc (`info`), triangle (`warning`), cross in a circle (`error`), and dashed-circle/clock (`neutral`) read apart in greyscale and with colour-vision deficiency, not by hue alone.
- **Never the Appearance accent.** All five semantic badge tones (`success`, `info`, `warning`, `error`, `neutral`) and `StatusDot` (`--color-icon-info`) are fixed semantic hues defined once in `appearance.tsx` (`badgeComponents`, `statusDotComponents`). None inherit `--color-accent`, so badge colour and contrast never shift across the eight Appearance accents.
- **Three weights, one shape** (design-system review, 16 Dec 2026: calm lists, colour where someone must act; good results green since 18 Dec 2026). Every chip is a pill (`--radius-full`), 20 px high (`--spacing-5`), `--spacing-1-5` before its `xsm` (12 px) icon and `--spacing-2` after its label, `--spacing-1` between them, 12 px medium text (`--text-supporting-size`, `--font-weight-medium`). **Good** (tone `success`; forms On, Done, Passed, Connected): the green scale's soft fill (step 3) and its low-contrast text (step 11) for text and check icon, so a good result reads at a glance beside a failed one (product owner, 18 Dec 2026). **Quiet** (tones `info`, `neutral`; forms In progress, Plain): a neutral soft fill (gray alpha 3, `--oc-gray-a3`), primary text (secondary for `neutral`), and only the icon in the hue (`--color-icon-info` dot, `--color-icon-secondary` dashed circle, each step 11 of its scale). **Loud** (tones `warning`, `error`; forms Attention, Failure, a failed or insufficient check): the hue's component fill (step 3) and its low-contrast text (step 11) for text and icon, Radix Themes' soft badge. No chip has a ring (product owner, 22 Dec 2026), no other fill exists, and no screen colours a chip. A Trust Center framework stated `Compliant` is the organisation's own statement, not a result, so it stays a quiet chip with a check, never the green fill (`TrustFrameworkStatusText.tsx`). Set once in `badgeComponents` (`appearance.tsx`) and `badgeIconOf` (`StatusMark.tsx`).
- **Contrast.** Chip text meets WCAG AA (≥ 4.5:1) and chip icons 3:1 in light and dark mode on the surface, the muted fill and a current row: quiet text is the theme's primary or secondary ink (≥ 8.2:1 / 5.6:1), icons `info` 5.48 / 8.94, `neutral` 5.41 / 5.65; good and loud text on its own fill `success` 5.61 / 7.91, `warning` 4.82 / 10.26, `error` 4.61 / 7.75 (colour roles, 16 Dec 2026); every status icon (step 11) keeps 4.1:1 or more on the surface, the muted fill and a current row, light and dark.
- **Keep labels readable.** On wide tables keep the full label on one line. `RegisterTable` stacks before a badge is clipped or crosses the column gap. On phones let the row grow and long translations wrap. Keep warnings, failures, insufficient evidence, dates and supporting details written out.
- **Limited phone exception ([#1942](https://github.com/1lker/openCompliance/pull/1942)).** Only the shared status families may opt in to `FittingStatus` for Passed, Not run, Completed, Done or Verified without a date or detail. When a static title or facts line has too little room, the family can replace the badge with a 44 px symbol button. Its accessible name and tip give the full translated label on focus or tap. Keep the text when it fits or the view widens. Never nest the button inside an interactive control or label. This exception does not extend to action labels or other statuses.
- **Detail beside the badge.** Supporting detail (a revision, date, or reviewer name) sits as secondary text beside the badge in `.oc-status-facts`, separated by an evenly spaced `·` on the same line and wrapping cleanly below without a leading `·`. Governing dates paired with a lifecycle label (such as `Revoked 12 Dec 2026` or `Retires on 3 Dec 2026`) render as plain supporting text outside the chip.
- A `StatusDot` is never shown without its word, and never as an icon-only cell.
- Palette variants (`blue`, `green`, `orange`, `purple`, `teal`, `red`, `yellow` …) are never used directly on `Badge`, `Token` or `Card`; `Badge` and `StatusDot` are imported only inside `ui/status/StatusMark.tsx` (lint refuses either import outside `src/ui/status`).

### 2.2 Families: which fact gets which forms

Seven kinds of fact. They are different facts and are never merged into one word, column or mark.

| Family | Component | States → form |
| --- | --- | --- |
| Check result | `CheckResultBadge` | Failed → **Badge** error; Insufficient evidence → **Badge** warning; Passed → Done; Not run, Skipped → Plain; Not applicable → Plain with the slashed ring (`oc:notApplicable`), in every family, because the dashed ring means not started |
| Connection health | `ConnectorHealthText` | Connected → Done; Needs attention, for a degraded or revoked connection → **Badge** warning; Not working, for a failing one (access refused, unreachable, a failed probe) → **Badge** error; Not connected, Not checked yet, Paused → Plain. A connection nobody set up is `Not connected`; one whose settings are saved and whose source was never reached is `Not checked yet`, never `Connected`; one that was set up and stopped working is `Needs attention` |
| Source coverage | `CoverageText` (new) | Covered → Done; Partly covered, Not covered, Not assessed, No control → Attention (warning) |
| Setup stage | `SetupStageText` (new) | Done → Done; In progress → In progress; Not started → Plain. A stage of Home's setup checklist, judged from the states of its steps |
| Reviewer disposition | `DispositionText` (new) | Pending review, Follow-up requested → In progress; Accepted, Follow-up resolved → Done; Exception noted → Plain. The reviewer's name follows as text: `Accepted · Daniel Okafor` |
| Record lifecycle and work state | `LifecycleText` | Active, In use, Enabled, Published → On; In force, Compliant, Encrypted, Enrolled, Granted, Reported → Done, the good answers to a judgement whose bad answer asks for attention; Draft, Not active, Disabled, Superseded, Ended, Revoked, Retired, Withdrawn, Dismissed, Not decided in time, Can no longer be decided, Rejected, Changed, a vulnerability's Accepted → Plain; Proposed, In review, Open, Awaiting original report, Waiting for retest → In progress; Approved, Resolved, Verified, Closed, Acknowledged, Submitted → Done; Finding confirmed, Still open → Attention (warning) |
| Time state | `DueText` | `Due 20 Dec 2026`, `Waiting since …`, `Period ended …` → Plain (no decorative clock icon); `Overdue · due …` → Failure (error), as a late date is red everywhere; something finished after its date (`Closed late`) → Plain with the clock, since nobody can act on it any more, except a leaver's access (`Removed late`), where the missed date is itself the finding → Failure; a list says so in its date or state column, never under another heading; `Expired …`, `Stale …` → Attention (warning) |
| Ownership | `Person` | A person → avatar and name; `No owner` → Attention (warning); `Left the workspace` → supporting text |

Not statuses, so never a mark: roles (`Operator`), kinds (`System`), `Applicable` / `Excluded`, `Read-only`, counts, editions, "Latest 30". They are plain text. Selections a user can remove (picker tray, active filters) are neutral `Token`s; that is the only use of `Token`.

### 2.3 When a badge is used

Every status form in 2.1 renders as a status chip (one Astryx `Badge`, good, quiet or loud) via `StatusMark` (`Badge` is imported only inside `apps/web/src/ui/status/StatusMark.tsx`).

- **States are badges:** lifecycle states (`Active`, `In force`, `Draft`, `Retired`, `Disabled`, `Connected`, `Not connected`), check results (`Passed`, `Failed`, `Insufficient evidence`, `Not run`), work states (`Open`, `In review`, `Pending`, `Completed`), coverage (`Covered`, `Not covered`), and missed time states (`Overdue`, `Stale`, `Expired`, `outside period`).
- **Non-states stay plain text:** governing dates (`12 Mar 2027`, `Due 20 Dec 2026`, `Waiting since …`, `Period ended …`), missing-value labels (`No review date`, `No due date`, `No policy linked`, `Not tracked`, `Not available`, `Not set`, `Unknown member`, `Former member`), roles (`Operator`), kinds (`System`), categories (`Applicable` / `Excluded`), counts, and prose descriptions.
- A badge is one line everywhere and never truncates. Only in a window under 20rem (400% zoom) does it wrap, between words, rather than being cut off or scrolled sideways (2.1).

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
| Active: check + text (17, 46, 47), plain (18, 41, 56, 80), grey check (40, 79), circled check (58, 59) | Lifecycle | On: check badge + `Active`, one green success form |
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
| Overview metric tiles on red / yellow / grey palette backgrounds | Removed: a count is one line with links to the filtered list |

### 2.6 Where a status chip goes (placement)

Use the following rules when adding new status information. [Preserve existing chips and columns](../../../DESIGN.md#preserve-visible-information-and-actions), even if a new group or filter names the same state.

1. **The context names it: no chip.** When the nearest page title, tab, segmented control value, active filter value, region or `RowSection` heading, or card group label names the state (or implies it: "Active frameworks", "Revoked tokens", filter `Result: Failed`), the rows and cards under it draw no chip for that fact. In a section whose heading already raises the alarm (`Needs attention`, `Overdue`), a row's more specific reason (`Stale`, `Required evidence missing`) stays, as the plain Attention form (warning icon and words, `appearance="plain"`), not as a chip.
2. **The resting state is not marked on rows without a status column.** In a `ListRow`, `RowSummary`, `Tile`, card or meta line, the resting state of a family draws nothing; only a departure from it does. Resting states: lifecycle `Active`, `In use`, `Enabled`, `Published`, `In force`, `Current`; coverage `Covered`, `Collected`, `Current`, `Assessed`; time state any plain date. Not resting, so always shown: every check result, every Attention and Failure, `Draft`, `Retired`, `Revoked`, `Expired`, `Overdue`. One exception, kept by the product owner: `Connected` stays on every connector row of Connectors.
3. **Add a status column when its rows can differ.** Keep the column when a filter narrows the results. Every cell shows its chip (§2.4).
4. **One chip per row.** A row shows at most one chip: the loudest state (Failure, then Attention, then the rest). Every other fact of the row is plain text in its meta line. A rated level (`LevelMark`) is no state and does not count: it stands beside the state's chip.
5. **Once per record.** A record's lifecycle chip appears once: in the page header's `status` slot, or as the `Status` fact of its Properties panel, never both and never again in the content.
6. **Where it sits.** In a table, in the status column. On a list row or card, at the end of the title line, never under the description or at the card's foot; from 640 px a list row with a meta line centres its status and `⋯` on the title and meta lines together (product owner, 18 Dec 2026). Never inside a heading, a link or a button label.
7. **Not for non-states.** Roles, kinds, categories, counts, `Read-only`, editions and "Latest 30" are plain text (2.2). A count is never a chip.
8. **Static.** A chip is never a link or a button, never carries a tooltip that holds information the row does not, and never holds two icons or a second chip.
