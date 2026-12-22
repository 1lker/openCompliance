---
name: badges-and-status
description: Use when you show the state of anything in apps/web (active, failed, overdue, connected, pending review), add a status column or chip, or are tempted to import Badge, StatusDot or Token.
---

# Status chips

Rules: DESIGN.md §2.1 (forms and the three weights), §2.2 (families), §2.4 (one fact, one mark), §2.6 (placement),
§4.10 "Badges". Code: `apps/web/src/ui/status/` (`StatusMark.tsx` and the families).

## Which component

| Fact | Family |
| --- | --- |
| Record lifecycle, work state | `LifecycleText kind state` |
| Check or test result | `CheckResultBadge` |
| Due date, overdue, stale, expired | `DueText` |
| Source coverage | `CoverageText` |
| Connection health | `ConnectorHealthText` |
| Reviewer disposition | `DispositionText` (reviewer name follows as text) |
| A rated level (a risk's rating; a vendor's tier with `isQuiet`) | `LevelMark`: rising bars, never a state's glyph |
| Readiness, freshness, remediation, exception, evidence item | `ReadinessText`, `FreshnessText`, `RemediationStatusText`, `ExceptionStateText`, `EvidenceItemStateText` |

- Astryx `Badge` and `StatusDot` are imported only in `src/ui/status` (lint, static and lazy imports). A screen never
  passes `tone` or `form="badge"` to `StatusMark`; it uses a family.
- Never colour a chip or a `Text` yourself, never a palette variant (`green`, `orange`, …) on `Badge`, `Token` or `Card`.

## Three weights, one shape

- Good (On, Done, Passed, Connected): green soft fill (step 3), green ink (step 11) for text and
  check, so a good result reads at a glance (product owner, 18 Dec 2026).
- Quiet (In progress, Plain): neutral soft fill (gray a3), primary text (secondary for neutral), only the icon in the
  hue.
- Loud (Attention, Failure, a failed or insufficient check): soft fill, the hue's strong ink.
- The mark is a solid glyph from `statusGlyphs.tsx` (disc with a check, triangle, disc with a cross, half-filled disc, dashed ring),
  never an outline icon or a bare dot (product owner, 22 Dec 2026). A group's heading carries the same glyph (`GroupMark`).
- No chip has a ring (product owner, 22 Dec 2026).
- A single-line chip is a 20 px pill with 12 px medium text and a 12 px leading shape icon. Let long phone labels wrap.
- Styles live once in `appearance.tsx` (`badgeComponents`) and `badgeIconOf` in `StatusMark.tsx`.

## Placement for new status information

[Preserve existing chips and columns](../../../DESIGN.md#preserve-visible-information-and-actions) when grouping, filtering or resizing. In a result card with multiple targets, keep each target’s status visible beside its name.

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

## Phone exception

Use the existing status families. Only their approved [compact phone states](../../../DESIGN.md#21-seven-forms-one-status-chip) may use `FittingStatus`. Verify the full translated label on focus and tap, Escape dismissal and label restoration when widened. Keep warnings, failures, missing evidence, dates and action labels written out.

## Related

- Supporting detail beside a chip is secondary text in `.oc-status-facts` joined by `·` (`Approved · Daniel Okafor`).
- `Token` / `TokenList` only for removable selections and applied filters (with `onRemove`, lint in screens).
- A missing value reads `No due date`, `No owner`, `Not available`; never a blank cell.
- A status never truncates: it wraps under the title on a narrow row (WCAG 1.4.10).

## Check

Read the screen top-down at 1440 and 360: does any chip repeat what a heading, tab or filter above it already says?
Is there more than one chip on a row? Then `pnpm exec eslint src`.
