---
name: design-rules
description: Master checklist for any UI change in apps/web. Read it before you build, restyle or review a screen, a shared component in apps/web/src/ui, a stylesheet, or a frontend pull request, even a small one.
---

# Design rules (apps/web)

The rules of record are `DESIGN.md` ("The look" first, then "Component rules (design system, Dec 2026)", then §1–§5) and
`docs/design/component-map.md` (which component for which job). This is the checklist; the topic skills hold the detail:
`links-and-actions`, `badges-and-status`, `cards-and-tiles`, `tables-and-lists`, `tabs-and-page-headers`,
`forms-and-overlays`, `empty-loading-error-states`, `data-viz`, `foundations-tokens`, `component-map`,
`before-after-screenshots`. To review or audit a finished screen, use `design-review`.

## Hard rules from the product owner

- No description line under any page title, on any page (16 Dec 2026). Never add a subtitle or "what this page does" sentence.
- Nothing clickable is underlined at rest or on hover.
- Preserve visible content and actions from main, including repeated chips, dates, counts, names, labels and open groups. Only the owner can approve a specific removal. Moving an action behind an icon, menu or hover counts as a removal. This overrides older instructions to deduplicate or collapse existing content.
- Every frontend PR shows before|after at desktop and 360 px.
- The look is roomy and rounded (product owner, 22 Dec 2026): the page is the ground, headings carry no bar, sections carry no frame or line, figures
  and Properties sit on one soft surface, fields are white with a thin outline, chips have no ring.

## Before you write code

1. Name the page kind (DESIGN §4.9). `Page` selects form, standard or wide. Check equal side margins and
   shared edges for the title, toolbar and content, including on settings pages under area tabs.
2. Pick each component from `docs/design/component-map.md` ("Which component do I use for…"). A screen composes
   `src/ui` wrappers; it never sets spacing, width, density, `className` or inline `style`.
3. Fix it in the shared layer (`apps/web/src/ui`) when the same look is wrong on more than one screen.

## Checklist (every item is checkable in the diff or on screen)

- [ ] Nothing underlined, at rest or on hover: inline words are `TextLink`, a standalone step is `ActionLink`, a row title is the row `Link`, a catalogue card opens as a whole. No `hasUnderline`, no `text-decoration: underline`.
- [ ] Button variants: at most one `primary` per view; `secondary` for every other text action (`Cancel`, `Back`); `ghost` only for icons, icon+text and in-row; `destructive` only in `ConfirmDialog`.
- [ ] Can the reader identify the target of every button without clicking? Keep result actions inside the named section with the finding. Verify both the visual boundary and the destination ID against [DESIGN §4.1](../../../DESIGN.md#result-cards-and-actions).
- [ ] Compare the card, history frames and error banner at both edges. Check button heights, icon centres and text baselines. Wrap long labels and preserve touch targets, including in Turkish.
- [ ] Header actions `[one secondary] [⋯ PageHeaderMenu] [+ Primary]`; a create primary carries `data-create-action="true"` (the plus and the `C` key follow; never inferred from the label).
- [ ] Check every related pair of mobile text actions in touched screens (DESIGN §4.4). Share one row, secondary then primary, equally where possible. Give longer translations room and stack only when the complete pair cannot fit.
- [ ] Destructive menu items last, after a divider (`withDestructiveLast`).
- [ ] No filled bar behind a heading, no surface inside a surface, no line between sections (DESIGN.md "The look").
- [ ] Page title, tabs, section titles, group headings and row text start on one line.
- [ ] Every "on" state (current tab, applied filter, pressed toggle, chosen option, selected row) shows the accent (`--oc-current-bg` / `--oc-current-ink`, `--oc-selected-bg`), never a grey fill; only the current page in the sidebar and in Settings is neutral (DESIGN.md rule 17).
- [ ] Every status uses a `src/ui/status` family. Avoid adding redundant chips. Keep each existing status with its target.
- [ ] Titles: `PageHeader` alone draws the `h1` (28 / 36 semibold); regions come from `Region` (18 / 26 semibold); no `weight`/`size`/`type` on `Heading`.
- [ ] Tabs use `Page tabs`, `AreaNav` or `ViewTabs`: 28 px pills, current on the current marker (`--oc-current-bg` / `--oc-current-ink`), never black, never underline-only.
- [ ] Lists use `RegisterTable` or `Rows`/`ListRow`; rows on the content edge with no line between them; group headers a semibold heading with no fill and no line under them; no line under a tab row.
- [ ] Filters through `FilterBar` (chips, `SortMenu` last, `NarrowFilters` below 40rem); paging through `Pager`.
- [ ] Overlays through `FormDrawer`, `FormDialog`, `ConfirmDialog`, `PeekPanel`, `InfoDrawer`; no `hasDivider`; footer `Cancel` outlined.
- [ ] Forms: 20 px between fields, 40 px between sections, white fields with a thin outline, mark only optional fields, `MultiSelector triggerDisplay="labels"`, short date and number fields.
- [ ] States: `EmptyState` (one sentence, one secondary action), `Notice` / `PageFailure`, `RecordNotFound`, `NotSetUp`, companion skeletons; toasts through `useActionToast`.
- [ ] Figures: every number answers a question the reader acts on; `StatTile` label + figure + unit; no `0 …` facts; `formatCount`.
- [ ] Tokens only: no hex, radius, shadow, font size or weight in module CSS; no `weight="bold"`.
- [ ] No verdict wording (audit-ready, compliant, compliance score, `N% compliant`).
- [ ] Compare the real app against main with the same role and example data. Inspect screenshots and rendered text in Chromium and WebKit at 360, 768 and 1440 px in light and dark themes. Check keyboard order, visible focus and wrapping. Scroll to the last action and verify it clears the footer. Check loading, empty, error and restricted states.
- [ ] For results, check failed, incomplete, passed and not-run cases. Verify new copy in all nine interface languages. Confirm secondary actions stay with the correct finding even when history sorts a different item first.

## Run before you push

```sh
cd apps/web
pnpm exec tsc --noEmit
pnpm exec eslint src            # 0 errors; never add to eslint-suppressions.json or the allowlist
node ../../scripts/verdict-wording-check.mjs
```

Lint (`apps/web/eslint.config.js`) already refuses: Astryx `Badge`/`StatusDot` outside `src/ui/status`, `hasUnderline` and any stylesheet underline (`no-underline-check.mjs`)
in `src/ui`, overlay `hasDivider`, and in screens destructive or ghost-with-`href` buttons, `Text as="h1"`–`"h3"`, styled
`Heading`, Astryx `Table`, `Pagination`, `Skeleton`, `MetadataList`, resizers and `RingStatCard`. The full list is in the
component map under "What lint enforces"; the rules lint cannot see yet are its "Follow-ups".

## Pull request

- Include **Design decisions**, **Removed or hidden compared with main**, **Proposed removals (not applied)**, **Visual verification** and **Before and after**. Write “Nothing” for no removals. Otherwise cite the owner's approval for each item.
- Use `before-after-screenshots` for each changed screen at 1440 and 360 px, main on the left. Verify the images render. Give any proposed removal its own comparison at both widths and leave it unapplied.
- Name the DESIGN.md pattern or section you followed in the PR description.
- When you change a rule, change DESIGN.md, `docs/design/component-map.md` and the matching skill in the same PR.
