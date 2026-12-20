---
name: design-rules
description: Master checklist for any UI change in apps/web. Read it before you build, restyle or review a screen, a shared component in apps/web/src/ui, a stylesheet, or a frontend pull request, even a small one.
---

# Design rules (apps/web)

The rules of record are `DESIGN.md` ("Component rules (design system, Dec 2026)" right after §0, then §1–§5) and
`docs/design/component-map.md` (which component for which job). This is the checklist; the topic skills hold the detail:
`links-and-actions`, `badges-and-status`, `cards-and-tiles`, `tables-and-lists`, `tabs-and-page-headers`,
`forms-and-overlays`, `empty-loading-error-states`, `data-viz`, `foundations-tokens`, `component-map`,
`before-after-screenshots`.

## Hard rules from the product owner

- No description line under any page title, on any page (16 Dec 2026). Never add a subtitle or "what this page does" sentence.
- Nothing clickable is underlined, at rest or on hover; no redundant badge that repeats a heading, tab or filter; never remove the "Connected" marker on connectors.
- Every frontend PR shows before|after at desktop and 360 px.

## Before you write code

1. Name the page kind (DESIGN §4.9). `Page` selects form, standard or wide. Check equal side margins and
   shared edges for the title, toolbar and content, including on settings pages under area tabs.
2. Pick each component from `docs/design/component-map.md` ("Which component do I use for…"). A screen composes
   `src/ui` wrappers; it never sets spacing, width, density, `className` or inline `style`.
3. Fix it in the shared layer (`apps/web/src/ui`) when the same look is wrong on more than one screen.

## Checklist (every item is checkable in the diff or on screen)

- [ ] Nothing underlined, at rest or on hover: inline words are `TextLink`, a standalone step is `ActionLink`, a row title is the row `Link`, a catalogue card opens as a whole. No `hasUnderline`, no `text-decoration: underline`.
- [ ] Button variants: one `primary` per view; `secondary` for every other text action (`Cancel`, `Back`); `ghost` only for icons, icon+text and in-row; `destructive` only in `ConfirmDialog`.
- [ ] Header actions `[one secondary] [⋯ PageHeaderMenu] [+ Primary]`; a create primary carries `data-create-action="true"` (the plus and the `C` key follow; never inferred from the label).
- [ ] Check every related pair of mobile text actions in touched screens (DESIGN §4.4). Share one row, secondary then primary, equally where possible. Give longer translations room and stack only when the complete pair cannot fit.
- [ ] Destructive menu items last, after a divider (`withDestructiveLast`).
- [ ] Every "on" state (current tab or page, applied filter, pressed toggle, chosen option, selected row) shows the accent (`--oc-current-bg` / `--oc-current-ink`, `--oc-selected-bg`), never a grey fill (DESIGN.md rule 17).
- [ ] Every status comes from a `src/ui/status` family; no chip repeats the title, tab, filter or heading; one chip per row.
- [ ] Titles: `PageHeader` alone draws the `h1` (24 / 32 semibold); regions come from `Region` (15 / 20 semibold); no `weight`/`size`/`type` on `Heading`.
- [ ] Tabs use `Page tabs`, `AreaNav` or `ViewTabs`: 28 px pills, current on the current marker (`--oc-current-bg` / `--oc-current-ink`), never black, never underline-only.
- [ ] Lists use `RegisterTable` or `Rows`/`ListRow`; rows on the content edge with no line between them; group headers a filled bar (Linear) with no line under them; no line under a tab row.
- [ ] Filters through `FilterBar` (chips, `SortMenu` last, `NarrowFilters` below 40rem); paging through `Pager`.
- [ ] Overlays through `FormDrawer`, `FormDialog`, `ConfirmDialog`, `PeekPanel`, `InfoDrawer`; no `hasDivider`; footer `Cancel` outlined.
- [ ] Forms: 28 px between fields, mark only optional fields, `MultiSelector triggerDisplay="labels"`, short date and number fields.
- [ ] States: `EmptyState` (one sentence, one secondary action), `Notice` / `PageFailure`, `RecordNotFound`, `NotSetUp`, companion skeletons; toasts through `useActionToast`.
- [ ] Figures: every number answers a question the reader acts on; `StatTile` label + figure + unit; no `0 …` facts; `formatCount`.
- [ ] Tokens only: no hex, radius, shadow, font size or weight in module CSS; no `weight="bold"`.
- [ ] No verdict wording (audit-ready, compliant, compliance score, `N% compliant`).
- [ ] Light and dark, 1440 and 360 px look right; keyboard focus visible; nothing truncates a status.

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

- Before and after screenshots at 1440 and 360 px, side by side, for every frontend PR (`before-after-screenshots`).
- Name the DESIGN.md pattern or section you followed in the PR description.
- When you change a rule, change DESIGN.md, `docs/design/component-map.md` and the matching skill in the same PR.
