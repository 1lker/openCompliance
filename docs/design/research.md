# Design-system research (December 2026)

The sources each design group read before it redesigned its components, grouped by component, with what we took from
each. Only pages a group actually read are listed. Where a source and our code differ, the code and
[DESIGN.md](../../DESIGN.md) decide; the [component map](component-map.md) has the resulting rules.

Pages a group could not read (and so did not use): Atlassian page header and tabs (empty), Polaris IndexTable,
Polaris Badge and Stripe PropertyList (fetch budget).

## Foundations (ink, type, surfaces, radius, shadow, focus)

| Source | What we took |
| --- | --- |
| [shadcn/ui theming](https://ui.shadcn.com/docs/theming) (neutral base, new-york v4) | Role tokens over raw colours: background, foreground, muted, border, ring; a near-black, not pure black, ink. |
| [shadcn new-york v4 Card, Input, Button source](https://github.com/shadcn-ui/ui/tree/main/apps/v4/registry/new-york-v4/ui) | 12 px container corners, a hairline border plus a faint shadow, a 3 px focus halo on fields. |
| [Vercel design.md](https://vercel.com/design.md), [colour roles](https://vercel.com/design/color), [Geist colours](https://vercel.com/geist/colors.md) | Two text tiers that read apart; dark surfaces that get lighter as they rise (canvas < page < popover). |
| [How we redesigned the Linear UI](https://linear.app/blog/how-we-redesigned-the-linear-ui), [Behind the latest design refresh](https://linear.app/now/behind-the-latest-design-refresh.md) | Softer separators, fewer and smaller icons, structure that is felt rather than drawn. |
| [Kiranism next-shadcn-dashboard-starter](https://github.com/Kiranism/next-shadcn-dashboard-starter) (`page-container.tsx`, `heading.tsx`) | The admin-page anatomy: semibold tight title, muted description, actions at the end of the title row. |
| WCAG 2.2 [1.4.3](https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum) / [1.4.11](https://www.w3.org/WAI/WCAG22/Understanding/non-text-contrast) | 4.5:1 for both inks, 3:1 for the control edge (`--color-border-emphasized`). |

## Buttons, menus and actions

| Component | Source | What we took |
| --- | --- | --- |
| `Button` | [shadcn Button](https://ui.shadcn.com/docs/components/button) and [its source](https://github.com/shadcn-ui/ui/blob/main/apps/v4/registry/new-york-v4/ui/button.tsx) | `outline` = border on the background with a faint shadow; this is our secondary. Icons at 16 px. |
| `Button` | [Geist Button](https://vercel.com/geist/button) | Four variants with fixed jobs; navigation is a button-styled link (our `ActionLink`). |
| `Button` | [Primer Button](https://primer.style/product/components/button/) | Never more than one primary in a group, rarely more than one per page; invisible (ghost) only for minimal UI. |
| `Button` | [Atlassian Button usage](https://atlassian.design/components/button/usage) | One primary per page or area; buttons act, links navigate; most buttons need no icon. |
| `Button` | [Shopify Button](https://shopify.dev/docs/api/app-home/latest/web-components/actions/button.md) | Primary sparingly; the critical tone only for destruction. |
| `Button` | [Stripe Apps Button](https://docs.stripe.com/stripe-apps/components/button.md?app-sdk-version=9) | Labels are verb + noun in sentence case; destructive only for destruction. |
| `Button`, icons | [Linear design refresh](https://linear.app/now/behind-the-latest-design-refresh) | Fewer, smaller icons; the plus only on create primaries. |
| `IconButton`, `RowHoverActions` | [Kiranism cell action](https://github.com/Kiranism/next-shadcn-dashboard-starter) | A ghost 32 px `⋯` trigger at the row end. |
| `PageHeaderMenu`, `MoreMenu`, `DropdownMenu` | [shadcn Dropdown Menu](https://ui.shadcn.com/docs/components/dropdown-menu), Kiranism `product/page.tsx`, Geist menu button | One `⋯` for related actions beside one primary; `Add New` leads with a plus; radio items for a sort order. |
| `SortMenu` | shadcn `outline` view trigger, Linear "Display" | The sort is an outlined button at the end of the toolbar, labelled with the current order. |
| `ToggleButton`, `SegmentedControl` | [shadcn Toggle Group](https://ui.shadcn.com/docs/components/toggle-group), [Primer Segmented control](https://primer.style/product/components/segmented-control/) | A pressed state is a fill, not a colour; a segmented control switches views, never a form value. |
| `OverlayFooterActions`, `ConfirmDialog` | [shadcn `alert-dialog.tsx`](https://raw.githubusercontent.com/shadcn-ui/ui/main/apps/v4/registry/new-york-v4/ui/alert-dialog.tsx), Geist and Stripe modals | `Cancel` defaults to the outlined button, the action to the solid one. |

## Page frame: header, wayfinding, tabs, regions

| Component | Source | What we took |
| --- | --- | --- |
| `TabList`, `ViewTabs`, `AreaNav` | [shadcn tabs.tsx](https://raw.githubusercontent.com/shadcn-ui/ui/main/apps/v4/registry/new-york-v4/ui/tabs.tsx), [shadcn Tabs docs](https://ui.shadcn.com/docs/components/radix/tabs) | A muted track with a raised current segment (our secondary row); the `line` variant was rejected for primary rows. |
| `TabList` | [Vercel Tabs](https://vercel.com/design/tabs) | A default and a secondary variant; keep the focus ring. |
| `WayfindingBreadcrumbs`, `ArrivalBackLink` | [shadcn breadcrumb.tsx](https://raw.githubusercontent.com/shadcn-ui/ui/main/apps/v4/registry/new-york-v4/ui/breadcrumb.tsx), [Geist Breadcrumbs](https://vercel.com/geist/breadcrumbs) | Muted small text, no underline, darker on hover, a chevron separator, the current page plain. |
| `PageHeader` | [Kiranism heading.tsx](https://raw.githubusercontent.com/Kiranism/next-shadcn-dashboard-starter/main/src/components/ui/heading.tsx), [page-container.tsx](https://raw.githubusercontent.com/Kiranism/next-shadcn-dashboard-starter/main/src/components/layout/page-container.tsx) | Semibold, tight-tracked title; a wrapping title row with actions at the end; a fixed gap before content. |
| `PageHeader` | [Primer PageHeader guidelines](https://primer.style/product/components/page-header/guidelines), [accessibility](https://primer.style/product/components/page-header/accessibility) | A context bar with the parent link above the title; trailing actions fold into an overflow menu when narrow; one `h1`, labelled `nav` landmarks. |
| `Region`, `Page` | [Vercel design.md](https://vercel.com/design.md) | One spacing scale; every section break identical. |
| Record template | PR #1048 (`ui/layout/record-page.css`) | The wayfinding line, the page title and the section cards; this group matched its tokens. |

## Tables and lists

| Component | Source | What we took |
| --- | --- | --- |
| `RegisterTable` | [shadcn Data Table](https://ui.shadcn.com/docs/components/data-table), [`table.tsx` classes](https://huggingface.co/spaces/evaleval/general-eval-card/blob/main/components/ui/table.tsx) | Medium 40 px headers, a hairline per row, a muted hover fill, the selected row as a fill, no border after the last row. |
| `FilterBar`, `FilterSelector` | [shadcn tasks faceted filter](https://repos.supermodeltools.com/ui/file-apps-v4-app-app-examples-tasks-components-data-table-faceted-filter-tsx.html) | An unapplied facet is a dashed outline button with `+`; an applied one shows its value. |
| `FilterBar` | [Stripe filter controls](https://docs.stripe.com/stripe-apps/patterns/filter-controls) | `+ Name` when suggested, `value ×` when applied, `Clear filters` only once one is applied, names that match the columns. |
| `FilterBar`, URL state | [Kiranism dashboard](https://github.com/Kiranism/next-shadcn-dashboard-starter) | Filter state lives in the URL. |
| `RegisterTable` | [OpenStatus data-table redesign](https://www.openstatus.dev/blog/data-table-redesign.md) | Row borders help scanning; a focused row is a muted fill; the header stays put. |
| `RowSection`, `FilterBar` | [Linear design refresh](https://linear.app/now/behind-the-latest-design-refresh.md), [display options](https://linear.app/docs/display-options.md), [filters](https://linear.app/docs/filters) | Soft separators; grouped lists with plain group headers and counts; a filter is property, operator, value. |
| Column headers | [Geist table](https://vercel.com/geist/table) | Tabular figures in number columns, short headers. |
| `RowHoverActions`, column headers | [Primer data table](https://primer.style/product/components/data-table/) | Numbers right-aligned; row actions in the last column, at most one pulled out of the menu. |

## Forms, dialogs and drawers

| Component | Source | What we took |
| --- | --- | --- |
| `FormDrawer`, `InfoDrawer`, `PeekPanel` | [shadcn Sheet](https://ui.shadcn.com/docs/components/radix/sheet) (and `sheet.tsx`, `dialog.tsx`, `alert-dialog.tsx`) | Header and footer are padded stacks with no rules. |
| `Dialogs` | [Radix Dialog](https://www.radix-ui.com/primitives/docs/components/dialog) | Title and description are the accessible name and description; chrome is the app's. |
| `Dialogs` | [Geist Modal](https://vercel.com/geist/modal) | Header, body, actions; its tinted actions bar was not copied (the owner chose an untinted footer). |
| `FormDrawer` footer | [Linear creating issues](https://linear.app/docs/creating-issues), [Linear new-issue modal](https://www.saasframe.io/examples/linear-new-issue-modal) | No header rule; the hint and the button share one bottom row. |
| Fields, `FormRow` | [shadcn Field](https://ui.shadcn.com/docs/components/field) | 28 px between fields, 12 px label to field, a legend above a group, errors under the field. |
| Fields | [Primer forms](https://primer.style/product/ui-patterns/forms/) | Labels above, validation under the field, an error summary linking to fields, width hints the answer length. |
| Fields | [Atlassian forms](https://atlassian.design/patterns/forms) | One column, fields sized to the input, mark the exception (optional). |
| Forms in an admin app | [Kiranism dashboard](https://github.com/Kiranism/next-shadcn-dashboard-starter) | shadcn forms at admin density. |
| `SettingRows`, `SettingsGroup` | [Stripe SettingsView](https://docs.stripe.com/stripe-apps/components/settingsview), [Stripe patterns](https://docs.stripe.com/stripe-apps/patterns); Vercel and Linear settings | Each group in one bordered box under its title; settings save per group. |

## Empty, loading, failure and feedback

| Component | Source | What we took |
| --- | --- | --- |
| `EmptyState` | [shadcn Empty](https://ui.shadcn.com/docs/components/empty) | The page blank slate: outlined, centred, narrow, medium title, muted description. |
| `EmptyState` | [Geist empty state](https://vercel.com/geist/empty-state) | A blank slate with at most one call to action; a request ID beside "Try again" (used in `FullPageState`). |
| `EmptyState` | [Shopify empty state](https://shopify.dev/docs/api/app-home/latest/patterns/compositions/empty-state.md) | Say why it is empty, then what to do; tell empty from filtered; no picture in dense places. |
| `EmptyState`, `NotSetUp` | [Carbon empty states](https://carbondesignsystem.com/patterns/empty-states-pattern/) | Start-aligned in small containers, in place of the element that would show. |
| `EmptyState`, `FullPageState` | [Supabase empty states](https://supabase-design-system.vercel.app/design-system/docs/ui-patterns/empty-states) | A zero-result state keeps the populated layout; a missing route offers the way back. |
| `EmptyState` | [Linear empty state](https://www.saasui.design/pattern/empty-state/linear) | One quiet line and one link. |
| `Notice`, `PageFailure` | [shadcn Alert](https://ui.shadcn.com/docs/components/alert) | Icon, title, description, action; neutral by default. |
| `Notice`, `PageFailure` | [Primer Banner guidelines](https://primer.style/product/components/banner/guidelines) | One banner per place; critical ones not dismissible; the action in the banner; placed by the section it concerns. |
| Skeletons, `PendingBox` | [shadcn Skeleton](https://ui.shadcn.com/docs/components/skeleton) | Text lines as thin rounded bars; the skeleton mirrors the final layout. |
| `useActionToast` | [Sonner via the shadcn kit](https://ux.symfony.com/toolkit/kits/shadcn/components/sonner.md), Geist toasts | Typed toasts share one card (`richColors` off); an inverted card. |

## Stat tiles, bars, timelines

| Component | Source | What we took |
| --- | --- | --- |
| `StatTile`, `TileGrid` | [shadcn Card](https://ui.shadcn.com/docs/components/card), [dashboard-01 section cards](https://repos.supermodeltools.com/ui/file-apps-v4-registry-bases-radix-blocks-dashboard-01-components-section-cards-tsx.html) | Muted label, large semibold tabular figure, a muted footer line. |
| `StatTile` | [Kiranism dashboard](https://github.com/Kiranism/next-shadcn-dashboard-starter), [deepwiki](https://deepwiki.com/Kiranism/next-shadcn-dashboard-starter) | Section cards above the charts on an overview. |
| `StatTile` | [Shopify metrics card](https://shopify.dev/docs/api/app-home/patterns/compositions/metrics-card.md) | Label, value, trend; the whole card is the link; surface only what is acted on. |
| `StatTile` | [Stripe chart layout](https://docs.stripe.com/stripe-apps/patterns/chart-layout) | The chart depends on the question; headline value above; every state keeps its height. |
| `SegmentedBar` | [Tremor data bars](https://www.tremor.so/docs/visualizations/data-bars), [Stripe MeterChart](https://docs.stripe.com/stripe-apps/components/meterchart) | An 8 px bar with rounded ends and 2 px gaps; zero parts not drawn; one whole broken down. |
| `ProgressBar` | [shadcn Progress](https://ui.shadcn.com/docs/components/progress), [Geist progress](https://vercel.com/design/progress) | A bar needs a real max and a visible label with units. |
| `RingStatCard` (legacy) | [Geist gauge](https://vercel.com/geist/gauge) | Gauges only for quota ratios; a new single ratio is a bar. |
| `TimelineEntry` | [Primer Timeline](https://primer.style/components/timeline) | One rail with a node per event, the event on one line. |
| `RelativeTime` | [Primer RelativeTime](https://primer.style/components/relative-time) | Relative up to a threshold, then the date; the exact time as a tooltip. |
| `Stepper` | [Atlassian progress tracker](https://atlassian.design/components/progress-tracker/usage) | 3 to 6 steps, one or two words each. |
| All of the above | The bundled `dataviz` skill | The stat-tile contract, a meter instead of a donut, the 8 px segmented bar, emphasis on what is acted on. |

## Status chips, links, identifiers

| Component | Source | What we took |
| --- | --- | --- |
| `StatusMark` | [shadcn badge.tsx](https://raw.githubusercontent.com/shadcn-ui/ui/main/apps/v4/registry/new-york-v4/ui/badge.tsx), [docs](https://ui.shadcn.com/docs/components/radix/badge) | A 20 px pill, 12 px medium text, a 12 px icon, `gap-1`. |
| `StatusMark` | [shadcn dashboard-01 data-table](https://raw.githubusercontent.com/shadcn-ui/ui/main/apps/v4/registry/new-york-v4/blocks/dashboard-01/components/data-table.tsx) | The quiet chip: an outline badge in muted text where only the icon carries colour. |
| `StatusMark` | [Kiranism badge](https://raw.githubusercontent.com/Kiranism/next-shadcn-dashboard-starter/main/src/components/ui/badge.tsx) | `h-5`, tighter start padding when an icon leads. |
| `StatusMark`, placement | [Geist Badge](https://vercel.com/geist/badge), [Geist Status Dot](https://vercel.com/geist/status-dot) | Badges are static, next to what they describe, never two icons or a nested badge; the dot is hidden when text names the state. |
| `StatusMark` | [Stripe Apps Badge](https://docs.stripe.com/stripe-apps/components/badge.md?app-sdk-version=9) | Neutral means nothing to do; warning and urgent mean act now (our quiet and loud weights). |
| Placement (DESIGN 2.6) | [Atlassian Lozenge](https://atlassian.design/components/lozenge/usage) | No lozenge for metadata that only classifies. |
| `StatusMark`, `TextLink` | [Primer Label](https://primer.style/product/components/label/), [Primer Link](https://primer.style/product/components/link/) | Labels stay quiet; inline links are set apart from the text around them. |
| Status families | [Linear workflows](https://linear.app/docs/configuring-workflows.md) | A status is an icon and a name, not a filled pill. |
| `TextLink` | [W3C F73](https://www.w3.org/WAI/WCAG22/Techniques/failures/F73) | A link without an underline needs a cue that is not colour: weight (semibold) passes. |
| `Identifier`, `Code` | [shadcn inline code](https://raw.githubusercontent.com/shadcn-ui/ui/main/apps/v4/registry/new-york-v4/examples/typography-inline-code.tsx) | A muted chip, slightly smaller than its line. |

## The look (22 Dec 2026)

| Part | Source | What we took |
| --- | --- | --- |
| Page, headings, soft surfaces | Two directions built on five real screens; the product owner chose the roomy one | No frame around the page, headings without bars, one soft surface for figures and facts, white fields, chips without rings. |
| Review method | [MengTo/Skills](https://github.com/MengTo/Skills) (MIT): `audit-ai-design-slop`, `no-ai-design-slop`, `workflow-score-to-target` | The checks behind the `design-review` skill: earn every frame, name the problem exactly, compare at the same width. |
| Not taken | The same collection's glass, glow, gradient, 3D and scroll-animation skills | They make dense lists harder to read. |
