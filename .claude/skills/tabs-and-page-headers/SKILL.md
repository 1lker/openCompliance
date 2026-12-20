---
name: tabs-and-page-headers
description: Use when you change a page's frame, title, header actions, breadcrumbs or back link, tabs, regions or page width in apps/web, or add a new page.
---

# Page frame: header, wayfinding, tabs, regions

Rules: DESIGN.md §4.1, §4.2, §4.4 (wayfinding line), §4.8, §4.9, "Areas with section tabs", "Wayfinding rules",
"Settings sections". Code: `apps/web/src/ui/layout/Page.tsx`, `ui/PageHeader.tsx`, `layout/WayfindingBreadcrumbs.tsx`,
`layout/ArrivalBackLink.tsx`, `layout/TopBarTrail.tsx`, `layout/ViewTabs.tsx`, `layout/AreaNav.tsx`, `ui/Region.tsx`, `layout/page.css`,
`layout/inner-nav.css`, `layout/record-page.css`, `ui/ui.css` (`--oc-page-title-size`).

## Page

- Every screen renders `Page type="register|record|connection|settings|form|overview|split|dashboard"` and passes
  `title`, `breadcrumbs`, `status`, `actions`, `tabs`, `facts`, `notice`; never spacing, width or a frame of its own.
- `Page` assigns 640 to short forms, entry and setup, 960 to settings, single-column records and the public portal,
  and 1200 to registers, overviews, dashboards, connections, splits and pages with Properties or area tabs.
  Settings under area tabs use the standard width for the whole page. The Settings pane has the same limit.
  Centre each frame in the available panel with equal margins and 24 px insets. Check both edges of the
  header, toolbar and body together. Setup and the public portal retain 16 px phone insets.
- Page-type looks are CSS on `oc-page-type-<type>` in `src/ui` only.

## Title and header

- `PageHeader` alone draws the one `h1`: 24 / 32 semibold, tight tracking, balanced; 22 / 28 below 640 px. A Settings
  pane title is 20 / 28 semibold. Never `Text as="h1"`–`"h3"` or a `Heading` with `weight`/`size`/`type` in a screen
  (lint); `Heading level={1}` stays inside `PageHeader`.
- Header actions: `[one secondary] [⋯ PageHeaderMenu] [+ Primary]`; below 640 px the title and `⋯` share the first
  line and the primary fills the line under it; buttons a screen draws through `PageHeaderActions` beside a `PageHeaderMenu` join that `⋯` below 640 px. No page has a description line under its title, on any page type (product owner, 16 Dec 2026); `PageHeader` and `Page` have no `description` prop. A record's own text (objective, risk statement, purpose) goes in `Page`'s `summary`, drawn as the first line of the content.

## Wayfinding line

- Phone register exception (DESIGN, “Phone register hierarchy”). Keep the title whole in the shell bar. Preserve
  the nearest parent and the workspace link. Shorten distant breadcrumbs first, using the home icon with an
  accessible workspace name when space is tight. Never split a short title or strand a letter. Check at 360 px
  in English, Turkish and a longer translation. Check the last row and keyboard focus above the action bar.

- The ancestors joined by `›` (`Breadcrumbs`) sit in the shell's top row, after the workspace's name, on every page
  (`TopBarTrail`; `Page` puts them there, a screen only passes `breadcrumbs`). Never a trail above the title in the
  shell. `‹ Origin` (`ArrivalBackLink`, only after a cross-area link) sits in the same row, before the
  workspace's name (`TopBarBack`), never above the title in the shell. Secondary ink,
  never underlined, primary on hover.
- Ancestors only: the trail ends at the parent and never repeats the `h1`. No `separator` prop (lint). No Back buttons
  on pages; `Back` exists only between steps of a stepped drawer or setup page. The one way back is the top row's:
  `Page` draws a lone `‹` to the trail's parent when the user did not arrive from another area. Every step of the row
  links (workspace name to the start page, an area's name to its first page through `areaHref`).

## Tabs: one style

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

## Regions

- `Region`: title 15 / 20 semibold `h2` (`h3` for `level={3}`), count beside it, actions at the end of the title row
  (default `md` controls, 32 px at a fine pointer, as in the header; DESIGN.md §4.8), `gap={3}` to the content (8 px under a section band).
- Flat pages: regions 32 px apart, no dividers. Record and connection pages: each titled region a section whose title sits
  on a rounded muted band (a list group's band, as wide as the content column, title and content 12 px in), no frame, no hairline.
- The record in a `SplitView` reading pane is a `DetailPane`: `PaneHeader`, one `Notice` for a record that needs attention, `PaneProperties`, then `Region` sections on muted bands (DESIGN.md "Reading pane of a split view").
- `SplitView` only for the audit evidence review and the requirement tree (no `ResizeHandle` or
  `useResizable` in screens, lint).
- One scroller per view: the page's content at a desktop width, the shell's panel on a phone, never both. Do not put
  `overflow: auto` on a region of a page. In a split, pass `detailKey` so the reading pane returns to its top when the
  record changes; an `embedded` split keeps its reading pane sticky beside the list (DESIGN.md §4.8).

## Check

Open the page at 1440 and 360: one title size on every page type, the trail in the top row and on one line, the same width on every tab, the first
tab aligned with the title, the current tab muted. New page: also add it to the navigation map (DESIGN-GATE Check 16).
