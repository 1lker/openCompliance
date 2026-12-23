# Colour, type, size and motion

Tokens, scales, type steps, control sizes, breakpoints, corners and motion. The guide in [DESIGN.md](../../../DESIGN.md) comes first: where a line here disagrees with it, the guide wins.

Open Compliance uses [Astryx](https://github.com/meta/astryx) with the Neutral theme. The default follows the device's light or dark mode with the Indigo accent. Appearance offers Light, Dark and System modes and the accents defined in [appearance.tsx](../../../apps/web/src/appearance.tsx). Preferences stay on the current device. Optional accents extend Neutral's accent tokens with colors from its own palette. Inter, JetBrains Mono and the Neutral icon set ship with the app.

Use neutral surfaces, text, lines and badges for the base interface. Keep semantic outcomes independent of the selected accent. Use Astryx error red for failed checks and destructive actions, warning amber for insufficient evidence, and the success check for passed checks. Pair each check outcome with its text label, in the form section 2.2 gives it (a badge with an icon, a dot, or plain text).

## In short

Rules: DESIGN.md §4.2 (headings, type scale, "Foundations" table), §4.8 (sizes from tokens), "Motion" (radius
scale), "Shared components". Code: `apps/web/src/appearance.tsx` (`foundationTokens`, `headingComponents`,
`badgeComponents`, `buttonComponents`), `src/ui/*.css`, `src/ui/*/*.css`. Module CSS outside `src/ui` does not exist
(the stylesheet import lint rule in `apps/web/eslint.config.js`).

### Ink and surfaces

- Colour comes from 12-step scales in `appearance.tsx` (`grayScale`, `statusScales`), emitted as `--oc-gray-1..12`,
  `--oc-gray-a2..a7` (alpha twins for fills on any surface) and `--oc-{green,amber,red,blue}-1..12`, light and dark.
  Step jobs (Radix model): 1-2 backgrounds, 3 / 4 / 5 component fill rest / hover / pressed, 6 hairline, 7 interactive
  edge, 8 strong edge and 3:1 control edge, 9-10 solid fill and its hover, 11 low-contrast text and icons, 12 high-
  contrast text. Semantic tokens point at steps; screens use the semantic token, `src/ui` CSS may use a step.
- Never `color-mix()` or a hand-picked tint for a hover, pressed, border or status tint: take the next step.
- Three inks only: primary `--color-text-primary` (gray 12), secondary `--color-text-secondary` (gray 11, at least
  4.5:1 on every surface it sits on, tinted and pressed rows included), placeholder.
- Never `#000` / `#fff`, never a hex, `rgb`, `hsl` or `oklch` literal on a `color` prop (lint) or in screen code.
- Surfaces climb with elevation: canvas `--color-background-body` (light gray 2, dark gray 1) < page, card, dialog,
  drawer `--color-background-surface` / `-card` (light gray 1, dark gray 2) < popover and menu
  `--color-background-popover` (dark gray 3).
- The soft surface under figures and Properties is `--oc-surface-soft` (corner `--oc-radius-surface`, 16 px). Other quiet
  fills use `--color-background-muted` (gray 3), never under a heading; hover `--color-overlay-hover` (gray a4),
  pressed `--color-overlay-pressed` (gray a5).
- Borders: `--color-border` (gray a6) for hairlines, gray a7 for a field's and a resting control's edge,
  `--color-border-emphasized` (gray 8, at least 3:1 on muted) for control edges that must be seen and pressed toggles.
  A card uses a border, never a shadow: only floating layers cast one.
- Status: `--color-{success,warning,error,info}` is step 9 (on-colour white, amber takes gray 12), `-muted` step 3,
  `--color-text-*` / `--color-icon-*` step 11, `--color-border-*` step 8. Chips: fill 3, text 11, no ring. Callouts: fill 2, ring 6, text 11.
- Gray is warm (product owner, 22 Dec 2026), attention is orange; the default accent is Indigo (`#5148d8` light, `#6562d8` dark,
  white text on it), first in the picker; Green stays a choice. Accent on the primary button, focus, progress and every "on" state (current, chosen,
  applied, pressed, selected: DESIGN.md rule 17), never for a status. The current page in the sidebar and in Settings is the one
  neutral on state (gray 4 fill, primary ink). The current marker (current tab) is `--oc-current-bg` (the accent's tint) with `--oc-current-ink` (its strong ink); never a black pill, never
  a hand-made tint. Sidebar page rows rest in secondary ink. Row links are primary ink. Semantic
  colours (success, warning, error) only through the status kit, notices and the severity grid.
- Hairlines are `var(--border-width) solid var(--color-border)`: `--border-width` is 0.5 px (Linear's line). Never
  write `1px` for a hairline border; a `box-shadow` ring or a 1-pixel box stays `1px` (browsers do not round those up).

### Type

- Inter (`"Inter Variable"`, shipped as woff2) for all interface text, JetBrains Mono for identifiers; both come from
  `--font-family-*`, never a `font-family` in a stylesheet. Body tracking -0.006 em is set once on `body`.
- Weights: 450 body (`--font-weight-normal`, Linear's text weight), 500 labels, buttons and row titles, 600 every heading. Never 700 (`weight="bold"` is refused).
- Five steps from Astryx tokens: 24 / 20 / 17 / 14 / 12 (supporting text 12 on a 16 px line, list meta 13 / 17).
  Three named sizes set once: the page title 28 / 36 (`--oc-page-title-size`, 24 / 32 below 640 px), the region title
  18 / 26 (`--oc-text-section-size`) and row titles with their group headings 15 / 22 (`--oc-text-row-size`). Nothing below 12 px; no display sizes.
- Never `weight`, `size`, `type`, letter spacing or line height on `Heading` (lint in screens); the theme tracks 24 px
  titles at -0.022 em and 20 px at -0.017 em. Never `type="body"` or `size` on `Text` (layout lint).
- No `font-size`, `line-height` or `letter-spacing` in a stylesheet except the shared-layer exceptions above.

### Shape and depth

- Radius tokens only: `--radius-inner` 6 (chips) < `--radius-element` 8 (fields, rail and menu rows) <
  `--radius-container` 12 (cards, rows, popovers, the page panel) < menus `--oc-radius-menu` 14 and dialogs `--oc-radius-dialog` 16;
  `--radius-full` for pills: chips and every pressable control (buttons, icon buttons, toggles, segmented controls,
  tabs, the filter row's search, chips and tokens; DESIGN.md "Pills"). A child is never rounder
  than its parent.
- Elevation: only a layer that floats over the page casts a shadow (Geist "no ornamental shadows"). `--shadow-low`
  popover, menu, combobox list, tooltip, hint, the selection toolbar while held over rows; `--shadow-med` toast;
  `--shadow-high` dialog, drawer, peek, sheet, command menu. The token carries the edge (7% ring light, white inner ring
  dark), so a floating surface adds no border. In the page (rail tile, cards, tiles, Properties, notices, rows, tab scroll arrows, empty states) no shadow: a hairline or a surface step.
- No custom `box-shadow` except focus rings and halos, inset hairline rings (outlined buttons) and a control's
  1 px contact shadow (buttons, the chosen segment).
- Scrollbars have one style, in `ui/ui.css`: thin, no track, `--color-border-emphasized`, shown while the pointer is
  over the scroller or it moves. Never style a scrollbar in a screen or another stylesheet.

### Focus

- Buttons, links and tabs: 1 px solid accent outline at a 1 px offset (`--focus-outline-width`, `--focus-outline-offset`;
  Linear, 18 Dec 2026), `:focus-visible` only.
- Fields: a 1 px accent border plus a 3 px accent halo at 22% (`ui/forms/fields.css`).
- Elements focused by script for announcement (`tabIndex={-1}`) draw no ring.

### Spacing and width

- `--spacing-*` tokens only, owned by wrappers: 4 inside an item, 8 title to meta, 12 heading row to content, 24 page
  inset, 32 between flat regions, 16 between cards. Screens pass no spacing props (layout lint).
- `Page` selects a 640, 960 or 1200 px frame from `ui/layout/page.css` (DESIGN §4.9). Centre it in the available
  panel with equal margins and 24 px insets. Setup and the public portal retain 16 px phone insets. Breakpoints 640 and
  1024 px, written `40rem` / `64rem`, in `src/ui` CSS only.

### Check

Every change is looked at in light and dark, at 1440 and 360. Measure contrast on the real rendered colours when ink
or surfaces change. Then `pnpm exec eslint src` and `pnpm exec vite build` (the production CSS build catches an unclosed rule).

## 4.2 Headings

> **Changed by the guide (22 Dec 2026).** Model pages use the sizes in [DESIGN.md](../../../DESIGN.md#measures); the steps below are for all other pages.

Astryx `Heading` takes its size from `level`. Its `type` prop only offers display sizes, so the inventory's "set `type` per role" is not possible; the role fixes the level instead.

| Role | Component |
| --- | --- |
| Page title; on a record page this is the record's title | `Heading level={1}`, from `PageHeader` only: 28 / 36 semibold (24 / 32 below 640 px, `--oc-page-title-size` in `ui/ui.css`) on every page type; a desktop Settings pane title is 20 / 28 semibold, a full-screen phone sheet uses the page title |
| Region title | 18 / 26 semibold in primary ink as an `h2` (`h3` for `level={3}`), from `Region` only (`ui/layout/page.css`). A region whose title only repeats the selected tab passes `isTitleHidden`: the heading stays for screen readers and is not drawn; keep it drawn when it is the only thing separating the region from the content above it |
| Sub-region title | A `Region level={3}`, a region inside another region, is one step under its parent: `Text type="supporting"` (13 / 17), medium weight, secondary colour, as an `h3` (product owner, 15 Dec 2026); outside `Region`, `Heading level={3}` |
| Anything smaller | `Text type="label"`; never a fourth heading size |
| Title of a peek, drawer or dialog | `DrawerHeader` / `DialogHeader` title |
| Section title inside a peek (`PeekBlock`) | `Text as="h3" type="label" weight="semibold"` with `aria-level={2}`: 14 / 20 semibold, after the block's hairline |
| Section title inside a drawer form | `Heading level={3}` with `accessibilityLevel={2}`; under a stepped drawer's step heading (an `h3`) `accessibilityLevel={4}` |

**Type scale.** Five steps, each an Astryx text token; no other size appears on a page.

| Step | Token | Neutral | Used for |
| --- | --- | --- | --- |
| 1 | `--text-heading-1-size` | 24 px | `Heading level={1}` outside `PageHeader` (sign-in and unsubscribe pages). The page title is 28 / 36 through `--oc-page-title-size`, from `PageHeader` only |
| 2 | `--text-heading-2-size` | 20 px | `Heading level={2}` outside `Region` (a peek or drawer section title) |
| 3 | `--text-heading-3-size` | 17 px | `Heading level={3}` outside `Region`; a count that leads a cell (`Text type="large"`) |
| 4 | `--text-body-size` | 14 px | Body, labels, links, buttons and machine identifiers (`body`, `label`, `code`) |
| 5 | `--text-supporting-size` | 12 px on a 16 px line | Supporting lines: counts, "as of" times, column headings, navigation group labels |

- Three named sizes sit outside the five steps, each set once and read from its token: the page title (28 / 36, 24 / 32 below 640 px; `--oc-page-title-size`), the region title (18 / 26; `--oc-text-section-size`) and a list row's title with its group's heading (15 / 22; `--oc-text-row-size`). Column headers use the supporting step (12 px) at normal weight, with no rule under them (Linear, 18 Dec 2026).
- No display size, and nothing below 12 px: `--font-size-xs` (10 px) and the `heading-6` size are not used.
- Module CSS never sets `font-size`, `line-height` or `letter-spacing`; a size comes only from `Text type` and `Heading level`. A machine identifier in a list or summary is monospace text at its step's size (`--font-family-code` on a `Text`), not a `Code` chip; the chip stays for values copied from a receipt or from a connection page's Access facts.
- The number of steps and the smallest size are a product owner decision; five steps and 12 px are the proposal in use.

- Body text is plain `<Text>` with no `type`, `size` or `color` prop (`type="body"` and `size` on `Text` are forbidden).
- A sentence that supports something is `<Text color="secondary">` at body size: page, region and settings descriptions, test statements and explanations. Descriptions are never `type="supporting"`.
- `type="supporting"` (12 px) is only for metadata: timestamps, counts, "as of", captions, the supporting line of `ItemLines` and column headings.
- One lead per region: the title from `Region`, or `Text weight="medium"` as an item's lead (a row title is medium too; semibold is for headings; `ItemLines` already draws its lead medium, and a screen still passing `semibold` moves when it is next touched). No bold run-ins before a value; a label is a `MetadataList` label.
- Never set `type`, `weight`, `size`, letter spacing or line height on a heading, the page title included (`PageHeader` alone draws it, 28 / 36 semibold); every heading level is semibold (600) from the theme, which tracks 24 px titles at -0.015 em and 20 px titles at -0.01 em (`appearance.tsx`, `headingComponents`). Lint refuses `weight`, `size` and `type` on a `Heading` and `Text as="h1"`/`"h2"`/`"h3"` outside `src/ui`.

**Foundations** (`appearance.tsx`, `foundationTokens`; every accent):

| Concern | Token | Light | Dark |
| --- | --- | --- | --- |
| Primary ink | `--color-text-primary`, `--color-icon-primary` | gray 12 `#1f1d1a` | gray 12 `#f0eeea` |
| Secondary ink | `--color-text-secondary`, `--color-icon-secondary` | gray 11 `#625e57` (6.45:1) | gray 11 `#b1ada6` (8.09:1) |
| Canvas | `--color-background-body` (and the rail) | gray 2 `#f9f8f6` | gray 1 `#100f0e` |
| Page, card, dialog, drawer | `--color-background-surface`, `-card` | gray 1 white | gray 2 `#151515` |
| Popover, menu | `--color-background-popover` | gray 1 + 7% hairline ring | gray 3 `#1e1e1e` |
| Tinted bar, component fill | `--color-background-muted` | gray 3 `#f3f1ee` | gray 3 |
| Hover, pressed and selected | `--color-overlay-hover`, `-pressed` | gray alpha 4, 5 (7.5%, 10% black) | gray alpha 4, 5 (7%, 10% white) |
| Hairline | `--color-border`, drawn `--border-width` (0.5 px) wide | gray alpha 6 (15%) | gray alpha 6 (16%) |
| Outlined button, chip ring, filter chip | `--oc-gray-a7` | 14% black | 18% white |
| Control edge | `--color-border-emphasized` | gray 8 `#87827a` (3.38:1 on the muted fill) | gray 8 `#7d7973` (3.81:1) |
| Container radius | `--radius-container` | 12 px | 12 px |
| Focus | `--focus-outline-width`, `--focus-outline-offset` | 1 px ring, 1 px off | 1 px ring, 1 px off |
| Normal text weight | `--font-weight-normal` | 450 | 450 |
| Elevation (floating layers only) | `--shadow-low/med/high` | 7% hairline ring + contact + ambient, 5–12% black | 30–60% black + 10–12% white inner ring |

**Colour scales** (`appearance.tsx`, `grayScale`, `grayAlpha`, `statusScales`; written as `--oc-<scale>-<step>` local tokens for `src/ui` CSS). Five scales of twelve steps, light and dark, one job per step as Radix Colors defines it; Vercel Geist (100–1000) and shadcn/ui (`muted`, `border`, `input`, `ring`) map their semantic tokens onto a scale the same way. Gray is the app's neutral; green (success), amber (warning), red (error) and blue (info) are Radix's grass, amber, red and blue, one design language with the severity ramp.

| Step | Job | Gray (neutral) | Status hues |
| --- | --- | --- | --- |
| 1 | App background | Light page, card, dialog; dark canvas | |
| 2 | Subtle background | Light canvas; dark page | Callout tint (`Notice`, `PageFailure`) |
| 3 | Component fill | Tinted bar, muted fill; dark popover | Loud chip fill, `--color-<status>-muted` |
| 4, 5 | Hover, pressed or selected fill | Overlays (alpha 4, 5), pressed toggle, low risk, progress track (5) | Medium and high risk cells, muted bar parts |
| 6 | Subtle border | Hairline (alpha 6) | Callout border, loud chip ring |
| 7 | Border of an interactive component | Outlined button and toggle, quiet chip ring, filter chip | |
| 8 | Strong border | Control edge, pressed toggle edge (3:1 on steps 1–3) | `--color-border-<status>` |
| 9, 10 | Solid fill, its hover | A neutral part of a bar | `--color-<status>`, bar parts (white text 4.6:1; amber takes dark text) |
| 11 | Low-contrast text and icons | Secondary ink | Status text and icons, loud chip text (4.6:1 or more on step 3) |
| 12 | High-contrast text | Primary ink | |

- Text steps 11 and 12 keep WCAG 4.5:1 on steps 1–3 of their scale in both modes (measured on the rendered app: gray 11 5.7–6.5:1 light, 5.7–7.1:1 dark; status 11 5.4–6.2:1 light, 7.1–12.2:1 dark; every 12 at 10.5:1 or more). Steps 8, 9 and 11 are deepened from Radix, which measures APCA, to hold WCAG. Light status 11 is deep enough to keep 4.5:1 as text on a hovered or current row too (`--color-overlay-hover` and `--color-overlay-pressed` over the surface or the canvas: 4.6:1 at the darkest).
- A component takes a step, never a `color-mix`, an opacity of an ink or a hue's fill at a percentage. A hover or pressed fill over a surface it does not know uses the gray alpha twin of its step.
- The accent colours the primary button, focus, progress and every "on" state (rule 17: current, chosen, applied, pressed, selected), and nothing that stands for a status. Linear greys the current tab and page; we keep the accent there so it is seen (product owner, 18 Dec 2026). The default is **Indigo**, first in the picker (product owner, 18 Dec 2026, closest to Linear's own accent): solid `#5148d8` light (22 Dec 2026, a livelier step of the same hue) and `#6562d8` dark under white text (6.43:1 and 4.9:1), tint `#ecebfe` / `#262a65`, accent text and icons `#4c43cb` / `#b3abff`. **Green**, the logo's own green and the default from 17 Dec 2026, stays a choice: solid `#1d6b45` light and `#2a7f57` dark under white text (6.5:1 and 4.9:1), tint `#e2eee5` / `#193626`, accent text and icons `#1d6b45` / `#6cc896`. A saved choice moves to the `v4` storage key; Green saved under `v3` becomes Indigo, since that key cannot tell a pick from the default it saved, and any other colour saved there stays. The accent never stands for a status: green, amber, red and blue stay the status hues. Monochrome (gray 12) and six more accents stay in Appearance; Violet remains only for public pages whose organisation chose it.
- **The current marker** (the current tab, the current page in the sidebar and its flyout) is one pair of tokens per accent, `--oc-current-bg` and `--oc-current-ink`: Indigo's tint with its step 12 ink `#3a339f` / `#c9c4ff` (8.3:1 and 8.0:1), Green's tint with a deep green ink `#0f4a2e` / `#b4e8cc` (8.6:1 and 9.6:1), gray 5 with primary ink for Monochrome, the accent's tint with primary ink for the rest. A greyed (neutral) current marker was tried on 18 Dec 2026 and turned back the same day by the product owner, who wants the accent seen wherever it can be. The product mark stands on the page itself: its ring is primary ink and its dot the accent's icon colour (`--color-icon-accent`), so the dot follows the accent the member chose.
- Gray is warm (product owner, 22 Dec 2026; it was neutral, chroma 0, from 18 Dec): light 2 `#f9f8f6`, 11 `#625e57`, 12 `#1f1d1a`; dark 1 `#100f0e`, 12 `#f0eeea`. Its alpha twins are a warm ink, so a fill on white and the same step as a solid agree.
- Hairlines are 0.5 px (`--border-width`, Linear's `0.5px` line): one device pixel on a 2x screen, and browsers draw a border at least one device pixel wide on a 1x screen. Shared CSS writes every hairline border as `var(--border-width) solid var(--color-border)`, never `1px`. A ring drawn as a `box-shadow` and a rule drawn as a box stay 1 px, since browsers do not round those up and a 0.5 px one would fade on a 1x screen.

- Three inks only (primary, secondary, placeholder); no hex colour, radius, shadow or font metric in module CSS, and no colour literal on a `color` prop (lint).
- Dark surfaces climb with elevation: canvas < page < popover.
- **Elevation and contact shadows** (Vercel Geist "no ornamental shadows", shadcn, Linear, Radix). A surface over the page takes one of three heights: `--shadow-low` for a popover, menu, combobox list, tooltip or hint, and the selection toolbar while it is held over scrolling rows; `--shadow-med` for a toast; `--shadow-high` for a dialog, drawer, peek, sheet, the command menu and the Settings dialog. Each token carries the surface's edge too (a 7% hairline ring in light mode, a white inner ring in dark), so no floating surface adds a border. Everything that sits in the page (the rail and its current tile, cards, stat tiles, the Properties panel, notices, settings rows, tab scroll arrows, empty states) casts none: its edge is a 1 px hairline or a step between surfaces, never a shadow plus a border plus a fill change. Not elevation, and kept: focus rings and the field halo, inset hairline rings (outlined buttons), and the 1 px contact shadow that is part of a control's shape (buttons, the chosen segment of a segmented control, a switch thumb lifted on touch). `appearance.tsx` (`foundationTokens`, `overlayComponents`) and `ui/shell.css` set this; module CSS names no other shadow.
- Headings are semibold at every level; 700 is not used (`weight="bold"` is refused by lint).
- Focus: buttons, links and tabs take a 1 px accent outline 1 px off the control (Linear, 18 Dec 2026); a field (text input, selector, text area) shows a 1 px accent border plus a 3 px accent halo at 22% instead. The command palette's search box always holds focus, so it draws no ring.
- Choices in a form: each `RadioList` option is a bordered row the reader can press anywhere, the chosen one in the accent's current pair; two options stand side by side where they fit. A chosen person shows their initials and name in the field, as in a list row. A select's list opens under its field, or over it where there is no room, never on top of it; it is at most 28rem wide and an option's description wraps, never cut.
- A record page shows no module title above the record title; the breadcrumb names the module. This removes the "Policies / Policies / Access control policy" stack.
- `EmptyState headingLevel` is one below its host region.

## 4.8 Breakpoints and sizes

- **Two breakpoints**, the two Astryx itself uses: **640 px** (`40rem`) and **1024 px** (`64rem`, `AppShell mobileNav.breakpoint="lg"`). The side rail collapses into the mobile drawer at 1024 px.
- Responsive contract (owned by `Page`, `PageHeader`, `RegisterTable`, `SplitView`, `Facts`, `TileGrid`, `SettingsGroup`, and `ui/breakpoints.ts`):

  | Region | Above 1024 | 640–1024 | Below 640 | Mechanism |
  | --- | --- | --- | --- | --- |
  | Navigation | Sidebar: 256 px, or a 48 px icon column when collapsed | The same sidebar in a sheet from the start edge, opened by the sidebar trigger in the page's header row | The same sheet (288 px), with 44 px rows; no bottom bar | `AppShell mobileNav.breakpoint` (1024 px) |
  | Page header actions | On the title row: the secondary, the `MoreMenu`, the primary last | On the title row, same order | The title and the `MoreMenu` share the first line; the primary fills the line under it; secondaries are items of the menu (one secondary alone stays beside the primary rather than leave a one-item menu) | `useIsNarrow` (`useMediaQuery`) in `PageHeader` |
  | Region heading row | Title with its count beside it, the action at the end | Same | The action (a button, several, a `SegmentedControl`) stays at the end of the title's row when it fits and takes its own line under the title, start-aligned, when it does not; the count goes under the title and no label is cut | `Region` wrapping flex in `ui.css` |
  | Register table | Columns where they fit its box, else stacked rows | Columns where they fit its box, else stacked rows | Stacked rows | `RegisterTable` (`narrowColumns`) measures its own box (§4.3) |
  | Content column (R1) | Centre each frame in the available panel | Shrinks to fit | Shrinks to fit | `Page` selects the frame by kind (§4.9) |
  | `Facts` | In a record or connection page's Properties panel, label beside value, one fact per row; elsewhere label and value pairs | Same; the panel stacks above the content while the page column is under 50rem, two facts on a row while that column is at least 44rem | Two by two, label over value; a fact that does not fit its column takes the row (Properties panel: label beside value) | `Facts` measures its own box and whether a value wraps; the panel follows a container query on the page column |
  | `TileGrid` | Reflow by themselves | Reflow | Reflow | `Grid columns={{ minWidth, max }}` |
  | Split reading pane | Side by side, resizable (`table-inbox`, 58% reading pane clamped so the list keeps its floor), while the split's own width holds both 320 px pane floors; stacked when it does not | Stacked with `Divider`, or the detail in place of the list | Stacked with `Divider`, or the detail in place of the list | `useIsCompact` (`useMediaQuery`) and the split's measured width in `SplitView` |
  | Peek | 400 / wide | Full width | Full width | `useIsCompact` in `PeekPanel` |
  | Drawer form, info drawer | 400 / wide | 400 / wide | Full width | `experimental.isFullWidthOnMobile` |

- Media queries live only in `ui/*.css`, written as `40rem` and `64rem`. `ui/breakpoints.ts` exports `useIsNarrow` and `useIsCompact` for wrappers. Module CSS does not exist.
- **Sizes come from tokens or component defaults, never numbers.** Spacing: `--spacing-*` on the theme scale (`0`, `0-5`, `1`, `1-5`, `2`, `3` … `12`). Radius: Astryx's "Extra rounded" scale (`{ base: 4, multiplier: 1.5 }`) set once in `appearance.tsx`, read through components and `--radius-*` tokens only (see "Motion"). Type: only through `Text type` and `Heading level`. Skeleton heights: spacing tokens.
- **Control sizes: one density (16 Dec 2026).** Every control a person presses or types in takes Astryx's default size, `md`: 32 px (`--size-element-md`) at a fine pointer. That holds for page-header actions and the header `⋯` (`PageHeaderMenu`), region heading actions, the filter row (search, facet chips, `Filters`, `SortMenu`, a `SegmentedControl`), `ToggleButton`s, pager steps and overlay footers; an icon-only button is a 32 px square. A single-line form field keeps the 40 px claude.ai field the product owner chose (12 Dec 2026). So a header's actions are as tall as the filter row under them (shadcn `h-8`, Linear, Primer's medium, Vercel Geist's small). The size comes from Astryx's size token and component defaults: no wrapper points `--size-element-md` at another size, no screen passes a control `size`, and outside the touch rules below (`ui/ui.css`, `ui/forms/fields.css`) no stylesheet sets a control's height or block padding. `sm` (28 px) is kept only for tab pills (one tab style), controls inside the rows of a log (`RegisterTable kind="log"`, `Rows kind="log"`), pickers and menus, the inline copy button of an identifier or fingerprint, the buttons inside the bulk-selection bar's 44 px band and the Markdown editor's own bar inside its field. A textarea keeps its rows.
- **Touch keeps touch targets.** Below 640 px and on a coarse pointer (Neutral's touch adaptation, which also sets body text to 16 px), every button, link outside running text, filter chip and toolbar search is 44 px (`--spacing-11`, §4.4), a single-line form field is 40 px, and a segmented control is one 44 px track with 36 px segments, so touch targets stay between 36 and 44 px and a filter row still lines up on one height (the search and chips are 44 px including their 1 px edge).
- Page inset is owned by `Page` (`LayoutHeader padding={6}`, `LayoutContent padding={6}`); `AppShell` keeps `contentPadding` at `0`. No selector reaches into Astryx internals (atomic classes, `[data-testid]`, `> div:first-child`). Astryx's stable theme targets (`.astryx-<part>` and the `data-*` attributes Astryx sets for theming) may be styled only in the shared stylesheets of `src/ui` (`ui/states/states.css`, `ui/forms/fields.css`, `ui/layout/page.css`, `ui/layout/record-page.css`, `ui/ui.css`, and the documented shell exceptions in `ui/shell.css`), never in a screen.
- The split is `SplitView` (`Layout` with `LayoutContent` for the list and an `end` `LayoutPanel` sized with `useResizable({ defaultSize: "58%" })` and `ResizeHandle isReversed hasDivider`, matching Astryx's `table-inbox` template), side by side from 1024 px while its own width holds both 320 px pane floors, and stacked otherwise. A pane narrower than 640 px shows registers as stacked rows, and the list pane's box is a size container (`oc-pane`): a `ListRow` in a list pane whose content is under 20rem wide puts its status under its title, as it does below 640 px of window, so a title beside an open reading pane keeps its whole line (a 1024 px window leaves the list about 270 px of content; a wider list keeps the status beside the title). With `compactLayout="replace"` the stacked detail replaces the whole list pane (pattern 14).
- **One scroller per view (16 Dec 2026).** A view has one thing that scrolls down the page. At a desktop width that is the page's own content (`Page`'s `LayoutContent`), under a header that stays put; where pages take their natural height (a phone) it is the shell's panel. The two never scroll together: the shell gives the page the panel's height under its slim top row (`.oc-inset-body` in `ui/shell.css`), so the panel has nothing left to scroll. A screen adds no scroll container of its own (`overflow: auto` on a page region is a nested scrollbar); the exceptions are the two panes of a split, an overlay's body and a table that owns its horizontal overflow.
- **A split keeps the detail in view.** Side by side, a `SplitView` that is the page scrolls its list and its reading pane separately, and the page does not scroll. An `embedded` split (the requirement tree) scrolls its list with the page, and its reading pane is sticky beside it, no taller than what the page shows, scrolling on its own when its content is longer. In both, pass `detailKey`: the reading pane returns to its top when the record changes, so a row picked far down a list is read where it was picked.
- **Scrollbars.** One style, set once in `ui/ui.css`: thin, no track, in the control-edge colour (`--color-border-emphasized`, 3:1 on the surface in both themes). Where a pointer can hover, a bar shows only while the pointer is over its scroller or the scroller is moving (`data-oc-scrolling`, set by `ui/scrollbars.ts`). No screen and no other stylesheet styles a scrollbar; the sidebar and the tab strips, which hide theirs, are the listed exceptions.

### Enlarged text on a phone

A 360 px phone with text at 200% is 11.25rem wide, because `rem` in a media query follows the reader's text size. `src/ui/large-text.css` holds every rule for it, inside `@media (width < 17rem)`; a 320 px phone at the usual size is 20rem wide, so nothing there changes for anybody else.

- The text grows, the space around it stays: page edges keep 24 px and an icon button its 44 px.
- What stood side by side goes under each other: a row's state and date under its name, a label over its value, a page's actions under its title.
- No word is split, cut or covered. A button or a tab takes two lines before its label is shortened. A long identifier may break.

Check it with the browser's own text size (`Page.setFontSizes` in Chromium), not with zoom.

## Motion

Open Compliance uses one motion language and one corner-radius scale, driven directly from Astryx's documented theme options and CSS tokens. No screen invents durations, easing curves, keyframes, or corner radii.

### Theme motion and corner radius

`apps/web/src/appearance.tsx` applies the same `radius`, `motion`, and `components` configuration in `defineTheme` for every accent (`open-compliance-indigo`, the default, `open-compliance-green`, `open-compliance-monochrome` and seven more colour accents: `blue`, `violet`, `teal`, `cyan`, `pink`, `orange`, `amber`; the picker leaves out `violet` and `teal`, which stay for public pages), extending `neutralTheme`:

- **Corner radius ("Extra rounded"):** Every accent sets Astryx's documented "Extra rounded" scale `radius: { base: 4, multiplier: 1.5 }` (`appRadius`), which resolves the seed radius tokens to:

  | Token | Value |
  | --- | --- |
  | `--radius-none` | `0px` |
  | `--radius-inner` | `6px` |
  | `--radius-element` | `8px` (the scale gives 12px; `appearance.tsx` sets it to `--oc-radius-control`, 8px for fields, rail and menu rows; buttons, toggles and segmented controls take `--radius-full`, see "Pills") |
  | `--radius-container` | `12px` (the scale gives 18px; `foundationTokens` sets 0.75rem) |
  | `--radius-page` | `42px` |
  | `--radius-full` | `9999px` |

- **Pills (product owner, 18 Dec 2026, Linear's shape).** Every pressable control has fully round ends (`--radius-full`): buttons and icon-only buttons (round, also the clear `×` inside a field), `ToggleButton`s, a `SegmentedControl`'s track and segments, the page's tabs, and on the filter row the search, the facet chips, `Filters`, the date chip and the applied tokens. One rule in `ui/ui.css` points `--radius-element` at `--radius-full` on `.astryx-button`, `.astryx-toggle-button` and `.astryx-segmented-control`, so Astryx's hover layer and focus ring follow the round ends. Form fields, selects in a form, rail rows, menu rows, list rows, tooltips, cards and dialogs keep their corners from the scale above, and so does a button that is a cell or a row: a risk matrix cell, a row title button (`TableRowButton`) and the date range inside the `Filters` popover, which sits among the popover's selects. Chips were pills already.

  No corner radius is set by hand in screens or module CSS. Shared UI stylesheets (`apps/web/src/ui/shell.css`, `apps/web/src/ui/ui.css`) read Astryx radius tokens (`var(--radius-inner)`, `var(--radius-element)`, `var(--radius-full)`, `var(--radius-none)`) and the app's control radius (`var(--oc-radius-control)`) only, so every button, input, menu, badge, card, drawer, peek, and dialog follows the theme scale.

- **Theme motion settings:** Every accent sets Astryx's documented motion knobs `motion: { tempo: 1, character: "crisp" }` (`appMotion`).
  - Keeping `tempo: 1` on `neutralTheme` preserves Neutral's documented duration scale (`{ fast: 125, medium: 300, slow: 700, ratio: 0.75 }`): `--duration-fast-min` (`95ms`), `--duration-fast` (`125ms`), `--duration-fast-max` (`165ms`), `--duration-medium-min` (`225ms`), `--duration-medium` (`300ms`), `--duration-medium-max` (`400ms`), `--duration-slow-min` (`525ms`), `--duration-slow` (`700ms`), `--duration-slow-max` (`935ms`), and `--duration-exit` (`var(--duration-fast)`, `125ms`).
  - `character: "crisp"` sets `--ease-entrance` and `--ease-move` to `cubic-bezier(0, 0, 0.2, 1)` (no overshoot), alongside Astryx's `--ease-standard` (`cubic-bezier(0.24, 1, 0.4, 1)`) and `--ease-exit` (`cubic-bezier(0.3, 0, 0.6, 0.6)`).
  - Every transition and keyframe in `apps/web/src/ui/motion.css` consumes these Astryx CSS tokens. `motion: { tempo: 1, character: "crisp" }` is the decided setting across every accent; no screen or stylesheet invents its own duration or easing curve.

### Theme change

A change of mode (Light, Dark, System) or accent, from the Appearance menu, the public Trust Center's theme menu or the command menu, reveals the new theme in a circle that grows from the point the reader last pressed (the middle of the window after a keyboard choice) until it covers the window. `apps/web/src/ui/motion/themeTransition.ts` runs it through the View Transitions API: it marks `<html>` with `data-oc-theme-transition` for the transition's length, so no other view transition picks the rules up, and `appearance.tsx` writes the theme and renders it synchronously (`flushSync`) inside the transition's update. `apps/web/src/ui/motion.css` plays `@keyframes oc-theme-reveal` (a `clip-path` circle) over `--duration-medium-max` (`400ms`) / `--ease-standard`. The change is instant where the browser has no `document.startViewTransition`, under `prefers-reduced-motion: reduce`, and while the document is hidden. Page changes stay instant (below).

### Overlays

Each kind of overlay has one way in and one way out, the same on every screen:

| Overlay | Shared wrapper | Enter | Exit |
| --- | --- | --- | --- |
| **Form drawer** | `FormDrawer` (`src/ui/overlay/FormDrawer.tsx`) | Astryx `Drawer` (`purpose="form"`, `side="end"`, `@starting-style`) | Slide-out `transform` + `::backdrop` `opacity` over `--duration-medium` (`300ms`) / `--ease-standard`; `useDrawerClosingState` sets `data-oc-drawer-closing="true"`, `inert = true`, and `pointer-events: none` while exiting; nested Discard `ConfirmDialog` stays mounted and toggles `isOpen` |
| **Peek and info panel** | `PeekPanel`, `InfoDrawer` (`src/ui/overlay/PeekPanel.tsx`, `InfoDrawer.tsx`) | Astryx `Drawer` (`purpose="info"`, `hasScrim={false}`, `side="end"`, `@starting-style`) | Same slide-out `transform` over `--duration-medium` (`300ms`) / `--ease-standard`; `useDrawerClosingState` sets `data-oc-drawer-closing="true"`, `inert = true`, and `pointer-events: none` while exiting |
| **Dialog and alert dialog** | `FormDialog`, `ConfirmDialog`, `ReasonDialog`, `InfoDialog` (`src/ui/overlay/Dialogs.tsx`) | Astryx `Dialog` / `AlertDialog` native enter animation (`--duration-medium-max` / `--ease-standard`) | `useDialogExitTransition` (`src/ui/overlay/useDialogExitTransition.ts`) holds `renderedOpen = true`, immediately exits modal mode (`dialog.close()`) and promotes the `<dialog>` to an inert non-modal top-layer popover (`popover="manual"` + `showPopover()`) with `data-oc-dialog-closing="true"` so `motion.css` plays `@keyframes oc-dialog-exit` (panel and `::backdrop` opacity `1 -> 0`) over `--duration-exit` (`125ms`) / `--ease-exit` without keeping the page or parent drawer behind inert on frame 0, then hides/closes synchronously before removing `data-oc-dialog-closing` on `animationend` / `toggle` (with a computed-duration backstop; closes synchronously under reduced motion) and notifies `OverlayPresence` after `renderedOpen = false` commits |
| **Menu** | `DropdownMenu`, `MoreMenu`, `AccountMenu` | Astryx `layerAnimations` (`--duration-fast-max` / `--ease-standard`) | Astryx immediate close |
| **Toast** | `useActionToast` (`src/ui/feedback.ts`) | Astryx `Toast` / `ToastViewport` (`@starting-style`) | Astryx collapse (`grid-template-rows`, `opacity`, `transform` over `--duration-fast` / `--ease-standard`, finishing on `transitionend`); `useActionToast` runs synchronously and schedules `raiseToastViewport` (`src/ui/overlay/OverlayPresence.tsx`, also called by `InfoDrawer` and `PeekPanel`) so Astryx's top-layer `ToastViewport` (`[role="region"][aria-label="Notifications"]`) stays above non-modal drawers when no active modal `<dialog>` is open |

- **Never unmount before exit finishes.** Overlays are never conditionally unmounted when closing. Callers either keep the overlay mounted and toggle `isOpen`, or wrap conditional mounts in `OverlayPresence` (`apps/web/src/ui/overlay/OverlayPresence.tsx`), which splits open state from its stable dialog registry, keeps the subtree mounted with its last truthy value and `isOpen = false` until `watchDialogClose` observes the registered `<dialog>` finish exiting (`close`, `toggle`, or `MutationObserver` on `open` / detachment), then unmounts cleanly and starts a fresh session on reopen.
- **DOM isolation, retained content, and focus return.** Shared overlays (`FormDrawer`, `InfoDrawer`, `PeekPanel`, `ConfirmDialog`, `InfoDialog`) portal into `getOverlayPortalContainer()` (`document.body.querySelector("[data-astryx-theme]")`, falling back to `document.body`) so exiting or closed overlays stay inside `document.body` and never pollute `<Region>` subtrees while inheriting `[data-astryx-theme]` tokens from `<html>` (`FormDialog` stays inline so region-scoped form banners stay inside their hosting `<Region>`, rendering children only while `renderedOpen` is true). All shared wrappers retain their last open title, subtitle, body, and footer during exit via `useRetainedWhileOpen`; `OverlayPresenceReset` isolates nested overlays (such as `FormDrawer`'s discard `ConfirmDialog`) from an enclosing presence; `useRestoreOverlayFocus` (`apps/web/src/ui/overlay/useRestoreOverlayFocus.ts`) waits on `watchDialogClose` before returning focus to the opener (including back into a still-open parent modal), and `focusAfterClosingModals` (`OverlayPresence.tsx`) lets screens schedule explicit post-close focus targets after exiting modal drawers finish.

### Page changes

Page changes are instant, with no page animation or view transition. `apps/web/src/routes/router.tsx` configures TanStack Router with `defaultPendingMs: 0`, `defaultPendingMinMs: 0`, and no `viewTransition`; `WorkspaceRouteOutlet.tsx` swaps `<Outlet />` directly with no transition wrapper, and `Page.tsx` aligns tab strips with `behavior: "instant"`.

### Skeletons and loading states

Skeletons and loading placeholders pulse slowly, all together, and only once a load has taken longer than `--duration-medium`, so a quick load never flickers.

- Text lines are `Line` (a `--spacing-3` bar centred in a `--spacing-5` line box); a peek loads as label and value pairs.
- `PageSkeleton`'s containers and the rail skeletons carry `oc-skeleton-pulse`; `apps/web/src/ui/motion.css` plays `@keyframes oc-skeleton-pulse` (opacity `1 → 0.45 → 1`) over `calc(var(--duration-slow) * 2.5)`, `ease-in-out`, after a `--duration-medium` delay. The whole placeholder dims as one; rows never shimmer or stagger. Reduced motion stops it.

- `apps/web/src/appearance.tsx` sets Astryx's `components.skeleton.base.animation = "none"` in `defineTheme` for every accent. Because every entry point (`App.tsx` and `src/ui/gallery/Gallery.tsx`) renders inside `<Theme>` (which syncs `data-astryx-theme` to `<html>`), `@layer astryx-theme` overrides Astryx's `@layer astryx-base` pulse animation (a fast stepped flicker) across all `PageSkeleton` (`apps/web/src/ui/states/PageSkeleton.tsx`) and standalone `<Skeleton>` (`apps/web/src/ui/pickers/RecordPicker.tsx`) placeholders — including inside top-layer overlays — with no `.astryx-*` CSS selectors.
- **The first paint is the workspace's frame, never a blank window.** While the session is still being read on a full load, a browser that was signed in last time shows the sidebar with placeholder links, the slim header row and the page's companion skeleton under its title (`WorkspaceShellPending` in `WorkspaceShell.tsx`, chosen by `EntryPending` in `App.tsx`), exactly where the signed-in shell draws them, so Home and Evidence no longer wait behind an empty canvas. The flag that says so (`workspace-session/sessionHint.ts`) holds only `operator` or `member`, is never a credential, and is cleared when the session ends; a visitor without it keeps the quiet canvas and then meets the sign-in, never a workspace frame. A Settings section opens in a dialog, so its frame stays empty until the session answers.
- A header action the screen adds itself once it has loaded (`New policy`, `Add risk`, `Record incident`, `New task`) has a placeholder level with the title from 640 px (`headerActions` per view in `skeletonKind`, `WorkspaceFeedback.tsx`); an action the shell already draws needs none.
- A peek or drawer whose record is missing shows `PeekNotFound` (`ui/states`): the one compact not-found line, with the shared second sentence unless the peek has a more exact one.
- A page's own list loads as register rows at the real row height (`PageSkeleton kind="register"` inside the screen's `Page`), not as a `RegionSkeleton`, which is for a region or a card.
- A skeleton has its page's shape and nothing the page around it already draws (§4.5): the record skeleton has the trail, a title bar with the actions level with it, the tab row, the sections and the Properties panel beside them in the 1200 frame (stacked above them where the page is narrower than 50rem, as the loaded record does); the register skeleton has its filter row (tabs, search, chips, sort on one line) and 63 px rows (104 px below 640 px) to the foot of the window; the overview skeleton draws its tiles in `TileGrid`; the dashboard skeleton is Home's `HomeBoard`: the opening sentence, the lead and rows, then the program's columns; the split skeleton (Evidence) puts list and detail side by side from 1024 px, like `SplitView`.
- `StatusDot` never pulses, and `oc-skeleton-pulse` is the only loading `@keyframes` under `apps/web/src/`. `Spinner` is restricted to busy buttons and unknown-size regions (§4.5) and stops under `prefers-reduced-motion: reduce`.

### Saved or added rows

A register row that was just saved or added gets one brief highlight after the form drawer closes:

- `useRecentlySavedRow` (`apps/web/src/ui/motion/useRecentlySavedRow.ts`) tracks the saved row ID (`markSaved` / `clearSaved`), clears automatically on filter/page/scope changes, dynamic reduced-motion changes, or a bounded fallback timeout, and passes `recentlySavedRowId` and `onRecentlySavedEnd` to `RegisterTable` (`apps/web/src/ui/layout/RegisterTable.tsx`), whose `ocRecentlySaved` plugin sets `data-oc-recently-saved="true"` on the matching `<tbody> <tr>` and clears it on `animationend`, `animationcancel`, or mid-animation row removal.
- `apps/web/src/ui/motion.css` plays `@keyframes oc-row-saved-highlight` once (`1`), fading from `var(--oc-row-saved-bg)` (set in `apps/web/src/appearance.tsx`: `var(--color-accent-muted)` in light mode and dark palette step `20` in dark mode for `>= 4.5:1` AA contrast on primary and secondary text across all eight accents) over Astryx's `var(--duration-slow)` (`700ms`) and `var(--ease-standard)`. Omitting the `to` stop lets the row settle into its normal fill.
- Under `prefers-reduced-motion: reduce`, `useRecentlySavedRow` skips marking (or clears) the row and `motion.css` disables the animation.

### Reduced motion

`prefers-reduced-motion: reduce` turns all motion off:

- `apps/web/src/ui/motion.css` (imported in `apps/web/src/main.tsx` and `apps/web/src/ui/gallery/main.tsx`) sets `animation-name: none !important`, `animation-duration: 0ms !important`, `animation-delay: 0ms !important`, `animation-iteration-count: 1 !important`, `transition-duration: 0ms !important`, `transition-delay: 0ms !important`, and `scroll-behavior: auto !important` across `*, *::before, *::after, ::backdrop`, stopping every transition, dialog or row animation, `Spinner` rotation, and coarse-pointer fade.
- Because Astryx's `Drawer` (`dialog[data-side]`) and `ToastViewport` (`[data-toast-id]`) rely on `transitionend` to complete closing and unmounting, `motion.css` keeps Astryx's own sub-frame `transition-duration: 0.01ms !important` on those two hosts only so dismissal still finishes cleanly with no visible motion.
- Programmatic motion also honours `prefers-reduced-motion: reduce`: `useDialogExitTransition` closes synchronously, `useRecentlySavedRow` skips marking rows, and `apps/web/src/prowler-scans/ProwlerScanRecordPage.tsx` switches `scrollIntoView` to `"instant"`.
