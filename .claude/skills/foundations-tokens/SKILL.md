---
name: foundations-tokens
description: Use when you touch colour, type size or weight, spacing, radius, shadow, focus rings, dark mode or any CSS in apps/web, or edit appearance.tsx or a stylesheet in apps/web/src/ui.
---

# Foundations and tokens

Rules: DESIGN.md §4.2 (headings, type scale, "Foundations" table), §4.8 (sizes from tokens), "Motion" (radius
scale), "Shared components". Code: `apps/web/src/appearance.tsx` (`foundationTokens`, `headingComponents`,
`badgeComponents`, `buttonComponents`), `src/ui/*.css`, `src/ui/*/*.css`. Module CSS outside `src/ui` does not exist
(the stylesheet import lint rule in `apps/web/eslint.config.js`).

## Ink and surfaces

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

## Type

- Inter (`"Inter Variable"`, shipped as woff2) for all interface text, JetBrains Mono for identifiers; both come from
  `--font-family-*`, never a `font-family` in a stylesheet. Body tracking -0.006 em is set once on `body`.
- Weights: 450 body (`--font-weight-normal`, Linear's text weight), 500 labels, buttons and row titles, 600 every heading. Never 700 (`weight="bold"` is refused).
- Five steps from Astryx tokens: 24 / 20 / 17 / 14 / 12 (supporting text 12 on a 16 px line, list meta 13 / 17).
  Three named sizes set once: the page title 28 / 36 (`--oc-page-title-size`, 24 / 32 below 640 px), the region title
  18 / 26 (`--oc-text-section-size`) and row titles with their group headings 15 / 22 (`--oc-text-row-size`). Nothing below 12 px; no display sizes.
- Never `weight`, `size`, `type`, letter spacing or line height on `Heading` (lint in screens); the theme tracks 24 px
  titles at -0.022 em and 20 px at -0.017 em. Never `type="body"` or `size` on `Text` (layout lint).
- No `font-size`, `line-height` or `letter-spacing` in a stylesheet except the shared-layer exceptions above.

## Shape and depth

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

## Focus

- Buttons, links and tabs: 1 px solid accent outline at a 1 px offset (`--focus-outline-width`, `--focus-outline-offset`;
  Linear, 18 Dec 2026), `:focus-visible` only.
- Fields: a 1 px accent border plus a 3 px accent halo at 22% (`ui/forms/fields.css`).
- Elements focused by script for announcement (`tabIndex={-1}`) draw no ring.

## Spacing and width

- `--spacing-*` tokens only, owned by wrappers: 4 inside an item, 8 title to meta, 12 heading row to content, 24 page
  inset, 32 between flat regions, 16 between cards. Screens pass no spacing props (layout lint).
- `Page` selects a 640, 960 or 1200 px frame from `ui/layout/page.css` (DESIGN §4.9). Centre it in the available
  panel with equal margins and 24 px insets. Setup and the public portal retain 16 px phone insets. Breakpoints 640 and
  1024 px, written `40rem` / `64rem`, in `src/ui` CSS only.

## Check

Every change is looked at in light and dark, at 1440 and 360. Measure contrast on the real rendered colours when ink
or surfaces change. Then `pnpm exec eslint src` and `pnpm exec vite build` (the production CSS build catches an unclosed rule).
