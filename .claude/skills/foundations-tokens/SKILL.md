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

- Three inks only: primary `--color-text-primary` (#1b1b1b / #f1f1f1), secondary `--color-text-secondary`
  (#5e5e5e / #9e9e9e, at least 4.5:1 on every surface it sits on, tinted and pressed rows included), placeholder.
- Never `#000` / `#fff`, never a hex, `rgb`, `hsl` or `oklch` literal on a `color` prop (lint) or in screen code.
- Surfaces climb with elevation: canvas `--color-background-body` < page, card, dialog, drawer
  `--color-background-surface` / `-card` < popover and menu `--color-background-popover`. Dark: 5 / 10 / 15.
- Tinted title bars and quiet fills use `--color-background-muted`, never a palette step.
- Borders: `--color-border` for hairlines, `--color-border-emphasized` for control edges (3:1). No third grey. A card
  uses a border, never a shadow.
- Accent only on the primary button, focus, selection and the current marker. Row links are primary ink. Semantic
  colours (success, warning, error) only through the status kit, notices and the severity grid.

## Type

- Weights: 400 body, 500 labels, buttons and row titles, 600 every heading. Never 700 (`weight="bold"` is refused).
- Five steps from Astryx tokens: 24 / 20 / 17 / 14 / 12 (supporting text 12 on a 16 px line, list meta 13 / 17).
  Two named exceptions set once in `src/ui`: the page title 28 / 34 (`--oc-page-title-size`, 24 / 30 below 640 px)
  and the region title 15 / 20. Nothing below 12 px; no display sizes.
- Never `weight`, `size`, `type`, letter spacing or line height on `Heading` (lint in screens); the theme tracks 24 px
  titles at -0.015 em and 20 px at -0.01 em. Never `type="body"` or `size` on `Text` (layout lint).
- No `font-size`, `line-height` or `letter-spacing` in a stylesheet except the shared-layer exceptions above.

## Shape and depth

- Radius tokens only: `--radius-inner` 6 (chips) < `--radius-element` 8 (controls, filter chips) <
  `--radius-container` 12 (cards, rows, popovers, the page panel) < menus `--oc-radius-menu` 14 and dialogs `--oc-radius-dialog` 16;
  `--radius-full` for pills. A child is never rounder
  than its parent.
- Elevation: only a layer that floats over the page casts a shadow (Geist "no ornamental shadows"). `--shadow-low`
  popover, menu, combobox list, tooltip, hint, the selection toolbar while held over rows; `--shadow-med` toast;
  `--shadow-high` dialog, drawer, peek, sheet, command menu. The token carries the edge (7% ring light, white inner ring
  dark), so a floating surface adds no border. In the page (page panel, rail tile, cards, tiles, region cards,
  Properties, notices, rows, tab scroll arrows, empty states) no shadow: a hairline or a surface step.
- No custom `box-shadow` except focus rings and halos, inset hairline rings (chips, outlined buttons) and a control's
  1 px contact shadow (buttons, the chosen segment).

## Focus

- Buttons, links and tabs: 2 px solid outline at a 2 px offset (`--focus-outline-offset`), `:focus-visible` only.
- Fields: a 1 px ring-colour border plus a 3 px halo at 30% (`ui/forms/fields.css`).
- Elements focused by script for announcement (`tabIndex={-1}`) draw no ring.

## Spacing and width

- `--spacing-*` tokens only, owned by wrappers: 4 inside an item, 8 title to meta, 12 heading row to content, 24 page
  inset, 32 between flat regions, 16 between cards. Screens pass no spacing props (layout lint).
- Content column 960 (640 for short forms); 1200 only with a Properties panel or on Home. Breakpoints 640 and
  1024 px, written `40rem` / `64rem`, in `src/ui` CSS only.

## Check

Every change is looked at in light and dark, at 1440 and 360. Measure contrast on the real rendered colours when ink
or surfaces change. Then `pnpm exec eslint src` and `pnpm exec vite build` (the production CSS build catches an unclosed rule).
