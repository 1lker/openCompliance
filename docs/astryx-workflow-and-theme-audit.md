# Astryx `0.7.17` Tooling, Workflow & Theme Audit

This document audits Open Compliance's current `@astryxdesign/*@0.7.17` web setup, documents the release-matched CLI and agent-skill workflow added under `apps/web`, and compares Astryx `0.7.17`'s theme tooling (`theme add` generated registry and `theme build --family`) against the existing runtime `defineTheme` implementation in `apps/web/src/appearance.tsx`.

---

## 1. Current Core / Neutral `0.7.17`, Vite, StyleX & License Audit

### Pinned Package Alignment
| Package | Location | Version | Role |
| --- | --- | --- | --- |
| `@astryxdesign/core` | `apps/web/package.json` (`dependencies`) | `0.7.17` (exact) | Pre-compiled React 19 UI components, tokens, `<Theme>`, `reset.css`, `astryx.css` |
| `@astryxdesign/theme-neutral` | `apps/web/package.json` (`dependencies`) | `0.7.17` (exact) | Neutral built theme, `neutralPalettes`, `theme.css`, self-hosted Figtree `fonts.css` + `.woff2` assets, Lucide icon registry |
| `@stylexjs/stylex` | `apps/web/package.json` (`dependencies`) | `0.19.2` (exact) | Satisfies `@astryxdesign/core`'s peer dependency (`^0.19.0`) |
| `@astryxdesign/cli` | `apps/web/package.json` (`devDependencies`) | `0.7.17` (exact) | Release-matched Astryx CLI for diagnostics, docs/component lookups, skill sync, and theme tooling |

Other official `@astryxdesign/*@0.7.17` packages were inspected and intentionally **not** installed:
- **`@astryxdesign/build@0.7.17`**: Provides Vite/Babel/PostCSS plugins for *source builds* (apps that author `stylex.create()` directly or swizzle Core components). Open Compliance consumes Astryx's pre-compiled CSS path with zero `stylex.create()` calls and zero swizzled components. Moreover, `@astryxdesign/build@0.7.17` declares `peerDependencies.vite: "^8.1.3"`, which would conflict with `apps/web`'s pinned `vite@7.3.8`.
- **`@astryxdesign/richtext@0.7.17`**: Lexical rich-text editor, not used by Open Compliance.
- **`@astryxdesign/charts`, `@astryxdesign/vega`, `@astryxdesign/native`**: Published as `0.0.0-bootstrap.0` name-reservation placeholders.

### Stylesheet Order, Cascade Layers & Vite Config
`apps/web/vite.config.ts` uses only `@vitejs/plugin-react` and an `/api` dev proxy, with no StyleX compiler plugin needed. `apps/web/src/main.tsx` loads Astryx's prebuilt stylesheets in deterministic cascade order:
1. `@astryxdesign/theme-neutral/fonts.css` (`3,751 B`) — local `@font-face` declarations for 8 self-hosted Figtree `.woff2` files (`font-display: fallback`, zero external network requests).
2. `@astryxdesign/core/reset.css` — base reset and `data-theme` -> `color-scheme` mapping in `@layer reset`.
3. `@astryxdesign/core/astryx.css` (`314,582 B`) — declares `@layer reset, astryx-base, astryx-theme;` and ships pre-compiled component styles in `@layer astryx-base`.
4. `@astryxdesign/theme-neutral/theme.css` (`30,284 B`) — pre-compiled Neutral tokens and `@scope ([data-astryx-theme="neutral"])` rules in `@layer reset` and `@layer astryx-theme`.
5. `./styles.css` (`1,794 B`) — minimal unlayered layout and wrapping rules (`DESIGN.md`).

`astryx doctor` validates this prebuilt path cleanly (`core-stylesheets: [ok]`, `peer-deps: [ok]`, `built-astryx-styles: [ok]`).

### Production Bundle & Third-Party License Audit
- **`apps/web/scripts/bundle-licenses.mjs`** runs `pnpm licenses list --prod --json` (the Inter and JetBrains Mono font packages carry their OFL licence files, copied like any other dependency), and relies on static `apps/web/public/licenses/{astryx,open-compliance,stylex}.txt` for `@astryxdesign/*`, `@stylexjs/stylex` and Open Compliance itself. Because `@astryxdesign/cli@0.7.17` is installed in `devDependencies`, none of its build/dev transitive dependencies enter `dist/licenses/` or the browser bundle (`dist/assets/index-*.css` stays `337.63 kB` / `53.99 kB` gzip; `dist/assets/index-*.js` stays `1,288.05 kB` / `416.71 kB` gzip).
- **`apps/web/pnpm-workspace.yaml`** explicitly sets `"@astryxdesign/cli": false` alongside `"@astryxdesign/core": false` under `allowBuilds`. Both packages' `postinstall.mjs` scripts only print a stdout setup nudge (`astryx init`) and perform no binary builds or file generation; keeping both disabled preserves strict pnpm v11 lifecycle-script policy and keeps `Dockerfile`'s `pnpm@11.25.0 && pnpm install --frozen-lockfile` deterministic and clean.

---

## 2. CLI & Agent-Reference Workflow Added

### Genuine `0.7.17` Configuration & Skill Places
`@astryxdesign/cli@0.7.17` uses `astryx.config.{ts,mjs,js}` (not `astryx.json`). Running:

```bash
pnpm --dir apps/web exec astryx init --to skills
```

wrote three managed files scoped strictly inside `apps/web` without modifying root `/AGENTS.md` (`git diff -- AGENTS.md` is empty):
- `apps/web/astryx.config.mjs` — records `skills: { to: 'skills' }` so future `astryx init` / `astryx upgrade` runs refresh the skill folders rather than writing managed blocks into root `/AGENTS.md`, `CLAUDE.md`, or `GEMINI.md`.
- `apps/web/.agents/skills/astryx-project/SKILL.md` — Astryx `0.7.17` project skill (shared agent location).
- `apps/web/.claude/skills/astryx-project/SKILL.md` — Astryx `0.7.17` project skill copy (Claude Code location).

### Project Scripts (`apps/web/package.json`)
- `pnpm --dir apps/web astryx <cmd>` — invokes the release-matched `0.7.17` CLI (`search`, `component`, `docs`, `theme`, `template`, `upgrade`, `manifest`).
- `pnpm --dir apps/web astryx:doctor` — runs full project diagnostics (`pass: 16, warn: 0, fail: 0, info: 10`), checking Node version (`>=22.13.0`), Core/CLI `0.7.17` alignment, `core-stylesheets`, `astryx.config.mjs`, `button-actions` (inert buttons), `core-props` (496 checked Core component props across 15 source files), `agent-docs`, and `skill-places`.
- `pnpm --dir apps/web astryx:doctor:built` — runs `astryx doctor --built dist` (`pass: 18, warn: 0, fail: 0, info: 11`) to verify Core component styles and Astryx assets are present in the production Vite build.
- `pnpm --dir apps/web astryx:skills` — idempotently refreshes the project-scoped Astryx skill files (`astryx init --to skills`) while leaving root `/AGENTS.md` untouched.

Running `astryx doctor --built .` on the full `apps/web` folder also passes with `0` failures (`pass: 18, warn: 1, fail: 0, info: 10`): it confirms 86 `@astryxdesign/*` imports across 9 source files and 213 Astryx component uses, with 1 advisory warning (`built-astryx-purity`: 22 findings from intentional layout `className` helpers in `src/styles.css` and minimal native wrappers such as the circular accent swatch `<span>`).

---

## 3. Theme Tooling Comparison: Generated Registry vs Keyed Family Build vs `appearance.tsx`

Open Compliance's appearance contract (`DESIGN.md` and `apps/web/src/appearance.tsx`) requires:
- `Figtree` + `@astryxdesign/theme-neutral@0.7.17` + Lucide Neutral icons.
- Default `Light` + `Monochrome`, with `Light` / `Dark` / `System` modes and 8 accents (`Monochrome`, `Blue`, `Violet`, `Teal`, `Cyan`, `Pink`, `Orange`, `Amber`) persisted in `localStorage` under `open-compliance.appearance` (with legacy `portable-compliance.appearance` fallback).
- Each non-monochrome accent overrides exactly **4 tokens** from `neutralPalettes`:
  - `--color-accent`: `[palette.light["40"], palette.dark["75"]]` -> `light-dark(...)`
  - `--color-accent-muted`: `[palette.light["90"], palette.dark["25"]]` -> `light-dark(...)`
  - `--color-text-accent`: `[palette.light["40"], palette.dark["75"]]` -> `light-dark(...)`
  - `--color-icon-accent`: `[palette.light["40"], palette.dark["75"]]` -> `light-dark(...)`
- Accent-independent semantic check outcome colors (`Passed` neutral, `Failed` error red, `Insufficient evidence` warning amber).

All three `@astryxdesign/cli@0.7.17` theming approaches were directly exercised and measured on `apps/web`. All CSS and JS file sizes in the comparison below are **raw generated or published package artifacts on disk** (unminified/uncompressed pre-bundler files, not post-Vite minified/compressed production bundle deltas):

| Dimension | A. Current `apps/web/src/appearance.tsx` (`defineTheme`) | B. Generated Registry (`astryx theme add` -> `src/astryx-themes.ts`) | C. Keyed Family Build (`astryx theme build --family --family-key open-compliance-accents`) |
| --- | --- | --- | --- |
| **Raw theme CSS artifacts (pre-bundler, unminified/uncompressed)** | **`30,284 B`** (`@astryxdesign/theme-neutral/theme.css` once) | `30,284 B` for `neutral` alone; **`~243 KB`** (`30,394 B` × 8 raw generated `.css` files) if all 8 accents are built standalone and registered | **`77,692 B`** raw generated `.css` (`2.56×` larger than raw `theme.css`; all 8 `[data-astryx-theme="..."]` selectors repeated across 107 `@scope` blocks) |
| **Raw theme JS artifacts (pre-bundler, unminified/uncompressed)** | `neutral.js` (`21.6 KB`) + `source.mjs` (`32.6 KB`, for `neutralPalettes`) + `appearance.tsx` (`4.6 KB`) | `src/astryx-themes.ts` (`437 B`) for `neutral`; **`~174 KB`** (`21,818 B` × 8 raw generated `.js` modules) if all 8 accents are registered standalone | **`172,807 B`** raw generated `open-compliance-accents.js` (repeats ~198 resolved tokens + `__components` across all 8 exported themes) + `source.mjs` import for base icons |
| **Files to maintain** | **1** (`src/appearance.tsx`) | `src/astryx-themes.ts` + 8 source/built theme triplets if all accents are managed | **12** (8 local `.ts` theme sources + 4 generated `.css`/`.css.d.ts`/`.js`/`.d.ts` artifacts + CI `--check` step) |
| **Default `Light + Monochrome` runtime `<style>` injection** | **0 B** (`neutralTheme` carries `__built: true`; served straight from static `theme.css`) | **0 B** | **0 B** (all 8 exports carry `__built: true`) |
| **Non-monochrome accent switching** | `Theme.js` `useThemeStyleInjection` runs `generateThemeCSS()` client-side, injecting 2 `<style>` tags (`1,811 B` prose + `28,045 B` component/token CSS = **`29,856 B`**) and logging a dev-only `warnOnce` | Only handles whole registered themes; cannot express lightweight 4-token runtime accent overrides without building 8 separate themes | Pure `data-astryx-theme` attribute swap; 0 B runtime injection; no dev `warnOnce` |
| **Light/Dark + `light-dark()` resolution** | Identical: e.g. Blue resolves `--color-accent: light-dark(#005cb8, #88bcff)` and `--color-accent-muted: light-dark(#d0e5ff, #253c5a)`; `<Theme mode>` syncs `data-theme` on `<html>` | Identical for registered built themes | Identical token values (`light-dark(...)`); requires renaming monochrome root theme name from `"neutral"` to a local family root (`"open-compliance-neutral"`) because `family.mjs` requires a single local root |
| **`astryx doctor` compatibility** | **`pass: 16, warn: 0, fail: 0`** (`themes` detects `@astryxdesign/theme-neutral` wired via `src/appearance.tsx`) | Adding `neutral` alone via `theme add neutral` caused `doctor` to **fail** `theme-stylesheet-imports` while `appearance.tsx` imported `neutralTheme` without co-located `theme.css` | Requires wiring generated family module and replacing `main.tsx`'s `theme-neutral/theme.css` import |
| **StyleX integration** | None needed (pre-compiled CSS layers) | None needed | None needed |

### Decision: Keep `apps/web/src/appearance.tsx`'s `defineTheme` Setup Active
Open Compliance **keeps the existing `defineTheme` setup in `apps/web/src/appearance.tsx`** rather than migrating to `src/astryx-themes.ts` or `astryx theme build --family`:

1. **Zero cost on the default experience:** Open Compliance defaults to `Light` + `Monochrome`, which already uses `@astryxdesign/theme-neutral/built` (`__built: true`) and static `@astryxdesign/theme-neutral/theme.css` (`30.3 KB` raw) with zero runtime CSS generation or `<style>` injection.
2. **Avoids raw generated CSS/JS artifact proliferation for 4-token accent overrides:** Because `apps/web` is a client-rendered Vite SPA (not SSR), there is no SSR hydration flash when a user selects one of the 7 optional accents. Replacing 140 lines in `appearance.tsx` with `theme add` (8 standalone builds) generates **~243 KB** of raw unminified/uncompressed `.css` artifacts (**+~213 KB** over raw `theme.css`) and **~174 KB** of raw generated `.js` modules before bundling/minification; using `theme build --family` generates **`77,692 B` (`77.7 KB`)** of raw unminified `.css` (**+47.4 KB** over raw `theme.css`), **`172,807 B` (`172.8 KB`)** of raw serialized `.js` theme objects before bundling/minification, and 12 source/generated files to keep synchronized.
3. **100% behavioral & visual preservation:** All 16 mode × accent combinations (`Light`/`Dark` × 8 accents, plus `System`), `open-compliance.appearance` persistence, Figtree typography, Neutral Lucide icons, and accent-independent semantic check outcome colors (`Passed` neutral, `Failed` error red, `Insufficient evidence` warning amber) remain completely untouched.

### When to Revisit `astryx theme build --family`
Re-evaluate compiling the accent family with `astryx theme build --family --family-key open-compliance-accents` (and adding an `astryx theme build --family ... --check` CI script) if Open Compliance later:
- Adopts server-side rendering (SSR) where saved non-monochrome accents must render on first paint without hydration `<style>` injection, or
- Expands its custom theme beyond the 4 `--color-accent*` tokens into custom component-level style overrides or custom variants requiring generated `.variants.d.ts` TypeScript augmentations.
