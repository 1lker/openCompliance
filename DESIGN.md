# Design language

Open Compliance uses [Astryx](https://astryx.atmeta.com/) with the Neutral theme. The default is Light and Monochrome. Appearance offers Light, Dark and System modes and the accents defined in [appearance.tsx](apps/web/src/appearance.tsx). Preferences stay on the current device. Optional accents extend Neutral's accent tokens with colors from its own palette. Figtree and the Neutral icon set ship with the app.

Use neutral surfaces, text, lines and badges for the base interface. Keep semantic outcomes independent of the selected accent. Use Astryx error red for failed checks and destructive actions, warning amber for insufficient evidence, and neutral for passed checks. Pair each check outcome with its text label and icon.

## Shared components

- Start with the Astryx component for each control. Keep spacing and geometry on the theme scale, and use the component's role-based radius for controls, menus and dialogs. Add local CSS for layout, wrapping and scoped adjustments to existing tokens.
- Use Figtree for interface text, a monospace face for identifiers, and tabular figures for comparable counts. Use one icon family, keep active navigation and hover neutral in both modes, and reserve semantic colors for results and actions. Pair icon-only controls with an accessible name and tooltip.
- Use the same page heading and action alignment across views. On desktop (`>= 1024 px`), use a full-height collapsible workspace rail with brand header, primary navigation, operator connector access (`GitHub connection`), and an anchored bottom dock containing workspace identity (monospace `<bdi>` workspace ID + neutral role badge), `Appearance`, and `Sign out`. On narrow screens (`< 1024 px`), keep the compact header minimal (`Open Compliance` + `"Open navigation"` toggle) and show the full rail and bottom dock inside the Astryx mobile drawer with its keyboard focus handling. Keep view-specific actions (such as `Download evidence`) in the page header. Keep the sidebar mounted across ordinary navigation. Touch controls have at least 44 CSS px hit targets.
- Measure foreground and background contrast in the rendered app. Check room for focus, visible controls and long workspace names at 320 px with 200% text, in addition to the browser and viewport matrix. Wide tables own their horizontal overflow.

## Loading and refresh

- Use the companion layout when loading each page. Overview reserves its framed check-result cards and recent ledger rows. Evidence reserves its framed checks-list rail (header, column strip, and check rows) alongside its inspection detail sheet (header badges, metadata surface, rule, and numbered observations). Roadmap and GitHub preserve their own reading structure. Use Astryx Skeleton, a single accessible status and a busy region with static placeholders.
- Show a minimal loading header while the initial session is being checked. Ordinary navigation retains the confirmed workspace shell, including Back and Forward behavior. Scope or permission changes clear previously loaded evidence.
- Keep the last authorized results and their load time visible during a temporary refresh failure. Use the same banner and retry action across views, and show the loading, empty and denied states at their respective points in the request lifecycle.

## Workspace overview

- Use a standalone sign-in screen for protected workspace entry. Show the active workspace and real navigation in the signed-in shell. Keep the navigation reachable from the mobile layout and preserve visible focus when it opens or closes.
- Show total, failed, insufficient-evidence and passed counts in framed neutral result cards with semantic outcome cues derived from the same check response used by Evidence.
- Show the five latest checks in API order inside a framed audit ledger with monospace repository slug, concise tabular UTC timestamp (preserving the full recorded ISO timestamp in `dateTime`) and outcome. Open an individual check through its Evidence URL.
- Use the shared loading, empty, permission and failure states for both check views.

## Evidence workspace

- Use the Astryx app shell, headings and stacks for page structure. Use theme spacing tokens for responsive gutters and keep local CSS to layout and wrapping.
- Open a check with a button in the primary cell of the checks table. Mark the current check with `aria-current`. A check ID in the Evidence URL opens that record when available. On mobile, opening a check moves focus to its detail heading. Back to checks restores focus to the active row.
- Put the repository and checked time in the metadata list, followed by the check rule and ordered observations. Every observation identifies its source and recorded time. Show UTC timestamps to the precision recorded. Let long evidence text wrap and preserve its line breaks.
- Use Astryx spinner, banner and empty state for request feedback. Keep interface copy free of emoji and preserve imported evidence.
- Review at 360, 768 and 1440 CSS px in Chromium and WebKit. Check keyboard navigation, focus, long evidence strings and WCAG 2.2 AA contrast.

## Interaction and review rules

- Keep the current workspace and view visible. Use real links for views and keep the selected view in the URL. Keep the record and its sources together on wide screens. Stack them in reading order on narrow screens and restore focus to the exact control that opened the detail. [Codex desktop and review surfaces](https://openai.com/index/introducing-the-codex-app/) · [Codex mobile review](https://developers.openai.com/blog/mastering-codex-remote-for-engineering) · [Claude Projects](https://www.anthropic.com/news/projects)
- Separate work status, review state, and source freshness. Show dates and outcomes from observed data. Keep the last usable result visible through a temporary refresh failure and identify its age. [Claude Artifacts](https://www.anthropic.com/news/artifacts)
- Use Astryx typography, focus, density, and spacing. Use local layout CSS for breakpoint and wrapping behavior. Keep source IDs, exact timestamps, and keyboard labels readable. Show a word or icon plus a word for every status.
- Ship the monochrome default and verify each supported appearance mode. Check the actual foreground against the selected and hovered surfaces. Include 320 px reflow, 200% text scaling, visible keyboard focus, menu dismissal, and preference persistence when those behaviors change. [WCAG 2.2](https://www.w3.org/TR/WCAG22/)

## Astryx tooling

- Treat this file as the authoritative project design guide. When working in `apps/web`, use the project-scoped Astryx `0.7.17` component and CLI reference skill in [SKILL.md](apps/web/.agents/skills/astryx-project/SKILL.md) alongside these project rules, and verify project setup and compiled output with `pnpm --dir apps/web astryx:doctor` and `pnpm --dir apps/web astryx:doctor:built`. See the [Astryx workflow and theme audit](docs/astryx-workflow-and-theme-audit.md).
