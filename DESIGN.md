# Design language

Open Compliance uses [Astryx](https://astryx.atmeta.com/) with the Neutral theme. The default is Light and Monochrome. Appearance offers Light, Dark and System modes and the accents defined in [appearance.tsx](apps/web/src/appearance.tsx). Preferences stay on the current device. Optional accents extend Neutral's accent tokens with colors from its own palette. Figtree and the Neutral icon set ship with the app.

Use neutral surfaces, text, lines and badges for the base interface. Keep semantic outcomes independent of the selected accent. Use Astryx error red for failed checks and destructive actions, warning amber for insufficient evidence, and neutral for passed checks. Pair each check outcome with its text label and icon.

## Workspace overview

- Show total, failed, insufficient-evidence and passed counts from the same check response used by Evidence.
- Show the five latest checks in API order with repository, UTC timestamp and outcome. Open an individual check through its Evidence URL.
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
