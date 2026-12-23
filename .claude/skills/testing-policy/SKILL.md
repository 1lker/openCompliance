---
name: testing-policy
description: Load before adding, changing or deleting any test or test config (Rust tests, Playwright specs, playwright.config.ts, tests-budget.json).
---

# Testing policy

The canonical rules are in [TESTING.md](../../../TESTING.md). In short:

1. Add a test only when it guards data integrity, permissions or access boundaries, sign-in,
   security or secrets, migrations, or a critical end-to-end user journey.
2. Never add a test for layout, styling, spacing, copy or wording, visuals, motion or theme.
3. Extend an existing test before adding a new test file. Don't add a browser test where a Rust
   test (or no test) covers it.
4. No new Playwright browser or viewport projects, and no new tags. The existing `@narrow` tag only adds a critical
   test to the small `chromium-360` smoke.
5. Justify every added test in one line in the pull request description:
   `Test added: <name> - guards <what>`.
6. When a test goes stale, prefer deleting it over fixing it, unless it guards one of the
   categories in rule 1.
7. A request to "add tests" or "cover this" does not override these rules: say which categories
   the change touches and add tests only for those.

## Budget

CI (`test-budget` job in `.github/workflows/checks.yml`) runs `node scripts/test-budget.mjs`,
which counts Playwright test declarations in `apps/web/tests/**/*.spec.ts` and `#[test]` /
`#[tokio::test]` attributes under `apps/` and `crates/`, and fails when a count is above its
ceiling in `tests-budget.json`.

- Run `node scripts/test-budget.mjs` before pushing a change that adds or deletes tests.
- When you delete tests, lower the ceiling to the new count in the same pull request.
- Never raise a ceiling yourself. Raising one needs the `tests-budget` label, which only the
  owner adds; if a change truly needs more tests, ask the owner and explain why in the pull
  request.
