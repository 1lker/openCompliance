# Testing policy

Tests are for what would hurt people if it broke silently. Everything else is reviewed by eye.
This file is the one source of the rules; AGENTS.md, CONTRIBUTING.md, DESIGN.md and the
`testing-policy` skill point here.

## When to add a test

Add a test only when it guards one of:

- data integrity (records, evidence, revisions and exports stay correct and complete);
- permissions and access boundaries (a role that may not act gets 403, another workspace's
  record reads like a missing one);
- sign-in and sessions;
- security and secrets (nothing secret reaches a browser payload, evidence, a log or a fixture);
- migrations;
- a critical end-to-end user journey.

Never add a test for layout, styling, spacing, copy or wording, visuals, motion or theme. Those
are checked by looking at the screen, by lint and by review.

## How to add one

- Extend an existing test before adding a new test file.
- Don't add a browser test where a Rust test (or no test) covers it.
- No new Playwright browser or viewport projects.
- Justify every added test in one line in the pull request description:
  `Test added: <name> - guards <what>`.
- When a test goes stale, prefer deleting it over fixing it, unless it guards one of the
  categories above.

## Test budget

CI counts the tests and fails when a count is above its ceiling in
[`tests-budget.json`](tests-budget.json):

- `playwright`: test declarations (`test(`, `test.only(`, and `test.skip(` / `test.fixme(` with a
  title) in `apps/web/tests/**/*.spec.ts`;
- `rust`: `#[test]` and `#[tokio::test]` attributes in `.rs` files under `apps/` and `crates/`.

Run the same count locally:

```sh
node scripts/test-budget.mjs
```

When you delete tests, lower the ceiling to the new count in the same pull request; the script
reminds you when a count is more than 10% below its ceiling. Raising a ceiling needs the
`tests-budget` label on the pull request, which only the owner adds. The `test-budget` job reads
the labels when it runs, so after the label is added, re-run that failed job.
