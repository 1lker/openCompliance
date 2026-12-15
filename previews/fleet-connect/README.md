# Fleet row Connect: before and after

Before is main 8fb9a339. After is claude/project-thread-1z3wae 2f557d7e. Light theme, 1440 and 360 px wide.

- `before-connectors-*` and `after-connectors-*`: the Connectors page in the example workspace (preview server on dev-build-2, Chromium on the Mac, 2x), scrolled to the Sophos Central or Fleet row.
- `after-tests-fleet-*`: Tests filtered to Fleet in the after build.
- `test-*`: taken from Playwright tests in tests/connectors.spec.ts on dev-build-2 (Chromium on Linux, 1x, mocked API, so the rail shows its loading state):
  - before: the Sophos Central row on main, which has no menu;
  - after: the Fleet row, its "..." menu open with Connect, and the "Connect Fleet" drawer. They come from the test "a connector without its own page is connected from its row", with temporary screenshot calls that are not committed.
  The temporary copy also leaves out the test's check of the Fleet row's status, which fails at 2f557d7e.
