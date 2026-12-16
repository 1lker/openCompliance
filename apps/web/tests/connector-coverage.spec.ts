import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import { COMPLETE_RUN_COUNT_LABEL, COUNTED_TEST, COUNTING_RULE, NO_AUTOMATED_TEST } from "../src/connector-coverage/counting";
import {
  azureUnreadScopes, coverage, githubDegraded, githubNotCounted, googleFirstRunPartial, mockConnectorCoverage,
  nothingConnected, operator,
} from "./support/connectorCoverage";
import { mockPacks, mockRequirements } from "./support/marksViews";

const reviewer = { workspaceId: "northwind", memberId: "daniel-okafor", role: "reviewer" } satisfies WorkspaceAccess;
const tester = { workspaceId: "northwind", memberId: "mara-lindqvist", role: "tester" } satisfies WorkspaceAccess;
const complianceManager = {
  ...operator, presets: ["compliance_manager"], capabilities: [
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
  ],
} satisfies WorkspaceAccess;

async function mockSession(page: Page, access: WorkspaceAccess = operator) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

const heading = (page: Page) => page.getByRole("heading", { name: "Connectors", level: 1 });
const connectorRow = (page: Page, name: string) =>
  page.getByRole("table", { name: "Connectors" }).getByRole("row").filter({ hasText: name });
const testOf = (panel: Locator, page: Page, title: string) =>
  panel.getByRole("listitem").filter({ has: page.getByRole("link", { name: title, exact: true }) }).first();

test("an operator sees active framework counts and links to All connectors without duplicating the connector table", async ({ page }) => {
  await mockSession(page);
  const reads = await mockConnectorCoverage(page);
  await page.goto("/connector-coverage");
  await expect(heading(page)).toBeVisible();

  const frameworks = page.getByRole("region", { name: "Frameworks" });
  await expect(frameworks.getByRole("link", { name: "SOC 2", exact: true })).toBeVisible();
  for (const count of ["3 of 33", "30 of 33", "2 of 33", "3 of 100", "97 of 100", "1 of 100", "1 of 43", "42 of 43", "0 of 43"]) {
    await expect(frameworks).toContainText(count);
  }
  await expect(frameworks.getByRole("link", { name: "GDPR" })).toHaveAttribute("href", "/frameworks?pack=shipped%2Feu-gdpr%2F2016-679");
  await expect(frameworks).toContainText(COUNTING_RULE);
  await expect(frameworks).toContainText(COMPLETE_RUN_COUNT_LABEL);
  await expect(frameworks.locator('a[href="/frameworks"]')).toHaveCount(1);
  await expect(frameworks).not.toContainText(/covered/i);
  await expect(frameworks.getByText("3 active")).toBeVisible();

  await expect(page.getByRole("table", { name: "Connectors" })).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Connectors" })).toHaveCount(0);
  await expect(page.getByRole("navigation", { name: "Connectors sections", exact: true }).getByRole("link", { name: "All connectors", exact: true }))
    .toHaveAttribute("href", "/connectors");
  await expect(page.locator(".oc-page-regions > :not(section)")).toHaveCount(0);
  expect(await page.locator("body").innerText()).not.toContain("%");
  expect(reads.count).toBe(1);
});

test("a framework no test maps to directly says it has no automated test yet in place of that count", async ({ page }) => {
  await mockSession(page);
  const view = coverage();
  await mockConnectorCoverage(page, {
    ...view,
    frameworks: view.frameworks.map((framework) => framework.framework === "eu-gdpr"
      ? { ...framework, withTest: 0, manualOnly: framework.requirementCount, covered: 0 }
      : framework),
  });
  await page.goto("/connector-coverage");
  const frameworks = page.getByRole("region", { name: "Frameworks" });
  const row = (name: string) => frameworks.getByRole("row").filter({ has: page.getByRole("link", { name, exact: true }) });
  await expect(row("GDPR")).toContainText(NO_AUTOMATED_TEST);
  await expect(row("GDPR")).toContainText("43 of 43");
  await expect(row("ISO/IEC 27001")).not.toContainText(NO_AUTOMATED_TEST);
  await expect(row("ISO/IEC 27001")).toContainText("3 of 100");
});

test("a connector opens its tests, controls and requirements in a side panel the URL names", async ({ page }) => {
  await mockSession(page);
  await mockConnectorCoverage(page);
  await page.goto("/connector-coverage?peek=connector%3Agithub");

  const panel = page.getByRole("dialog", { name: "GitHub" });
  await expect(panel).not.toHaveAttribute("aria-modal", "true");
  await expect(panel.getByText("Repositories", { exact: true })).toBeVisible();
  await expect(panel.getByRole("link", { name: "Change approval" })).toHaveAttribute("href", "/tests?rule=github.change-approval");
  const counted = testOf(panel, page, "Change approval");
  await expect(counted).toContainText(COUNTED_TEST);
  await expect(counted.locator("time")).toHaveAttribute("datetime", "2026-12-03T09:05:00Z");
  for (const code of ["CC5.2", "CC8.1", "A.8.32"]) await expect(panel.getByText(code, { exact: true }).first()).toBeVisible();
  await expect(panel.getByRole("link", { name: "Independent approval of production changes" }))
    .toHaveAttribute("href", "/controls/15");
  const manual = panel.getByRole("region", { name: "Stays manual without this connector" });
  await expect(manual.getByText("CC5.2", { exact: true })).toBeVisible();
  await expect(panel.getByRole("link", { name: "Open Workspace settings" })).toHaveAttribute("href", "/settings/workspace?section=server-health");
  await expect(panel.getByRole("link", { name: "Setup guide" }))
    .toHaveAttribute("href", "https://github.com/1lker/openCompliance/blob/main/docs/connector-setup.md#github-app-setup");
  await expect(panel.getByRole("link", { name: "Open connection" })).toHaveAttribute("href", "/github");
  await expect(panel.getByRole("button", { name: /Open/ })).toHaveCount(0);

  await page.reload();
  await expect(page.getByRole("dialog", { name: "GitHub" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog", { name: "GitHub" })).toHaveCount(0);
  await expect(page).toHaveURL(/\/connectors\/coverage$/);
});

test("opening a connector in a peek leaves the list usable, supports stepping and browser Back, and restores focus on Escape", async ({ page }) => {
  test.setTimeout(120_000);
  await mockSession(page, complianceManager);
  await mockConnectorCoverage(page);
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: complianceManager, controls: [], nextBefore: null, hasMore: false, owners: [] } }));

  const markTableMounted = async (token: string) => {
    await page.getByRole("table", { name: "Connectors" }).evaluate((el, value) => {
      (el as HTMLElement & { __ocMountToken?: string }).__ocMountToken = value;
    }, token);
  };
  const readTableMountToken = () =>
    page.getByRole("table", { name: "Connectors" }).evaluate(
      (el) => (el as HTMLElement & { __ocMountToken?: string }).__ocMountToken,
    );

  // Visit a prior workspace view so browser Back after closing a peek proves no extra history entry remains (IAN-468).
  await page.goto("/controls");
  await expect(page.getByRole("heading", { name: "Controls", exact: true, level: 1 })).toBeVisible();
  await page.goto("/connector-coverage");
  await expect(heading(page)).toBeVisible();
  await markTableMounted("connector-list-initial");

  const githubLink = page.getByRole("table", { name: "Connectors" }).getByRole("link", { name: "GitHub", exact: true });
  const googleLink = page.getByRole("table", { name: "Connectors" }).getByRole("link", { name: "Google Workspace", exact: true });

  // Keyboard open + Escape restores focus to the opening row link (DESIGN.md 1.5) while keeping the list mounted.
  await githubLink.focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("dialog", { name: "GitHub" })).toBeVisible();
  await expect(githubLink).toHaveAttribute("aria-current", "true");
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page).toHaveURL(/\/connectors\/coverage$/);
  await expect.poll(readTableMountToken).toBe("connector-list-initial");
  await expect(githubLink).toBeFocused();

  await githubLink.click();
  await expect(page.getByRole("dialog", { name: "GitHub" })).toBeVisible();
  await expect(githubLink).toHaveAttribute("aria-current", "true");

  // With no modal scrim, clicking another connector row switches the peek directly without closing first.
  await googleLink.click();
  await expect(page.getByRole("dialog", { name: "Google Workspace" })).toBeVisible();
  await expect(googleLink).toHaveAttribute("aria-current", "true");
  await expect(githubLink).not.toHaveAttribute("aria-current", "true");
  expect(new URL(page.url()).searchParams.get("peek")).toBe("connector:google_workspace");

  const googlePanel = page.getByRole("dialog", { name: "Google Workspace" });
  await expect(googlePanel.getByRole("button", { name: "Next" })).toBeDisabled();
  await googlePanel.getByRole("button", { name: "Previous" }).click();
  await page.mouse.move(0, 0);
  await expect(page.getByRole("dialog", { name: "GitHub" })).toBeVisible();
  await expect(page.getByRole("dialog", { name: "GitHub" }).getByRole("button", { name: "Previous" })).toBeDisabled();
  expect(new URL(page.url()).searchParams.get("peek")).toBe("connector:github");

  await page.keyboard.press("j");
  await expect(page.getByRole("dialog", { name: "Google Workspace" })).toBeVisible();
  await page.keyboard.press("k");
  await expect(page.getByRole("dialog", { name: "GitHub" })).toBeVisible();

  // Browser Back closes the peek directly to the list instead of stepping back through switched rows.
  await page.goBack();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page).toHaveURL(/\/connectors\/coverage$/);

  // Switching rows behind an open peek and closing with Escape keeps the list mounted, restores focus,
  // and leaves no extra history entry: one Back leaves /connector-coverage for /controls.
  await githubLink.click();
  await expect(page.getByRole("dialog", { name: "GitHub" })).toBeVisible();
  await googleLink.click();
  const switchedGoogle = page.getByRole("dialog", { name: "Google Workspace" });
  await expect(switchedGoogle).toBeVisible();
  await expect(switchedGoogle.getByRole("heading", { name: "Google Workspace", exact: true })).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page).toHaveURL(/\/connectors\/coverage$/);
  await expect.poll(readTableMountToken).toBe("connector-list-initial");
  await expect(googleLink).toBeFocused();
  await page.goBack();
  await expect(page).toHaveURL(/\/controls$/);
  await expect(page.getByRole("heading", { name: "Controls", exact: true, level: 1 })).toBeVisible();

  // Closing via the Close button also keeps the list mounted, restores focus, and leaves one Back to /controls.
  await page.goto("/connector-coverage");
  await expect(heading(page)).toBeVisible();
  await markTableMounted("connector-list-close");
  await githubLink.click();
  const githubPanel = page.getByRole("dialog", { name: "GitHub" });
  await expect(githubPanel).toBeVisible();
  await githubPanel.getByRole("button", { name: "Close", exact: true }).click();
  await page.mouse.move(0, 0);
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page).toHaveURL(/\/connectors\/coverage$/);
  await expect.poll(readTableMountToken).toBe("connector-list-close");
  await expect(githubLink).toBeFocused();
  await page.goBack();
  await expect(page).toHaveURL(/\/controls$/);

  // Direct deep-link / cross-page arrival into a peek falls back to replace on Escape and Close, staying on /connector-coverage.
  await page.goto("/connector-coverage?peek=connector:github");
  await expect(page.getByRole("dialog", { name: "GitHub" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page).toHaveURL(/\/connectors\/coverage$/);
  await expect(githubLink).toBeVisible();

  await page.goto("/connector-coverage?peek=connector:github");
  const deepLinkedPanel = page.getByRole("dialog", { name: "GitHub" });
  await expect(deepLinkedPanel).toBeVisible();
  await deepLinkedPanel.getByRole("button", { name: "Close", exact: true }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page).toHaveURL(/\/connectors\/coverage$/);
  await expect(githubLink).toBeVisible();
});

test("a compliance manager reads each connector's tests and is offered no connector setup", async ({ page }) => {
  await mockSession(page, complianceManager);
  await mockConnectorCoverage(page);
  await page.goto("/connector-coverage?connector=github");
  const panel = page.getByRole("dialog", { name: "GitHub" });
  await expect(panel.getByRole("link", { name: "Change approval" })).toHaveAttribute("href", "/tests?rule=github.change-approval");
  await expect(panel.getByRole("link", { name: "Setup guide" })).toBeVisible();
  await expect(panel.getByRole("link", { name: "Open Workspace settings" })).toHaveCount(0);
  await expect(panel.getByRole("link", { name: "Open connection" })).toHaveCount(0);
  await page.keyboard.press("Escape");
  await expect(heading(page)).toBeVisible();
  await expect(connectorRow(page, "GitHub")).toContainText("Connected");
  await expect(connectorRow(page, "GitHub")).toContainText("1 test");
  await expect(connectorRow(page, "GitHub")).toContainText("2 SOC 2");
  const notConnected = connectorRow(page, "Google Workspace").locator('[data-status-form="plain"]', { hasText: "Not connected" });
  await expect(notConnected).toBeVisible();
  await expect(notConnected).toHaveAttribute("data-status-tone", "neutral");
  await expect(page.getByRole("link", { name: "Connectors", exact: true }).first()).toHaveAttribute("href", "/connectors/coverage");
});

test("a connector that is not set up lists what it would test and says none of its tests has run yet", async ({ page }) => {
  await mockSession(page);
  await mockConnectorCoverage(page, nothingConnected());
  await page.goto("/connector-coverage?peek=connector%3Agoogle_workspace");
  const panel = page.getByRole("dialog", { name: "Google Workspace" });
  const health = panel.locator('[data-status-form="plain"]', { hasText: "Not connected" });
  await expect(health).toBeVisible();
  await expect(health).toHaveAttribute("data-status-tone", "neutral");
  await expect(panel.getByText("Not connected, so none of its tests has run yet.")).toBeVisible();
  await expect(panel).not.toContainText(COUNTED_TEST);
  await expect(panel.getByText("ART-32", { exact: true }).first()).toBeVisible();
  await expect(panel.getByText(/Adopt Two-step verification for administrators on/)).toBeVisible();
  await expect(panel.getByRole("link", { name: "Frameworks" })).toHaveAttribute("href", "/frameworks");
  await expect(panel.getByRole("link", { name: "Open connection" })).toHaveAttribute("href", "/google-workspace");
  await expect(panel.getByRole("link", { name: "Setup guide" }))
    .toHaveAttribute("href", "https://github.com/1lker/openCompliance/blob/main/docs/connector-setup.md#google-workspace-setup");
  const frameworks = page.getByRole("region", { name: "Frameworks" });
  await expect(frameworks).toContainText("0 of 33");
  await expect(frameworks).not.toContainText("2 of 33");
});

test("a connector that is not set up says once, above its tests, that none of them has run", async ({ page }) => {
  await mockSession(page);
  const view = nothingConnected();
  view.connectors = view.connectors.map((connector) => connector.provider === "google_workspace"
    ? { ...connector, tests: [...connector.tests, { ...connector.tests[0]!, ruleId: "google-workspace.second-test", title: "Second administrator check" }] }
    : connector);
  await mockConnectorCoverage(page, view);
  await page.goto("/connector-coverage?peek=connector%3Agoogle_workspace");
  const panel = page.getByRole("dialog", { name: "Google Workspace" });
  await expect(panel.getByRole("link", { name: "Administrator 2-Step Verification" })).toBeVisible();
  await expect(panel.getByRole("link", { name: "Second administrator check" })).toBeVisible();
  await expect(panel.getByText("Not connected, so none of its tests has run yet.")).toHaveCount(1);
});

test("a never run or failing connector's tests do not count", async ({ page }) => {
  for (const [state, reason] of [
    ["never_run", "Connected, and none of its tests has completed a run yet."],
    ["failing", "Needs attention, so its earlier runs are not counted."],
  ] as const) {
    await page.unrouteAll({ behavior: "wait" });
    await mockSession(page);
    await mockConnectorCoverage(page, githubNotCounted(state));
    await page.goto("/connector-coverage?connector=github");
    const panel = page.getByRole("dialog", { name: "GitHub" });
    if (state === "failing") {
      await expect(panel.locator('[data-status-tone="error"]', { hasText: "Needs attention" })).toBeVisible();
    }
    await expect(panel.getByText(reason)).toBeVisible();
    await expect(panel).not.toContainText(COUNTED_TEST);
  }
});

test("a degraded connector still counts a test whose latest run read its whole scope, and not one that was rate limited", async ({ page }) => {
  await mockSession(page, complianceManager);
  const degraded = githubDegraded();
  degraded.connectors = degraded.connectors.map((connector) => connector.provider === "github"
    ? {
      ...connector,
      tests: [...connector.tests, {
        ruleId: "github.dependabot-critical-within-sla",
        title: "Critical Dependabot alerts fixed in time",
        checks: "No critical Dependabot alert stays open longer than the days set.",
        lastCompleteRunAt: "2026-12-03T09:05:00Z",
        covers: false,
        partialReasons: [],
        partialRunReason: null,
        unreadScopes: [],
        requirements: [],
        intendedControls: [],
        starterControls: [],
      }],
    }
    : connector);
  await mockConnectorCoverage(page, degraded);
  await page.goto("/connector-coverage");
  await expect(connectorRow(page, "GitHub").locator('[data-status-tone="warning"]', { hasText: "Needs attention" })).toBeVisible();
  await page.goto("/connector-coverage?peek=connector%3Agithub");
  const panel = page.getByRole("dialog", { name: "GitHub" });
  const test = (title: string) => testOf(panel, page, title);
  await expect(test("Change approval")).toContainText(COUNTED_TEST);
  await expect(test("Branch protection")).toContainText("northwind/web");
  await expect(test("Branch protection")).toContainText("GitHub rate limited collection.");
  await expect(test("Branch protection")).not.toContainText(COUNTED_TEST);
  await expect(test("Branch protection").locator("time")).toHaveCount(0);
  await expect(test("Critical Dependabot alerts fixed in time")).toContainText("Dependabot alerts are off.");
  await expect(test("Critical Dependabot alerts fixed in time")).not.toContainText(COUNTED_TEST);
  await expect(test("Critical Dependabot alerts fixed in time")).not.toContainText("Coverage incomplete");
});

test("the side panel names each unread scope next to its reason and omits scopes that read whole", async ({ page }) => {
  await mockSession(page);
  await mockConnectorCoverage(page, azureUnreadScopes());
  await page.goto("/connector-coverage?peek=connector%3Aazure");
  const panel = page.getByRole("dialog", { name: "Azure" });

  const partial = testOf(panel, page, "Storage accounts require secure transfer");
  await expect(partial).toContainText("Northwind staging");
  await expect(partial).toContainText("A permission is missing");
  await expect(partial).not.toContainText("missing_permission");
  await expect(partial).not.toContainText("Northwind production");
  await expect(partial).not.toContainText(COUNTED_TEST);

  const neverRead = testOf(panel, page, "Key Vault recovery protection");
  await expect(neverRead).toContainText("Northwind dev");
  await expect(neverRead).toContainText("Not run yet");
  await expect(neverRead).not.toContainText("Northwind production");
  await expect(neverRead).not.toContainText(COUNTED_TEST);

  const unsetSetting = testOf(panel, page, "Backup roles approved");
  await expect(unsetSetting).toContainText("Northwind production");
  await expect(unsetSetting).toContainText("Approved backup principals is not set");
  await expect(unsetSetting).not.toContainText("setting_not_set");

  const complete = testOf(panel, page, "SQL auditing enabled");
  await expect(complete).toContainText(COUNTED_TEST);
  await expect(complete).not.toContainText("Northwind staging");
  await expect(complete).not.toContainText("Northwind dev");
});

test("a connected connector whose first run read part of its scope says why, as a later partial run does", async ({ page }) => {
  await mockSession(page);
  let view = googleFirstRunPartial("never_run", ["missing_permission"]);
  await page.route(/\/api\/connector-coverage(?:\?|$)/, (route) => route.fulfill({ json: view }));
  const twoStep = "Administrator 2-Step Verification";
  const read = async () => {
    await page.goto("/connector-coverage?connector=google_workspace");
    const panel = page.getByRole("dialog", { name: "Google Workspace" });
    const text = await testOf(panel, page, twoStep).innerText();
    expect(text).not.toContain("missing_permission");
    return text;
  };

  const firstRun = await read();
  view = googleFirstRunPartial("healthy", ["missing_permission"]);
  const laterRun = await read();
  view = googleFirstRunPartial("never_run", []);
  const noReasonRecorded = await read();

  expect(firstRun).toBe(laterRun);
  expect(firstRun).not.toBe(noReasonRecorded);
});

test("before any framework is active the view says so and links to Frameworks once, and the connectors stay listed", async ({ page }) => {
  await mockSession(page, complianceManager);
  const view = nothingConnected();
  await mockConnectorCoverage(page, {
    ...view,
    frameworks: [],
    connectors: view.connectors.map((connector) => ({
      ...connector, manualWithout: [], tests: connector.tests.map((test) => ({ ...test, requirements: [] })),
    })),
  });
  await page.goto("/connector-coverage");
  const frameworks = page.getByRole("region", { name: "Frameworks" });
  await expect(frameworks.getByRole("heading", { name: "No framework is active" })).toBeVisible();
  await expect(frameworks.getByRole("link")).toHaveCount(1);
  await expect(frameworks.getByRole("link")).toHaveAttribute("href", "/frameworks");
  await expect(frameworks).not.toContainText(COUNTING_RULE);
  await expect(connectorRow(page, "GitHub")).toBeVisible();
  await expect(connectorRow(page, "Google Workspace")).toBeVisible();

  await page.goto("/connector-coverage?connector=github");
  const panel = page.getByRole("dialog", { name: "GitHub" });
  await expect(panel.getByText("No framework is active.")).toBeVisible();
  await expect(panel.getByRole("region", { name: "Stays manual without this connector" })).toHaveCount(0);
});

test("a link that names no connector, or two, opens no panel", async ({ page }) => {
  await mockSession(page);
  await mockConnectorCoverage(page);
  for (const search of [
    "?connector=aws",
    "?connector=github&connector=google_workspace",
    "?peek=connector%3Aaws",
    "?peek=test%3Agithub",
    "?peek=connector%3Agithub&peek=connector%3Agoogle_workspace",
  ]) {
    await page.goto(`/connector-coverage${search}`);
    await expect(heading(page)).toBeVisible();
    await expect(page.getByRole("region", { name: "Frameworks" })).toBeVisible();
    await expect(page.getByRole("dialog")).toHaveCount(0);
  }
});

test("requirement automated tests collapse unconnected sources into a summary line and show Needs attention for a failing connected one", async ({ page }) => {
  await page.route("**/api/**", (route) => route.fulfill({ status: 503, json: { error: "not_mocked" } }));
  await mockSession(page);
  await mockPacks(page);
  await mockRequirements(page);
  await mockConnectorCoverage(page, githubNotCounted("failing"));

  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.8.5");
  const unconnectedTests = page.getByRole("region", { name: "Automated tests" });
  await expect(unconnectedTests).toContainText("1 test available from 1 unconnected connector");
  await expect(unconnectedTests.getByRole("link", { name: "View in Connector coverage" })).toHaveAttribute(
    "href",
    "/connectors/coverage?connector=google_workspace",
  );
  await expect(unconnectedTests.locator('[data-status-form="attention"]')).toHaveCount(0);

  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.8.32");
  const failingTests = page.getByRole("region", { name: "Automated tests" });
  await expect(failingTests.locator('[data-status-tone="error"]', { hasText: "Needs attention" })).toBeVisible();
  await expect(failingTests.locator('[data-status-form="plain"]')).toHaveCount(0);
});

test("a failed read keeps the page with a retry, and the retry reads again", async ({ page }) => {
  await mockSession(page);
  let reads = 0;
  await page.route(/\/api\/connector-coverage(?:\?|$)/, (route) => {
    reads += 1;
    return reads === 1 ? route.fulfill({ status: 400, json: { error: "invalid" } }) : route.fulfill({ json: coverage() });
  });
  await page.goto("/connector-coverage");
  const main = page.getByRole("main");
  const failureAlert = main.getByRole("alert").filter({ hasText: "Could not load connector coverage" });
  await expect(failureAlert.getByText("Could not load connector coverage", { exact: true })).toBeVisible();
  await expect(main.getByRole("button", { name: /dismiss|close/i })).toHaveCount(0);
  await main.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(page.getByRole("region", { name: "Frameworks" }).getByRole("link", { name: "SOC 2", exact: true })).toBeVisible();
  expect(reads).toBe(2);
});

test("an ended session asks for sign-in again", async ({ page }) => {
  await mockSession(page);
  await page.route(/\/api\/connector-coverage(?:\?|$)/, (route) => route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
  await page.goto("/connector-coverage");
  await expect(page.getByRole("heading", { name: "Sign in to see connector coverage" })).toBeVisible();
});

test("a reviewer or tester cannot open the view and it reads nothing", async ({ page }) => {
  for (const access of [reviewer, tester] as const) {
    await page.unrouteAll({ behavior: "wait" });
    await mockSession(page, access);
    const reads = await mockConnectorCoverage(page);
    await page.goto("/connector-coverage");
    await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
    await expect(page.getByRole("link", { name: "Connector coverage" })).toHaveCount(0);
    expect(reads.count).toBe(0);
  }
});

test("the operator's navigation lists the view", async ({ page }) => {
  await mockSession(page);
  await mockConnectorCoverage(page);
  await page.goto("/connector-coverage");
  await expect(page.getByRole("main").getByRole("link", { name: "Connector coverage", exact: true })).toHaveAttribute("href", "/connectors/coverage");
  await expect(page.getByRole("link", { name: "Connectors", exact: true }).first())
    .toHaveAttribute("href", "/connectors");
});
