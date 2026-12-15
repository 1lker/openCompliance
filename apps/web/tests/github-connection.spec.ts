import { expect, test } from "@playwright/test";
import { scanAccessibility } from "./support/accessibility";
import { connector, disconnected, routeInventory } from "./support/connectorInventory";
import { routeChecks } from "./support/checkRoutes";
import {
  decisionsPath,
  notCovered,
  reportOf,
  repository,
  routeOperatorSession,
  routeRepositories,
  scope,
  selected,
  settingsTestsPath,
} from "./support/githubRepositories";
import { expectNotSetUp } from "./support/notSetUp";
import { routeQuietGitHubRegions } from "./support/githubPage";
import { dismissToasts, expectOneToastOnly } from "./support/toast";

const connectionPath = "**/api/connectors/github";
const capturePath = `${connectionPath}/capture`;
const verificationPath = `${connectionPath}/verify`;
const windowPath = `${connectionPath}/window`;
const scopeEntriesPath = /\/api\/program\/scope(?:\?|$)/;

const configuredConnection = {
  workspaceId: "example",
  memberId: "operator",
  configured: true,
  repository: "example/dispatch",
};

const checkpoint = "2026-11-02T00:00:00Z";
const completeWindow = {
  from: "2026-11-01T00:00:00Z",
  until: checkpoint,
  recordedAt: "2026-11-02T08:10:00Z",
  complete: true,
  reason: null,
};

const operatorAccess = { workspaceId: "example", memberId: "operator", role: "operator" } as const;

const reachable = {
  workspaceId: "example",
  memberId: "operator",
  reachability: "reachable",
};

// These specs cover the connection, capture and verification; the repositories have their own spec.
test.beforeEach(async ({ page }) => {
  await routeRepositories(page, () => reportOf([]));
  await routeOperatorSession(page);
  await routeQuietGitHubRegions(page, () => scope);
});

test("records one scoped pull request and opens its exact evidence", { tag: "@narrow" }, async ({ page }) => {
  await page.route(connectionPath, (route) => route.fulfill({
    json: { workspaceId: "example", memberId: "operator", configured: true, repository: "example/dispatch" },
  }));
  await page.route(capturePath, async (route) => {
    expect(route.request().method()).toBe("POST");
    expect(route.request().postDataJSON()).toEqual({ workspaceId: "example", pullRequest: 42 });
    await route.fulfill({ json: { checkId: "github-approval-example", outcome: "passed" } });
  });
  await routeChecks(page, (route) => route.fulfill({ json: { checks: [], access: null } }));

  await page.goto("/?view=github");
  const number = page.getByLabel("Pull request number");
  const submit = page.getByRole("button", { name: "Record pull request" });
  await expect(page.getByText("example/dispatch")).toBeVisible();
  for (const invalid of ["0", "1.5", "4294967296"]) {
    await number.fill(invalid);
    await expect(submit).toBeDisabled();
  }
  await number.fill("42");
  await expect(submit).toBeEnabled();
  const accessibility = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);
  await number.press("Enter");
  await expect(page).toHaveURL(/\/evidence\?check=github-approval-example$/);
});

test("clears the capture form when workspace permissions change", async ({ page }) => {
  await page.route(connectionPath, (route) => route.fulfill({
    json: { workspaceId: "example", memberId: "operator", configured: true, repository: "example/dispatch" },
  }));
  await page.route(capturePath, (route) => route.fulfill({ status: 403 }));

  await page.goto("/?view=github");
  await page.getByLabel("Pull request number").fill("42");
  await page.getByRole("button", { name: "Record pull request" }).click();
  await expect(page.getByRole("heading", { level: 2, name: "View unavailable" })).toBeVisible();
  await expect(page.getByText("example/dispatch")).toHaveCount(0);
  await expect(page.getByLabel("Pull request number")).toHaveCount(0);
});

test("keeps the capture form on unchanged refresh and cancels it when access is revoked", async ({ page }) => {
  await page.clock.install();
  let allowed = true;
  let releaseCapture!: () => void;
  let captureSettled!: () => void;
  const heldCapture = new Promise<void>((resolve) => { releaseCapture = resolve; });
  const completedCapture = new Promise<void>((resolve) => { captureSettled = resolve; });

  await page.route(connectionPath, (route) => allowed
    ? route.fulfill({ json: { workspaceId: "example", memberId: "operator", configured: true, repository: "example/dispatch" } })
    : route.fulfill({ status: 403 }));
  await page.route(capturePath, async (route) => {
    await heldCapture;
    try {
      await route.fulfill({ json: { checkId: "stale-capture", outcome: "passed" } });
    } finally {
      captureSettled();
    }
  });

  try {
    await page.goto("/?view=github");
    const number = page.getByLabel("Pull request number");
    await number.fill("42");
    await expect(number).toBeFocused();

    const intervalRefresh = page.waitForResponse(connectionPath);
    await page.clock.fastForward(15_000);
    expect((await intervalRefresh).status()).toBe(200);
    await expect(number).toBeFocused();
    await expect(number).toHaveValue("42");

    const focusRefresh = page.waitForResponse(connectionPath);
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    expect((await focusRefresh).status()).toBe(200);
    await expect(number).toBeFocused();
    await expect(number).toHaveValue("42");

    const started = page.waitForRequest(capturePath);
    await number.press("Enter");
    await started;

    const canceled = page.waitForEvent("requestfailed", (request) => request.url().endsWith("/capture"));
    allowed = false;
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await expect(page.getByRole("heading", { level: 2, name: "View unavailable" })).toBeVisible();
    await expect(page.getByText("example/dispatch")).toHaveCount(0);
    await expect(number).toHaveCount(0);
    await canceled;

    releaseCapture();
    await completedCapture;
    await expect(page).toHaveURL(/\/github$/);
    await expect(page.getByRole("heading", { level: 2, name: "View unavailable" })).toBeVisible();
  } finally {
    releaseCapture();
  }
});

test("verifies repository reachability and displays complete, incomplete and never-run coverage", async ({ page }) => {
  let calls = 0;
  await page.route(connectionPath, (route) => route.fulfill({ json: configuredConnection }));
  await page.route(verificationPath, (route) => {
    expect(route.request().method()).toBe("POST");
    expect(route.request().postDataJSON()).toEqual({ workspaceId: "example", memberId: "operator" });
    calls += 1;
    const coverage = [
      { checkpoint, lastWindow: completeWindow },
      {
        checkpoint,
        lastWindow: {
          from: checkpoint,
          until: "2026-11-03T00:00:00Z",
          recordedAt: "2026-11-03T08:10:00Z",
          complete: false,
          reason: "source_scope_unavailable",
        },
      },
      { checkpoint: null, lastWindow: null },
    ][calls - 1];
    return route.fulfill({ json: { ...reachable, coverage } });
  });

  await page.goto("/?view=github");
  const panel = page.getByRole("region", { name: "Connection verification" });
  const verify = panel.getByRole("button", { name: "Verify connection" });
  await expect(verify).toBeEnabled();
  expect(calls).toBe(0);

  await verify.click();
  await expectOneToastOnly(page);
  // The toast only confirms the check; that the repository is reachable stays in the panel.
  await dismissToasts(page);
  await expect(panel.getByText("Connection", { exact: true })).toBeVisible();
  await expect(panel.getByText("Last complete checkpoint")).toBeVisible();
  await expect(panel.getByText("Complete", { exact: true })).toBeVisible();
  await expect(panel.locator(`time[datetime="${checkpoint}"]`)).toHaveCount(2);
  await expect(panel.locator(`time[datetime="${completeWindow.recordedAt}"]`)).toBeVisible();
  const accessibility = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);

  await verify.click();
  await expect(panel.getByText("Incomplete", { exact: true })).toBeVisible();
  await expect(panel.getByText("The GitHub App could not verify access to the configured repository with the required read permissions.")).toBeVisible();
  await expect(panel.locator(`time[datetime="${checkpoint}"]`)).toHaveCount(2);
  await expect(panel.locator('time[datetime="2026-11-03T08:10:00Z"]')).toBeVisible();

  await verify.click();
  await expect(panel.getByText("No complete checkpoint recorded.")).toBeVisible();
  await expect(panel.getByText("No collection window has been recorded.")).toBeVisible();
  await expect(panel.locator("time")).toHaveCount(0);
});

test("omits verification for an unconfigured connector", async ({ page }) => {
  await page.route(connectionPath, (route) => route.fulfill({
    json: { workspaceId: "example", memberId: "operator", configured: false },
  }));
  await page.goto("/?view=github");
  await expectNotSetUp(page.getByRole("group", { name: "GitHub" }), { isOperator: true });
  await expect(page.getByRole("button", { name: "Verify connection" })).toHaveCount(0);
});

test("sends a refused verification through the workspace's own sign-in and refusal path", async ({ page }) => {
  let status = 401;
  await page.route(connectionPath, (route) => route.fulfill({ json: configuredConnection }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(verificationPath, (route) => route.fulfill({ status }));

  await page.goto("/?view=github");
  await page.getByRole("button", { name: "Verify connection" }).click();
  await expect(page.getByLabel("Sign-in link or code")).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Workspace navigation", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Verify connection" })).toHaveCount(0);

  status = 403;
  await page.reload();
  await page.getByRole("button", { name: "Verify connection" }).click();
  await expect(page.getByRole("heading", { level: 2, name: "View unavailable" })).toBeVisible();
  await expect(page.getByText(configuredConnection.repository)).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Verify connection" })).toHaveCount(0);
});

test("withholds mismatched verification data and displays only safe provider errors", async ({ page }) => {
  const responses = [
    { json: { ...reachable, coverage: { checkpoint, lastWindow: completeWindow } } },
    { json: { ...reachable, memberId: "different-operator", coverage: { checkpoint, lastWindow: completeWindow } } },
    { status: 502, json: { error: "source_authentication_failed", detail: "private-provider-detail" } },
    { status: 502, json: { error: "unrecognized-private-provider-detail" } },
    { status: 429 },
  ];
  await page.route(connectionPath, (route) => route.fulfill({ json: configuredConnection }));
  await page.route(verificationPath, (route) => route.fulfill(responses.shift()));
  await page.goto("/?view=github");
  const panel = page.getByRole("region", { name: "Connection verification" });
  const verify = panel.getByRole("button", { name: "Verify connection" });
  await verify.click();
  await expect(panel.getByText("Last complete checkpoint")).toBeVisible();

  await verify.click();
  await expect(panel.getByRole("alert")).toContainText("GitHub connection could not be verified");
  await expect(panel.getByText("Last complete checkpoint")).toHaveCount(0);
  await expect(panel.getByText("different-operator")).toHaveCount(0);

  await verify.click();
  await expect(panel.getByRole("alert")).toContainText("GitHub App authentication failed.");
  await expect(panel.getByText(/private-provider-detail/)).toHaveCount(0);

  await verify.click();
  await expect(panel.getByRole("alert")).toContainText("GitHub could not verify the configured repository.");
  await expect(panel.getByText(/private-provider-detail/)).toHaveCount(0);

  await verify.click();
  await expect(panel.getByRole("alert")).toContainText("GitHub rate limited the verification.");
});

test("cancels a held verification when the configured operator changes", async ({ page }) => {
  let connection = configuredConnection;
  let releaseVerification!: () => void;
  let finishVerification!: () => void;
  const heldVerification = new Promise<void>((resolve) => { releaseVerification = resolve; });
  const finishedVerification = new Promise<void>((resolve) => { finishVerification = resolve; });

  await page.route(connectionPath, (route) => route.fulfill({ json: connection }));
  // Nothing is decided for either operator, so the configured repository stays in the header.
  await routeRepositories(page, () => ({ ...reportOf([]), memberId: connection.memberId }));
  await page.route(verificationPath, async (route) => {
    const requested = route.request().postDataJSON();
    if (requested.memberId === "replacement") {
      expect(requested).toEqual({ workspaceId: "example", memberId: "replacement" });
      await route.fulfill({
        json: { ...reachable, memberId: "replacement", coverage: { checkpoint: null, lastWindow: null } },
      });
      return;
    }
    expect(requested).toEqual({ workspaceId: "example", memberId: "operator" });
    await heldVerification;
    try {
      await route.fulfill({ json: { ...reachable, coverage: { checkpoint, lastWindow: completeWindow } } });
    } finally {
      finishVerification();
    }
  });

  try {
    await page.goto("/?view=github");
    const panel = page.getByRole("region", { name: "Connection verification" });
    const verify = panel.getByRole("button", { name: "Verify connection" });
    const started = page.waitForRequest(verificationPath);
    await verify.click();
    await started;

    const canceled = page.waitForEvent("requestfailed", (request) => request.url().endsWith("/verify"));
    connection = { ...configuredConnection, memberId: "replacement", repository: "example/replacement" };
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await expect(page.getByText("example/replacement")).toBeVisible();
    await canceled;

    releaseVerification();
    await finishedVerification;
    await expect(panel.getByText("Last complete checkpoint")).toHaveCount(0);
    await expect(panel.getByRole("alert")).toHaveCount(0);
    await verify.click();
    await expect(panel.getByText("No collection window has been recorded.")).toBeVisible();
    await expect(panel.locator(`time[datetime="${checkpoint}"]`)).toHaveCount(0);
  } finally {
    releaseVerification();
  }
});

test("hides prior verification when the workspace session changes ahead of the connector lookup", async ({ page }) => {
  let access = { workspaceId: "example", memberId: "operator", role: "operator" };
  let releaseLookup!: () => void;
  const heldLookup = new Promise<void>((resolve) => { releaseLookup = resolve; });

  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route(connectionPath, async (route) => {
    if (access.memberId === "operator") {
      await route.fulfill({ json: configuredConnection });
      return;
    }
    await heldLookup;
    await route.fulfill({
      json: { ...configuredConnection, workspaceId: access.workspaceId, memberId: access.memberId, repository: "example/replacement" },
    }).catch(() => undefined);
  });
  await page.route(verificationPath, (route) => route.fulfill({
    json: { ...reachable, coverage: { checkpoint, lastWindow: completeWindow } },
  }));
  await routeRepositories(page, () => ({ ...reportOf([]), workspaceId: access.workspaceId, memberId: access.memberId }));
  await routeQuietGitHubRegions(page, () => access);

  try {
    await page.goto("/?view=github");
    const panel = page.getByRole("region", { name: "Connection verification" });
    await panel.getByRole("button", { name: "Verify connection" }).click();
    await expect(panel.locator(`time[datetime="${checkpoint}"]`)).toHaveCount(2);

    access = { workspaceId: "replacement-workspace", memberId: "replacement", role: "operator" };
    const lookup = page.waitForRequest(connectionPath);
    const session = page.waitForResponse(async (response) =>
      new URL(response.url()).pathname === "/api/session" && response.ok()
      && (await response.json()).memberId === "replacement");
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await Promise.all([lookup, session]);

    await expect(panel).toHaveCount(0);
    await expect(page.locator(`time[datetime="${checkpoint}"]`)).toHaveCount(0);

    releaseLookup();
    await expect(page.getByText("example/replacement")).toBeVisible();
    await expect(panel.getByRole("button", { name: "Verify connection" })).toBeVisible();
    await expect(panel.getByText("Last complete checkpoint")).toHaveCount(0);
  } finally {
    releaseLookup();
  }
});

for (const [reason, item] of [
  ["disconnected", disconnected("github")],
  ["its configured repository is not selected", connector("github", {
    resources: ["example/other"],
    collectedResource: { resource: "example/dispatch", selected: false },
    nextRunAt: null,
  })],
] as const) {
  test(`turns off collection and links to Connectors when ${reason}`, async ({ page }) => {
    await page.clock.setFixedTime(new Date("2026-12-02T12:00:00Z"));
    await page.route(connectionPath, (route) => route.fulfill({ json: configuredConnection }));
    const reads = await routeInventory(page, operatorAccess, () => [item]);

    await page.goto("/?view=github");
    const link = page.getByRole("link", { name: "Open Connectors" });
    await expect(link).toHaveAttribute("href", "/connectors");
    const notice = page.getByRole("status").filter({ has: link });
    await expect(notice).toBeVisible();
    if (item.disconnected) {
      await expect(notice).toContainText(item.disconnected.by.displayName);
      await expect(notice.locator(`time[datetime="${item.disconnected.at}"]`)).toHaveCount(1);
    }

    await page.getByLabel("Pull request number").fill("42");
    await expect(page.getByRole("button", { name: "Record pull request" })).toBeDisabled();
    await page.getByLabel("From date (UTC, inclusive)").fill("2026-11-24");
    await page.getByLabel("Until date (UTC, exclusive)").fill("2026-11-25");
    await expect(page.getByRole("button", { name: "Collect date window" })).toBeDisabled();
    if (item.disconnected) {
      await expect(page.getByRole("button", { name: "Verify connection" })).toBeDisabled();
    } else {
      await expect(page.getByRole("button", { name: "Verify connection" })).toBeEnabled();
    }
    expect(reads()).toBe(1);
    const accessibility = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
    expect(accessibility.violations.map(({ id }) => id)).toEqual([]);
  });
}

test("keeps collection on and shows no notice while the connector collects", async ({ page }) => {
  await page.route(connectionPath, (route) => route.fulfill({ json: configuredConnection }));
  await routeInventory(page, operatorAccess, () => [connector("github")]);
  await page.goto("/?view=github");
  await page.getByLabel("Pull request number").fill("42");
  await expect(page.getByRole("button", { name: "Record pull request" })).toBeEnabled();
  await expect(page.getByRole("link", { name: "Open Connectors" })).toHaveCount(0);
});

test("explains each refusal to record a pull request instead of the generic failure", async ({ page }) => {
  const responses = [
    { status: 409, json: { error: "connector_disconnected" } },
    { status: 409, json: { error: "connector_repository_not_selected" } },
    { status: 500 },
  ];
  await page.route(connectionPath, (route) => route.fulfill({ json: configuredConnection }));
  await page.route(capturePath, (route) => route.fulfill(responses.shift()));
  await page.goto("/?view=github");
  await page.getByLabel("Pull request number").fill("42");
  const messages: string[] = [];
  for (let attempt = 0; attempt < 3; attempt += 1) {
    await Promise.all([
      page.waitForResponse(capturePath),
      page.getByRole("button", { name: "Record pull request" }).click(),
    ]);
    const alert = page.getByRole("alert").filter({ hasText: /\S/ });
    await expect(alert).toHaveCount(1);
    messages.push(await alert.innerText());
  }
  expect(new Set(messages).size).toBe(3);
});

test("shows the page header description, a Connectors breadcrumb without a loose back link, and a concise not-set-up block", async ({ page }) => {
  await page.route(connectionPath, (route) => route.fulfill({
    json: { workspaceId: "example", memberId: "operator", configured: false },
  }));
  await routeInventory(page, operatorAccess, () => []);
  await page.goto("/?view=github");

  const header = page.locator("header").filter({ has: page.getByRole("heading", { level: 1, name: "GitHub", exact: true }) });
  await expect(header).toBeVisible();
  await expect(header.getByRole("button", { name: "Create GitHub App" })).toBeVisible();
  // The description is the header text that follows the title and is neither a link, a button nor a menu.
  const headerText = await header.evaluate((element) => {
    const h1 = element.querySelector("h1");
    if (!h1) return "";
    const lines: string[] = [];
    const walker = document.createTreeWalker(element, NodeFilter.SHOW_TEXT);
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      const text = node.textContent?.trim() ?? "";
      const following = Boolean(h1.compareDocumentPosition(node) & Node.DOCUMENT_POSITION_FOLLOWING);
      if (text && following && !h1.contains(node) && !node.parentElement?.closest("nav, a, button, [role='menu']")) lines.push(text);
    }
    return lines.join(" ");
  });
  expect(headerText.length).toBeGreaterThan(0);
  expect(headerText).toMatch(/GitHub/i);
  expect(headerText).toMatch(/\.$/);

  await expect(page.getByRole("link", { name: "Back to evidence" })).toHaveCount(0);
  const breadcrumb = page.getByRole("navigation", { name: "Page location", exact: true });
  const connectorsCrumb = breadcrumb.getByRole("link", { name: "Connectors", exact: true });
  await expect(connectorsCrumb).toHaveAttribute("href", "/connectors");
  const precedesHeading = await breadcrumb.evaluate((nav) => {
    const h1 = document.querySelector("h1");
    return h1 !== null && Boolean(nav.compareDocumentPosition(h1) & Node.DOCUMENT_POSITION_FOLLOWING);
  });
  expect(precedesHeading).toBe(true);

  const notSetUp = page.getByRole("group", { name: "GitHub" });
  await expectNotSetUp(notSetUp, { isOperator: true });
  // The page title names the capability, so the block starts with its status and repeats no name.
  await expect(notSetUp).toHaveText(/^Not connected/);
  const consequence = await notSetUp.getByText(/cannot be tested/i).innerText();
  expect(consequence.trim().split(/[.!?]+/).filter((part) => part.trim().length > 0)).toHaveLength(1);

  await connectorsCrumb.click();
  await expect(page).toHaveURL(/\/connectors$/);
});

test("offers header run and menu actions, disconnects after confirmation, and refreshes health after verification", async ({ page }) => {
  let item = connector("github", {
    health: "unchecked",
    healthReason: null,
    lastCompleteRunAt: null,
    lastRunCoverage: null,
  });
  await page.route(connectionPath, (route) => route.fulfill({
    json: { workspaceId: "example", memberId: "operator", configured: true },
  }));
  await routeInventory(page, operatorAccess, () => [item]);
  await page.route(verificationPath, (route) => {
    item = connector("github", {
      health: "healthy",
      healthReason: null,
      lastCompleteRunAt: null,
      lastRunCoverage: null,
    });
    return route.fulfill({ json: { ...reachable, coverage: { checkpoint: null, lastWindow: null } } });
  });
  await page.route("**/api/connectors/inventory/github/disconnect", (route) => {
    item = disconnected("github");
    return route.fulfill({ json: { access: operatorAccess, connector: item } });
  });

  await page.goto("/?view=github");
  const header = page.locator("header").filter({ has: page.getByRole("heading", { level: 1, name: "GitHub", exact: true }) });
  await expect(header.getByRole("button", { name: "Run now" })).toBeVisible();

  const connectionFact = page.locator("dt", { hasText: /^Connection$/ }).first().locator("xpath=following-sibling::dd[1]");
  await expect(connectionFact).toContainText("Not checked yet");
  await page.getByRole("region", { name: "Connection verification" })
    .getByRole("button", { name: "Verify connection" })
    .click();
  await expect(connectionFact).toContainText("Verified");

  await header.getByRole("button", { name: "More GitHub connection actions" }).click();
  await expect(page.getByRole("menuitem", { name: "Open Workspace settings" })).toBeVisible();
  await page.getByRole("menuitem", { name: "Disconnect" }).click();
  const confirm = page.getByRole("alertdialog", { name: "Disconnect GitHub?" });
  await expect(confirm).toBeVisible();
  await confirm.getByRole("button", { name: "Disconnect" }).click();
  await expect(confirm).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Open Connectors" })).toBeVisible();
});

test("disables Run tests, Verify connection and Verify repositories while disconnected", async ({ page }) => {
  await page.clock.setFixedTime(new Date("2026-12-05T12:00:00Z"));
  await page.route(connectionPath, (route) => route.fulfill({ json: { ...scope, configured: true } }));
  await routeInventory(page, operatorAccess, () => [disconnected("github")]);
  await routeRepositories(page, () => reportOf([selected("101", "example/billing")]));
  await page.route(settingsTestsPath, (route) => route.fulfill({
    json: {
      ...scope,
      installationId: "2",
      repositories: [{ targetId: "101", name: "example/billing", tests: [] }],
      organization: null,
      missingPermissions: [],
      lastRunAt: "2026-12-04T09:00:00Z",
    },
  }));

  await page.goto("/?view=github");
  await expect(page.getByRole("link", { name: "Open Connectors" })).toBeVisible();

  const header = page.locator("header").filter({ has: page.getByRole("heading", { level: 1, name: "GitHub", exact: true }) });
  const repositoriesRegion = page.getByRole("region", { name: "Repositories", exact: true });
  const testsRegion = page.getByRole("region", { name: "Repository settings tests" });
  const verificationRegion = page.getByRole("region", { name: "Connection verification" });

  await expect(repositoriesRegion.getByText("example/billing")).toBeVisible();
  await expect(testsRegion.getByText("example/billing")).toBeVisible();

  await expect(header.getByRole("button", { name: "Run again" })).toBeDisabled();
  await expect(testsRegion.getByRole("button", { name: "Run tests" })).toBeDisabled();
  await expect(repositoriesRegion.getByRole("button", { name: "Verify repositories" })).toBeDisabled();
  await expect(verificationRegion.getByRole("button", { name: "Verify connection" })).toBeDisabled();

  await page.getByLabel("Pull request number").fill("42");
  await expect(page.getByRole("button", { name: "Record pull request" })).toBeDisabled();
  await page.getByLabel("From date (UTC, inclusive)").fill("2026-11-24");
  await page.getByLabel("Until date (UTC, exclusive)").fill("2026-11-25");
  await expect(page.getByRole("button", { name: "Collect date window" })).toBeDisabled();
});

test("updates Connection health after Collect date window and Next run after schedule change", async ({ page }) => {
  await page.clock.setFixedTime(new Date("2026-12-02T12:00:00Z"));
  let item = connector("github", {
    health: "degraded",
    healthReason: "rate_limit",
    nextRunAt: "2026-12-02T15:00:00Z",
    lastCompleteRunAt: "2026-12-02T08:00:00Z",
  });
  await page.route(connectionPath, (route) => route.fulfill({ json: configuredConnection }));
  await routeInventory(page, operatorAccess, () => [item]);
  await routeRepositories(page, () => reportOf([selected("101", "example/dispatch")]));
  await page.route(settingsTestsPath, (route) => route.fulfill({
    json: {
      ...scope,
      installationId: "2",
      repositories: [],
      organization: null,
      missingPermissions: [],
      lastRunAt: null,
    },
  }));
  await page.route(windowPath, (route) => {
    item = { ...item, health: "healthy", healthReason: null };
    return route.fulfill({ json: { status: "complete", checkpoint: "2026-11-25T00:00:00Z", captured: 1 } });
  });

  await page.goto("/?view=github");
  const connectionFact = page.locator("dt", { hasText: /^Connection$/ }).first().locator("xpath=following-sibling::dd[1]");
  const nextRunFact = page.locator("dt", { hasText: /^Next run$/ }).first().locator("xpath=following-sibling::dd[1]");

  await expect(connectionFact).toContainText("Needs attention");
  await expect(connectionFact).toContainText("Rate limited");
  await expect(nextRunFact.locator('time[datetime="2026-12-02T15:00:00Z"]')).toBeVisible();

  await page.getByLabel("From date (UTC, inclusive)").fill("2026-11-24");
  await page.getByLabel("Until date (UTC, exclusive)").fill("2026-11-25");
  await page.getByRole("button", { name: "Collect date window" }).click();
  await expect(page.getByText("Collection complete", { exact: true })).toBeVisible();
  await expect(connectionFact).toContainText("Verified", { timeout: 4_000 });

  await expect(nextRunFact.locator('time[datetime="2026-12-02T15:00:00Z"]')).toBeVisible();
  item = { ...item, nextRunAt: "2026-12-02T18:00:00Z" };
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(nextRunFact.locator('time[datetime="2026-12-02T18:00:00Z"]')).toBeVisible();
});

test("reloads settings tests immediately after selecting the first repository", async ({ page }) => {
  const sandbox = repository("104", "example/sandbox");
  let repositoriesReport = reportOf([sandbox], [notCovered(sandbox, "undecided")]);
  let testsReport = {
    ...scope,
    installationId: "2",
    repositories: [] as { targetId: string; name: string; tests: never[] }[],
    organization: null,
    missingPermissions: [],
    lastRunAt: null,
  };

  await page.route(connectionPath, (route) => route.fulfill({ json: { ...scope, configured: true } }));
  await routeInventory(page, operatorAccess, () => [
    connector("github", { lastCompleteRunAt: null, lastRunCoverage: null }),
  ]);
  await page.route(scopeEntriesPath, (route) => route.fulfill({
    json: {
      access: operatorAccess,
      entries: [{
        id: "20",
        kind: "system",
        name: "Payments API",
        description: "Payments API",
        createdAt: "2026-12-01T10:00:00Z",
        createdByMemberId: "operator",
      }],
      nextBefore: null,
    },
  }));
  await routeRepositories(page, () => repositoriesReport);
  await page.route(settingsTestsPath, (route) => route.fulfill({ json: testsReport }));
  await page.route(decisionsPath, (route) => {
    repositoriesReport = reportOf([
      selected("104", "example/sandbox", { scopeEntry: { id: "20", name: "Payments API" } }),
    ]);
    testsReport = {
      ...testsReport,
      repositories: [{ targetId: "104", name: "example/sandbox", tests: [] }],
    };
    return route.fulfill({ json: repositoriesReport });
  });

  await page.goto("/?view=github");
  const header = page.locator("header").filter({ has: page.getByRole("heading", { level: 1, name: "GitHub", exact: true }) });
  const testsRegion = page.getByRole("region", { name: "Repository settings tests" });
  const repositoriesFact = page.locator("dt", { hasText: /^Repositories$/ }).first().locator("xpath=following-sibling::dd[1]");

  await expect(testsRegion.getByRole("heading", { name: "No repository selected" })).toBeVisible();
  await expect(header.getByRole("button", { name: "Run now" })).toBeDisabled();
  await expect(testsRegion.getByRole("button", { name: "Run tests" })).toBeDisabled();

  await page.getByRole("region", { name: "Not covered", exact: true })
    .getByRole("button", { name: "Decide example/sandbox" })
    .click();
  const drawer = page.getByRole("dialog", { name: "Decide repository" });
  await drawer.getByRole("radio", { name: /Select this repository/ }).check();
  await drawer.getByRole("combobox", { name: /^Program scope entry/ }).click();
  await page.getByRole("option", { name: /^Payments API/ }).click();
  await drawer.getByRole("button", { name: "Select repository" }).click();
  await expect(drawer).toBeHidden();

  await expect(repositoriesFact).toContainText("1 selected");
  await expect(header.getByRole("button", { name: "Run now" })).toBeEnabled();
  await expect(testsRegion.getByRole("button", { name: "Run tests" })).toBeEnabled();
  await expect(testsRegion.getByText("example/sandbox")).toBeVisible();
  await expect(testsRegion.getByRole("heading", { name: "No repository selected" })).toHaveCount(0);
});

test("keeps the loaded page and typed capture input with a refresh notice when background revalidation fails, and recovers on Retry", async ({ page }) => {
  let failConnection = true;
  await page.route(connectionPath, (route) =>
    failConnection
      ? route.fulfill({ status: 500, json: { error: "internal_error" } })
      : route.fulfill({ json: configuredConnection }),
  );

  // Initial load failure renders PageFailure kind="load" with Retry and recovers when Retry succeeds.
  await page.goto("/?view=github");
  const main = page.getByRole("main");
  // The load failure's banner, not the empty live regions the date inputs of Collect date window keep once the page is up.
  const loadAlert = main.getByRole("alert").filter({ hasText: /\S/ });
  await expect(loadAlert).toBeVisible();
  const loadRetry = main.getByRole("button", { name: "Retry", exact: true });
  await expect(loadRetry).toBeVisible();

  failConnection = false;
  await Promise.all([
    page.waitForResponse((res) => res.url().endsWith("/api/connectors/github") && res.status() === 200),
    loadRetry.click(),
  ]);
  await expect(loadAlert).toHaveCount(0);
  await expect(page.getByText("example/dispatch")).toBeVisible();

  // Type into Single pull request, then fail a background revalidation on window focus.
  const number = page.getByLabel("Pull request number");
  await number.fill("42");
  await expect(number).toBeFocused();

  failConnection = true;
  await Promise.all([
    page.waitForResponse((res) => res.url().endsWith("/api/connectors/github") && res.status() === 500),
    page.evaluate(() => window.dispatchEvent(new Event("focus"))),
  ]);

  const refreshNotice = main.getByRole("status").filter({ has: page.locator("time") });
  await expect(refreshNotice).toBeVisible();
  await expect(refreshNotice.locator("time")).toHaveCount(1);
  const refreshRetry = refreshNotice.getByRole("button", { name: "Retry", exact: true });
  await expect(refreshRetry).toBeVisible();
  await expect(main.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(0);
  await expect(main.getByRole("heading", { level: 2, name: "Could not load GitHub connection" })).toHaveCount(0);
  await expect(page.getByText("example/dispatch")).toBeVisible();
  await expect(number).toBeVisible();
  await expect(number).toHaveValue("42");
  await expect(number).toBeFocused();

  // Retry clears the refresh notice without resetting the mounted view or typed input.
  failConnection = false;
  await Promise.all([
    page.waitForResponse((res) => res.url().endsWith("/api/connectors/github") && res.status() === 200),
    refreshRetry.click(),
  ]);
  await expect(refreshNotice).toHaveCount(0);
  await expect(page.getByText("example/dispatch")).toBeVisible();
  await expect(number).toHaveValue("42");
});
