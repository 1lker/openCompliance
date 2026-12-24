import { expect, test } from "@playwright/test";
import { scanAccessibility } from "./support/accessibility";
import { connector, disconnected, routeInventory } from "./support/connectorInventory";
import { routeChecks } from "./support/checkRoutes";
import {
  reportOf,
  routeOperatorSession,
  routeRepositories,
  scope,
} from "./support/githubRepositories";
import { routeQuietGitHubRegions } from "./support/githubPage";

const connectionPath = "**/api/connectors/github";
const capturePath = `${connectionPath}/capture`;
const verificationPath = `${connectionPath}/verify`;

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
  await expect(page.getByText("example/dispatch")).toBeVisible();
  await page.getByRole("button", { name: "More GitHub connection actions" }).click();
  await page.getByRole("menuitem", { name: "Record pull request" }).click();
  const drawer = page.getByRole("dialog", { name: "Single pull request" });
  const number = drawer.getByLabel(/^Pull request number/i);
  const submit = drawer.getByRole("button", { name: "Record pull request" });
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

  const connectionFact = page.getByRole("region", { name: "Connection", exact: true })
    .locator("dt", { hasText: /^Connection$/ }).locator("xpath=following-sibling::dd[1]");
  await expect(connectionFact).toContainText("Not checked yet");
  await header.getByRole("button", { name: "More GitHub connection actions" }).click();
  await page.getByRole("menuitem", { name: "Verify connection" }).click();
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
