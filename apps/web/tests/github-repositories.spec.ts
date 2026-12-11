import { expect, test, type Page } from "@playwright/test";
import {
  decisionsPath,
  fiveRepositories,
  notCovered,
  repositoriesPath,
  repository,
  reportOf,
  routeRepositories,
  scope,
  selected,
  verifyRepositoriesPath,
  routeOperatorSession,
} from "./support/githubRepositories";
import { dismissToasts, expectOneToastOnly } from "./support/toast";

test.beforeEach(async ({ page }) => {
  await routeOperatorSession(page);
});

const connectionPath = "**/api/connectors/github";
const scopeEntriesPath = /\/api\/program\/scope(?:\?|$)/;
const configured = { ...scope, configured: true, repository: "example/dispatch" };
const operator = { ...scope, role: "operator" };
const scopeEntry = (id: string, kind: string, name: string) => ({
  id, kind, name, description: `${name} is in scope.`, createdAt: "2026-12-01T10:00:00Z", createdByMemberId: "operator",
});
const entries = [scopeEntry("22", "environment", "Production"), scopeEntry("20", "system", "Payments API")];

async function openPage(page: Page, connection: object = configured) {
  await page.route(connectionPath, (route) => route.fulfill({ json: connection }));
  await page.route(scopeEntriesPath, (route) => route.fulfill({
    json: { access: operator, entries, nextBefore: null },
  }));
  await page.goto("/?view=github");
}

const repositoriesRegion = (page: Page) => page.getByRole("region", { name: "Repositories", exact: true });
const notCoveredRegion = (page: Page) => page.getByRole("region", { name: "Not covered", exact: true });
const rowOf = (region: ReturnType<typeof repositoriesRegion>, name: string) =>
  region.getByRole("row").filter({ hasText: name });
const drawer = (page: Page) => page.getByRole("dialog", { name: "Decide repository" });

test("selects an undecided repository under a Program scope entry and updates both lists", async ({ page }) => {
  let current = fiveRepositories();
  const writes: unknown[] = [];
  await routeRepositories(page, () => current);
  await page.route(decisionsPath, (route) => {
    writes.push(route.request().postDataJSON());
    const chosen = selected("104", "example/sandbox", {
      scopeEntry: { id: "20", name: "Payments API" }, coverage: "not_collected", checkpoint: null, lastWindow: null,
      health: "unchecked",
    });
    const legacy = repository("105", "example/legacy-tools");
    current = reportOf(
      [...current.repositories.filter((item) => item.decision === "selected"), chosen, legacy],
      [notCovered(legacy, "undecided")],
    );
    return route.fulfill({ json: current });
  });
  await openPage(page);

  await notCoveredRegion(page).getByRole("button", { name: "Decide example/sandbox" }).click();
  const panel = drawer(page);
  const save = panel.getByRole("button", { name: "Save decision" });
  await expect(save).toBeDisabled();
  await panel.getByRole("radio", { name: /Select this repository/ }).check();
  const submit = panel.getByRole("button", { name: "Select repository" });
  await expect(submit).toBeDisabled();
  await panel.getByRole("combobox", { name: /^Program scope entry/ }).click();
  await page.getByRole("option", { name: /^Payments API/ }).click();
  await expect(submit).toBeEnabled();
  await submit.click();

  await expect(panel).toBeHidden();
  expect(writes).toEqual([
    { ...scope, decisions: [{ repositoryId: "104", decision: "selected", scopeEntryId: "20" }] },
  ]);
  await expectOneToastOnly(page);
  await dismissToasts(page);
  const repositories = repositoriesRegion(page);
  await expect(repositories.getByText("3 of 4 selected repositories complete")).toBeVisible();
  await expect(rowOf(repositories, "example/sandbox")).toContainText("Payments API");
  const uncovered = notCoveredRegion(page);
  await expect(uncovered.getByText("1 repository")).toBeVisible();
  await expect(uncovered.getByRole("button", { name: "Decide example/sandbox" })).toHaveCount(0);
});

test("shows the denied state when listing is refused to this role", async ({ page }) => {
  const cases = [
    ["listing", async () => {
      await page.route(repositoriesPath, (request) => request.fulfill({ status: 403, json: { error: "forbidden" } }));
    }],
    ["verification", async () => {
      await routeRepositories(page);
      await page.route(verifyRepositoriesPath, (request) => request.fulfill({ status: 403, json: { error: "forbidden" } }));
    }],
    ["decisions", async () => {
      await routeRepositories(page);
      await page.route(decisionsPath, (request) => request.fulfill({ status: 403, json: { error: "forbidden" } }));
    }],
  ] as const;

  for (const [route, refuse] of cases) {
    await page.unrouteAll({ behavior: "ignoreErrors" });
    await routeOperatorSession(page);
    await refuse();
    await openPage(page);
    if (route === "verification") await repositoriesRegion(page).getByRole("button", { name: "Verify repositories" }).click();
    if (route === "decisions") {
      await notCoveredRegion(page).getByRole("button", { name: "Decide example/sandbox" }).click();
      await drawer(page).getByRole("radio", { name: /Mark out of scope/ }).check();
      await drawer(page).getByLabel("Reason").fill("Not ours.");
      await drawer(page).getByRole("button", { name: "Mark out of scope" }).click();
    }
    await expect(page.getByRole("heading", { level: 2, name: "View unavailable" })).toBeVisible();
    await expect(repositoriesRegion(page)).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Record pull request" })).toHaveCount(0);
  }
});
