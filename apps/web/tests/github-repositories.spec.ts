import { expect, test, type Page } from "@playwright/test";
import { scanAccessibility } from "./support/accessibility";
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
import { dismissToasts, expectOneToastOnly, notifications } from "./support/toast";

test.beforeEach(async ({ page }) => {
  await routeOperatorSession(page);
});

const connectionPath = "**/api/connectors/github";
const capturePath = `${connectionPath}/capture`;
const windowPath = `${connectionPath}/window`;
const scopeEntriesPath = /\/api\/program\/scope(?:\?|$)/;
const configured = { ...scope, configured: true, repository: "example/dispatch" };
const operator = { ...scope, role: "operator" };
const scopeEntry = (id: string, kind: string, name: string) => ({
  id, kind, name, description: `${name} is in scope.`, createdAt: "2026-12-01T10:00:00Z", createdByMemberId: "operator",
});
const entries = [scopeEntry("22", "environment", "Production"), scopeEntry("20", "system", "Payments API")];
const today = new Date("2026-12-02T12:00:00Z");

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

test("lists every repository with its decision and shows the roll-up and what is not covered", { tag: "@narrow" }, async ({ page }) => {
  const reads = await routeRepositories(page);
  await openPage(page);

  const repositories = repositoriesRegion(page);
  await expect(repositories.getByText("3 of 3 selected repositories complete")).toBeVisible();
  await expect(repositories.getByRole("row")).toHaveCount(6);
  for (const name of ["example/billing", "example/dispatch", "example/ledger", "example/legacy-tools", "example/sandbox"]) {
    await expect(rowOf(repositories, name)).toHaveCount(1);
  }
  const billing = rowOf(repositories, "example/billing");
  await expect(billing).toContainText("Production");
  await expect(billing.locator('[data-status-form="done"]')).toHaveCount(1);
  await expect(rowOf(repositories, "example/sandbox").locator('[data-status-form="attention"]')).toHaveCount(1);
  expect(reads()).toBe(1);

  const uncovered = notCoveredRegion(page);
  await expect(uncovered.getByText("2 repositories")).toBeVisible();
  await expect(uncovered.getByRole("button", { name: /^Decide / })).toHaveCount(2);

  const accessibility = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);
  const width = await page.evaluate(() => ({
    available: document.documentElement.clientWidth,
    content: document.documentElement.scrollWidth,
  }));
  expect(width.content).toBeLessThanOrEqual(width.available);
});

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

test("marks a repository out of scope only with a trimmed reason of one to a thousand characters", async ({ page }) => {
  let current = fiveRepositories();
  const writes: unknown[] = [];
  await routeRepositories(page, () => current);
  await page.route(decisionsPath, (route) => {
    writes.push(route.request().postDataJSON());
    const legacy = repository("105", "example/legacy-tools", {
      decision: "out_of_scope", reason: "An archived prototype.", decidedBy: { id: "operator", displayName: "Priya Shah", active: true },
      decidedAt: "2026-12-02T09:00:00Z",
    });
    const sandbox = repository("104", "example/sandbox");
    current = reportOf(
      [...current.repositories.filter((item) => item.decision === "selected"), sandbox, legacy],
      [notCovered(sandbox, "undecided")],
    );
    return route.fulfill({ json: current });
  });
  await openPage(page);

  await notCoveredRegion(page).getByRole("button", { name: "Decide example/legacy-tools" }).click();
  const panel = drawer(page);
  await panel.getByRole("radio", { name: /Mark out of scope/ }).check();
  const reason = panel.getByLabel("Reason");
  const submit = panel.getByRole("button", { name: "Mark out of scope" });
  await expect(submit).toBeDisabled();
  await reason.fill("   \n  ");
  await expect(submit).toBeDisabled();
  await reason.fill("x".repeat(1001));
  await expect(submit).toBeDisabled();
  await reason.fill(`  ${"x".repeat(1000)}  `);
  await expect(submit).toBeEnabled();
  await reason.fill("  An archived prototype.  ");
  await submit.click();

  await expect(panel).toBeHidden();
  expect(writes).toEqual([
    { ...scope, decisions: [{ repositoryId: "105", decision: "out_of_scope", reason: "An archived prototype." }] },
  ]);
  await expectOneToastOnly(page);
  await dismissToasts(page);
  const row = rowOf(repositoriesRegion(page), "example/legacy-tools");
  await expect(row).toContainText("An archived prototype.");
  await expect(row.locator('[data-status-form="plain"]').first()).toBeVisible();
  await expect(notCoveredRegion(page).getByText("1 repository")).toBeVisible();
});

test("keeps the panel and what was entered when a decision is refused", async ({ page }) => {
  const responses = [
    { status: 400, json: { error: "invalid_scope_entry" } },
    { status: 409, json: { error: "repository_not_accessible" } },
  ];
  await routeRepositories(page);
  await page.route(decisionsPath, (route) => route.fulfill(responses.shift()));
  await openPage(page);

  await notCoveredRegion(page).getByRole("button", { name: "Decide example/sandbox" }).click();
  const panel = drawer(page);
  await panel.getByRole("radio", { name: /Select this repository/ }).check();
  await panel.getByRole("combobox", { name: /^Program scope entry/ }).click();
  await page.getByRole("option", { name: /^Production/ }).click();
  await panel.getByRole("button", { name: "Select repository" }).click();
  // The scope entry field owns this refusal, so no banner repeats it.
  const messages = panel.getByRole("alert").filter({ hasText: /\S/ });
  const entry = panel.getByRole("combobox", { name: /^Program scope entry/ });
  await expect(entry).toHaveAttribute("aria-invalid", "true");
  await expect(messages).toHaveCount(1);

  await panel.getByRole("button", { name: "Select repository" }).click();
  await expect(entry).not.toHaveAttribute("aria-invalid", "true");
  await expect(messages).toHaveCount(1);
  await expect(panel).toBeVisible();
  await expect(panel.getByRole("combobox", { name: /^Program scope entry/ })).toContainText("Production");
  await expect(notifications(page).getByRole("button", { name: "Dismiss notification" })).toHaveCount(0);
});

test("asks for confirmation before discarding what was entered in the panel", async ({ page }) => {
  await routeRepositories(page);
  await openPage(page);

  await notCoveredRegion(page).getByRole("button", { name: "Decide example/sandbox" }).click();
  const panel = drawer(page);
  await panel.getByRole("button", { name: "Cancel" }).click();
  await expect(panel).toBeHidden();

  await notCoveredRegion(page).getByRole("button", { name: "Decide example/sandbox" }).click();
  await panel.getByRole("radio", { name: /Mark out of scope/ }).check();
  await panel.getByLabel("Reason").fill("Not ours.");
  await panel.getByRole("button", { name: "Cancel" }).click();
  const confirm = page.getByRole("alertdialog", { name: "Discard changes?" });
  await expect(confirm).toBeVisible();
  await confirm.getByRole("button", { name: "Keep editing" }).click();
  await expect(panel.getByLabel("Reason")).toHaveValue("Not ours.");
  await panel.getByRole("button", { name: "Cancel" }).click();
  await page.getByRole("alertdialog", { name: "Discard changes?" }).getByRole("button", { name: "Discard changes" }).click();
  await expect(panel).toBeHidden();
});

test("lists a rename, a transfer and a revoked repository under Not covered", async ({ page }) => {
  // The server reports a selected repository on the Not covered list as not covered.
  const listed = { coverage: "not_covered" } as const;
  const renamed = selected("201", "example/new-name", { ...listed, previousNames: ["example/old-name"] });
  const moved = selected("202", "other-org/service", { ...listed, previousNames: ["example/service"] });
  const revoked = selected("203", "example/revoked", {
    ...listed, accessible: false, health: "failing",
  });
  const unscoped = selected("204", "example/upgraded", {
    ...listed, scopeEntry: null, decidedBy: null, decidedAtUpgrade: true,
  });
  const retired = selected("205", "example/retired-scope", { ...listed, scopeEntry: { id: "21", name: "Legacy payments" } });
  await routeRepositories(page, () => reportOf([renamed, moved, revoked, unscoped, retired], [
    notCovered(renamed, "renamed", "example/old-name"),
    notCovered(moved, "transferred", "example/service"),
    notCovered(revoked, "no_longer_accessible"),
    notCovered(unscoped, "no_scope_entry"),
    notCovered(retired, "scope_entry_retired"),
  ]));
  await openPage(page);

  const uncovered = notCoveredRegion(page);
  await expect(uncovered.getByText("5 repositories")).toBeVisible();
  await expect(rowOf(uncovered, "example/new-name")).toContainText("example/old-name");
  await expect(rowOf(uncovered, "other-org/service")).toContainText("example/service");
  await expect(rowOf(uncovered, "example/revoked")).toHaveCount(1);
  await expect(rowOf(uncovered, "example/upgraded")).toHaveCount(1);
  await expect(rowOf(uncovered, "example/retired-scope").locator('[data-status-form="attention"]')).toHaveCount(1);
  const repositories = repositoriesRegion(page);
  await expect(repositories.getByText("0 of 5 selected repositories complete")).toBeVisible();
  for (const name of ["example/new-name", "other-org/service", "example/revoked", "example/upgraded", "example/retired-scope"]) {
    await expect(rowOf(repositories, name)).toContainText("Not covered");
  }
  await expect(repositories.getByText("Covered", { exact: true })).toHaveCount(0);
  await expect(repositories).not.toContainText(/deployment/i);

  // A repository whose scope entry left the program can be mapped to an entry in scope again.
  await uncovered.getByRole("button", { name: "Decide example/retired-scope" }).click();
  await expect(drawer(page).getByRole("radio", { name: /Select this repository/ })).toBeEnabled();
  await drawer(page).getByRole("button", { name: "Cancel" }).click();
  await expect(drawer(page)).toBeHidden();

  // GitHub no longer lists the revoked repository, so it can only be marked out of scope.
  await uncovered.getByRole("button", { name: "Decide example/revoked" }).click();
  const panel = drawer(page);
  await expect(panel.getByRole("radio", { name: /Select this repository/ })).toBeDisabled();
  await expect(panel.getByLabel("Reason")).toBeVisible();
});

test("verifies the repositories again and keeps the list when GitHub refuses", async ({ page }) => {
  let current = fiveRepositories();
  const writes: unknown[] = [];
  const responses = [{ status: 502, json: { error: "source_unavailable" } }, undefined];
  await routeRepositories(page, () => current);
  await page.route(verifyRepositoriesPath, (route) => {
    writes.push(route.request().postDataJSON());
    const refusal = responses.shift();
    if (refusal) return route.fulfill(refusal);
    const found = repository("106", "example/new-find");
    current = reportOf([...current.repositories, found], [...current.notCovered, notCovered(found, "undecided")]);
    return route.fulfill({ json: current });
  });
  await openPage(page);

  const repositories = repositoriesRegion(page);
  await repositories.getByRole("button", { name: "Verify repositories" }).click();
  const toasts = notifications(page);
  await expect(toasts.getByRole("button", { name: "Retry" })).toBeVisible();
  await expect(rowOf(repositories, "example/new-find")).toHaveCount(0);

  await toasts.getByRole("button", { name: "Retry" }).click();
  await expect(rowOf(repositories, "example/new-find")).toHaveCount(1);
  await expect(notCoveredRegion(page).getByText("3 repositories")).toBeVisible();
  expect(writes).toEqual([scope, scope]);
});

test("loads a configured connection that names no repository", async ({ page }) => {
  await routeRepositories(page, () => reportOf([selected("101", "example/billing")]));
  await openPage(page, { ...scope, configured: true });

  await expect(page.getByRole("heading", { name: "Could not load GitHub connection" })).toHaveCount(0);
  await expect(repositoriesRegion(page).getByText("1 of 1 selected repositories complete")).toBeVisible();
  await expect(page.getByRole("button", { name: "Record pull request" })).toBeVisible();
  await expect(page.locator("dt").filter({ hasText: /^Repository$/ })).toHaveCount(0);
});

test("shows the repository the deployment names beside the repositories", async ({ page }) => {
  await routeRepositories(page, () => reportOf([]));
  await openPage(page);
  await expect(page.locator("dt").filter({ hasText: /^Repository$/ })).toHaveCount(1);
  await expect(repositoriesRegion(page).getByRole("table")).toHaveCount(0);
});

test("asks which selected repository to record a pull request for and names it", async ({ page }) => {
  const bodies: unknown[] = [];
  await routeRepositories(page);
  await page.route(capturePath, (route) => {
    bodies.push(route.request().postDataJSON());
    return route.fulfill({ status: 409, json: { error: "repository_not_accessible" } });
  });
  await openPage(page);

  const form = page.locator("form").filter({ has: page.getByLabel("Pull request number") });
  const record = form.getByRole("button", { name: "Record pull request" });
  await form.getByLabel("Pull request number").fill("42");
  await expect(record).toBeDisabled();
  await form.getByRole("combobox", { name: /^Repository/ }).click();
  await page.getByRole("option", { name: "example/dispatch" }).click();
  await expect(record).toBeEnabled();
  await record.click();
  await expect(form.getByRole("alert")).toHaveCount(1);
  expect(bodies).toEqual([{ workspaceId: "example", pullRequest: 42, repositoryId: "102" }]);
});

test("names the only selected repository in a pull request and a window", async ({ page }) => {
  const bodies: unknown[] = [];
  await page.clock.setFixedTime(today);
  await routeRepositories(page, () => reportOf([selected("101", "example/billing"), repository("104", "example/sandbox")]));
  await page.route(capturePath, (route) => {
    bodies.push(route.request().postDataJSON());
    return route.fulfill({ status: 500 });
  });
  await page.route(windowPath, (route) => {
    bodies.push(route.request().postDataJSON());
    return route.fulfill({ json: { status: "complete", checkpoint: "2026-11-25T00:00:00Z", captured: 1 } });
  });
  await openPage(page);

  await expect(page.getByRole("combobox", { name: /^Repository/ })).toHaveCount(0);
  await page.getByLabel("Pull request number").fill("42");
  await page.getByRole("button", { name: "Record pull request" }).click();
  await expect(page.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(1);
  await page.getByLabel("From date (UTC, inclusive)").fill("2026-11-24");
  await page.getByLabel("Until date (UTC, exclusive)").fill("2026-11-25");
  await page.getByRole("button", { name: "Collect date window" }).click();
  await expect(page.getByText("Collection complete", { exact: true })).toBeVisible();
  expect(bodies).toEqual([
    { workspaceId: "example", pullRequest: 42, repositoryId: "101" },
    {
      ...scope, from: "2026-11-24T00:00:00Z", until: "2026-11-25T00:00:00Z", repositoryId: "101",
    },
  ]);
});

test("asks which selected repository to collect a window from and explains the refusal", { tag: "@webkit" }, async ({ page }) => {
  const bodies: unknown[] = [];
  await page.clock.setFixedTime(today);
  await routeRepositories(page);
  await page.route(windowPath, (route) => {
    bodies.push(route.request().postDataJSON());
    return route.fulfill({ status: 400, json: { error: "repository_required" } });
  });
  await openPage(page);

  const form = page.getByRole("form", { name: "Date-window collection" });
  await form.getByLabel("From date (UTC, inclusive)").fill("2026-11-24");
  await form.getByLabel("Until date (UTC, exclusive)").fill("2026-11-25");
  const collect = form.getByRole("button", { name: "Collect date window" });
  await expect(collect).toBeDisabled();
  await form.getByRole("combobox", { name: /^Repository/ }).click();
  await page.getByRole("option", { name: "example/ledger" }).click();
  await expect(collect).toBeEnabled();
  await collect.click();
  await expect(form.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(1);
  expect(bodies).toEqual([
    { ...scope, from: "2026-11-24T00:00:00Z", until: "2026-11-25T00:00:00Z", repositoryId: "103" },
  ]);
});

test("shows the connection-required state when the workspace has no GitHub connection to list", async ({ page }) => {
  await routeRepositories(page, () => (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await openPage(page);
  await expect(repositoriesRegion(page).getByRole("heading", { name: "GitHub connection required" })).toBeVisible();
  await expect(repositoriesRegion(page)).not.toContainText(/deployment/i);
  await expect(repositoriesRegion(page).getByRole("button", { name: "Verify repositories" })).toBeDisabled();
});

test("offers a retry when the repositories cannot be read", async ({ page }) => {
  let failing = true;
  await routeRepositories(page, () => (route) => failing
    ? route.fulfill({ status: 500, json: { error: "internal" } })
    : route.fulfill({ json: fiveRepositories() }));
  await openPage(page);
  const repositories = repositoriesRegion(page);
  await expect(repositories.getByRole("alert")).toHaveCount(1);
  failing = false;
  await repositories.getByRole("button", { name: "Retry" }).click();
  await expect(repositories.getByText("3 of 3 selected repositories complete")).toBeVisible();
  await expect(repositories.getByRole("alert")).toHaveCount(0);
});

for (const [route, refuse] of [
  ["listing", async (page: Page) => {
    await page.route(repositoriesPath, (request) => request.fulfill({ status: 403, json: { error: "forbidden" } }));
  }],
  ["verification", async (page: Page) => {
    await routeRepositories(page);
    await page.route(verifyRepositoriesPath, (request) => request.fulfill({ status: 403, json: { error: "forbidden" } }));
  }],
  ["decisions", async (page: Page) => {
    await routeRepositories(page);
    await page.route(decisionsPath, (request) => request.fulfill({ status: 403, json: { error: "forbidden" } }));
  }],
] as const) {
  test(`shows the denied state when ${route} is refused to this role`, async ({ page }) => {
    await refuse(page);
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
  });
}

test("shows the configured repository only until a repository is decided", async ({ page }) => {
  const sandbox = repository("104", "example/sandbox");
  let current = reportOf([sandbox], [notCovered(sandbox, "undecided")]);
  await routeRepositories(page, () => current);
  await openPage(page);
  await expect(repositoriesRegion(page)).toBeVisible();
  await expect(page.getByText("example/dispatch", { exact: true })).toBeVisible();

  current = reportOf([selected("101", "example/billing"), sandbox], [notCovered(sandbox, "undecided")]);
  await page.reload();
  await expect(rowOf(repositoriesRegion(page), "example/billing")).toHaveCount(1);
  await expect(page.getByText("example/dispatch", { exact: true })).toHaveCount(0);
});
