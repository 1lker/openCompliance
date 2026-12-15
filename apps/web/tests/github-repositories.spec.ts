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
import { routeQuietGitHubRegions } from "./support/githubPage";
import { expectBlockedWithDescribedReason } from "./support/submitReason";
import { dismissToasts, expectOneToastOnly, notifications } from "./support/toast";

test.beforeEach(async ({ page }) => {
  await routeOperatorSession(page);
  await routeQuietGitHubRegions(page, () => scope);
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

async function openPage(page: Page, connection: object | (() => object) = configured) {
  await page.route(connectionPath, (route) => route.fulfill({
    json: typeof connection === "function" ? connection() : connection,
  }));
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

test("lists every repository with its decision, selects an undecided repository under a Program scope entry, and updates both lists", async ({ page }) => {
  let current = fiveRepositories();
  const writes: unknown[] = [];
  const reads = await routeRepositories(page, () => current);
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

  const repositories = repositoriesRegion(page);
  await expect(repositories.getByText("3 of 3 selected repositories complete")).toBeVisible();
  await expect(repositories.getByRole("row")).toHaveCount(6);
  for (const name of ["example/billing", "example/dispatch", "example/ledger", "example/legacy-tools", "example/sandbox"]) {
    await expect(rowOf(repositories, name)).toHaveCount(1);
  }
  const billing = rowOf(repositories, "example/billing");
  await expect(billing).toContainText("Production");
  // Selected is a decision that is in effect, not a good outcome, so it reads as on; its coverage (covered) and its
  // connection (connected) are each the good side of a judgement.
  await expect(billing.locator('[data-status-form="on"]')).toHaveCount(1);
  await expect(billing.locator('[data-status-form="done"]')).toHaveCount(2);
  await expect(rowOf(repositories, "example/sandbox").locator('[data-status-form="attention"]')).toHaveCount(1);
  expect(reads()).toBe(1);

  const uncovered = notCoveredRegion(page);
  await expect(uncovered.getByText("2 repositories")).toBeVisible();
  await expect(uncovered.getByRole("button", { name: /^Decide / })).toHaveCount(2);

  await uncovered.getByRole("button", { name: "Decide example/sandbox" }).click();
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
  await expect(repositories.getByText("3 of 4 selected repositories complete")).toBeVisible();
  await expect(rowOf(repositories, "example/sandbox")).toContainText("Payments API");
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

test("asks before discarding changes and keeps the panel and what was entered when a decision is refused", async ({ page }) => {
  const responses = [
    { status: 400, json: { error: "invalid_scope_entry" } },
    { status: 409, json: { error: "repository_not_accessible" } },
  ];
  await routeRepositories(page);
  await page.route(decisionsPath, (route) => route.fulfill(responses.shift()));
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

  await notCoveredRegion(page).getByRole("button", { name: "Decide example/sandbox" }).click();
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

test("handles connection-required 404, retries a failed listing read, and keeps the list when GitHub refuses verification", async ({ page }) => {
  let mode: "404" | "500" | "ready" = "404";
  let current = fiveRepositories();
  const writes: unknown[] = [];
  const verifyResponses = [{ status: 502, json: { error: "source_unavailable" } }, undefined];
  await routeRepositories(page, () => (route) => {
    if (mode === "404") return route.fulfill({ status: 404, json: { error: "not_found" } });
    if (mode === "500") return route.fulfill({ status: 500, json: { error: "internal" } });
    return route.fulfill({ json: current });
  });
  await page.route(verifyRepositoriesPath, (route) => {
    writes.push(route.request().postDataJSON());
    const refusal = verifyResponses.shift();
    if (refusal) return route.fulfill(refusal);
    const found = repository("106", "example/new-find");
    current = reportOf([...current.repositories, found], [...current.notCovered, notCovered(found, "undecided")]);
    return route.fulfill({ json: current });
  });
  await openPage(page);

  const repositories = repositoriesRegion(page);
  await expect(repositories.getByRole("heading", { name: "GitHub connection required" })).toBeVisible();
  await expect(repositories).not.toContainText(/deployment/i);
  await expect(repositories.getByRole("button", { name: "Verify repositories" })).toBeDisabled();

  mode = "500";
  await page.reload();
  await expect(repositories.getByRole("alert")).toHaveCount(1);
  mode = "ready";
  await repositories.getByRole("button", { name: "Retry" }).click();
  await expect(repositories.getByText("3 of 3 selected repositories complete")).toBeVisible();
  await expect(repositories.getByRole("alert")).toHaveCount(0);

  await repositories.getByRole("button", { name: "Verify repositories" }).click();
  const toasts = notifications(page);
  await expect(toasts.getByRole("button", { name: "Retry" })).toBeVisible();
  await expect(rowOf(repositories, "example/new-find")).toHaveCount(0);

  await toasts.getByRole("button", { name: "Retry" }).click();
  await expect(rowOf(repositories, "example/new-find")).toHaveCount(1);
  await expect(notCoveredRegion(page).getByText("3 repositories")).toBeVisible();
  expect(writes).toEqual([scope, scope]);
});

test("shows the configured deployment repository only when named and only until a repository is decided", async ({ page }) => {
  let connection: object = { ...scope, configured: true };
  let current = reportOf([selected("101", "example/billing")]);
  await routeRepositories(page, () => current);
  await openPage(page, () => connection);

  await expect(page.getByRole("heading", { name: "Could not load GitHub connection" })).toHaveCount(0);
  await expect(repositoriesRegion(page).getByText("1 of 1 selected repositories complete")).toBeVisible();
  await expect(page.getByRole("button", { name: "Record pull request" })).toBeVisible();
  await expect(page.locator("dt").filter({ hasText: /^Repository$/ })).toHaveCount(0);

  connection = configured;
  current = reportOf([]);
  await page.reload();
  await expect(page.locator("dt").filter({ hasText: /^Repository$/ })).toHaveCount(1);
  await expect(repositoriesRegion(page).getByRole("table")).toHaveCount(0);

  const sandbox = repository("104", "example/sandbox");
  current = reportOf([sandbox], [notCovered(sandbox, "undecided")]);
  await page.reload();
  await expect(repositoriesRegion(page)).toBeVisible();
  await expect(page.getByText("example/dispatch", { exact: true })).toBeVisible();

  current = reportOf([selected("101", "example/billing"), sandbox], [notCovered(sandbox, "undecided")]);
  await page.reload();
  await expect(rowOf(repositoriesRegion(page), "example/billing")).toHaveCount(1);
  await expect(page.getByText("example/dispatch", { exact: true })).toHaveCount(0);
});

test("targets the chosen or sole selected repository for pull request capture and date-window collection", async ({ page }) => {
  let current = fiveRepositories();
  let singleSelected = false;
  const bodies: unknown[] = [];
  await page.clock.setFixedTime(today);
  await routeRepositories(page, () => current);
  await page.route(capturePath, (route) => {
    bodies.push(route.request().postDataJSON());
    return singleSelected
      ? route.fulfill({ status: 500 })
      : route.fulfill({ status: 409, json: { error: "repository_not_accessible" } });
  });
  await page.route(windowPath, (route) => {
    bodies.push(route.request().postDataJSON());
    return singleSelected
      ? route.fulfill({ json: { status: "complete", checkpoint: "2026-11-25T00:00:00Z", captured: 1 } })
      : route.fulfill({ status: 400, json: { error: "repository_required" } });
  });
  await openPage(page);

  const prForm = page.locator("form").filter({ has: page.getByLabel("Pull request number") });
  const record = prForm.getByRole("button", { name: "Record pull request" });
  await prForm.getByLabel("Pull request number").fill("42");
  await expect(record).toBeDisabled();
  await prForm.getByRole("combobox", { name: /^Repository/ }).click();
  await page.getByRole("option", { name: "example/dispatch" }).click();
  await expect(record).toBeEnabled();
  await record.click();
  await expect(prForm.getByRole("alert")).toHaveCount(1);

  const windowForm = page.getByRole("form", { name: "Date-window collection" });
  await windowForm.getByLabel("From date (UTC, inclusive)").fill("2026-11-24");
  await windowForm.getByLabel("Until date (UTC, exclusive)").fill("2026-11-25");
  const collect = windowForm.getByRole("button", { name: "Collect date window" });
  await expect(collect).toBeDisabled();
  await windowForm.getByRole("combobox", { name: /^Repository/ }).click();
  await page.getByRole("option", { name: "example/ledger" }).click();
  await expect(collect).toBeEnabled();
  await collect.click();
  await expect(windowForm.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(1);

  singleSelected = true;
  current = reportOf([selected("101", "example/billing"), repository("104", "example/sandbox")]);
  await page.reload();
  await expect(page.getByRole("combobox", { name: /^Repository/ })).toHaveCount(0);
  await page.getByLabel("Pull request number").fill("42");
  await page.getByRole("button", { name: "Record pull request" }).click();
  await expect(page.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(1);
  await page.getByLabel("From date (UTC, inclusive)").fill("2026-11-24");
  await page.getByLabel("Until date (UTC, exclusive)").fill("2026-11-25");
  await page.getByRole("button", { name: "Collect date window" }).click();
  await expect(page.getByText("Collection complete", { exact: true })).toBeVisible();

  expect(bodies).toEqual([
    { workspaceId: "example", pullRequest: 42, repositoryId: "102" },
    { ...scope, from: "2026-11-24T00:00:00Z", until: "2026-11-25T00:00:00Z", repositoryId: "103" },
    { workspaceId: "example", pullRequest: 42, repositoryId: "101" },
    { ...scope, from: "2026-11-24T00:00:00Z", until: "2026-11-25T00:00:00Z", repositoryId: "101" },
  ]);
});

test("a decision refused because the session ended reaches the server again on the next save", async ({ page }) => {
  const writes: unknown[] = [];
  await routeRepositories(page);
  await page.route(decisionsPath, (route) => {
    writes.push(route.request().postDataJSON());
    return writes.length === 1
      ? route.fulfill({ status: 401, json: { error: "sign_in_required" } })
      : route.fulfill({ status: 409, json: { error: "repository_not_accessible" } });
  });
  await openPage(page);

  await notCoveredRegion(page).getByRole("button", { name: "Decide example/sandbox" }).click();
  await drawer(page).getByRole("radio", { name: /Mark out of scope/ }).check();
  await drawer(page).getByLabel("Reason").fill("Not ours.");
  const save = drawer(page).getByRole("button", { name: "Mark out of scope" });
  await save.click();
  await expect.poll(() => writes.length).toBe(1);
  await expect(save).not.toHaveAttribute("aria-busy", "true");
  await expect(drawer(page).getByLabel("Reason")).toHaveValue("Not ours.");

  await save.click();
  await expect.poll(() => writes.length).toBe(2);
});

test("shows the denied state when listing, verification, or decisions is refused to this role", async ({ page }) => {
  let refuseListing = true;
  await page.route(repositoriesPath, (request) =>
    refuseListing ? request.fulfill({ status: 403, json: { error: "forbidden" } }) : request.fulfill({ json: fiveRepositories() }),
  );
  await page.route(verifyRepositoriesPath, (request) => request.fulfill({ status: 403, json: { error: "forbidden" } }));
  await page.route(decisionsPath, (request) => request.fulfill({ status: 403, json: { error: "forbidden" } }));
  await page.route("**/api/connectors/github/tests", (request) => request.fulfill({
    json: { ...scope, installationId: "2", repositories: [], organization: null, missingPermissions: [], lastRunAt: null },
  }));

  const expectDenied = async () => {
    await expect(page.getByRole("heading", { level: 2, name: "View unavailable" })).toBeVisible();
    await expect(repositoriesRegion(page)).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Record pull request" })).toHaveCount(0);
  };

  await openPage(page);
  await expectDenied();

  refuseListing = false;
  await page.goto("/?view=github");
  await repositoriesRegion(page).getByRole("button", { name: "Verify repositories" }).click();
  await expectDenied();

  await page.goto("/?view=github");
  await notCoveredRegion(page).getByRole("button", { name: "Decide example/sandbox" }).click();
  await drawer(page).getByRole("radio", { name: /Mark out of scope/ }).check();
  await drawer(page).getByLabel("Reason").fill("Not ours.");
  await drawer(page).getByRole("button", { name: "Mark out of scope" }).click();
  await drawer(page).getByRole("button", { name: "Cancel", exact: true }).click();
  await page.getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(drawer(page)).toBeHidden();
  await expectDenied();
});

test("creates the first Program scope entry in place and selects the repository when none exist yet", async ({ page }) => {
  let current = fiveRepositories();
  const scopeWrites: Array<Record<string, unknown>> = [];
  const decisionWrites: unknown[] = [];
  await routeRepositories(page, () => current);
  await page.route(connectionPath, (route) => route.fulfill({ json: configured }));
  await page.route(scopeEntriesPath, (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: { access: operator, entries: [], nextBefore: null } });
    }
    const body = route.request().postDataJSON() as Record<string, unknown>;
    scopeWrites.push(body);
    if (scopeWrites.length === 1) {
      return route.fulfill({ status: 503, json: { error: "unavailable" } });
    }
    return route.fulfill({
      status: 201,
      json: {
        access: operator,
        entry: {
          id: "99",
          kind: body.kind,
          name: body.name,
          description: body.description,
          createdAt: "2026-12-12T00:00:00Z",
          createdByMemberId: operator.memberId,
          createdBy: { id: operator.memberId, displayName: "Priya Shah", active: true },
          revision: 1,
          revisedAt: "2026-12-12T00:00:00Z",
          revisedByMemberId: operator.memberId,
          revisedBy: { id: operator.memberId, displayName: "Priya Shah", active: true },
          status: "active",
          latestPeriodId: "100",
          inScopeFrom: "2026-12-12",
          retiredOn: null,
          linkedControls: 0,
          linkedRisks: 0,
        },
      },
    });
  });
  await page.route(decisionsPath, (route) => {
    decisionWrites.push(route.request().postDataJSON());
    const chosen = selected("104", "example/sandbox", {
      scopeEntry: { id: "99", name: "Billing API" },
      coverage: "not_collected",
      checkpoint: null,
      lastWindow: null,
      health: "unchecked",
    });
    const legacy = repository("105", "example/legacy-tools");
    current = reportOf(
      [...current.repositories.filter((item) => item.decision === "selected"), chosen, legacy],
      [notCovered(legacy, "undecided")],
    );
    return route.fulfill({ json: current });
  });

  await page.goto("/?view=github");
  await notCoveredRegion(page).getByRole("button", { name: "Decide example/sandbox" }).click();
  const decisionPanel = drawer(page);
  await decisionPanel.getByRole("radio", { name: /Select this repository/ }).check();
  await expect(decisionPanel.getByRole("button", { name: "Select repository" })).toBeDisabled();
  const addScope = decisionPanel.getByRole("button", { name: "Add scope entry" });
  await expect(addScope).toBeVisible();
  await addScope.click();

  const scopePanel = page.getByRole("dialog", { name: "Add scope entry" });
  await expect(scopePanel).toBeVisible();
  await expect(scopePanel.getByRole("combobox", { name: /^Scope type/ })).toBeFocused();
  await scopePanel.getByRole("button", { name: "Back" }).click();
  await expect(decisionPanel.getByRole("radio", { name: /Select this repository/ })).toBeChecked();
  await expect(addScope).toBeFocused();
  await addScope.click();
  await expect(scopePanel.getByRole("combobox", { name: /^Scope type/ })).toBeFocused();

  await scopePanel.getByRole("combobox", { name: /^Scope type/ }).click();
  await page.getByRole("option", { name: "System", exact: true }).click();
  await scopePanel.getByLabel("Name").fill("Billing API");
  await scopePanel.getByLabel("Description").fill("Handles customer invoicing.");
  const saveScope = scopePanel.getByRole("button", { name: "Save scope entry" });
  await expect(saveScope).toBeEnabled();

  // First save fails transiently; input stays intact and retry reuses the same requestId.
  await saveScope.click();
  await expect(scopePanel.getByRole("alert")).toBeVisible();
  await expect(scopePanel.getByLabel("Name")).toHaveValue("Billing API");
  await expect(scopePanel.getByLabel("Description")).toHaveValue("Handles customer invoicing.");
  await saveScope.click();

  await expect.poll(() => scopeWrites.length).toBe(2);
  expect(scopeWrites[0]?.requestId).toBe(scopeWrites[1]?.requestId);
  expect(scopeWrites[1]).toMatchObject({
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    kind: "system",
    name: "Billing API",
    description: "Handles customer invoicing.",
  });

  // Returns to Decide repository with the new scope entry selected, focused, and announced.
  await expect(decisionPanel).toBeVisible();
  const scopeSelector = decisionPanel.getByRole("combobox", { name: /^Program scope entry/ });
  await expect(scopeSelector).toContainText("Billing API");
  await expect(scopeSelector).toBeFocused();
  await expect(decisionPanel.getByRole("status").filter({ hasText: /Billing API/ })).toBeAttached();
  const selectRepo = decisionPanel.getByRole("button", { name: "Select repository" });
  await expect(selectRepo).toBeEnabled();
  await selectRepo.click();

  await expect(decisionPanel).toBeHidden();
  expect(decisionWrites).toEqual([
    { ...scope, decisions: [{ repositoryId: "104", decision: "selected", scopeEntryId: "99" }] },
  ]);
  await expect(rowOf(repositoriesRegion(page), "example/sandbox")).toContainText("Billing API");
});

test("confirms discarding a scope draft after Back and routes 404 and 403 scope-save failures cleanly", async ({ page }) => {
  const needsScope = selected("104", "example/sandbox", {
    scopeEntry: null,
    coverage: "not_collected",
    checkpoint: null,
    lastWindow: null,
    health: "unchecked",
  });
  const current = reportOf([needsScope], [notCovered(needsScope, "no_scope_entry")]);
  let postStatus: 404 | 403 = 404;

  await routeRepositories(page, () => current);
  await page.route(connectionPath, (route) => route.fulfill({ json: configured }));
  await page.route(scopeEntriesPath, (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: { access: operator, entries: [], nextBefore: null } });
    }
    return route.fulfill({
      status: postStatus,
      json: { error: postStatus === 404 ? "not_found" : "role_not_allowed" },
    });
  });

  // 1. Repository opens with initial === "selected": typing a scope draft, clicking Back, and
  // cancelling must prompt to discard the retained scope draft.
  await page.goto("/?view=github");
  await notCoveredRegion(page).getByRole("button", { name: "Decide example/sandbox" }).click();
  const decisionPanel = drawer(page);
  await expect(decisionPanel.getByRole("radio", { name: /Select this repository/ })).toBeChecked();
  await decisionPanel.getByRole("button", { name: "Add scope entry" }).click();

  const scopePanel = page.getByRole("dialog", { name: "Add scope entry" });
  await scopePanel.getByLabel("Name").fill("Draft API");
  await scopePanel.getByRole("button", { name: "Back" }).click();
  await expect(decisionPanel).toBeVisible();
  await decisionPanel.getByRole("button", { name: "Cancel", exact: true }).click();
  const discardDialog = page.getByRole("alertdialog", { name: "Discard changes?" });
  await expect(discardDialog).toBeVisible();
  await discardDialog.getByRole("button", { name: "Keep editing", exact: true }).click();
  await decisionPanel.getByRole("button", { name: "Add scope entry" }).click();
  await expect(scopePanel.getByLabel("Name")).toHaveValue("Draft API");
  await scopePanel.getByRole("button", { name: "Back" }).click();
  await decisionPanel.getByRole("button", { name: "Cancel", exact: true }).click();
  await discardDialog.getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(decisionPanel).toBeHidden();

  // 2. 404 on POST /api/program/scope rejects stale scope state and exits Add scope entry cleanly.
  postStatus = 404;
  await notCoveredRegion(page).getByRole("button", { name: "Decide example/sandbox" }).click();
  await decisionPanel.getByRole("button", { name: "Add scope entry" }).click();
  await scopePanel.getByRole("combobox", { name: /^Scope type/ }).click();
  await page.getByRole("option", { name: "System", exact: true }).click();
  await scopePanel.getByLabel("Name").fill("Billing API");
  await scopePanel.getByLabel("Description").fill("Handles invoicing.");
  await scopePanel.getByRole("button", { name: "Save scope entry" }).click();

  await expect(decisionPanel).toBeVisible();
  await expect(decisionPanel.getByRole("button", { name: "Add scope entry" })).toHaveCount(0);
  await expect(decisionPanel.getByRole("alert")).toHaveCount(0);
  await expect(decisionPanel.getByRole("button", { name: "Select repository" })).toBeDisabled();
  await expect(decisionPanel.getByRole("radio", { name: /Select this repository/ })).toBeFocused();
  await decisionPanel.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(decisionPanel).toBeHidden();

  // 3. 403 on POST /api/program/scope stays deferred on Add scope entry with typed fields intact,
  // Back waits while the refusal holds the drawer (it would settle the refusal), and Cancel settles it.
  postStatus = 403;
  await page.goto("/?view=github");
  await notCoveredRegion(page).getByRole("button", { name: "Decide example/sandbox" }).click();
  await decisionPanel.getByRole("button", { name: "Add scope entry" }).click();
  await scopePanel.getByRole("combobox", { name: /^Scope type/ }).click();
  await page.getByRole("option", { name: "System", exact: true }).click();
  await scopePanel.getByLabel("Name").fill("Billing API");
  await scopePanel.getByLabel("Description").fill("Handles invoicing.");
  await scopePanel.getByRole("button", { name: "Save scope entry" }).click();

  await expect(scopePanel).toBeVisible();
  await expect(scopePanel.getByRole("alert")).toBeVisible();
  await expect(scopePanel.getByLabel("Name")).toHaveValue("Billing API");
  await expectBlockedWithDescribedReason(scopePanel.getByRole("button", { name: "Back" }));
  await scopePanel.getByRole("button", { name: "Cancel", exact: true }).click();
  await page.getByRole("alertdialog", { name: "Discard changes?" }).getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(decisionPanel).toBeHidden();
  await expect(page.getByRole("heading", { level: 2, name: "View unavailable" })).toBeVisible();
});
