import { expect, test, type Page, type Route } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import { mockConnectorCoverage, operator as coverageOperator } from "./support/connectorCoverage";
import { connector, disconnected, inventoryPath, routeInventory, type Connector } from "./support/connectorInventory";
import { reportOf, routeOperatorSession, routeRepositories, selected } from "./support/githubRepositories";
import { googleLatestReply, googleStatusReply } from "./support/google-contract";
import { expectNotSetUp } from "./support/notSetUp";

const githubAccess = { workspaceId: "example", memberId: "operator", role: "operator" } satisfies WorkspaceAccess;
const googleAccess = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const lastCompleteRun = "2026-12-03T06:00:00Z";
const statusPath = "**/api/connectors/google-workspace/status";

type Facts = Pick<Connector, "health" | "healthReason" | "lastCompleteRunAt" | "lastRunCoverage">;

/** Every connection state the inventory can report for an enabled connector, with the form its mark takes. */
const states: { name: string; facts: Facts; form: string }[] = [
  {
    name: "configured and never checked",
    facts: { health: "unchecked", healthReason: null, lastCompleteRunAt: null, lastRunCoverage: null },
    form: "on",
  },
  { name: "verified", facts: { health: "healthy", healthReason: null, lastCompleteRunAt: lastCompleteRun, lastRunCoverage: "complete" }, form: "on" },
  {
    name: "refused, as after the installation or the grant was removed",
    facts: { health: "failing", healthReason: "missing_permission", lastCompleteRunAt: lastCompleteRun, lastRunCoverage: "incomplete" },
    form: "failure",
  },
  {
    name: "unreachable",
    facts: { health: "failing", healthReason: "source_unavailable", lastCompleteRunAt: lastCompleteRun, lastRunCoverage: "incomplete" },
    form: "failure",
  },
  {
    name: "refused credentials",
    facts: { health: "failing", healthReason: null, lastCompleteRunAt: lastCompleteRun, lastRunCoverage: "incomplete" },
    form: "failure",
  },
  {
    name: "rate limited",
    facts: { health: "degraded", healthReason: "rate_limit", lastCompleteRunAt: lastCompleteRun, lastRunCoverage: "incomplete" },
    form: "attention",
  },
];

/** The value of one fact of a `MetadataList`: the `dd` after its `dt`. */
function fact(page: Page, label: string) {
  return page.locator("dt", { hasText: new RegExp(`^${label}$`) }).locator("xpath=following-sibling::dd[1]");
}

async function words(page: Page, label: string) {
  return (await fact(page, label).innerText()).replace(/\s+/g, " ").trim();
}

/** The connection health shown beside the title in the page header (DESIGN.md pattern 18). */
function headerStatus(page: Page) {
  return page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) }).locator(".oc-status-text");
}

async function headerStatusWords(page: Page) {
  return (await headerStatus(page).innerText()).replace(/\s+/g, " ").trim();
}

/** Opens the GitHub page with the connection configured and the inventory serving `item()` on every read. */
async function openGitHub(
  page: Page,
  item: () => Connector,
  repositories: () => ReturnType<typeof reportOf> = () => reportOf([]),
) {
  await routeRepositories(page, repositories);
  await routeOperatorSession(page);
  await page.route("**/api/connectors/github", (route) => route.fulfill({
    json: { workspaceId: githubAccess.workspaceId, memberId: githubAccess.memberId, configured: true },
  }));
  const reads = await routeInventory(page, githubAccess, () => [item()]);
  await page.goto("/?view=github");
  return reads;
}

/** Opens the Google Workspace page with its settings present and the inventory serving `item()`. */
async function openGoogle(page: Page, item: () => Connector, status: () => object = () => googleStatusReply()) {
  await page.route("**/api/session", (route) => route.fulfill({ json: googleAccess }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
  await page.route("**/api/connectors/google-workspace/latest", (route) =>
    route.fulfill({ json: googleLatestReply(null, "configured") }));
  await page.route("**/api/connectors/google-workspace/status", (route) => route.fulfill({ json: status() }));
  const reads = await routeInventory(page, googleAccess, () => [item()]);
  await page.goto("/google-workspace");
  return reads;
}

/** Google Workspace with stored access; disconnecting turns what the server reports to its disconnected form. */
async function openGrantedGoogle(page: Page, status: Parameters<typeof googleStatusReply>[0] = {}) {
  const server = {
    item: connector("google_workspace"),
    status: googleStatusReply({
      grant: {
        consentedAt: "2026-12-03T09:00:00Z",
        consentedBy: { id: "priya-shah", displayName: "Priya Shah" },
        grantedScopes: googleStatusReply().requestedScopes,
      },
      ...status,
    }),
  };
  await page.route("**/api/connectors/google-workspace/disconnect", (route) => {
    server.item = disconnected("google_workspace");
    server.status = googleStatusReply({ grant: null });
    return route.fulfill({ json: { revokedAtGoogle: true, status: server.status } });
  });
  await openGoogle(page, () => server.item, () => server.status);
  return server;
}

/** Chooses Disconnect in the Google Workspace header menu and confirms it. */
async function disconnectGoogle(page: Page) {
  await page.getByRole("button", { name: "More Google Workspace actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Disconnect", exact: true }).click();
  await page.getByRole("alertdialog", { name: "Disconnect Google Workspace?" })
    .getByRole("button", { name: "Disconnect", exact: true }).click();
}

/**
 * Starts a refresh of the screen whose status read then waits. The returned function lets that refresh end with
 * what it read, and returns once the screen has taken it or left it.
 */
async function holdRefresh(page: Page, server: { status: object }) {
  const read = server.status;
  const held: Route[] = [];
  await page.route(statusPath, (route) => {
    if (held.length > 0) return route.fallback();
    held.push(route);
    return undefined;
  });
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect.poll(() => held.length).toBe(1);
  return async () => {
    // The page may already have given that request up.
    await held[0]!.fulfill({ json: read }).catch(() => undefined);
    // The screen starts a new refresh only once the earlier one has ended; its inventory read never answers,
    // so the screen shows what the earlier one left.
    let reads = 0;
    await page.route(inventoryPath, () => {
      reads += 1;
    });
    await expect.poll(async () => {
      await page.evaluate(() => window.dispatchEvent(new Event("focus")));
      return reads;
    }).toBeGreaterThan(0);
  };
}

/** Signs in as the GitHub operator and serves the inventory on Connectors. */
async function openConnectors(page: Page, item: () => Connector) {
  await page.route("**/api/session", (route) => route.fulfill({ json: githubAccess }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
  await routeInventory(page, githubAccess, () => [item()]);
  await page.goto("/connectors");
  return page.getByRole("table", { name: "Connectors" }).getByRole("row").filter({ hasText: "GitHub" });
}

test("GitHub shows each connection state distinctly, with its mark and the reason category of a refused one", async ({ page }) => {
  let item = connector("github", states[0]!.facts);
  await openGitHub(page, () => item);
  const shown = new Set<string>();
  for (const { facts, form } of states) {
    item = connector("github", facts);
    await page.reload();
    const connection = fact(page, "Connection");
    await expect(connection.locator(`[data-status-form="${form}"]`)).toHaveCount(1);
    shown.add(await words(page, "Connection"));
    // A complete run is the time the connection was last verified; one that never ran says so.
    await expect(fact(page, "Last complete run").locator("time")).toHaveCount(facts.lastCompleteRunAt ? 1 : 0);
  }
  expect(shown.size).toBe(states.length);
});

test("GitHub that is not configured reads as not connected and offers to create the App", async ({ page }) => {
  await routeRepositories(page, () => reportOf([]));
  await routeOperatorSession(page);
  await page.route("**/api/connectors/github", (route) => route.fulfill({
    json: { workspaceId: githubAccess.workspaceId, memberId: githubAccess.memberId, configured: false },
  }));
  await page.goto("/?view=github");
  await expectNotSetUp(page.getByRole("group", { name: "GitHub connection" }), { isOperator: true });
  await expect(page.getByRole("button", { name: "Create GitHub App" })).toBeVisible();
  await expect(page.locator("dt", { hasText: /^Connection$/ })).toHaveCount(0);
});

test("GitHub, Google Workspace and Connectors name each connection state with the same words", async ({ page }) => {
  let github = connector("github", states[0]!.facts);
  let google = connector("google_workspace", states[0]!.facts);
  for (const { name, facts } of states) {
    github = connector("github", facts);
    google = connector("google_workspace", facts);
    await page.unrouteAll({ behavior: "ignoreErrors" });
    await openGitHub(page, () => github);
    const onGitHub = await words(page, "Connection");
    await page.unrouteAll({ behavior: "ignoreErrors" });
    await openGoogle(page, () => google);
    expect(await headerStatusWords(page), name).toBe(onGitHub);

    await page.unrouteAll({ behavior: "ignoreErrors" });
    await page.route("**/api/session", (route) => route.fulfill({ json: githubAccess }));
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
    await routeInventory(page, githubAccess, () => [github]);
    await page.goto("/connectors");
    const row = page.getByRole("table", { name: "Connectors" }).getByRole("row").filter({ hasText: "GitHub" });
    for (const part of onGitHub.split("·").map((text) => text.trim())) await expect(row, name).toContainText(part);
  }
});

test("the GitHub page moves to needs attention on the next read after access is refused, and keeps the last complete run", async ({ page }) => {
  let item = connector("github", states[1]!.facts);
  const reads = await openGitHub(page, () => item);
  const connection = fact(page, "Connection");
  await expect(connection.locator('[data-status-form="on"]')).toHaveCount(1);
  const lastRun = await words(page, "Last complete run");

  item = connector("github", states[2]!.facts);
  const before = reads();
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect.poll(reads).toBeGreaterThan(before);
  await expect(connection.locator('[data-status-form="failure"]')).toHaveCount(1);
  expect(await words(page, "Last complete run")).toBe(lastRun);
});

test("a connection verified before any run completed reads verified on its Connectors row at every width", { tag: "@narrow" }, async ({ page }) => {
  const verified = connector("github", { health: "healthy", lastAttemptAt: null, lastCompleteRunAt: null, lastRunCoverage: null });
  await openGitHub(page, () => verified);
  const onGitHub = await words(page, "Connection");
  await page.unrouteAll({ behavior: "ignoreErrors" });
  const row = await openConnectors(page, () => verified);
  for (const part of onGitHub.split("·").map((text) => text.trim())) await expect(row).toContainText(part);
});

test("the GitHub page reads a new secret problem, and its end, on the next refresh", async ({ page }) => {
  const failing = { health: "failing", healthReason: null, lastRunCoverage: "incomplete" } as const;
  let item = connector("github", { ...failing, secretProblem: "unreadable" });
  const reads = await openGitHub(page, () => item);
  const connection = fact(page, "Connection");
  await expect(connection.locator('[data-status-form="failure"]')).toHaveCount(1);
  const shown = [await words(page, "Connection")];
  // The health and its reason stay the same while the secret file changes.
  for (const secretProblem of ["invalid_key", null] as const) {
    item = connector("github", { ...failing, secretProblem });
    const before = reads();
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await expect.poll(reads).toBeGreaterThan(before);
    await expect.poll(() => words(page, "Connection")).not.toBe(shown.at(-1));
    shown.push(await words(page, "Connection"));
  }
  expect(new Set(shown).size).toBe(3);
});

test("disconnecting Google Workspace stops collection on the screen at once, before its next refresh", async ({ page }) => {
  let item = connector("google_workspace");
  const grant = {
    consentedAt: "2026-12-03T09:00:00Z",
    consentedBy: { id: "priya-shah", displayName: "Priya Shah" },
    grantedScopes: googleStatusReply().requestedScopes,
  };
  let status = googleStatusReply({ grant });
  await page.route("**/api/connectors/google-workspace/disconnect", (route) => {
    item = disconnected("google_workspace");
    status = googleStatusReply({ grant: null });
    return route.fulfill({ json: { revokedAtGoogle: true, status } });
  });
  const reads = await openGoogle(page, () => item, () => status);
  const run = page.getByRole("button", { name: "Run now", exact: true });
  await expect(run).toBeEnabled();
  await expect(headerStatus(page)).toHaveAttribute("data-status-form", "on");
  const before = reads();
  // A refresh reads the latest run first; none may run before the screen has changed.
  let refreshes = 0;
  await page.route("**/api/connectors/google-workspace/latest", (route) => {
    refreshes += 1;
    return route.fulfill({ json: googleLatestReply(null, "configured") });
  });

  await disconnectGoogle(page);
  await expect(page.getByRole("button", { name: "Connect Google Workspace", exact: true })).toBeDisabled();
  await expect(headerStatus(page)).toHaveAttribute("data-status-form", "plain");
  await expect(page.getByRole("link", { name: "Open Connectors" })).toBeVisible();
  expect(refreshes).toBe(0);
  expect(reads()).toBe(before + 1);
});

test("a disconnect the server completed is not undone when the read after it runs out of time", async ({ page }) => {
  // The time limit of a request ends it only when the test says so.
  await page.addInitScript(() => {
    const limits: AbortController[] = [];
    AbortSignal.timeout = () => {
      const limit = new AbortController();
      limits.push(limit);
      return limit.signal;
    };
    Object.assign(window, {
      expireRequestLimits: () => limits.splice(0).forEach((limit) => limit.abort(new DOMException("Timed out", "TimeoutError"))),
    });
  });
  const server = await openGrantedGoogle(page);
  let hung = 0;
  // The read that follows the disconnect gets no answer.
  await page.route(inventoryPath, (route) => {
    if (server.item.collection !== "disconnected") return route.fallback();
    hung += 1;
    return undefined;
  });

  await disconnectGoogle(page);
  await expect.poll(() => hung).toBe(1);
  await page.evaluate(() => (window as unknown as { expireRequestLimits: () => void }).expireRequestLimits());
  await expect(page.getByRole("alertdialog", { name: "Disconnect Google Workspace?" })).toHaveCount(0);
  await page.getByRole("button", { name: "More Google Workspace actions", exact: true }).click();
  await expect(page.getByRole("menuitem", { name: "Disconnect", exact: true })).toHaveCount(0);
});

test("a refresh that cannot read the inventory keeps Google Workspace disconnected after a disconnect", async ({ page }) => {
  const server = await openGrantedGoogle(page);
  const run = page.getByRole("button", { name: "Run now", exact: true });
  await expect(run).toBeEnabled();
  await disconnectGoogle(page);
  const connect = page.getByRole("button", { name: "Connect Google Workspace", exact: true });
  await expect(connect).toBeDisabled();
  await expect(headerStatus(page)).toHaveAttribute("data-status-form", "plain");

  // Everything else the refresh reads has changed, so the screen shows that the refresh landed.
  let failed = 0;
  await page.route(inventoryPath, (route) => {
    failed += 1;
    return route.fulfill({ status: 503, json: { error: "unavailable" } });
  });
  server.status = googleStatusReply({ grant: null, unattended: "not_set_up" });
  await expect(fact(page, "Schedule")).toHaveText("Off");
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(fact(page, "Schedule")).toHaveText("Not set up");
  expect(failed).toBeGreaterThan(0);
  await expect(connect).toBeDisabled();
  await expect(headerStatus(page)).toHaveAttribute("data-status-form", "plain");
  await expect(page.getByRole("link", { name: "Open Connectors" })).toBeVisible();
});

test("a refresh that began before a disconnect does not bring the connection back when it ends after it", async ({ page }) => {
  const server = await openGrantedGoogle(page);
  await expect(page.getByRole("button", { name: "Run now", exact: true })).toBeEnabled();
  const finishRefresh = await holdRefresh(page, server);

  await disconnectGoogle(page);
  await expect(page.getByRole("alertdialog", { name: "Disconnect Google Workspace?" })).toHaveCount(0);
  const connect = page.getByRole("button", { name: "Connect Google Workspace", exact: true });
  await expect(connect).toBeDisabled();
  await expect(headerStatus(page)).toHaveAttribute("data-status-form", "plain");

  await finishRefresh();
  await expect(connect).toBeDisabled();
  await expect(headerStatus(page)).toHaveAttribute("data-status-form", "plain");
  await expect(page.getByRole("link", { name: "Open Connectors" })).toBeVisible();
});

test("a refresh that began before a schedule change does not bring the old schedule back when it ends after it", async ({ page }) => {
  const server = await openGrantedGoogle(page, { schedule: { enabled: true, intervalHours: 24, nextRunAt: "2026-12-05T06:00:00Z" } });
  await page.route("**/api/connectors/google-workspace/schedule", (route) => {
    server.status = { ...server.status, schedule: { enabled: false, intervalHours: 24, nextRunAt: null } };
    return route.fulfill({ json: server.status });
  });
  await expect(fact(page, "Schedule")).toHaveText("Every 24 hours");
  const finishRefresh = await holdRefresh(page, server);

  await page.getByRole("button", { name: "More Google Workspace actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Disable schedule", exact: true }).click();
  await expect(fact(page, "Schedule")).toHaveText("Off");

  await finishRefresh();
  await expect(fact(page, "Schedule")).toHaveText("Off");
  await expect(page.getByRole("button", { name: "Enable schedule", exact: true })).toBeVisible();
});

test("Google Workspace that the server has no settings for reads as not connected, whatever it recorded before", async ({ page }) => {
  await page.route("**/api/session", (route) => route.fulfill({ json: googleAccess }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
  await page.route("**/api/connectors/google-workspace/latest", (route) =>
    route.fulfill({ json: googleLatestReply(null, "verified") }));
  await page.route("**/api/connectors/google-workspace/status", (route) =>
    route.fulfill({ status: 404, json: { error: "google_workspace_not_configured" } }));
  await routeInventory(page, googleAccess, () => []);
  await page.goto("/google-workspace");
  await expectNotSetUp(page.getByRole("group", { name: "Google Workspace", exact: true }), { isOperator: true });
  await expect(headerStatus(page)).toHaveCount(0);
});

test("each connection page leaves for Connectors from its page menu", async ({ page }) => {
  const opened: string[] = [];
  for (const open of [
    () => openGitHub(page, () => connector("github")),
    () => openGoogle(page, () => connector("google_workspace")),
  ]) {
    await page.unrouteAll({ behavior: "ignoreErrors" });
    await open();
    await page.getByRole("button", { name: /^More .* actions$/ }).click();
    await page.getByRole("menuitem", { name: "Manage connectors" }).click();
    await expect(page.getByRole("heading", { name: "Connectors", exact: true, level: 1 })).toBeVisible();
    opened.push(new URL(page.url()).pathname);
  }
  expect(opened).toEqual(["/connectors", "/connectors"]);
});

test("secondary-line connection health uses supporting size while primary columns stay body size", async ({ page }) => {
  const connectorRow = await openConnectors(page, () => connector("github"));
  const connectorHealth = connectorRow.locator('[data-status-form="on"]');
  await expect(connectorHealth).toHaveCount(1);
  await expect(connectorHealth).not.toHaveAttribute("data-status-size", "supporting");
  await page.setViewportSize({ width: 360, height: 800 });
  await expect(connectorHealth).toHaveCount(1);
  await expect(connectorHealth).toHaveAttribute("data-status-size", "supporting");

  await page.setViewportSize({ width: 1440, height: 900 });
  await page.unrouteAll({ behavior: "ignoreErrors" });
  await page.route("**/api/session", (route) => route.fulfill({ json: coverageOperator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
  await mockConnectorCoverage(page);
  await page.goto("/connector-coverage");
  const coverageRow = page.getByRole("table", { name: "Connectors" }).getByRole("row").filter({ hasText: "GitHub" });
  const coverageHealth = coverageRow.locator('[data-status-form="on"]');
  await expect(coverageHealth).toHaveCount(1);
  await expect(coverageHealth).not.toHaveAttribute("data-status-size", "supporting");
  await page.setViewportSize({ width: 360, height: 800 });
  await expect(coverageHealth).toHaveCount(1);
  await expect(coverageHealth).toHaveAttribute("data-status-size", "supporting");

  await page.setViewportSize({ width: 1440, height: 900 });
  await page.unrouteAll({ behavior: "ignoreErrors" });
  await openGitHub(page, () => connector("github"), () => reportOf([selected("101", "example/billing", { health: "failing" })]));
  const repoRow = page.getByRole("region", { name: "Repositories", exact: true }).getByRole("row").filter({ hasText: "example/billing" });
  const repoHealth = repoRow.locator('[data-status-form="failure"]');
  await expect(repoHealth).toHaveCount(1);
  await expect(repoHealth).not.toHaveAttribute("data-status-size", "supporting");
  await page.setViewportSize({ width: 360, height: 800 });
  await expect(repoHealth).toHaveCount(1);
  await expect(repoHealth).toHaveAttribute("data-status-size", "supporting");
});
