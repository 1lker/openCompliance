import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import { connector, routeInventory, type Connector } from "./support/connectorInventory";
import { reportOf, routeOperatorSession, routeRepositories } from "./support/githubRepositories";
import { googleLatestReply, googleStatusReply } from "./support/google-contract";
import { expectNotSetUp } from "./support/notSetUp";

const githubAccess = { workspaceId: "example", memberId: "operator", role: "operator" } satisfies WorkspaceAccess;
const googleAccess = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const lastCompleteRun = "2026-12-03T06:00:00Z";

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

/** Opens the GitHub page with the connection configured and the inventory serving `item()` on every read. */
async function openGitHub(page: Page, item: () => Connector) {
  await routeRepositories(page, () => reportOf([]));
  await routeOperatorSession(page);
  await page.route("**/api/connectors/github", (route) => route.fulfill({
    json: { workspaceId: githubAccess.workspaceId, memberId: githubAccess.memberId, configured: true },
  }));
  const reads = await routeInventory(page, githubAccess, () => [item()]);
  await page.goto("/?view=github");
  return reads;
}

/** Opens the Google Workspace page with its settings present and the inventory serving `item()`. */
async function openGoogle(page: Page, item: () => Connector) {
  await page.route("**/api/session", (route) => route.fulfill({ json: googleAccess }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
  await page.route("**/api/connectors/google-workspace/latest", (route) =>
    route.fulfill({ json: googleLatestReply(null, "configured") }));
  await page.route("**/api/connectors/google-workspace/status", (route) =>
    route.fulfill({ json: googleStatusReply() }));
  await routeInventory(page, googleAccess, () => [item()]);
  await page.goto("/google-workspace");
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
    expect(await words(page, "Connection"), name).toBe(onGitHub);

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
