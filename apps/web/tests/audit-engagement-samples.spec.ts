import { expect, test, type Page, type Route } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { PopulationDetail, PopulationSummary } from "../src/audit-engagements/populationsTransport";
import { releasedTeam } from "./support/auditTeam";
import { routeContinuity } from "./support/engagementAssurance";
import { person } from "./support/people";

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "daniel-okafor", role: "reviewer" } satisfies WorkspaceAccess;
const priya = person("priya-shah", "Priya Shah");
const daniel = person("daniel-okafor", "Daniel Okafor");
const digest = `sha256:${"c".repeat(64)}`;

const engagement = {
  id: "eng-1",
  workspaceId: operator.workspaceId,
  title: "FY2026 SOC 2 Type II",
  ...releasedTeam,
  assuranceType: "soc2_type2" as const,
  periodFrom: "2026-01-01",
  periodUntil: "2026-12-31",
  periodState: "in_progress" as const,
  auditorFirm: "Halden & Partners LLP",
  frameworkPack: { origin: "shipped" as const, framework: "aicpa-soc2-security", edition: "2017", name: "SOC 2 Security" },
  createdByMemberId: operator.memberId,
  createdBy: priya,
  createdAt: "2026-11-01T09:00:00Z",
  revokedAt: null,
  revokedByMemberId: null,
};

function population(overrides: Partial<PopulationSummary> = {}): PopulationSummary {
  return {
    id: "7",
    kind: "github_merged_pull_requests",
    sourceLabel: "northwind/payments-api",
    controlId: null,
    controlTitle: null,
    version: 1,
    latest: true,
    periodFrom: "2026-01-01T00:00:00Z",
    periodUntil: "2026-11-15T00:00:00Z",
    rule: "Every pull request merged into the repository in the period, from the change approval checks.",
    rowCount: 3,
    digest,
    completeness: "incomplete",
    gaps: [{ from: "2026-03-01T00:00:00Z", until: "2026-03-04T00:00:00Z", state: "not_collected" }],
    generatedBy: priya,
    generatedAt: "2026-11-15T09:00:00Z",
    releasedAt: null,
    sampleCount: 0,
    outstandingSamples: 0,
    ...overrides,
  };
}

const rows = [1, 2, 3].map((ordinal) => ({
  ordinal,
  itemKey: `pull_request:${100 + ordinal}`,
  label: `northwind/payments-api #${100 + ordinal}`,
  occurredAt: `2026-0${ordinal + 3}-10T12:00:00Z`,
  facts: { pullRequest: 100 + ordinal, outcome: "passed" },
  drawId: null,
}));

async function routeEngagement(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await routeContinuity(page, access);
  await page.route(/\/api\/audit-engagements(?:\?|$)/, (route) => route.fulfill({
    json: { access, engagements: [engagement], nextAfter: null },
  }));
  await page.route("**/api/audit-engagements/eng-1", (route) => route.fulfill({
    json: { access, engagement, reviewers: [], selections: [], reviewSummary: { accepted: 0, waitingForReview: 0, flagged: 0 } },
  }));
  await page.route("**/api/audit-engagements/eng-1/feedback*", (route) => route.fulfill({
    json: { access, entries: [], nextBefore: null },
  }));
}

function detail(access: WorkspaceAccess, summary: PopulationSummary, draws: PopulationDetail["draws"] = []) {
  return { access, population: summary, rows, nextAfter: null, draws };
}

test("the operator generates a population, sees its gap and shares it with the audit team", async ({ page }) => {
  await routeEngagement(page, operator);
  let current: PopulationSummary | null = null;
  const generated: unknown[] = [];
  await page.route(/\/api\/audit-engagements\/eng-1\/populations(?:\?|$)/, async (route: Route) => {
    if (route.request().method() === "POST") {
      generated.push(route.request().postDataJSON());
      current = population();
      await route.fulfill({ json: { access: operator, population: current } });
      return;
    }
    await route.fulfill({ json: {
      access: operator,
      populations: current ? [current] : [],
      sources: [
        { kind: "github_merged_pull_requests", label: "northwind/payments-api", repositoryId: "770011" },
        { kind: "people_joined", label: "People register" },
      ],
    } });
  });
  await page.route(/\/api\/audit-engagements\/eng-1\/populations\/7(?:\?|$)/, (route) => route.fulfill({
    json: detail(operator, current ?? population()),
  }));
  let released = false;
  await page.route("**/api/audit-engagements/eng-1/populations/7/release", async (route) => {
    released = true;
    current = population({ releasedAt: "2026-11-15T10:00:00Z" });
    await route.fulfill({ json: { access: operator, population: current } });
  });

  await page.goto("/audit-engagements?engagement=eng-1&section=samples");
  const region = page.getByRole("region", { name: "Populations and samples" });
  await expect(region.getByText("No populations yet")).toBeVisible();

  await region.getByRole("button", { name: "Generate population" }).click();
  const drawer = page.getByRole("dialog", { name: "Generate population" });
  await drawer.getByRole("radio", { name: "Pull requests merged in northwind/payments-api" }).check();
  await drawer.getByRole("button", { name: "Generate population" }).click();
  expect(generated).toEqual([{
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    kind: "github_merged_pull_requests",
    repositoryId: "770011",
  }]);

  const panel = page.getByRole("dialog", { name: "Merged pull requests · northwind/payments-api" });
  await expect(panel).toBeVisible();
  await expect(panel.getByText("Not collected")).toBeVisible();
  await expect(panel.getByText("northwind/payments-api #102")).toBeVisible();
  await expect(panel.getByRole("link", { name: "Download CSV" })).toHaveAttribute(
    "href", "/api/audit-engagements/eng-1/populations/7/export",
  );
  await expect(panel.getByRole("button", { name: "Draw samples" })).toHaveCount(0);
  await panel.getByRole("button", { name: "Share with audit team" }).click();
  await expect.poll(() => released).toBe(true);
  await expect(panel.getByRole("button", { name: "Share with audit team" })).toHaveCount(0);
});

test("the audit team draws a seeded random sample from a shared population", async ({ page }) => {
  await routeEngagement(page, reviewer);
  let current = population({ releasedAt: "2026-11-15T10:00:00Z", completeness: "complete", gaps: [] });
  let draws: PopulationDetail["draws"] = [];
  await page.route(/\/api\/audit-engagements\/eng-1\/populations(?:\?|$)/, (route) => route.fulfill({
    json: { access: reviewer, populations: [current], sources: [] },
  }));
  await page.route(/\/api\/audit-engagements\/eng-1\/populations\/7(?:\?|$)/, (route) => route.fulfill({
    json: detail(reviewer, current, draws),
  }));
  const posted: unknown[] = [];
  await page.route("**/api/audit-engagements/eng-1/populations/7/draws", async (route) => {
    posted.push(route.request().postDataJSON());
    current = { ...current, sampleCount: 2 };
    const draw = {
      id: "3", method: "random" as const, seed: "fy26-q4", algorithm: "sha256-rank-v1", populationDigest: digest,
      size: 2, drawnBy: daniel, drawnAt: "2026-11-16T09:00:00Z", ordinals: [1, 3],
    };
    draws = [draw];
    await route.fulfill({ json: { access: reviewer, population: current, draw } });
  });

  await page.goto("/audit-engagements?engagement=eng-1&section=samples");
  const region = page.getByRole("region", { name: "Populations and samples" });
  await expect(region.getByRole("button", { name: "Generate population" })).toHaveCount(0);
  await region.getByRole("button", { name: "Open Merged pull requests · northwind/payments-api" }).click();

  const panel = page.getByRole("dialog", { name: "Merged pull requests · northwind/payments-api" });
  await expect(panel.getByRole("button", { name: "Share with audit team" })).toHaveCount(0);
  await panel.getByRole("button", { name: "Draw samples" }).click();
  const drawer = page.getByRole("dialog", { name: "Draw samples" });
  await drawer.getByRole("button", { name: "Record samples" }).click();
  await expect(drawer.getByText("Enter how many rows to draw.")).toBeVisible();
  expect(posted).toEqual([]);

  const size = drawer.getByRole("spinbutton", { name: "Rows to draw" });
  await size.fill("4");
  await size.blur();
  await expect(drawer.getByText("Only 3 rows left to sample.")).toBeVisible();
  await size.fill("2");
  await size.blur();
  await drawer.getByRole("textbox", { name: "Seed" }).fill("fy26-q4");
  await drawer.getByRole("button", { name: "Record samples" }).click();
  await expect.poll(() => posted).toEqual([{
    workspaceId: reviewer.workspaceId, memberId: reviewer.memberId, method: "random", size: 2, seed: "fy26-q4",
  }]);
  await expect(drawer).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Notifications" }).getByText("Samples recorded")).toBeVisible();
  await expect(panel.getByText("sha256-rank-v1")).toBeVisible();
});
