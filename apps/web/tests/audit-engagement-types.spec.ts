import { expect, test, type Page } from "@playwright/test";
import { scanAccessibility } from "./support/accessibility";
import {
  engagementRecord, mockOperatorWorld, mockReviewerWorld, northwindWorld, reviewerEngagements,
} from "./support/auditTeamMocks";
import { changePolicy, routeContinuity, socPack } from "./support/engagementAssurance";

async function expectAccessible(page: Page) {
  const results = await scanAccessibility(page, (axe) =>
    axe.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"]));
  expect(results.violations.map(({ id, nodes }) => ({ id, targets: nodes.map(({ target }) => target) }))).toEqual([]);
}

async function choose(page: Page, field: RegExp, option: RegExp) {
  await page.getByRole("dialog", { name: "Create audit engagement" }).getByRole("combobox", { name: field }).click();
  await page.getByRole("option", { name: option }).click();
  // A multiple choice keeps its list open; a single choice closes it, and Escape would close the drawer.
  if (await page.getByRole("listbox").isVisible()) await page.keyboard.press("Escape");
}

test("operator opens a SOC 2 Type 1 at an as-of date with its framework, scope, auditor firm and policy", async ({ page }) => {
  const world = northwindWorld();
  await mockOperatorWorld(page, world);
  await page.route("**/api/audit-engagements", async (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    const body = route.request().postDataJSON() as Record<string, unknown>;
    world.writes.push({ path: "/api/audit-engagements", body });
    const created = engagementRecord({
      id: "eng-new", title: body.title, assuranceType: body.assuranceType, asOfOn: body.asOfOn,
      periodFrom: body.asOfOn, periodUntil: "2026-11-01", lifecycle: "planned", auditorFirm: body.auditorFirm,
      frameworkPack: { origin: socPack.origin, framework: socPack.framework, edition: socPack.edition, name: socPack.name },
      scopeEntries: [{ id: "11", kind: "system", name: "Ledger" }, { id: "12", kind: "system", name: "Payments API" }],
      accessStartsOn: body.accessStartsOn, accessEndsOn: body.accessEndsOn, activeReviewers: 1,
    });
    world.engagements.unshift(created);
    world.reviewers["eng-new"] = [];
    return route.fulfill({ status: 201, json: created });
  });
  await page.route(/\/api\/audit-engagements\/eng-new$/, (route) => {
    const engagement = world.engagements.find((candidate) => candidate.id === "eng-new");
    return route.fulfill({
      json: {
        access: { workspaceId: "northwind", memberId: "ilker-yoru", role: "operator" }, engagement, reviewers: [],
        selections: [],
        policies: [{ policyId: changePolicy.id, revision: 2, title: changePolicy.title, effectiveFrom: "2026-03-01" }],
      },
    });
  });
  await page.goto("/?view=engagements");

  await page.getByRole("button", { name: "Create engagement" }).click();
  const drawer = page.getByRole("dialog", { name: "Create audit engagement" });
  await drawer.getByLabel("Engagement title").fill("FY2026 SOC 2 Type I");
  await choose(page, /^Audit type/, /^SOC 2 Type 1/);
  await expect(drawer.getByLabel("Audit period start")).toHaveCount(0);
  await drawer.getByLabel("As of", { exact: true }).fill("2026-10-31");
  await drawer.getByLabel("Auditor firm").fill("Halden & Partners LLP");
  await choose(page, /^Framework pack/, /^SOC 2 Trust Services Criteria/);
  await choose(page, /^Program scope/, /^Payments API/);
  await choose(page, /^Program scope/, /^Ledger/);
  await choose(page, /^Policies/, /^Change management/);
  await drawer.getByLabel("Access starts").fill("2027-01-04");
  await drawer.getByLabel("Access ends").fill("2027-03-31");
  await expectAccessible(page);
  await drawer.getByRole("button", { name: "Create engagement" }).click();

  await expect(drawer).toHaveCount(0);
  const created = world.writes.find(({ path }) => path === "/api/audit-engagements")!.body;
  expect(created).toMatchObject({
    assuranceType: "soc2_type1", asOfOn: "2026-10-31", auditorFirm: "Halden & Partners LLP",
    frameworkPack: { origin: "custom", framework: "soc2", edition: "2017" },
    scopeEntryIds: ["11", "12"], policyIds: ["7"],
  });
  expect(created).not.toHaveProperty("periodFrom");
  expect(created).not.toHaveProperty("periodUntil");

  const detail = page.locator(".engagements-detail-sheet");
  await expect(detail.getByText("SOC 2 Type 1", { exact: true })).toBeVisible();
  await expect(detail.getByText("As of (UTC)")).toBeVisible();
  await expect(detail.getByText("As of 31 Oct 2026")).toBeVisible();
  await expect(page.getByRole("region", { name: "GitHub collection continuity" })).toHaveCount(0);
  await expect(detail.getByText("SOC 2 Trust Services Criteria, edition 2017")).toBeVisible();
  await expect(detail.getByText("Ledger, Payments API")).toBeVisible();
  const policies = page.getByRole("list", { name: "Pinned policy versions" });
  await expect(policies.getByText("Version 2, in force from 1 Mar 2026")).toBeVisible();
});

test("a reviewer sees a three-week March outage of a Type 2 period listed as a gap and cannot change the type", async ({ page }) => {
  const [engagement] = reviewerEngagements(1);
  Object.assign(engagement!, {
    assuranceType: "soc2_type2", lifecycle: "fieldwork", periodFrom: "2026-01-01", periodUntil: "2026-07-01",
    auditorFirm: "Halden & Partners LLP",
  });
  await mockReviewerWorld(page, [engagement!]);
  await routeContinuity(page, { workspaceId: "northwind", memberId: "priya-shah", role: "reviewer" }, [{
    source: "github", repositoryId: "42", repository: "northwind/payments-api", gaps: 1,
    intervals: [
      { from: "2026-01-01T00:00:00Z", until: "2026-03-01T00:00:00Z", state: "complete" },
      { from: "2026-03-01T00:00:00Z", until: "2026-03-22T00:00:00Z", state: "not_connected" },
      { from: "2026-03-22T00:00:00Z", until: "2026-07-01T00:00:00Z", state: "complete" },
    ],
  }]);
  await page.goto("/?view=engagements");

  const continuity = page.getByRole("region", { name: "GitHub collection continuity" });
  await expect(continuity.getByText("northwind/payments-api", { exact: true })).toBeVisible();
  await expect(continuity.getByText("1 gap", { exact: true })).toBeVisible();
  const intervals = continuity.getByRole("list", { name: "Collection of northwind/payments-api over the period" });
  await expect(intervals.getByRole("listitem")).toHaveCount(3);
  await expect(intervals.getByRole("listitem").nth(1)).toContainText("Not connected");
  await expect(intervals.getByRole("listitem").nth(1)).toContainText("1 Mar 2026, 00:00 UTC to 22 Mar 2026, 00:00 UTC");
  await expect(page.getByText("SOC 2 Type 2", { exact: true }).first()).toBeVisible();
  await expect(page.getByRole("combobox", { name: /Audit type/ })).toHaveCount(0);
  await expectAccessible(page);
});

test("continuity names the connectors it does not check, and without GitHub offers to connect it", async ({ page }) => {
  const world = northwindWorld();
  world.engagements[0] = { ...world.engagements[0]!, assuranceType: "soc2_type2", periodFrom: "2026-01-01", periodUntil: "2026-07-01", periodState: "ended" };
  await mockOperatorWorld(page, world);
  await routeContinuity(page, { workspaceId: "northwind", memberId: "ilker-yoru", role: "operator" }, [], {
    githubConnected: false, uncheckedConnectors: ["google_workspace"],
  });
  await page.goto("/?view=engagements&engagement=eng-1");

  const continuity = page.getByRole("region", { name: "GitHub collection continuity" });
  await expect(continuity).toContainText("Google Workspace");
  await expect(continuity.getByRole("heading", { name: "GitHub is not connected" })).toBeVisible();
  await expect(continuity.getByRole("link", { name: "Open GitHub connection" })).toHaveAttribute("href", "/github");
  await expectAccessible(page);
});
