import { expect, test, type Page } from "@playwright/test";
import type { Check, Overview, WorkspaceAccess } from "../src/api";
import { resolveWorkflowNavGroups } from "../src/workspace-nav";
import { scanAccessibility } from "./support/accessibility";
import { routeChecks } from "./support/checkRoutes";

test.describe("Workflow navigation", () => {
  test("groups operator, demo-operator, reviewer, and tester navigation links by workflow", () => {
    const opGroups = resolveWorkflowNavGroups(
      { workspaceId: "alpha", memberId: "op", role: "operator" },
      "overview",
    );
    expect(opGroups.map((g) => ({ title: g.title, keys: g.items.map((i) => i.key) }))).toEqual([
      { title: "Your work", keys: ["my-work"] },
      {
        title: "Monitoring & evidence",
        keys: ["overview", "evidence", "evidence-retention", "connectors", "connector-coverage", "tests", "prowler-scans"],
      },
      {
        title: "Controls & governance",
        keys: [
          "controls", "program-scope", "risk-register", "incidents", "vendors", "changes", "applicability-statements", "policies", "frameworks",
          "iso27001-isms",
          "data-subject-requests",
          "processing-activities",
          "vulnerabilities",
        ],
      },
      {
        title: "Audits & review",
        keys: [
          "engagements", "findings", "internal-audits", "trust-center", "members", "api-tokens", "activity",
          "notifications", "migrations", "setup-check",
        ],
      },
    ]);

    const demoOpGroups = resolveWorkflowNavGroups(
      { workspaceId: "demo", memberId: "op", role: "operator" },
      "overview",
    );
    expect(demoOpGroups.map((g) => ({ title: g.title, keys: g.items.map((i) => i.key) }))).toEqual([
      { title: "Monitoring & evidence", keys: ["overview", "evidence", "connectors"] },
      { title: "Audits & review", keys: ["engagements", "findings"] },
    ]);

    const reviewerGroups = resolveWorkflowNavGroups(
      { workspaceId: "alpha", memberId: "rev", role: "reviewer" },
      "evidence",
    );
    expect(reviewerGroups.map((g) => ({ title: g.title, keys: g.items.map((i) => i.key) }))).toEqual([
      { title: "Your work", keys: ["my-work"] },
      { title: "Monitoring & evidence", keys: ["overview", "evidence", "tests"] },
      { title: "Controls & governance", keys: ["incidents", "vendors", "changes", "data-subject-requests", "vulnerabilities"] },
      { title: "Audits & review", keys: ["engagements", "internal-audits"] },
    ]);

    const testerGroups = resolveWorkflowNavGroups(
      { workspaceId: "alpha", memberId: "test", role: "tester" },
      "findings",
    );
    expect(testerGroups.map((g) => ({ title: g.title, keys: g.items.map((i) => i.key) }))).toEqual([
      { title: "Your work", keys: ["my-work"] },
      { title: "Audits & review", keys: ["findings"] },
    ]);
  });
});

const operatorAccess: WorkspaceAccess = {
  workspaceId: "workflow-fixture",
  memberId: "ops-lead",
  role: "operator",
};

const passedCheck: Check = {
  id: "chk-passed-102",
  title: "Protected branch checks",
  description: "Verify required status checks.",
  repository: "acme/settlement",
  checkedAt: "2026-12-03T09:00:00Z",
  status: "passed",
  rule: "Status checks required before merge.",
  observations: [],
};

function buildOverview(access: WorkspaceAccess, checks: readonly Check[]): Overview {
  return {
    access,
    total: checks.length,
    passed: checks.filter((c) => c.status === "passed").length,
    failed: checks.filter((c) => c.status === "failed").length,
    insufficientEvidence: checks.filter((c) => c.status === "insufficient_evidence").length,
    tenantCount: 0, repositoryCount: new Set(checks.map((c) => c.repository)).size,
    latestCheckedAt: checks[0]?.checkedAt ?? null,
    recentChecks: checks.slice(0, 5).map(({ id, title, repository, checkedAt, status }) => ({
      id,
      title,
      repository,
      checkedAt,
      status,
    })),
  };
}

async function expectNoOverflowAndAccessible(page: Page) {
  const { scrollWidth, clientWidth } = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    clientWidth: document.documentElement.clientWidth,
  }));
  expect(scrollWidth).toBeLessThanOrEqual(clientWidth);

  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
}

test("groups signed-in navigation by workflow and restores mobile drawer focus on pointer open + Escape", { tag: "@matrix" }, async ({
  page,
}) => {
  await page.route("**/api/session", (route) => route.fulfill({ json: operatorAccess }));
  await page.route("**/api/overview", (route) =>
    route.fulfill({ json: buildOverview(operatorAccess, [passedCheck]) }),
  );
  await routeChecks(page, (route) =>
    route.fulfill({ json: { access: operatorAccess, checks: [passedCheck] } }),
  );
  await page.route("**/api/workspace/readiness/evidence-requests*", (route) =>
    route.fulfill({
      json: {
        access: operatorAccess,
        scope: "mine",
        asOf: "2026-12-03",
        totalOverdue: 0,
        requests: [],
        nextAfter: null,
      },
    }),
  );
  await page.route("**/api/program/scope*", (route) =>
    route.fulfill({ json: { access: operatorAccess, entries: [], nextBefore: null } }),
  );
  await page.route("**/api/connectors/github/coverage", (route) =>
    route.fulfill({
      json: {
        workspaceId: operatorAccess.workspaceId,
        memberId: operatorAccess.memberId,
        configured: false,
        repository: null,
        scopeStatus: "not_configured",
        lastVerifiedAt: null,
        asOf: "2026-12-03T09:00:00Z",
        coverage: null,
        cadence: null,
        freshness: "unknown",
      },
    }),
  );
  await page.route("**/api/connectors/github/schedule*", (route) =>
    route.fulfill({
      json: {
        workspaceId: operatorAccess.workspaceId,
        memberId: operatorAccess.memberId,
        configured: false,
        requiresScopeRefresh: false,
        schedule: null,
        runs: [],
        nextBefore: null,
      },
    }),
  );
  await page.route("**/api/remediations/github*", (route) => route.fulfill({ status: 404 }));

  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Home", exact: true, level: 1 })).toBeVisible();

  const compact = (page.viewportSize()?.width ?? 1440) < 1024;
  if (compact) {
    const toggle = page.getByRole("button", { name: "Open navigation", exact: true });
    await expect(toggle).toBeVisible();
    const box = await toggle.boundingBox();
    expect(box && box.width >= 44 && box.height >= 44).toBe(true);
    await toggle.click();
    const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });
    await expect(drawer).toBeVisible();
    for (const groupTitle of ["Monitoring & evidence", "Controls & governance", "Audits & review"]) {
      await expect(drawer.getByText(groupTitle, { exact: true })).toBeVisible();
    }
    await page.keyboard.press("Escape");
    await expect(drawer).toBeHidden();
    await expect(toggle).toBeFocused();
  } else {
    const sidebar = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    await expect(sidebar).toBeVisible();
    for (const groupTitle of ["Monitoring & evidence", "Controls & governance", "Audits & review"]) {
      await expect(sidebar.getByText(groupTitle, { exact: true })).toBeVisible();
    }
  }

  await expectNoOverflowAndAccessible(page);
});
