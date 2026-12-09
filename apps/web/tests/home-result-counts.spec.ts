import { expect, test, type Page } from "@playwright/test";
import type { Check, Overview, WorkspaceAccess } from "../src/api";
import type { MyWork, WorkGroup } from "../src/my-work/transport";
import { MOCK_PAGE_SIZE, routeChecks } from "./support/checkRoutes";

const operator: WorkspaceAccess = { workspaceId: "approval-example", memberId: "example-operator", role: "operator" };

const emptyGroup: WorkGroup = { total: 0, items: [], nextCursor: null };

const emptyMyWork: MyWork = {
  access: operator,
  asOf: "2026-12-03T09:30:00Z",
  dueSoonDays: 7,
  asked: ["control_review", "evidence_request", "failed_check", "insufficient_evidence"],
  groups: { overdue: emptyGroup, dueSoon: emptyGroup, upcoming: emptyGroup, waiting: emptyGroup, noDate: emptyGroup },
};

function makeCheck(overrides: Partial<Check> & Pick<Check, "id" | "title" | "status" | "checkedAt">): Check {
  return {
    description: "Verify the check rule against recorded observations.",
    repository: "example/payments",
    rule: "Production changes require independent approval.",
    observations: [],
    ...overrides,
  };
}

function summarize(checks: readonly Check[], access: WorkspaceAccess): Overview {
  let passed = 0;
  let failed = 0;
  let insufficientEvidence = 0;
  for (const check of checks) {
    if (check.status === "passed") passed += 1;
    else if (check.status === "failed") failed += 1;
    else if (check.status === "insufficient_evidence") insufficientEvidence += 1;
  }
  return {
    access,
    total: checks.length,
    passed,
    failed,
    insufficientEvidence,
    repositoryCount: new Set(checks.map((check) => check.repository)).size,
    tenantCount: 0,
    latestCheckedAt: checks[0]?.checkedAt ?? null,
    recentChecks: checks.slice(0, 5).map(({ id, title, repository, checkedAt, status }) => ({
      id, title, repository, checkedAt, status,
    })),
  };
}

async function routeHomeAndEvidence(page: Page, checks: readonly Check[]) {
  const summaryRequests: URL[] = [];
  page.on("request", (request) => {
    const url = new URL(request.url());
    if (request.method() === "GET" && url.pathname === "/api/check-summaries") summaryRequests.push(url);
  });
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/overview", (route) => route.fulfill({ json: summarize(checks, operator) }));
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks: [...checks] } }));
  await page.route("**/api/my-work", (route) => route.fulfill({ json: emptyMyWork }));
  await page.route("**/api/framework-packs", (route) => route.fulfill({ json: { access: operator, packs: [] } }));
  await page.route("**/api/workspace/activity*", (route) => route.fulfill({
    json: { access: operator, events: [], nextBefore: null },
  }));
  await page.route("**/api/workspace/setup-checklist", (route) => route.fulfill({
    status: 404, json: { error: "not_found" },
  }));
  await page.route("**/api/workspace/readiness/evidence-requests*", (route) => route.fulfill({
    json: { access: operator, scope: "mine", asOf: "2026-12-03", totalOverdue: 0, requests: [], nextAfter: null },
  }));
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, entries: [], nextBefore: null },
  }));
  await page.route("**/api/connectors/github/coverage", (route) => route.fulfill({
    json: {
      workspaceId: operator.workspaceId,
      memberId: operator.memberId,
      configured: false,
      repository: null,
      scopeStatus: "not_configured",
      lastVerifiedAt: null,
      asOf: "2026-12-03T09:00:00Z",
      coverage: null,
      cadence: null,
      freshness: "unknown",
    },
  }));
  await page.route("**/api/connectors/github/schedule*", (route) => route.fulfill({
    json: {
      workspaceId: operator.workspaceId,
      memberId: operator.memberId,
      configured: false,
      requiresScopeRefresh: false,
      schedule: null,
      runs: [],
      nextBefore: null,
    },
  }));
  await page.route("**/api/remediations/github*", (route) => route.fulfill({
    json: { workspaceId: operator.workspaceId, memberId: operator.memberId, tasks: [], nextBefore: null },
  }));
  return summaryRequests;
}

const checkRows = (page: Page) => page.getByRole("table", { name: "Checks", exact: true }).getByRole("button");

test("each Home result count opens Evidence filtered to that result with matching checks, and Back restores prior states", async ({ page }) => {
  const checks: Check[] = [
    makeCheck({ id: "chk-fail-1", title: "Release 5.1 change approval", status: "failed", checkedAt: "2026-12-03T09:07:00Z" }),
    makeCheck({ id: "chk-fail-2", title: "Release 5.0 change approval", status: "failed", checkedAt: "2026-12-03T09:06:00Z" }),
    makeCheck({ id: "chk-insuff-1", title: "Emergency hotfix review", status: "insufficient_evidence", checkedAt: "2026-12-03T09:05:00Z" }),
    makeCheck({ id: "chk-pass-1", title: "Main branch protection", status: "passed", checkedAt: "2026-12-03T09:04:00Z" }),
    makeCheck({ id: "chk-pass-2", title: "Dependency scanning active", status: "passed", checkedAt: "2026-12-03T09:03:00Z" }),
    makeCheck({ id: "chk-pass-3", title: "Signed release tags", status: "passed", checkedAt: "2026-12-03T09:02:00Z" }),
    makeCheck({ id: "chk-na-1", title: "Legacy FTP decommission", status: "not_applicable", checkedAt: "2026-12-03T09:01:00Z" }),
  ];
  const requests = await routeHomeAndEvidence(page, checks);

  await page.goto("/");
  const results = page.getByRole("region", { name: "Coverage", exact: true }).getByLabel("Check results");
  const failedLink = results.getByRole("link", { name: "Failed: 2 of 7 checks", exact: true });
  const insufficientLink = results.getByRole("link", { name: "Insufficient evidence: 1 of 7 checks", exact: true });
  const passedLink = results.getByRole("link", { name: "Passed: 3 of 7 checks", exact: true });
  const notApplicableLink = results.getByRole("link", { name: "Not applicable: 1 of 7 checks", exact: true });

  await expect(failedLink).toHaveAttribute("href", "/evidence?result=failed");
  await expect(insufficientLink).toHaveAttribute("href", "/evidence?result=insufficient_evidence");
  await expect(passedLink).toHaveAttribute("href", "/evidence?result=passed");
  await expect(notApplicableLink).toHaveAttribute("href", "/evidence?result=not_applicable");

  // Open Failed count -> /evidence?result=failed with the exact 2 failed checks.
  await failedLink.click();
  await expect(page).toHaveURL((url) => url.pathname === "/evidence" && url.searchParams.get("result") === "failed");
  await expect(page.getByRole("combobox", { name: "Result" })).toContainText("Failed");
  await expect(checkRows(page)).toHaveCount(2);
  await expect(checkRows(page).nth(0)).toContainText("Release 5.1 change approval");
  await expect(checkRows(page).nth(1)).toContainText("Release 5.0 change approval");
  await expect(page.getByRole("heading", { level: 2, name: "Release 5.1 change approval", exact: true })).toBeVisible();
  expect(requests.at(-1)?.searchParams.get("result")).toBe("failed");

  // Browser Back returns to Home.
  await page.goBack();
  await expect(page).toHaveURL((url) => url.pathname === "/" && url.search === "");
  await expect(notApplicableLink).toBeVisible();

  // Open Not applicable count -> /evidence?result=not_applicable with the exact 1 check.
  await notApplicableLink.click();
  await expect(page).toHaveURL((url) => url.pathname === "/evidence" && url.searchParams.get("result") === "not_applicable");
  await expect(page.getByRole("combobox", { name: "Result" })).toContainText("Not applicable");
  await expect(checkRows(page)).toHaveCount(1);
  await expect(checkRows(page).first()).toContainText("Legacy FTP decommission");

  // Change result filter inside Evidence -> updates URL and filtered rows, persists across reload.
  await page.getByRole("combobox", { name: "Result" }).click();
  await page.getByRole("option", { name: "Passed", exact: true }).click();
  await expect(page).toHaveURL((url) => url.pathname === "/evidence" && url.searchParams.get("result") === "passed");
  await expect(checkRows(page)).toHaveCount(3);
  await expect(checkRows(page).nth(0)).toContainText("Main branch protection");
  await expect(checkRows(page).nth(1)).toContainText("Dependency scanning active");
  await expect(checkRows(page).nth(2)).toContainText("Signed release tags");

  await page.reload();
  await expect(page).toHaveURL((url) => url.pathname === "/evidence" && url.searchParams.get("result") === "passed");
  await expect(page.getByRole("combobox", { name: "Result" })).toContainText("Passed");
  await expect(checkRows(page)).toHaveCount(3);

  // Browser Back restores the previous result filter from URL history.
  await page.goBack();
  await expect(page).toHaveURL((url) => url.pathname === "/evidence" && url.searchParams.get("result") === "not_applicable");
  await expect(page.getByRole("combobox", { name: "Result" })).toContainText("Not applicable");
  await expect(checkRows(page)).toHaveCount(1);
  await expect(checkRows(page).first()).toContainText("Legacy FTP decommission");

  // Clearing the filter drops ?result and lists all 7 checks.
  await page.getByRole("button", { name: "Clear filter", exact: true }).click();
  await expect(page).toHaveURL((url) => url.pathname === "/evidence" && !url.searchParams.has("result"));
  await expect(page.getByRole("combobox", { name: "Result" })).toContainText("All results");
  await expect(checkRows(page)).toHaveCount(checks.length);
});

test("zero-count link opens an empty filtered list that can be cleared, and paging keeps the active result filter", async ({ page }) => {
  const zeroCaseChecks: Check[] = [
    makeCheck({ id: "chk-z-1", title: "Branch protection check", status: "failed", checkedAt: "2026-12-03T09:03:00Z" }),
    makeCheck({ id: "chk-z-2", title: "Review approval check", status: "passed", checkedAt: "2026-12-03T09:02:00Z" }),
    makeCheck({ id: "chk-z-3", title: "Release signing check", status: "passed", checkedAt: "2026-12-03T09:01:00Z" }),
  ];
  await routeHomeAndEvidence(page, zeroCaseChecks);

  await page.goto("/");
  const results = page.getByRole("region", { name: "Coverage", exact: true }).getByLabel("Check results");
  const zeroLink = results.getByRole("link", { name: "Insufficient evidence: 0 of 3 checks", exact: true });
  await expect(zeroLink).toHaveAttribute("href", "/evidence?result=insufficient_evidence");
  await zeroLink.click();

  await expect(page).toHaveURL((url) => url.pathname === "/evidence" && url.searchParams.get("result") === "insufficient_evidence");
  await expect(page.getByRole("combobox", { name: "Result" })).toContainText("Insufficient evidence");
  await expect(page.getByRole("table", { name: "Checks", exact: true })).toHaveCount(0);
  await expect(page.getByRole("status").filter({ hasText: "Loading check" })).toHaveCount(0);

  await page.getByRole("button", { name: "Clear filter", exact: true }).click();
  await expect(page).toHaveURL((url) => url.pathname === "/evidence" && !url.searchParams.has("result"));
  await expect(checkRows(page)).toHaveCount(3);
});

test("paging keeps the active result filter and an unknown result parameter reads unfiltered", async ({ page }) => {
  const pagedChecks: Check[] = [
    ...Array.from({ length: MOCK_PAGE_SIZE + 3 }, (_, index) => makeCheck({
      id: `chk-failed-${String(index + 1).padStart(3, "0")}`,
      title: `Failed check ${String(index + 1).padStart(3, "0")}`,
      status: "failed",
      checkedAt: new Date(Date.UTC(2026, 11, 3) - (index + 1) * 60_000).toISOString(),
    })),
    makeCheck({
      id: "chk-passed-extra",
      title: "Passed control check",
      status: "passed",
      checkedAt: "2026-12-03T00:00:00Z",
    }),
  ];
  const requests = await routeHomeAndEvidence(page, pagedChecks);

  await page.goto("/evidence?result=failed");
  await expect(checkRows(page)).toHaveCount(MOCK_PAGE_SIZE);
  const older = page.getByRole("link", { name: "Older checks", exact: true });
  await expect(older).toHaveAttribute("href", /\/evidence\?result=failed&afterCheckedAt=/);

  await older.click();
  await expect(page).toHaveURL((url) => url.pathname === "/evidence"
    && url.searchParams.get("result") === "failed"
    && url.searchParams.has("afterId"));
  await expect(checkRows(page)).toHaveCount(3);
  await expect(page.getByText("Passed control check")).toHaveCount(0);

  const newest = page.getByRole("link", { name: "Newest checks", exact: true });
  await expect(newest).toHaveAttribute("href", "/evidence?result=failed");
  await newest.click();
  await expect(page).toHaveURL((url) => url.pathname === "/evidence"
    && url.searchParams.get("result") === "failed"
    && !url.searchParams.has("afterId"));
  await expect(checkRows(page)).toHaveCount(MOCK_PAGE_SIZE);

  // Malformed ?result value is ignored rather than sending an invalid API query.
  await page.goto("/evidence?result=not_a_real_result");
  await expect(page.getByRole("combobox", { name: "Result" })).toContainText("All results");
  await expect(checkRows(page)).toHaveCount(MOCK_PAGE_SIZE);
  expect(requests.at(-1)?.searchParams.get("result")).toBeNull();
});
