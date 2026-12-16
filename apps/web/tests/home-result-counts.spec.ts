import { expect, test, type Page } from "@playwright/test";
import type { Check, CheckSource, Overview, WorkspaceAccess } from "../src/api";
import type { MyWork, WorkGroup } from "../src/my-work/transport";
import { MOCK_PAGE_SIZE, routeChecks } from "./support/checkRoutes";
import { clippedButtons, clippedStatuses, doubleTextSize, horizontalOverflow } from "./support/textZoom";

const operator: WorkspaceAccess = { workspaceId: "approval-example", memberId: "example-operator", role: "operator" };

const emptyGroup: WorkGroup = { total: 0, items: [], nextCursor: null };

const emptyMyWork: MyWork = {
  access: operator,
  asOf: "2026-12-03T09:30:00Z",
  dueSoonDays: 7,
  asked: ["control_review", "evidence_request", "failed_check", "insufficient_evidence"],
  groups: { overdue: emptyGroup, dueToday: emptyGroup, dueSoon: emptyGroup, upcoming: emptyGroup, waiting: emptyGroup, noDate: emptyGroup },
};

function makeSource(
  provider: CheckSource["provider"],
  ruleId: string,
  targetName: string,
): CheckSource {
  return {
    provider,
    ruleId,
    targetName,
    coverage: "complete",
    coverageReasons: [],
    health: "verified",
  };
}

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
  const detailRequests: URL[] = [];
  page.on("request", (request) => {
    if (request.method() !== "GET") return;
    const url = new URL(request.url());
    if (url.pathname === "/api/check-summaries") summaryRequests.push(url);
    else if (/^\/api\/checks\/[^/]+$/.test(url.pathname)) detailRequests.push(url);
  });
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/overview", (route) => route.fulfill({ json: summarize(checks, operator) }));
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks: [...checks] } }));
  // The opened check shows its review beside it. A review 404 would mean the check left this workspace, and
  // Evidence would read its page again to find out.
  await page.route("**/api/checks/*/review", (route) => {
    const checkId = new URL(route.request().url()).pathname.split("/")[3];
    const check = checks.find((candidate) => candidate.id === checkId);
    return check
      ? route.fulfill({ json: {
        ...operator, checkId: check.id, evidenceRevisionDigest: `sha256:${"4e".repeat(32)}`, disposition: "pending_review",
        currentDisposition: null, dispositionHistory: [], followUps: [], evidence: check,
      } })
      : route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await page.route("**/api/checks/*/revisions/*/redactions*", (route) => route.fulfill({
    json: { access: operator, originalDigest: `sha256:${"4e".repeat(32)}`, redactions: [], nextBefore: null },
  }));
  await page.route("**/api/checks/*/exceptions*", (route) => route.fulfill({
    json: {
      access: operator,
      checkId: new URL(route.request().url()).pathname.split("/")[3],
      evidenceRevisionDigest: `sha256:${"4e".repeat(32)}`,
      eligible: true,
      exception: null,
      earlier: [],
      earlierNextBefore: null,
      latestExpiresAt: "2027-06-10T00:00:00Z",
      maximumMonths: 6,
      coveredBy: null,
      proposalWaitsFor: null,
    },
  }));
  await page.route("**/api/my-work", (route) => route.fulfill({ json: emptyMyWork }));
  await page.route("**/api/framework-packs", (route) => route.fulfill({ json: { access: operator, packs: [] } }));
  await page.route("**/api/workspace/activity*", (route) => route.fulfill({
    json: { access: operator, events: [], nextBefore: null },
  }));
  await page.route("**/api/workspace/setup-checklist", (route) => route.fulfill({
    status: 404, json: { error: "not_found" },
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
  return { summaryRequests, detailRequests };
}

async function pauseClock(page: Page) {
  await page.clock.pauseAt((await page.evaluate(() => Date.now())) + 1000);
}

const checkRows = (page: Page) => page.getByRole("list", { name: "Checks", exact: true }).getByRole("link");

test("each Home result count opens Evidence filtered to that result with matching checks, and Back restores prior states", async ({ page }) => {
  await page.clock.install();
  const checks: Check[] = [
    makeCheck({
      id: "chk-fail-1",
      title: "Release 5.1 change approval",
      status: "failed",
      checkedAt: "2026-12-03T09:07:00Z",
      repository: "example/payments",
      source: makeSource("github", "github.change-approval", "example/payments"),
    }),
    makeCheck({
      id: "chk-fail-2",
      title: "Release 5.0 change approval",
      status: "failed",
      checkedAt: "2026-12-03T09:06:00Z",
      repository: "prod-aws-111",
      source: makeSource("aws", "aws.s3-public-access", "AWS Production Account"),
    }),
    makeCheck({
      id: "chk-insuff-1",
      title: "Emergency hotfix review",
      status: "insufficient_evidence",
      checkedAt: "2026-12-03T09:05:00Z",
      repository: "Google Workspace C01abc",
      source: makeSource("google_workspace", "google-workspace.2sv-enforced", "Workspace Tenant C01abc"),
    }),
    makeCheck({
      id: "chk-pass-1",
      title: "Main branch protection",
      status: "passed",
      checkedAt: "2026-12-03T09:04:00Z",
      repository: "example/payments",
      source: makeSource("github", "github.branch-protection", "example/payments"),
    }),
    makeCheck({
      id: "chk-pass-2",
      title: "Dependency scanning active",
      status: "passed",
      checkedAt: "2026-12-03T09:03:00Z",
      repository: "example/payments",
      source: makeSource("github", "github.dependabot", "example/payments"),
    }),
    makeCheck({
      id: "chk-pass-3",
      title: "Signed release tags",
      status: "passed",
      checkedAt: "2026-12-03T09:02:00Z",
      repository: "prod-aws-111",
      source: makeSource("aws", "aws.release-signing", "AWS Production Account"),
    }),
    makeCheck({
      id: "chk-na-1",
      title: "Legacy FTP decommission",
      status: "not_applicable",
      checkedAt: "2026-12-03T09:01:00Z",
      repository: "example/legacy",
      source: makeSource("github", "github.legacy-ftp", "example/legacy"),
    }),
  ];
  const { summaryRequests: requests, detailRequests } = await routeHomeAndEvidence(page, checks);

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
  await expect(results.locator('[data-status-tone="error"] .oc-status-badge')).toHaveText("Failed");
  await expect(results.locator('[data-status-tone="success"] .oc-status-badge')).toHaveCount(1);

  await expect(results.locator('[data-status-tone="warning"] .oc-status-badge')).toHaveText("Insufficient evidence");

  // Open the Failed link -> /evidence?result=failed with the exact 2 failed checks.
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

  await insufficientLink.click();
  await expect(page).toHaveURL("/evidence?result=insufficient_evidence");
  await expect(checkRows(page)).toHaveCount(1);
  await expect(checkRows(page).first()).toContainText("Emergency hotfix review");
  await expect(page.getByRole("heading", { level: 2, name: "Emergency hotfix review", exact: true })).toBeVisible();
  await page.goBack();
  await expect(notApplicableLink).toBeVisible();

  // Open the Not applicable link -> /evidence?result=not_applicable with the exact 1 check.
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
  await page.getByRole("button", { name: "Clear filters", exact: true }).click();
  await expect(page).toHaveURL((url) => url.pathname === "/evidence" && !url.searchParams.has("result"));
  await expect(page.getByRole("combobox", { name: "Result" })).toContainText("All results");
  await expect(checkRows(page)).toHaveCount(checks.length);
  // One page read and one opened-check read per view: Failed, Insufficient evidence, Not applicable, Passed, reload, Back, Clear filters.
  await expect.poll(() => detailRequests.length).toBe(7);
  expect(requests.map((url) => url.searchParams.get("result"))).toEqual([
    "failed", "insufficient_evidence", "not_applicable", "passed", "passed", "not_applicable", null,
  ]);

  // Search checks is debounced at 150 ms, trims URL writes, and skips whitespace-only and trailing-space no-ops.
  const searchInput = page.getByRole("searchbox", { name: "Search checks" });
  await pauseClock(page);

  const summaryBeforeSpaces = requests.length;
  const detailBeforeSpaces = detailRequests.length;
  await searchInput.focus();
  await searchInput.pressSequentially("   ");
  await expect(searchInput).toHaveValue("   ");
  await page.clock.runFor(300);
  await expect(page).toHaveURL((url) => url.pathname === "/evidence" && !url.searchParams.has("q"));
  expect(requests.length).toBe(summaryBeforeSpaces);
  expect(detailRequests.length).toBe(detailBeforeSpaces);
  await searchInput.fill("");

  const summaryBeforeSearch = requests.length;
  const detailBeforeSearch = detailRequests.length;
  await searchInput.pressSequentially("  change");
  await page.clock.runFor(100);
  await expect(page).toHaveURL((url) => url.pathname === "/evidence" && !url.searchParams.has("q"));
  expect(requests.length).toBe(summaryBeforeSearch);
  expect(detailRequests.length).toBe(detailBeforeSearch);

  await searchInput.pressSequentially(" approval  ");
  await expect(searchInput).toHaveValue("  change approval  ");
  await page.clock.runFor(149);
  await expect(page).toHaveURL((url) => url.pathname === "/evidence" && !url.searchParams.has("q"));
  expect(requests.length).toBe(summaryBeforeSearch);
  expect(detailRequests.length).toBe(detailBeforeSearch);

  await page.clock.runFor(1);
  await expect(page).toHaveURL((url) => url.pathname === "/evidence" && url.searchParams.get("q") === "change approval");
  await expect(checkRows(page)).toHaveCount(2);
  await expect(checkRows(page).nth(0)).toContainText("Release 5.1 change approval");
  await expect(checkRows(page).nth(1)).toContainText("Release 5.0 change approval");
  await expect(searchInput).toHaveValue("  change approval  ");
  expect(requests.slice(summaryBeforeSearch).map((url) => url.searchParams.get("search"))).toEqual(["change approval"]);
  expect(detailRequests.length).toBe(detailBeforeSearch + 1);

  // Pressing Space after a committed search neither mutates the URL nor triggers extra summary or detail reads.
  const summaryBeforeTrailingSpace = requests.length;
  const detailBeforeTrailingSpace = detailRequests.length;
  await searchInput.pressSequentially(" ");
  await page.clock.runFor(300);
  await expect(page).toHaveURL((url) => url.pathname === "/evidence" && url.searchParams.get("q") === "change approval");
  expect(requests.length).toBe(summaryBeforeTrailingSpace);
  expect(detailRequests.length).toBe(detailBeforeTrailingSpace);
  await page.clock.resume();

  // Combining Connector with Search updates the URL and survives reload, Back, and Forward with draft kept in step.
  const connectorButton = page.getByRole("button", { name: /^Connector/ });
  await connectorButton.click();
  await page.getByRole("option", { name: "AWS", exact: true }).click();
  await expect(page).toHaveURL((url) => url.pathname === "/evidence"
    && url.searchParams.get("q") === "change approval"
    && url.searchParams.get("provider") === "aws");
  await expect(checkRows(page)).toHaveCount(1);
  await expect(checkRows(page).first()).toContainText("Release 5.0 change approval");
  expect(requests.at(-1)?.searchParams.get("provider")).toBe("aws");
  expect(requests.at(-1)?.searchParams.get("search")).toBe("change approval");

  await page.reload();
  await expect(page).toHaveURL((url) => url.pathname === "/evidence"
    && url.searchParams.get("q") === "change approval"
    && url.searchParams.get("provider") === "aws");
  await expect(searchInput).toHaveValue("change approval");
  await expect(connectorButton).toContainText("AWS");
  await expect(checkRows(page)).toHaveCount(1);

  await page.goBack();
  await expect(page).toHaveURL((url) => url.pathname === "/evidence"
    && url.searchParams.get("q") === "change approval"
    && !url.searchParams.has("provider"));
  await expect(searchInput).toHaveValue("change approval");
  await expect(connectorButton).toContainText("All connectors");
  await expect(checkRows(page)).toHaveCount(2);

  await page.goBack();
  await expect(page).toHaveURL((url) => url.pathname === "/evidence"
    && url.searchParams.get("result") === "not_applicable"
    && !url.searchParams.has("q"));
  await expect(searchInput).toHaveValue("");
  await expect(checkRows(page)).toHaveCount(1);

  await page.goForward();
  await expect(page).toHaveURL((url) => url.pathname === "/evidence" && url.searchParams.get("q") === "change approval");
  await expect(searchInput).toHaveValue("change approval");
  await expect(checkRows(page)).toHaveCount(2);

  // Clear filters cancels any pending debounce timer and resets the search draft.
  await pauseClock(page);
  await searchInput.focus();
  await searchInput.pressSequentially(" pending");
  await page.clock.runFor(50);
  await page.getByRole("button", { name: "Clear filters", exact: true }).click();
  await page.clock.runFor(20);
  await expect(page).toHaveURL((url) => url.pathname === "/evidence" && !url.searchParams.has("q"));
  await expect(searchInput).toHaveValue("");
  await expect(checkRows(page)).toHaveCount(checks.length);
  const summaryAfterClear = requests.length;
  await page.clock.runFor(300);
  await expect(page).toHaveURL((url) => url.pathname === "/evidence" && !url.searchParams.has("q"));
  await expect(searchInput).toHaveValue("");
  expect(requests.length).toBe(summaryAfterClear);

  // Browser Back cancels any pending debounce timer and syncs the search draft with the restored URL.
  await searchInput.focus();
  await searchInput.pressSequentially("aborted");
  await page.clock.runFor(50);
  await page.goBack();
  await page.clock.runFor(20);
  await expect(page).toHaveURL((url) => url.pathname === "/evidence" && url.searchParams.get("q") === "change approval");
  await expect(searchInput).toHaveValue("change approval");
  await expect(checkRows(page)).toHaveCount(2);
  const summaryAfterBack = requests.length;
  await page.clock.runFor(300);
  await expect(page).toHaveURL((url) => url.pathname === "/evidence" && url.searchParams.get("q") === "change approval");
  await expect(searchInput).toHaveValue("change approval");
  expect(requests.length).toBe(summaryAfterBack);

  // Clearing the search input commits immediately without waiting for the debounce timer.
  await searchInput.fill("");
  await page.clock.runFor(20);
  await expect(page).toHaveURL((url) => url.pathname === "/evidence" && !url.searchParams.has("q"));
  await expect(checkRows(page)).toHaveCount(checks.length);
  await page.clock.resume();
});

test("zero-count link opens an empty filtered list that can be cleared", async ({ page }) => {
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
  await expect(results.locator('[data-status-tone="success"] .oc-status-badge')).toHaveCount(1);
  await expect(results.locator('[data-status-tone="warning"] .oc-status-badge')).toHaveCount(0);
  await zeroLink.press("Enter");

  await expect(page).toHaveURL((url) => url.pathname === "/evidence" && url.searchParams.get("result") === "insufficient_evidence");
  await expect(page.getByRole("combobox", { name: "Result" })).toContainText("Insufficient evidence");
  await expect(page.getByRole("list", { name: "Checks", exact: true })).toHaveCount(0);
  await expect(page.getByRole("status").filter({ hasText: "Loading check" })).toHaveCount(0);

  await page.getByRole("button", { name: "Clear filters", exact: true }).click();
  await expect(page).toHaveURL((url) => url.pathname === "/evidence" && !url.searchParams.has("result"));
  await expect(checkRows(page)).toHaveCount(3);
});

test("clicking the Passed mark opens Evidence filtered to that result", async ({ page }) => {
  const tileChecks: Check[] = [
    makeCheck({ id: "chk-t-1", title: "Branch protection check", status: "failed", checkedAt: "2026-12-03T09:03:00Z" }),
    makeCheck({ id: "chk-t-2", title: "Review approval check", status: "passed", checkedAt: "2026-12-03T09:02:00Z" }),
    makeCheck({ id: "chk-t-3", title: "Release signing check", status: "passed", checkedAt: "2026-12-03T09:01:00Z" }),
  ];
  await routeHomeAndEvidence(page, tileChecks);

  await page.goto("/");
  const results = page.getByRole("region", { name: "Coverage", exact: true }).getByLabel("Check results");
  await expect(results.getByRole("link", { name: "Passed: 2 of 3 checks", exact: true })).toHaveAttribute("href", "/evidence?result=passed");

  // The result's badge is part of the link, so clicking it opens the same list as the count.
  await results.getByRole("link", { name: "Passed: 2 of 3 checks", exact: true }).getByText("Passed", { exact: true }).click();
  await expect(page).toHaveURL((url) => url.pathname === "/evidence" && url.searchParams.get("result") === "passed");
  await expect(checkRows(page)).toHaveCount(2);
});

test("paging keeps the active result filter and an unknown result parameter reads unfiltered", async ({ page }) => {
  const pagedChecks: Check[] = [
    ...Array.from({ length: MOCK_PAGE_SIZE + 3 }, (_, index) => makeCheck({
      id: `chk-failed-${String(index + 1).padStart(3, "0")}`,
      title: `Failed check ${String(index + 1).padStart(3, "0")}`,
      status: "failed",
      checkedAt: new Date(Date.UTC(2026, 11, 3) - (index + 1) * 60_000).toISOString(),
      repository: index === 0 ? "prod-aws-111" : "example/payments",
      source: index === 0
        ? makeSource("aws", "aws.s3-public-access", "AWS Production Account")
        : makeSource("github", "github.failed-check", "example/payments"),
    })),
    makeCheck({
      id: "chk-passed-extra",
      title: "Passed control check",
      status: "passed",
      checkedAt: "2026-12-03T00:00:00Z",
      repository: "example/payments",
      source: makeSource("github", "github.passed-check", "example/payments"),
    }),
  ];
  const { summaryRequests: requests } = await routeHomeAndEvidence(page, pagedChecks);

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

  // Changing Connector on page 2 resets the page cursor and queries page 1.
  await older.click();
  await expect(page).toHaveURL((url) => url.pathname === "/evidence" && url.searchParams.has("afterId"));
  const connectorButton = page.getByRole("button", { name: /^Connector/ });
  await connectorButton.click();
  await page.getByRole("option", { name: "AWS", exact: true }).click();
  await expect(page).toHaveURL((url) => url.pathname === "/evidence"
    && url.searchParams.get("result") === "failed"
    && url.searchParams.get("provider") === "aws"
    && !url.searchParams.has("afterCheckedAt")
    && !url.searchParams.has("afterId"));
  await expect(checkRows(page)).toHaveCount(1);
  await expect(checkRows(page).first()).toContainText("Failed check 001");

  // Deep-linked ?repository matches targetName as well as repository and clears via Clear filters.
  await page.goto("/evidence?repository=AWS+Production+Account");
  await expect(checkRows(page)).toHaveCount(1);
  await expect(checkRows(page).first()).toContainText("Failed check 001");
  await page.getByRole("button", { name: "Clear filters", exact: true }).click();
  await expect(page).toHaveURL((url) => url.pathname === "/evidence" && !url.searchParams.has("repository"));
  await expect(checkRows(page)).toHaveCount(MOCK_PAGE_SIZE);

  // Malformed ?result and ?provider values are ignored rather than sending invalid API queries.
  await page.goto("/evidence?result=not_a_real_result&provider=not_a_connector");
  await expect(page.getByRole("combobox", { name: "Result" })).toContainText("All results");
  await expect(connectorButton).toContainText("All connectors");
  await expect(checkRows(page)).toHaveCount(MOCK_PAGE_SIZE);
  expect(requests.at(-1)?.searchParams.get("result")).toBeNull();
  expect(requests.at(-1)?.searchParams.get("provider")).toBeNull();
});

test("with text at 200%, Home and an open check keep every status and button label whole inside the screen", { tag: "@narrow" }, async ({ page }) => {
  const check = makeCheck({
    id: "chk-insuff-zoom",
    title: "Emergency hotfix review",
    status: "insufficient_evidence",
    checkedAt: "2026-12-03T09:05:00Z",
    repository: "example/approval-demo",
    source: makeSource("github", "github.change-approval", "example/approval-demo"),
  });
  await routeHomeAndEvidence(page, [check]);

  await page.goto("/");
  const main = page.getByRole("main");
  await expect(page.getByRole("region", { name: "Coverage", exact: true }).getByLabel("Check results")).toBeVisible();
  await doubleTextSize(page);
  await expect.poll(() => horizontalOverflow(page)).toBe(0);
  await expect.poll(() => clippedStatuses(main)).toEqual([]);

  await page.goto(`/evidence?check=${check.id}`);
  const detail = page.getByRole("article", { name: check.title, exact: true });
  await expect(detail).toBeVisible();
  await doubleTextSize(page);
  await expect.poll(() => horizontalOverflow(page)).toBe(0);
  await expect.poll(() => clippedStatuses(detail)).toEqual([]);
  await expect.poll(() => clippedButtons(detail)).toEqual([]);
});
