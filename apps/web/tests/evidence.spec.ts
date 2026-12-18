import { expect, test, type Page } from "@playwright/test";

import type { Check, Overview } from "../src/api";
import { routeChecks } from "./support/checkRoutes";

const overviewPath = "**/api/overview";
const evidencePath = "/evidence";

test.beforeEach(async ({ page }) => {
  await page.route("**/api/session", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
});
const recordedAt = "2026-10-15T14:20:17.123456Z";
const checkedAt = "2026-10-15T14:20:32.654321Z";
const approvedCheck = {
  id: "check-42",
  title: "Production change approval",
  description: "Compare review and merge timestamps for a production change.",
  repository: "example/dispatch",
  checkedAt,
  status: "passed",
  rule: "An independent approval must precede the merge.",
  observations: [
    {
      id: "observation-1",
      label: "Independent review recorded",
      detail: "An independent reviewer approved the change before it was merged.",
      recordedAt,
      source: "GitHub review #42",
    },
  ],
} as const satisfies Check;
const incompleteCheck = {
  id: "check-43",
  title: "Emergency change approval",
  description: "Check whether the emergency change has an independent review record.",
  repository: "example/dispatch",
  checkedAt,
  status: "insufficient_evidence",
  rule: "An emergency change needs a recorded independent review.",
  observations: [
    {
      id: "observation-2",
      label: "Review record missing",
      detail: "The imported snapshot did not contain any independent review records.",
      recordedAt,
      source: "GitHub pull request #43",
    },
  ],
} as const satisfies Check;
const failedCheck = {
  ...approvedCheck,
  id: "check-44",
  title: "Infrastructure change approval",
  status: "failed",
  observations: [{
    id: "observation-3",
    label: "Approval recorded after merge",
    detail: "The reviewer approved the change after it was merged.",
    recordedAt,
    source: "GitHub review #44",
  }],
} as const satisfies Check;
const sampleChecks = [approvedCheck, incompleteCheck, failedCheck];
const incompleteLabel = `${incompleteCheck.title} ${incompleteCheck.repository}`;

function publicNavigation(page: Page) {
  return page.getByRole("navigation", { name: "Workspace navigation", exact: true });
}

function summarizeOverview(checks: readonly Check[]): Overview {
  let passed = 0;
  let failed = 0;
  let insufficientEvidence = 0;
  let latestCheckedAt: string | null = null;
  let latestMs = -Infinity;
  const repositories = new Set<string>();
  for (const check of checks) {
    if (check.status === "passed") passed += 1;
    else if (check.status === "failed") failed += 1;
    else insufficientEvidence += 1;
    repositories.add(check.repository);
    const ms = Date.parse(check.checkedAt);
    if (Number.isFinite(ms) && ms > latestMs) {
      latestMs = ms;
      latestCheckedAt = check.checkedAt;
    }
  }
  return {
    total: checks.length,
    passed,
    failed,
    insufficientEvidence,
    tenantCount: 0, repositoryCount: repositories.size,
    latestCheckedAt,
    recentChecks: checks.slice(0, 5).map(({ id, title, repository, checkedAt: ts, status }) => ({
      id,
      title,
      repository,
      checkedAt: ts,
      status,
    })),
  };
}

test("shows real check totals and links directly to recent evidence", async ({ page }) => {
  const overviewChecks: Check[] = [
    ...sampleChecks,
    { ...failedCheck, id: "check-45", title: "Service change approval" },
    { ...incompleteCheck, id: "check-46", title: "Access policy change approval" },
    { ...incompleteCheck, id: "check-47", title: "Data retention change approval" },
  ];
  let checksRequests = 0;
  await page.route(overviewPath, (route) => route.fulfill({
    json: summarizeOverview(overviewChecks),
  }));
  await routeChecks(page, (route) => {
    checksRequests += 1;
    return route.fulfill({ json: { checks: overviewChecks } });
  });
  await page.goto("/");

  await expect(page.getByRole("heading", { name: "Overview", exact: true })).toBeVisible();
  await expect(publicNavigation(page).getByRole("link", { name: "Overview", exact: true })).toHaveAttribute("aria-current", "page");
  expect(checksRequests).toBe(0);
  const checkResults = page.getByRole("region", { name: "Check results", exact: true });
  await expect(checkResults.getByRole("term")).toHaveCount(0);
  const failedLink = checkResults.getByRole("link", { name: "Failed: 2 of 6 checks", exact: true });
  const insufficientLink = checkResults.getByRole("link", { name: "Insufficient evidence: 3 of 6 checks", exact: true });
  const passedLink = checkResults.getByRole("link", { name: "Passed: 1 of 6 checks", exact: true });
  await expect(failedLink).toHaveAttribute("href", `${evidencePath}?result=failed&runs=latest`);
  await expect(insufficientLink).toHaveAttribute("href", `${evidencePath}?result=insufficient_evidence&runs=latest`);
  await expect(passedLink).toHaveAttribute("href", `${evidencePath}?result=passed&runs=latest`);

  const recentChecks = page.getByRole("region", { name: "Recent checks", exact: true });
  await expect(recentChecks.getByRole("listitem")).toHaveCount(5);
  await expect(recentChecks.locator("time").first()).toHaveAttribute("datetime", checkedAt);
  await expect(recentChecks.locator("time").first()).toHaveText(/14:20 UTC$/);
  const recent = recentChecks.getByRole("link", { name: incompleteLabel, exact: true });
  await expect(recent).toHaveAttribute("href", `${evidencePath}?check=${incompleteCheck.id}`);
  await recent.click();
  await expect(page).toHaveURL((url) => url.pathname === evidencePath
    && url.searchParams.get("check") === incompleteCheck.id);
  const details = page.getByRole("article", { name: incompleteCheck.title, exact: true });
  await expect(details).toBeVisible();
  await expect(details).toContainText(incompleteCheck.observations[0].source);

  await page.goto("/");
  await page.getByRole("region", { name: "Check results", exact: true })
    .getByRole("link", { name: "Failed: 2 of 6 checks", exact: true })
    .press("Enter");
  await expect(page).toHaveURL((url) => url.pathname === evidencePath
    && url.searchParams.get("result") === "failed");
  const filteredChecks = page.getByRole("list", { name: "Checks", exact: true });
  await expect(filteredChecks).toBeVisible();
  await expect(filteredChecks).toContainText(failedCheck.title);
  await expect(filteredChecks).toContainText("Service change approval");
  await expect(filteredChecks).not.toContainText(approvedCheck.title);
  await expect(filteredChecks).not.toContainText(incompleteCheck.title);

  await page.goto("/?view=evidence&check=missing");
  await expect(page.getByRole("heading", { name: "Check not found", exact: true })).toBeVisible();
  await expect(page.getByRole("article")).toHaveCount(0);
  await page.getByRole("link", { name: "Back to checks", exact: true }).click();
  await expect(page).toHaveURL(/\/evidence$/);
  await expect(page.getByRole("list", { name: "Checks", exact: true })).toBeVisible();
});

test("reads demo evidence from the running server", async ({ page, baseURL }) => {
  test.skip((process.env.OPEN_COMPLIANCE_DEMO ?? process.env.PORTABLE_COMPLIANCE_DEMO) !== "1", "Requires a Compose demo instance");

  const origin = new URL("/", baseURL).origin;
  const offOrigin = new Set<string>();
  page.on("request", (request) => {
    const url = new URL(request.url());
    if (url.origin !== origin) offOrigin.add(url.origin);
  });

  await page.goto(evidencePath);
  const checks = page.getByRole("list", { name: "Checks", exact: true });
  await expect(checks.getByRole("link")).toHaveCount(3);
  const incomplete = checks.getByRole("listitem").filter({
    has: page.locator('.oc-status-badge-gap', { hasText: "Insufficient evidence" }),
  });
  await incomplete.getByRole("link").click();
  await page.getByText("Open full record", { exact: true }).click();
  const details = page.getByRole("article", { name: "Change approval #532", exact: true });
  await expect(details.getByText("Insufficient evidence", { exact: true })).toBeVisible();
  await expect(details.getByRole("heading", { name: "Observations", exact: true })).toBeVisible();
  await expect(details.getByText("Pull request merged", { exact: true })).toBeVisible();
  expect([...offOrigin]).toEqual([]);
});
