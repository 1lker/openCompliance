import { expect, test, type Page } from "@playwright/test";
import { mkdirSync } from "node:fs";
import { mockPeriodPreview } from "./periodPreviewMock";

const operatorAccess = { workspaceId: "alpha", memberId: "operator", role: "operator" } as const;
const digestA = `sha256:${"a".repeat(64)}`;
const proofDir = "/Users/ilkeryoru/mindra-incorp/exports/open-compliance-prs/IAN-116";

const githubCheck = {
  id: "check-github",
  title: "Production change approval",
  description: "Independent approval before merge.",
  repository: "alpha/service",
  checkedAt: "2026-01-15T10:00:00Z",
  status: "passed",
  rule: "Every production merge requires an independent approval.",
  bundleAvailable: true,
  observations: [],
} as const;
const withdrawnCheck = { ...githubCheck, id: "check-withdrawn", title: "Withdrawn check" } as const;

async function setUp(page: Page, requests: Array<Record<string, unknown>> = []) {
  await mockPeriodPreview(page, {
    "check-github": { date: "2025-11-02", kind: "pull_request_merged_on" },
    "check-withdrawn": "unavailable",
  }, requests);
  await page.route("**/api/session", (route) => route.fulfill({ json: operatorAccess }));
  await page.route("**/api/workspace/members*", (route) => route.fulfill({
    json: { access: operatorAccess, memberIds: ["auditor"], nextAfter: null },
  }));
  await page.route("**/api/checks", (route) => route.fulfill({
    json: { checks: [githubCheck, withdrawnCheck], access: operatorAccess },
  }));
  await page.route("**/api/checks/check-github/review", (route) => route.fulfill({
    json: {
      ...operatorAccess, checkId: "check-github", evidenceRevisionDigest: digestA, disposition: "pending_review",
      currentDisposition: null, dispositionHistory: [], followUps: [], evidence: githubCheck,
    },
  }));
  await page.route("**/api/external-findings", (route) => route.fulfill({ json: { findings: [], nextAfter: null } }));
  await page.route("**/api/audit-engagements", (route) => route.request().method() === "GET"
    ? route.fulfill({ json: { access: operatorAccess, engagements: [], nextAfter: null } })
    : route.fulfill({
      status: 409,
      json: {
        error: "selection_unavailable",
        refused: [{
          record: { kind: "check", checkId: "check-github", evidenceRevisionDigest: digestA },
          status: "outside_period", governingDate: "2025-11-02", governingDateKind: "pull_request_merged_on",
        }],
      },
    }));
}

async function openForm(page: Page) {
  await page.goto("/?view=engagements");
  await page.getByRole("button", { name: "New engagement" }).click();
  await page.getByLabel("Engagement title").fill("January sample");
  await page.getByRole("combobox", { name: /Reviewer member ID/ }).click();
  await page.getByRole("option", { name: "auditor", exact: true }).click();
  await page.getByLabel("Period start (UTC, inclusive)").fill("2026-01-10");
  await page.getByLabel("Period end (UTC, exclusive)").fill("2026-01-20");
}

test("the list shows the server's governing date and keeps digests on one line", async ({ page }, testInfo) => {
  const requests: Array<Record<string, unknown>> = [];
  await setUp(page, requests);
  await openForm(page);
  await expect(page.getByText("Merged 2025-11-02 · outside period")).toBeVisible();
  await expect(page.getByText("Unavailable", { exact: true })).toBeVisible();
  expect(requests.length).toBeGreaterThan(0);

  await page.getByRole("button", { name: "Select Production change approval" }).click();
  const cell = page.getByLabel("Selected evidence items").locator(".engagements-digest");
  const digest = cell.locator(".engagements-digest-text");
  await expect(digest).toBeVisible();
  const box = await digest.boundingBox();
  const lineHeight = await digest.evaluate((node) => parseFloat(getComputedStyle(node).lineHeight));
  expect(box!.height).toBeLessThanOrEqual(lineHeight * 1.5);
  await expect(cell.locator(".engagements-digest-focus")).toHaveAttribute("title", digestA);
  await expect(page.getByRole("button", { name: "Copy digest" }).first()).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth))
    .toBeLessThanOrEqual(page.viewportSize()!.width);

  if (testInfo.project.name.startsWith("chromium")) {
    mkdirSync(proofDir, { recursive: true });
    await page.screenshot({ path: `${proofDir}/${testInfo.project.name}-light-list.png`, fullPage: true });
  }
});

test("a refused submit marks the row, summarises once and keeps the operator's input", async ({ page }, testInfo) => {
  await setUp(page);
  await openForm(page);
  await page.getByRole("button", { name: "Select Production change approval" }).click();
  await page.getByRole("button", { name: "Create engagement" }).click();

  const banner = page.getByRole("alert").filter({ hasText: "1 selected record cannot be included." });
  await expect(banner).toBeVisible();
  const row = page.locator("[data-refused-row]");
  await expect(row).toHaveCount(1);
  await expect(row.getByText("Merged 2025-11-02 · outside period")).toBeVisible();
  await expect(row.getByText("Refused on submit")).toBeVisible();
  await expect(page.getByLabel("Engagement title")).toHaveValue("January sample");

  await page.getByRole("button", { name: "Go to first refused row" }).click();
  await expect(row).toBeFocused();

  if (testInfo.project.name.startsWith("chromium")) {
    mkdirSync(proofDir, { recursive: true });
    await page.screenshot({ path: `${proofDir}/${testInfo.project.name}-light-refused.png`, fullPage: true });
    await page.emulateMedia({ colorScheme: "dark" });
    await page.screenshot({ path: `${proofDir}/${testInfo.project.name}-dark-refused.png`, fullPage: true });
  }
});
