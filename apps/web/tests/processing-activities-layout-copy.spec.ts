import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type {
  ProcessingActivity,
  ProcessingActivitySummary,
} from "../src/processing-activities/types";
import { revealFilterCombobox } from "./support/filterBar";
import { person } from "./support/people";

const operator: WorkspaceAccess = {
  workspaceId: "ropa-layout-fixture",
  memberId: "priya",
  role: "operator",
};

const priya = person("priya", "Priya Shah");

const emptySummary: ProcessingActivitySummary = {
  totalActive: 0,
  controllerCount: 0,
  processorCount: 0,
  withoutLegalBasis: 0,
  withoutRetention: 0,
  overdueReview: 0,
  dueSoonReview: 0,
  neverReviewed: 0,
  dpiaRequiredPending: 0,
  dpiaCompleted: 0,
  allActiveReviewedWithinInterval: false,
};

function makeActivity(overrides: Partial<ProcessingActivity> = {}): ProcessingActivity {
  return {
    id: "102",
    revision: 1,
    change: "created",
    name: "Customer billing and invoicing",
    purpose: "Issue monthly subscription invoices, collect payment, and maintain statutory tax records.",
    role: "controller",
    status: "active",
    legalBasis: null,
    legalBasisNotes: null,
    controllerDetails: null,
    categoriesOfDataSubjects: [],
    categoriesOfPersonalData: [],
    specialCategories: false,
    largeScale: false,
    recipients: [],
    processors: [],
    thirdCountryTransfers: null,
    transferSafeguard: null,
    retentionPeriod: null,
    securityMeasures: [],
    systems: [],
    ownerMemberId: priya.id,
    ownerActive: true,
    owner: priya,
    reviewIntervalDays: 365,
    lastReviewedOn: null,
    lastReviewedAt: null,
    reviewNote: null,
    nextReviewDueOn: "2027-12-09",
    reviewState: "upcoming",
    overdue: false,
    dpiaStatus: "unscreened",
    dpiaScreeningStale: false,
    createdByMemberId: priya.id,
    createdBy: priya,
    createdAt: "2026-12-09T21:41:00Z",
    revisedByMemberId: priya.id,
    revisedBy: priya,
    revisedAt: "2026-12-09T21:41:00Z",
    ...overrides,
  };
}

async function mockBaseRoutes(page: Page) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
}

test("workspace whose only processing activity is retired keeps filters on retired-check error, recovers via Retry, lists it under Retired, and skips retired check on active error", async ({ page }) => {
  await mockBaseRoutes(page);
  const retiredActivity = makeActivity({
    id: "501",
    name: "Legacy payroll archive",
    role: "controller",
    status: "retired",
    overdue: false,
    reviewState: "not_scheduled",
    nextReviewDueOn: null,
  });

  let releaseRetiredCheck!: () => void;
  const retiredCheckGate = new Promise<void>((resolve) => {
    releaseRetiredCheck = resolve;
  });
  let retiredChecks = 0;
  let failNextRetiredCheck = true;
  let failActiveList = false;

  await page.route(/\/api\/processing-activities(?:\?|$)/, async (route) => {
    const params = new URL(route.request().url()).searchParams;
    const status = params.get("status") ?? "active";
    const q = params.get("q")?.toLowerCase() ?? "";
    if (status === "retired") {
      retiredChecks += 1;
      if (retiredChecks === 1) {
        await retiredCheckGate;
      }
      if (failNextRetiredCheck) {
        failNextRetiredCheck = false;
        return route.fulfill({ status: 500, json: { error: "internal_error" } });
      }
      const matches = q
        ? [retiredActivity].filter((item) => item.name.toLowerCase().includes(q))
        : [retiredActivity];
      return route.fulfill({
        json: {
          access: operator,
          summary: emptySummary,
          activities: matches,
          nextBefore: null,
        },
      });
    }
    if (status === "all") {
      return route.fulfill({
        json: {
          access: operator,
          summary: emptySummary,
          activities: [retiredActivity],
          nextBefore: null,
        },
      });
    }
    if (failActiveList) {
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    return route.fulfill({
      json: {
        access: operator,
        summary: emptySummary,
        activities: [],
        nextBefore: null,
      },
    });
  });

  try {
    await page.goto("/privacy/processing-activities");
    const main = page.getByRole("main");
    await expect(main.getByRole("heading", { level: 1, name: "Privacy" })).toBeVisible();
    await expect(main.getByRole("link", { name: "Processing activities", exact: true })).toBeVisible();

    // While the retired-activity check is still loading, show the page skeleton rather than the empty state.
    await expect.poll(() => retiredChecks).toBe(1);
    await expect(main.getByRole("status", { name: "Loading processing activities" })).toBeAttached();
    await expect(main.locator('[aria-busy="true"]').first()).toBeVisible();
    await expect(main.getByRole("heading", { level: 2 })).toHaveCount(0);

    releaseRetiredCheck();

    // When the retired-activity check fails, the filter bar and active-empty state stay visible alongside a retryable notice.
    const searchBox = page.getByRole("searchbox", { name: "Search processing activities" });
    const retryButton = main.getByRole("button", { name: "Retry", exact: true });
    await expect(retryButton).toBeVisible();
    await expect(main.getByRole("alert")).toHaveCount(0);
    await expect(await revealFilterCombobox(page, "Lifecycle status")).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(searchBox).toBeVisible();
    await expect(main.getByRole("heading", { level: 2 })).toBeVisible();

    // Retrying the failed retired check clears the notice and keeps filters visible.
    await retryButton.click();
    await expect.poll(() => retiredChecks).toBe(2);
    await expect(retryButton).toHaveCount(0);
    const statusFilter = await revealFilterCombobox(page, "Lifecycle status");
    await expect(statusFilter).toBeVisible();
    await expect(searchBox).toBeVisible();
    await expect(main.getByRole("heading", { level: 2 })).toBeVisible();

    // Switching Lifecycle status to Retired lists the retired record.
    await statusFilter.click();
    await page.getByRole("option", { name: "Retired", exact: true }).click();
    await expect(page).toHaveURL(/status=retired/);
    await expect(page.getByRole("link", { name: retiredActivity.name })).toBeVisible();

    // Populate an empty last-good snapshot under a filtered query, then fail the unfiltered active reload:
    // the retired check must not run when the active list errored.
    await searchBox.fill("Nonexistent");
    const clearFilters = main.getByRole("button", { name: "Clear filters", exact: true });
    await expect(clearFilters).toBeVisible();

    const retiredChecksBeforeActiveError = retiredChecks;
    failActiveList = true;
    await clearFilters.click();

    await expect(main.getByRole("alert")).toHaveCount(1);
    await expect(main.getByRole("button", { name: "Retry", exact: true })).toBeVisible();
    await expect(await revealFilterCombobox(page, "Lifecycle status")).toBeVisible();
    await expect(main.getByRole("heading", { level: 2 })).toBeVisible();
    expect(retiredChecks).toBe(retiredChecksBeforeActiveError);
  } finally {
    releaseRetiredCheck();
  }
});
