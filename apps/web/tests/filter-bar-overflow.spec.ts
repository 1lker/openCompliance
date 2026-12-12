import { expect, test, type Locator } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type {
  ProcessingActivity,
  ProcessingActivitySummary,
} from "../src/processing-activities/types";
import { person } from "./support/people";

const operator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
  presets: ["compliance_manager"],
  capabilities: [
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
  ],
};

const priya = person("priya-shah", "Priya Shah");
const omar = person("omar-haddad", "Omar Haddad");

const baseControl: Control = {
  id: "1",
  title: "",
  objective: "Keep the evidence this control needs.",
  scope: "Production systems",
  ownerMemberId: priya.id,
  ownerActive: true,
  owner: priya,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-03-01",
  reviewDueOn: "2027-03-01",
  reviewState: "upcoming",
  freshness: { state: "current", date: "2026-12-01" },
  createdByMemberId: priya.id,
  createdAt: "2026-12-02T12:00:00Z",
  revision: 1,
  revisedByMemberId: priya.id,
  revisedBy: priya,
  revisedAt: "2026-12-02T12:00:00Z",
};

const policyControl: Control = {
  ...baseControl,
  id: "11",
  title: "Information security policy",
  evidenceCadence: "policy",
};

const automatedControl: Control = {
  ...baseControl,
  id: "12",
  title: "Independent approval of production changes",
  evidenceCadence: "continuous_automated",
  ownerMemberId: omar.id,
  owner: omar,
};

const recordControl: Control = {
  ...baseControl,
  id: "13",
  title: "Incident register",
  evidenceCadence: "event_driven",
};

const sampleControls = [policyControl, automatedControl, recordControl];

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
    id: "101",
    revision: 1,
    change: "created",
    name: "Customer billing records",
    purpose: "Issue monthly invoices and maintain statutory tax records.",
    role: "controller",
    status: "active",
    legalBasis: "contract",
    legalBasisNotes: "Necessary to perform the customer subscription agreement.",
    controllerDetails: null,
    categoriesOfDataSubjects: ["Customers"],
    categoriesOfPersonalData: ["Name", "Email address"],
    specialCategories: false,
    largeScale: false,
    recipients: ["Payment gateway"],
    processors: [],
    thirdCountryTransfers: null,
    transferSafeguard: null,
    retentionPeriod: "7 years after contract termination",
    securityMeasures: [],
    systems: [],
    ownerMemberId: priya.id,
    ownerActive: true,
    owner: priya,
    reviewIntervalDays: 365,
    lastReviewedOn: "2026-06-01",
    lastReviewedAt: "2026-06-01T10:00:00Z",
    reviewNote: null,
    nextReviewDueOn: "2027-06-01",
    reviewState: "upcoming",
    overdue: false,
    dpiaStatus: "completed",
    dpiaScreeningStale: false,
    createdByMemberId: priya.id,
    createdBy: priya,
    createdAt: "2026-01-10T09:00:00Z",
    revisedByMemberId: priya.id,
    revisedBy: priya,
    revisedAt: "2026-11-15T14:30:00Z",
    ...overrides,
  };
}

async function expectSingleRowToolbar(toolbar: Locator) {
  await expect(toolbar).toBeVisible();
  const metrics = await toolbar.evaluate((bar) => {
    const barRect = bar.getBoundingClientRect();
    const items = Array.from(bar.querySelectorAll<HTMLElement>(".oc-filter-bar-controls > *, .oc-filter-bar-end > *"))
      .filter((el) => {
        const rect = el.getBoundingClientRect();
        return rect.width > 0 && rect.height > 0;
      });
    const centers = items.map((el) => {
      const rect = el.getBoundingClientRect();
      return rect.top + rect.height / 2;
    });
    const maxVerticalSpread = centers.length > 0 ? Math.max(...centers) - Math.min(...centers) : 0;
    return {
      height: Math.round(barRect.height),
      scrollWidth: bar.scrollWidth,
      clientWidth: bar.clientWidth,
      itemCount: items.length,
      maxVerticalSpread,
    };
  });
  expect(metrics.itemCount).toBeGreaterThan(1);
  expect(metrics.height).toBeLessThanOrEqual(48);
  expect(metrics.maxVerticalSpread).toBeLessThanOrEqual(8);
  expect(metrics.scrollWidth).toBeLessThanOrEqual(metrics.clientWidth + 1);
}

test("FilterBar overflows excess desktop filters into a single-row Filters popover and updates the list and badge count", async ({ page }) => {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  const requests: (string | null)[] = [];
  await page.route(/\/api\/controls(?:\?|$)/, (route) => {
    const evidence = new URL(route.request().url()).searchParams.get("evidenceCadence");
    requests.push(evidence);
    const controls = evidence
      ? sampleControls.filter((control) => (control.evidenceCadence ?? "not_set") === evidence)
      : sampleControls;
    return route.fulfill({
      json: {
        access: operator,
        controls,
        nextBefore: null,
        hasMore: false,
        owners: [priya, omar],
        frameworks: [{ id: "101", name: "SOC 2" }],
      },
    });
  });

  await page.goto("/controls");
  const toolbar = page.getByRole("search", { name: "Filter controls" });
  await expect(page.getByText("3 controls", { exact: true })).toBeVisible();

  // 1. Toolbar stays on one single desktop row without horizontal overflow.
  await expectSingleRowToolbar(toolbar);

  // 2. Excess filters are not rendered inline; the overflow button shows plain "Filters" at rest.
  const overflowButton = toolbar.getByRole("button", { name: "Filters", exact: true });
  await expect(overflowButton).toBeVisible();
  await expect(overflowButton).not.toHaveAttribute("data-active", "true");
  await expect(page.getByRole("combobox", { name: "Evidence type", exact: true })).toHaveCount(0);
  await expect(page.getByRole("combobox", { name: "Applicability", exact: true })).toHaveCount(0);

  // 3. Opening "Filters" reveals the overflowed controls in the popover.
  await overflowButton.click();
  const evidenceTypeCombo = page.getByRole("combobox", { name: "Evidence type", exact: true });
  await expect(evidenceTypeCombo).toBeVisible();
  await expect(page.getByRole("combobox", { name: "Applicability", exact: true })).toBeVisible();

  // 4. Choosing an overflowed filter filters the list, updates the count, and increments the badge.
  await evidenceTypeCombo.click();
  await page.getByRole("option", { name: "Policy", exact: true }).click();
  await expect(page).toHaveURL(/[?&]evidence=policy(?:&|$)/);
  await expect.poll(() => requests.at(-1)).toBe("policy");
  await expect(page.getByText("1 control", { exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: policyControl.title })).toBeVisible();
  await expect(page.getByRole("link", { name: automatedControl.title })).toHaveCount(0);
  const activeOverflowButton = toolbar.getByRole("button", { name: "Filters (1)", exact: true });
  await expect(activeOverflowButton).toBeVisible();
  await expect(activeOverflowButton).toHaveAttribute("data-active", "true");
  await expectSingleRowToolbar(toolbar);

  // 5. Initial URL load with an active overflow filter still measures against "Filters (1)" on one row.
  await page.reload();
  await expect(page.getByText("1 control", { exact: true })).toBeVisible();
  await expect(toolbar.getByRole("button", { name: "Filters (1)", exact: true })).toBeVisible();
  await expect(toolbar.getByRole("button", { name: "Filters (1)", exact: true })).toHaveAttribute("data-active", "true");
  await expectSingleRowToolbar(toolbar);

  // 6. Clearing the overflowed filter restores all rows and resets the trigger to plain "Filters".
  await toolbar.getByRole("button", { name: "Filters (1)", exact: true }).click();
  const popover = page.getByRole("dialog", { name: "More filters", exact: true });
  await popover.getByRole("button", { name: "Clear Evidence type" }).click();
  await expect(page.getByText("3 controls", { exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: automatedControl.title })).toBeVisible();
  await expect(toolbar.getByRole("button", { name: "Filters", exact: true })).toBeVisible();
  await expect(toolbar.getByRole("button", { name: "Filters", exact: true })).not.toHaveAttribute("data-active", "true");
});

test("FilterBar counts non-clearable default selectors as active only when changed from their default", async ({ page }) => {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));

  const activeBilling = makeActivity({ id: "201", name: "Customer billing records", status: "active" });
  const activeSupport = makeActivity({ id: "202", name: "Support ticket triage", status: "active" });
  const retiredPayroll = makeActivity({
    id: "203",
    name: "Legacy payroll archive",
    status: "retired",
    reviewState: "not_scheduled",
    nextReviewDueOn: null,
  });
  const allActivities = [activeBilling, activeSupport, retiredPayroll];

  await page.route(/\/api\/processing-activities(?:\?|$)/, (route) => {
    const params = new URL(route.request().url()).searchParams;
    const status = params.get("status") ?? "active";
    const matches = status === "all"
      ? allActivities
      : allActivities.filter((item) => item.status === status);
    return route.fulfill({
      json: {
        access: operator,
        summary: {
          ...emptySummary,
          totalActive: 2,
          controllerCount: 2,
          dpiaCompleted: 2,
        },
        activities: matches,
        nextBefore: null,
      },
    });
  });

  await page.goto("/privacy/processing-activities");
  const toolbar = page.getByRole("search", { name: "Filter processing activities" });
  await expect(page.getByText("Showing 2 activities · newest first", { exact: true })).toBeVisible();

  // 1. At rest with default Lifecycle status ("active"), toolbar is one row, Lifecycle status is overflowed,
  //    and the button shows plain "Filters" (not "Filters (1)").
  await expectSingleRowToolbar(toolbar);
  await expect(page.getByRole("combobox", { name: "Lifecycle status", exact: true })).toHaveCount(0);
  const restingButton = toolbar.getByRole("button", { name: "Filters", exact: true });
  await expect(restingButton).toBeVisible();
  await expect(restingButton).not.toHaveAttribute("data-active", "true");

  // 2. Switching the overflowed selector away from its default ("active" -> "retired") filters the list and shows "Filters (1)".
  await restingButton.click();
  const lifecycleCombo = page.getByRole("combobox", { name: "Lifecycle status", exact: true });
  await expect(lifecycleCombo).toBeVisible();
  await lifecycleCombo.click();
  await page.getByRole("option", { name: "Retired", exact: true }).click();
  await expect(page.getByText("Showing 1 activity · newest first", { exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: retiredPayroll.name })).toBeVisible();
  await expect(page.getByRole("link", { name: activeBilling.name })).toHaveCount(0);
  await expect(toolbar.getByRole("button", { name: "Filters (1)", exact: true })).toBeVisible();
  await expect(toolbar.getByRole("button", { name: "Filters (1)", exact: true })).toHaveAttribute("data-active", "true");

  // 3. Switching to "All statuses" (still different from default "active") updates the list and keeps "Filters (1)".
  await lifecycleCombo.click();
  await page.getByRole("option", { name: "All statuses", exact: true }).click();
  await expect(page.getByText("Showing 3 activities · newest first", { exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: activeBilling.name })).toBeVisible();
  await expect(page.getByRole("link", { name: retiredPayroll.name })).toBeVisible();
  await expect(toolbar.getByRole("button", { name: "Filters (1)", exact: true })).toHaveAttribute("data-active", "true");

  // 4. Returning to the default ("Active") restores the resting list and clears the badge back to plain "Filters".
  await lifecycleCombo.click();
  await page.getByRole("option", { name: "Active", exact: true }).click();
  await expect(page.getByText("Showing 2 activities · newest first", { exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: retiredPayroll.name })).toHaveCount(0);
  await expect(toolbar.getByRole("button", { name: "Filters", exact: true })).toBeVisible();
  await expect(toolbar.getByRole("button", { name: "Filters", exact: true })).not.toHaveAttribute("data-active", "true");
});
