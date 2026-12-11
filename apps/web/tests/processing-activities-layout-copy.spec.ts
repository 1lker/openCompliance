import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type {
  ProcessingActivity,
  ProcessingActivitySummary,
} from "../src/processing-activities/types";
import { waitForFiniteAnimations } from "./support/animations";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";

const operator: WorkspaceAccess = {
  workspaceId: "ropa-layout-fixture",
  memberId: "priya",
  role: "operator",
};

const priya = person("priya", "Priya Shah");
const daniel = person("daniel", "Daniel Okafor");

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
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({
      json: memberPage(operator, [
        ["priya", "Priya Shah"],
        ["daniel", "Daniel Okafor"],
      ]),
    }),
  );
  await page.route(/\/api\/vendors(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, tiering: { formatVersion: 1, note: "", dataShared: { source: "", tiers: { none: "low", internal: "medium", personal: "high", special_category: "high" } }, questions: [], tiers: [] }, vendors: [], total: 0, nextBefore: null } }),
  );
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, controls: [], nextBefore: null } }),
  );
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, entries: [], nextBefore: null } }),
  );
}

test(
  "processing activities register keeps every cell word intact without mid-word breaks across desktop, tablet, and narrow widths",
  { tag: ["@narrow", "@tablet"] },
  async ({ page }) => {
    await mockBaseRoutes(page);
    const controllerActivity = makeActivity({
      id: "201",
      name: "Customer billing and invoicing",
      role: "controller",
      owner: priya,
      ownerMemberId: priya.id,
      dpiaStatus: "unscreened",
    });
    const processorActivity = makeActivity({
      id: "202",
      name: "Clinical diagnostics ingestion",
      role: "processor",
      owner: daniel,
      ownerMemberId: daniel.id,
      dpiaStatus: "required",
      reviewState: "overdue",
      overdue: true,
      nextReviewDueOn: "2026-11-01",
    });

    await page.route(/\/api\/processing-activities(?:\?|$)/, (route) =>
      route.fulfill({
        json: {
          access: operator,
          summary: {
            ...emptySummary,
            totalActive: 2,
            controllerCount: 1,
            processorCount: 1,
            overdueReview: 1,
            dpiaRequiredPending: 1,
          },
          activities: [controllerActivity, processorActivity],
          nextBefore: null,
        },
      }),
    );

    await page.goto("/processing-activities");
    const table = page.getByRole("table", { name: "Processing activities" });
    await expect(table.getByRole("link", { name: controllerActivity.name })).toBeVisible();
    await expect(table.getByRole("link", { name: processorActivity.name })).toBeVisible();

    // Role and owner remain present in every row regardless of whether they are standalone columns or folded into supporting facts.
    const firstRow = table.getByRole("row").filter({ hasText: controllerActivity.name });
    await expect(firstRow).toContainText("Controller");
    await expect(firstRow).toContainText(priya.displayName);

    // Every word in every rendered table cell stays on one line box (no mid-word splits such as "Controll" / "er").
    const splitWords = await table.evaluate((tableEl) => {
      const broken: Array<{ cellText: string; word: string; lines: number }> = [];
      const cells = tableEl.querySelectorAll("th, td");
      for (const cell of cells) {
        const walker = document.createTreeWalker(cell, NodeFilter.SHOW_TEXT);
        let node = walker.nextNode();
        while (node) {
          const text = node.textContent ?? "";
          const parent = node.parentElement;
          if (parent && getComputedStyle(parent).display !== "none" && getComputedStyle(parent).visibility !== "hidden") {
            const wordPattern = /\S+/g;
            let match = wordPattern.exec(text);
            while (match) {
              const range = document.createRange();
              range.setStart(node, match.index);
              range.setEnd(node, match.index + match[0].length);
              const rects = [...range.getClientRects()].filter((rect) => rect.width > 0.5 && rect.height > 0.5);
              const lineTops: number[] = [];
              for (const rect of rects) {
                if (!lineTops.some((top) => Math.abs(top - rect.top) < rect.height * 0.5)) {
                  lineTops.push(rect.top);
                }
              }
              if (lineTops.length > 1) {
                broken.push({
                  cellText: (cell.textContent ?? "").trim().replace(/\s+/g, " "),
                  word: match[0],
                  lines: lineTops.length,
                });
              }
              match = wordPattern.exec(text);
            }
          }
          node = walker.nextNode();
        }
      }
      return broken;
    });
    expect(splitWords).toEqual([]);

    // No horizontal scroll on the table or its ancestors.
    const horizontalOverflow = await table.evaluate((tableEl) => {
      const overflowing: string[] = [];
      for (let el: Element | null = tableEl; el && el !== document.body; el = el.parentElement) {
        if (el.scrollWidth > el.clientWidth + 1 && getComputedStyle(el).overflowX !== "visible") {
          overflowing.push(el.tagName);
        }
      }
      return overflowing;
    });
    expect(horizontalOverflow).toEqual([]);
  },
);

test("empty processing activities register hides filters and keeps one add action until an activity exists", async ({ page }) => {
  await mockBaseRoutes(page);
  const activities: ProcessingActivity[] = [];

  await page.route(/\/api\/processing-activities(?:\?|$)/, (route) => {
    if (route.request().method() === "GET") {
      const params = new URL(route.request().url()).searchParams;
      const status = params.get("status") ?? "active";
      const q = params.get("q")?.toLowerCase() ?? "";
      const byStatus = status === "all"
        ? activities
        : activities.filter((item) => item.status === status);
      const filtered = q
        ? byStatus.filter((item) => item.name.toLowerCase().includes(q))
        : byStatus;
      return route.fulfill({
        json: {
          access: operator,
          summary: {
            ...emptySummary,
            totalActive: activities.filter((item) => item.status === "active").length,
            controllerCount: activities.filter((item) => item.status === "active" && item.role === "controller").length,
          },
          activities: filtered,
          nextBefore: null,
        },
      });
    }
    const body = route.request().postDataJSON() as Record<string, unknown>;
    const created = makeActivity({
      id: "301",
      name: String(body.name),
      purpose: String(body.purpose),
      role: body.role as ProcessingActivity["role"],
      reviewIntervalDays: Number(body.reviewIntervalDays),
    });
    activities.unshift(created);
    return route.fulfill({ status: 201, json: { access: operator, activity: created } });
  });
  await page.route("**/api/processing-activities/301", (route) =>
    route.fulfill({
      json: { access: operator, activity: activities[0], latestScreening: null, latestDpia: null },
    }),
  );

  await page.goto("/processing-activities");
  await expect(page.getByRole("heading", { level: 1, name: "Processing activities" })).toBeVisible();
  await expect(page.getByRole("heading", { level: 2 })).toBeVisible();

  // Empty register: no filter bar controls, no count status line, and exactly one add button (in the header).
  await expect(page.getByRole("searchbox")).toHaveCount(0);
  await expect(page.getByRole("radiogroup")).toHaveCount(0);
  await expect(page.getByRole("combobox")).toHaveCount(0);
  await expect(page.getByRole("status").filter({ hasText: /\b0\b/ })).toHaveCount(0);
  const addButtons = page.getByRole("button", { name: "New processing activity", exact: true });
  await expect(addButtons).toHaveCount(1);

  // Adding the first activity brings the register table and filter controls back.
  await addButtons.click();
  const drawer = page.getByRole("dialog", { name: "New processing activity" });
  await expect(drawer).toBeVisible();
  await waitForFiniteAnimations(page);

  await drawer.getByRole("textbox", { name: /^Name/ }).fill("Customer billing");
  await drawer.getByRole("textbox", { name: /^Purpose/ }).fill("Issue subscription invoices.");
  await drawer.getByRole("radio", { name: /Controller/ }).check();
  await drawer.getByRole("spinbutton", { name: /^Review interval/ }).fill("365");
  await drawer.getByRole("button", { name: "Add processing activity", exact: true }).click();

  await expect(drawer).toBeHidden();
  const peek = page.getByRole("dialog", { name: "Customer billing" });
  await expect(peek).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(peek).toBeHidden();

  await expect(page.getByRole("link", { name: "Customer billing" })).toBeVisible();
  const searchBox = page.getByRole("searchbox", { name: "Search processing activities" });
  await expect(searchBox).toBeVisible();
  await expect(page.getByRole("radiogroup", { name: "Role" })).toBeVisible();

  // Filtering a non-empty register to zero matches keeps the filters visible and offers Clear filters.
  await searchBox.fill("Nonexistent");
  await expect(searchBox).toBeVisible();
  await expect(page.getByRole("button", { name: "Clear filters", exact: true })).toBeVisible();
});

test("workspace whose only processing activity is retired shows skeleton while checking, keeps filters visible, and lists it under Retired", async ({ page }) => {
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

  await page.route(/\/api\/processing-activities(?:\?|$)/, async (route) => {
    const params = new URL(route.request().url()).searchParams;
    const status = params.get("status") ?? "active";
    if (status === "retired") {
      retiredChecks += 1;
      if (retiredChecks === 1) {
        await retiredCheckGate;
      }
      return route.fulfill({
        json: {
          access: operator,
          summary: emptySummary,
          activities: [retiredActivity],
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
    await page.goto("/processing-activities");
    const main = page.getByRole("main");
    await expect(main.getByRole("heading", { level: 1, name: "Processing activities" })).toBeVisible();

    // While the retired-activity check is still loading, show the page skeleton rather than the empty state.
    await expect.poll(() => retiredChecks).toBe(1);
    await expect(main.getByRole("status", { name: "Loading processing activities" })).toBeAttached();
    await expect(main.locator('[aria-busy="true"]').first()).toBeVisible();
    await expect(main.getByRole("heading", { level: 2 })).toHaveCount(0);

    releaseRetiredCheck();

    // Once the retired activity is found, the filter bar stays visible and switching Lifecycle status to Retired lists it.
    const statusFilter = page.getByRole("combobox", { name: "Lifecycle status" });
    await expect(statusFilter).toBeVisible();
    await expect(page.getByRole("searchbox", { name: "Search processing activities" })).toBeVisible();
    expect(retiredChecks).toBe(1);

    await statusFilter.click();
    await page.getByRole("option", { name: "Retired", exact: true }).click();
    await expect(page).toHaveURL(/status=retired/);
    await expect(page.getByRole("link", { name: retiredActivity.name })).toBeVisible();
  } finally {
    releaseRetiredCheck();
  }
});

test("processing activity record page shows Purpose and Role once and uses one empty-field value", async ({ page }) => {
  await mockBaseRoutes(page);
  const activity = makeActivity({
    id: "401",
    name: "Customer billing and invoicing",
    purpose: "Issue monthly subscription invoices, collect payment, and maintain statutory tax records.",
    role: "controller",
    legalBasis: null,
    categoriesOfDataSubjects: [],
    categoriesOfPersonalData: [],
    recipients: [],
    thirdCountryTransfers: null,
    transferSafeguard: null,
    retentionPeriod: null,
  });

  await page.route("**/api/processing-activities/401", (route) =>
    route.fulfill({
      json: { access: operator, activity, latestScreening: null, latestDpia: null },
    }),
  );

  await page.goto("/processing-activities/401");
  await expect(page.getByRole("heading", { level: 1, name: activity.name })).toBeVisible();

  // Purpose appears once on the record page (in the page header), not repeated in Processing details.
  await expect(page.getByText(activity.purpose, { exact: true })).toHaveCount(1);

  const detailsRegion = page.getByRole("region", { name: "Processing details" });
  await expect(detailsRegion).toBeVisible();
  await expect(detailsRegion.getByText(activity.purpose)).toHaveCount(0);
  await expect(detailsRegion.locator("dt").filter({ hasText: /^Purpose$|^Role$/ })).toHaveCount(0);
  await expect(page.locator("dt").filter({ hasText: /^Role$/ })).toHaveCount(1);

  // Adjacent empty detail rows all share one consistent placeholder value rather than alternating terms.
  const emptyRowValues = await detailsRegion.evaluate((region) => {
    const terms = [...region.querySelectorAll("dt")];
    const values: string[] = [];
    for (const dt of terms) {
      const label = (dt.textContent ?? "").trim();
      if (
        label === "Legal basis"
        || label === "Categories of data subjects"
        || label === "Categories of personal data"
        || label === "Recipients"
        || label === "Retention period"
        || label.toLowerCase().includes("transfer")
      ) {
        const dd = dt.nextElementSibling;
        if (dd) values.push((dd.textContent ?? "").trim());
      }
    }
    return values;
  });
  expect(emptyRowValues.length).toBeGreaterThanOrEqual(5);
  expect(new Set(emptyRowValues).size).toBe(1);
});
