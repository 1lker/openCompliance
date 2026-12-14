import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type {
  DpiaRecord,
  DpiaScreening,
  ProcessingActivity,
  ProcessingActivityExportSummary,
  ProcessingActivitySummary,
} from "../src/processing-activities/types";
import type { ScopeRegisterEntry } from "../src/program-scope/transport";
import { revealFilterCombobox } from "./support/filterBar";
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
const daniel = person("daniel-okafor", "Daniel Okafor");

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
    revision: 2,
    change: "edited",
    name: "Customer billing records",
    purpose: "Issue invoices, process card payments and maintain statutory accounting records.",
    role: "controller",
    status: "active",
    legalBasis: "contract",
    legalBasisNotes: "Necessary to perform the customer subscription agreement.",
    controllerDetails: null,
    categoriesOfDataSubjects: ["Customers", "Billing contacts"],
    categoriesOfPersonalData: ["Name", "Email address", "Billing address"],
    specialCategories: false,
    largeScale: false,
    recipients: ["Payment gateway", "External accountant"],
    processors: [{ id: "12", name: "Stripe Payments", country: "Ireland" }],
    thirdCountryTransfers: "United States",
    transferSafeguard: "EU Standard Contractual Clauses (2021)",
    retentionPeriod: "7 years after contract termination",
    securityMeasures: [{ id: "44", title: "Encrypt billing databases at rest" }],
    systems: [{ id: "9", kind: "system", name: "Billing ledger" }],
    ownerMemberId: priya.id,
    ownerActive: true,
    owner: priya,
    reviewIntervalDays: 365,
    lastReviewedOn: "2026-06-01",
    lastReviewedAt: "2026-06-01T10:00:00Z",
    reviewNote: "Verified retention rule with finance.",
    nextReviewDueOn: "2027-06-01",
    reviewState: "upcoming",
    overdue: false,
    dpiaStatus: "completed",
    dpiaScreeningStale: false,
    createdByMemberId: priya.id,
    createdBy: priya,
    createdAt: "2026-01-10T09:00:00Z",
    revisedByMemberId: daniel.id,
    revisedBy: daniel,
    revisedAt: "2026-11-15T14:30:00Z",
    ...overrides,
  };
}

const billingActivity = makeActivity();
const billingRevision1 = makeActivity({
  revision: 1,
  change: "created",
  retentionPeriod: "5 years after contract termination",
  revisedByMemberId: priya.id,
  revisedBy: priya,
  revisedAt: "2026-01-10T09:00:00Z",
});

const telemetryActivity = makeActivity({
  id: "101",
  revision: 1,
  change: "created",
  name: "Clinical diagnostics ingestion",
  purpose: "Ingest anonymised and pseudonymised patient health telemetry for enterprise hospitals.",
  role: "processor",
  legalBasis: null,
  legalBasisNotes: null,
  controllerDetails: "Nordic Health Trust (Hospital Controller)",
  specialCategories: true,
  largeScale: true,
  retentionPeriod: null,
  nextReviewDueOn: "2026-11-01",
  reviewState: "overdue",
  overdue: true,
  dpiaStatus: "required",
  ownerMemberId: daniel.id,
  owner: daniel,
});

const sampleScreening: DpiaScreening = {
  id: "201",
  activityId: billingActivity.id,
  activityRevision: 2,
  answers: {
    systematicEvaluationOrProfiling: false,
    automatedDecisionMaking: false,
    systematicMonitoring: false,
    sensitiveOrSpecialCategoryData: false,
    largeScaleProcessing: true,
    matchingOrCombiningDatasets: true,
    vulnerableDataSubjects: false,
    innovativeTechnology: false,
    preventsExercisingRightOrService: false,
  },
  outcome: "required",
  reason: "Large-scale payment analytics combined with subscription telemetry.",
  approverMemberId: null,
  approver: null,
  singleOperator: false,
  screenedByMemberId: priya.id,
  screenedBy: priya,
  screenedAt: "2026-11-16T09:00:00Z",
};

const sampleDpia: DpiaRecord = {
  id: "301",
  activityId: billingActivity.id,
  version: 1,
  screeningId: sampleScreening.id,
  description: "Assessment of billing analytics and invoice processing across EU customers.",
  necessityAndProportionality: "Strictly limited to fields required for invoicing and statutory tax retention.",
  risks: [{ id: "71", title: "Unauthorised access to payment ledger" }],
  measures: "Field-level encryption, role-based access control, quarterly access reviews.",
  dpoAdvice: "Approved subject to maintaining the 7-year deletion schedule.",
  decision: "approved_with_measures",
  approverMemberId: daniel.id,
  approver: daniel,
  singleOperator: false,
  decidedAt: "2026-11-20T16:15:00Z",
  recordedByMemberId: priya.id,
  recordedBy: priya,
  recordedAt: "2026-11-20T16:15:00Z",
};

async function mockSession(page: Page, getAccess: () => WorkspaceAccess | undefined) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => {
    const access = getAccess();
    return access
      ? route.fulfill({ json: access })
      : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
}

test("persists search, role, review and DPIA filters in the URL across reloads and clears them", async ({ page }) => {
  await mockSession(page, () => operator);
  const requests: URLSearchParams[] = [];

  const missingBasisController = makeActivity({
    id: "103",
    revision: 1,
    change: "created",
    name: "Marketing event registrations",
    purpose: "Register attendees for product webinars and conferences.",
    role: "controller",
    legalBasis: null,
    legalBasisNotes: null,
    retentionPeriod: "2 years after event date",
    dpiaStatus: "not_required",
  });

  const missingBothController = makeActivity({
    id: "104",
    revision: 1,
    change: "created",
    name: "Candidate interview notes",
    purpose: "Collect interviewer scorecards during technical hiring.",
    role: "controller",
    legalBasis: null,
    legalBasisNotes: null,
    retentionPeriod: null,
    dpiaStatus: "unscreened",
  });

  const allActivities = [billingActivity, telemetryActivity, missingBasisController, missingBothController];

  await page.route(/\/api\/processing-activities(?:\?|$)/, (route) => {
    const params = new URL(route.request().url()).searchParams;
    requests.push(params);
    const matches = allActivities.filter((item) => {
      const q = params.get("q")?.toLowerCase();
      if (q && !item.name.toLowerCase().includes(q)) return false;
      const role = params.get("role");
      if (role && item.role !== role) return false;
      const reviewState = params.get("reviewState");
      if (reviewState && item.reviewState !== reviewState) return false;
      const dpiaStatus = params.get("dpiaStatus");
      if (dpiaStatus && item.dpiaStatus !== dpiaStatus) return false;
      if (params.get("missingLegalBasis") === "true" && (item.role !== "controller" || item.legalBasis !== null)) return false;
      if (params.get("missingRetention") === "true" && (item.role !== "controller" || item.retentionPeriod !== null)) return false;
      return true;
    });
    return route.fulfill({
      json: {
        access: operator,
        summary: {
          ...emptySummary,
          totalActive: allActivities.length,
          controllerCount: 3,
          processorCount: 1,
          withoutLegalBasis: 2,
          withoutRetention: 1,
          overdueReview: 1,
          dpiaRequiredPending: 1,
          dpiaCompleted: 1,
        },
        activities: matches,
        nextBefore: null,
      },
    });
  });

  await page.goto("/processing-activities");
  await expect(page.getByRole("link", { name: billingActivity.name })).toBeVisible();
  await expect(page.getByRole("link", { name: telemetryActivity.name })).toBeVisible();

  await page.getByRole("combobox", { name: "Role" }).click();
  await page.getByRole("option", { name: "Processor", exact: true }).click();
  await expect(page).toHaveURL(/role=processor/);
  await expect(page.getByRole("link", { name: telemetryActivity.name })).toBeVisible();
  await expect(page.getByRole("link", { name: billingActivity.name })).toHaveCount(0);

  const searchBox = page.getByRole("searchbox", { name: "Search processing activities" });
  await searchBox.fill("Clinical");
  await expect(page).toHaveURL(/q=Clinical/);
  await expect(page).toHaveURL(/role=processor/);

  await page.reload();
  await expect(page).toHaveURL(/q=Clinical/);
  await expect(page).toHaveURL(/role=processor/);
  await expect(searchBox).toHaveValue("Clinical");
  await expect(page.getByRole("link", { name: telemetryActivity.name })).toBeVisible();

  // Searching for a non-matching term offers Clear filters.
  await searchBox.fill("Nonexistent");
  await expect(page.getByRole("button", { name: "Clear filters", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Clear filters", exact: true }).click();
  await expect(page).toHaveURL(/\/privacy\/processing-activities$/);
  await expect(page.getByRole("link", { name: billingActivity.name })).toBeVisible();
  await expect(page.getByRole("link", { name: telemetryActivity.name })).toBeVisible();

  // Direct URL filter parameters for overdue + DPIA required are forwarded to the API.
  await page.goto("/processing-activities?reviewState=overdue&dpiaStatus=required");
  await expect(page.getByRole("link", { name: telemetryActivity.name })).toBeVisible();
  await expect(page.getByRole("link", { name: billingActivity.name })).toHaveCount(0);
  expect(
    requests.some((params) => params.get("reviewState") === "overdue" && params.get("dpiaStatus") === "required"),
  ).toBe(true);

  // Missing details filter names the active gap(s), excludes processors, persists in the URL, and clears.
  await page.goto("/processing-activities");
  const missingDetailsFilter = await revealFilterCombobox(page, "Missing details");
  await expect(missingDetailsFilter).toBeVisible();
  await expect(missingDetailsFilter).toContainText("Missing details");

  await missingDetailsFilter.click();
  await page.getByRole("option", { name: "Missing legal basis", exact: true }).click();
  await page.keyboard.press("Escape");
  await expect(page).toHaveURL(/missingLegalBasis=true/);
  await expect(missingDetailsFilter).toContainText("Missing legal basis");
  await expect(missingDetailsFilter).not.toContainText("selected");
  await expect(page.getByRole("link", { name: missingBasisController.name })).toBeVisible();
  await expect(page.getByRole("link", { name: missingBothController.name })).toBeVisible();
  await expect(page.getByRole("link", { name: billingActivity.name })).toHaveCount(0);
  await expect(page.getByRole("link", { name: telemetryActivity.name })).toHaveCount(0);
  expect(requests.some((params) => params.get("missingLegalBasis") === "true")).toBe(true);

  await missingDetailsFilter.click();
  await page.getByRole("option", { name: "Missing retention", exact: true }).click();
  await page.keyboard.press("Escape");
  await expect(page).toHaveURL(/missingLegalBasis=true/);
  await expect(page).toHaveURL(/missingRetention=true/);
  await expect(missingDetailsFilter).toContainText(/Missing.*legal basis.*retention/i);
  await expect(missingDetailsFilter).not.toContainText("selected");
  await expect(page.getByRole("link", { name: missingBothController.name })).toBeVisible();
  await expect(page.getByRole("link", { name: missingBasisController.name })).toHaveCount(0);
  await expect(page.getByRole("link", { name: telemetryActivity.name })).toHaveCount(0);
  expect(
    requests.some((params) => params.get("missingLegalBasis") === "true" && params.get("missingRetention") === "true"),
  ).toBe(true);

  await missingDetailsFilter.click();
  await page.getByRole("option", { name: "Missing legal basis", exact: true }).click();
  await page.keyboard.press("Escape");
  await expect(page).toHaveURL(/missingRetention=true/);
  await expect(page).not.toHaveURL(/missingLegalBasis=true/);
  await expect(missingDetailsFilter).toContainText("Missing retention");
  await expect(missingDetailsFilter).not.toContainText("selected");
  await expect(page.getByRole("link", { name: missingBothController.name })).toBeVisible();
  await expect(page.getByRole("link", { name: telemetryActivity.name })).toHaveCount(0);

  await page.reload();
  await expect(page).toHaveURL(/missingRetention=true/);
  await expect(await revealFilterCombobox(page, "Missing details")).toContainText("Missing retention");
  await page.keyboard.press("Escape");
  await expect(page.getByRole("link", { name: missingBothController.name })).toBeVisible();
  const clearFilterBarButton = page.getByRole("button", { name: "Clear filters", exact: true });
  await expect(clearFilterBarButton).toBeVisible();
  await clearFilterBarButton.click();
  await expect(page).toHaveURL(/\/privacy\/processing-activities$/);
  await expect(await revealFilterCombobox(page, "Missing details")).toContainText("Missing details");
  await expect(page.getByRole("link", { name: billingActivity.name })).toBeVisible();
});

test("pages processing activities by cursor and keeps loaded rows under Retry on transient failure", async ({ page }) => {
  await mockSession(page, () => operator);
  let failSecondPage = true;
  let secondPageAttempts = 0;

  await page.route(/\/api\/processing-activities(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    if (!before) {
      return route.fulfill({
        json: {
          access: operator,
          summary: { ...emptySummary, totalActive: 2, controllerCount: 1, processorCount: 1 },
          activities: [billingActivity],
          nextBefore: billingActivity.id,
        },
      });
    }
    secondPageAttempts += 1;
    if (failSecondPage) {
      return route.fulfill({ status: 503, json: { error: "unavailable" } });
    }
    return route.fulfill({
      json: {
        access: operator,
        summary: { ...emptySummary, totalActive: 2, controllerCount: 1, processorCount: 1 },
        activities: [telemetryActivity],
        nextBefore: null,
      },
    });
  });

  await page.goto("/processing-activities");
  await expect(page.getByRole("link", { name: billingActivity.name })).toBeVisible();

  const pagination = page.getByRole("navigation", { name: "Processing activity pages" });
  await expect(pagination).toBeVisible();
  const nextLink = pagination.getByRole("link").last();
  await expect(nextLink).toHaveAttribute("href", new RegExp(`before=${billingActivity.id}`));

  await nextLink.click();
  await expect(page).toHaveURL(new RegExp(`before=${billingActivity.id}`));

  // Error banner shows Retry while keeping previously loaded rows visible.
  const alert = page.getByRole("alert").filter({ hasText: /could not be/i });
  await expect(alert).toBeVisible();
  await expect(page.getByRole("link", { name: billingActivity.name })).toBeVisible();
  expect(secondPageAttempts).toBeGreaterThanOrEqual(1);

  failSecondPage = false;
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(page.getByRole("link", { name: telemetryActivity.name })).toBeVisible();
  await expect(alert).toHaveCount(0);
});

test("opens peek from row title, navigates with J/K and Prev/Next, and opens full record preserving register search", async ({ page }) => {
  await mockSession(page, () => operator);

  await page.route(/\/api\/processing-activities(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        summary: { ...emptySummary, totalActive: 2, controllerCount: 2 },
        activities: [billingActivity, { ...telemetryActivity, role: "controller" }],
        nextBefore: null,
      },
    }),
  );

  await page.route(/\/api\/processing-activities\/(\d+)$/, (route) => {
    const id = route.request().url().split("/").pop();
    const activity = id === telemetryActivity.id
      ? { ...telemetryActivity, role: "controller" as const }
      : billingActivity;
    return route.fulfill({
      json: {
        access: operator,
        activity,
        latestScreening: id === billingActivity.id ? sampleScreening : null,
        latestDpia: id === billingActivity.id ? sampleDpia : null,
      },
    });
  });

  await page.route(/\/api\/processing-activities\/\d+\/revisions(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, revisions: [billingActivity, billingRevision1], nextBefore: null } }),
  );
  await page.route(/\/api\/processing-activities\/\d+\/dpia\/screenings(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, screenings: [sampleScreening], nextBefore: null } }),
  );
  await page.route(/\/api\/processing-activities\/\d+\/dpia\/records(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, records: [sampleDpia], nextBefore: null } }),
  );

  await page.goto("/processing-activities?role=controller");
  const firstRowLink = page.getByRole("link", { name: billingActivity.name });
  await expect(firstRowLink).toHaveAttribute("href", /peek=processing-activity(?:%3A|:)102/);
  await firstRowLink.click();

  await expect(page).toHaveURL(/role=controller/);
  await expect(page).toHaveURL(/peek=processing-activity(?:%3A|:)102/);
  await expect(firstRowLink).toHaveAttribute("aria-current", "true");

  const peek = page.getByRole("dialog", { name: billingActivity.name });
  await expect(peek).toBeVisible();
  await expect(peek.getByText(priya.displayName)).toBeVisible();

  // Keyboard J moves to the next activity in the list.
  await page.keyboard.press("j");
  await expect(page).toHaveURL(/peek=processing-activity(?:%3A|:)101/);
  const secondPeek = page.getByRole("dialog", { name: telemetryActivity.name });
  await expect(secondPeek).toBeVisible();

  // Previous button moves back to the first activity.
  await secondPeek.getByRole("button", { name: "Previous", exact: true }).click();
  await expect(page).toHaveURL(/peek=processing-activity(?:%3A|:)102/);
  await expect(peek).toBeVisible();

  // Open full record carries href to the heavy record route preserving register search params.
  const openFullLink = peek.getByRole("link", { name: "Open full record", exact: true });
  await expect(openFullLink).toHaveAttribute("href", /\/privacy\/processing-activities\/102\?from=role%3Dcontroller/);
  await openFullLink.click();

  await expect(page).toHaveURL(/\/privacy\/processing-activities\/102/);
  await expect(page.getByRole("heading", { level: 1, name: billingActivity.name })).toBeVisible();

  // Breadcrumb back to register preserves the filter search params.
  const breadcrumbLink = page.getByRole("navigation", { name: "Processing activities navigation" })
    .getByRole("link", { name: "Processing activities", exact: true });
  await expect(breadcrumbLink).toHaveAttribute("href", "/privacy/processing-activities?role=controller");
});

test("displays record details, DPIA tab, and append-only revision history with readable earlier revisions", async ({ page }) => {
  await mockSession(page, () => operator);

  await page.route(`**/api/processing-activities/${billingActivity.id}`, (route) =>
    route.fulfill({
      json: {
        access: operator,
        activity: billingActivity,
        latestScreening: sampleScreening,
        latestDpia: sampleDpia,
      },
    }),
  );
  await page.route(`**/api/processing-activities/${billingActivity.id}/revisions*`, (route) =>
    route.fulfill({
      json: {
        access: operator,
        revisions: [billingActivity, billingRevision1],
        nextBefore: null,
      },
    }),
  );
  await page.route(`**/api/processing-activities/${billingActivity.id}/dpia/screenings*`, (route) =>
    route.fulfill({ json: { access: operator, screenings: [sampleScreening], nextBefore: null } }),
  );
  await page.route(`**/api/processing-activities/${billingActivity.id}/dpia/records*`, (route) =>
    route.fulfill({ json: { access: operator, records: [sampleDpia], nextBefore: null } }),
  );

  await page.goto(`/processing-activities/${billingActivity.id}`);
  await expect(page.getByRole("heading", { level: 1, name: billingActivity.name })).toBeVisible();
  await expect(page.getByRole("link", { name: "Stripe Payments" })).toHaveAttribute("href", /\/vendors/);
  await expect(page.getByRole("link", { name: "Encrypt billing databases at rest" })).toHaveAttribute("href", /\/controls/);

  // Switch to Revisions tab -> URL updates, shows revision 2 diff and readable revision 1.
  await page.getByRole("tab", { name: /Revisions/ }).click();
  await expect(page).toHaveURL(/tab=revisions/);
  await expect(page.getByText(/Revision 2/)).toBeVisible();
  await expect(page.getByText(/Revision 1/)).toBeVisible();
  await expect(page.getByText(daniel.displayName).first()).toBeVisible();
  await expect(page.getByText(priya.displayName).first()).toBeVisible();
  await expect(page.getByText("5 years after contract termination").first()).toBeVisible();
  await expect(page.getByText("7 years after contract termination").first()).toBeVisible();
  await expect(page.locator(`time[datetime="${billingRevision1.revisedAt}"]`)).toBeVisible();

  // Expanding earlier revision reveals its full snapshot.
  const rev1Item = page.getByRole("listitem").filter({ hasText: /^Revision 1/ });
  await rev1Item.getByRole("button", { name: "Show full revision 1", exact: true }).click();
  await expect(rev1Item.getByText("EU Standard Contractual Clauses (2021)")).toBeVisible();

  // Reloading keeps the active tab from the URL.
  await page.reload();
  await expect(page).toHaveURL(/tab=revisions/);
  await expect(page.getByRole("tab", { name: /Revisions/ })).toHaveAttribute("aria-selected", "true");

  // Switch to DPIA tab -> shows screening and DPIA record details.
  await page.getByRole("tab", { name: "DPIA", exact: true }).click();
  await expect(page).toHaveURL(/tab=dpia/);
  await expect(page.getByText(sampleDpia.description)).toBeVisible();
  await expect(page.getByText("Unauthorised access to payment ledger")).toBeVisible();
  await expect(page.getByText("Approved with measures")).toBeVisible();
});

test("downloads deterministic controller/processor exports with as-of date and selects snapshot in an engagement", { tag: "@webkit" }, async ({ page }) => {
  await mockSession(page, () => operator);

  const exportQueries: URLSearchParams[] = [];
  const savedSnapshots: unknown[] = [];
  const engagementSelections: Array<{ engagementId: string; body: unknown }> = [];

  await page.route(/\/api\/processing-activities(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        summary: { ...emptySummary, totalActive: 2, controllerCount: 1, processorCount: 1 },
        activities: [billingActivity, telemetryActivity],
        nextBefore: null,
      },
    }),
  );

  await page.route(/\/api\/audit-engagements(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        engagements: [
          {
            id: "eng-9",
            workspaceId: operator.workspaceId,
            title: "2026 GDPR Review",
            periodState: "in_progress",
            state: "in_review",
            periodFrom: "2026-01-01",
            periodUntil: "2026-12-31",
            createdAt: "2026-11-01T09:00:00Z",
            createdByMemberId: operator.memberId,
            createdBy: priya,
            revokedAt: null,
            revokedByMemberId: null,
            accessStartsOn: null,
            accessEndsOn: null,
            releasedAt: "2026-11-01T09:00:00Z",
            completedAt: null,
            activeReviewers: 1,
            removedReviewers: 0,
            reviewItems: 0,
            itemsToReview: 0,
            invitedByDisplayName: null,
          },
        ],
        nextAfter: null,
      },
    }),
  );

  await page.route(/\/api\/processing-activities\/export\?/, (route) => {
    const params = new URL(route.request().url()).searchParams;
    exportQueries.push(params);
    const role = params.get("role") ?? "controller";
    const format = params.get("format") ?? "csv";
    const filename = `processing-activities-${role === "processor" ? "art30-2-processor" : "art30-1-controller"}.${format}`;
    return route.fulfill({
      status: 200,
      headers: {
        "content-type": format === "json" ? "application/json" : "text/csv; charset=utf-8",
        "content-disposition": `attachment; filename="${filename}"`,
        "x-content-digest": `sha256:${"ab".repeat(32)}`,
      },
      body: format === "json"
        ? JSON.stringify({ article: role === "processor" ? "Article 30(2)" : "Article 30(1)", activities: [] })
        : "id,name\n",
    });
  });

  const savedExport: ProcessingActivityExportSummary = {
    id: "501",
    role: "controller",
    article: "Article 30(1)",
    format: "csv",
    asOf: "2026-11-30",
    stateRevisedAt: "2026-11-15T14:30:00Z",
    activityCount: 1,
    contentDigest: `sha256:${"cd".repeat(32)}`,
    byteSize: 128,
    createdByMemberId: priya.id,
    createdBy: priya,
    createdAt: "2026-12-01T10:00:00Z",
  };

  await page.route(/\/api\/processing-activities\/exports(?:\?|$)/, (route) => {
    if (route.request().method() === "POST") {
      savedSnapshots.push(route.request().postDataJSON());
      return route.fulfill({ status: 201, json: { access: operator, export: savedExport } });
    }
    return route.fulfill({ json: { access: operator, exports: [savedExport], nextBefore: null } });
  });

  await page.route(`**/api/processing-activities/exports/${savedExport.id}/download`, (route) =>
    route.fulfill({
      status: 200,
      headers: {
        "content-type": "text/csv; charset=utf-8",
        "content-disposition": 'attachment; filename="processing-activities-art30-1-controller-501.csv"',
        "x-content-digest": savedExport.contentDigest,
      },
      body: "id,name\n101,Customer billing records\n",
    }),
  );

  await page.route("**/api/audit-engagements/eng-9/processing-activity-exports", (route) => {
    engagementSelections.push({ engagementId: "eng-9", body: route.request().postDataJSON() });
    return route.fulfill({
      status: 201,
      json: {
        access: operator,
        selection: {
          engagementId: "eng-9",
          export: savedExport,
          selectedByMemberId: priya.id,
          selectedBy: priya,
          selectedAt: "2026-12-01T10:01:00Z",
        },
      },
    });
  });

  await page.goto("/processing-activities");
  await page.getByRole("button", { name: "Export register", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Export processing register" });
  await expect(dialog).toBeVisible();

  // Select Processor (Art. 30(2)), JSON format, enter as-of date, and download directly.
  await dialog.getByRole("radio", { name: /Processor/ }).click();
  await dialog.getByRole("radio", { name: "JSON", exact: true }).click();
  await dialog.getByLabel("As-of date (UTC)").fill("2026-11-30");

  const downloadPromise = page.waitForEvent("download");
  await dialog.getByRole("button", { name: "Download export", exact: true }).click();
  const download = await downloadPromise;
  expect(download.suggestedFilename()).toBe("processing-activities-art30-2-processor.json");
  expect(exportQueries).toHaveLength(1);
  expect(exportQueries[0]?.get("role")).toBe("processor");
  expect(exportQueries[0]?.get("format")).toBe("json");
  expect(exportQueries[0]?.get("asOf")).toBe("2026-11-30");
  await expect(dialog.getByRole("button", { name: "Copy export digest" })).toBeVisible();

  // Switch back to Controller CSV, select the audit engagement, and save + attach snapshot.
  await dialog.getByRole("radio", { name: /Controller/ }).click();
  await dialog.getByRole("radio", { name: "CSV", exact: true }).click();
  await dialog.getByRole("combobox", { name: "Audit engagement" }).click();
  await page.getByRole("option", { name: "2026 GDPR Review" }).click();

  const savedDownloadPromise = page.waitForEvent("download");
  await dialog.getByRole("button", { name: "Save and select export", exact: true }).click();
  const savedDownload = await savedDownloadPromise;
  expect(savedDownload.suggestedFilename()).toBe("processing-activities-art30-1-controller-501.csv");
  expect(savedSnapshots).toHaveLength(1);
  expect(engagementSelections).toHaveLength(1);
  await expect(dialog.locator("dl").getByText("2026 GDPR Review")).toBeVisible();
});

for (const role of ["participant", "tester", "reviewer"] as const) {
  test(`refuses ${role} access to the processing activities register and record routes without calling the API`, async ({ page }) => {
    const member: WorkspaceAccess = {
      workspaceId: "northwind",
      memberId: `member-${role}`,
      role,
    };
    await mockSession(page, () => member);

    let apiCalls = 0;
    await page.route("**/api/processing-activities**", (route) => {
      apiCalls += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });

    for (const path of ["/processing-activities", "/processing-activities/101"]) {
      await page.goto(path);
      await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    }
    expect(apiCalls).toBe(0);
  });
}

test("shows not-found state when opening a missing or cross-workspace processing activity", async ({ page }) => {
  await mockSession(page, () => operator);
  await page.route("**/api/processing-activities/999", (route) =>
    route.fulfill({ status: 404, json: { error: "not_found" } }),
  );

  await page.goto("/processing-activities/999");
  await expect(page.getByRole("heading", { level: 2, name: "Processing activity not found" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Back to processing activities", exact: true })).toHaveAttribute(
    "href",
    "/privacy/processing-activities",
  );
});

test("DPIA tab prompts for a new DPIA and marks an earlier DPIA as superseded after re-screening", async ({ page }) => {
  await mockSession(page, () => operator);

  const rescreenedActivity = makeActivity({
    id: "104",
    name: "Customer biometric checkout",
    dpiaStatus: "required",
    specialCategories: true,
    largeScale: true,
  });
  const latestScreening: DpiaScreening = {
    ...sampleScreening,
    id: "scr-2",
    activityId: "104",
    activityRevision: 2,
    outcome: "required",
    reason: "Expanded processing scope requires a fresh DPIA.",
    screenedAt: "2026-12-06T12:00:00Z",
  };
  const earlierDpia: DpiaRecord = {
    ...sampleDpia,
    id: "dpia-1",
    activityId: "104",
    screeningId: "scr-1",
    version: 1,
    description: "Earlier assessment from the previous screening cycle.",
  };

  await page.route("**/api/processing-activities/104", (route) =>
    route.fulfill({
      json: {
        access: operator,
        activity: rescreenedActivity,
        latestScreening,
        latestDpia: null,
      },
    }),
  );
  await page.route("**/api/processing-activities/104/revisions*", (route) =>
    route.fulfill({ json: { access: operator, revisions: [rescreenedActivity], nextBefore: null } }),
  );
  await page.route("**/api/processing-activities/104/dpia/screenings*", (route) =>
    route.fulfill({ json: { access: operator, screenings: [latestScreening], nextBefore: null } }),
  );
  await page.route("**/api/processing-activities/104/dpia/records*", (route) =>
    route.fulfill({ json: { access: operator, records: [earlierDpia], nextBefore: null } }),
  );

  await page.goto("/processing-activities/104?tab=dpia");
  await expect(page.getByRole("heading", { level: 1, name: rescreenedActivity.name })).toBeVisible();

  // Assessment section must prompt to record a new DPIA (not Update DPIA) and must not present the superseded DPIA as active.
  await expect(page.getByRole("button", { name: "Record DPIA", exact: true }).first()).toBeVisible();
  await expect(page.getByRole("button", { name: "Update DPIA", exact: true })).toHaveCount(0);
  await expect(page.getByText(earlierDpia.description)).toBeHidden();

  // Historical superseded DPIA remains inspectable on demand.
  await page.getByRole("button", { name: /superseded DPIA/i }).click();
  await expect(page.getByText(earlierDpia.description)).toBeVisible();
});

test("shows workspace overdue count only when unfiltered and omits it when filtered", async ({ page }) => {
  await mockSession(page, () => operator);
  const retiredActivity = makeActivity({
    id: "103",
    name: "Legacy marketing newsletter",
    role: "controller",
    status: "retired",
    overdue: false,
    reviewState: "not_scheduled",
    nextReviewDueOn: null,
  });

  await page.route(/\/api\/processing-activities(?:\?|$)/, (route) => {
    const params = new URL(route.request().url()).searchParams;
    const status = params.get("status") ?? "active";
    const role = params.get("role");
    const pool = status === "retired"
      ? [retiredActivity]
      : status === "all"
        ? [billingActivity, telemetryActivity, retiredActivity]
        : [billingActivity, telemetryActivity];
    const matches = pool.filter((item) => !role || item.role === role);
    return route.fulfill({
      json: {
        access: operator,
        summary: {
          ...emptySummary,
          totalActive: 2,
          controllerCount: 1,
          processorCount: 1,
          overdueReview: 1,
        },
        activities: matches,
        nextBefore: null,
      },
    });
  });

  await page.goto("/processing-activities");
  const countLine = page.getByRole("search", { name: "Filter processing activities" }).getByRole("status").filter({ hasText: /activit/ });
  await expect(countLine).toContainText(/overdue/i);

  // Filter to Controller (billingActivity is not overdue): workspace-wide overdue count must not be shown.
  await page.getByRole("combobox", { name: "Role" }).click();
  await page.getByRole("option", { name: "Controller", exact: true }).click();
  await expect(page).toHaveURL(/role=controller/);
  await expect(page.getByRole("link", { name: billingActivity.name })).toBeVisible();
  await expect(page.getByRole("link", { name: telemetryActivity.name })).toHaveCount(0);
  await expect(countLine).not.toContainText(/overdue/i);

  // Filter to Retired status: workspace-wide overdue count must not be shown.
  await page.goto("/processing-activities?status=retired");
  await expect(page.getByRole("link", { name: retiredActivity.name })).toBeVisible();
  await expect(countLine).not.toContainText(/overdue/i);
});

test("an activity nobody owns says No owner as something to act on while it is active, and plainly once it is retired", async ({ page }) => {
  await mockSession(page, () => operator);
  const unownedActive = makeActivity({
    id: "104", name: "Recruitment screening", ownerMemberId: daniel.id, ownerActive: false, owner: daniel,
  });
  const unownedRetired = makeActivity({
    id: "105", name: "Legacy marketing newsletter", status: "retired", ownerMemberId: daniel.id, ownerActive: false,
    owner: daniel, overdue: false, reviewState: "not_scheduled", nextReviewDueOn: null,
  });
  await page.route(/\/api\/processing-activities(?:\?|$)/, (route) => route.fulfill({
    json: {
      access: operator,
      summary: { ...emptySummary, totalActive: 2, controllerCount: 2 },
      activities: [billingActivity, unownedActive, unownedRetired],
      nextBefore: null,
    },
  }));

  await page.goto("/processing-activities?status=all");
  const rowOf = (name: string) => page
    .getByRole("table", { name: "Processing activities", exact: true })
    .getByRole("row")
    .filter({ has: page.getByRole("link", { name, exact: true }) });
  const active = rowOf(unownedActive.name);
  await expect(active).toContainText("No owner");
  await expect(active.locator('[data-status-form="attention"]', { hasText: "No owner" })).toHaveCount(1);
  const retired = rowOf(unownedRetired.name);
  await expect(retired).toContainText("No owner");
  await expect(retired.locator('[data-status-form="attention"]', { hasText: "No owner" })).toHaveCount(0);
  const owned = rowOf(billingActivity.name);
  await expect(owned).toContainText(priya.displayName);
  await expect(owned.getByText("No owner")).toHaveCount(0);
});

test("pages revision history with Astryx Pagination instead of a Show earlier revisions button", async ({ page }) => {
  await mockSession(page, () => operator);

  const revisions: ProcessingActivity[] = Array.from({ length: 35 }, (_, idx) => {
    const rev = 35 - idx;
    const day = String(Math.max(1, 28 - Math.floor(idx / 2))).padStart(2, "0");
    const hour = String(23 - (idx % 24)).padStart(2, "0");
    return makeActivity({
      id: "105",
      revision: rev,
      change: rev === 1 ? "created" : "edited",
      name: "Global payroll ledger",
      retentionPeriod: `Retention rule v${rev}`,
      revisedAt: `2026-11-${day}T${hour}:00:00Z`,
    });
  });
  const latest = revisions[0]!;
  const firstPage = revisions.slice(0, 30);
  const secondPage = revisions.slice(30);

  await page.route("**/api/processing-activities/105", (route) =>
    route.fulfill({
      json: { access: operator, activity: latest, latestScreening: null, latestDpia: null },
    }),
  );
  await page.route("**/api/processing-activities/105/revisions*", (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    if (before === "6") {
      return route.fulfill({ json: { access: operator, revisions: secondPage, nextBefore: null } });
    }
    return route.fulfill({ json: { access: operator, revisions: firstPage, nextBefore: "6" } });
  });

  await page.goto("/processing-activities/105?tab=revisions");
  await expect(page.getByText(/Revision 35/)).toBeVisible();
  await expect(page.getByText(/Revision 1\b/)).toHaveCount(0);
  await expect(page.getByRole("button", { name: /Show earlier revisions/i })).toHaveCount(0);

  const pagination = page.getByRole("navigation", { name: "Revision history pages" });
  await expect(pagination).toBeVisible();
  await pagination.getByRole("button", { name: "Go to next page" }).click();

  await expect(page.getByText(/Revision 5\b/)).toBeVisible();
  await expect(page.getByText(/Revision 1\b/)).toBeVisible();
  await expect(page.getByText(/Revision 35\b/)).toHaveCount(0);

  await pagination.getByRole("button", { name: "Go to previous page" }).click();
  await expect(page.getByText(/Revision 35\b/)).toBeVisible();
});

test("pages the Activity tab across multiple server pages without silently truncating at 30 events", async ({ page }) => {
  await mockSession(page, () => operator);

  const revisions: ProcessingActivity[] = Array.from({ length: 35 }, (_, idx) => {
    const rev = 35 - idx;
    const day = String(Math.max(1, 28 - Math.floor(idx / 2))).padStart(2, "0");
    const hour = String(23 - (idx % 24)).padStart(2, "0");
    return makeActivity({
      id: "106",
      revision: rev,
      change: rev === 1 ? "created" : "reviewed",
      name: "Employee access logs",
      reviewNote: rev === 1 ? null : `Review checkpoint ${rev}`,
      revisedAt: `2026-11-${day}T${hour}:00:00Z`,
    });
  });
  const latest = revisions[0]!;
  const firstPage = revisions.slice(0, 30);
  const secondPage = revisions.slice(30);

  await page.route("**/api/processing-activities/106", (route) =>
    route.fulfill({
      json: { access: operator, activity: latest, latestScreening: null, latestDpia: null },
    }),
  );
  await page.route("**/api/processing-activities/106/revisions*", (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    if (before === "6") {
      return route.fulfill({ json: { access: operator, revisions: secondPage, nextBefore: null } });
    }
    return route.fulfill({ json: { access: operator, revisions: firstPage, nextBefore: "6" } });
  });
  await page.route("**/api/processing-activities/106/dpia/screenings*", (route) =>
    route.fulfill({ json: { access: operator, screenings: [], nextBefore: null } }),
  );
  await page.route("**/api/processing-activities/106/dpia/records*", (route) =>
    route.fulfill({ json: { access: operator, records: [], nextBefore: null } }),
  );

  await page.goto("/processing-activities/106?tab=activity");
  await expect(page.getByText("Review checkpoint 35")).toBeVisible();
  await expect(page.getByText("Revision 1 · Created")).toHaveCount(0);

  const pagination = page.getByRole("navigation", { name: "Activity pages" });
  await expect(pagination).toBeVisible();
  await pagination.getByRole("button", { name: "Go to next page" }).click();

  // Event #35 (Revision 1) is rendered on page 2 with zero silent truncation.
  await expect(page.getByText("Revision 1 · Created")).toBeVisible();
  await expect(pagination.getByRole("button", { name: "Go to next page" })).toBeDisabled();

  await pagination.getByRole("button", { name: "Go to previous page" }).click();
  await expect(page.getByText("Review checkpoint 35")).toBeVisible();
});

test("Activity tab shows a review note only on the review revision that recorded it, not on later unrelated revisions", async ({ page }) => {
  await mockSession(page, () => operator);

  const note = "Verified annual billing retention and SCCs.";
  const rev1 = makeActivity({
    id: "107",
    revision: 1,
    change: "created",
    reviewNote: null,
    lastReviewedOn: null,
    lastReviewedAt: null,
    revisedAt: "2026-11-01T09:00:00Z",
  });
  const rev2 = makeActivity({
    id: "107",
    revision: 2,
    change: "reviewed",
    reviewNote: note,
    lastReviewedOn: "2026-11-10",
    lastReviewedAt: "2026-11-10T10:00:00Z",
    revisedAt: "2026-11-10T10:00:00Z",
  });
  const rev3 = makeActivity({
    id: "107",
    revision: 3,
    change: "edited",
    retentionPeriod: "10 years after contract termination",
    reviewNote: note,
    lastReviewedOn: "2026-11-10",
    lastReviewedAt: "2026-11-10T10:00:00Z",
    revisedAt: "2026-11-12T11:00:00Z",
  });
  const rev4 = makeActivity({
    id: "107",
    revision: 4,
    change: "owner_changed",
    ownerMemberId: daniel.id,
    owner: daniel,
    reviewNote: note,
    lastReviewedOn: "2026-11-10",
    lastReviewedAt: "2026-11-10T10:00:00Z",
    revisedAt: "2026-11-15T12:00:00Z",
  });

  await page.route("**/api/processing-activities/107", (route) =>
    route.fulfill({ json: { access: operator, activity: rev4, latestScreening: null, latestDpia: null } }),
  );
  await page.route("**/api/processing-activities/107/revisions*", (route) =>
    route.fulfill({ json: { access: operator, revisions: [rev4, rev3, rev2, rev1], nextBefore: null } }),
  );
  await page.route("**/api/processing-activities/107/dpia/screenings*", (route) =>
    route.fulfill({ json: { access: operator, screenings: [], nextBefore: null } }),
  );
  await page.route("**/api/processing-activities/107/dpia/records*", (route) =>
    route.fulfill({ json: { access: operator, records: [], nextBefore: null } }),
  );

  await page.goto("/processing-activities/107?tab=activity");
  const list = page.getByRole("list", { name: "Processing activity events" });
  const rev2Row = list.getByRole("listitem").filter({ hasText: "Revision 2 · Marked reviewed" });
  const rev3Row = list.getByRole("listitem").filter({ hasText: "Revision 3 · Details updated" });
  const rev4Row = list.getByRole("listitem").filter({ hasText: "Revision 4 · Owner changed" });

  await expect(rev2Row).toContainText(note);
  await expect(rev3Row).not.toContainText(note);
  await expect(rev4Row).not.toContainText(note);
  await expect(list.getByText(note)).toHaveCount(1);
});

test("linked vendor and system on a processing activity record can be reached with the keyboard and open their records", { tag: ["@narrow", "@webkit"] }, async ({ page, browserName }) => {
  await mockSession(page, () => operator);
  await page.route("**/api/processing-activities/102", (route) =>
    route.fulfill({
      json: { access: operator, activity: billingActivity, latestScreening: sampleScreening, latestDpia: sampleDpia },
    }),
  );
  await page.route("**/api/processing-activities/102/revisions*", (route) =>
    route.fulfill({ json: { access: operator, revisions: [billingActivity, billingRevision1], nextBefore: null } }),
  );
  await page.route("**/api/processing-activities/102/dpia/screenings*", (route) =>
    route.fulfill({ json: { access: operator, screenings: [sampleScreening], nextBefore: null } }),
  );
  await page.route("**/api/processing-activities/102/dpia/records*", (route) =>
    route.fulfill({ json: { access: operator, records: [sampleDpia], nextBefore: null } }),
  );

  const linkedVendor: components["schemas"]["Vendor"] = {
    id: "12",
    name: "Stripe Payments",
    service: "Card payment processing",
    ownerMemberId: priya.id,
    owner: priya,
    status: "in_use",
    dataShared: "personal",
    processingRole: "processor",
    country: "Ireland",
    contractReference: null,
    contractSignedOn: null,
    dpaReference: "DPA-2026-12",
    dpaSignedOn: "2026-04-01",
    dpaExemptionReason: null,
    tier: "high",
    tierAnswers: {},
    tierAssessedOn: "2026-04-01",
    lastReviewedOn: "2026-10-01",
    nextReviewOn: "2027-10-01",
    reviewState: "upcoming",
    certificateState: "no_certificate",
    certificateName: null,
    certificateExpiresOn: null,
    approvedOn: "2026-04-02",
    approvedByMemberId: priya.id,
    approvedBy: priya,
    approvalConditions: null,
    endedOn: null,
    dataDisposition: null,
    dispositionConfirmation: null,
    legalEntity: "Stripe Payments Europe, Limited",
    website: null,
    trustPageUrl: null,
    securityPageUrl: null,
    dpaUrl: null,
    subprocessorsUrl: null,
    catalogVendorId: null,
    change: "in_use",
    revision: 2,
    createdAt: "2026-04-01T09:00:00Z",
    createdByMemberId: priya.id,
    revisedAt: "2026-10-01T10:00:00Z",
    revisedByMemberId: priya.id,
    revisedBy: priya,
  };
  const linkedVendorDetail: components["schemas"]["VendorDetail"] = {
    access: operator,
    tiering: {
      formatVersion: 1,
      note: "Proposed defaults.",
      dataShared: { source: "GDPR Art. 28", tiers: { none: "low", internal: "medium", personal: "high", special_category: "high" } },
      questions: [],
      tiers: [{ id: "high", reviewInterval: "yearly", reviewMustExamineOneOf: ["report", "certificate"], source: "GDPR Art. 28(3)(h)" }],
    },
    vendor: linkedVendor,
    reviews: [],
    revisions: [linkedVendor],
    revisionsNextBefore: null,
  };
  await page.route(/\/api\/vendors\/12(?:\?|$)/, (route) => route.fulfill({ json: linkedVendorDetail }));

  const linkedSystem: ScopeRegisterEntry = {
    id: "9",
    kind: "system",
    name: "Billing ledger",
    description: "Processes customer invoices and payment ledger entries.",
    createdAt: "2026-01-10T09:00:00Z",
    createdByMemberId: priya.id,
    createdBy: priya,
    revision: 1,
    revisedAt: "2026-01-10T09:00:00Z",
    revisedByMemberId: priya.id,
    revisedBy: priya,
    status: "active",
    latestPeriodId: "11",
    inScopeFrom: "2026-01-10",
    retiredOn: null,
    linkedControls: 1,
    linkedRisks: 0,
  };
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, entries: [linkedSystem], nextBefore: null } }),
  );
  await page.route(/\/api\/program\/scope\/9(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        entry: linkedSystem,
        periods: [{
          id: "11",
          inScopeFrom: linkedSystem.inScopeFrom,
          enteredAt: linkedSystem.createdAt,
          enteredByMemberId: priya.id,
          enteredBy: priya,
          entryReason: null,
          retiredOn: null,
          retiredAt: null,
          retiredByMemberId: null,
          retiredBy: null,
          retirementReason: null,
        }],
      },
    }),
  );
  await page.route(/\/api\/program\/scope\/9\/revisions(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        revisions: [{
          revision: 1,
          name: linkedSystem.name,
          description: linkedSystem.description,
          revisedAt: linkedSystem.revisedAt,
          revisedByMemberId: priya.id,
          revisedBy: priya,
        }],
        nextBefore: null,
      },
    }),
  );

  await page.route(/\/api\/controls\/44\/revisions(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        revisions: [{
          id: "44",
          title: "Encrypt billing databases at rest",
          objective: "Keep all billing databases encrypted with managed keys.",
          scope: "Production billing databases",
          ownerMemberId: priya.id,
          ownerActive: true,
          owner: priya,
          applicability: "applicable",
          applicabilityRationale: null,
          nextReviewOn: "2027-06-01",
          createdByMemberId: priya.id,
          createdAt: "2026-01-10T09:00:00Z",
          revision: 1,
          revisedAt: "2026-01-10T09:00:00Z",
          revisedByMemberId: priya.id,
          revisedBy: priya,
          evidenceAssigneeMemberId: null,
          evidenceAssignee: null,
          evidenceCadence: null,
          automatedRule: null,
          externalCode: "CTL-44",
          reviewDueOn: null,
          reviewIntervalMonths: 12,
        }],
        nextBefore: null,
      },
    }),
  );

  const linkedRisk = {
    id: "71",
    title: "Unauthorised access to payment ledger",
    riskStatement: "Unauthorised access to payment ledger tables could expose billing records.",
    ownerMemberId: priya.id,
    ownerActive: true,
    owner: priya,
    scopeEntries: [],
    likelihood: "possible",
    impact: "major",
    residualLikelihood: "unlikely",
    residualImpact: "moderate",
    treatment: { strategy: "mitigate", rationale: "Encrypt tables and enforce RBAC." },
    linkedControls: [],
    exceptions: [],
    acceptance: null,
    ownerAcceptance: null,
    createdAt: "2026-01-10T09:00:00Z",
    createdByMemberId: priya.id,
    revision: 1,
    revisedAt: "2026-11-15T14:30:00Z",
    revisedByMemberId: priya.id,
    revisedBy: priya,
  };
  await page.route(/\/api\/program\/risks\/71(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, risk: linkedRisk } }),
  );
  await page.route(/\/api\/program\/risks(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, risks: [linkedRisk], nextBefore: null } }),
  );
  await page.route(/\/api\/controls\/44\/(?:evidence-links|manual-evidence|evidence-requests|framework-references|scope-links|document-pins|evidence-items|reviews|restore-drills|prowler-evidence).*/, (route) =>
    route.fulfill({ json: { access: operator, items: [], links: [], references: [], requests: [], documents: [], reviews: [], drills: [], nextBefore: null } }),
  );

  // macOS WebKit uses Option+Tab to navigate links and buttons.
  const focusNext = browserName === "webkit" && process.platform === "darwin" ? "Alt+Tab" : "Tab";
  async function tabTo(target: Locator, maxSteps = 12) {
    for (let step = 0; step < maxSteps; step += 1) {
      await page.keyboard.press(focusNext);
      if (await target.evaluate((el) => document.activeElement === el)) return;
    }
  }

  await page.goto("/processing-activities/102");
  const recordHeading = page.getByRole("heading", { level: 1, name: billingActivity.name, exact: true });
  await expect(recordHeading).toBeFocused();
  const linkedRegion = page.getByRole("region", { name: "Linked records" });
  const vendorLink = linkedRegion.getByRole("link", { name: "Stripe Payments", exact: true });
  const controlLink = linkedRegion.getByRole("link", { name: "Encrypt billing databases at rest", exact: true });
  const systemLink = linkedRegion.getByRole("link", { name: "Billing ledger", exact: true });
  await expect(vendorLink).toBeVisible();
  await expect(controlLink).toBeVisible();
  await expect(systemLink).toBeVisible();

  // Direct linked record links carry the originating activity label via OriginScope.
  for (const link of [vendorLink, controlLink, systemLink]) {
    expect(
      await link.evaluate((el) => el.closest("[data-oc-origin]")?.getAttribute("data-oc-origin")),
    ).toBe(billingActivity.name);
  }

  const isNarrow = (page.viewportSize()?.width ?? 1440) < 640;
  if (isNarrow) {
    // Below 640 px, heavy linked records navigate straight to their record pages without a full-screen peek hop.
    await vendorLink.click();
    await expect(page).toHaveURL(/\/vendors\?vendor=12$/);
    await expect(page.getByRole("dialog", { name: "Stripe Payments" })).toHaveCount(0);
    await expect(page.getByRole("heading", { level: 1, name: "Stripe Payments", exact: true })).toBeVisible();

    await page.goto("/processing-activities/102");
    await page.getByRole("region", { name: "Linked records" }).getByRole("link", { name: "Encrypt billing databases at rest", exact: true }).click();
    await expect(page).toHaveURL(/\/controls\/44$/);
    await expect(page.getByRole("dialog", { name: "Encrypt billing databases at rest" })).toHaveCount(0);

    await page.goto("/processing-activities/102?tab=dpia");
    const riskLink = page.getByRole("region", { name: "Data protection impact assessment" }).getByRole("link", {
      name: linkedRisk.title,
      exact: true,
    });
    expect(
      await riskLink.evaluate((el) => el.closest("[data-oc-origin]")?.getAttribute("data-oc-origin")),
    ).toBe(billingActivity.name);
    await riskLink.click();
    await expect(page).toHaveURL(/\/risk-register\?risk=71$/);
    await expect(page.getByRole("dialog", { name: linkedRisk.title })).toHaveCount(0);
    return;
  }

  await tabTo(vendorLink);
  await expect(vendorLink).toBeFocused();
  await tabTo(systemLink);
  await expect(systemLink).toBeFocused();

  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/privacy\/processing-activities\/102$/);
  await expect(systemLink).toHaveAttribute("aria-current", "true");
  const systemPeek = page.getByRole("dialog", { name: "Billing ledger", exact: true });
  await expect(systemPeek).toBeVisible();
  await expect(systemPeek.getByText(linkedSystem.description)).toBeVisible();
  await expect(systemPeek.getByRole("link", { name: "Open in Program scope", exact: true })).toHaveAttribute(
    "href",
    "/settings/program-scope?entry=9",
  );
  await page.keyboard.press("Escape");
  await expect(systemPeek).toBeHidden();
  await expect(systemLink).not.toHaveAttribute("aria-current", "true");
  await expect(systemLink).toBeFocused();

  await controlLink.click();
  await expect(page).toHaveURL(/\/privacy\/processing-activities\/102$/);
  await expect(controlLink).toHaveAttribute("aria-current", "true");
  const controlPeek = page.getByRole("dialog", { name: "Encrypt billing databases at rest", exact: true });
  await expect(controlPeek).toBeVisible();
  await expect(controlPeek.getByRole("link", { name: "Open full record", exact: true })).toHaveAttribute(
    "href",
    "/controls/44",
  );
  await page.keyboard.press("Escape");
  await expect(controlPeek).toBeHidden();
  await expect(controlLink).not.toHaveAttribute("aria-current", "true");
  await expect(controlLink).toBeFocused();

  await vendorLink.click();
  await expect(page).toHaveURL(/\/privacy\/processing-activities\/102$/);
  await expect(vendorLink).toHaveAttribute("aria-current", "true");
  const vendorPeek = page.getByRole("dialog", { name: "Stripe Payments", exact: true });
  await expect(vendorPeek).toBeVisible();
  await expect(vendorPeek.getByText("Card payment processing")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(vendorPeek).toBeHidden();
  await expect(vendorLink).not.toHaveAttribute("aria-current", "true");
  await expect(vendorLink).toBeFocused();

  await page.keyboard.press("Enter");
  await expect(vendorPeek).toBeVisible();
  const openVendorLink = vendorPeek.getByRole("link", { name: "Open full record", exact: true });
  await expect(openVendorLink).toHaveAttribute("href", "/vendors?vendor=12");
  await openVendorLink.click();
  await expect(page).toHaveURL(/\/vendors\?vendor=12$/);
  await expect(page.getByRole("heading", { level: 1, name: "Stripe Payments", exact: true })).toBeVisible();
});

test("linked record peeks reject cross-workspace 200 responses and trigger session revalidation", async ({ page }) => {
  const otherWorkspaceOperator: WorkspaceAccess = {
    workspaceId: "other-workspace",
    memberId: "other-operator",
    role: "operator",
  };
  const otherPerson = person("other-operator", "Other Operator");

  let sessionReads = 0;
  let sessionExpired = false;
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => {
    sessionReads += 1;
    if (sessionExpired) {
      return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    }
    return route.fulfill({ json: operator });
  });
  await page.route("**/api/processing-activities/102", (route) =>
    route.fulfill({
      json: { access: operator, activity: billingActivity, latestScreening: sampleScreening, latestDpia: sampleDpia },
    }),
  );
  await page.route("**/api/processing-activities/102/revisions*", (route) =>
    route.fulfill({ json: { access: operator, revisions: [billingActivity, billingRevision1], nextBefore: null } }),
  );
  await page.route("**/api/processing-activities/102/dpia/screenings*", (route) =>
    route.fulfill({ json: { access: operator, screenings: [sampleScreening], nextBefore: null } }),
  );
  await page.route("**/api/processing-activities/102/dpia/records*", (route) =>
    route.fulfill({ json: { access: operator, records: [sampleDpia], nextBefore: null } }),
  );

  // Every linked peek endpoint answers HTTP 200 for another workspace after an out-of-band workspace switch.
  const foreignVendor: components["schemas"]["Vendor"] = {
    id: "12",
    name: "Foreign Workspace Processor",
    service: "Leaked foreign vendor service",
    ownerMemberId: otherPerson.id,
    owner: otherPerson,
    status: "in_use",
    dataShared: "personal",
    processingRole: "processor",
    country: "Germany",
    contractReference: null,
    contractSignedOn: null,
    dpaReference: null,
    dpaSignedOn: null,
    dpaExemptionReason: null,
    tier: "high",
    tierAnswers: {},
    tierAssessedOn: null,
    lastReviewedOn: null,
    nextReviewOn: null,
    reviewState: "upcoming",
    certificateState: "no_certificate",
    certificateName: null,
    certificateExpiresOn: null,
    approvedOn: null,
    approvedByMemberId: null,
    approvedBy: null,
    approvalConditions: null,
    endedOn: null,
    dataDisposition: null,
    dispositionConfirmation: null,
    legalEntity: null,
    website: null,
    trustPageUrl: null,
    securityPageUrl: null,
    dpaUrl: null,
    subprocessorsUrl: null,
    catalogVendorId: null,
    change: "in_use",
    revision: 1,
    createdAt: "2026-04-01T09:00:00Z",
    createdByMemberId: otherPerson.id,
    revisedAt: "2026-04-01T09:00:00Z",
    revisedByMemberId: otherPerson.id,
    revisedBy: otherPerson,
  };
  await page.route(/\/api\/vendors\/12(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: otherWorkspaceOperator,
        tiering: {
          formatVersion: 1,
          note: "Proposed defaults.",
          dataShared: { source: "GDPR Art. 28", tiers: { none: "low", internal: "medium", personal: "high", special_category: "high" } },
          questions: [],
          tiers: [],
        },
        vendor: foreignVendor,
        reviews: [],
        revisions: [foreignVendor],
        revisionsNextBefore: null,
      },
    }),
  );
  await page.route(/\/api\/controls\/44\/revisions(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: otherWorkspaceOperator, revisions: [], nextBefore: null } }),
  );
  await page.route(/\/api\/program\/scope\/9(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: otherWorkspaceOperator, entry: null, periods: [] } }),
  );
  await page.route(/\/api\/program\/risks\/71(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: otherWorkspaceOperator, risk: null } }),
  );

  await page.goto("/processing-activities/102");
  await expect(page.getByRole("heading", { level: 1, name: billingActivity.name, exact: true })).toBeVisible();

  // 1. Linked vendor peek checks sameMemberScope and forwards ControlScopeError to onAccessChange.
  let readsBefore = sessionReads;
  await page.getByRole("region", { name: "Linked records" }).getByRole("link", { name: "Stripe Payments", exact: true }).click();
  await expect.poll(() => sessionReads).toBeGreaterThan(readsBefore);
  await expect(page.getByText("Leaked foreign vendor service")).toHaveCount(0);
  await expect(page.getByRole("heading", { level: 1, name: billingActivity.name, exact: true })).toBeVisible();

  // 2. Linked control peek (via ControlPeekById) forwards ControlScopeError to onAccessChange.
  readsBefore = sessionReads;
  await page.getByRole("region", { name: "Linked records" }).getByRole("link", { name: "Encrypt billing databases at rest", exact: true }).click();
  await expect.poll(() => sessionReads).toBeGreaterThan(readsBefore);
  await expect(page.getByRole("heading", { level: 1, name: billingActivity.name, exact: true })).toBeVisible();

  // 3. Linked scope entry peek forwards ControlScopeError to onAccessChange.
  readsBefore = sessionReads;
  await page.getByRole("region", { name: "Linked records" }).getByRole("link", { name: "Billing ledger", exact: true }).click();
  await expect.poll(() => sessionReads).toBeGreaterThan(readsBefore);
  await expect(page.getByRole("heading", { level: 1, name: billingActivity.name, exact: true })).toBeVisible();

  // 4. Linked risk peek on DPIA tab forwards ControlScopeError and withdraws the page when session expired.
  await page.goto("/processing-activities/102?tab=dpia");
  await expect(page.getByRole("region", { name: "Data protection impact assessment" })).toBeVisible();
  sessionExpired = true;
  readsBefore = sessionReads;
  await page.getByRole("region", { name: "Data protection impact assessment" }).getByRole("link", {
    name: "Unauthorised access to payment ledger",
    exact: true,
  }).click();
  await expect.poll(() => sessionReads).toBeGreaterThan(readsBefore);
  await expect(page.getByRole("heading", { level: 1, name: billingActivity.name, exact: true })).toHaveCount(0);
});
