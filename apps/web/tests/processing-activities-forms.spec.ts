import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import type {
  DpiaRecord,
  DpiaScreening,
  DpiaScreeningAnswers,
  ProcessingActivity,
  ProcessingActivitySummary,
} from "../src/processing-activities/types";
import type { Risk } from "../src/risk-register/transport";
import { waitForFiniteAnimations } from "./support/animations";
import { closers, discardDialog } from "./support/discard";
import { person } from "./support/people";
import { chosenPerson, memberPage } from "./support/personPicker";
import { settleReads } from "./support/settledReads";

type Vendor = components["schemas"]["Vendor"];
type Tiering = components["schemas"]["Tiering"];

const operator: WorkspaceAccess = {
  workspaceId: "ropa-forms-fixture",
  memberId: "priya",
  role: "operator",
};

const priya = person("priya", "Priya Shah");
const daniel = person("daniel", "Daniel Okafor");
const today = new Date().toISOString().slice(0, 10);

const tiering: Tiering = {
  formatVersion: 1,
  note: "Fixture tiering",
  dataShared: { source: "GDPR Art. 28", tiers: { none: "low", internal: "medium", personal: "high", special_category: "high" } },
  questions: [],
  tiers: [],
};

const sampleVendor: Vendor = {
  id: "11",
  name: "Nordic Cloud Mail",
  service: "Transactional email delivery",
  ownerMemberId: "priya",
  owner: priya,
  status: "in_use",
  dataShared: "personal",
  processingRole: "processor",
  country: "Ireland",
  contractReference: "MSA-2026",
  contractSignedOn: "2026-01-10",
  dpaReference: "DPA-2026",
  dpaSignedOn: "2026-01-10",
  dpaExemptionReason: null,
  tier: "high",
  tierAnswers: null,
  tierAssessedOn: null,
  lastReviewedOn: null,
  nextReviewOn: null,
  reviewState: "not_scheduled",
  certificateState: "no_certificate",
  certificateName: null,
  certificateExpiresOn: null,
  approvedOn: "2026-01-12",
  approvedByMemberId: "priya",
  approvedBy: priya,
  approvalConditions: null,
  endedOn: null,
  dataDisposition: null,
  dispositionConfirmation: null,
  change: "in_use",
  revision: 1,
  legalEntity: null,
  website: null,
  trustPageUrl: null,
  securityPageUrl: null,
  dpaUrl: null,
  subprocessorsUrl: null,
  catalogVendorId: null,
  createdAt: "2026-01-10T09:00:00Z",
  createdByMemberId: "priya",
  revisedAt: "2026-01-12T09:00:00Z",
  revisedByMemberId: "priya",
  revisedBy: priya,
};

const sampleControl: Control = {
  id: "21",
  title: "Encryption at rest",
  objective: "Protect personal data at rest with managed encryption keys.",
  scope: "Production databases",
  ownerMemberId: "priya",
  ownerActive: true,
  owner: priya,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-01-01",
  createdByMemberId: "priya",
  createdAt: "2026-01-01T09:00:00Z",
  revision: 1,
  revisedAt: "2026-01-01T09:00:00Z",
  revisedByMemberId: "priya",
  revisedBy: priya,
  evidenceAssigneeMemberId: null,
  evidenceAssignee: null,
  evidenceCadence: null,
  automatedRule: null,
  externalCode: "SEC-01",
  reviewDueOn: null,
  reviewIntervalMonths: 12,
};

const sampleScopeEntry = {
  id: "31",
  kind: "system",
  name: "Billing API",
  description: "Handles invoicing and subscription billing records.",
  createdAt: "2026-01-01T09:00:00Z",
  createdByMemberId: "priya",
};

const sampleRisk: Risk = {
  id: "41",
  title: "Unauthorised access to health telemetry",
  riskStatement: "Excessive privileges could expose special-category biometric data.",
  ownerMemberId: "priya",
  ownerActive: true,
  owner: priya,
  scopeEntries: [],
  likelihood: "medium",
  impact: "high",
  treatment: null,
  createdAt: "2026-02-01T09:00:00Z",
  createdByMemberId: "priya",
  createdBy: priya,
  revision: 1,
  revisedAt: "2026-02-01T09:00:00Z",
  revisedByMemberId: "priya",
  revisedBy: priya,
  exceptions: [],
  acceptance: null,
  ownerAcceptance: null,
};

const emptyAnswers: DpiaScreeningAnswers = {
  systematicEvaluationOrProfiling: false,
  automatedDecisionMaking: false,
  systematicMonitoring: false,
  sensitiveOrSpecialCategoryData: false,
  largeScaleProcessing: false,
  matchingOrCombiningDatasets: false,
  vulnerableDataSubjects: false,
  innovativeTechnology: false,
  preventsExercisingRightOrService: false,
};

function makeSummary(activities: ProcessingActivity[]): ProcessingActivitySummary {
  const active = activities.filter((item) => item.status === "active");
  return {
    totalActive: active.length,
    controllerCount: active.filter((item) => item.role === "controller").length,
    processorCount: active.filter((item) => item.role === "processor").length,
    withoutLegalBasis: active.filter((item) => item.role === "controller" && item.legalBasis === null).length,
    withoutRetention: active.filter((item) => item.role === "controller" && item.retentionPeriod === null).length,
    overdueReview: active.filter((item) => item.overdue).length,
    dueSoonReview: active.filter((item) => item.reviewState === "due_soon").length,
    neverReviewed: active.filter((item) => item.lastReviewedOn === null).length,
    dpiaRequiredPending: active.filter((item) => item.dpiaStatus === "required").length,
    dpiaCompleted: active.filter((item) => item.dpiaStatus === "completed").length,
    allActiveReviewedWithinInterval: active.length > 0 && active.every((item) => !item.overdue && item.lastReviewedOn !== null),
  };
}

function makeActivity(overrides: Partial<ProcessingActivity> = {}): ProcessingActivity {
  return {
    id: "42",
    revision: 1,
    change: "created",
    name: "Customer billing",
    purpose: "Issue invoices and collect subscription payments.",
    role: "controller",
    status: "active",
    legalBasis: "contract",
    legalBasisNotes: "Customer terms of service",
    controllerDetails: null,
    categoriesOfDataSubjects: ["Customers"],
    categoriesOfPersonalData: ["Contact details", "Billing records"],
    specialCategories: false,
    largeScale: false,
    recipients: ["Payment processor"],
    processors: [],
    thirdCountryTransfers: null,
    transferSafeguard: null,
    retentionPeriod: "5 years",
    securityMeasures: [],
    systems: [],
    ownerMemberId: "priya",
    ownerActive: true,
    owner: priya,
    reviewIntervalDays: 365,
    lastReviewedOn: "2026-06-01",
    lastReviewedAt: "2026-06-01T10:00:00Z",
    reviewNote: null,
    nextReviewDueOn: "2027-06-01",
    reviewState: "upcoming",
    overdue: false,
    dpiaStatus: "unscreened",
    dpiaScreeningStale: false,
    createdByMemberId: "priya",
    createdBy: priya,
    createdAt: "2026-06-01T10:00:00Z",
    revisedByMemberId: "priya",
    revisedBy: priya,
    revisedAt: "2026-06-01T10:00:00Z",
    ...overrides,
  };
}

async function routeCommon(page: Page) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({
      json: memberPage(operator, [
        ["priya", "Priya Shah"],
        ["daniel", "Daniel Okafor"],
      ]),
    }),
  );
  await page.route(/\/api\/vendors(?:\?|$)/, (route) =>
    route.fulfill({
      json: { access: operator, tiering, vendors: [sampleVendor], total: 1, nextBefore: null },
    }),
  );
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({
      json: { access: operator, controls: [sampleControl], nextBefore: null },
    }),
  );
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) =>
    route.fulfill({
      json: { access: operator, entries: [sampleScopeEntry], nextBefore: null },
    }),
  );
  await page.route(/\/api\/program\/risks(?:\?|$)/, (route) =>
    route.fulfill({
      json: { access: operator, risks: [sampleRisk], nextBefore: null },
    }),
  );
}

function toastRegion(page: Page): Locator {
  return page.getByRole("region", { name: "Notifications" });
}

test("creating a processing activity validates required fields, focuses the first invalid input, links records, and opens the saved peek", async ({ page }) => {
  await routeCommon(page);
  const activities: ProcessingActivity[] = [];
  const createBodies: Array<Record<string, unknown>> = [];

  await page.route(/\/api\/processing-activities(?:\?|$)/, (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({
        json: { access: operator, summary: makeSummary(activities), activities, nextBefore: null },
      });
    }
    const body = route.request().postDataJSON() as Record<string, unknown>;
    createBodies.push(body);
    const created = makeActivity({
      id: "101",
      name: String(body.name),
      purpose: String(body.purpose),
      role: body.role as ProcessingActivity["role"],
      legalBasis: (body.legalBasis ?? null) as ProcessingActivity["legalBasis"],
      categoriesOfDataSubjects: (body.categoriesOfDataSubjects as string[]) ?? [],
      categoriesOfPersonalData: (body.categoriesOfPersonalData as string[]) ?? [],
      retentionPeriod: (body.retentionPeriod ?? null) as string | null,
      processors: [{ id: sampleVendor.id, name: sampleVendor.name, country: sampleVendor.country }],
      securityMeasures: [{ id: sampleControl.id, title: sampleControl.title }],
      systems: [{ id: sampleScopeEntry.id, kind: sampleScopeEntry.kind, name: sampleScopeEntry.name }],
      reviewIntervalDays: Number(body.reviewIntervalDays),
    });
    activities.unshift(created);
    return route.fulfill({ status: 201, json: { access: operator, activity: created } });
  });
  await page.route("**/api/processing-activities/101", (route) =>
    route.fulfill({
      json: { access: operator, activity: activities[0], latestScreening: null, latestDpia: null },
    }),
  );

  await page.goto("/processing-activities");
  await page.getByRole("button", { name: "New processing activity", exact: true }).first().click();

  const drawer = page.getByRole("dialog", { name: "New processing activity" });
  await expect(drawer).toBeVisible();
  await waitForFiniteAnimations(page);

  // Submitting empty flags all missing fields and moves focus to the shared error summary, whose Name link reaches Name.
  await drawer.getByRole("button", { name: "Add processing activity", exact: true }).click();
  const nameField = drawer.getByRole("textbox", { name: /^Name/ });
  await expect(nameField).toHaveAttribute("aria-invalid", "true");
  const summary = drawer.getByRole("region", { name: /need attention/i });
  await expect(summary).toBeFocused();
  await summary.getByRole("link", { name: /^Name\b/ }).click();
  await expect(nameField).toBeFocused();
  expect(createBodies).toHaveLength(0);

  await nameField.fill("Customer invoicing");
  await drawer.getByRole("textbox", { name: /^Purpose/ }).fill("Generate invoices and reconcile subscription payments.");
  await drawer.getByRole("radio", { name: /^Controller\b/ }).check();

  await drawer.getByRole("combobox", { name: /^Legal basis/ }).click();
  await page.getByRole("option", { name: /^Contract\b/ }).click();

  await drawer.getByRole("textbox", { name: /^Categories of data subjects/ }).fill("Customers\nBilling contacts");
  await drawer.getByRole("textbox", { name: /^Categories of personal data/ }).fill("Names\nBilling addresses");
  await drawer.getByRole("textbox", { name: /^Retention period/ }).fill("7 years after contract end");

  const processors = drawer.getByRole("button", { name: /^Processors/ });
  await expect(processors).toBeEnabled();
  await processors.click();
  await page.getByRole("option", { name: /Nordic Cloud Mail/ }).click();
  await page.keyboard.press("Escape");

  const controls = drawer.getByRole("button", { name: /^Security measures/ });
  await expect(controls).toBeEnabled();
  await controls.click();
  await page.getByRole("option", { name: /Encryption at rest/ }).click();
  await page.keyboard.press("Escape");

  const systems = drawer.getByRole("button", { name: /^Systems/ });
  await expect(systems).toBeEnabled();
  await systems.click();
  await page.getByRole("option", { name: /Billing API/ }).click();
  await page.keyboard.press("Escape");

  await expect(chosenPerson(drawer, "Owner")).toContainText("Priya Shah");
  await drawer.getByRole("spinbutton", { name: /^Review interval/ }).fill("180");

  await drawer.getByRole("button", { name: "Add processing activity", exact: true }).click();

  await expect(drawer).toBeHidden();
  await expect(toastRegion(page)).toContainText("Processing activity added");
  await expect(page).toHaveURL(/peek=processing-activity%3A101|peek=processing-activity:101/);
  await expect(page.getByRole("dialog", { name: "Customer invoicing" })).toBeVisible();

  expect(createBodies).toHaveLength(1);
  expect(createBodies[0]).toMatchObject({
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    name: "Customer invoicing",
    purpose: "Generate invoices and reconcile subscription payments.",
    role: "controller",
    legalBasis: "contract",
    categoriesOfDataSubjects: ["Customers", "Billing contacts"],
    categoriesOfPersonalData: ["Names", "Billing addresses"],
    processorVendorIds: ["11"],
    securityControlIds: ["21"],
    systemScopeEntryIds: ["31"],
    retentionPeriod: "7 years after contract end",
    ownerMemberId: "priya",
    reviewIntervalDays: 180,
  });
});

test("dirty-close on the processing activity form asks to discard and Keep editing preserves input", async ({ page }) => {
  await routeCommon(page);
  await page.route(/\/api\/processing-activities(?:\?|$)/, (route) =>
    route.fulfill({
      json: { access: operator, summary: makeSummary([]), activities: [], nextBefore: null },
    }),
  );

  await page.goto("/processing-activities");
  const openDrawer = async () => {
    await page.getByRole("button", { name: "New processing activity", exact: true }).first().click();
    const drawer = page.getByRole("dialog", { name: "New processing activity" });
    await expect(drawer).toBeVisible();
    await waitForFiniteAnimations(page);
    return drawer;
  };

  // Untouched drawer closes immediately without prompting.
  for (const [, close] of closers) {
    const drawer = await openDrawer();
    await close(page, drawer);
    await expect(drawer).toBeHidden();
    await expect(discardDialog(page)).toHaveCount(0);
  }

  // Dirty drawer prompts on Escape, Close, and Cancel; Keep editing keeps typed input; Discard changes resets.
  for (const [, close] of closers) {
    const drawer = await openDrawer();
    const nameField = drawer.getByRole("textbox", { name: /^Name/ });
    await nameField.fill("Employee onboarding");
    await close(page, drawer);

    const confirm = discardDialog(page);
    await expect(confirm).toBeVisible();
    await confirm.getByRole("button", { name: "Keep editing" }).click();
    await expect(confirm).toBeHidden();
    await expect(drawer).toBeVisible();
    await expect(nameField).toHaveValue("Employee onboarding");

    await close(page, drawer);
    await expect(confirm).toBeVisible();
    await confirm.getByRole("button", { name: "Discard changes" }).click();
    await expect(drawer).toBeHidden();
  }
});

test("editing retention period creates revision 2, and a 409 stale-revision conflict preserves user input with an error banner", async ({ page }) => {
  await routeCommon(page);
  let current = makeActivity({ id: "42", revision: 1, retentionPeriod: "5 years" });
  const revisionPayloads: Array<Record<string, unknown>> = [];
  let attempts = 0;

  await page.route("**/api/processing-activities/42", (route) =>
    route.fulfill({
      json: { access: operator, activity: current, latestScreening: null, latestDpia: null },
    }),
  );
  await page.route("**/api/processing-activities/42/revisions*", (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({
        json: { access: operator, revisions: [current], nextBefore: null },
      });
    }
    const body = route.request().postDataJSON() as Record<string, unknown>;
    revisionPayloads.push(body);
    attempts += 1;
    if (attempts === 1) {
      return route.fulfill({ status: 409, json: { error: "revision_changed" } });
    }
    current = {
      ...current,
      revision: 2,
      change: "edited",
      retentionPeriod: (body.retentionPeriod ?? null) as string | null,
      revisedAt: "2026-12-06T12:00:00Z",
    };
    return route.fulfill({ status: 201, json: { access: operator, activity: current } });
  });

  await page.goto("/processing-activities/42");
  await expect(page.getByRole("heading", { name: "Customer billing", level: 1 })).toBeVisible();

  await page.getByRole("button", { name: "Edit activity", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Edit processing activity" });
  await expect(drawer).toBeVisible();
  await expect(drawer).toContainText("Saves revision 2");

  const retention = drawer.getByRole("textbox", { name: /^Retention period/ });
  await expect(retention).toHaveValue("5 years");
  await retention.fill("7 years");

  // First attempt hits 409 conflict: drawer stays open, input is preserved, error Banner is shown.
  await drawer.getByRole("button", { name: "Save revision", exact: true }).click();
  await expect(drawer).toBeVisible();
  await expect(drawer.getByRole("alert").filter({ hasText: /changed/i })).toBeVisible();
  await expect(retention).toHaveValue("7 years");

  // Second attempt succeeds and writes revision 2.
  await drawer.getByRole("button", { name: "Save revision", exact: true }).click();
  await expect(drawer).toBeHidden();
  await expect(toastRegion(page)).toContainText("revision saved");
  await expect(page.getByText("7 years", { exact: true })).toBeVisible();

  expect(revisionPayloads).toHaveLength(2);
  expect(revisionPayloads[0]).toMatchObject({ expectedRevision: 1, retentionPeriod: "7 years" });
  expect(revisionPayloads[1]).toMatchObject({ expectedRevision: 1, retentionPeriod: "7 years" });
});

test("DPIA screening refuses No DPIA needed on a special-category large-scale activity without reason and approver, then succeeds when both are provided", async ({ page }) => {
  await routeCommon(page);
  let current = makeActivity({
    id: "43",
    name: "Clinical wearable telemetry",
    specialCategories: true,
    largeScale: true,
    dpiaStatus: "unscreened",
  });
  let latestScreening: DpiaScreening | null = null;
  const screeningBodies: Array<Record<string, unknown>> = [];

  await page.route("**/api/processing-activities/43", (route) =>
    route.fulfill({
      json: { access: operator, activity: current, latestScreening, latestDpia: null },
    }),
  );
  await page.route("**/api/processing-activities/43/dpia/screenings*", (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({
        json: { access: operator, screenings: latestScreening ? [latestScreening] : [], nextBefore: null },
      });
    }
    const body = route.request().postDataJSON() as Record<string, unknown>;
    screeningBodies.push(body);
    latestScreening = {
      id: "701",
      activityId: "43",
      activityRevision: current.revision,
      answers: body.answers as DpiaScreeningAnswers,
      outcome: body.outcome as DpiaScreening["outcome"],
      reason: (body.reason ?? null) as string | null,
      approverMemberId: (body.approverMemberId ?? null) as string | null,
      approver: body.approverMemberId === "daniel" ? daniel : priya,
      singleOperator: Boolean(body.singleOperator),
      screenedByMemberId: "priya",
      screenedBy: priya,
      screenedAt: "2026-12-06T12:00:00Z",
    };
    current = {
      ...current,
      dpiaStatus: latestScreening.outcome === "required" ? "required" : "not_required",
      dpiaScreeningStale: false,
    };
    return route.fulfill({
      status: 201,
      json: { access: operator, activity: current, screening: latestScreening },
    });
  });
  await page.route("**/api/processing-activities/43/dpia/records*", (route) =>
    route.fulfill({ json: { access: operator, records: [], nextBefore: null } }),
  );

  await page.goto("/processing-activities/43?tab=dpia");
  await expect(page.getByRole("heading", { name: "Clinical wearable telemetry", level: 1 })).toBeVisible();

  await page.getByRole("button", { name: "Screen for DPIA", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Screen for DPIA" });
  await expect(drawer).toBeVisible();

  // Attempt "No DPIA needed" with neither reason nor approver: blocked client-side.
  await drawer.getByRole("radio", { name: /No DPIA needed/ }).check();
  await drawer.getByRole("button", { name: "Save DPIA screening", exact: true }).click();
  const reasonField = drawer.getByRole("textbox", { name: /^Reason/ });
  const approverField = drawer.getByRole("combobox", { name: /^Approver/ });
  await expect(reasonField).toHaveAttribute("aria-invalid", "true");
  await expect(approverField).toHaveAttribute("aria-invalid", "true");
  expect(screeningBodies).toHaveLength(0);

  // Supplying reason alone still blocks until an approver is selected.
  await reasonField.fill("Covered by existing statutory health-system DPIA.");
  await drawer.getByRole("button", { name: "Save DPIA screening", exact: true }).click();
  await expect(approverField).toHaveAttribute("aria-invalid", "true");
  expect(screeningBodies).toHaveLength(0);

  // Selecting an approver allows submission to succeed.
  await approverField.click();
  await page.getByRole("option", { name: /^Daniel Okafor/ }).click();
  await drawer.getByRole("button", { name: "Save DPIA screening", exact: true }).click();

  await expect(drawer).toBeHidden();
  await expect(toastRegion(page)).toContainText("DPIA screening saved");
  await expect(page.getByText("No DPIA needed").first()).toBeVisible();
  await expect(page.getByText("Daniel Okafor").first()).toBeVisible();

  expect(screeningBodies).toHaveLength(1);
  expect(screeningBodies[0]).toMatchObject({
    outcome: "not_required",
    reason: "Covered by existing statutory health-system DPIA.",
    approverMemberId: "daniel",
    answers: {
      ...emptyAnswers,
      sensitiveOrSpecialCategoryData: true,
      largeScaleProcessing: true,
    },
  });
});

test("recording a full DPIA record links a risk, captures DPO advice, decision, and approver", async ({ page }) => {
  await routeCommon(page);
  const existingScreening: DpiaScreening = {
    id: "702",
    activityId: "44",
    activityRevision: 1,
    answers: {
      ...emptyAnswers,
      sensitiveOrSpecialCategoryData: true,
      largeScaleProcessing: true,
    },
    outcome: "required",
    reason: "Large-scale biometric telemetry",
    approverMemberId: null,
    approver: null,
    singleOperator: false,
    screenedByMemberId: "priya",
    screenedBy: priya,
    screenedAt: "2026-12-05T10:00:00Z",
  };
  let current = makeActivity({
    id: "44",
    name: "Biometric access control",
    specialCategories: true,
    largeScale: true,
    dpiaStatus: "required",
  });
  let latestDpia: DpiaRecord | null = null;
  const dpiaBodies: Array<Record<string, unknown>> = [];

  await page.route("**/api/processing-activities/44", (route) =>
    route.fulfill({
      json: { access: operator, activity: current, latestScreening: existingScreening, latestDpia },
    }),
  );
  await page.route("**/api/processing-activities/44/dpia/screenings*", (route) =>
    route.fulfill({ json: { access: operator, screenings: [existingScreening], nextBefore: null } }),
  );
  await page.route("**/api/processing-activities/44/dpia/records*", (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({
        json: { access: operator, records: latestDpia ? [latestDpia] : [], nextBefore: null },
      });
    }
    const body = route.request().postDataJSON() as Record<string, unknown>;
    dpiaBodies.push(body);
    latestDpia = {
      id: "801",
      activityId: "44",
      version: 1,
      screeningId: existingScreening.id,
      description: String(body.description),
      necessityAndProportionality: String(body.necessityAndProportionality),
      risks: [{ id: sampleRisk.id, title: sampleRisk.title }],
      measures: String(body.measures),
      dpoAdvice: (body.dpoAdvice ?? null) as string | null,
      decision: body.decision as DpiaRecord["decision"],
      approverMemberId: String(body.approverMemberId),
      approver: daniel,
      singleOperator: Boolean(body.singleOperator),
      decidedAt: "2026-12-06T12:30:00Z",
      recordedByMemberId: "priya",
      recordedBy: priya,
      recordedAt: "2026-12-06T12:30:00Z",
    };
    current = { ...current, dpiaStatus: "completed" };
    return route.fulfill({
      status: 201,
      json: { access: operator, activity: current, record: latestDpia },
    });
  });

  await page.goto("/processing-activities/44?tab=dpia");
  await expect(page.getByRole("heading", { name: "Biometric access control", level: 1 })).toBeVisible();

  await page.getByRole("button", { name: "Record DPIA", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Record DPIA" });
  await expect(drawer).toBeVisible();

  await drawer.getByRole("textbox", { name: /^Description of processing/ }).fill("Template matching at facility entry turnstiles.");
  await drawer.getByRole("textbox", { name: /^Necessity and proportionality/ }).fill("Required for physical security of restricted data halls; keycards offered as alternative.");

  const risks = drawer.getByRole("button", { name: /^Linked risks/ });
  await expect(risks).toBeEnabled();
  await risks.click();
  await page.getByRole("option", { name: /Unauthorised access to health telemetry/ }).click();
  await page.keyboard.press("Escape");

  await drawer.getByRole("textbox", { name: /^Measures to address risks/ }).fill("Hardware-isolated template storage with 90-day inactive deletion.");
  await drawer.getByRole("textbox", { name: /^DPO advice/ }).fill("Proceed once opt-out keycard procedure is documented.");
  await drawer.getByRole("radio", { name: /Approved with measures/ }).check();

  const approver = drawer.getByRole("combobox", { name: /^Approver/ });
  await approver.click();
  await page.getByRole("option", { name: /^Daniel Okafor/ }).click();

  await drawer.getByRole("button", { name: "Save DPIA record", exact: true }).click();

  await expect(drawer).toBeHidden();
  await expect(toastRegion(page)).toContainText("DPIA record saved");
  await expect(page.getByText("DPIA completed").first()).toBeVisible();
  await expect(page.getByText("Unauthorised access to health telemetry")).toBeVisible();
  await expect(page.getByText("Approved with measures")).toBeVisible();

  expect(dpiaBodies).toHaveLength(1);
  expect(dpiaBodies[0]).toMatchObject({
    description: "Template matching at facility entry turnstiles.",
    necessityAndProportionality: "Required for physical security of restricted data halls; keycards offered as alternative.",
    riskIds: ["41"],
    measures: "Hardware-isolated template storage with 90-day inactive deletion.",
    dpoAdvice: "Proceed once opt-out keycard procedure is documented.",
    decision: "approved_with_measures",
    approverMemberId: "daniel",
  });
});

test("single-fact dialogs from MoreMenu mark an overdue activity reviewed, change owner, and update review interval", async ({ page }) => {
  await routeCommon(page);
  let current = makeActivity({
    id: "45",
    name: "Payroll administration",
    revision: 1,
    overdue: true,
    reviewState: "overdue",
    lastReviewedOn: "2025-01-01",
    nextReviewDueOn: "2026-01-01",
    reviewIntervalDays: 365,
  });
  const reviewBodies: Array<Record<string, unknown>> = [];
  const ownerBodies: Array<Record<string, unknown>> = [];
  const intervalBodies: Array<Record<string, unknown>> = [];

  await page.route("**/api/processing-activities/45", (route) =>
    route.fulfill({
      json: { access: operator, activity: current, latestScreening: null, latestDpia: null },
    }),
  );
  await page.route("**/api/processing-activities/45/reviews", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    reviewBodies.push(body);
    current = {
      ...current,
      revision: current.revision + 1,
      change: "reviewed",
      lastReviewedOn: String(body.reviewedOn ?? today),
      lastReviewedAt: "2026-12-06T12:00:00Z",
      reviewNote: (body.note ?? null) as string | null,
      nextReviewDueOn: "2027-12-06",
      reviewState: "upcoming",
      overdue: false,
    };
    return route.fulfill({ status: 201, json: { access: operator, activity: current } });
  });
  await page.route("**/api/processing-activities/45/owner", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    ownerBodies.push(body);
    current = {
      ...current,
      revision: current.revision + 1,
      change: "owner_changed",
      ownerMemberId: String(body.ownerMemberId),
      owner: daniel,
    };
    return route.fulfill({ status: 201, json: { access: operator, activity: current } });
  });
  await page.route("**/api/processing-activities/45/review-interval", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    intervalBodies.push(body);
    current = {
      ...current,
      revision: current.revision + 1,
      change: "review_interval_changed",
      reviewIntervalDays: Number(body.reviewIntervalDays),
    };
    return route.fulfill({ status: 201, json: { access: operator, activity: current } });
  });

  await page.goto("/processing-activities/45");
  await expect(page.getByRole("heading", { name: "Payroll administration", level: 1 })).toBeVisible();
  await expect(page.getByText(/Overdue/).first()).toBeVisible();

  // 1. Mark reviewed clears overdue state.
  await page.getByRole("button", { name: "More actions for Payroll administration" }).click();
  await page.getByRole("menuitem", { name: "Mark reviewed" }).click();
  const reviewDialog = page.getByRole("dialog", { name: "Mark activity reviewed" });
  await expect(reviewDialog).toBeVisible();
  await reviewDialog.getByRole("textbox", { name: /^Review note/ }).fill("Confirmed processors and retention schedule.");
  await reviewDialog.getByRole("button", { name: "Mark reviewed", exact: true }).click();
  await expect(reviewDialog).toBeHidden();
  await expect(page.getByText(/Overdue/)).toHaveCount(0);
  expect(reviewBodies).toHaveLength(1);
  expect(reviewBodies[0]).toMatchObject({
    expectedRevision: 1,
    reviewedOn: today,
    note: "Confirmed processors and retention schedule.",
  });

  // 2. The owner is chosen in the record's facts and saves at once.
  await page.getByRole("combobox", { name: "Owner: Priya Shah" }).click();
  await page.getByRole("dialog", { name: "Owner" }).getByRole("combobox").fill("Daniel");
  await page.getByRole("option", { name: /^Daniel Okafor/ }).click();
  await expect(page.getByRole("combobox", { name: "Owner: Daniel Okafor" })).toBeVisible();
  expect(ownerBodies).toHaveLength(1);
  expect(ownerBodies[0]).toMatchObject({ expectedRevision: 2, ownerMemberId: "daniel" });

  // 3. Change review interval updates interval in a single-fact dialog.
  await page.getByRole("button", { name: "More actions for Payroll administration" }).click();
  await page.getByRole("menuitem", { name: "Change review interval" }).click();
  const intervalDialog = page.getByRole("dialog", { name: "Change review interval" });
  await expect(intervalDialog).toBeVisible();
  const daysInput = intervalDialog.getByRole("spinbutton", { name: /^Review interval/ });
  await daysInput.fill("90");
  await intervalDialog.getByRole("button", { name: "Save interval", exact: true }).click();
  await expect(intervalDialog).toBeHidden();
  expect(intervalBodies).toHaveLength(1);
  expect(intervalBodies[0]).toMatchObject({ expectedRevision: 3, reviewIntervalDays: 90 });
});

test("DPIA drawers refuse self-approval with two operators and allow explicit solo-operator approval with one", async ({ page }) => {
  await routeCommon(page);
  let activity = makeActivity({
    id: "81",
    name: "Biometric access control",
    specialCategories: true,
    largeScale: true,
    dpiaStatus: "required",
  });
  let screening: DpiaScreening = {
    id: "scr-81",
    activityId: "81",
    activityRevision: 1,
    answers: { ...emptyAnswers, sensitiveOrSpecialCategoryData: true, largeScaleProcessing: true },
    outcome: "required",
    reason: "Large-scale biometric screening.",
    approverMemberId: null,
    approver: null,
    singleOperator: false,
    screenedByMemberId: "priya",
    screenedBy: priya,
    screenedAt: "2026-12-06T10:00:00Z",
  };
  let latestDpia: DpiaRecord | null = null;
  const screeningBodies: Array<Record<string, unknown>> = [];
  const dpiaBodies: Array<Record<string, unknown>> = [];

  await page.route("**/api/processing-activities/81", (route) =>
    route.fulfill({
      json: { access: operator, activity, latestScreening: screening, latestDpia },
    }),
  );
  await page.route("**/api/processing-activities/81/dpia/screenings*", (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      screeningBodies.push(body);
      screening = {
        ...screening,
        id: "scr-81-solo",
        outcome: body.outcome as DpiaScreening["outcome"],
        reason: (body.reason ?? null) as string | null,
        approverMemberId: (body.approverMemberId ?? null) as string | null,
        approver: body.approverMemberId ? priya : null,
        singleOperator: Boolean(body.singleOperator),
      };
      activity = { ...activity, dpiaStatus: screening.outcome === "required" ? "required" : "not_required" };
      return route.fulfill({ status: 201, json: { access: operator, activity, screening } });
    }
    return route.fulfill({ json: { access: operator, screenings: [screening], nextBefore: null } });
  });
  await page.route("**/api/processing-activities/81/dpia/records*", (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      dpiaBodies.push(body);
      latestDpia = {
        id: "dpia-81-solo",
        activityId: "81",
        version: 1,
        screeningId: screening.id,
        description: String(body.description),
        necessityAndProportionality: String(body.necessityAndProportionality),
        risks: [],
        measures: String(body.measures),
        dpoAdvice: (body.dpoAdvice ?? null) as string | null,
        decision: body.decision as DpiaRecord["decision"],
        approverMemberId: String(body.approverMemberId),
        approver: priya,
        singleOperator: Boolean(body.singleOperator),
        decidedAt: "2026-12-06T12:30:00Z",
        recordedByMemberId: "priya",
        recordedBy: priya,
        recordedAt: "2026-12-06T12:30:00Z",
      };
      activity = { ...activity, dpiaStatus: "completed" };
      return route.fulfill({ status: 201, json: { access: operator, activity, record: latestDpia } });
    }
    return route.fulfill({ json: { access: operator, records: latestDpia ? [latestDpia] : [], nextBefore: null } });
  });

  // Two-operator workspace: signed-in operator is disabled in Approver picker; second operator is selectable.
  await page.goto("/processing-activities/81?tab=dpia");
  await page.getByRole("button", { name: "Update screening", exact: true }).click();
  const screenDrawer = page.getByRole("dialog", { name: "Screen for DPIA" });
  await expect(screenDrawer).toBeVisible();
  await waitForFiniteAnimations(page);

  await screenDrawer.getByRole("radio", { name: /No DPIA needed/ }).check();
  await screenDrawer.getByRole("combobox", { name: /^Approver/ }).click();
  const selfOption = page.getByRole("option", { name: /Priya Shah/ });
  await expect(selfOption).toHaveAttribute("aria-disabled", "true");
  const otherOption = page.getByRole("option", { name: /Daniel Okafor/ });
  await expect(otherOption).not.toHaveAttribute("aria-disabled", "true");
  await page.keyboard.press("Escape");
  await screenDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await page.getByRole("alertdialog").getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(screenDrawer).toBeHidden();

  // Single-operator workspace: solo operator can complete DPIA record and screening override with explicit singleOperator confirmation.
  const memberRequests: Array<{ capability: string | null; reach: string | null }> = [];
  await page.route("**/api/workspace/members*", (route) => {
    const url = new URL(route.request().url());
    memberRequests.push({
      capability: url.searchParams.get("capability"),
      reach: url.searchParams.get("reach"),
    });
    return route.fulfill({ json: memberPage(operator, [["priya", "Priya Shah"]]) });
  });
  await page.goto("/processing-activities/81?tab=dpia");
  await page.getByRole("button", { name: "Record DPIA", exact: true }).click();
  const dpiaDrawer = page.getByRole("dialog", { name: "Record DPIA" });
  await expect(dpiaDrawer).toBeVisible();
  await waitForFiniteAnimations(page);
  await expect(dpiaDrawer.getByRole("button", { name: "Save DPIA record", exact: true })).toBeEnabled();
  expect(memberRequests.some((req) => req.capability === "program_management" && req.reach === "workspace")).toBe(true);
  await dpiaDrawer.getByRole("textbox", { name: /^Description of processing/ }).fill("Facility entry template checks.");
  await dpiaDrawer.getByRole("textbox", { name: /^Necessity and proportionality/ }).fill("Limited to restricted rooms.");
  await dpiaDrawer.getByRole("textbox", { name: /^Measures to address risks/ }).fill("Encrypted templates with 90-day expiry.");
  await dpiaDrawer.getByRole("radio", { name: /^Approved\b/ }).first().check();
  await dpiaDrawer.getByRole("checkbox", { name: /Approve without an independent approver/i }).check();
  await dpiaDrawer.getByRole("button", { name: "Save DPIA record", exact: true }).click();
  await expect(dpiaDrawer).toBeHidden();
  expect(dpiaBodies).toHaveLength(1);
  expect(dpiaBodies[0]).toMatchObject({ approverMemberId: "priya", singleOperator: true });

  await page.getByRole("button", { name: "Update screening", exact: true }).click();
  await expect(screenDrawer).toBeVisible();
  await waitForFiniteAnimations(page);
  await screenDrawer.getByRole("radio", { name: /No DPIA needed/ }).check();
  await expect(screenDrawer.getByRole("button", { name: "Save DPIA screening", exact: true })).toBeEnabled();
  await screenDrawer.getByRole("checkbox", { name: /Approve without an independent approver/i }).check();
  await screenDrawer.getByRole("button", { name: "Save DPIA screening", exact: true }).click();
  await expect(screenDrawer).toBeHidden();
  expect(screeningBodies).toHaveLength(1);
  expect(screeningBodies[0]).toMatchObject({ outcome: "not_required", approverMemberId: "priya", singleOperator: true });

  // Former approver on a prior screening: in a single-operator workspace, non-override screening
  // omits the approver picker, keeps no stale dirty approver in draft, and submits approverMemberId: null.
  screening = {
    ...screening,
    id: "scr-81-prior-former",
    outcome: "not_required",
    approverMemberId: "daniel",
    approver: daniel,
    singleOperator: false,
  };
  await page.route("**/api/processing-activities/81/dpia/screenings*", (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      if (body.approverMemberId === "daniel") {
        return route.fulfill({ status: 404, json: { error: "not_found" } });
      }
      screeningBodies.push(body);
      screening = {
        ...screening,
        id: "scr-81-non-override",
        outcome: body.outcome as DpiaScreening["outcome"],
        reason: (body.reason ?? null) as string | null,
        approverMemberId: (body.approverMemberId ?? null) as string | null,
        approver: null,
        singleOperator: Boolean(body.singleOperator),
      };
      activity = { ...activity, dpiaStatus: screening.outcome === "required" ? "required" : "not_required" };
      return route.fulfill({ status: 201, json: { access: operator, activity, screening } });
    }
    return route.fulfill({ json: { access: operator, screenings: [screening], nextBefore: null } });
  });
  await page.goto("/processing-activities/81?tab=dpia");
  await page.getByRole("button", { name: "Update screening", exact: true }).click();
  await expect(screenDrawer).toBeVisible();
  await waitForFiniteAnimations(page);
  // Canceling with no edits closes cleanly without a Discard dialog (no stale approver dirty drift).
  await screenDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(screenDrawer).toBeHidden();
  await expect(page.getByRole("alertdialog")).toHaveCount(0);

  await page.getByRole("button", { name: "Update screening", exact: true }).click();
  await expect(screenDrawer).toBeVisible();
  await waitForFiniteAnimations(page);
  await screenDrawer.getByRole("radio", { name: /^DPIA required/ }).check();
  await expect(screenDrawer.getByRole("combobox", { name: /^Approver/ })).toHaveCount(0);
  await screenDrawer.getByRole("button", { name: "Save DPIA screening", exact: true }).click();
  await expect(screenDrawer).toBeHidden();
  expect(screeningBodies).toHaveLength(2);
  expect(screeningBodies[1]).toMatchObject({ outcome: "required", approverMemberId: null });
  expect(screeningBodies[1]?.singleOperator).toBeUndefined();
});

test("processing activity form accepts review interval above 3650 up to 65535 and rejects 65536", async ({ page }) => {
  await routeCommon(page);
  const createBodies: Array<Record<string, unknown>> = [];
  const activities: ProcessingActivity[] = [];

  await page.route(/\/api\/processing-activities(?:\?|$)/, (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({
        json: { access: operator, summary: makeSummary(activities), activities, nextBefore: null },
      });
    }
    const body = route.request().postDataJSON() as Record<string, unknown>;
    createBodies.push(body);
    const created = makeActivity({
      id: "82",
      name: String(body.name),
      purpose: String(body.purpose),
      reviewIntervalDays: Number(body.reviewIntervalDays),
    });
    activities.unshift(created);
    return route.fulfill({ status: 201, json: { access: operator, activity: created } });
  });
  await page.route("**/api/processing-activities/82", (route) =>
    route.fulfill({
      json: { access: operator, activity: activities[0], latestScreening: null, latestDpia: null },
    }),
  );

  await page.goto("/processing-activities");
  await page.getByRole("button", { name: "New processing activity", exact: true }).first().click();
  const drawer = page.getByRole("dialog", { name: "New processing activity" });
  await expect(drawer).toBeVisible();
  await waitForFiniteAnimations(page);

  await drawer.getByRole("textbox", { name: /^Name/ }).fill("Archival ledger");
  await drawer.getByRole("textbox", { name: /^Purpose/ }).fill("Statutory long-term financial archive.");
  await drawer.getByRole("radio", { name: /^Controller\b/ }).check();

  const daysInput = drawer.getByRole("spinbutton", { name: /^Review interval/ });
  await daysInput.fill("65536");
  await drawer.getByRole("button", { name: "Add processing activity", exact: true }).click();
  await expect(daysInput).toHaveAttribute("aria-invalid", "true");
  expect(createBodies).toHaveLength(0);

  await daysInput.fill("4000");
  await drawer.getByRole("button", { name: "Add processing activity", exact: true }).click();
  await expect(drawer).toBeHidden();
  expect(createBodies).toHaveLength(1);
  expect(createBodies[0]).toMatchObject({ reviewIntervalDays: 4000 });
});

test("export dialog blocks submission and fires zero export requests when As-of date is invalid", async ({ page }) => {
  await routeCommon(page);
  const activity = makeActivity({ id: "83", name: "Customer onboarding" });
  let exportCalls = 0;

  await page.route(/\/api\/processing-activities(?:\?|$)/, (route) =>
    route.fulfill({
      json: { access: operator, summary: makeSummary([activity]), activities: [activity], nextBefore: null },
    }),
  );
  await page.route("**/api/audit-engagements*", (route) =>
    route.fulfill({ json: { access: operator, engagements: [], nextBefore: null } }),
  );
  await page.route("**/api/processing-activities/export*", (route) => {
    exportCalls += 1;
    return route.fulfill({ status: 200, contentType: "text/csv", body: "activity_id\n83\n" });
  });

  await page.goto("/processing-activities");
  await page.getByRole("button", { name: "Export register", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Export processing register" });
  await expect(dialog).toBeVisible();
  await waitForFiniteAnimations(page);

  const dateInput = dialog.getByLabel("As-of date (UTC)");
  await dateInput.fill("2026-02-30");
  await dialog.getByRole("button", { name: "Download export", exact: true }).click();

  await expect(dateInput).toHaveAttribute("aria-invalid", "true");
  expect(exportCalls).toBe(0);
});

test("link pickers auto-load subsequent pages so page-2 records are searchable and selectable with no Load more button", async ({ page }) => {
  await routeCommon(page);
  const secondPageVendor: Vendor = {
    ...sampleVendor,
    id: "12",
    name: "Zeta Cloud Archive",
    country: "Germany",
  };
  const secondPageControl: Control = {
    ...sampleControl,
    id: "22",
    title: "Zero-trust key vault",
    externalCode: "SEC-02",
  };
  const createBodies: Array<Record<string, unknown>> = [];
  const activities: ProcessingActivity[] = [];
  let vendorPage2Missing = false;
  let vendorReads: Array<string | null> = [];

  await page.route(/\/api\/vendors(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    vendorReads.push(before);
    if (before === "11") {
      if (vendorPage2Missing) return route.fulfill({ status: 404, json: { error: "not_found" } });
      return route.fulfill({
        json: { access: operator, tiering, vendors: [secondPageVendor], total: 2, nextBefore: null },
      });
    }
    return route.fulfill({
      json: { access: operator, tiering, vendors: [sampleVendor], total: 2, nextBefore: "11" },
    });
  });
  await page.route(/\/api\/controls(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    if (before === "21") {
      return route.fulfill({
        json: { access: operator, controls: [secondPageControl], nextBefore: null },
      });
    }
    return route.fulfill({
      json: { access: operator, controls: [sampleControl], nextBefore: "21" },
    });
  });
  await page.route(/\/api\/processing-activities(?:\?|$)/, (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({
        json: { access: operator, summary: makeSummary(activities), activities, nextBefore: null },
      });
    }
    const body = route.request().postDataJSON() as Record<string, unknown>;
    createBodies.push(body);
    const created = makeActivity({
      id: "84",
      name: String(body.name),
      purpose: String(body.purpose),
      processors: [{ id: secondPageVendor.id, name: secondPageVendor.name, country: secondPageVendor.country }],
      securityMeasures: [{ id: secondPageControl.id, title: secondPageControl.title }],
    });
    activities.unshift(created);
    return route.fulfill({ status: 201, json: { access: operator, activity: created } });
  });
  await page.route("**/api/processing-activities/84", (route) =>
    route.fulfill({
      json: { access: operator, activity: activities[0], latestScreening: null, latestDpia: null },
    }),
  );

  await page.goto("/processing-activities");
  await page.getByRole("button", { name: "New processing activity", exact: true }).first().click();
  const drawer = page.getByRole("dialog", { name: "New processing activity" });
  await expect(drawer).toBeVisible();
  await waitForFiniteAnimations(page);

  await expect(drawer.getByRole("button", { name: /Load more/i })).toHaveCount(0);

  await drawer.getByRole("textbox", { name: /^Name/ }).fill("Archive sync");
  await drawer.getByRole("textbox", { name: /^Purpose/ }).fill("Maintain long-term encrypted archive.");
  await drawer.getByRole("radio", { name: /^Controller\b/ }).check();

  const processors = drawer.getByRole("button", { name: /^Processors/ });
  await expect(processors).toBeEnabled();
  await processors.click();
  await page.getByPlaceholder("Search vendors").fill("Zeta");
  await page.getByRole("option", { name: /Zeta Cloud Archive/ }).click();
  await page.keyboard.press("Escape");

  const controls = drawer.getByRole("button", { name: /^Security measures/ });
  await expect(controls).toBeEnabled();
  await controls.click();
  await page.getByPlaceholder("Search controls").fill("Zero-trust");
  await page.getByRole("option", { name: /Zero-trust key vault/ }).click();
  await page.keyboard.press("Escape");

  await drawer.getByRole("spinbutton", { name: /^Review interval/ }).fill("90");
  await drawer.getByRole("button", { name: "Add processing activity", exact: true }).click();

  await expect(drawer).toBeHidden();
  expect(createBodies).toHaveLength(1);
  expect(createBodies[0]).toMatchObject({
    processorVendorIds: ["12"],
    securityControlIds: ["22"],
  });

  // A later page out of the member's scope withdraws that picker alone, and no page is read again.
  vendorPage2Missing = true;
  vendorReads = [];
  await page.goto("/processing-activities");
  await page.getByRole("button", { name: "New processing activity", exact: true }).first().click();
  await expect(drawer.getByText("The vendors cannot be read", { exact: true })).toBeVisible();
  await expect(processors).toHaveCount(0);
  await expect(controls).toBeEnabled();
  await settleReads(page);
  expect(vendorReads).toEqual([null, "11"]);
});

test("Update DPIA and Screen for DPIA from the register row menu and peek menu pre-fill existing records with loading and retryable error states", async ({ page }) => {
  await routeCommon(page);
  const existingScreening: DpiaScreening = {
    id: "scr-85",
    activityId: "85",
    activityRevision: 1,
    answers: {
      ...emptyAnswers,
      systematicEvaluationOrProfiling: true,
      sensitiveOrSpecialCategoryData: true,
      largeScaleProcessing: true,
    },
    outcome: "required",
    reason: "Large-scale health records across EU offices.",
    approverMemberId: "daniel",
    approver: daniel,
    singleOperator: false,
    screenedByMemberId: "priya",
    screenedBy: priya,
    screenedAt: "2026-12-05T10:00:00Z",
  };
  let currentDpia: DpiaRecord = {
    id: "dpia-85-v1",
    activityId: "85",
    version: 1,
    screeningId: existingScreening.id,
    description: "Annual occupational health and leave tracking.",
    necessityAndProportionality: "Limited to statutory leave administration.",
    risks: [{ id: sampleRisk.id, title: sampleRisk.title }],
    measures: "Role-based access and encrypted storage.",
    dpoAdvice: "Review access quarterly.",
    decision: "approved_with_measures",
    approverMemberId: "daniel",
    approver: daniel,
    singleOperator: false,
    decidedAt: "2026-12-05T12:00:00Z",
    recordedByMemberId: "priya",
    recordedBy: priya,
    recordedAt: "2026-12-05T12:00:00Z",
  };
  const activity = makeActivity({
    id: "85",
    name: "Employee health and leave administration",
    specialCategories: true,
    largeScale: true,
    dpiaStatus: "completed",
  });
  const dpiaBodies: Array<Record<string, unknown>> = [];

  let detailCalls = 0;
  let releaseFirstDetail!: () => void;
  const firstDetailPending = new Promise<void>((resolve) => {
    releaseFirstDetail = resolve;
  });

  await page.route(/\/api\/processing-activities(?:\?|$)/, (route) =>
    route.fulfill({
      json: { access: operator, summary: makeSummary([activity]), activities: [activity], nextBefore: null },
    }),
  );
  await page.route("**/api/processing-activities/85", async (route) => {
    detailCalls += 1;
    if (detailCalls === 1) {
      await firstDetailPending;
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    return route.fulfill({
      json: {
        access: operator,
        activity,
        latestScreening: existingScreening,
        latestDpia: currentDpia,
      },
    });
  });
  await page.route("**/api/processing-activities/85/dpia/records*", (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      dpiaBodies.push(body);
      currentDpia = {
        ...currentDpia,
        id: "dpia-85-v2",
        version: 2,
        description: String(body.description),
        necessityAndProportionality: String(body.necessityAndProportionality),
        measures: String(body.measures),
        dpoAdvice: (body.dpoAdvice ?? null) as string | null,
        decision: body.decision as DpiaRecord["decision"],
        approverMemberId: String(body.approverMemberId),
        approver: daniel,
      };
      return route.fulfill({
        status: 201,
        json: { access: operator, activity, record: currentDpia },
      });
    }
    return route.fulfill({
      json: { access: operator, records: [currentDpia], nextBefore: null },
    });
  });

  // 1. Register row MoreMenu -> Update DPIA shows loading state, then retryable error, never a blank Record DPIA form.
  await page.goto("/processing-activities");
  await page.getByRole("button", { name: "More actions for Employee health and leave administration" }).click();
  await page.getByRole("menuitem", { name: "Update DPIA" }).click();

  await expect(page.getByRole("dialog", { name: "Record DPIA" })).toHaveCount(0);
  const dpiaDrawer = page.getByRole("dialog", { name: "Update DPIA record" });
  await expect(dpiaDrawer).toBeVisible();
  await expect(dpiaDrawer.locator('[aria-busy="true"]').first()).toBeVisible();
  await expect(dpiaDrawer.getByRole("textbox", { name: /^Description of processing/ })).toHaveCount(0);
  await expect(dpiaDrawer.getByRole("button", { name: "Save DPIA record", exact: true })).toBeDisabled();

  // Fail the first load: drawer shows an error banner with Retry and still never exposes a blank form.
  releaseFirstDetail();
  await expect(dpiaDrawer.getByRole("alert")).toBeVisible();
  const retryButton = dpiaDrawer.getByRole("button", { name: "Retry", exact: true });
  await expect(retryButton).toBeVisible();
  await expect(dpiaDrawer.getByRole("textbox", { name: /^Description of processing/ })).toHaveCount(0);
  await expect(dpiaDrawer.getByRole("button", { name: "Save DPIA record", exact: true })).toBeDisabled();

  // Retry succeeds: drawer pre-fills DPIA v1 and saves version 2 with preserved fields.
  await retryButton.click();
  await waitForFiniteAnimations(page);
  await expect(dpiaDrawer.getByText(/Saves DPIA version 2/)).toBeVisible();
  await expect(dpiaDrawer.getByRole("textbox", { name: /^Description of processing/ })).toHaveValue(
    "Annual occupational health and leave tracking.",
  );
  await expect(dpiaDrawer.getByRole("textbox", { name: /^Necessity and proportionality/ })).toHaveValue(
    "Limited to statutory leave administration.",
  );
  await expect(dpiaDrawer.getByRole("textbox", { name: /^Measures to address risks/ })).toHaveValue(
    "Role-based access and encrypted storage.",
  );
  const dpoAdvice = dpiaDrawer.getByRole("textbox", { name: /^DPO advice/ });
  await expect(dpoAdvice).toHaveValue("Review access quarterly.");
  await expect(dpiaDrawer.getByRole("radio", { name: /Approved with measures/ })).toBeChecked();
  await expect(chosenPerson(dpiaDrawer, "Approver")).toContainText("Daniel Okafor");

  await dpoAdvice.fill("Review access quarterly and audit exports semi-annually.");
  await dpiaDrawer.getByRole("button", { name: "Save DPIA record", exact: true }).click();
  await expect(dpiaDrawer).toBeHidden();
  expect(dpiaBodies).toHaveLength(1);
  expect(dpiaBodies[0]).toMatchObject({
    description: "Annual occupational health and leave tracking.",
    necessityAndProportionality: "Limited to statutory leave administration.",
    riskIds: [sampleRisk.id],
    measures: "Role-based access and encrypted storage.",
    dpoAdvice: "Review access quarterly and audit exports semi-annually.",
    decision: "approved_with_measures",
    approverMemberId: "daniel",
  });

  // 2. Register row MoreMenu -> Screen for DPIA loads detail on a cold page and pre-fills the prior screening.
  await page.goto("/processing-activities");
  await page.getByRole("button", { name: "More actions for Employee health and leave administration" }).click();
  await page.getByRole("menuitem", { name: "Screen for DPIA" }).click();
  const screenDrawer = page.getByRole("dialog", { name: "Screen for DPIA" });
  await expect(screenDrawer).toBeVisible();
  await waitForFiniteAnimations(page);
  await expect(screenDrawer.getByRole("checkbox", { name: /Evaluation, scoring or profiling/ })).toBeChecked();
  await expect(screenDrawer.getByRole("radio", { name: /^DPIA required/ })).toBeChecked();
  await expect(screenDrawer.getByRole("textbox", { name: /^Reason/ })).toHaveValue(
    "Large-scale health records across EU offices.",
  );
  await expect(chosenPerson(screenDrawer, "Approver")).toContainText("Daniel Okafor");
  await screenDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(screenDrawer).toBeHidden();

  // 3. Peek MoreMenu -> Update DPIA and Screen for DPIA pre-fill from the loaded peek detail (cold page load).
  await page.goto("/processing-activities");
  await page.getByRole("link", { name: "Employee health and leave administration" }).click();
  const peek = page.getByRole("dialog", { name: "Employee health and leave administration" });
  await expect(peek).toBeVisible();
  await expect(peek.getByText("Version 2")).toBeVisible();

  await peek.getByRole("button", { name: "More actions for Employee health and leave administration" }).click();
  await page.getByRole("menuitem", { name: "Update DPIA" }).click();
  await expect(dpiaDrawer).toBeVisible();
  await waitForFiniteAnimations(page);
  await expect(dpiaDrawer.getByText(/Saves DPIA version 3/)).toBeVisible();
  await expect(dpiaDrawer.getByRole("textbox", { name: /^Description of processing/ })).toHaveValue(
    "Annual occupational health and leave tracking.",
  );
  await expect(dpiaDrawer.getByRole("textbox", { name: /^DPO advice/ })).toHaveValue(
    "Review access quarterly and audit exports semi-annually.",
  );
  await expect(chosenPerson(dpiaDrawer, "Approver")).toContainText("Daniel Okafor");
  await dpiaDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(dpiaDrawer).toBeHidden();

  await expect(peek).toBeVisible();
  await peek.getByRole("button", { name: "More actions for Employee health and leave administration" }).click();
  await page.getByRole("menuitem", { name: "Screen for DPIA" }).click();
  await expect(screenDrawer).toBeVisible();
  await waitForFiniteAnimations(page);
  await expect(screenDrawer.getByRole("checkbox", { name: /Evaluation, scoring or profiling/ })).toBeChecked();
  await expect(screenDrawer.getByRole("radio", { name: /^DPIA required/ })).toBeChecked();
  await expect(screenDrawer.getByRole("textbox", { name: /^Reason/ })).toHaveValue(
    "Large-scale health records across EU offices.",
  );
  await expect(chosenPerson(screenDrawer, "Approver")).toContainText("Daniel Okafor");
  await screenDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(screenDrawer).toBeHidden();
});

test("screening, recording and approving a DPIA clears the screening warning and opens the linked risk in place", async ({ page }) => {
  await routeCommon(page);
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: memberPage(operator, [["priya", "Priya Shah"]]) }),
  );
  await page.route(`**/api/program/risks/${sampleRisk.id}`, (route) =>
    route.fulfill({ json: { access: operator, risk: sampleRisk } }),
  );

  let current = makeActivity({
    id: "86",
    name: "Employee health benefits portal",
    specialCategories: true,
    largeScale: true,
    dpiaStatus: "unscreened",
  });
  let latestScreening: DpiaScreening | null = null;
  let dpiaHistory: DpiaRecord[] = [];
  const latestDpia = () => dpiaHistory[0] ?? null;

  await page.route("**/api/processing-activities/86", (route) =>
    route.fulfill({
      json: { access: operator, activity: current, latestScreening, latestDpia: latestDpia() },
    }),
  );
  await page.route("**/api/processing-activities/86/dpia/screenings*", (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      latestScreening = {
        id: "scr-86",
        activityId: "86",
        activityRevision: current.revision,
        answers: body.answers as DpiaScreeningAnswers,
        outcome: body.outcome as DpiaScreening["outcome"],
        reason: (body.reason ?? null) as string | null,
        approverMemberId: (body.approverMemberId ?? null) as string | null,
        approver: body.approverMemberId ? priya : null,
        singleOperator: Boolean(body.singleOperator),
        screenedByMemberId: "priya",
        screenedBy: priya,
        screenedAt: "2026-12-12T04:00:00Z",
      };
      current = {
        ...current,
        dpiaStatus: latestScreening.outcome === "required" ? "required" : "not_required",
        dpiaScreeningStale: false,
      };
      return route.fulfill({ status: 201, json: { access: operator, activity: current, screening: latestScreening } });
    }
    return route.fulfill({
      json: { access: operator, screenings: latestScreening ? [latestScreening] : [], nextBefore: null },
    });
  });
  await page.route("**/api/processing-activities/86/dpia/records*", (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      const decision = body.decision as DpiaRecord["decision"];
      const nextVersion = dpiaHistory.length + 1;
      const recorded: DpiaRecord = {
        id: `dpia-86-v${nextVersion}`,
        activityId: "86",
        version: nextVersion,
        screeningId: latestScreening!.id,
        description: String(body.description),
        necessityAndProportionality: String(body.necessityAndProportionality),
        risks: [{ id: sampleRisk.id, title: sampleRisk.title }],
        measures: String(body.measures),
        dpoAdvice: (body.dpoAdvice ?? null) as string | null,
        decision,
        approverMemberId: String(body.approverMemberId),
        approver: priya,
        singleOperator: Boolean(body.singleOperator),
        decidedAt: `2026-12-12T04:${String(10 + nextVersion).padStart(2, "0")}:00Z`,
        recordedByMemberId: "priya",
        recordedBy: priya,
        recordedAt: `2026-12-12T04:${String(10 + nextVersion).padStart(2, "0")}:00Z`,
      };
      dpiaHistory = [recorded, ...dpiaHistory];
      const approved = decision === "approved" || decision === "approved_with_measures";
      current = { ...current, dpiaStatus: approved ? "completed" : "required" };
      return route.fulfill({ status: 201, json: { access: operator, activity: current, record: recorded } });
    }
    return route.fulfill({
      json: { access: operator, records: dpiaHistory, nextBefore: null },
    });
  });

  await page.goto("/processing-activities/86?tab=dpia");
  await expect(page.getByRole("heading", { level: 1, name: current.name })).toBeVisible();

  // Unscreened activity does not render an unactionable second DPIA empty state.
  await expect(page.getByRole("region", { name: "Data protection impact assessment" })).toHaveCount(0);

  // Opening Screen for DPIA in a solo workspace does not show the solo-operator override warning until No DPIA needed is selected.
  await page.getByRole("button", { name: "Screen for DPIA", exact: true }).click();
  const screenDrawer = page.getByRole("dialog", { name: "Screen for DPIA" });
  await expect(screenDrawer).toBeVisible();
  await waitForFiniteAnimations(page);
  await expect(screenDrawer.getByText("No other active operator in this workspace")).toHaveCount(0);

  await screenDrawer.getByRole("radio", { name: /No DPIA needed/ }).check();
  await expect(screenDrawer.getByText("No other active operator in this workspace")).toBeVisible();
  await expect(screenDrawer.getByRole("checkbox", { name: /Approve without an independent approver/i })).toBeVisible();

  // Switching to DPIA required hides the override warning and saves screening as required.
  await screenDrawer.getByRole("radio", { name: /^DPIA required/ }).check();
  await expect(screenDrawer.getByText("No other active operator in this workspace")).toHaveCount(0);
  await screenDrawer.getByRole("textbox", { name: /^Reason/ }).fill("Health benefits data processed at scale.");
  await screenDrawer.getByRole("button", { name: "Save DPIA screening", exact: true }).click();
  await expect(screenDrawer).toBeHidden();

  const main = page.getByRole("main");
  const screeningRegion = page.getByRole("region", { name: "DPIA screening" });
  const dpiaRegion = page.getByRole("region", { name: "Data protection impact assessment" });
  await expect(screeningRegion.locator('[data-status-form="attention"]').filter({ hasText: "DPIA required" })).toBeVisible();
  await expect(dpiaRegion.getByRole("button", { name: "Record DPIA", exact: true })).toBeVisible();

  // Version 1 decided consult_authority never clears the DPIA required warning on the screening outcome or top Facts strip.
  await dpiaRegion.getByRole("button", { name: "Record DPIA", exact: true }).click();
  const dpiaDrawer = page.getByRole("dialog", { name: "Record DPIA" });
  await expect(dpiaDrawer).toBeVisible();
  await waitForFiniteAnimations(page);

  await dpiaDrawer.getByRole("textbox", { name: /^Description of processing/ }).fill("Health plan enrollment and leave dates.");
  await dpiaDrawer.getByRole("textbox", { name: /^Necessity and proportionality/ }).fill("Restricted to HR benefits administration.");
  const risksPicker = dpiaDrawer.getByRole("button", { name: /^Linked risks/ });
  await expect(risksPicker).toBeEnabled();
  await risksPicker.click();
  await page.getByRole("option", { name: new RegExp(sampleRisk.title) }).click();
  await page.keyboard.press("Escape");
  await dpiaDrawer.getByRole("textbox", { name: /^Measures to address risks/ }).fill("SSO with MFA and field encryption.");
  await dpiaDrawer.getByRole("radio", { name: /Consult supervisory authority/ }).check();
  await dpiaDrawer.getByRole("checkbox", { name: /Approve without an independent approver/i }).check();
  await dpiaDrawer.getByRole("button", { name: "Save DPIA record", exact: true }).click();
  await expect(dpiaDrawer).toBeHidden();

  await expect(main.locator('[data-status-form="done"]').filter({ hasText: "DPIA completed" })).toHaveCount(0);
  await expect(main.locator('[data-status-form="attention"]').filter({ hasText: "DPIA required" })).toHaveCount(2);
  await expect(screeningRegion.locator('[data-status-form="attention"]').filter({ hasText: "DPIA required" })).toBeVisible();
  await expect(dpiaRegion.locator('[data-status-form="attention"]').filter({ hasText: "Consult supervisory authority" })).toBeVisible();

  // Version 2 updated to approved_with_measures clears the amber warning on DPIA screening -> Outcome and marks Facts completed.
  await dpiaRegion.getByRole("button", { name: "Update DPIA", exact: true }).click();
  const updateDrawer = page.getByRole("dialog", { name: "Update DPIA" });
  await expect(updateDrawer).toBeVisible();
  await waitForFiniteAnimations(page);
  await updateDrawer.getByRole("radio", { name: /Approved with measures/ }).check();
  await updateDrawer.getByRole("checkbox", { name: /Approve without an independent approver/i }).check();
  await updateDrawer.getByRole("button", { name: "Save DPIA record", exact: true }).click();
  await expect(updateDrawer).toBeHidden();

  await expect(main.locator('[data-status-form="done"]').filter({ hasText: "DPIA completed" })).toBeVisible();
  await expect(screeningRegion.locator('[data-status-form="attention"]')).toHaveCount(0);
  await expect(screeningRegion.locator('[data-status-form="plain"]').filter({ hasText: "DPIA required" })).toBeVisible();

  // Version 3 updated from approved to rejected brings the DPIA required warning back on both screening and Facts strip.
  await dpiaRegion.getByRole("button", { name: "Update DPIA", exact: true }).click();
  await expect(updateDrawer).toBeVisible();
  await waitForFiniteAnimations(page);
  await updateDrawer.getByRole("radio", { name: /Rejected/ }).check();
  await updateDrawer.getByRole("checkbox", { name: /Approve without an independent approver/i }).check();
  await updateDrawer.getByRole("button", { name: "Save DPIA record", exact: true }).click();
  await expect(updateDrawer).toBeHidden();

  await expect(main.locator('[data-status-form="done"]').filter({ hasText: "DPIA completed" })).toHaveCount(0);
  await expect(main.locator('[data-status-form="attention"]').filter({ hasText: "DPIA required" })).toHaveCount(2);
  await expect(screeningRegion.locator('[data-status-form="attention"]').filter({ hasText: "DPIA required" })).toBeVisible();

  // Version 4 approved clears the warning again.
  await dpiaRegion.getByRole("button", { name: "Update DPIA", exact: true }).click();
  await expect(updateDrawer).toBeVisible();
  await waitForFiniteAnimations(page);
  await updateDrawer.getByRole("radio", { name: /^Approved\b/ }).first().check();
  await updateDrawer.getByRole("checkbox", { name: /Approve without an independent approver/i }).check();
  await updateDrawer.getByRole("button", { name: "Save DPIA record", exact: true }).click();
  await expect(updateDrawer).toBeHidden();

  await expect(main.locator('[data-status-form="done"]').filter({ hasText: "DPIA completed" })).toBeVisible();
  await expect(screeningRegion.locator('[data-status-form="attention"]')).toHaveCount(0);
  await expect(screeningRegion.locator('[data-status-form="plain"]').filter({ hasText: "DPIA required" })).toBeVisible();

  // Clicking the linked risk opens its peek in place over the DPIA tab, marks the link current, and restores focus on Escape.
  const linkedRiskLink = dpiaRegion.getByRole("link", { name: sampleRisk.title, exact: true });
  await expect(linkedRiskLink).toHaveAttribute("href", new RegExp(`/risk-register\\?risk=${sampleRisk.id}`));
  expect(
    await linkedRiskLink.evaluate((el) => el.closest("[data-oc-origin]")?.getAttribute("data-oc-origin")),
  ).toBe(current.name);
  await linkedRiskLink.click();
  await expect(page).toHaveURL(/\/privacy\/processing-activities\/86\?tab=dpia/);
  await expect(linkedRiskLink).toHaveAttribute("aria-current", "true");
  const riskPeek = page.getByRole("dialog", { name: sampleRisk.title, exact: true });
  await expect(riskPeek).toBeVisible();
  await expect(riskPeek.getByText(sampleRisk.riskStatement)).toBeVisible();
  await expect(riskPeek.getByRole("link", { name: "Open full record", exact: true })).toHaveAttribute(
    "href",
    new RegExp(`/risk-register\\?risk=${sampleRisk.id}`),
  );
  await page.keyboard.press("Escape");
  await expect(riskPeek).toBeHidden();
  await expect(linkedRiskLink).not.toHaveAttribute("aria-current", "true");
  await expect(linkedRiskLink).toBeFocused();
});

test("the DPIA approver list shows a contact email once, and not at all when it is the person's name", async ({ page }) => {
  await routeCommon(page);
  const current = makeActivity({
    id: "45",
    name: "Support inbox analytics",
    specialCategories: true,
    largeScale: true,
    dpiaStatus: "unscreened",
  });
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        memberIds: ["priya", "daniel", "mail-only"],
        members: [
          { memberId: "priya", displayName: "Priya Shah" },
          { memberId: "daniel", displayName: "Daniel Okafor", contactEmail: "daniel.okafor@northwind.example" },
          { memberId: "mail-only", displayName: "mail.only@northwind.example", contactEmail: "MAIL.ONLY@northwind.example" },
        ],
        nextAfter: null,
      },
    }),
  );
  await page.route("**/api/processing-activities/45", (route) =>
    route.fulfill({ json: { access: operator, activity: current, latestScreening: null, latestDpia: null } }),
  );
  await page.route("**/api/processing-activities/45/dpia/screenings*", (route) =>
    route.fulfill({ json: { access: operator, screenings: [], nextBefore: null } }),
  );
  await page.route("**/api/processing-activities/45/dpia/records*", (route) =>
    route.fulfill({ json: { access: operator, records: [], nextBefore: null } }),
  );

  await page.goto("/processing-activities/45?tab=dpia");
  await page.getByRole("button", { name: "Screen for DPIA", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Screen for DPIA" });
  await drawer.getByRole("radio", { name: /No DPIA needed/ }).check();
  await drawer.getByRole("combobox", { name: /^Approver/ }).click();

  const emailOnly = page.getByRole("option", { name: /mail\.only@northwind\.example/i });
  await expect(emailOnly).toHaveCount(1);
  expect((await emailOnly.innerText()).match(/mail\.only@northwind\.example/gi)).toHaveLength(1);
  await expect(page.getByRole("option", { name: /^Daniel Okafor/ })).toContainText("daniel.okafor@northwind.example");
});
