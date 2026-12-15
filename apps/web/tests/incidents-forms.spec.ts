import { expect, test, type Locator, type Page, type Route } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type {
  BreachAssessment,
  IncidentDetail,
  IncidentFollowUp,
  IncidentPage,
  IncidentRegisterSummary,
  IncidentSettings,
  IncidentSummary,
  IncidentTimelineEntry,
} from "../src/incidents/types";
import { person } from "./support/people";
import { chosenPerson, memberPage } from "./support/personPicker";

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

const settings: IncidentSettings = {
  breachDueSoonHours: null,
  severityTiers: [
    {
      severity: "critical",
      code: "sev-1",
      label: "Critical",
      criteria: "Confirmed production compromise or sensitive personal data exposure.",
      initialResponseSlaMinutes: null,
    },
    {
      severity: "high",
      code: "sev-2",
      label: "High",
      criteria: "Single account compromise or degraded security controls.",
      initialResponseSlaMinutes: null,
    },
    {
      severity: "medium",
      code: "sev-3",
      label: "Medium",
      criteria: "Isolated policy violation or contained malware on one device.",
      initialResponseSlaMinutes: null,
    },
    {
      severity: "low",
      code: "sev-4",
      label: "Low / Security Event",
      criteria: "Blocked phishing or noisy scanning with no unauthorized access.",
      initialResponseSlaMinutes: null,
    },
  ],
  art33Checklist: [
    {
      id: "art33_nature_and_counts",
      label: "Nature of breach, categories and approximate counts of data subjects and records",
      citation: "GDPR Art. 33(3)(a)",
    },
    {
      id: "art33_dpo_contact",
      label: "Name and contact details of the DPO or other contact point",
      citation: "GDPR Art. 33(3)(b)",
    },
  ],
  art34Checklist: [
    {
      id: "art34_plain_language_nature",
      label: "Clear and plain-language description of the nature of the breach",
      citation: "GDPR Art. 34(2)",
    },
  ],
};

function makeSummary(detail: IncidentDetail): IncidentSummary {
  return {
    id: detail.id,
    reference: detail.reference,
    kind: detail.kind,
    isExercise: detail.isExercise,
    title: detail.title,
    description: detail.description,
    severity: detail.severity,
    state: detail.state,
    csfFunction: detail.csfFunction,
    detectedAt: detail.detectedAt,
    reportedAt: detail.reportedAt,
    containedAt: detail.containedAt,
    resolvedAt: detail.resolvedAt,
    closedAt: detail.closedAt,
    ownerMemberId: detail.ownerMemberId,
    owner: detail.owner,
    ownerActive: detail.ownerActive,
    reporterMemberId: detail.reporterMemberId,
    reporter: detail.reporter,
    affectedSystemsCount: detail.affectedSystemsCount,
    timelineCount: detail.timelineCount,
    openFollowUpCount: detail.openFollowUpCount,
    engagementCount: detail.engagementCount,
    breach: detail.breach,
    createdAt: detail.createdAt,
    updatedAt: detail.updatedAt,
  };
}

function makeSecurityDetail(overrides: Partial<IncidentDetail> = {}): IncidentDetail {
  return {
    id: "201",
    reference: "INC-0010",
    kind: "security",
    isExercise: false,
    title: "Compromised build token",
    description: "CI deploy token leaked in build log with no personal data access.",
    severity: "high",
    state: "open",
    csfFunction: "detect",
    detectedAt: "2026-12-03T14:00:00Z",
    reportedAt: "2026-12-03T14:10:00Z",
    containedAt: null,
    resolvedAt: null,
    closedAt: null,
    ownerMemberId: "priya-shah",
    owner: priya,
    ownerActive: true,
    reporterMemberId: "priya-shah",
    reporter: priya,
    affectedSystemsCount: 1,
    timelineCount: 1,
    openFollowUpCount: 0,
    engagementCount: 0,
    breach: null,
    createdAt: "2026-12-03T14:10:00Z",
    updatedAt: "2026-12-03T14:15:00Z",
    affectedSystems: [{ id: "10", kind: "system", name: "CI runner fleet" }],
    linkedControls: [],
    linkedRisks: [],
    linkedDocuments: [],
    rootCause: null,
    correctiveActions: null,
    lessonsLearned: null,
    followUpItems: [],
    engagements: [],
    breachAssessment: null,
    timeline: [
      {
        id: "t-1",
        incidentId: "201",
        occurredAt: "2026-12-03T14:00:00Z",
        entryKind: "detection",
        csfFunction: "detect",
        summary: "Token alert raised",
        body: "Secret scanner flagged deploy key in workflow output.",
        redacted: false,
        correctionOfEntryId: null,
        authorMemberId: "priya-shah",
        author: priya,
        recordedAt: "2026-12-03T14:10:00Z",
      },
    ],
    timelineNextBefore: null,
    createdBy: priya,
    updatedBy: priya,
    ...overrides,
  };
}

function makeBreachAssessment(overrides: Partial<BreachAssessment> = {}): BreachAssessment {
  return {
    processingRole: "controller",
    awareAt: "2026-12-01T10:00:00Z",
    notificationDeadlineAt: "2026-12-04T10:00:00Z",
    clockState: "past_deadline",
    isLate: true,
    breachTypes: ["confidentiality"],
    riskToIndividuals: "likely",
    dataSubjectCategories: ["Customers"],
    approximateDataSubjects: 120,
    personalDataCategories: ["Email addresses"],
    approximateRecords: 240,
    likelyConsequences: "Targeted phishing risk.",
    measuresTaken: "Revoked bucket policy.",
    dpoContact: "dpo@northwind.example",
    processorControllerInformedAt: null,
    authorityNotificationDecision: "pending",
    authorityDecisionReasoning: null,
    authorityDecidedBy: null,
    authorityDecidedAt: null,
    authorityNotifiedAt: null,
    authorityNotificationRef: null,
    phasedUpdateRefs: [],
    delayReason: null,
    dataSubjectsNotificationDecision: "pending",
    dataSubjectsDecisionReasoning: null,
    dataSubjectsDecidedBy: null,
    dataSubjectsDecidedAt: null,
    dataSubjectsNotifiedAt: null,
    dataSubjectsExemptionBasis: null,
    art33Checklist: [],
    art34Checklist: [],
    restrictedFieldsRedacted: false,
    ...overrides,
  };
}

function makeBreachDetail(
  assessmentOverrides: Partial<BreachAssessment> = {},
  detailOverrides: Partial<IncidentDetail> = {},
): IncidentDetail {
  const assessment = makeBreachAssessment(assessmentOverrides);
  return makeSecurityDetail({
    id: "202",
    reference: "INC-0011",
    kind: "personal_data_breach",
    title: "Customer export bucket exposed",
    description: "Temporary read policy exposed customer export files.",
    severity: "critical",
    state: "investigating",
    csfFunction: "respond",
    breach: {
      processingRole: assessment.processingRole,
      awareAt: assessment.awareAt,
      notificationDeadlineAt: assessment.notificationDeadlineAt,
      clockState: assessment.clockState,
      isLate: assessment.isLate,
      authorityNotificationDecision: assessment.authorityNotificationDecision,
      dataSubjectsNotificationDecision: assessment.dataSubjectsNotificationDecision,
      authorityNotifiedAt: assessment.authorityNotifiedAt,
      dataSubjectsNotifiedAt: assessment.dataSubjectsNotifiedAt,
      processorControllerInformedAt: assessment.processorControllerInformedAt,
      restrictedFieldsRedacted: assessment.restrictedFieldsRedacted,
    },
    breachAssessment: assessment,
    ...detailOverrides,
  });
}

function computeSummary(records: readonly IncidentDetail[]): IncidentRegisterSummary {
  const real = records.filter((item) => !item.isExercise);
  const exercises = records.filter((item) => item.isExercise);
  return {
    totalIncidents: real.length,
    openIncidents: real.filter((item) => item.state !== "closed").length,
    criticalOrHighOpen: real.filter((item) => item.state !== "closed" && (item.severity === "critical" || item.severity === "high")).length,
    openBreaches: real.filter((item) => item.state !== "closed" && item.kind !== "security").length,
    breachDecisionPending: real.filter((item) => item.breach?.authorityNotificationDecision === "pending").length,
    breachesPastDeadline: real.filter((item) => item.breach?.clockState === "past_deadline").length,
    breachesDueSoon: real.filter((item) => item.breach?.clockState === "due_soon").length,
    exerciseCount: exercises.length,
  };
}

function makePage(records: readonly IncidentDetail[], exercisesMode: string): IncidentPage {
  const filtered = records.filter((item) => {
    if (exercisesMode === "only") return item.isExercise;
    if (exercisesMode === "include") return true;
    return !item.isExercise;
  });
  return {
    access: operator,
    asOf: "2026-12-06T12:00:00Z",
    total: filtered.length,
    nextBefore: null,
    summary: computeSummary(records),
    settings,
    incidents: filtered.map(makeSummary),
  };
}

function toast(page: Page, text: string): Locator {
  return page.getByRole("region", { name: "Notifications" }).getByText(text);
}

async function routeBaseSession(page: Page) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({
      json: memberPage(operator, [
        ["priya-shah", "Priya Shah"],
        ["omar-haddad", "Omar Haddad"],
      ]),
    }),
  );
}

test("creates a security incident without breach fields and closes it without requiring breach data", async ({ page }) => {
  await routeBaseSession(page);
  const records: IncidentDetail[] = [];
  const createBodies: Record<string, unknown>[] = [];
  const closeBodies: Record<string, unknown>[] = [];
  let failFirstCreate = true;

  await page.route(/\/api\/incidents(?:\?.*)?$/, (route) => {
    const req = route.request();
    if (req.method() === "GET") {
      const mode = new URL(req.url()).searchParams.get("exercises") ?? "exclude";
      return route.fulfill({ json: makePage(records, mode) });
    }
    if (req.method() === "POST") {
      if (failFirstCreate) {
        failFirstCreate = false;
        return route.fulfill({ status: 500, json: { error: "internal_error" } });
      }
      const body = req.postDataJSON() as Record<string, unknown>;
      createBodies.push(body);
      const created = makeSecurityDetail({
        id: "301",
        reference: "INC-0030",
        title: String(body.title),
        description: String(body.description),
        kind: body.kind as IncidentDetail["kind"],
        isExercise: Boolean(body.isExercise),
        severity: body.severity as IncidentDetail["severity"],
        detectedAt: String(body.detectedAt),
        ownerMemberId: String(body.ownerMemberId),
        owner: priya,
      });
      records.unshift(created);
      return route.fulfill({
        status: 201,
        json: { access: operator, asOf: "2026-12-06T12:00:00Z", settings, incident: created },
      });
    }
    return route.fallback();
  });

  await page.route(/\/api\/incidents\/301$/, (route) => {
    const item = records.find((r) => r.id === "301");
    if (!item) return route.fulfill({ status: 404, json: { error: "not_found" } });
    return route.fulfill({ json: { access: operator, asOf: "2026-12-06T12:00:00Z", settings, incident: item } });
  });

  await page.route(/\/api\/incidents\/301\/close$/, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    closeBodies.push(body);
    const existing = records.find((r) => r.id === "301")!;
    const closed: IncidentDetail = {
      ...existing,
      state: "closed",
      closedAt: "2026-12-06T12:30:00Z",
      rootCause: String(body.rootCause),
      correctiveActions: String(body.correctiveActions),
      lessonsLearned: body.lessonsLearned ? String(body.lessonsLearned) : null,
    };
    records[0] = closed;
    return route.fulfill({ json: { access: operator, asOf: "2026-12-06T12:30:00Z", settings, incident: closed } });
  });

  await page.goto("/incidents");
  const openDrawer = async () => {
    await page.getByRole("button", { name: "Record incident", exact: true }).first().click();
    const d = page.getByRole("dialog", { name: "Record incident", exact: true });
    await expect(d).toBeVisible();
    await expect(d.getByRole("textbox", { name: /^Title/ })).toBeFocused();
    return d;
  };
  const discard = page.getByRole("alertdialog", { name: "Discard changes?" });

  // Guard IncidentFormDrawer isDirty: untouched closes on Escape; typed Title prompts before discarding.
  let drawer = await openDrawer();
  await page.keyboard.press("Escape");
  await expect(drawer).toBeHidden();
  await expect(discard).toHaveCount(0);

  drawer = await openDrawer();
  await drawer.getByRole("textbox", { name: /^Title/ }).fill("Unsaved incident draft");
  await page.keyboard.press("Escape");
  await expect(discard).toBeVisible();
  await discard.getByRole("button", { name: "Keep editing" }).click();
  await expect(discard).toBeHidden();
  await expect(drawer.getByRole("textbox", { name: /^Title/ })).toHaveValue("Unsaved incident draft");
  await page.keyboard.press("Escape");
  await expect(discard).toBeVisible();
  await discard.getByRole("button", { name: "Discard changes" }).click();
  await expect(drawer).toBeHidden();
  expect(failFirstCreate).toBe(true);
  expect(createBodies).toHaveLength(0);

  drawer = await openDrawer();
  const titleInput = drawer.getByRole("textbox", { name: /^Title/ });
  await expect(titleInput).toHaveValue("");

  // Security incident is selected by default; breach-only fields stay hidden.
  await expect(drawer.getByLabel("Awareness date (UTC)")).toHaveCount(0);

  // Submitting empty form focuses the first invalid field (Title).
  await drawer.getByRole("button", { name: "Record incident", exact: true }).click();
  await expect(titleInput).toHaveAttribute("aria-invalid", "true");
  await expect(titleInput).toBeFocused();

  await titleInput.fill("Compromised CI deploy token");
  await drawer.getByRole("textbox", { name: /^Description/ }).fill("Rotated leaked runner token; no customer data accessible.");
  // First submit hits a 500 server failure: error Banner appears and typed Title stays intact for retry.
  await drawer.getByRole("button", { name: "Record incident", exact: true }).click();
  await expect(drawer.getByRole("alert").filter({ hasText: /could not be saved/i })).toBeVisible();
  await expect(titleInput).toHaveValue("Compromised CI deploy token");

  await drawer.getByRole("button", { name: "Record incident", exact: true }).click();

  await expect(toast(page, "INC-0030 recorded.")).toBeVisible();
  expect(createBodies).toHaveLength(1);
  expect(createBodies[0]).toMatchObject({
    kind: "security",
    isExercise: false,
    title: "Compromised CI deploy token",
    ownerMemberId: "priya-shah",
  });
  expect(createBodies[0]).not.toHaveProperty("awareAt");

  // Navigate to the full record page and close without any breach fields.
  await page.goto("/incidents/301");
  await expect(page.getByRole("heading", { name: "Compromised CI deploy token", level: 1 })).toBeVisible();
  await expect(page.getByRole("tab", { name: "Breach assessment" })).toHaveCount(0);

  await page.getByRole("button", { name: /^More actions for/ }).first().click();
  await page.getByRole("menuitem", { name: "Close incident", exact: true }).click();

  const closeDrawer = page.getByRole("dialog", { name: "Close incident", exact: true });
  await expect(closeDrawer).toBeVisible();
  await expect(closeDrawer.getByText(/Authority notification/i)).toHaveCount(0);

  await closeDrawer.getByRole("textbox", { name: /^Root cause/ }).fill("Workflow printed secret env variable.");
  await closeDrawer.getByRole("textbox", { name: /^Corrective actions/ }).fill("Masked secrets in CI logs and rotated token.");
  await closeDrawer.getByRole("button", { name: "Close incident", exact: true }).click();

  await expect(toast(page, "INC-0030 closed.")).toBeVisible();
  expect(closeBodies).toHaveLength(1);
  expect(closeBodies[0]).toMatchObject({
    rootCause: "Workflow printed secret env variable.",
    correctiveActions: "Masked secrets in CI logs and rotated token.",
  });
});

test("flags a personal data breach with 10:00 UTC awareness and shows 72-hour deadline three days later at 10:00 UTC", async ({ page }) => {
  await routeBaseSession(page);
  let current = makeSecurityDetail();
  const breachBodies: Record<string, unknown>[] = [];

  await page.route(/\/api\/incidents\/201$/, (route) =>
    route.fulfill({ json: { access: operator, asOf: "2026-12-06T12:00:00Z", settings, incident: current } }),
  );

  await page.route(/\/api\/incidents\/201\/breach$/, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    breachBodies.push(body);
    const assessment = makeBreachAssessment({
      awareAt: String(body.awareAt),
      notificationDeadlineAt: "2026-12-04T10:00:00Z",
      clockState: "past_deadline",
      isLate: true,
    });
    current = {
      ...current,
      kind: "both",
      breach: {
        processingRole: assessment.processingRole,
        awareAt: assessment.awareAt,
        notificationDeadlineAt: assessment.notificationDeadlineAt,
        clockState: assessment.clockState,
        isLate: assessment.isLate,
        authorityNotificationDecision: assessment.authorityNotificationDecision,
        dataSubjectsNotificationDecision: assessment.dataSubjectsNotificationDecision,
        authorityNotifiedAt: assessment.authorityNotifiedAt,
        dataSubjectsNotifiedAt: assessment.dataSubjectsNotifiedAt,
        processorControllerInformedAt: assessment.processorControllerInformedAt,
        restrictedFieldsRedacted: false,
      },
      breachAssessment: assessment,
    };
    return route.fulfill({ json: { access: operator, asOf: "2026-12-06T12:00:00Z", settings, incident: current } });
  });

  await page.goto("/incidents/201");
  await page.getByRole("button", { name: "More actions for Compromised build token" }).click();
  await page.getByRole("menuitem", { name: "Flag as personal data breach" }).click();

  const drawer = page.getByRole("dialog", { name: "Flag personal data breach", exact: true });
  await expect(drawer).toBeVisible();

  await drawer.getByLabel("Awareness date (UTC)").fill("2026-12-01");
  await drawer.getByLabel("Awareness time (UTC)").fill("10:00");

  // Live preview shows exact 72-hour statutory deadline 3 days later at 10:00 UTC.
  await expect(drawer.getByText("4 Dec 2026, 10:00 UTC")).toBeVisible();

  // The breach is saved from the last step; nothing is sent while moving through the steps.
  await drawer.getByRole("button", { name: "Continue", exact: true }).click();
  await drawer.getByRole("button", { name: "Continue", exact: true }).click();
  expect(breachBodies).toHaveLength(0);
  await drawer.getByRole("button", { name: "Flag breach", exact: true }).click();
  await expect(toast(page, "Personal data breach flagged.")).toBeVisible();
  await expect(drawer).toHaveCount(0);

  expect(breachBodies).toHaveLength(1);
  expect(breachBodies[0]).toMatchObject({
    flagAsBreach: true,
    awareAt: "2026-12-01T10:00:00Z",
  });

  // Record page now displays server-computed deadline and past-deadline state.
  await expect(page.getByText("4 Dec 2026, 10:00 UTC")).toBeVisible();
  await expect(page.getByText(/Past deadline/)).toBeVisible();
});

test("requires a reason for delay on late authority notification and keeps the breach marked late", async ({ page }) => {
  await routeBaseSession(page);
  let current = makeBreachDetail({
    awareAt: "2026-12-01T10:00:00Z",
    notificationDeadlineAt: "2026-12-04T10:00:00Z",
    clockState: "past_deadline",
    isLate: true,
    authorityNotificationDecision: "pending",
    dataSubjectsNotificationDecision: "pending",
  });
  const savedPayloads: Record<string, unknown>[] = [];
  const closeBodies: Record<string, unknown>[] = [];

  await page.route(/\/api\/incidents\/202$/, (route) =>
    route.fulfill({ json: { access: operator, asOf: "2026-12-06T12:00:00Z", settings, incident: current } }),
  );
  await page.route(/\/api\/incidents\/202\/breach$/, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    savedPayloads.push(body);
    const updatedAssessment = makeBreachAssessment({
      authorityNotificationDecision: "notify",
      authorityDecisionReasoning: String(body.authorityDecisionReasoning),
      authorityNotifiedAt: String(body.authorityNotifiedAt),
      authorityNotificationRef: body.authorityNotificationRef ? String(body.authorityNotificationRef) : null,
      delayReason: String(body.delayReason),
      clockState: "notified_late",
      isLate: true,
      dataSubjectsNotificationDecision: "not_required",
      dataSubjectsDecisionReasoning: String(body.dataSubjectsDecisionReasoning),
    });
    current = {
      ...current,
      breach: {
        ...current.breach!,
        clockState: "notified_late",
        isLate: true,
        authorityNotificationDecision: "notify",
        authorityNotifiedAt: updatedAssessment.authorityNotifiedAt,
        dataSubjectsNotificationDecision: "not_required",
      },
      breachAssessment: updatedAssessment,
    };
    return route.fulfill({ json: { access: operator, asOf: "2026-12-06T12:00:00Z", settings, incident: current } });
  });
  await page.route(/\/api\/incidents\/202\/close$/, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    closeBodies.push(body);
    current = {
      ...current,
      state: "closed",
      closedAt: "2026-12-06T12:30:00Z",
      rootCause: String(body.rootCause),
      correctiveActions: String(body.correctiveActions),
    };
    return route.fulfill({ json: { access: operator, asOf: "2026-12-06T12:30:00Z", settings, incident: current } });
  });

  await page.goto("/incidents/202?tab=breach");
  await page.getByRole("button", { name: "Update assessment", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Breach assessment", exact: true });
  await expect(drawer).toBeVisible();

  await drawer.getByRole("button", { name: "Continue", exact: true }).click();
  await drawer.getByRole("radiogroup", { name: /^Authority notification decision/ })
    .getByRole("radio", { name: "Notify", exact: true }).check();
  await drawer.getByRole("textbox", { name: /^Authority decision reasoning/ })
    .fill("Risk to individuals cannot be ruled out.");
  // Enter notification time past 4 Dec 2026 10:00 UTC.
  await drawer.getByLabel("Authority notified date (UTC)").fill("2026-12-05");
  await drawer.getByLabel("Authority notified time (UTC)").fill("12:00");

  // Delay reason field appears automatically when notified after 72h deadline.
  const delayInput = drawer.getByRole("textbox", { name: /^Reason for delay/ });
  await expect(delayInput).toBeVisible();

  // Continue checks this step: the missing delay reason holds it here.
  await drawer.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(delayInput).toHaveAttribute("aria-invalid", "true");
  await expect(delayInput).toBeFocused();
  await delayInput.fill("Forensic log correlation required external cloud provider support.");
  await drawer.getByRole("button", { name: "Continue", exact: true }).click();

  await drawer.getByRole("radiogroup", { name: /^Data subjects notification decision/ })
    .getByRole("radio", { name: "Not required", exact: true }).check();
  await drawer.getByRole("textbox", { name: /^Data subjects decision reasoning/ })
    .fill("Low likelihood of high risk.");

  await drawer.getByRole("button", { name: "Save assessment", exact: true }).click();

  await expect(toast(page, "Breach assessment saved.")).toBeVisible();
  expect(savedPayloads).toHaveLength(1);
  expect(savedPayloads[0]).toMatchObject({
    authorityNotifiedAt: "2026-12-05T12:00:00Z",
    delayReason: "Forensic log correlation required external cloud provider support.",
  });
  await expect(page.getByText(/Notified late/).first()).toBeVisible();

  // Closing a past-deadline breach without authority notification recorded is not blocked for a missing delay reason.
  current = makeBreachDetail({
    clockState: "past_deadline",
    isLate: true,
    authorityNotifiedAt: null,
    delayReason: null,
    authorityNotificationDecision: "notify",
    authorityDecisionReasoning: "Personal data exposed.",
    dataSubjectsNotificationDecision: "not_required",
    dataSubjectsDecisionReasoning: "Low risk after key rotation.",
  });
  await page.goto("/incidents/202");
  await page.getByRole("button", { name: /^More actions for/ }).first().click();
  await page.getByRole("menuitem", { name: "Close incident", exact: true }).click();

  const closeDrawer = page.getByRole("dialog", { name: "Close incident", exact: true });
  await expect(closeDrawer).toBeVisible();
  await closeDrawer.getByRole("textbox", { name: /^Root cause/ }).fill("Overly permissive export bucket policy.");
  await closeDrawer.getByRole("textbox", { name: /^Corrective actions/ }).fill("Restricted bucket ACL and rotated export keys.");
  await closeDrawer.getByRole("button", { name: "Close incident", exact: true }).click();

  await expect(toast(page, "INC-0011 closed.")).toBeVisible();
  await expect(closeDrawer).toHaveCount(0);
  expect(closeBodies).toHaveLength(1);
  expect(closeBodies[0]).toMatchObject({
    rootCause: "Overly permissive export bucket policy.",
    correctiveActions: "Restricted bucket ACL and rotated export keys.",
  });
});

async function openBreachAssessment(page: Page, current: IncidentDetail, respond: (route: Route) => Promise<void> | void) {
  await routeBaseSession(page);
  await page.route(/\/api\/incidents\/202$/, (route) =>
    route.fulfill({ json: { access: operator, asOf: "2026-12-06T12:00:00Z", settings, incident: current } }),
  );
  await page.route(/\/api\/incidents\/202\/breach$/, respond);
  await page.goto("/incidents/202?tab=breach");
  await page.getByRole("button", { name: "Update assessment", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Breach assessment", exact: true });
  await expect(drawer).toBeVisible();
  return drawer;
}

test("the breach assessment shows one step at a time, keeps input across steps, and checks a step before opening the next", async ({ page }) => {
  const current = makeBreachDetail({
    dataSubjectCategories: [],
    authorityNotificationDecision: "pending",
    dataSubjectsNotificationDecision: "pending",
  });
  const savedPayloads: Record<string, unknown>[] = [];
  const drawer = await openBreachAssessment(page, current, (route) => {
    savedPayloads.push(route.request().postDataJSON() as Record<string, unknown>);
    return route.fulfill({ json: { access: operator, asOf: "2026-12-06T12:00:00Z", settings, incident: current } });
  });

  const categories = drawer.getByRole("textbox", { name: /^Categories of data subjects/ });
  const authorityDecision = drawer.getByRole("radiogroup", { name: /^Authority notification decision/ });
  const subjectsDecision = drawer.getByRole("radiogroup", { name: /^Data subjects notification decision/ });
  const authorityReasoning = drawer.getByRole("textbox", { name: /^Authority decision reasoning/ });
  const next = drawer.getByRole("button", { name: "Continue", exact: true });

  // The first step holds the breach and its impact only; the decisions wait for their own steps.
  await expect(categories).toBeVisible();
  await expect(authorityDecision).toHaveCount(0);
  await expect(subjectsDecision).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Save assessment", exact: true })).toHaveCount(0);
  await categories.fill("Customers, Employees");

  await next.click();
  await expect(authorityDecision).toBeVisible();
  await expect(categories).toHaveCount(0);
  await expect(subjectsDecision).toHaveCount(0);
  await authorityDecision.getByRole("radio", { name: "Notify", exact: true }).check();

  // Back keeps what was entered on every step.
  await drawer.getByRole("button", { name: "Back", exact: true }).click();
  await expect(categories).toHaveValue("Customers, Employees");
  await next.click();
  await expect(authorityDecision.getByRole("radio", { name: "Notify", exact: true })).toBeChecked();

  // Continue checks the step shown: the reasoning is missing, so the step stays with focus on it and nothing is sent.
  await next.click();
  await expect(authorityReasoning).toHaveAttribute("aria-invalid", "true");
  await expect(authorityReasoning).toBeFocused();
  await expect(subjectsDecision).toHaveCount(0);
  expect(savedPayloads).toHaveLength(0);

  await authorityReasoning.fill("Customer contact details were readable by anyone with the link.");
  await next.click();
  await expect(subjectsDecision).toBeVisible();
  await subjectsDecision.getByRole("radio", { name: "Not required", exact: true }).check();
  await drawer.getByRole("textbox", { name: /^Data subjects decision reasoning/ }).fill("Low likelihood of high risk.");
  await drawer.getByRole("button", { name: "Save assessment", exact: true }).click();

  await expect(toast(page, "Breach assessment saved.")).toBeVisible();
  expect(savedPayloads).toHaveLength(1);
  expect(savedPayloads[0]).toMatchObject({
    dataSubjectCategories: ["Customers", "Employees"],
    authorityNotificationDecision: "notify",
    authorityDecisionReasoning: "Customer contact details were readable by anyone with the link.",
    dataSubjectsNotificationDecision: "not_required",
    dataSubjectsDecisionReasoning: "Low likelihood of high risk.",
  });
});

test("the breach assessment steps list goes back only, so no step is reached without Continue checking the one before", async ({ page }) => {
  const current = makeBreachDetail({ authorityNotificationDecision: "pending", dataSubjectsNotificationDecision: "pending" });
  const drawer = await openBreachAssessment(page, current, (route) =>
    route.fulfill({ json: { access: operator, asOf: "2026-12-06T12:00:00Z", settings, incident: current } }),
  );
  const steps = drawer.getByRole("list", { name: "Breach assessment" });
  const stepButton = (name: RegExp) => steps.getByRole("button", { name });
  const stepAt = (index: number) => steps.getByRole("listitem").nth(index);
  const categories = drawer.getByRole("textbox", { name: /^Categories of data subjects/ });
  const authorityDecision = drawer.getByRole("radiogroup", { name: /^Authority notification decision/ });
  const subjectsDecision = drawer.getByRole("radiogroup", { name: /^Data subjects notification decision/ });
  const next = drawer.getByRole("button", { name: "Continue", exact: true });

  // From the first step the later steps are not reachable: pressing them changes nothing. The press is dispatched
  // because the steps stay in the list, so a person can still try one, and Playwright does not click what is disabled.
  await expect(stepButton(/Authority/)).toHaveAttribute("aria-disabled", "true");
  await expect(stepButton(/Data subjects/)).toHaveAttribute("aria-disabled", "true");
  await stepButton(/Data subjects/).dispatchEvent("click");
  await stepButton(/Authority/).dispatchEvent("click");
  await expect(categories).toBeVisible();
  await expect(authorityDecision).toHaveCount(0);
  await expect(subjectsDecision).toHaveCount(0);
  await expect(stepAt(0)).toHaveAttribute("aria-current", "step");

  // Continue opens them one at a time, and the step just left can be reopened.
  await next.click();
  await expect(authorityDecision).toBeVisible();
  await expect(stepAt(1)).toHaveAttribute("aria-current", "step");
  await expect(stepButton(/Data subjects/)).toHaveAttribute("aria-disabled", "true");
  await next.click();
  await expect(subjectsDecision).toBeVisible();
  await stepButton(/Authority/).click();
  await expect(authorityDecision).toBeVisible();
  await expect(subjectsDecision).toHaveCount(0);

  // Reopening an earlier step puts the later ones out of reach again.
  await stepButton(/Breach and impact/).click();
  await expect(categories).toBeVisible();
  await expect(stepButton(/Data subjects/)).toHaveAttribute("aria-disabled", "true");
  await stepButton(/Data subjects/).dispatchEvent("click");
  await expect(subjectsDecision).toHaveCount(0);
  await expect(categories).toBeVisible();
});

test("moving to another breach assessment step puts focus on its heading", { tag: "@webkit" }, async ({ page }) => {
  const current = makeBreachDetail({ authorityNotificationDecision: "pending", dataSubjectsNotificationDecision: "pending" });
  const drawer = await openBreachAssessment(page, current, (route) =>
    route.fulfill({ json: { access: operator, asOf: "2026-12-06T12:00:00Z", settings, incident: current } }),
  );
  const heading = (name: string) => drawer.getByRole("heading", { name, exact: true });
  const next = drawer.getByRole("button", { name: "Continue", exact: true });

  // Opening the drawer leaves focus where the drawer put it; only a move to another step takes the heading.
  await expect(heading("Breach and impact")).not.toBeFocused();

  await next.click();
  await expect(heading("Authority")).toBeFocused();
  await next.click();
  await expect(heading("Data subjects")).toBeFocused();
  await drawer.getByRole("button", { name: "Back", exact: true }).click();
  await expect(heading("Authority")).toBeFocused();
  await drawer.getByRole("list", { name: "Breach assessment" }).getByRole("button", { name: /Breach and impact/ }).click();
  await expect(heading("Breach and impact")).toBeFocused();
});

test("a refused breach assessment save that names no field keeps its banner on every step until the next save or an edit", async ({ page }) => {
  const current = makeBreachDetail({ authorityNotificationDecision: "pending", dataSubjectsNotificationDecision: "pending" });
  let saves = 0;
  const drawer = await openBreachAssessment(page, current, (route) => {
    saves += 1;
    return saves === 1
      ? route.fulfill({ status: 409, json: { error: "incident_closed" } })
      : route.fulfill({ json: { access: operator, asOf: "2026-12-06T12:00:00Z", settings, incident: current } });
  });
  const refusal = drawer.getByRole("alert").filter({ hasText: /\S/ });
  const categories = drawer.getByRole("textbox", { name: /^Categories of data subjects/ });
  const next = drawer.getByRole("button", { name: "Continue", exact: true });
  const back = drawer.getByRole("button", { name: "Back", exact: true });

  await categories.fill("Customers");
  await next.click();
  await next.click();
  await drawer.getByRole("button", { name: "Save assessment", exact: true }).click();
  await expect(refusal).toBeVisible();
  expect(saves).toBe(1);

  // Going back, and forward again, leaves the refusal in place.
  await back.click();
  await expect(drawer.getByRole("radiogroup", { name: /^Authority notification decision/ })).toBeVisible();
  await expect(refusal).toBeVisible();
  await drawer.getByRole("list", { name: "Breach assessment" }).getByRole("button", { name: /Breach and impact/ }).click();
  await expect(categories).toHaveValue("Customers");
  await expect(refusal).toBeVisible();
  await next.click();
  await next.click();
  await expect(drawer.getByRole("radiogroup", { name: /^Data subjects notification decision/ })).toBeVisible();
  await expect(refusal).toBeVisible();

  // The next save replaces it.
  await drawer.getByRole("button", { name: "Save assessment", exact: true }).click();
  await expect(toast(page, "Breach assessment saved.")).toBeVisible();
  expect(saves).toBe(2);
});

test("a refused breach assessment save that names a field opens that field's step and keeps the problem there", async ({ page }) => {
  const current = makeBreachDetail({
    awareAt: "2026-12-01T10:00:00Z",
    notificationDeadlineAt: "2026-12-04T10:00:00Z",
    clockState: "past_deadline",
    isLate: true,
    authorityNotificationDecision: "pending",
    dataSubjectsNotificationDecision: "pending",
  });
  let saves = 0;
  const drawer = await openBreachAssessment(page, current, (route) => {
    saves += 1;
    return saves === 1
      ? route.fulfill({ status: 400, json: { error: "delay_reason_required" } })
      : route.fulfill({ json: { access: operator, asOf: "2026-12-06T12:00:00Z", settings, incident: current } });
  });
  const authorityDecision = drawer.getByRole("radiogroup", { name: /^Authority notification decision/ });
  const subjectsDecision = drawer.getByRole("radiogroup", { name: /^Data subjects notification decision/ });
  const delayReason = drawer.getByRole("textbox", { name: /^Reason for delay/ });
  const next = drawer.getByRole("button", { name: "Continue", exact: true });
  const steps = drawer.getByRole("list", { name: "Breach assessment" });

  await next.click();
  await authorityDecision.getByRole("radio", { name: "Notify", exact: true }).check();
  await drawer.getByRole("textbox", { name: /^Authority decision reasoning/ }).fill("Risk to individuals cannot be ruled out.");
  await drawer.getByLabel("Authority notified date (UTC)").fill("2026-12-05");
  await drawer.getByLabel("Authority notified time (UTC)").fill("12:00");
  await delayReason.fill("Forensic log correlation needed the cloud provider.");
  await next.click();
  await subjectsDecision.getByRole("radio", { name: "Not required", exact: true }).check();
  await drawer.getByRole("textbox", { name: /^Data subjects decision reasoning/ }).fill("Low likelihood of high risk.");

  // The server refuses the save for the delay reason: the drawer opens the step that holds it, with focus on it.
  await drawer.getByRole("button", { name: "Save assessment", exact: true }).click();
  await expect(authorityDecision).toBeVisible();
  await expect(subjectsDecision).toHaveCount(0);
  await expect(delayReason).toHaveAttribute("aria-invalid", "true");
  await expect(delayReason).toBeFocused();
  await expect(drawer.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(0);
  expect(saves).toBe(1);

  // Leaving the step and coming back shows it again; changing the field settles it.
  await steps.getByRole("button", { name: /Breach and impact/ }).click();
  await expect(delayReason).toHaveCount(0);
  await next.click();
  await expect(delayReason).toHaveAttribute("aria-invalid", "true");
  await delayReason.fill("Forensic log correlation needed the cloud provider and its legal team.");
  await expect(delayReason).not.toHaveAttribute("aria-invalid", "true");

  await next.click();
  await expect(subjectsDecision).toBeVisible();
  await drawer.getByRole("button", { name: "Save assessment", exact: true }).click();
  await expect(toast(page, "Breach assessment saved.")).toBeVisible();
  expect(saves).toBe(2);
});

test("appends an immutable timeline entry and exposes no edit or delete affordances", async ({ page }) => {
  await routeBaseSession(page);
  let current = makeSecurityDetail();
  const appended: Record<string, unknown>[] = [];

  await page.route(/\/api\/incidents\/201$/, (route) =>
    route.fulfill({ json: { access: operator, asOf: "2026-12-06T12:00:00Z", settings, incident: current } }),
  );
  await page.route(/\/api\/incidents\/201\/timeline$/, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    appended.push(body);
    const entry: IncidentTimelineEntry = {
      id: "t-2",
      incidentId: "201",
      occurredAt: "2026-12-03T15:00:00Z",
      entryKind: body.entryKind as IncidentTimelineEntry["entryKind"],
      csfFunction: (body.csfFunction as IncidentTimelineEntry["csfFunction"]) ?? null,
      summary: String(body.summary),
      body: String(body.body),
      redacted: false,
      correctionOfEntryId: body.correctionOfEntryId ? String(body.correctionOfEntryId) : null,
      authorMemberId: "priya-shah",
      author: priya,
      recordedAt: "2026-12-03T15:05:00Z",
    };
    current = {
      ...current,
      timelineCount: current.timelineCount + 1,
      timeline: [entry, ...current.timeline],
    };
    return route.fulfill({ status: 201, json: { access: operator, entry } });
  });

  await page.goto("/incidents/201");
  await page.getByRole("button", { name: "Add timeline entry", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Add timeline entry", exact: true });
  await expect(drawer).toBeVisible();

  await drawer.getByRole("textbox", { name: /^Summary/ }).fill("Revoked compromised deploy token");
  await drawer.getByRole("textbox", { name: /^Details/ }).fill("Deleted token in CI settings and verified no further API calls.");
  await drawer.getByRole("button", { name: "Add timeline entry", exact: true }).click();

  await expect(toast(page, "Timeline entry added.")).toBeVisible();
  expect(appended).toHaveLength(1);
  expect(appended[0]).toMatchObject({
    summary: "Revoked compromised deploy token",
    body: "Deleted token in CI settings and verified no further API calls.",
  });

  const timelineList = page.getByRole("list", { name: "Incident timeline" });
  await expect(timelineList.getByText("Revoked compromised deploy token")).toBeVisible();
  await expect(timelineList.getByRole("button", { name: /Edit|Delete|Remove/i })).toHaveCount(0);
});

test("closing an incident with two follow-up actions submits and renders two owned items", async ({ page }) => {
  await routeBaseSession(page);
  let current = makeSecurityDetail();
  const closeBodies: Record<string, unknown>[] = [];
  const completeBodies: Record<string, unknown>[] = [];

  await page.route(/\/api\/incidents\/201$/, (route) =>
    route.fulfill({ json: { access: operator, asOf: "2026-12-06T12:00:00Z", settings, incident: current } }),
  );
  await page.route(/\/api\/incidents\/201\/close$/, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    closeBodies.push(body);
    const items = (body.followUpItems as Array<{ title: string; ownerMemberId: string; dueOn?: string | null }> ?? []);
    const createdFollowUps: IncidentFollowUp[] = items.map((item, idx) => ({
      id: `fu-${idx + 1}`,
      incidentId: "201",
      incidentReference: "INC-0010",
      incidentTitle: current.title,
      title: item.title,
      ownerMemberId: item.ownerMemberId,
      owner: item.ownerMemberId === "omar-haddad" ? omar : priya,
      ownerActive: true,
      dueOn: item.dueOn ?? null,
      overdue: false,
      status: "open",
      completedAt: null,
      completedBy: null,
      completionNote: null,
      createdAt: "2026-12-06T12:30:00Z",
      createdBy: priya,
    }));
    current = {
      ...current,
      state: "closed",
      closedAt: "2026-12-06T12:30:00Z",
      rootCause: String(body.rootCause),
      correctiveActions: String(body.correctiveActions),
      openFollowUpCount: createdFollowUps.length,
      followUpItems: createdFollowUps,
    };
    return route.fulfill({ json: { access: operator, asOf: "2026-12-06T12:30:00Z", settings, incident: current } });
  });
  await page.route("**/api/incidents/201/follow-ups/fu-1/complete", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    completeBodies.push(body);
    const completed: IncidentFollowUp = {
      ...current.followUpItems[0]!,
      status: "completed",
      completedAt: "2026-12-06T12:45:00Z",
      completedBy: priya,
      completionNote: body.note ? String(body.note) : null,
    };
    current = {
      ...current,
      followUpItems: [completed, ...current.followUpItems.slice(1)],
      openFollowUpCount: Math.max(0, current.openFollowUpCount - 1),
    };
    return route.fulfill({ json: { access: operator, followUp: completed } });
  });

  await page.goto("/incidents/201?tab=details");
  await page.getByRole("button", { name: /^More actions for/ }).first().click();
  await page.getByRole("menuitem", { name: "Close incident", exact: true }).click();

  const drawer = page.getByRole("dialog", { name: "Close incident", exact: true });
  await drawer.getByRole("textbox", { name: /^Root cause/ }).fill("Unmasked build output.");
  await drawer.getByRole("textbox", { name: /^Corrective actions/ }).fill("Added secret masking and short-lived OIDC tokens.");

  await drawer.getByRole("button", { name: "Add follow-up item", exact: true }).click();
  const firstItem = drawer.getByRole("group", { name: "Follow-up item 1" });
  await firstItem.getByRole("textbox", { name: /^Title/ }).fill("Migrate CI jobs to OIDC tokens");
  await expect(chosenPerson(firstItem, "Owner")).toHaveText("Priya Shah");
  await firstItem.getByLabel(/Due date/).fill("2026-12-20");

  await drawer.getByRole("button", { name: "Add follow-up item", exact: true }).click();
  const secondItem = drawer.getByRole("group", { name: "Follow-up item 2" });
  await secondItem.getByRole("textbox", { name: /^Title/ }).fill("Add secret-scanning gate to build pipeline");
  await chosenPerson(secondItem, "Owner").click();
  const secondOwner = secondItem.getByRole("combobox", { name: /^Owner/ });
  await secondOwner.fill("Omar");
  await page.getByRole("option", { name: /Omar Haddad/ }).click();

  await drawer.getByRole("button", { name: "Close incident", exact: true }).click();
  await expect(toast(page, "INC-0010 closed.")).toBeVisible();

  expect(closeBodies).toHaveLength(1);
  expect(closeBodies[0]?.followUpItems).toEqual([
    { title: "Migrate CI jobs to OIDC tokens", ownerMemberId: "priya-shah", dueOn: "2026-12-20" },
    { title: "Add secret-scanning gate to build pipeline", ownerMemberId: "omar-haddad", dueOn: null },
  ]);

  const followUpList = page.getByRole("list", { name: "Follow-up items" });
  await expect(followUpList.getByText("Migrate CI jobs to OIDC tokens", { exact: true })).toBeVisible();
  await expect(followUpList.getByText("Add secret-scanning gate to build pipeline", { exact: true })).toBeVisible();
  await expect(followUpList.getByText(/Omar Haddad/)).toBeVisible();

  // Complete a follow-up item with a completion note.
  await page.getByRole("button", { name: "More actions for Migrate CI jobs to OIDC tokens" }).click();
  await page.getByRole("menuitem", { name: "Mark completed", exact: true }).click();
  const completeDialog = page.getByRole("dialog", { name: "Complete follow-up item" });
  await completeDialog.getByRole("textbox", { name: /^Completion note/ }).fill("Added policy check in CI.");
  await completeDialog.getByRole("button", { name: "Mark completed", exact: true }).click();
  await expect(completeDialog).toHaveCount(0);
  expect(completeBodies).toHaveLength(1);
  expect(completeBodies[0]).toMatchObject({ note: "Added policy check in CI." });
  await expect(followUpList.getByText("Added policy check in CI.")).toBeVisible();
});

test("records an exercise separately so real incident totals stay excluded", async ({ page }) => {
  await routeBaseSession(page);
  const records: IncidentDetail[] = [makeSecurityDetail()];
  const createBodies: Record<string, unknown>[] = [];

  await page.route(/\/api\/incidents(?:\?.*)?$/, (route) => {
    const req = route.request();
    if (req.method() === "GET") {
      const mode = new URL(req.url()).searchParams.get("exercises") ?? "exclude";
      return route.fulfill({ json: makePage(records, mode) });
    }
    if (req.method() === "POST") {
      const body = req.postDataJSON() as Record<string, unknown>;
      createBodies.push(body);
      const created = makeSecurityDetail({
        id: "305",
        reference: "EX-0001",
        isExercise: Boolean(body.isExercise),
        title: String(body.title),
        description: String(body.description),
      });
      records.unshift(created);
      return route.fulfill({
        status: 201,
        json: { access: operator, asOf: "2026-12-06T12:00:00Z", settings, incident: created },
      });
    }
    return route.fallback();
  });
  await page.route(/\/api\/incidents\/305$/, (route) => {
    const item = records.find((r) => r.id === "305")!;
    return route.fulfill({ json: { access: operator, asOf: "2026-12-06T12:00:00Z", settings, incident: item } });
  });

  await page.goto("/incidents");
  await page.getByRole("button", { name: "Record incident", exact: true }).first().click();
  const drawer = page.getByRole("dialog", { name: "Record incident", exact: true });

  await drawer.getByRole("textbox", { name: /^Title/ }).fill("Q4 ransomware tabletop drill");
  await drawer.getByRole("checkbox", { name: /Mark as an incident or recovery exercise/ }).check();
  const exerciseDrawer = page.getByRole("dialog", { name: "Record exercise", exact: true });
  await expect(exerciseDrawer).toBeVisible();
  await exerciseDrawer.getByRole("textbox", { name: /^Description/ }).fill("Simulated backup restore exercise.");
  await exerciseDrawer.getByRole("button", { name: "Record exercise", exact: true }).click();

  await expect(toast(page, "EX-0001 recorded.")).toBeVisible();
  expect(createBodies).toHaveLength(1);
  expect(createBodies[0]?.isExercise).toBe(true);
  // Switches to Exercises view, while the real Incidents total stays at 1 (excluding EX-0001).
  await expect(page).toHaveURL(/mode=exercises/);
  await expect(page.getByRole("link", { name: "Q4 ransomware tabletop drill" })).toBeVisible();
  await page.getByRole("navigation", { name: "Incident lists" }).getByRole("link", { name: "Incidents", exact: true }).click();
  await expect(page.getByRole("status").filter({ hasText: /^1 incident$/ })).toBeVisible();

  // Exercise record header menu labels the edit action as "Edit exercise" and opens the Edit exercise drawer.
  await page.goto("/incidents/305");
  await page.getByRole("button", { name: "More actions for Q4 ransomware tabletop drill" }).click();
  await page.getByRole("menuitem", { name: "Edit exercise", exact: true }).click();
  await expect(page.getByRole("dialog", { name: "Edit exercise", exact: true })).toBeVisible();
});

/** A sorted register whose page 2 is open; a record made there is listed first on page 1 of its own tab. */
async function mockSortedRegister(page: Page) {
  const created: IncidentDetail[] = [];
  const reads: URLSearchParams[] = [];
  const pageOne = makeSecurityDetail({ id: "231", reference: "INC-0024", title: "Phished support account", severity: "critical" });
  const pageTwo = makeSecurityDetail({ id: "230", reference: "INC-0023", title: "Stale firewall exception", severity: "low" });

  await page.route(/\/api\/incidents(?:\?.*)?$/, (route) => {
    const req = route.request();
    if (req.method() === "GET") {
      const params = new URL(req.url()).searchParams;
      reads.push(params);
      const mode = params.get("exercises") ?? "exclude";
      const mine = created.filter((record) => record.isExercise === (mode === "only"));
      const onPageTwo = params.get("page") === "2";
      const rows = mode === "only" ? (onPageTwo ? [] : mine) : onPageTwo ? [pageTwo] : [...mine, pageOne];
      return route.fulfill({
        json: { ...makePage(rows, mode), total: mode === "only" ? mine.length : 31 + mine.length, hasMore: mode === "only" ? false : !onPageTwo },
      });
    }
    if (req.method() === "POST") {
      const body = req.postDataJSON() as Record<string, unknown>;
      const record = makeSecurityDetail({
        id: "301",
        reference: body.isExercise ? "EX-0001" : "INC-0030",
        title: String(body.title),
        description: String(body.description),
        isExercise: Boolean(body.isExercise),
        severity: body.severity as IncidentDetail["severity"],
      });
      created.unshift(record);
      return route.fulfill({ status: 201, json: { access: operator, asOf: "2026-12-06T12:00:00Z", settings, incident: record } });
    }
    return route.fallback();
  });
  await page.route(/\/api\/incidents\/301$/, (route) => {
    const record = created.find((item) => item.id === "301");
    return record
      ? route.fulfill({ json: { access: operator, asOf: "2026-12-06T12:00:00Z", settings, incident: record } })
      : route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  return { reads };
}

/** Records every row that gets the one-time saved-row highlight, so a test can see it came and which row it was. */
async function watchSavedRowHighlight(page: Page) {
  await page.emulateMedia({ reducedMotion: "no-preference" });
  await page.evaluate(() => {
    const marked: string[] = [];
    const note = (element: Element) => {
      if (element.getAttribute("data-oc-recently-saved") === "true") marked.push((element.textContent ?? "").trim());
    };
    new MutationObserver((records) => {
      for (const record of records) {
        if (record.type === "attributes") note(record.target as Element);
        for (const added of record.addedNodes) {
          if (!(added instanceof Element)) continue;
          note(added);
          added.querySelectorAll('[data-oc-recently-saved="true"]').forEach(note);
        }
      }
    }).observe(document.body, { subtree: true, childList: true, attributes: true, attributeFilter: ["data-oc-recently-saved"] });
    Object.assign(window, { __savedRowHighlights: marked });
  });
  return () => page.evaluate(() => (window as unknown as { __savedRowHighlights: string[] }).__savedRowHighlights.slice());
}

test("an incident recorded from page 2 of a sorted register lands on page 1 with its row highlighted", async ({ page }) => {
  await routeBaseSession(page);
  const { reads } = await mockSortedRegister(page);

  await page.goto("/incidents?sort=severity_desc&page=2");
  await expect(page.getByRole("link", { name: "Stale firewall exception" })).toBeVisible();
  const highlighted = await watchSavedRowHighlight(page);

  await page.getByRole("button", { name: "Record incident", exact: true }).first().click();
  const drawer = page.getByRole("dialog", { name: "Record incident", exact: true });
  await drawer.getByRole("textbox", { name: /^Title/ }).fill("Leaked staging credentials");
  await drawer.getByRole("textbox", { name: /^Description/ }).fill("Staging credentials were pasted into a public ticket.");
  await drawer.getByRole("button", { name: "Record incident", exact: true }).click();

  await expect(toast(page, "INC-0030 recorded.")).toBeVisible();
  await expect(page).toHaveURL((url) => url.searchParams.get("sort") === "severity_desc"
    && !url.searchParams.has("page")
    && !url.searchParams.has("mode")
    && url.searchParams.get("peek") === "incident:301");
  await expect(page.getByRole("link", { name: "Leaked staging credentials" })).toBeVisible();
  expect(reads.at(-1)?.get("sort")).toBe("severity_desc");
  expect(reads.at(-1)?.get("page")).toBeNull();
  await expect.poll(async () => (await highlighted()).some((text) => text.includes("Leaked staging credentials"))).toBe(true);
});

test("an exercise recorded from page 2 of a sorted register lands on page 1 of Exercises with its row highlighted", async ({ page }) => {
  await routeBaseSession(page);
  const { reads } = await mockSortedRegister(page);

  await page.goto("/incidents?sort=severity_desc&page=2");
  await expect(page.getByRole("link", { name: "Stale firewall exception" })).toBeVisible();
  const highlighted = await watchSavedRowHighlight(page);

  await page.getByRole("button", { name: "Record incident", exact: true }).first().click();
  const drawer = page.getByRole("dialog", { name: "Record incident", exact: true });
  await drawer.getByRole("textbox", { name: /^Title/ }).fill("Q1 restore tabletop");
  await drawer.getByRole("checkbox", { name: /Mark as an incident or recovery exercise/ }).check();
  const exerciseDrawer = page.getByRole("dialog", { name: "Record exercise", exact: true });
  await exerciseDrawer.getByRole("textbox", { name: /^Description/ }).fill("Walk through a backup restore.");
  await exerciseDrawer.getByRole("button", { name: "Record exercise", exact: true }).click();

  await expect(toast(page, "EX-0001 recorded.")).toBeVisible();
  await expect(page).toHaveURL((url) => url.searchParams.get("mode") === "exercises"
    && url.searchParams.get("sort") === "severity_desc"
    && !url.searchParams.has("page")
    && url.searchParams.get("peek") === "incident:301");
  await expect(page.getByRole("link", { name: "Q1 restore tabletop" })).toBeVisible();
  expect(reads.at(-1)?.get("exercises")).toBe("only");
  expect(reads.at(-1)?.get("page")).toBeNull();
  await expect.poll(async () => (await highlighted()).some((text) => text.includes("Q1 restore tabletop"))).toBe(true);
});

test("single-fact dialogs change severity, status, owner, and pin to engagement with redaction enabled by default", async ({ page }) => {
  await routeBaseSession(page);
  let current = makeSecurityDetail();
  const pinBodies: Record<string, unknown>[] = [];
  const severityBodies: Record<string, unknown>[] = [];
  const stateBodies: Record<string, unknown>[] = [];
  const ownerBodies: Record<string, unknown>[] = [];

  await page.route(/\/api\/incidents\/201$/, (route) =>
    route.fulfill({ json: { access: operator, asOf: "2026-12-06T12:00:00Z", settings, incident: current } }),
  );
  await page.route(/\/api\/incidents\/201\/severity$/, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    severityBodies.push(body);
    current = { ...current, severity: body.severity as IncidentDetail["severity"] };
    return route.fulfill({ json: { access: operator, asOf: "2026-12-06T12:00:00Z", settings, incident: current } });
  });
  await page.route(/\/api\/incidents\/201\/state$/, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    stateBodies.push(body);
    current = {
      ...current,
      state: body.state as IncidentDetail["state"],
      csfFunction: (body.csfFunction as IncidentDetail["csfFunction"]) ?? null,
    };
    return route.fulfill({ json: { access: operator, asOf: "2026-12-06T12:01:00Z", settings, incident: current } });
  });
  await page.route(/\/api\/incidents\/201\/owner$/, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    ownerBodies.push(body);
    current = {
      ...current,
      ownerMemberId: String(body.ownerMemberId),
      owner: body.ownerMemberId === "omar-haddad" ? omar : priya,
    };
    return route.fulfill({ json: { access: operator, asOf: "2026-12-06T12:02:00Z", settings, incident: current } });
  });
  await page.route(/\/api\/audit-engagements(?:\?.*)?$/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        nextAfter: null,
        engagements: [
          {
            id: "eng-1",
            workspaceId: "northwind",
            title: "SOC 2 Type II 2026",
            state: "in_review",
            periodState: "in_progress",
            periodFrom: "2026-01-01",
            periodUntil: "2026-12-31",
            createdByMemberId: "priya-shah",
            createdAt: "2026-01-05T09:00:00Z",
            accessStartsOn: "2026-11-01",
            accessEndsOn: "2027-01-31",
            releasedAt: "2026-11-01T09:00:00Z",
            completedAt: null,
            activeReviewers: 1,
            removedReviewers: 0,
            reviewItems: 5,
            itemsToReview: 2,
            invitedByDisplayName: "Priya Shah",
          },
        ],
      },
    }),
  );
  await page.route(/\/api\/incidents\/201\/engagements$/, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    pinBodies.push(body);
    current = {
      ...current,
      engagementCount: 1,
      engagements: [
        {
          engagementId: String(body.engagementId),
          title: "SOC 2 Type II 2026",
          redactRestrictedFields: Boolean(body.redactRestrictedFields),
          pinnedAt: "2026-12-06T12:00:00Z",
          pinnedBy: priya,
        },
      ],
    };
    return route.fulfill({ status: 201, json: { access: operator, asOf: "2026-12-06T12:00:00Z", settings, incident: current } });
  });

  await page.goto("/incidents/201?tab=details");

  // Single-fact dialog: Change severity
  await page.getByRole("button", { name: "More actions for Compromised build token" }).click();
  await page.getByRole("menuitem", { name: "Change severity" }).click();
  const severityDialog = page.getByRole("dialog", { name: "Change severity", exact: true });
  await expect(severityDialog).toBeVisible();
  await severityDialog.getByRole("combobox", { name: /^Severity/ }).click();
  await page.getByRole("option", { name: /Critical/ }).click();
  await severityDialog.getByRole("button", { name: "Save severity", exact: true }).click();
  await expect(toast(page, "Severity updated.")).toBeVisible();
  expect(severityBodies).toHaveLength(1);
  expect(severityBodies[0]?.severity).toBe("critical");

  // Single-fact dialog: Change status (from MoreMenu, auto-syncing Response phase from Status)
  await page.getByRole("button", { name: "More actions for Compromised build token" }).click();
  await page.getByRole("menuitem", { name: "Change status", exact: true }).click();
  const statusDialog = page.getByRole("dialog", { name: "Change status", exact: true });
  await expect(statusDialog).toBeVisible();
  await statusDialog.getByRole("combobox", { name: /^Status/ }).click();
  await page.getByRole("option", { name: "Contained", exact: true }).click();
  await statusDialog.getByRole("textbox", { name: /^Reason/ }).fill("Revoked compromised deploy token.");
  await statusDialog.getByRole("button", { name: "Save status", exact: true }).click();
  await expect(toast(page, "Status updated.")).toBeVisible();
  expect(stateBodies).toHaveLength(1);
  expect(stateBodies[0]).toMatchObject({
    state: "contained",
    csfFunction: "respond",
    reason: "Revoked compromised deploy token.",
  });

  // Single-fact dialog: Change owner
  await page.getByRole("button", { name: "More actions for Compromised build token" }).click();
  await page.getByRole("menuitem", { name: "Change owner" }).click();
  const ownerDialog = page.getByRole("dialog", { name: "Change owner", exact: true });
  await expect(ownerDialog).toBeVisible();
  await expect(chosenPerson(ownerDialog, "Owner")).toHaveText("Priya Shah");
  await chosenPerson(ownerDialog, "Owner").click();
  await ownerDialog.getByRole("combobox", { name: /^Owner/ }).fill("Omar");
  await page.getByRole("option", { name: /Omar Haddad/ }).click();
  await expect(chosenPerson(ownerDialog, "Owner")).toHaveText("Omar Haddad");
  await ownerDialog.getByRole("button", { name: "Save owner", exact: true }).click();
  await expect(toast(page, "Owner updated.")).toBeVisible();
  expect(ownerBodies).toHaveLength(1);
  expect(ownerBodies[0]).toMatchObject({ ownerMemberId: "omar-haddad" });

  // Single-fact dialog: Pin to audit engagement (redaction checked by default)
  await page.getByRole("button", { name: "More actions for Compromised build token" }).click();
  await page.getByRole("menuitem", { name: "Pin to engagement" }).click();
  const pinDialog = page.getByRole("dialog", { name: "Pin to audit engagement", exact: true });
  await expect(pinDialog).toBeVisible();
  const redactBox = pinDialog.getByRole("checkbox", { name: /Redact internal notes for reviewers/ });
  await expect(redactBox).toBeChecked();
  await pinDialog.getByRole("combobox", { name: /^Audit engagement/ }).click();
  await page.getByRole("option", { name: /SOC 2 Type II 2026/ }).click();
  await pinDialog.getByRole("button", { name: "Pin to engagement", exact: true }).click();

  await expect(toast(page, "Incident pinned to audit engagement.")).toBeVisible();
  expect(pinBodies).toHaveLength(1);
  expect(pinBodies[0]).toMatchObject({
    engagementId: "eng-1",
    redactRestrictedFields: true,
  });
});

test("edit incident keeps reporter and reported time required and preserves them on save", async ({ page }) => {
  await routeBaseSession(page);
  let current = makeSecurityDetail({
    reporterMemberId: "priya-shah",
    reporter: priya,
    reportedAt: "2026-12-05T10:15:00Z",
  });
  const putBodies: Record<string, unknown>[] = [];

  await page.route(/\/api\/incidents\/201$/, (route) => {
    const req = route.request();
    if (req.method() === "GET") {
      return route.fulfill({ json: { access: operator, asOf: "2026-12-06T12:00:00Z", settings, incident: current } });
    }
    if (req.method() === "PUT") {
      const body = req.postDataJSON() as Record<string, unknown>;
      putBodies.push(body);
      const nextReporterId = typeof body.reporterMemberId === "string" ? body.reporterMemberId : current.reporterMemberId;
      current = {
        ...current,
        title: String(body.title),
        description: String(body.description),
        reportedAt: typeof body.reportedAt === "string" ? body.reportedAt : current.reportedAt,
        reporterMemberId: nextReporterId,
        reporter: nextReporterId === "omar-haddad" ? omar : priya,
      };
      return route.fulfill({ json: { access: operator, asOf: "2026-12-06T12:05:00Z", settings, incident: current } });
    }
    return route.fallback();
  });

  await page.goto("/incidents/201");
  await page.getByRole("button", { name: "More actions for Compromised build token" }).click();
  await page.getByRole("menuitem", { name: "Edit incident" }).click();

  const drawer = page.getByRole("dialog", { name: "Edit incident", exact: true });
  await expect(drawer).toBeVisible();
  await expect(chosenPerson(drawer, "Owner")).toHaveText("Priya Shah");
  await expect(chosenPerson(drawer, "Reporter")).toHaveText("Priya Shah");

  // Clearing Reporter refuses submission without sending PUT.
  await drawer.getByRole("button", { name: "Clear selection" }).nth(1).click();
  await expect(chosenPerson(drawer, "Reporter")).toHaveCount(0);
  await expect(chosenPerson(drawer, "Owner")).toHaveText("Priya Shah");
  await drawer.getByRole("button", { name: "Save changes", exact: true }).click();
  const reporterInput = drawer.getByRole("combobox", { name: /^Reporter/ });
  await expect(reporterInput).toHaveAttribute("aria-invalid", "true");
  expect(putBodies).toHaveLength(0);

  // Restore Reporter to Priya Shah.
  await reporterInput.fill("Priya");
  await page.getByRole("option", { name: /Priya Shah/ }).click();
  await expect(chosenPerson(drawer, "Reporter")).toHaveText("Priya Shah");
  // The picker hands focus to the chosen person on the next frame; a field filled before then loses its focus to it.
  await expect(chosenPerson(drawer, "Reporter")).toBeFocused();

  // Clearing Reported date and time refuses submission without sending PUT.
  const reportedDate = drawer.getByLabel("Reported date (UTC)");
  const reportedTime = drawer.getByLabel("Reported time (UTC)");
  await reportedDate.fill("");
  await reportedTime.fill("");
  await drawer.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(reportedDate).toHaveAttribute("aria-invalid", "true");
  expect(putBodies).toHaveLength(0);

  // Restore Reported date and time, update Title, and save.
  await reportedDate.fill("2026-12-05");
  await reportedTime.fill("10:15");
  await drawer.getByRole("textbox", { name: /^Title/ }).fill("Updated build token incident");
  await drawer.getByRole("button", { name: "Save changes", exact: true }).click();

  await expect(toast(page, "INC-0010 updated.")).toBeVisible();
  expect(putBodies).toHaveLength(1);
  expect(putBodies[0]).toMatchObject({
    title: "Updated build token incident",
    reportedAt: "2026-12-05T10:15:00Z",
    reporterMemberId: "priya-shah",
  });
  await expect(page.getByRole("heading", { name: "Updated build token incident", level: 1 })).toBeVisible();
});

test("incident settings drawer configures breach due-soon window and severity tiers and clears back to not set", async ({ page }) => {
  await routeBaseSession(page);
  let currentSettings: IncidentSettings = {
    ...settings,
    breachDueSoonHours: null,
    severityTiers: settings.severityTiers.map((tier) => ({ ...tier })),
  };
  const savedPayloads: Record<string, unknown>[] = [];

  await page.route(/\/api\/incidents(?:\?.*)?$/, (route) =>
    route.fulfill({
      json: {
        ...makePage([makeSecurityDetail()], "exclude"),
        settings: currentSettings,
      },
    }),
  );
  await page.route(/\/api\/incidents\/settings$/, (route) => {
    const req = route.request();
    if (req.method() === "GET") {
      return route.fulfill({ json: { access: operator, settings: currentSettings } });
    }
    if (req.method() === "PUT") {
      const body = req.postDataJSON() as Record<string, unknown>;
      savedPayloads.push(body);
      const tiers = body.severityTiers as Array<{
        severity: IncidentSettings["severityTiers"][number]["severity"];
        label: string;
        criteria: string;
        initialResponseSlaMinutes?: number | null;
      }>;
      currentSettings = {
        ...currentSettings,
        breachDueSoonHours: typeof body.breachDueSoonHours === "number" ? body.breachDueSoonHours : null,
        severityTiers: currentSettings.severityTiers.map((existing) => {
          const updated = tiers.find((tier) => tier.severity === existing.severity);
          return updated
            ? {
              ...existing,
              label: updated.label,
              criteria: updated.criteria,
              initialResponseSlaMinutes: updated.initialResponseSlaMinutes ?? null,
            }
            : existing;
        }),
      };
      return route.fulfill({ json: { access: operator, settings: currentSettings } });
    }
    return route.fallback();
  });

  await page.goto("/incidents");
  await page.getByRole("button", { name: "More incident actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Incident settings", exact: true }).click();

  const drawer = page.getByRole("dialog", { name: "Incident settings", exact: true });
  await expect(drawer).toBeVisible();

  const dueSoonInput = drawer.getByRole("spinbutton", { name: /Due-soon reminder window/ });
  await expect(dueSoonInput).toHaveValue("");
  for (const outOfRange of ["0", "72"]) {
    await dueSoonInput.fill(outOfRange);
    await drawer.getByRole("button", { name: "Save settings", exact: true }).click();
    await expect(dueSoonInput).toHaveAttribute("aria-invalid", "true");
  }
  expect(savedPayloads).toHaveLength(0);

  await dueSoonInput.fill("12");
  const sev1Group = drawer.getByRole("group", { name: /^SEV-1/ });
  await sev1Group.getByRole("textbox", { name: /^Label/ }).fill("Critical / P1");
  await sev1Group.getByRole("textbox", { name: /^Criteria/ }).fill("Confirmed production outage or personal data exposure.");
  await sev1Group.getByRole("spinbutton", { name: /^Initial response time/ }).fill("30");
  await drawer.getByRole("button", { name: "Save settings", exact: true }).click();

  await expect(toast(page, "Incident settings saved.")).toBeVisible();
  await expect(drawer).toHaveCount(0);
  expect(savedPayloads).toHaveLength(1);
  expect(savedPayloads[0]).toMatchObject({ breachDueSoonHours: 12 });
  expect(savedPayloads[0]?.severityTiers).toEqual(
    expect.arrayContaining([
      expect.objectContaining({
        severity: "critical",
        label: "Critical / P1",
        criteria: "Confirmed production outage or personal data exposure.",
        initialResponseSlaMinutes: 30,
      }),
    ]),
  );

  // Reopen settings, clear the due-soon window, and verify null is persisted.
  await page.getByRole("button", { name: "More incident actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Incident settings", exact: true }).click();
  const drawer2 = page.getByRole("dialog", { name: "Incident settings", exact: true });
  await expect(drawer2).toBeVisible();
  const dueSoonInput2 = drawer2.getByRole("spinbutton", { name: /Due-soon reminder window/ });
  await dueSoonInput2.fill("");
  await drawer2.getByRole("button", { name: "Save settings", exact: true }).click();

  await expect(toast(page, "Incident settings saved.")).toBeVisible();
  expect(savedPayloads).toHaveLength(2);
  expect(savedPayloads[1]).toMatchObject({ breachDueSoonHours: null });
});

test("IAN-847: linked record pickers search server-side without Escape traps, Details opens record peeks in place, and Edit links saves", async ({ page }) => {
  await routeBaseSession(page);
  let current = makeSecurityDetail({
    reporterMemberId: "omar-haddad",
    reporter: { ...omar, active: false },
    linkedControls: [{ id: "12", title: "Restrict public storage access" }],
    openFollowUpCount: 1,
    followUpItems: [
      {
        id: "fu-9",
        incidentId: "201",
        incidentReference: "INC-0010",
        incidentTitle: "Compromised build token",
        title: "Audit bucket ACLs",
        ownerMemberId: "priya-shah",
        owner: priya,
        ownerActive: true,
        dueOn: "2026-12-20",
        overdue: false,
        status: "open",
        completedAt: null,
        completedBy: null,
        completionNote: null,
        createdAt: "2026-12-06T12:00:00Z",
        createdBy: priya,
      },
    ],
  });
  let detailGets = 0;
  const controlQueries: string[] = [];
  const riskQueries: string[] = [];
  const putBodies: Record<string, unknown>[] = [];

  await page.route(/\/api\/incidents(?:\?.*)?$/, (route) => {
    const mode = new URL(route.request().url()).searchParams.get("exercises") ?? "exclude";
    return route.fulfill({ json: makePage([current], mode) });
  });

  await page.route(/\/api\/incidents\/201$/, (route) => {
    const req = route.request();
    if (req.method() === "GET") {
      detailGets += 1;
      return route.fulfill({ json: { access: operator, asOf: "2026-12-06T12:00:00Z", settings, incident: current } });
    }
    if (req.method() === "PUT") {
      const body = req.postDataJSON() as Record<string, unknown>;
      putBodies.push(body);
      const riskIds = Array.isArray(body.linkedRiskIds) ? (body.linkedRiskIds as string[]) : [];
      current = {
        ...current,
        linkedRisks: riskIds.includes("41")
          ? [{ id: "41", title: "Misconfigured cloud storage bucket" }]
          : [],
      };
      return route.fulfill({ json: { access: operator, asOf: "2026-12-06T12:10:00Z", settings, incident: current } });
    }
    return route.fallback();
  });

  await page.route(/\/api\/controls(?:\?.*)?$/, (route) => {
    const q = new URL(route.request().url()).searchParams.get("q") ?? "";
    controlQueries.push(q);
    const allControls = [
      {
        id: "12",
        title: "Restrict public storage access",
        objective: "Block unauthenticated bucket reads.",
        scope: "Production cloud storage",
        applicability: "applicable",
        applicabilityRationale: null,
        ownerMemberId: "priya-shah",
        owner: priya,
        ownerActive: true,
        externalCode: "CTL-12",
        revision: 1,
        revisedAt: "2026-12-01T09:00:00Z",
        revisedByMemberId: "priya-shah",
        revisedBy: priya,
        createdAt: "2026-12-01T09:00:00Z",
        createdByMemberId: "priya-shah",
        createdBy: priya,
        evidenceCadence: "continuous_automated",
        nextReviewOn: "2027-01-15",
        reviewIntervalMonths: null,
      },
      {
        id: "13",
        title: "Rotate CI deploy tokens automatically",
        objective: "Use short-lived OIDC tokens for CI workflows.",
        scope: "Build pipelines",
        applicability: "applicable",
        applicabilityRationale: null,
        ownerMemberId: "priya-shah",
        owner: priya,
        ownerActive: true,
        externalCode: "CTL-13",
        revision: 1,
        revisedAt: "2026-12-01T09:00:00Z",
        revisedByMemberId: "priya-shah",
        revisedBy: priya,
        createdAt: "2026-12-01T09:00:00Z",
        createdByMemberId: "priya-shah",
        createdBy: priya,
        evidenceCadence: "continuous_automated",
        nextReviewOn: "2027-01-15",
        reviewIntervalMonths: null,
      },
    ];
    const needle = q.trim().toLowerCase();
    const matched = needle
      ? allControls.filter((c) => `${c.title} ${c.objective}`.toLowerCase().includes(needle))
      : allControls;
    return route.fulfill({
      json: {
        access: operator,
        controls: matched,
        nextBefore: needle ? null : "13",
        hasMore: !needle,
        owners: [priya],
      },
    });
  });

  await page.route(/\/api\/controls\/12\/revisions(?:\?.*)?$/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        revisions: [
          {
            id: "12",
            title: "Restrict public storage access",
            objective: "Block unauthenticated bucket reads.",
            scope: "Production cloud storage",
            applicability: "applicable",
            applicabilityRationale: null,
            ownerMemberId: "priya-shah",
            owner: priya,
            ownerActive: true,
            externalCode: "CTL-12",
            revision: 1,
            revisedAt: "2026-12-01T09:00:00Z",
            revisedByMemberId: "priya-shah",
            revisedBy: priya,
            createdAt: "2026-12-01T09:00:00Z",
            createdByMemberId: "priya-shah",
            createdBy: priya,
            evidenceCadence: "continuous_automated",
            nextReviewOn: "2027-01-15",
            reviewIntervalMonths: null,
          },
        ],
        nextBefore: null,
      },
    }),
  );

  await page.route(/\/api\/program\/risks(?:\?.*)?$/, (route) => {
    const q = new URL(route.request().url()).searchParams.get("q") ?? "";
    riskQueries.push(q);
    const allRisks = [
      {
        id: "41",
        title: "Misconfigured cloud storage bucket",
        riskStatement: "Public ACL exposes customer billing exports.",
        ownerMemberId: "priya-shah",
        owner: priya,
        ownerActive: true,
        scopeEntries: [],
        likelihood: "high",
        impact: "high",
        residualLikelihood: "low",
        residualImpact: "medium",
        annexACodes: [],
        treatment: null,
        createdAt: "2026-12-01T09:00:00Z",
        createdByMemberId: "priya-shah",
        createdBy: priya,
        revision: 1,
        revisedAt: "2026-12-01T09:00:00Z",
        revisedByMemberId: "priya-shah",
        revisedBy: priya,
        exceptions: [],
        acceptance: null,
        ownerAcceptance: null,
      },
    ];
    const needle = q.trim().toLowerCase();
    const matched = needle
      ? allRisks.filter((r) => r.title.toLowerCase().includes(needle))
      : allRisks;
    return route.fulfill({ json: { access: operator, risks: matched, nextBefore: null } });
  });

  // 1. Linked controls picker supports server-side search and first Escape closes the drawer without tooltip trap.
  await page.goto("/incidents");
  await page.getByRole("button", { name: "Record incident", exact: true }).first().click();
  const createDrawer = page.getByRole("dialog", { name: "Record incident", exact: true });
  await expect(createDrawer).toBeVisible();
  await createDrawer.getByRole("button", { name: "Choose controls", exact: true }).click();
  const controlSearch = createDrawer.getByRole("searchbox", { name: "Search controls" });
  await expect(controlSearch).toBeVisible();
  await controlSearch.fill("OIDC");
  await controlSearch.press("Enter");
  await expect.poll(() => controlQueries.at(-1)).toBe("OIDC");
  await expect(createDrawer.getByRole("checkbox", { name: /Rotate CI deploy tokens automatically/ })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(createDrawer).toBeHidden();

  // 2. Details tab linked control opens ControlPeek in place, and opening Complete follow-up closes the peek.
  await page.goto("/incidents/201?tab=details");
  await page.getByRole("link", { name: "Restrict public storage access" }).click();
  const controlPeek = page.getByRole("dialog", { name: "Restrict public storage access" });
  await expect(controlPeek).toBeVisible();
  await expect(page).toHaveURL(/\/incidents\/201\?tab=details$/);
  const followUpMenu = page.getByRole("button", { name: "More actions for Audit bucket ACLs" });
  await followUpMenu.focus();
  await page.keyboard.press("Enter");
  await page.getByRole("menuitem", { name: "Mark completed", exact: true }).click();
  const completeFollowUpDialog = page.getByRole("dialog", { name: "Complete follow-up item", exact: true });
  await expect(completeFollowUpDialog).toBeVisible();
  await expect(controlPeek).toHaveCount(0);
  await page.keyboard.press("Escape");
  await expect(completeFollowUpDialog).toHaveCount(0);

  // 3. Edit links omits Reporter, preserves unsaved selections across background refetch, and saves with historical reporter.
  await page.getByRole("button", { name: "Edit links", exact: true }).click();
  const linksDrawer = page.getByRole("dialog", { name: "Edit linked records", exact: true });
  await expect(linksDrawer).toBeVisible();
  await expect(linksDrawer.getByRole("combobox", { name: /^Reporter/ })).toHaveCount(0);
  await linksDrawer.getByRole("button", { name: "Choose risks", exact: true }).click();
  const riskSearch = linksDrawer.getByRole("searchbox", { name: "Search risks" });
  await expect(riskSearch).toBeVisible();
  await riskSearch.fill("bucket");
  await riskSearch.press("Enter");
  await expect.poll(() => riskQueries.at(-1)).toBe("bucket");
  const riskCheckbox = linksDrawer.getByRole("checkbox", { name: /Misconfigured cloud storage bucket/ });
  await riskCheckbox.check();
  await expect(riskCheckbox).toBeChecked();

  // Trigger a background refetch of the incident while the drawer is open; unsaved selection must stay checked.
  const getsBeforeRefetch = detailGets;
  current = { ...current, timelineCount: current.timelineCount + 1 };
  await page.evaluate(() => {
    window.dispatchEvent(new Event("visibilitychange"));
    window.dispatchEvent(new Event("focus"));
  });
  await expect.poll(() => detailGets).toBeGreaterThan(getsBeforeRefetch);
  await expect(riskCheckbox).toBeChecked();

  await linksDrawer.getByRole("button", { name: "Save links", exact: true }).click();

  await expect(toast(page, "Linked records updated.")).toBeVisible();
  expect(putBodies).toHaveLength(1);
  expect(putBodies[0]).toMatchObject({
    linkedRiskIds: ["41"],
    reporterMemberId: "omar-haddad",
  });
  await expect(page.getByRole("link", { name: "Misconfigured cloud storage bucket" })).toBeVisible();
});

test("keeps required empty breach facts visible while hiding unset optional fields", async ({ page }) => {
  await routeBaseSession(page);
  const processorNotifyBreach = makeBreachDetail({
    processingRole: "processor",
    processorControllerInformedAt: null,
    authorityNotificationDecision: "notify",
    authorityDecisionReasoning: "Personal data exposed externally.",
    authorityNotifiedAt: null,
    authorityNotificationRef: null,
    phasedUpdateRefs: [],
    dataSubjectsNotificationDecision: "notify",
    dataSubjectsDecisionReasoning: "High risk to affected customers.",
    dataSubjectsNotifiedAt: null,
    dataSubjectsExemptionBasis: null,
    dataSubjectCategories: [],
    approximateDataSubjects: null,
    personalDataCategories: [],
    approximateRecords: null,
    dpoContact: "dpo@northwind.example",
    likelyConsequences: null,
    measuresTaken: null,
  });
  const controllerNotRequiredBreach = makeBreachDetail({
    processingRole: "controller",
    processorControllerInformedAt: null,
    authorityNotificationDecision: "not_required",
    authorityDecisionReasoning: "Encrypted data with no key compromise.",
    authorityNotifiedAt: null,
    dataSubjectsNotificationDecision: "pending",
    dataSubjectsNotifiedAt: null,
    dpoContact: null,
  }, { id: "203", reference: "INC-0012" });

  await page.route(/\/api\/incidents\/202$/, (route) =>
    route.fulfill({ json: { access: operator, asOf: "2026-12-06T12:00:00Z", settings, incident: processorNotifyBreach } }),
  );
  await page.route(/\/api\/incidents\/203$/, (route) =>
    route.fulfill({ json: { access: operator, asOf: "2026-12-06T12:00:00Z", settings, incident: controllerNotRequiredBreach } }),
  );

  await page.goto("/incidents/202?tab=breach");
  const scopeRegion = page.getByRole("region", { name: "Notification clock and scope" });
  await expect(scopeRegion.getByRole("term").filter({ hasText: /^Controller informed$/ })).toBeVisible();

  const authorityRegion = page.getByRole("region", { name: "Supervisory authority notification" });
  await expect(authorityRegion.getByRole("term").filter({ hasText: /^Notified at$/ })).toBeVisible();
  await expect(authorityRegion.getByRole("term").filter({ hasText: /^Notification reference$/ })).toHaveCount(0);
  await expect(authorityRegion.getByRole("term").filter({ hasText: /^Phased update references$/ })).toHaveCount(0);

  const dataSubjectsRegion = page.getByRole("region", { name: "Data subject notification" });
  await expect(dataSubjectsRegion.getByRole("term").filter({ hasText: /^Notified at$/ })).toBeVisible();
  await expect(dataSubjectsRegion.getByRole("term").filter({ hasText: /^Notification exemption$/ })).toHaveCount(0);

  const impactRegion = page.getByRole("region", { name: "Affected people and data" });
  await expect(impactRegion.getByRole("term").filter({ hasText: /^Data subjects$/ })).toBeVisible();
  await expect(impactRegion.getByRole("term").filter({ hasText: /^Personal data records$/ })).toBeVisible();
  await expect(impactRegion.getByRole("term").filter({ hasText: /^DPO or contact point$/ })).toBeVisible();
  await expect(page.getByRole("region", { name: "Likely consequences" })).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Measures taken" })).toHaveCount(0);

  // Pure controller with not_required / pending omits Controller informed and Notified at.
  await page.goto("/incidents/203?tab=breach");
  await expect(scopeRegion.getByRole("term").filter({ hasText: /^Controller informed$/ })).toHaveCount(0);
  await expect(authorityRegion.getByRole("term").filter({ hasText: /^Notified at$/ })).toHaveCount(0);
  await expect(dataSubjectsRegion.getByRole("term").filter({ hasText: /^Notified at$/ })).toHaveCount(0);
});

test("preserves saved custom or cleared response phase when changing status or reopening", async ({ page }) => {
  await routeBaseSession(page);
  let current = makeSecurityDetail({ state: "open", csfFunction: "protect" });
  const stateBodies: Record<string, unknown>[] = [];

  await page.route(/\/api\/incidents\/201$/, (route) =>
    route.fulfill({ json: { access: operator, asOf: "2026-12-06T12:00:00Z", settings, incident: current } }),
  );
  await page.route(/\/api\/incidents\/201\/state$/, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    stateBodies.push(body);
    current = {
      ...current,
      state: body.state as IncidentDetail["state"],
      csfFunction: (body.csfFunction as IncidentDetail["csfFunction"]) ?? null,
    };
    return route.fulfill({ json: { access: operator, asOf: "2026-12-06T12:01:00Z", settings, incident: current } });
  });

  // 1. Saved custom phase ("protect") is not overwritten when Status changes to Investigating.
  await page.goto("/incidents/201");
  await page.getByRole("button", { name: "More actions for Compromised build token" }).click();
  await page.getByRole("menuitem", { name: "Change status", exact: true }).click();
  const statusDialog = page.getByRole("dialog", { name: "Change status", exact: true });
  await statusDialog.getByRole("combobox", { name: /^Status/ }).click();
  await page.getByRole("option", { name: "Investigating", exact: true }).click();
  await statusDialog.getByRole("button", { name: "Save status", exact: true }).click();
  await expect(toast(page, "Status updated.")).toBeVisible();
  expect(stateBodies[0]).toMatchObject({ state: "investigating", csfFunction: "protect" });

  // 2. Saved cleared phase (null) is not overwritten when Status changes to Contained.
  current = makeSecurityDetail({ state: "open", csfFunction: null });
  await page.goto("/incidents/201?tab=details");
  await page.getByRole("button", { name: "More actions for Compromised build token" }).click();
  await page.getByRole("menuitem", { name: "Change status", exact: true }).click();
  const clearedDialog = page.getByRole("dialog", { name: "Change status", exact: true });
  await clearedDialog.getByRole("combobox", { name: /^Status/ }).click();
  await page.getByRole("option", { name: "Contained", exact: true }).click();
  await clearedDialog.getByRole("button", { name: "Save status", exact: true }).click();
  await expect(toast(page, "Status updated.")).toBeVisible();
  expect(stateBodies[1]).toMatchObject({ state: "contained", csfFunction: null });

  // 3. Reopening a closed incident preserves its saved custom phase ("protect").
  current = makeSecurityDetail({
    state: "closed",
    closedAt: "2026-12-06T11:00:00Z",
    csfFunction: "protect",
  });
  await page.goto("/incidents/201");
  await page.getByRole("button", { name: /^More actions for/ }).first().click();
  await page.getByRole("menuitem", { name: "Reopen incident", exact: true }).click();
  const reopenDialog = page.getByRole("dialog", { name: "Reopen incident", exact: true });
  await reopenDialog.getByRole("textbox", { name: /^Reason/ }).fill("New forensic evidence found.");
  await reopenDialog.getByRole("button", { name: "Reopen incident", exact: true }).click();
  await expect(toast(page, "INC-0010 reopened.")).toBeVisible();
  expect(stateBodies[2]).toMatchObject({ state: "investigating", csfFunction: "protect" });
});
