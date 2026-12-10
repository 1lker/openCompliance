import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import {
  DEFAULT_ART33_CHECKLIST,
  DEFAULT_ART34_CHECKLIST,
  DEFAULT_SEVERITY_TIERS,
} from "../src/incidents/constants";
import type {
  BreachAssessment,
  IncidentDetail,
  IncidentPage,
  IncidentRegisterSummary,
  IncidentSettings,
  IncidentSummary,
} from "../src/incidents/types";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";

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

const reviewer: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "daniel-okafor",
  role: "reviewer",
};

const priya = person("priya-shah", "Priya Shah");

const settings: IncidentSettings = {
  breachDueSoonHours: null,
  severityTiers: [...DEFAULT_SEVERITY_TIERS],
  art33Checklist: [...DEFAULT_ART33_CHECKLIST],
  art34Checklist: [...DEFAULT_ART34_CHECKLIST],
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
    affectedSystemsCount: 0,
    timelineCount: 1,
    openFollowUpCount: 0,
    engagementCount: 0,
    breach: null,
    createdAt: "2026-12-03T14:10:00Z",
    updatedAt: "2026-12-03T14:15:00Z",
    affectedSystems: [],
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
    awareAt: null,
    notificationDeadlineAt: null,
    clockState: "unstarted",
    isLate: false,
    breachTypes: [],
    riskToIndividuals: null,
    dataSubjectCategories: [],
    approximateDataSubjects: null,
    personalDataCategories: [],
    approximateRecords: null,
    likelyConsequences: null,
    measuresTaken: null,
    dpoContact: null,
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
    title: "Exposed customer billing export link",
    description: "Signed export link stayed accessible longer than intended.",
    severity: "medium",
    state: "open",
    csfFunction: "detect",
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
    criticalOrHighOpen: real.filter(
      (item) => item.state !== "closed" && (item.severity === "critical" || item.severity === "high"),
    ).length,
    openBreaches: real.filter((item) => item.state !== "closed" && item.kind !== "security").length,
    breachDecisionPending: real.filter((item) => item.breach?.authorityNotificationDecision === "pending").length,
    breachesPastDeadline: real.filter((item) => item.breach?.clockState === "past_deadline").length,
    breachesDueSoon: real.filter((item) => item.breach?.clockState === "due_soon").length,
    exerciseCount: exercises.length,
  };
}

function makePage(records: readonly IncidentDetail[], exercisesMode: string, access: WorkspaceAccess = operator): IncidentPage {
  const filtered = records.filter((item) => {
    if (exercisesMode === "only") return item.isExercise;
    if (exercisesMode === "include") return true;
    return !item.isExercise;
  });
  return {
    access,
    asOf: "2026-12-10T12:00:00Z",
    total: filtered.length,
    nextBefore: null,
    summary: computeSummary(records),
    settings,
    incidents: filtered.map(makeSummary),
  };
}

async function routeBaseSession(page: Page, access: WorkspaceAccess = operator) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: memberPage(access, [["priya-shah", "Priya Shah"]]) }),
  );
}

test(
  "surfaces Change status and Close incident in the incident record header alongside Add timeline entry while keeping other actions in overflow",
  { tag: "@narrow" },
  async ({ page }) => {
    await routeBaseSession(page, operator);
    let current = makeSecurityDetail({ state: "open" });
    const statePayloads: Record<string, unknown>[] = [];

    await page.route(/\/api\/incidents\/201$/, (route) =>
      route.fulfill({ json: { access: operator, asOf: "2026-12-10T12:00:00Z", settings, incident: current } }),
    );
    await page.route(/\/api\/incidents\/201\/state$/, (route) => {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      statePayloads.push(body);
      current = {
        ...current,
        state: body.state as IncidentDetail["state"],
        csfFunction: (body.csfFunction as IncidentDetail["csfFunction"]) ?? null,
      };
      return route.fulfill({ json: { access: operator, asOf: "2026-12-10T12:05:00Z", settings, incident: current } });
    });

    await page.goto("/incidents/201");
    const header = page.locator("header").filter({
      has: page.getByRole("heading", { level: 1, name: current.title }),
    });
    await expect(header).toBeVisible();

    const addTimelineButton = header.getByRole("button", { name: "Add timeline entry", exact: true });
    const changeStatusButton = header.getByRole("button", { name: "Change status", exact: true });
    const closeIncidentButton = header.getByRole("button", { name: "Close incident", exact: true });
    await expect(addTimelineButton).toBeVisible();
    await expect(changeStatusButton).toBeVisible();
    await expect(closeIncidentButton).toBeVisible();

    // Overflow keeps the remaining actions without duplicating header lifecycle actions.
    await header.getByRole("button", { name: `More actions for ${current.title}`, exact: true }).click();
    await expect(page.getByRole("menuitem", { name: "Edit incident", exact: true })).toBeVisible();
    await expect(page.getByRole("menuitem", { name: "Change owner", exact: true })).toBeVisible();
    await expect(page.getByRole("menuitem", { name: "Change severity", exact: true })).toBeVisible();
    await expect(page.getByRole("menuitem", { name: "Pin to engagement", exact: true })).toBeVisible();
    await expect(page.getByRole("menuitem", { name: "Change status", exact: true })).toHaveCount(0);
    await expect(page.getByRole("menuitem", { name: "Close incident", exact: true })).toHaveCount(0);
    await page.keyboard.press("Escape");

    // Clicking Change status in the header updates the status via API.
    await changeStatusButton.click();
    const statusDialog = page.getByRole("dialog", { name: "Change status", exact: true });
    await expect(statusDialog).toBeVisible();
    await statusDialog.getByRole("combobox", { name: /^Status/ }).click();
    await page.getByRole("option", { name: "Resolved", exact: true }).click();
    await statusDialog.getByRole("button", { name: "Save status", exact: true }).click();
    await expect(statusDialog).toHaveCount(0);
    expect(statePayloads).toHaveLength(1);
    expect(statePayloads[0]?.state).toBe("resolved");

    // Resolved incident keeps all three lifecycle buttons in the header and opens Close incident directly.
    await expect(header.getByRole("button", { name: "Close incident", exact: true })).toBeVisible();
    await expect(header.getByRole("button", { name: "Add timeline entry", exact: true })).toBeVisible();
    await expect(header.getByRole("button", { name: "Change status", exact: true })).toBeVisible();
    await header.getByRole("button", { name: "Close incident", exact: true }).click();
    const closeDrawer = page.getByRole("dialog", { name: "Close incident", exact: true });
    await expect(closeDrawer).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(closeDrawer).toHaveCount(0);

    // Reviewers see none of the operator lifecycle actions in the header.
    await page.unrouteAll();
    await routeBaseSession(page, reviewer);
    await page.route(/\/api\/incidents\/201$/, (route) =>
      route.fulfill({ json: { access: reviewer, asOf: "2026-12-10T12:00:00Z", settings, incident: current } }),
    );
    await page.goto("/incidents/201");
    await expect(page.getByRole("heading", { level: 1, name: current.title })).toBeVisible();
    await expect(page.getByRole("button", { name: "Add timeline entry", exact: true })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Change status", exact: true })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Close incident", exact: true })).toHaveCount(0);
  },
);

test("gates Close incident when breach decisions are pending, hides the closing form, and keeps the operator's place until decisions are saved", async ({ page }) => {
  await routeBaseSession(page, operator);
  let current = makeBreachDetail();
  let closeCalls = 0;

  await page.route(/\/api\/incidents\/202$/, (route) =>
    route.fulfill({ json: { access: operator, asOf: "2026-12-10T12:00:00Z", settings, incident: current } }),
  );
  await page.route(/\/api\/incidents\/202\/breach$/, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    const updatedAssessment = makeBreachAssessment({
      authorityNotificationDecision: body.authorityNotificationDecision as BreachAssessment["authorityNotificationDecision"],
      authorityDecisionReasoning: body.authorityDecisionReasoning ? String(body.authorityDecisionReasoning) : null,
      dataSubjectsNotificationDecision: body.dataSubjectsNotificationDecision as BreachAssessment["dataSubjectsNotificationDecision"],
      dataSubjectsDecisionReasoning: body.dataSubjectsDecisionReasoning ? String(body.dataSubjectsDecisionReasoning) : null,
      clockState: "not_required",
    });
    current = {
      ...current,
      breach: {
        ...current.breach!,
        authorityNotificationDecision: updatedAssessment.authorityNotificationDecision,
        dataSubjectsNotificationDecision: updatedAssessment.dataSubjectsNotificationDecision,
        clockState: updatedAssessment.clockState,
      },
      breachAssessment: updatedAssessment,
    };
    return route.fulfill({ json: { access: operator, asOf: "2026-12-10T12:05:00Z", settings, incident: current } });
  });
  await page.route(/\/api\/incidents\/202\/close$/, (route) => {
    closeCalls += 1;
    const body = route.request().postDataJSON() as Record<string, unknown>;
    current = {
      ...current,
      state: "closed",
      closedAt: "2026-12-10T12:10:00Z",
      rootCause: String(body.rootCause),
      correctiveActions: String(body.correctiveActions),
    };
    return route.fulfill({ json: { access: operator, asOf: "2026-12-10T12:10:00Z", settings, incident: current } });
  });

  // Start on the Details tab to verify the operator's place (URL and active tab) is preserved.
  await page.goto("/incidents/202?tab=details");
  await expect(page.getByRole("tab", { name: "Details", exact: true })).toHaveAttribute("aria-selected", "true");

  await page.getByRole("button", { name: "Close incident", exact: true }).click();
  const blockedDrawer = page.getByRole("dialog", { name: "Close incident", exact: true });
  await expect(blockedDrawer).toBeVisible();

  // No closing form inputs and no Close incident submit button are rendered while blocked.
  await expect(blockedDrawer.getByRole("textbox")).toHaveCount(0);
  await expect(blockedDrawer.getByRole("button", { name: "Close incident", exact: true })).toHaveCount(0);

  // Opening the breach assessment from the blocked drawer keeps the operator on /incidents/202?tab=details.
  const openBreachButton = blockedDrawer.getByRole("button", { name: "Open breach assessment", exact: true });
  await expect(openBreachButton).toBeVisible();
  await openBreachButton.click();

  const breachDrawer = page.getByRole("dialog", { name: "Breach assessment", exact: true });
  await expect(breachDrawer).toBeVisible();
  await expect(page).toHaveURL(/\/incidents\/202\?tab=details$/);
  await expect(page.getByRole("tab", { name: "Details", exact: true })).toHaveAttribute("aria-selected", "true");

  // Save both required decisions and reasoning.
  await breachDrawer
    .getByRole("radiogroup", { name: /^Authority notification decision/ })
    .getByRole("radio", { name: "Not required", exact: true })
    .check();
  await breachDrawer
    .getByRole("textbox", { name: /^Authority decision reasoning/ })
    .fill("Link was never accessed externally per access logs.");
  await breachDrawer
    .getByRole("radiogroup", { name: /^Data subjects notification decision/ })
    .getByRole("radio", { name: "Not required", exact: true })
    .check();
  await breachDrawer
    .getByRole("textbox", { name: /^Data subjects decision reasoning/ })
    .fill("No personal data was read by unauthorized parties.");
  await breachDrawer.getByRole("button", { name: "Save assessment", exact: true }).click();
  await expect(breachDrawer).toHaveCount(0);

  // Operator stays on Details tab; reopening Close incident now renders the closing form and closes cleanly.
  await expect(page).toHaveURL(/\/incidents\/202\?tab=details$/);
  await expect(page.getByRole("tab", { name: "Details", exact: true })).toHaveAttribute("aria-selected", "true");

  await page.getByRole("button", { name: "Close incident", exact: true }).click();
  const unlockedDrawer = page.getByRole("dialog", { name: "Close incident", exact: true });
  await expect(unlockedDrawer).toBeVisible();
  await unlockedDrawer.getByRole("textbox", { name: /^Root cause/ }).fill("Signed export URL TTL was misconfigured.");
  await unlockedDrawer.getByRole("textbox", { name: /^Corrective actions/ }).fill("Revoked link and enforced short-lived tokens.");
  await unlockedDrawer.getByRole("button", { name: "Close incident", exact: true }).click();
  await expect(unlockedDrawer).toHaveCount(0);
  expect(closeCalls).toBe(1);
});

test("hides counters, filters, count line, and duplicate Record button on an empty register in both modes and scopes Exercises mode to exercises", async ({ page }) => {
  await routeBaseSession(page, operator);
  let records: IncidentDetail[] = [];

  await page.route(/\/api\/incidents(?:\?.*)?$/, (route) => {
    const mode = new URL(route.request().url()).searchParams.get("exercises") ?? "exclude";
    return route.fulfill({ json: makePage(records, mode) });
  });

  const loadingList = page.getByRole("status").filter({ hasText: "Loading incidents" });

  // 1. Completely empty Incidents register: wait for the empty response and skeleton to clear before asserting.
  const emptyIncidentsResponse = page.waitForResponse((res) =>
    /\/api\/incidents(?:\?|$)/.test(res.url()) && res.request().method() === "GET",
  );
  await page.goto("/incidents");
  await emptyIncidentsResponse;
  await expect(page.getByRole("heading", { level: 1, name: "Incidents", exact: true })).toBeVisible();
  await expect(loadingList).toHaveCount(0);
  await expect(page.locator('[aria-busy="true"][aria-label="Loading incidents"]')).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Recorded incidents" })).toHaveCount(0);
  await expect(page.getByRole("main").getByRole("heading", { level: 2 })).toBeVisible();
  await expect(page.getByRole("table")).toHaveCount(0);
  await expect(page.locator("dl")).toHaveCount(0);
  await expect(page.getByRole("searchbox")).toHaveCount(0);
  await expect(page.getByRole("combobox")).toHaveCount(0);
  await expect(page.getByRole("button", { name: /^Record / })).toHaveCount(1);

  // 2. Empty Exercises mode when a real incident exists: wait for the exercises response and skeleton to clear.
  records = [makeSecurityDetail()];
  const emptyExercisesResponse = page.waitForResponse((res) =>
    /\/api\/incidents(?:\?|$)/.test(res.url())
    && res.request().method() === "GET"
    && new URL(res.url()).searchParams.get("exercises") === "only",
  );
  await page.goto("/incidents?mode=exercises");
  await emptyExercisesResponse;
  await expect(loadingList).toHaveCount(0);
  await expect(page.locator('[aria-busy="true"][aria-label="Loading incidents"]')).toHaveCount(0);
  await expect(page.getByRole("radio", { name: /Exercises/ })).toBeChecked();
  await expect(page.getByRole("region", { name: "Exercises" }).getByRole("heading", { level: 3 })).toBeVisible();
  await expect(page.getByRole("table")).toHaveCount(0);
  await expect(page.locator("dl")).toHaveCount(0);
  await expect(page.getByRole("searchbox")).toHaveCount(0);
  await expect(page.getByRole("combobox")).toHaveCount(0);
  await expect(page.getByRole("button", { name: /^Record / })).toHaveCount(1);

  // 3. Populated Incidents mode shows filters and the 4 real-incident counters.
  await page.getByRole("radio", { name: /^Incidents/ }).click();
  await expect(page).toHaveURL(/\/incidents$/);
  await expect(page.locator("dl dt")).toHaveCount(4);
  const incidentsSearch = page.getByRole("searchbox");
  await expect(incidentsSearch).toBeVisible();
  const incidentsPlaceholder = await incidentsSearch.getAttribute("placeholder");
  await expect(page.getByRole("combobox")).toHaveCount(3);

  // 4. Populated Exercises mode shows search/filters and only the exercise counter (never real-incident counters).
  records = [
    makeSecurityDetail(),
    makeSecurityDetail({
      id: "305",
      reference: "EX-0001",
      isExercise: true,
      title: "Q4 tabletop recovery drill",
    }),
  ];
  await page.goto("/incidents?mode=exercises");
  await expect(page.getByRole("link", { name: "Q4 tabletop recovery drill" })).toBeVisible();
  const exercisesSearch = page.getByRole("searchbox");
  await expect(exercisesSearch).toBeVisible();
  expect(await exercisesSearch.getAttribute("placeholder")).not.toBe(incidentsPlaceholder);
  await expect(page.getByRole("combobox")).toHaveCount(3);
  await expect(page.locator("dl dt")).toHaveCount(1);
  await expect(page.locator("dl dd")).toHaveText(["1"]);
});
