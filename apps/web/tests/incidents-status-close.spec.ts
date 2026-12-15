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
  IncidentSettings,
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

const priya = person("priya-shah", "Priya Shah");

const settings: IncidentSettings = {
  breachDueSoonHours: null,
  severityTiers: [...DEFAULT_SEVERITY_TIERS],
  art33Checklist: [...DEFAULT_ART33_CHECKLIST],
  art34Checklist: [...DEFAULT_ART34_CHECKLIST],
};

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

async function routeBaseSession(page: Page, access: WorkspaceAccess = operator) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: memberPage(access, [["priya-shah", "Priya Shah"]]) }),
  );
}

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
    if (closeCalls === 1) {
      return route.fulfill({ status: 400, json: { error: "breach_decision_required" } });
    }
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

  await page.getByRole("button", { name: /^More actions for/ }).first().click();
  await page.getByRole("menuitem", { name: "Close incident", exact: true }).click();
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

  // Save both required decisions and reasoning: the authority on the second step, data subjects on the third.
  await breachDrawer.getByRole("button", { name: "Continue", exact: true }).click();
  await breachDrawer
    .getByRole("radiogroup", { name: /^Authority notification decision/ })
    .getByRole("radio", { name: "Not required", exact: true })
    .check();
  await breachDrawer
    .getByRole("textbox", { name: /^Authority decision reasoning/ })
    .fill("Link was never accessed externally per access logs.");
  await breachDrawer.getByRole("button", { name: "Continue", exact: true }).click();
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

  await page.getByRole("button", { name: /^More actions for/ }).first().click();
  await page.getByRole("menuitem", { name: "Close incident", exact: true }).click();
  const unlockedDrawer = page.getByRole("dialog", { name: "Close incident", exact: true });
  await expect(unlockedDrawer).toBeVisible();
  await unlockedDrawer.getByRole("textbox", { name: /^Root cause/ }).fill("Signed export URL TTL was misconfigured.");
  await unlockedDrawer.getByRole("textbox", { name: /^Corrective actions/ }).fill("Revoked link and enforced short-lived tokens.");

  // Server-side 400 breach_decision_required surfaces specific guidance in the alert Banner and preserves typed input.
  await unlockedDrawer.getByRole("button", { name: "Close incident", exact: true }).click();
  expect(closeCalls).toBe(1);
  const closeAlert = unlockedDrawer.getByRole("alert").filter({ hasText: /\S/ });
  await expect(closeAlert).toContainText(/notification decisions/i);
  await expect(closeAlert).not.toContainText(/breach_decision_required/);
  await expect(unlockedDrawer.getByRole("textbox", { name: /^Root cause/ })).toHaveValue("Signed export URL TTL was misconfigured.");

  // Retrying closes cleanly once the server accepts the decisions.
  await unlockedDrawer.getByRole("button", { name: "Close incident", exact: true }).click();
  await expect(unlockedDrawer).toHaveCount(0);
  expect(closeCalls).toBe(2);
});
