import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import {
  DEFAULT_ART33_CHECKLIST,
  DEFAULT_ART34_CHECKLIST,
  DEFAULT_SEVERITY_TIERS,
} from "../src/incidents/constants";
import type {
  IncidentDetail,
  IncidentPage,
  IncidentRegisterSummary,
  IncidentSettings,
  IncidentSummary,
} from "../src/incidents/types";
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

const reviewer: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "daniel-okafor",
  role: "reviewer",
};

const tester: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "lena-fischer",
  role: "tester",
};

const participant: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "marco-alvarez",
  role: "participant",
};

const controlOwner: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "omar-haddad",
  role: "operator",
  presets: ["control_owner"],
  capabilities: [{ capability: "contribution", reach: "own_controls" }],
};

const priya = person("priya-shah", "Priya Shah");
const omar = person("omar-haddad", "Omar Haddad");

const settings: IncidentSettings = {
  breachDueSoonHours: null,
  severityTiers: [...DEFAULT_SEVERITY_TIERS],
  art33Checklist: [...DEFAULT_ART33_CHECKLIST],
  art34Checklist: [...DEFAULT_ART34_CHECKLIST],
};

const defaultSummary: IncidentRegisterSummary = {
  totalIncidents: 2,
  openIncidents: 2,
  criticalOrHighOpen: 2,
  openBreaches: 1,
  breachDecisionPending: 1,
  breachesPastDeadline: 1,
  breachesDueSoon: 0,
  exerciseCount: 1,
};

const breachIncident: IncidentSummary = {
  id: "101",
  reference: "INC-0001",
  kind: "personal_data_breach",
  isExercise: false,
  title: "Customer export bucket exposed",
  description: "Temporary read policy allowed unauthenticated downloads from customer exports.",
  severity: "critical",
  state: "investigating",
  csfFunction: "respond",
  detectedAt: "2026-12-01T09:15:00Z",
  reportedAt: "2026-12-01T09:30:00Z",
  containedAt: null,
  resolvedAt: null,
  closedAt: null,
  ownerMemberId: "priya-shah",
  owner: priya,
  ownerActive: true,
  reporterMemberId: "omar-haddad",
  reporter: omar,
  affectedSystemsCount: 2,
  timelineCount: 2,
  openFollowUpCount: 1,
  engagementCount: 1,
  breach: {
    processingRole: "controller",
    awareAt: "2026-12-01T10:00:00Z",
    notificationDeadlineAt: "2026-12-04T10:00:00Z",
    clockState: "past_deadline",
    isLate: true,
    authorityNotificationDecision: "pending",
    dataSubjectsNotificationDecision: "pending",
    authorityNotifiedAt: null,
    dataSubjectsNotifiedAt: null,
    processorControllerInformedAt: null,
    restrictedFieldsRedacted: false,
  },
  createdAt: "2026-12-01T09:30:00Z",
  updatedAt: "2026-12-04T11:00:00Z",
};

const breachDetail: IncidentDetail = {
  ...breachIncident,
  affectedSystems: [
    { id: "sys-1", kind: "system", name: "Customer exports storage" },
    { id: "sys-2", kind: "service", name: "Billing portal API" },
  ],
  linkedControls: [{ id: "ctl-12", title: "Restrict public storage access" }],
  linkedRisks: [{ id: "risk-4", title: "Misconfigured cloud bucket" }],
  linkedDocuments: [{ id: "doc-8", title: "Bucket access log export", classification: "restricted" }],
  rootCause: "Terraform module omitted block-public-policy flag.",
  correctiveActions: "Re-enabled public access block and rotated signed URL keys.",
  lessonsLearned: "Require policy dry-run checks before storage releases.",
  followUpItems: [
    {
      id: "fu-1",
      incidentId: "101",
      incidentReference: "INC-0001",
      incidentTitle: breachIncident.title,
      title: "Add static check blocking public S3 policies",
      ownerMemberId: "omar-haddad",
      owner: omar,
      ownerActive: true,
      dueOn: "2026-12-15",
      overdue: false,
      status: "open",
      completedAt: null,
      completedBy: null,
      completionNote: null,
      createdAt: "2026-12-04T11:00:00Z",
      createdBy: priya,
    },
  ],
  engagements: [
    {
      engagementId: "eng-9",
      title: "SOC 2 Type II 2026",
      redactRestrictedFields: true,
      pinnedAt: "2026-12-04T11:00:00Z",
      pinnedBy: priya,
    },
  ],
  breachAssessment: {
    processingRole: "controller",
    awareAt: "2026-12-01T10:00:00Z",
    notificationDeadlineAt: "2026-12-04T10:00:00Z",
    clockState: "past_deadline",
    isLate: true,
    breachTypes: ["confidentiality"],
    riskToIndividuals: "likely",
    dataSubjectCategories: ["Customers"],
    approximateDataSubjects: 420,
    personalDataCategories: ["Names", "Billing addresses"],
    approximateRecords: 840,
    likelyConsequences: "Targeted phishing using exposed billing contact details.",
    measuresTaken: "Revoked bucket policy and audited access logs.",
    dpoContact: "dpo@northwind.example",
    processorControllerInformedAt: null,
    authorityNotificationDecision: "notify",
    authorityDecisionReasoning: "Personal contact details exposed externally without encryption.",
    authorityDecidedBy: priya,
    authorityDecidedAt: "2026-12-04T10:30:00Z",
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
    art33Checklist: ["art33_nature_and_counts", "art33_dpo_contact"],
    art34Checklist: [],
    restrictedFieldsRedacted: false,
  },
  timeline: [
    {
      id: "tl-2",
      incidentId: "101",
      occurredAt: "2026-12-01T10:00:00Z",
      entryKind: "breach_assessment",
      csfFunction: "respond",
      summary: "Confirmed personal data exposure",
      body: "Access logs confirm external reads of customer export CSVs.",
      redacted: false,
      correctionOfEntryId: null,
      authorMemberId: "priya-shah",
      author: priya,
      recordedAt: "2026-12-01T10:05:00Z",
    },
    {
      id: "tl-1",
      incidentId: "101",
      occurredAt: "2026-12-01T09:15:00Z",
      entryKind: "detection",
      csfFunction: "detect",
      summary: "Public bucket alert received",
      body: "Storage posture monitor flagged public read access.",
      redacted: false,
      correctionOfEntryId: null,
      authorMemberId: "omar-haddad",
      author: omar,
      recordedAt: "2026-12-01T09:20:00Z",
    },
  ],
  timelineNextBefore: null,
  createdBy: priya,
  updatedBy: priya,
};

const redactedBreachDetail: IncidentDetail = {
  ...breachDetail,
  rootCause: null,
  lessonsLearned: null,
  breach: breachIncident.breach ? { ...breachIncident.breach, restrictedFieldsRedacted: true } : null,
  breachAssessment: breachDetail.breachAssessment ? {
    ...breachDetail.breachAssessment,
    dataSubjectCategories: [],
    approximateDataSubjects: null,
    personalDataCategories: [],
    approximateRecords: null,
    likelyConsequences: null,
    measuresTaken: null,
    dpoContact: null,
    authorityDecisionReasoning: null,
    authorityNotificationRef: null,
    phasedUpdateRefs: [],
    delayReason: null,
    dataSubjectsDecisionReasoning: null,
    restrictedFieldsRedacted: true,
  } : null,
  timeline: breachDetail.timeline.map((entry) => (
    entry.entryKind === "breach_assessment" ? { ...entry, body: null, redacted: true } : entry
  )),
};

async function mockSession(page: Page, getAccess: () => WorkspaceAccess | undefined) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => {
    const access = getAccess();
    return access ? route.fulfill({ json: access }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
}

function pagePayload(
  access: WorkspaceAccess,
  incidents: IncidentSummary[],
  overrides?: Partial<IncidentPage>,
): IncidentPage {
  return {
    access,
    asOf: "2026-12-04T12:00:00Z",
    total: incidents.length,
    nextBefore: null,
    summary: defaultSummary,
    settings,
    incidents,
    ...overrides,
  };
}

test("enforces role and capability boundaries and renders redacted reviewer view without write actions", async ({ page }) => {
  // Refused roles: tester, participant, and operator without program_management.
  for (const denied of [tester, participant, controlOwner]) {
    await page.unrouteAll();
    await mockSession(page, () => denied);
    let incidentCalls = 0;
    await page.route(/\/api\/incidents/, (route) => {
      incidentCalls += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });
    await page.goto("/incidents");
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true }), denied.memberId).toBeVisible();
    expect(incidentCalls, denied.memberId).toBe(0);
  }

  // Reviewer sees shared incidents in read-only mode with redacted restricted fields.
  await page.unrouteAll();
  await mockSession(page, () => reviewer);
  await page.route(/\/api\/incidents(?:\?|$)/, (route) =>
    route.fulfill({
      json: pagePayload(reviewer, [{
        ...breachIncident,
        breach: breachIncident.breach ? { ...breachIncident.breach, restrictedFieldsRedacted: true } : null,
      }]),
    }));
  await page.route("**/api/incidents/101", (route) =>
    route.fulfill({ json: { access: reviewer, asOf: "2026-12-04T12:00:00Z", settings, incident: redactedBreachDetail } }));

  await page.goto("/incidents");
  await expect(page.getByRole("link", { name: breachIncident.title })).toBeVisible();
  await expect(page.getByRole("button", { name: "Record incident", exact: true })).toHaveCount(0);

  await page.goto("/incidents/101?tab=breach");
  await expect(page.getByRole("heading", { name: breachIncident.title, level: 1 })).toBeVisible();
  await expect(page.getByRole("button", { name: "Add timeline entry", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Update assessment", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Close incident", exact: true })).toHaveCount(0);
  await expect(page.getByText("Personal contact details exposed externally without encryption.")).toHaveCount(0);

  // Reviewer on Details tab sees linked record titles as plain text without operator-only route links,
  // while keeping the audit engagement link.
  await page.getByRole("tab", { name: "Details", exact: true }).click();
  const detailsPanel = page.getByRole("tabpanel", { name: "Details" });
  await expect(detailsPanel.getByText("Customer exports storage")).toBeVisible();
  await expect(detailsPanel.getByText("Restrict public storage access")).toBeVisible();
  await expect(detailsPanel.getByText("Misconfigured cloud bucket")).toBeVisible();
  await expect(detailsPanel.getByText("Bucket access log export")).toBeVisible();
  await expect(
    detailsPanel.locator('a[href^="/settings/program-scope"], a[href^="/controls"], a[href^="/risk-register"], a[href^="/evidence"]'),
  ).toHaveCount(0);
  await expect(detailsPanel.getByRole("link", { name: "SOC 2 Type II 2026" }))
    .toHaveAttribute("href", "/audits/engagements?engagement=eng-9");

  // Session expiry (401) withdraws rows and returns to sign-in.
  let signedIn: WorkspaceAccess | undefined = operator;
  await page.unrouteAll();
  await mockSession(page, () => signedIn);
  await page.route(/\/api\/incidents(?:\?|$)/, (route) => {
    signedIn = undefined;
    return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.goto("/incidents");
  await expect(page.getByRole("heading", { name: "Sign in to view incidents", exact: true })).toBeVisible();
});
