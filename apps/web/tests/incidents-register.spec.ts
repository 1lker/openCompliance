import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import {
  DEFAULT_ART33_CHECKLIST,
  DEFAULT_ART34_CHECKLIST,
  DEFAULT_SEVERITY_TIERS,
} from "../src/incidents/constants";
import type {
  IncidentActivityPage,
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

const securityIncident: IncidentSummary = {
  id: "102",
  reference: "INC-0002",
  kind: "security",
  isExercise: false,
  title: "Compromised CI deploy token",
  description: "Build runner token leaked in a workflow log; no personal data accessible.",
  severity: "high",
  state: "open",
  csfFunction: "detect",
  detectedAt: "2026-12-03T14:00:00Z",
  reportedAt: "2026-12-03T14:10:00Z",
  containedAt: null,
  resolvedAt: null,
  closedAt: null,
  ownerMemberId: "omar-haddad",
  owner: omar,
  ownerActive: true,
  reporterMemberId: "priya-shah",
  reporter: priya,
  affectedSystemsCount: 1,
  timelineCount: 1,
  openFollowUpCount: 0,
  engagementCount: 0,
  breach: null,
  createdAt: "2026-12-03T14:10:00Z",
  updatedAt: "2026-12-03T14:10:00Z",
};

const exerciseRecord: IncidentSummary = {
  id: "103",
  reference: "EX-0001",
  kind: "both",
  isExercise: true,
  title: "Q4 ransomware tabletop drill",
  description: "Scheduled cross-team tabletop drill for containment and notification handoffs.",
  severity: "high",
  state: "closed",
  csfFunction: "recover",
  detectedAt: "2026-11-20T09:00:00Z",
  reportedAt: "2026-11-20T09:05:00Z",
  containedAt: "2026-11-20T10:00:00Z",
  resolvedAt: "2026-11-20T11:30:00Z",
  closedAt: "2026-11-20T12:00:00Z",
  ownerMemberId: "priya-shah",
  owner: priya,
  ownerActive: true,
  reporterMemberId: "priya-shah",
  reporter: priya,
  affectedSystemsCount: 1,
  timelineCount: 3,
  openFollowUpCount: 0,
  engagementCount: 0,
  breach: {
    processingRole: "controller",
    awareAt: "2026-11-20T09:30:00Z",
    notificationDeadlineAt: "2026-11-23T09:30:00Z",
    clockState: "not_required",
    isLate: false,
    authorityNotificationDecision: "not_required",
    dataSubjectsNotificationDecision: "not_required",
    authorityNotifiedAt: null,
    dataSubjectsNotifiedAt: null,
    processorControllerInformedAt: null,
    restrictedFieldsRedacted: false,
  },
  createdAt: "2026-11-20T09:05:00Z",
  updatedAt: "2026-11-20T12:00:00Z",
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

const securityDetail: IncidentDetail = {
  ...securityIncident,
  affectedSystems: [{ id: "sys-3", kind: "service", name: "CI build pipeline" }],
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
      id: "tl-10",
      incidentId: "102",
      occurredAt: "2026-12-03T14:00:00Z",
      entryKind: "detection",
      csfFunction: "detect",
      summary: "Leaked token rotated",
      body: "Revoked runner token within 10 minutes of detection.",
      redacted: false,
      correctionOfEntryId: null,
      authorMemberId: "omar-haddad",
      author: omar,
      recordedAt: "2026-12-03T14:10:00Z",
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

test("separates exercises from real incident totals and persists mode and filters in the URL", async ({ page }) => {
  await mockSession(page, () => operator);
  const requests: URLSearchParams[] = [];

  await page.route(/\/api\/incidents(?:\?|$)/, (route) => {
    const params = new URL(route.request().url()).searchParams;
    requests.push(params);
    if (params.get("exercises") === "only") {
      return route.fulfill({ json: pagePayload(operator, [exerciseRecord], { total: 1 }) });
    }
    let items = [breachIncident, securityIncident];
    const states = (params.get("state") ?? "").split(",").filter(Boolean);
    const severities = (params.get("severity") ?? "").split(",").filter(Boolean);
    const kinds = (params.get("kind") ?? "").split(",").filter(Boolean);
    const needle = (params.get("search") ?? "").trim().toLowerCase();
    if (states.length > 0) items = items.filter((item) => states.includes(item.state));
    if (severities.length > 0) items = items.filter((item) => severities.includes(item.severity));
    if (kinds.length > 0) items = items.filter((item) => kinds.includes(item.kind));
    if (needle) items = items.filter((item) => item.title.toLowerCase().includes(needle) || item.reference.toLowerCase().includes(needle));
    return route.fulfill({ json: pagePayload(operator, items) });
  });

  await page.goto("/incidents");
  await expect(page.getByRole("heading", { name: "Incidents", exact: true, level: 1 })).toBeVisible();
  // Real incidents shown by default; exercise excluded from default list and summary count stays 2.
  await expect(page.getByRole("link", { name: breachIncident.title })).toBeVisible();
  await expect(page.getByRole("link", { name: securityIncident.title })).toBeVisible();
  await expect(page.getByRole("link", { name: exerciseRecord.title })).toHaveCount(0);

  // Switch to Exercises mode and verify URL persistence across reload.
  await page.getByRole("radio", { name: /Exercises/ }).click();
  await expect(page).toHaveURL(/mode=exercises/);
  await expect(page.getByRole("link", { name: exerciseRecord.title })).toBeVisible();
  await expect(page.getByRole("link", { name: breachIncident.title })).toHaveCount(0);

  await page.reload();
  await expect(page).toHaveURL(/mode=exercises/);
  await expect(page.getByRole("link", { name: exerciseRecord.title })).toBeVisible();

  // Direct filtered URL (open + high) sends exact query params and filters rows.
  await page.goto("/incidents?state=open&severity=high");
  await expect(page.getByRole("link", { name: securityIncident.title })).toBeVisible();
  await expect(page.getByRole("link", { name: breachIncident.title })).toHaveCount(0);
  const lastFiltered = requests.at(-1);
  expect(lastFiltered?.get("state")).toBe("open");
  expect(lastFiltered?.get("severity")).toBe("high");

  // Search persists in URL and filters rows; Clear filters resets.
  const searchBox = page.getByRole("searchbox", { name: "Search incidents" });
  await searchBox.fill("nonexistent-query");
  await expect(page).toHaveURL(/q=nonexistent-query/);
  await page.getByRole("button", { name: "Clear filters", exact: true }).click();
  await expect(page).toHaveURL(/\/incidents$/);
  await expect(page.getByRole("link", { name: breachIncident.title })).toBeVisible();
  await expect(page.getByRole("link", { name: securityIncident.title })).toBeVisible();
});

test("pages server-side by cursor and keeps loaded rows under the error banner on Retry", async ({ page }) => {
  await mockSession(page, () => operator);
  let failSecondPage = true;
  let secondPageAttempts = 0;

  await page.route(/\/api\/incidents(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    if (!before) {
      return route.fulfill({
        json: pagePayload(operator, [breachIncident], { total: 2, nextBefore: "cursor-page-2" }),
      });
    }
    secondPageAttempts += 1;
    if (failSecondPage) {
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    return route.fulfill({
      json: pagePayload(operator, [securityIncident], { total: 2, nextBefore: null }),
    });
  });

  await page.goto("/incidents");
  await expect(page.getByRole("link", { name: breachIncident.title })).toBeVisible();

  // Navigate to page 2 -> fails with 500 -> warning banner with Retry appears while page 1 row remains visible.
  await page.getByRole("navigation", { name: "Incident pages" }).getByRole("link", { name: /Next/i }).click();
  await expect(page).toHaveURL(/before=cursor-page-2/);
  const alert = page.getByRole("region", { name: "Recorded incidents" }).getByRole("alert");
  await expect(alert).toBeVisible();
  await expect(page.getByRole("link", { name: breachIncident.title })).toBeVisible();
  expect(secondPageAttempts).toBe(1);

  // Retry succeeds and shows page 2 row.
  failSecondPage = false;
  await page.getByRole("region", { name: "Recorded incidents" }).getByRole("button", { name: "Retry", exact: true }).click();
  await expect(page.getByRole("link", { name: securityIncident.title })).toBeVisible();
  await expect(alert).toHaveCount(0);
});

test("opens the side peek on desktop with J/K/Esc navigation and links directly to the record page on narrow viewports", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page, () => operator);
  await page.route(/\/api\/incidents(?:\?|$)/, (route) =>
    route.fulfill({ json: pagePayload(operator, [breachIncident, securityIncident]) }));
  await page.route("**/api/incidents/101", (route) =>
    route.fulfill({ json: { access: operator, asOf: "2026-12-04T12:00:00Z", settings, incident: breachDetail } }));
  await page.route("**/api/incidents/102", (route) =>
    route.fulfill({ json: { access: operator, asOf: "2026-12-04T12:00:00Z", settings, incident: securityDetail } }));

  const narrow = (page.viewportSize()?.width ?? 1440) < 640;
  await page.goto("/incidents");

  const firstLink = page.getByRole("link", { name: breachIncident.title, exact: true });
  await expect(firstLink).toBeVisible();

  if (narrow) {
    await expect(firstLink).toHaveAttribute("href", "/incidents/101");
    await firstLink.click();
    await expect(page).toHaveURL(/\/incidents\/101$/);
    await expect(page.getByRole("heading", { name: breachIncident.title, level: 1 })).toBeVisible();
    return;
  }

  await expect(firstLink).toHaveAttribute("href", /peek=incident%3A101/);
  await firstLink.click();
  await expect(page).toHaveURL(/peek=incident%3A101/);
  await expect(firstLink).toHaveAttribute("aria-current", "true");

  const dialog = page.getByRole("dialog", { name: breachIncident.title });
  await expect(dialog).toBeVisible();
  await expect(dialog.getByRole("link", { name: "Open full record", exact: true })).toHaveAttribute("href", "/incidents/101");
  await expect(dialog.getByRole("link", { name: "Breach assessment", exact: true })).toHaveAttribute("href", "/incidents/101?tab=breach");

  // Press J to advance to next incident in peek.
  await page.keyboard.press("j");
  await expect(page).toHaveURL(/peek=incident%3A102/);
  const secondDialog = page.getByRole("dialog", { name: securityIncident.title });
  await expect(secondDialog).toBeVisible();
  await expect(secondDialog.getByRole("link", { name: "Breach assessment", exact: true })).toHaveCount(0);

  // Press K to move back to previous incident.
  await page.keyboard.press("k");
  await expect(page).toHaveURL(/peek=incident%3A101/);
  await expect(page.getByRole("dialog", { name: breachIncident.title })).toBeVisible();

  // Press Escape to close peek and clear URL param.
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog", { name: breachIncident.title })).toHaveCount(0);
  await expect(page).toHaveURL(/\/incidents$/);
});

test("renders full incident record tabs, persists tab in URL, hides breach tab for security-only incidents, and completes follow-ups", async ({ page }) => {
  await mockSession(page, () => operator);
  let detailState = breachDetail;
  const activityPayload: IncidentActivityPage = {
    access: operator,
    events: [
      {
        id: "ev-1",
        kind: "incident_created",
        recordedAt: "2026-12-01T09:30:00Z",
        memberId: "priya-shah",
        member: priya,
        auditEngagementId: null,
        auditEngagementTitle: null,
      },
    ],
    nextBefore: null,
  };

  await page.route("**/api/incidents/101", (route) =>
    route.fulfill({ json: { access: operator, asOf: "2026-12-04T12:00:00Z", settings, incident: detailState } }));
  await page.route("**/api/incidents/101/activity*", (route) =>
    route.fulfill({ json: activityPayload }));
  await page.route("**/api/incidents/101/follow-ups/fu-1/complete", (route) => {
    const completed = {
      ...detailState.followUpItems[0]!,
      status: "completed" as const,
      completedAt: "2026-12-04T12:30:00Z",
      completedBy: priya,
      completionNote: "Added policy check in CI.",
    };
    detailState = { ...detailState, followUpItems: [completed], openFollowUpCount: 0 };
    return route.fulfill({ json: { access: operator, followUp: completed } });
  });
  await page.route("**/api/incidents/102", (route) =>
    route.fulfill({ json: { access: operator, asOf: "2026-12-04T12:00:00Z", settings, incident: securityDetail } }));
  await page.route("**/api/incidents/999", (route) =>
    route.fulfill({ status: 404, json: { error: "not_found" } }));

  await page.goto("/incidents/101?from=state%3Dinvestigating");
  await expect(page.getByRole("heading", { name: breachDetail.title, level: 1 })).toBeVisible();
  // Breadcrumb preserves register filters.
  await expect(page.getByRole("navigation", { name: "Incident navigation" }).getByRole("link", { name: "Incidents" }))
    .toHaveAttribute("href", "/incidents?state=investigating");
  // Server-computed 72h deadline instant is rendered inside <time dateTime>.
  await expect(page.locator('time[datetime="2026-12-04T10:00:00Z"]').first()).toBeVisible();
  // Append-only timeline has zero edit/delete buttons.
  const timeline = page.getByRole("list", { name: "Incident timeline" });
  await expect(timeline).toBeVisible();
  await expect(timeline.getByRole("button", { name: /edit|delete/i })).toHaveCount(0);

  // Switch to Breach assessment tab -> persists in URL across reload.
  await page.getByRole("tab", { name: "Breach assessment", exact: true }).click();
  await expect(page).toHaveURL(/\/incidents\/101\?.*tab=breach/);
  await expect(page.getByRole("list", { name: "GDPR Article 33 checklist" })).toBeVisible();
  await expect(page.getByRole("list", { name: "GDPR Article 34 checklist" })).toBeVisible();

  await page.reload();
  await expect(page.getByRole("tab", { name: "Breach assessment", exact: true })).toHaveAttribute("aria-selected", "true");

  // Switch to Details tab -> links with href + indented follow-up item completion.
  await page.getByRole("tab", { name: "Details", exact: true }).click();
  await expect(page).toHaveURL(/tab=details/);
  await expect(page.getByRole("link", { name: "Customer exports storage" })).toHaveAttribute("href", "/settings/program-scope?entry=sys-1");
  await expect(page.getByRole("link", { name: "Restrict public storage access" })).toHaveAttribute("href", "/controls?control=ctl-12");
  await expect(page.getByRole("link", { name: "Misconfigured cloud bucket" })).toHaveAttribute("href", "/risk-register?risk=risk-4");

  await page.getByRole("button", { name: "More actions for Add static check blocking public S3 policies" }).click();
  await page.getByRole("menuitem", { name: "Mark completed", exact: true }).click();
  const completeDialog = page.getByRole("dialog", { name: "Complete follow-up item" });
  await completeDialog.getByRole("textbox", { name: /^Completion note/ }).fill("Added policy check in CI.");
  await completeDialog.getByRole("button", { name: "Mark completed", exact: true }).click();
  await expect(completeDialog).toHaveCount(0);
  await expect(page.getByText("Added policy check in CI.")).toBeVisible();

  // Switch to Activity tab -> loads activity table.
  await page.getByRole("tab", { name: "Activity", exact: true }).click();
  await expect(page).toHaveURL(/tab=activity/);
  await expect(page.getByRole("table", { name: "Incident activity" })).toBeVisible();

  // Security-only incident has NO Breach assessment tab even if ?tab=breach is in URL.
  await page.goto("/incidents/102?tab=breach");
  await expect(page.getByRole("heading", { name: securityDetail.title, level: 1 })).toBeVisible();
  await expect(page.getByRole("tab", { name: "Breach assessment", exact: true })).toHaveCount(0);
  await expect(page.getByRole("tab", { name: /^Timeline/ })).toHaveAttribute("aria-selected", "true");

  // Missing / cross-workspace incident renders not-found empty state with link back.
  await page.goto("/incidents/999");
  await expect(page.getByRole("heading", { name: "Incident not found", level: 1 })).toBeVisible();
  await expect(page.getByRole("link", { name: "Back to incidents", exact: true })).toHaveAttribute("href", "/incidents");

  // Legacy ?view=incidents&incident=101&tab=breach link redirects cleanly to /incidents/101?tab=breach.
  await page.goto("/?view=incidents&incident=101&tab=breach");
  await expect(page).toHaveURL(/\/incidents\/101\?tab=breach$/);
  await expect(page.getByRole("tab", { name: "Breach assessment", exact: true })).toHaveAttribute("aria-selected", "true");
});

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

test("breach assessment tab renders phased update references and breach type for processor role", async ({ page }) => {
  const processorBreachDetail: IncidentDetail = {
    ...breachDetail,
    breach: breachDetail.breach
      ? {
        ...breachDetail.breach,
        processingRole: "processor",
        processorControllerInformedAt: "2026-12-01T11:00:00Z",
        restrictedFieldsRedacted: false,
      }
      : null,
    breachAssessment: breachDetail.breachAssessment
      ? {
        ...breachDetail.breachAssessment,
        processingRole: "processor",
        processorControllerInformedAt: "2026-12-01T11:00:00Z",
        breachTypes: ["confidentiality", "integrity"],
        phasedUpdateRefs: ["DPA-PHASE-2", "DPA-PHASE-3"],
        restrictedFieldsRedacted: false,
      }
      : null,
  };

  const redactedProcessorBreachDetail: IncidentDetail = {
    ...redactedBreachDetail,
    breach: redactedBreachDetail.breach
      ? {
        ...redactedBreachDetail.breach,
        processingRole: "processor",
        processorControllerInformedAt: "2026-12-01T11:00:00Z",
        restrictedFieldsRedacted: true,
      }
      : null,
    breachAssessment: redactedBreachDetail.breachAssessment
      ? {
        ...redactedBreachDetail.breachAssessment,
        processingRole: "processor",
        processorControllerInformedAt: "2026-12-01T11:00:00Z",
        breachTypes: ["confidentiality", "integrity"],
        phasedUpdateRefs: [],
        restrictedFieldsRedacted: true,
      }
      : null,
  };

  await mockSession(page, () => operator);
  await page.route("**/api/incidents/101", (route) =>
    route.fulfill({ json: { access: operator, asOf: "2026-12-04T12:00:00Z", settings, incident: processorBreachDetail } }));

  await page.goto("/incidents/101?tab=breach");
  const panel = page.getByRole("tabpanel", { name: "Breach assessment" });
  await expect(panel).toBeVisible();
  await expect(panel.locator('time[datetime="2026-12-01T11:00:00Z"]')).toBeVisible();
  await expect(panel.getByText("Confidentiality, Integrity")).toBeVisible();
  await expect(panel.getByText(/DPA-PHASE-2/)).toBeVisible();
  await expect(panel.getByText(/DPA-PHASE-3/)).toBeVisible();

  await page.unrouteAll();
  await mockSession(page, () => reviewer);
  await page.route("**/api/incidents/101", (route) =>
    route.fulfill({ json: { access: reviewer, asOf: "2026-12-04T12:00:00Z", settings, incident: redactedProcessorBreachDetail } }));

  await page.goto("/incidents/101?tab=breach");
  const redactedPanel = page.getByRole("tabpanel", { name: "Breach assessment" });
  await expect(redactedPanel).toBeVisible();
  await expect(redactedPanel.getByText("Confidentiality, Integrity")).toBeVisible();
  await expect(redactedPanel.getByText(/DPA-PHASE-2/)).toHaveCount(0);
  await expect(redactedPanel.getByText(/DPA-PHASE-3/)).toHaveCount(0);
});

test("row-menu Close incident surfaces a retryable error on load failure and does not lock out side peek", async ({ page }) => {
  await mockSession(page, () => operator);
  let failSecurityDetail = true;

  await page.route(/\/api\/incidents(?:\?|$)/, (route) =>
    route.fulfill({ json: pagePayload(operator, [breachIncident, securityIncident]) }));
  await page.route("**/api/incidents/101", (route) =>
    route.fulfill({ json: { access: operator, asOf: "2026-12-04T12:00:00Z", settings, incident: breachDetail } }));
  await page.route("**/api/incidents/102", (route) => {
    if (failSecurityDetail) {
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    return route.fulfill({ json: { access: operator, asOf: "2026-12-04T12:00:00Z", settings, incident: securityDetail } });
  });

  await page.goto("/incidents");
  await expect(page.getByRole("link", { name: securityIncident.title })).toBeVisible();

  // Trigger Close incident from row menu while detail endpoint fails with 500.
  await page.getByRole("button", { name: `More actions for ${securityIncident.title}` }).click();
  await page.getByRole("menuitem", { name: "Close incident", exact: true }).click();

  const errorDrawer = page.getByRole("dialog", { name: "Close incident", exact: true });
  await expect(errorDrawer).toBeVisible();
  await expect(errorDrawer.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  await expect(errorDrawer.getByRole("button", { name: "Retry", exact: true })).toBeVisible();

  // Closing the failed drawer does not lock out opening side peek for another row.
  await page.keyboard.press("Escape");
  await expect(errorDrawer).toHaveCount(0);
  await page.getByRole("link", { name: breachIncident.title, exact: true }).click();
  const peekDialog = page.getByRole("dialog", { name: breachIncident.title });
  await expect(peekDialog).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(peekDialog).toHaveCount(0);

  // Re-opening Close incident and clicking Retry loads the close form once the API succeeds.
  await page.getByRole("button", { name: `More actions for ${securityIncident.title}` }).click();
  await page.getByRole("menuitem", { name: "Close incident", exact: true }).click();
  const retryDrawer = page.getByRole("dialog", { name: "Close incident", exact: true });
  await expect(retryDrawer.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  failSecurityDetail = false;
  await retryDrawer.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(retryDrawer.getByRole("textbox", { name: /^Root cause/ })).toBeVisible();
});
