import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type {
  DataSubjectRequestPage,
  DataSubjectRequestSummary,
  DsrPeriodExport,
} from "../src/data-subject-requests/types";
import type { components } from "../src/generated/schema";
import type { IncidentDetail, IncidentSettings } from "../src/incidents/types";
import type { ScopeRegisterEntry } from "../src/program-scope/transport";
import { waitForFiniteAnimations } from "./support/animations";
import {
  check,
  engagementRecord,
  mockOperatorWorld,
  northwindWorld,
  operator,
  reviewerRecord,
} from "./support/auditTeamMocks";
import { discardDialog } from "./support/discard";
import { person } from "./support/people";

type Schemas = components["schemas"];

const scopeEntry: ScopeRegisterEntry = {
  id: "22",
  kind: "environment",
  name: "Production",
  description: "Customer-facing deployments.",
  createdAt: "2026-12-01T10:11:12Z",
  createdByMemberId: operator.memberId,
  createdBy: person(operator.memberId, "Ilker Yoru"),
  revision: 1,
  revisedAt: "2026-12-01T10:11:12Z",
  revisedByMemberId: operator.memberId,
  revisedBy: person(operator.memberId, "Ilker Yoru"),
  status: "active",
  latestPeriodId: "7",
  inScopeFrom: "2026-01-01",
  retiredOn: null,
  linkedControls: 1,
  linkedRisks: 0,
};

const fullOperator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
  presets: ["compliance_manager"],
  capabilities: [
    { capability: "privacy", reach: "workspace" },
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
  ],
};

const priyaPerson = person("priya-shah", "Priya Shah");

async function setupRoutes(page: Page) {
  const world = northwindWorld();
  world.engagements = [
    engagementRecord({
      id: "eng-1",
      state: "released",
      releasedAt: "2026-12-02T09:00:00Z",
    }),
  ];
  world.reviewers["eng-1"] = [reviewerRecord("priya-shah", "Priya Shah", { lead: true })];

  await mockOperatorWorld(page, world);
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/audit-engagements/eng-1/exports*", (route) =>
    route.fulfill({
      json: { access: operator, signingConfigured: false, signingFingerprint: null, exports: [], nextAfter: null },
    }));
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, entries: [scopeEntry], nextBefore: null } }));
  await page.route("**/api/program/scope/22", (route) =>
    route.fulfill({
      json: {
        access: operator,
        entry: scopeEntry,
        periods: [{
          id: "7",
          inScopeFrom: scopeEntry.inScopeFrom,
          enteredAt: scopeEntry.createdAt,
          enteredByMemberId: operator.memberId,
          enteredBy: scopeEntry.createdBy,
          entryReason: null,
          retiredOn: null,
          retiredAt: null,
          retiredByMemberId: null,
          retiredBy: null,
          retirementReason: null,
        }],
      },
    }));
  await page.route("**/api/program/scope/22/revisions", (route) =>
    route.fulfill({
      json: {
        access: operator,
        revisions: [{
          revision: 1,
          name: scopeEntry.name,
          description: scopeEntry.description,
          revisedAt: scopeEntry.createdAt,
          revisedByMemberId: operator.memberId,
          revisedBy: scopeEntry.createdBy,
        }],
        nextBefore: null,
      },
    }));
  await page.route("**/api/program/scope/22/open-work", (route) =>
    route.fulfill({ json: { access: operator, evidenceRequests: [], openEvidenceRequests: 0 } }));
}

async function openRetireScopeDialog(page: Page) {
  const peek = page.getByRole("dialog", { name: scopeEntry.name, exact: true });
  await expect(peek).toBeVisible();
  await peek.getByRole("button", { name: `More actions for ${scopeEntry.name}` }).click();
  await page.getByRole("menuitem", { name: /Retire entry/ }).click();
  const dialog = page.getByRole("dialog", { name: `Retire ${scopeEntry.name}?` });
  await expect(dialog).toBeVisible();
  await waitForFiniteAnimations(page);
  return dialog;
}

test(
  "FormDialog and ReasonDialog confirm before discarding edits, single-choice dialogs close directly, and closed ConfirmDialogs leave no dangling ARIA references",
  async ({ page }) => {
    await setupRoutes(page);
    const discard = discardDialog(page);

    // 1. FormDialog (RetireScopeDialog): untouched closes directly; typed text asks on Escape and Cancel.
    await page.goto("/settings/program-scope?entry=22");
    const untouchedRetire = await openRetireScopeDialog(page);
    await page.keyboard.press("Escape");
    await expect(untouchedRetire).toBeHidden();
    await expect(discard).toHaveCount(0);

    const retireDialog = await openRetireScopeDialog(page);
    const retireReason = retireDialog.getByRole("textbox", { name: /^Reason/ });
    await retireReason.fill("Decommissioned after migrating cluster.");
    await page.keyboard.press("Escape");
    await expect(discard).toBeVisible();

    // Open ConfirmDialog links valid live title and description elements.
    const openAlertRefs = await discard.evaluate((el) => {
      const lb = el.getAttribute("aria-labelledby");
      const db = el.getAttribute("aria-describedby");
      return {
        labelledbyOk: Boolean(lb && document.getElementById(lb)),
        describedbyOk: Boolean(db && document.getElementById(db)),
      };
    });
    expect(openAlertRefs).toEqual({ labelledbyOk: true, describedbyOk: true });

    await discard.getByRole("button", { name: "Keep editing", exact: true }).click();
    await expect(discard).toBeHidden();
    await expect(retireDialog).toBeVisible();
    await expect(retireReason).toHaveValue("Decommissioned after migrating cluster.");

    // Cancel button in RetireScopeDialog also routes through the dirty-close guard.
    await retireDialog.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(discard).toBeVisible();
    await discard.getByRole("button", { name: "Keep editing", exact: true }).click();
    await expect(discard).toBeHidden();
    await expect(retireReason).toHaveValue("Decommissioned after migrating cluster.");

    await page.keyboard.press("Escape");
    await expect(discard).toBeVisible();
    await discard.getByRole("button", { name: "Discard changes", exact: true }).click();
    await expect(retireDialog).toBeHidden();
    await expect(discard).toHaveCount(0);

    // Reopening starts clean and closes immediately on Escape.
    const reopenedRetire = await openRetireScopeDialog(page);
    await page.keyboard.press("Escape");
    await expect(reopenedRetire).toBeHidden();
    await expect(discard).toHaveCount(0);

    // 2. ReasonDialog (Withdraw access on an audit engagement): asks on Escape, Keep editing preserves text, Discard closes.
    await page.goto("/audits/engagements?engagement=eng-1&section=evidence");
    await page.getByRole("button", { name: `More actions for ${check.title}` }).click();
    await page.getByRole("menuitem", { name: "Withdraw access", exact: true }).click();
    const withdrawDialog = page.getByRole("dialog", { name: `Withdraw "${check.title}"?` });
    await expect(withdrawDialog).toBeVisible();
    await waitForFiniteAnimations(page);

    const withdrawReason = withdrawDialog.getByRole("textbox", { name: /^Reason/ });
    await withdrawReason.fill("Superseded by refreshed approval capture.");
    await page.keyboard.press("Escape");
    await expect(discard).toBeVisible();
    await discard.getByRole("button", { name: "Keep editing", exact: true }).click();
    await expect(discard).toBeHidden();
    await expect(withdrawDialog).toBeVisible();
    await expect(withdrawReason).toHaveValue("Superseded by refreshed approval capture.");

    await page.keyboard.press("Escape");
    await expect(discard).toBeVisible();
    await discard.getByRole("button", { name: "Discard changes", exact: true }).click();
    await expect(withdrawDialog).toBeHidden();
    await expect(discard).toHaveCount(0);

    // 3. Single-choice FormDialog (Change role): changing the choice closes directly on Escape without asking.
    await page.goto("/settings/members");
    await page.getByRole("button", { name: "Actions for Priya Shah" }).click();
    await page.getByRole("menuitem", { name: "Change role", exact: true }).click();
    const roleDialog = page.getByRole("dialog", { name: "Change role for Priya Shah" });
    await expect(roleDialog).toBeVisible();
    await waitForFiniteAnimations(page);

    await roleDialog.getByRole("combobox", { name: /^New role/ }).click();
    await page.getByRole("option", { name: "Operator", exact: true }).click();
    await page.keyboard.press("Escape");
    await expect(roleDialog).toBeHidden();
    await expect(discard).toHaveCount(0);

    // 4. Closed ConfirmDialogs leave no dangling aria-labelledby or aria-describedby IDREFs.
    await page.goto("/evidence");
    await expect(page.getByRole("heading", { level: 1, name: "Evidence", exact: true })).toBeVisible();
    const closedAlertState = await page.evaluate(() => {
      const closed = Array.from(document.querySelectorAll('dialog[role="alertdialog"]:not([open])'));
      const dangling = closed.flatMap((el) => {
        const bad: string[] = [];
        for (const attr of ["aria-labelledby", "aria-describedby"] as const) {
          const id = el.getAttribute(attr);
          if (id && !document.getElementById(id)) {
            bad.push(`${attr}=${id}`);
          }
        }
        return bad;
      });
      return { closedCount: closed.length, dangling };
    });
    expect(closedAlertState.closedCount).toBeGreaterThan(0);
    expect(closedAlertState.dangling).toEqual([]);
  },
);

async function setupEdgeCaseRoutes(page: Page) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: fullOperator }));

  // 482-1: Persistent dialog with DateField (DsrExportDialog).
  const dsrRow: DataSubjectRequestSummary = {
    id: "101",
    requesterRef: "DSR-2026-001",
    receivedOn: "2026-11-01",
    intakeChannel: "email",
    processingRole: "controller",
    requesterType: "customer_user",
    requestTypes: ["access"],
    summary: "Copy of account profile and billing history.",
    ownerMemberId: priyaPerson.id,
    owner: priyaPerson,
    identityVerificationStatus: "verified",
    initialDueOn: "2026-12-01",
    effectiveDueOn: "2026-12-01",
    extensionApplied: false,
    extensionMonths: 0,
    clockPaused: false,
    totalPausedDays: 0,
    queueState: "overdue",
    outcome: null,
    respondedOn: null,
    answeredLate: false,
    closedAt: null,
    anonymisedAt: null,
    art19Applicable: false,
    art19NoticeStatus: "not_applicable",
    createdAt: "2026-11-01T09:00:00Z",
    updatedAt: "2026-11-02T10:00:00Z",
  };
  const dsrPage: DataSubjectRequestPage = {
    access: fullOperator,
    canReadRequesterDetails: true,
    canManage: true,
    settings: { dueSoonDays: 7, retentionDays: 365, updatedAt: null },
    counts: {
      total: 1,
      open: 1,
      onTrack: 0,
      dueSoon: 0,
      overdue: 1,
      closedOnTime: 0,
      closedLate: 0,
      eligibleForRetention: 0,
    },
    requests: [dsrRow],
    total: 1,
    nextBefore: null,
  };
  const dsrExportReply: Omit<DsrPeriodExport, "fileName" | "rawJson"> = {
    formatVersion: 1,
    pseudonymisedOnly: true,
    workspaceId: "northwind",
    periodFrom: "2026-11-01",
    periodUntil: "2026-11-01",
    exportedAt: "2026-12-06T12:00:00Z",
    timelinessSummary: {
      totalReceived: 1,
      closedTotal: 0,
      closedOnTime: 0,
      closedLate: 0,
      openOnTrack: 0,
      openDueSoon: 0,
      openOverdue: 1,
      extendedCount: 0,
      pausedCount: 0,
      anonymisedCount: 0,
      onTimeRatePercent: 0,
    },
    rows: [
      {
        id: "101",
        requesterRef: "DSR-2026-001",
        receivedOn: "2026-11-01",
        intakeChannel: "email",
        processingRole: "controller",
        requesterType: "customer_user",
        requestTypes: ["access"],
        identityVerificationStatus: "verified",
        initialDueOn: "2026-12-01",
        effectiveDueOn: "2026-12-01",
        extendedDueOn: null,
        extensionMonths: 0,
        extensionNotifiedOn: null,
        totalPausedDays: 0,
        queueState: "overdue",
        outcome: null,
        respondedOn: null,
        answeredLate: false,
        anonymisedAt: null,
        art19Applicable: false,
        art19NoticeStatus: "not_applicable",
        responseEvidenceRef: null,
      },
    ],
  };
  let exportAttempt = 0;
  await page.route(/\/api\/data-subject-requests(?:\?|$)/, (route) => route.fulfill({ json: dsrPage }));
  await page.route("**/api/data-subject-requests/export", (route) => {
    exportAttempt += 1;
    if (exportAttempt === 1) {
      return route.fulfill({
        status: 500,
        json: { error: "internal_error", message: "Export service unavailable." },
      });
    }
    return route.fulfill({
      status: 200,
      headers: {
        "content-type": "application/json",
        "content-disposition": 'attachment; filename="dsr-q4-2026.json"',
      },
      json: dsrExportReply,
    });
  });

  // 482-2: Searchable MultiSelector as the sole field (Add members to Engineering).
  const policyRevision: Schemas["PolicyRevision"] = {
    policyId: "49",
    revision: 2,
    title: "Acceptable use policy",
    content: "Protect workspace credentials.",
    createdAt: "2026-11-01T08:00:00Z",
    createdByMemberId: fullOperator.memberId,
    createdBy: priyaPerson,
    state: "in_force",
    change: { class: "material", reason: "Updated reporting window." },
    submission: {
      submittedAt: "2026-11-01T08:30:00Z",
      submittedByMemberId: fullOperator.memberId,
      submittedBy: priyaPerson,
    },
    review: {
      decision: "approved",
      reason: "Approved.",
      reviewedAt: "2026-11-01T09:00:00Z",
      reviewedByMemberId: "marcus-lee",
      reviewedBy: person("marcus-lee", "Marcus Lee"),
      singleOperator: false,
    },
    publication: {
      publishedAt: "2026-11-01T09:00:00Z",
      publishedByMemberId: "marcus-lee",
      publishedBy: person("marcus-lee", "Marcus Lee"),
      effectiveFrom: "2026-11-01",
      nextReviewOn: "2027-11-01",
      supersedesRevision: 1,
      approvalRecorded: true,
    },
  };
  const policySummary: Schemas["PolicySummary"] = {
    id: "49",
    title: "Acceptable use policy",
    currentRevision: 2,
    currentState: "in_force",
    latestPublishedRevision: 2,
    lastPublishedAt: "2026-11-01T09:00:00Z",
    createdAt: "2026-01-15T09:00:00Z",
    createdByMemberId: fullOperator.memberId,
    createdBy: priyaPerson,
    ownerMemberId: fullOperator.memberId,
    owner: priyaPerson,
    reviewIntervalMonths: 12,
    inForceRevision: 2,
    effectiveFrom: "2026-11-01",
    nextReviewOn: "2027-11-01",
    reviewDue: false,
    retiredAt: null,
  };
  const emptyEngineeringGroup: Schemas["PolicyAudienceGroup"] = {
    id: "301",
    name: "Engineering",
    description: "Platform and product engineers",
    createdAt: "2026-01-10T09:00:00Z",
    createdByMemberId: fullOperator.memberId,
    memberCount: 0,
    members: [],
  };
  const onePagePeople: Schemas["PolicyDirectoryPerson"][] = [
    {
      id: "501",
      memberId: "marco-alvarez",
      memberRole: "participant",
      externalRef: "hr-501",
      displayName: "Marco Alvarez",
      email: "marco@northwind.example",
      department: "Engineering",
      active: true,
      joinedOn: "2025-03-01",
      leftOn: null,
      leftAt: null,
      groups: [],
      activeWorkspaceExclusion: null,
    },
    {
      id: "502",
      memberId: "elena-rostova",
      memberRole: "participant",
      externalRef: "hr-502",
      displayName: "Elena Rostova",
      email: "elena@northwind.example",
      department: "Engineering",
      active: true,
      joinedOn: "2025-04-01",
      leftOn: null,
      leftAt: null,
      groups: [],
      activeWorkspaceExclusion: null,
    },
  ];
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: fullOperator, policies: [policySummary], nextBefore: null } }));
  await page.route(/\/api\/program\/policies\/required(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: fullOperator, required: [], nextAfter: null } }));
  await page.route("**/api/program/policies/49", (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
        policy: policySummary,
        currentRevision: policyRevision,
        lastPublishedRevision: policyRevision,
        inForceRevision: policyRevision,
      },
    }));
  await page.route(/\/api\/program\/policies\/49\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: fullOperator, controls: [], nextAfter: null } }));
  await page.route(/\/api\/program\/policies\/49\/revisions(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: fullOperator, revisions: [policyRevision], nextBefore: null } }));
  await page.route(/\/api\/program\/policy-audience\/groups(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: fullOperator, groups: [emptyEngineeringGroup], nextBefore: null } }));
  await page.route(/\/api\/program\/policy-audience\/people(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: fullOperator, people: onePagePeople, nextBefore: null } }));
  await page.route(/\/api\/program\/policy-audience\/exclusions(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: fullOperator, exclusions: [], nextBefore: null } }));

  // 482-3: Pagination and remounted Selector inside Pin to audit engagement.
  const incidentSettings: IncidentSettings = {
    breachDueSoonHours: null,
    severityTiers: [
      {
        severity: "high",
        code: "sev-2",
        label: "High",
        criteria: "Single account compromise.",
        initialResponseSlaMinutes: null,
      },
    ],
    art33Checklist: [],
    art34Checklist: [],
  };
  const incidentDetail: IncidentDetail = {
    id: "201",
    reference: "INC-0010",
    kind: "security",
    isExercise: false,
    title: "Compromised build token",
    description: "CI deploy token leaked in build log.",
    severity: "high",
    state: "open",
    csfFunction: "detect",
    detectedAt: "2026-12-03T14:00:00Z",
    reportedAt: "2026-12-03T14:10:00Z",
    containedAt: null,
    resolvedAt: null,
    closedAt: null,
    ownerMemberId: fullOperator.memberId,
    owner: priyaPerson,
    ownerActive: true,
    reporterMemberId: fullOperator.memberId,
    reporter: priyaPerson,
    affectedSystemsCount: 1,
    timelineCount: 0,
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
    timeline: [],
    timelineNextBefore: null,
    createdBy: priyaPerson,
    updatedBy: priyaPerson,
  };
  await page.route(/\/api\/incidents\/201$/, (route) =>
    route.fulfill({ json: { access: fullOperator, asOf: "2026-12-06T12:00:00Z", settings: incidentSettings, incident: incidentDetail } }));
  await page.route(/\/api\/audit-engagements(?:\?.*)?$/, (route) => {
    const url = new URL(route.request().url());
    const after = url.searchParams.get("after");
    if (after === "cursor-2") {
      return route.fulfill({
        json: {
          access: fullOperator,
          nextAfter: null,
          engagements: [
            engagementRecord({
              id: "eng-2",
              title: "ISO 27001 Surveillance 2026",
              state: "in_review",
              releasedAt: "2026-11-15T09:00:00Z",
            }),
          ],
        },
      });
    }
    return route.fulfill({
      json: {
        access: fullOperator,
        nextAfter: "cursor-2",
        engagements: [
          engagementRecord({
            id: "eng-1",
            title: "SOC 2 Type II 2026",
            state: "in_review",
            releasedAt: "2026-11-01T09:00:00Z",
          }),
        ],
      },
    });
  });
}

test(
  "FormDialog resets cleanly after persistent DateField submit, guards searchable MultiSelector edits, and ignores non-editing pagination",
  async ({ page }) => {
    await setupEdgeCaseRoutes(page);
    const discard = discardDialog(page);

    // 1. Persistent dialog with DateField (482-1): failed submit keeps dirty state; successful submit resets cleanly.
    await page.goto("/data-subject-requests");
    await page.getByRole("button", { name: "Export", exact: true }).click();
    const exportDialog = page.getByRole("dialog", { name: "Export data subject requests" });
    await expect(exportDialog).toBeVisible();
    await waitForFiniteAnimations(page);

    await exportDialog.getByLabel(/^Period start \(UTC\)/).fill("2026-11-01");
    await exportDialog.getByLabel(/^Period end \(UTC\)/).fill("2026-11-01");

    // Failed submit renders a real error alert banner and must preserve unsaved edits.
    await exportDialog.getByRole("button", { name: "Export pseudonymised log", exact: true }).click();
    await expect(exportDialog.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
    await exportDialog.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(discard).toBeVisible();
    await discard.getByRole("button", { name: "Keep editing", exact: true }).click();
    await expect(discard).toBeHidden();

    // Successful submit keeps the dialog open with a receipt; empty DateField live regions must not block clean close.
    await exportDialog.getByRole("button", { name: "Export pseudonymised log", exact: true }).click();
    await expect(exportDialog).toContainText("dsr-q4-2026.json");
    await exportDialog.getByRole("button", { name: "Close", exact: true }).filter({ hasText: "Close" }).click();
    await expect(exportDialog).toBeHidden();
    await expect(discard).toHaveCount(0);

    // 2. Searchable MultiSelector as the sole field (482-2): selecting people prompts before discard; clearing returns clean.
    await page.goto("/policies?policy=49");
    await page.getByRole("button", { name: "More policy actions", exact: true }).click();
    await page.getByRole("menuitem", { name: "Audience directory & exclusions" }).click();
    const dirDrawer = page.getByRole("dialog", { name: "Audience directory & exclusions" });
    await expect(dirDrawer).toBeVisible();
    await waitForFiniteAnimations(page);

    async function openAddMembersDialog() {
      await dirDrawer.getByRole("button", { name: "Add members", exact: true }).click();
      const dialog = page.getByRole("dialog", { name: "Add members to Engineering" });
      await expect(dialog).toBeVisible();
      await waitForFiniteAnimations(page);
      return dialog;
    }

    const untouchedAddMembers = await openAddMembersDialog();
    await page.keyboard.press("Escape");
    await expect(untouchedAddMembers).toBeHidden();
    await expect(discard).toHaveCount(0);

    const addMembersDialog = await openAddMembersDialog();
    const peopleTrigger = addMembersDialog.getByRole("button", { name: /^People to add/ });
    await expect(peopleTrigger).toBeEnabled();
    await peopleTrigger.click();
    await page.getByRole("option", { name: /Elena Rostova/ }).click();
    await page.getByRole("option", { name: /Marco Alvarez/ }).click();
    await page.keyboard.press("Escape"); // closes the MultiSelector popover
    await expect(peopleTrigger).toHaveAttribute("aria-expanded", "false");

    await page.keyboard.press("Escape");
    await expect(discard).toBeVisible();
    await discard.getByRole("button", { name: "Keep editing", exact: true }).click();
    await expect(discard).toBeHidden();

    // Clearing all selections returns the MultiSelector to its initial state so closing no longer prompts.
    await addMembersDialog.getByRole("button", { name: /Clear/ }).click();
    await page.keyboard.press("Escape");
    await expect(addMembersDialog).toBeHidden();
    await expect(discard).toHaveCount(0);

    // Selecting again and confirming Discard closes cleanly.
    const addMembersAgain = await openAddMembersDialog();
    const peopleTriggerAgain = addMembersAgain.getByRole("button", { name: /^People to add/ });
    await peopleTriggerAgain.click();
    await page.getByRole("option", { name: /Elena Rostova/ }).click();
    await page.keyboard.press("Escape");
    await expect(peopleTriggerAgain).toHaveAttribute("aria-expanded", "false");
    await addMembersAgain.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(discard).toBeVisible();
    await discard.getByRole("button", { name: "Discard changes", exact: true }).click();
    await expect(addMembersAgain).toBeHidden();
    await expect(discard).toHaveCount(0);

    // 3. Paging and remounted Selector inside a dialog (482-3): untouched or reverted paging stays clean, page-2 edits prompt.
    await page.goto("/incidents/201?tab=details");

    async function openPinDialog() {
      await page.getByRole("button", { name: "More actions for Compromised build token" }).click();
      await page.getByRole("menuitem", { name: "Pin to engagement" }).click();
      const dialog = page.getByRole("dialog", { name: "Pin to audit engagement", exact: true });
      await expect(dialog).toBeVisible();
      await expect(dialog.getByRole("combobox", { name: /^Audit engagement/ })).toBeVisible();
      await waitForFiniteAnimations(page);
      return dialog;
    }

    // 3a. Untouched pagination remounts Selector and must still close directly.
    const pagedUntouched = await openPinDialog();
    await pagedUntouched
      .getByRole("navigation", { name: "Audit engagement pages" })
      .getByRole("button", { name: "Go to next page" })
      .click();
    await expect(pagedUntouched.getByRole("combobox", { name: /^Audit engagement/ })).toBeVisible();
    await expect(
      pagedUntouched
        .getByRole("navigation", { name: "Audit engagement pages" })
        .getByRole("button", { name: "Go to previous page" }),
    ).toBeEnabled();
    await page.keyboard.press("Escape");
    await expect(pagedUntouched).toBeHidden();
    await expect(discard).toHaveCount(0);

    // 3b. Reverting a field edit and then paging must also stay clean.
    const pagedReverted = await openPinDialog();
    const redactBox = pagedReverted.getByRole("checkbox", { name: /Redact restricted breach fields/ });
    await redactBox.uncheck();
    await redactBox.check();
    await pagedReverted
      .getByRole("navigation", { name: "Audit engagement pages" })
      .getByRole("button", { name: "Go to next page" })
      .click();
    await expect(pagedReverted.getByRole("combobox", { name: /^Audit engagement/ })).toBeVisible();
    await expect(
      pagedReverted
        .getByRole("navigation", { name: "Audit engagement pages" })
        .getByRole("button", { name: "Go to previous page" }),
    ).toBeEnabled();
    await page.keyboard.press("Escape");
    await expect(pagedReverted).toBeHidden();
    await expect(discard).toHaveCount(0);

    // 3c. Selecting an engagement on page 2 is still guarded as an unsaved edit.
    const pagedEdited = await openPinDialog();
    await pagedEdited
      .getByRole("navigation", { name: "Audit engagement pages" })
      .getByRole("button", { name: "Go to next page" })
      .click();
    const engagementCombo = pagedEdited.getByRole("combobox", { name: /^Audit engagement/ });
    await expect(engagementCombo).toBeVisible();
    await expect(
      pagedEdited
        .getByRole("navigation", { name: "Audit engagement pages" })
        .getByRole("button", { name: "Go to previous page" }),
    ).toBeEnabled();
    await engagementCombo.click();
    await page.getByRole("option", { name: /ISO 27001 Surveillance 2026/ }).click();
    await page.keyboard.press("Escape");
    await expect(discard).toBeVisible();
    await discard.getByRole("button", { name: "Discard changes", exact: true }).click();
    await expect(pagedEdited).toBeHidden();
    await expect(discard).toHaveCount(0);
  },
);

test(
  "FormDialog ignores bottom-sheet search input at narrow touch viewports and prompts once a value is picked",
  async ({ browser, baseURL }) => {
    const context = await browser.newContext({
      baseURL,
      viewport: { width: 360, height: 800 },
      hasTouch: true,
    });
    const page = await context.newPage();
    try {
      await setupEdgeCaseRoutes(page);
      const discard = discardDialog(page);

      await page.goto("/policies?policy=49");
      expect(await page.evaluate(() => window.matchMedia("(pointer: coarse)").matches)).toBe(true);

      await page.getByRole("button", { name: "More policy actions", exact: true }).click();
      await page.getByRole("menuitem", { name: "Audience directory & exclusions" }).click();
      const dirDrawer = page.getByRole("dialog", { name: "Audience directory & exclusions" });
      await expect(dirDrawer).toBeVisible();
      await waitForFiniteAnimations(page);

      async function openAddMembersDialog() {
        await dirDrawer.getByRole("button", { name: "Add members", exact: true }).click();
        const dialog = page.getByRole("dialog", { name: "Add members to Engineering" });
        await expect(dialog).toBeVisible();
        await waitForFiniteAnimations(page);
        return dialog;
      }

      // 1. Typing in the bottom-sheet search alone must not mark the FormDialog dirty.
      const searchOnlyDialog = await openAddMembersDialog();
      const searchOnlyTrigger = searchOnlyDialog.getByRole("button", { name: /^People to add/ });
      await expect(searchOnlyTrigger).toBeEnabled();
      await expect(searchOnlyTrigger).toHaveAttribute("aria-haspopup", "dialog");
      await searchOnlyTrigger.click();

      const sheet = page.getByRole("dialog", { name: "People to add", exact: true });
      await expect(sheet).toBeVisible();
      await waitForFiniteAnimations(page);
      const searchInput = sheet.getByRole("combobox", { name: "Search options" });
      await expect(searchInput).toBeVisible();
      await searchInput.fill("Elena");
      await expect(sheet.getByRole("option", { name: /Elena Rostova/ })).toBeVisible();

      // Dismiss the bottom sheet without picking a value; FormDialog stays clean and closes directly.
      await page.keyboard.press("Escape");
      await expect(sheet).toBeHidden();
      await expect(searchOnlyTrigger).toHaveAttribute("aria-expanded", "false");
      await waitForFiniteAnimations(page);

      await page.keyboard.press("Escape");
      await expect(searchOnlyDialog).toBeHidden();
      await expect(discard).toHaveCount(0);

      // 2. Picking a value inside the bottom sheet makes the FormDialog dirty and prompts on close.
      const pickDialog = await openAddMembersDialog();
      const pickTrigger = pickDialog.getByRole("button", { name: /^People to add/ });
      await expect(pickTrigger).toBeEnabled();
      await expect(pickTrigger).toHaveAttribute("aria-haspopup", "dialog");
      await pickTrigger.click();

      const pickSheet = page.getByRole("dialog", { name: "People to add", exact: true });
      await expect(pickSheet).toBeVisible();
      await waitForFiniteAnimations(page);
      const pickSearch = pickSheet.getByRole("combobox", { name: "Search options" });
      await pickSearch.fill("Elena");
      await pickSheet.getByRole("option", { name: /Elena Rostova/ }).click();

      await page.keyboard.press("Escape");
      await expect(pickSheet).toBeHidden();
      await expect(pickTrigger).toHaveAttribute("aria-expanded", "false");
      await waitForFiniteAnimations(page);

      await page.keyboard.press("Escape");
      await expect(discard).toBeVisible();
      await discard.getByRole("button", { name: "Keep editing", exact: true }).click();
      await expect(discard).toBeHidden();
      await expect(pickDialog).toBeVisible();

      await pickDialog.getByRole("button", { name: "Cancel", exact: true }).click();
      await expect(discard).toBeVisible();
      await discard.getByRole("button", { name: "Discard changes", exact: true }).click();
      await expect(pickDialog).toBeHidden();
      await expect(discard).toHaveCount(0);

      // 3. Single-choice searchable Selector in bottom-sheet presentation (Confirm framework suggestion):
      // its bottom-sheet search input must not count as a second form field, so single-choice dialogs stay exempt.
      const suggestion: Schemas["ProwlerFrameworkSuggestionView"] = {
        id: "101",
        scanId: "42",
        prowlerCheckIds: ["s3_account_level_public_access_blocks"],
        framework: "soc2",
        sourceFrameworkKey: "SOC2",
        sourceRequirementCode: "cc_6_1",
        suggestedPackFramework: "aicpa-soc2-security",
        suggestedPackEdition: "2017",
        suggestedRequirementIdentifier: "CC6.1",
        status: "pending",
        confirmedControlId: null,
        confirmedControlRevision: null,
        confirmedRequirementId: null,
        decidedByMemberId: null,
        decidedAt: null,
      };
      const suggestionCounts: Schemas["ProwlerFrameworkSuggestionCounts"] = {
        total: 1,
        pending: 1,
        confirmed: 0,
        dismissed: 0,
      };
      const suggestionControl: Control = {
        id: "11",
        title: "S3 Public Access Controls",
        objective: "Keep AWS S3 buckets private.",
        scope: "Production AWS account 111122223333",
        ownerMemberId: fullOperator.memberId,
        ownerActive: true,
        applicability: "applicable",
        applicabilityRationale: null,
        nextReviewOn: "2027-01-15",
        createdByMemberId: fullOperator.memberId,
        createdAt: "2026-11-01T10:00:00Z",
        revision: 3,
        revisedAt: "2026-12-01T10:00:00Z",
        revisedByMemberId: fullOperator.memberId,
        evidenceCadence: null,
        automatedRule: null,
        externalCode: null,
        reviewDueOn: null,
        reviewIntervalMonths: null,
        reviewState: null,
        freshness: null,
      };
      await page.route("**/api/prowler-imports/42", (route) =>
        route.fulfill({
          json: {
            access: fullOperator,
            import: {
              id: "42",
              sourceDigest: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
              sourceSizeBytes: 65536,
              fileName: "aws-prod-2026-12-07.ocsf.json",
              scannerVersion: "5.54.0",
              ocsfSchemaVersion: "1.5.0",
              accountId: "111122223333",
              accountSource: "prowler_settings",
              observedFrom: "2026-12-07T08:00:00Z",
              observedAt: "2026-12-07T08:15:00Z",
              findingCount: 1,
              passedCount: 1,
              failedCount: 0,
              mutedCount: 0,
              insufficientEvidenceCount: 0,
              expectedChecks: ["s3_account_level_public_access_blocks"],
              expectedRegions: ["us-east-1"],
              expectedServices: ["s3"],
              importedByMemberId: fullOperator.memberId,
              importedAt: "2026-12-07T09:00:00Z",
              isLatestByObservationTime: true,
              supersededByScanId: null,
            },
            scopeAssessments: [],
            frameworkSuggestions: suggestionCounts,
          },
        }));
      await page.route("**/api/prowler-imports/catalog*", (route) =>
        route.fulfill({
          json: {
            access: fullOperator,
            version: "5.54.0",
            supportedVersionRange: "5.51.0..=5.54.0",
            supportedReleases: [],
            checks: [],
            services: [],
          },
        }));
      await page.route("**/api/prowler-imports/42/findings*", (route) =>
        route.fulfill({ json: { access: fullOperator, findings: [], nextAfter: null } }));
      await page.route("**/api/prowler-imports/42/framework-suggestions*", (route) =>
        route.fulfill({ json: { access: fullOperator, suggestions: [suggestion], nextAfter: null } }));
      await page.route("**/api/controls*", (route) =>
        route.fulfill({
          json: {
            access: fullOperator,
            controls: [suggestionControl],
            nextBefore: null,
            hasMore: false,
            owners: [],
          },
        }));

      await page.goto("/prowler-scans/42");
      const suggestionsRegion = page.getByRole("region", { name: "Framework suggestions" });
      await expect(suggestionsRegion).toBeVisible();
      await suggestionsRegion.getByRole("button", { name: "Actions for SOC 2 CC6.1" }).click();
      await page.getByRole("menuitem", { name: "Confirm to control", exact: true }).click();
      const confirmSuggestion = page.getByRole("dialog", { name: "Confirm framework suggestion" });
      await expect(confirmSuggestion).toBeVisible();
      await waitForFiniteAnimations(page);

      const controlTrigger = confirmSuggestion.getByRole("button", { name: /^Control/ });
      await expect(controlTrigger).toBeEnabled();
      await expect(controlTrigger).toHaveAttribute("aria-haspopup", "dialog");
      await controlTrigger.click();

      const controlSheet = page.getByRole("dialog", { name: "Control", exact: true });
      await expect(controlSheet).toBeVisible();
      await waitForFiniteAnimations(page);
      await controlSheet.getByRole("combobox", { name: "Search options" }).fill("S3");
      await controlSheet.getByRole("option", { name: /S3 Public Access Controls/ }).click();
      await expect(controlSheet).toBeHidden();
      await expect(controlTrigger).toHaveAttribute("aria-expanded", "false");
      await waitForFiniteAnimations(page);

      // Single-choice FormDialog must still close directly even after searching and picking in its bottom sheet.
      await page.keyboard.press("Escape");
      await expect(confirmSuggestion).toBeHidden();
      await expect(discard).toHaveCount(0);
    } finally {
      await context.close();
    }
  },
);
