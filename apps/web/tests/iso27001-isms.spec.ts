import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import type {
  Iso27001IsmsReadinessResponse,
  Iso27001SoaDetail,
  Iso27001SoaEntry,
  Iso27001SoaHeader,
  IsmsObjective,
  RiskAssessmentMethod,
  RiskAssessmentSnapshot,
  RiskAssessmentSnapshotHeader,
} from "../src/iso27001-isms/transport";
import { ANNEX_A_CODES } from "../src/risk-register/transport";
import { releasedTeam } from "./support/auditTeam";
import { mockConnectorCoverage } from "./support/connectorCoverage";
import { routeContinuity } from "./support/engagementAssurance";
import { memberPage } from "./support/personPicker";
import { TODAY_READING, type FrameworkReadiness } from "./support/readiness";

type PackSummary = components["schemas"]["PackSummary"];
type GapView = components["schemas"]["GapView"];
type Requirement = components["schemas"]["Requirement"];
type ProgramRisk = components["schemas"]["ProgramRisk"];

const operator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
  presets: ["compliance_manager"],
  capabilities: [
    { capability: "program_management", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
  ],
};

const contributorOperator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "sam-patel",
  role: "operator",
  presets: ["contributor"],
  capabilities: [
    { capability: "contribution", reach: "assigned_work" },
  ],
};

const reviewer: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "marco-ruiz",
  role: "reviewer",
};

const participant: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "nina-chen",
  role: "participant",
};

const priya = { id: "priya-shah", displayName: "Priya Shah", active: true };
const marco = { id: "marco-ruiz", displayName: "Marco Ruiz", active: true };
const marcoReviewerRef = { id: "marco-ruiz", displayName: "Marco Ruiz" };
const priyaReviewerRef = { id: "priya-shah", displayName: "Priya Shah" };

const digestV1 = "a".repeat(64);
const digestSnap1 = "b".repeat(64);
const digestSnap2 = "c".repeat(64);

const controlChangeMgmt: Control = {
  id: "101",
  title: "Production change approval control",
  objective: "Require peer review before production deploys.",
  scope: "Production services",
  ownerMemberId: operator.memberId,
  ownerActive: true,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-03-01",
  createdAt: "2026-11-01T09:00:00Z",
  createdByMemberId: operator.memberId,
  revision: 2,
  revisedAt: "2026-11-15T10:00:00Z",
  revisedByMemberId: operator.memberId,
};

const controlUnconfigured: Control = {
  ...controlChangeMgmt,
  id: "102",
  title: "Security roles charter",
  revision: 1,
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

function buildAll93SoaEntries(
  overrides: Partial<Record<string, Partial<Iso27001SoaEntry>>> = {},
): Iso27001SoaEntry[] {
  return ANNEX_A_CODES.map((code, idx) => {
    const domain = code.split(".").slice(0, 2).join(".");
    const base: Iso27001SoaEntry = {
      annexACode: code,
      annexATitle: code === "A.7.1"
        ? "Physical security perimeters"
        : code === "A.8.30"
          ? "Outsourced development"
          : code === "A.8.32"
            ? "Change management"
            : `Control ${code}`,
      domain,
      position: idx + 1,
      applicable: true,
      justification: null,
      implementationStatus: null,
      linkedControls: [],
      suggestedExclusion: null,
    };
    return { ...base, ...(overrides[code] ?? {}) };
  });
}

function summarizeSoaHeader(
  base: Omit<
    Iso27001SoaHeader,
    | "applicableCount"
    | "excludedCount"
    | "missingJustificationCount"
    | "implementedCount"
    | "inProgressCount"
    | "notImplementedCount"
    | "unlinkedApplicableCount"
  >,
  entries: readonly Iso27001SoaEntry[],
): Iso27001SoaHeader {
  let applicableCount = 0;
  let excludedCount = 0;
  let missingJustificationCount = 0;
  let implementedCount = 0;
  let inProgressCount = 0;
  let notImplementedCount = 0;
  let unlinkedApplicableCount = 0;
  for (const entry of entries) {
    if (entry.applicable) {
      applicableCount += 1;
      if (entry.linkedControls.length === 0) unlinkedApplicableCount += 1;
    } else {
      excludedCount += 1;
      if (!entry.justification?.trim()) missingJustificationCount += 1;
    }
    if (entry.implementationStatus === "implemented") implementedCount += 1;
    else if (entry.implementationStatus === "in_progress") inProgressCount += 1;
    else if (entry.implementationStatus === "not_implemented") notImplementedCount += 1;
  }
  return {
    ...base,
    applicableCount,
    excludedCount,
    missingJustificationCount,
    implementedCount,
    inProgressCount,
    notImplementedCount,
    unlinkedApplicableCount,
  };
}

function baseReadinessResponse(
  access: WorkspaceAccess,
  overrides: Partial<Iso27001IsmsReadinessResponse> = {},
): Iso27001IsmsReadinessResponse {
  return {
    access,
    packActivated: true,
    readiness: {
      asOf: "2026-12-08T10:00:00Z",
      judgedOn: "2026-12-08",
      figure: {
        met: 0,
        applicable: 100,
        percent: 0,
        dueSoon: 0,
        notMet: 100,
        notApplicable: 0,
      },
      evidenceNotDefinedCount: 1,
      clausesSummary: { total: 7, met: 0, dueSoon: 0, notMet: 7, notApplicable: 0 },
      annexASummary: { total: 93, met: 0, dueSoon: 0, notMet: 93, notApplicable: 0 },
    },
    soaSummary: {
      latestApproved: null,
      activeDraft: null,
      approvedCount: 0,
      canSeedFromAdopted: true,
      adoptedIsoControlCount: 65,
    },
    riskSummary: {
      methodDocumented: false,
      methodUpdatedAt: null,
      totalRisks: 2,
      untreatedCount: 1,
      acceptedWithoutApprovalCount: 1,
      overdueTreatmentItemCount: 1,
      latestSnapshot: null,
      snapshotCount: 0,
    },
    clauses: [
      {
        clause: "4",
        title: "Context of the organisation",
        readinessState: "not_met",
        metrics: [{ key: "scope_entries", label: "Active scope entries", count: 3 }],
        links: [{ label: "Program scope", view: "program-scope", section: null, count: 3 }],
      },
      {
        clause: "5",
        title: "Leadership, policies and roles",
        readinessState: "not_met",
        metrics: [{ key: "policies_in_force", label: "Policies in force", count: 2 }],
        links: [
          { label: "Policies", view: "policies", section: null, count: 2 },
          { label: "Members and roles", view: "members", section: null, count: 4 },
        ],
      },
      {
        clause: "6",
        title: "Planning — risks, SoA and objectives",
        readinessState: "not_met",
        metrics: [{ key: "active_objectives", label: "Active objectives", count: 1 }],
        links: [
          { label: "Risk register", view: "risk-register", section: null, count: 2 },
          { label: "Statement of Applicability", view: "iso27001-isms", section: "soa", count: 1 },
        ],
      },
      {
        clause: "7",
        title: "Support",
        readinessState: "not_met",
        metrics: [{ key: "controls", label: "Workspace controls", count: 2 }],
        links: [{ label: "Controls", view: "controls", section: null, count: 2 }],
      },
      {
        clause: "8",
        title: "Operation",
        readinessState: "not_met",
        metrics: [{ key: "snapshots", label: "Risk snapshots", count: 1 }],
        links: [{ label: "Risk assessment", view: "iso27001-isms", section: "risks", count: 1 }],
      },
      {
        clause: "9",
        title: "Performance evaluation",
        readinessState: "not_met",
        metrics: [
          { key: "internal_audits", label: "Internal audits (9.2)", count: 1 },
          { key: "management_reviews", label: "Management reviews (9.3)", count: 1 },
        ],
        links: [{ label: "Internal audits & reviews", view: "internal-audits", section: null, count: 2 }],
      },
      {
        clause: "10",
        title: "Improvement",
        readinessState: "not_met",
        metrics: [{ key: "nonconformities", label: "Corrective actions (10.2)", count: 1 }],
        links: [{ label: "Corrective actions", view: "internal-audits", section: null, count: 1 }],
      },
    ],
    traceability: [],
    gaps: [],
    reviewerDispositions: [],
    ...overrides,
  };
}

function sampleMethod(revision = 1): RiskAssessmentMethod {
  return {
    revision,
    title: "Information security risk assessment method",
    likelihoodCriteria: {
      low: "Unlikely during the next 12 months under existing operational conditions.",
      medium: "Possible during the next 12 months based on known threats or prior incidents.",
      high: "Likely during the next 12 months without additional technical or procedural controls.",
    },
    impactCriteria: {
      low: "Contained operational disruption with negligible impact on confidentiality, integrity, or availability.",
      medium: "Material service disruption or limited disclosure of internal or customer data requiring remediation.",
      high: "Severe outage, widespread unauthorised data disclosure, or major contractual or legal impact.",
    },
    ratingMatrixNote: "Combine inherent likelihood and impact on a 3x3 scale, then re-score residual risk.",
    acceptanceCriteria: "Low residual risks require owner acceptance; Medium/High require independent approval.",
    reviewCadenceNote: "Review at least annually and after major architectural changes.",
    updatedAt: "2026-12-08T10:15:00Z",
    updatedByMemberId: operator.memberId,
    updatedBy: priya,
  };
}

function sampleRiskSnapshot(
  id: string,
  title: string,
  digest: string,
  forReviewer = false,
): RiskAssessmentSnapshot {
  const actorRef = forReviewer ? priyaReviewerRef : priya;
  return {
    id,
    title,
    notes: "Frozen before Stage 1 audit fieldwork.",
    capturedAt: "2026-12-08T10:20:00Z",
    capturedOn: "2026-12-08",
    capturedByMemberId: operator.memberId,
    capturedBy: actorRef,
    riskCount: 1,
    hasMethod: true,
    contentDigest: digest,
    method: {
      ...sampleMethod(1),
      updatedBy: actorRef,
    },
    risks: [
      {
        riskId: "1",
        riskRevision: 1,
        title: "Unapproved change reaches production",
        riskStatement: "A deployment merged without peer review reaches production.",
        ownerMemberId: operator.memberId,
        owner: actorRef,
        scopeEntries: [{ id: "1", kind: "system", name: "Core production API" }],
        likelihood: "medium",
        impact: "high",
        residualLikelihood: "low",
        residualImpact: "medium",
        treatment: {
          strategy: "mitigate",
          rationale: "Original frozen mitigation plan enforcing peer review.",
        },
        annexACodes: ["A.8.32"],
        treatmentItems: [
          {
            id: "41",
            title: "Enforce signed commits on main",
            description: "Require verified signatures for all production merges.",
            ownerMemberId: operator.memberId,
            owner: actorRef,
            dueOn: "2026-12-30",
            status: "open",
            overdueAsOfCapture: false,
            controlId: "101",
            controlTitle: controlChangeMgmt.title,
            completedAt: null,
          },
        ],
        linkedControls: [
          {
            controlId: "101",
            controlRevision: 2,
            controlTitle: controlChangeMgmt.title,
            annexACitations: ["A.8.32"],
          },
        ],
        acceptance: null,
        ownerAcceptance: null,
      },
    ],
  };
}

test("AC 1: ISO 27001 SoA lifecycle — seed 93 controls with suggestion guard, stale 409, approval refusals, single-operator approval and immutable version history", async ({ page }) => {
  await mockSession(page, () => operator);

  const versions = new Map<string, { header: Iso27001SoaHeader; entries: Iso27001SoaEntry[] }>();
  const seedPayloads: Record<string, unknown>[] = [];
  const updatePayloads: Record<string, unknown>[] = [];
  const approvePayloads: Record<string, unknown>[] = [];
  let failNextUpdateWithConflict = true;
  let approveAttempt = 0;

  await page.route("**/api/controls*", (route) =>
    route.fulfill({ json: { access: operator, controls: [controlChangeMgmt], nextBefore: null } }));

  await page.route(/\/api\/iso-27001\/readiness(?:\?|$)/, (route) => {
    const all = [...versions.values()].map((v) => v.header).sort((a, b) => b.versionNumber - a.versionNumber);
    const activeDraft = all.find((v) => v.status === "draft") ?? null;
    const approved = all.filter((v) => v.status === "approved");
    return route.fulfill({
      json: baseReadinessResponse(operator, {
        soaSummary: {
          latestApproved: approved[0] ?? null,
          activeDraft,
          approvedCount: approved.length,
          canSeedFromAdopted: all.length === 0,
          adoptedIsoControlCount: 65,
        },
      }),
    });
  });

  await page.route("**/api/iso-27001/soa-versions/seed-from-adopted", async (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    seedPayloads.push(body);
    const entries = buildAll93SoaEntries({
      "A.7.1": {
        applicable: true,
        justification: null,
        suggestedExclusion: {
          starterControlId: "physical-access",
          rationale: "Cloud-hosted workspace with no dedicated on-premises server room.",
          flipTrigger: "Flip to applicable if the organisation leases a dedicated office or server room.",
        },
      },
      "A.8.32": {
        applicable: true,
        implementationStatus: "implemented",
        linkedControls: [
          {
            controlId: controlChangeMgmt.id,
            controlRevision: controlChangeMgmt.revision,
            controlTitle: controlChangeMgmt.title,
            evidenceDefined: true,
            readinessState: "not_met",
          },
        ],
      },
    });
    const header = summarizeSoaHeader(
      {
        id: "1",
        versionNumber: 1,
        status: "draft",
        title: "ISO/IEC 27001:2022 Statement of Applicability",
        edition: "2022",
        revision: 1,
        createdAt: "2026-12-08T10:00:00Z",
        createdByMemberId: operator.memberId,
        createdBy: priya,
        updatedAt: "2026-12-08T10:00:00Z",
        updatedByMemberId: operator.memberId,
        updatedBy: priya,
        approvedAt: null,
        approvedByMemberId: null,
        approvedBy: null,
        singleOperator: false,
        approvalNote: null,
        contentDigest: null,
        seededFromAdopted: true,
      },
      entries,
    );
    versions.set("1", { header, entries });
    return route.fulfill({ status: 201, json: { access: operator, version: header, entries } });
  });

  await page.route(/\/api\/iso-27001\/soa-versions(?:\?|$)/, async (route) => {
    if (route.request().method() === "GET") {
      const list = [...versions.values()]
        .map((v) => v.header)
        .sort((a, b) => b.versionNumber - a.versionNumber);
      return route.fulfill({ json: { access: operator, versions: list, nextBefore: null } });
    }
    const body = route.request().postDataJSON() as Record<string, unknown>;
    const v1 = versions.get("1")!;
    const copiedEntries = v1.entries.map((entry) => ({ ...entry }));
    const header = summarizeSoaHeader(
      {
        id: "2",
        versionNumber: 2,
        status: "draft",
        title: typeof body.title === "string" && body.title.trim() ? body.title.trim() : "ISO/IEC 27001:2022 SoA v2",
        edition: "2022",
        revision: 1,
        createdAt: "2026-12-08T11:00:00Z",
        createdByMemberId: operator.memberId,
        createdBy: priya,
        updatedAt: "2026-12-08T11:00:00Z",
        updatedByMemberId: operator.memberId,
        updatedBy: priya,
        approvedAt: null,
        approvedByMemberId: null,
        approvedBy: null,
        singleOperator: false,
        approvalNote: null,
        contentDigest: null,
        seededFromAdopted: false,
      },
      copiedEntries,
    );
    versions.set("2", { header, entries: copiedEntries });
    return route.fulfill({ status: 201, json: { access: operator, version: header, entries: copiedEntries } });
  });

  await page.route(/\/api\/iso-27001\/soa-versions\/(\d+)$/, async (route) => {
    const id = /\/api\/iso-27001\/soa-versions\/(\d+)$/.exec(route.request().url())?.[1] ?? "";
    const record = versions.get(id);
    if (!record) return route.fulfill({ status: 404, json: { error: "not_found" } });
    if (route.request().method() === "GET") {
      const detail: Iso27001SoaDetail = { access: operator, version: record.header, entries: record.entries };
      return route.fulfill({ json: detail });
    }
    const body = route.request().postDataJSON() as Record<string, unknown>;
    updatePayloads.push(body);
    if (failNextUpdateWithConflict) {
      failNextUpdateWithConflict = false;
      return route.fulfill({ status: 409, json: { error: "revision_changed" } });
    }
    const patches = Array.isArray(body.entries) ? (body.entries as Record<string, unknown>[]) : [];
    const nextEntries = record.entries.map((entry) => {
      const patch = patches.find((item) => item.annexACode === entry.annexACode);
      if (!patch) return entry;
      const nextApplicable = Boolean(patch.applicable);
      return {
        ...entry,
        applicable: nextApplicable,
        justification: typeof patch.justification === "string" ? patch.justification : null,
        implementationStatus: (patch.implementationStatus as Iso27001SoaEntry["implementationStatus"]) ?? null,
        suggestedExclusion: patch.clearSuggestedExclusion || !nextApplicable ? null : entry.suggestedExclusion,
      };
    });
    const nextHeader = summarizeSoaHeader(
      {
        ...record.header,
        revision: record.header.revision + 1,
        updatedAt: "2026-12-08T10:10:00Z",
      },
      nextEntries,
    );
    versions.set(id, { header: nextHeader, entries: nextEntries });
    return route.fulfill({ json: { access: operator, version: nextHeader, entries: nextEntries } });
  });

  await page.route(/\/api\/iso-27001\/soa-versions\/(\d+)\/approve$/, async (route) => {
    const id = /\/api\/iso-27001\/soa-versions\/(\d+)\/approve$/.exec(route.request().url())?.[1] ?? "";
    const record = versions.get(id);
    if (!record) return route.fulfill({ status: 404, json: { error: "not_found" } });
    const body = route.request().postDataJSON() as Record<string, unknown>;
    approvePayloads.push(body);
    approveAttempt += 1;
    if (approveAttempt === 1) {
      return route.fulfill({
        status: 400,
        json: { error: "iso27001_soa_justification_required", annexACodes: ["A.8.30"] },
      });
    }
    if (approveAttempt === 2 && body.singleOperator !== true) {
      return route.fulfill({
        status: 403,
        json: { error: "independent_approver_required" },
      });
    }
    const frozenEntries = record.entries.map((entry) => ({
      ...entry,
      linkedControls: entry.linkedControls.map(({ controlId, controlRevision, controlTitle }) => ({
        controlId,
        controlRevision,
        controlTitle,
      })),
    }));
    const approvedHeader = summarizeSoaHeader(
      {
        ...record.header,
        status: "approved",
        revision: record.header.revision + 1,
        approvedAt: "2026-12-08T10:30:00Z",
        approvedByMemberId: operator.memberId,
        approvedBy: priya,
        singleOperator: body.singleOperator === true,
        approvalNote: typeof body.approvalNote === "string" ? body.approvalNote : null,
        contentDigest: digestV1,
      },
      frozenEntries,
    );
    versions.set(id, { header: approvedHeader, entries: frozenEntries });
    return route.fulfill({ json: { access: operator, version: approvedHeader, entries: frozenEntries } });
  });

  await page.goto("/iso-27001?section=soa");
  await expect(page.getByRole("heading", { level: 1, name: "ISO 27001 ISMS" })).toBeVisible();
  const sectionNav = page.getByRole("navigation", { name: "ISO 27001 ISMS sections" });
  await expect(sectionNav.getByRole("button", { name: "Overview", exact: true })).toBeVisible();
  await expect(sectionNav.getByRole("button", { name: "SoA", exact: true })).toHaveAttribute("aria-current", "true");
  await expect(sectionNav.getByRole("button", { name: "Risks", exact: true })).toBeVisible();
  await expect(sectionNav.getByRole("button", { name: "Clauses 4–10", exact: true })).toBeVisible();
  await expect(sectionNav.getByRole("button", { name: "Traceability", exact: true })).toBeVisible();
  await expect(sectionNav.getByRole("button", { name: /^Gaps/ })).toBeVisible();

  await page.getByRole("button", { name: "Start first SoA from adopted ISO controls", exact: true }).first().click();
  await expect(page.getByText("Showing 93 of 93 controls")).toBeVisible();
  expect(seedPayloads).toHaveLength(1);
  expect(seedPayloads[0]).toMatchObject({ workspaceId: operator.workspaceId, memberId: operator.memberId });

  const soaTable = page.getByRole("table", { name: "ISO 27001 Annex A Statement of Applicability" });
  const a71Row = soaTable.getByRole("row").filter({ hasText: "A.7.1 Physical security perimeters" });
  await expect(a71Row).toContainText("Applicable");
  await expect(a71Row).toContainText("Suggested exclusion awaiting review");

  // Open A.7.1: verify it stays Applicable until operator clicks "Confirm exclusion", displays flip trigger, and handles stale 409 while keeping form input.
  await a71Row.getByRole("button", { name: /A\.7\.1/ }).click();
  const entryDrawer = page.getByRole("dialog", { name: /A\.7\.1/ });
  await expect(entryDrawer).toBeVisible();
  await expect(entryDrawer).toContainText("Flip to applicable if the organisation leases a dedicated office or server room.");
  await expect(entryDrawer.getByRole("combobox", { name: /^Applicability/ })).toContainText("Applicable");

  await entryDrawer.getByRole("button", { name: "Confirm exclusion", exact: true }).click();
  await expect(entryDrawer.getByRole("combobox", { name: /^Applicability/ })).toContainText("Excluded");
  const justificationInput = entryDrawer.getByLabel(/^Justification/);
  await expect(justificationInput).toHaveValue("Cloud-hosted workspace with no dedicated on-premises server room.");

  await entryDrawer.getByRole("button", { name: "Save entry", exact: true }).click();
  await expect(entryDrawer.getByRole("alert")).toBeVisible();
  await expect(entryDrawer.getByRole("button", { name: "Reload draft", exact: true })).toBeVisible();
  await expect(justificationInput).toHaveValue("Cloud-hosted workspace with no dedicated on-premises server room.");
  expect(updatePayloads).toHaveLength(1);
  expect(updatePayloads[0]).toMatchObject({
    expectedRevision: 1,
    entries: [
      expect.objectContaining({
        annexACode: "A.7.1",
        applicable: false,
        justification: "Cloud-hosted workspace with no dedicated on-premises server room.",
        clearSuggestedExclusion: true,
      }),
    ],
  });

  // Retry save after conflict clears
  await entryDrawer.getByRole("button", { name: "Save entry", exact: true }).click();
  await expect(entryDrawer).toHaveCount(0);
  await expect(soaTable.getByRole("row").filter({ hasText: "A.7.1 Physical security perimeters" })).toContainText("Excluded");

  // Approve dialog: 400 missing justification -> 403 independent_approver_required -> single-operator checkbox retry -> 200
  await page.getByRole("button", { name: "Approve version", exact: true }).click();
  const approveDialog = page.getByRole("dialog", { name: /Approve Statement of Applicability v1/ });
  await expect(approveDialog).toBeVisible();

  await approveDialog.getByRole("button", { name: "Approve version", exact: true }).click();
  await expect(approveDialog.getByRole("alert")).toContainText("A.8.30");

  await approveDialog.getByRole("button", { name: "Approve version", exact: true }).click();
  await expect(approveDialog.getByRole("alert")).toContainText(/independent approver|latest edit/i);
  const singleOpCheckbox = approveDialog.getByRole("checkbox", { name: /Approve without an independent approver/ });
  await expect(singleOpCheckbox).toBeVisible();
  await singleOpCheckbox.check();
  await approveDialog.getByRole("button", { name: "Approve version", exact: true }).click();
  await expect(approveDialog).toHaveCount(0);

  expect(approvePayloads).toHaveLength(3);
  expect(approvePayloads[2]).toMatchObject({ expectedRevision: 2, singleOperator: true });

  // Create draft v2, then switch back to earlier approved v1 and verify immutable read-only view with approver & date.
  await page.getByRole("button", { name: "New draft", exact: true }).first().click();
  const newDraftDialog = page.getByRole("dialog", { name: "New Statement of Applicability draft" });
  await newDraftDialog.getByRole("button", { name: "Create draft", exact: true }).click();
  await expect(newDraftDialog).toHaveCount(0);

  const historyTable = page.getByRole("table", { name: "Statement of Applicability version history" });
  const v1HistoryRow = historyTable.getByRole("row").filter({ hasText: "Version 1" });
  await expect(v1HistoryRow).toContainText("Priya Shah");
  await v1HistoryRow.getByRole("button", { name: "View", exact: true }).click();

  await expect(page.getByLabel("Selected SoA version summary")).toContainText("Priya Shah");
  await expect(page.getByRole("button", { name: "Export JSON", exact: true }).first()).toBeVisible();

  await soaTable.getByRole("row").filter({ hasText: "A.7.1 Physical security perimeters" }).getByRole("button", { name: /A\.7\.1/ }).click();
  const readOnlyDrawer = page.getByRole("dialog", { name: /A\.7\.1/ });
  await expect(readOnlyDrawer).toContainText("Approved (immutable)");
  await expect(readOnlyDrawer.getByRole("button", { name: "Save entry", exact: true })).toHaveCount(0);
});

test("AC 2: Risk assessment method, frozen snapshot immutability, residual ratings, Annex A codes and treatment plan items", async ({ page }) => {
  test.slow();
  await mockSession(page, () => operator);

  let currentMethod: RiskAssessmentMethod | null = null;
  const snapshots = new Map<string, RiskAssessmentSnapshot>();
  const methodPayloads: Record<string, unknown>[] = [];
  const snapshotPayloads: Record<string, unknown>[] = [];
  const treatmentItemCreatePayloads: Record<string, unknown>[] = [];
  const treatmentItemUpdatePayloads: Record<string, unknown>[] = [];
  const riskRevisePayloads: Record<string, unknown>[] = [];

  let liveRisk: ProgramRisk = {
    id: "1",
    title: "Unapproved change reaches production",
    riskStatement: "A deployment merged without peer review reaches production.",
    ownerMemberId: operator.memberId,
    ownerActive: true,
    owner: priya,
    scopeEntries: [],
    likelihood: "medium",
    impact: "high",
    residualLikelihood: "low",
    residualImpact: "medium",
    annexACodes: ["A.8.32"],
    treatment: { strategy: "mitigate", rationale: "Original frozen mitigation plan enforcing peer review." },
    exceptions: [],
    createdAt: "2026-12-01T10:00:00Z",
    createdByMemberId: operator.memberId,
    createdBy: priya,
    revision: 1,
    revisedAt: "2026-12-01T10:00:00Z",
    revisedByMemberId: operator.memberId,
    revisedBy: priya,
    acceptance: null,
    ownerAcceptance: null,
  };

  let treatmentItems: Array<{
    id: string;
    riskId: string;
    title: string;
    description: string | null;
    ownerMemberId: string;
    ownerActive: boolean;
    owner: typeof priya;
    dueOn: string;
    status: "open" | "in_progress" | "completed";
    overdue: boolean;
    controlId: string | null;
    controlTitle: string | null;
    revision: number;
    createdAt: string;
    createdByMemberId: string;
    createdBy: typeof priya;
    updatedAt: string;
    updatedByMemberId: string;
    updatedBy: typeof priya;
    completedAt: string | null;
  }> = [
    {
      id: "41",
      riskId: "1",
      title: "Enforce signed commits on main",
      description: "Require verified signatures for production merges.",
      ownerMemberId: operator.memberId,
      ownerActive: true,
      owner: priya,
      dueOn: "2026-12-30",
      status: "open",
      overdue: false,
      controlId: "101",
      controlTitle: controlChangeMgmt.title,
      revision: 1,
      createdAt: "2026-12-02T09:00:00Z",
      createdByMemberId: operator.memberId,
      createdBy: priya,
      updatedAt: "2026-12-02T09:00:00Z",
      updatedByMemberId: operator.memberId,
      updatedBy: priya,
      completedAt: null,
    },
  ];

  await page.route(/\/api\/iso-27001\/readiness(?:\?|$)/, (route) => {
    const snaps = [...snapshots.values()];
    return route.fulfill({
      json: baseReadinessResponse(operator, {
        riskSummary: {
          methodDocumented: currentMethod !== null,
          methodUpdatedAt: currentMethod?.updatedAt ?? null,
          totalRisks: 1,
          untreatedCount: 0,
          acceptedWithoutApprovalCount: 0,
          overdueTreatmentItemCount: 0,
          latestSnapshot: snaps[0] ?? null,
          snapshotCount: snaps.length,
        },
      }),
    });
  });

  await page.route("**/api/program/risks/method", async (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: { access: operator, method: currentMethod } });
    }
    const body = route.request().postDataJSON() as Record<string, unknown>;
    methodPayloads.push(body);
    currentMethod = {
      revision: (currentMethod?.revision ?? 0) + 1,
      title: String(body.title),
      likelihoodCriteria: body.likelihoodCriteria as RiskAssessmentMethod["likelihoodCriteria"],
      impactCriteria: body.impactCriteria as RiskAssessmentMethod["impactCriteria"],
      ratingMatrixNote: String(body.ratingMatrixNote),
      acceptanceCriteria: String(body.acceptanceCriteria),
      reviewCadenceNote: String(body.reviewCadenceNote),
      updatedAt: "2026-12-08T10:15:00Z",
      updatedByMemberId: operator.memberId,
      updatedBy: priya,
    };
    return route.fulfill({ json: { access: operator, method: currentMethod } });
  });

  await page.route(/\/api\/program\/risks\/snapshots(?:\?|$)/, async (route) => {
    if (route.request().method() === "GET") {
      const headers: RiskAssessmentSnapshotHeader[] = [...snapshots.values()].map(
        ({ method: _m, risks: _r, ...header }) => header,
      );
      return route.fulfill({ json: { access: operator, snapshots: headers, nextBefore: null } });
    }
    const body = route.request().postDataJSON() as Record<string, unknown>;
    snapshotPayloads.push(body);
    const frozen = sampleRiskSnapshot("10", String(body.title), digestSnap1);
    snapshots.set("10", frozen);
    return route.fulfill({ status: 201, json: { access: operator, snapshot: frozen } });
  });

  await page.route(/\/api\/program\/risks\/snapshots\/(\d+)$/, (route) => {
    const id = /\/api\/program\/risks\/snapshots\/(\d+)$/.exec(route.request().url())?.[1] ?? "";
    const snap = snapshots.get(id);
    return snap
      ? route.fulfill({ json: { access: operator, snapshot: snap } })
      : route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  await page.route(/\/api\/program\/risks(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, risks: [liveRisk], nextBefore: null } }));
  await page.route("**/api/program/risks/1", (route) =>
    route.fulfill({ json: { access: operator, risk: liveRisk } }));
  await page.route("**/api/program/risks/1/revisions*", async (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: { access: operator, revisions: [liveRisk], nextBefore: null } });
    }
    const body = route.request().postDataJSON() as Record<string, unknown>;
    riskRevisePayloads.push(body);
    liveRisk = {
      ...liveRisk,
      revision: liveRisk.revision + 1,
      title: String(body.title ?? liveRisk.title),
      riskStatement: String(body.riskStatement ?? liveRisk.riskStatement),
      likelihood: (body.likelihood as ProgramRisk["likelihood"]) ?? liveRisk.likelihood,
      impact: (body.impact as ProgramRisk["impact"]) ?? liveRisk.impact,
      residualLikelihood: (body.residualLikelihood as ProgramRisk["residualLikelihood"]) ?? null,
      residualImpact: (body.residualImpact as ProgramRisk["residualImpact"]) ?? null,
      annexACodes: Array.isArray(body.annexACodes) ? (body.annexACodes as string[]) : [],
      treatment: (body.treatment as ProgramRisk["treatment"]) ?? liveRisk.treatment,
      revisedAt: "2026-12-08T11:00:00Z",
      revisedByMemberId: operator.memberId,
      revisedBy: priya,
    };
    return route.fulfill({ status: 201, json: { access: operator, risk: liveRisk } });
  });
  await page.route("**/api/program/risks/1/treatment-controls*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route(/\/api\/program\/risks\/1\/treatment-items(?:\?|$)/, async (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: { access: operator, items: treatmentItems, nextAfter: null } });
    }
    const body = route.request().postDataJSON() as Record<string, unknown>;
    treatmentItemCreatePayloads.push(body);
    const created = {
      id: "42",
      riskId: "1",
      title: String(body.title),
      description: typeof body.description === "string" ? body.description : null,
      ownerMemberId: String(body.ownerMemberId),
      ownerActive: true,
      owner: priya,
      dueOn: String(body.dueOn),
      status: (body.status as "open" | "in_progress" | "completed") ?? "open",
      overdue: false,
      controlId: typeof body.controlId === "string" ? body.controlId : null,
      controlTitle: body.controlId === "101" ? controlChangeMgmt.title : null,
      revision: 1,
      createdAt: "2026-12-08T10:40:00Z",
      createdByMemberId: operator.memberId,
      createdBy: priya,
      updatedAt: "2026-12-08T10:40:00Z",
      updatedByMemberId: operator.memberId,
      updatedBy: priya,
      completedAt: null,
    };
    treatmentItems = [...treatmentItems, created];
    return route.fulfill({ status: 201, json: { access: operator, item: created } });
  });
  await page.route(/\/api\/program\/risks\/1\/treatment-items\/(\d+)$/, async (route) => {
    const itemId = /\/api\/program\/risks\/1\/treatment-items\/(\d+)$/.exec(route.request().url())?.[1] ?? "";
    const body = route.request().postDataJSON() as Record<string, unknown>;
    treatmentItemUpdatePayloads.push(body);
    const nextStatus = (body.status as "open" | "in_progress" | "completed") ?? "open";
    let updatedItem = treatmentItems[0]!;
    treatmentItems = treatmentItems.map((item) => {
      if (item.id !== itemId) return item;
      updatedItem = {
        ...item,
        title: String(body.title),
        status: nextStatus,
        dueOn: String(body.dueOn),
        revision: item.revision + 1,
        updatedAt: "2026-12-08T10:45:00Z",
        completedAt: nextStatus === "completed" ? "2026-12-08T10:45:00Z" : null,
      };
      return updatedItem;
    });
    return route.fulfill({ json: { access: operator, item: updatedItem } });
  });
  await page.route("**/api/controls*", (route) =>
    route.fulfill({ json: { access: operator, controls: [controlChangeMgmt], nextBefore: null } }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: memberPage(operator, [[operator.memberId, priya.displayName]]) }));
  await page.route("**/api/program/scope*", (route) =>
    route.fulfill({ json: { access: operator, entries: [], nextBefore: null } }));

  // Part A: Save risk method & freeze snapshot, mutate live risk, confirm frozen snapshot stays immutable.
  await page.goto("/iso-27001?section=risks");
  await page.getByRole("button", { name: "Document method", exact: true }).first().click();
  const methodDrawer = page.getByRole("dialog", { name: "Document risk assessment method" });
  await methodDrawer.getByRole("button", { name: "Pre-fill starting criteria", exact: true }).click();
  await methodDrawer.getByRole("button", { name: "Save method", exact: true }).click();
  await expect(methodDrawer).toHaveCount(0);

  expect(methodPayloads).toHaveLength(1);
  expect(methodPayloads[0]).toMatchObject({
    expectedRevision: 0,
    title: "Information security risk assessment method",
  });
  await expect(page.getByText("Revision 1")).toBeVisible();

  await page.getByRole("button", { name: "Freeze snapshot", exact: true }).first().click();
  const freezeDialog = page.getByRole("dialog", { name: "Freeze risk assessment snapshot" });
  await freezeDialog.getByLabel("Snapshot title").fill("Q4 2026 ISO Risk Freeze");
  await freezeDialog.getByRole("button", { name: "Freeze snapshot", exact: true }).click();
  await expect(freezeDialog).toHaveCount(0);

  expect(snapshotPayloads).toHaveLength(1);
  expect(snapshotPayloads[0]).toMatchObject({ title: "Q4 2026 ISO Risk Freeze" });

  // Mutate the live risk after freezing to prove the snapshot drawer displays frozen data, not live data.
  liveRisk = {
    ...liveRisk,
    residualLikelihood: "high",
    residualImpact: "high",
    treatment: { strategy: "accept", rationale: "Live edited after freeze" },
  };

  const snapDrawer = page.getByRole("dialog", { name: "Q4 2026 ISO Risk Freeze" });
  await expect(snapDrawer).toBeVisible();
  await expect(snapDrawer).toContainText("Low likelihood · Medium impact");
  await expect(snapDrawer).toContainText("Original frozen mitigation plan enforcing peer review.");
  await expect(snapDrawer).not.toContainText("Live edited after freeze");

  // Part B: Open /risk-register?risk=1 — create & complete treatment plan item, reassess residual rating + Annex A code.
  await page.goto("/risk-register?risk=1");
  await expect(page.getByRole("heading", { level: 1, name: liveRisk.title })).toBeVisible();
  await expect(page.getByText("A.8.32")).toBeVisible();

  await page.getByRole("button", { name: "Add treatment item", exact: true }).click();
  const addItemDrawer = page.getByRole("dialog", { name: "Add treatment item" });
  await addItemDrawer.getByLabel("Title").fill("Enable branch protection checks");
  await addItemDrawer.getByRole("combobox", { name: /^Owner/ }).click();
  await page.getByRole("option", { name: /^Priya Shah/ }).click();
  await addItemDrawer.getByLabel("Due date (UTC)").fill("2027-01-15");
  await addItemDrawer.getByRole("button", { name: "Add treatment item", exact: true }).click();
  await expect(addItemDrawer).toHaveCount(0);

  expect(treatmentItemCreatePayloads).toHaveLength(1);
  expect(treatmentItemCreatePayloads[0]).toMatchObject({
    title: "Enable branch protection checks",
    ownerMemberId: operator.memberId,
    dueOn: "2027-01-15",
    status: "open",
  });
  await expect(page.getByText("Enable branch protection checks")).toBeVisible();

  await page.getByRole("button", { name: "Edit Enable branch protection checks", exact: true }).click();
  const editItemDrawer = page.getByRole("dialog", { name: "Edit treatment item" });
  await editItemDrawer.getByRole("combobox", { name: /^Status/ }).click();
  await page.getByRole("option", { name: "Completed", exact: true }).click();
  await editItemDrawer.getByRole("button", { name: "Save treatment item", exact: true }).click();
  await expect(editItemDrawer).toHaveCount(0);

  expect(treatmentItemUpdatePayloads).toHaveLength(1);
  expect(treatmentItemUpdatePayloads[0]).toMatchObject({
    expectedRevision: 1,
    status: "completed",
  });

  // Update residual ratings and Annex A codes on RiskForm
  await page.getByRole("button", { name: "Reassess risk", exact: true }).click();
  const riskDrawer = page.getByRole("dialog", { name: "Reassess risk" });
  await riskDrawer.getByRole("combobox", { name: /^Residual likelihood/ }).click();
  await page.getByRole("option", { name: "Low", exact: true }).click();
  await riskDrawer.getByRole("combobox", { name: /^Residual impact/ }).click();
  await page.getByRole("option", { name: "Low", exact: true }).click();
  await riskDrawer.getByRole("combobox", { name: /^ISO 27001 Annex A codes/ }).click();
  await page.getByRole("option", { name: "A.5.1", exact: true }).click();
  await page.keyboard.press("Escape");
  await riskDrawer.getByRole("button", { name: "Save risk", exact: true }).click();
  await expect(riskDrawer).toHaveCount(0);

  expect(riskRevisePayloads).toHaveLength(1);
  expect(riskRevisePayloads[0]).toMatchObject({
    residualLikelihood: "low",
    residualImpact: "low",
  });
  expect(riskRevisePayloads[0]?.annexACodes).toEqual(expect.arrayContaining(["A.5.1", "A.8.32"]));

  // Re-open frozen snapshot "10" after the UI risk reassessment and treatment edits to confirm snapshot immutability.
  await page.goto("/iso-27001?section=risks");
  const snapshotsTable = page.getByRole("table", { name: "Frozen risk assessment snapshots" });
  const frozenRow = snapshotsTable.getByRole("row").filter({ hasText: "Q4 2026 ISO Risk Freeze" });
  await expect(frozenRow).toBeVisible();
  await frozenRow.getByRole("button", { name: "Inspect", exact: true }).click();

  const reopenedSnapDrawer = page.getByRole("dialog", { name: "Q4 2026 ISO Risk Freeze" });
  await expect(reopenedSnapDrawer).toBeVisible();
  await expect(reopenedSnapDrawer).toContainText("Low likelihood · Medium impact");
  await expect(reopenedSnapDrawer).toContainText("Original frozen mitigation plan enforcing peer review.");
  await expect(reopenedSnapDrawer).not.toContainText("Enable branch protection checks");
  await expect(reopenedSnapDrawer).not.toContainText("A.5.1");
});

test("AC 3: Engagement selection, reviewer scoping (zero operator calls) and separate reviewer dispositions", async ({ page }) => {
  test.slow();
  let activeAccess: WorkspaceAccess = operator;
  await mockSession(page, () => activeAccess);

  const engagementId = "eng-iso-1";
  const soaEntries = buildAll93SoaEntries({
    "A.7.1": {
      applicable: false,
      justification: "Cloud-only infrastructure with no organisation-operated server rooms.",
      implementationStatus: null,
    },
    "A.8.32": {
      applicable: true,
      implementationStatus: "implemented",
      linkedControls: [
        {
          controlId: controlChangeMgmt.id,
          controlRevision: controlChangeMgmt.revision,
          controlTitle: controlChangeMgmt.title,
        },
      ],
    },
  });

  function approvedSoaHeader(forReviewer: boolean): Iso27001SoaHeader {
    const actorRef = forReviewer ? priyaReviewerRef : priya;
    return summarizeSoaHeader(
      {
        id: "1",
        versionNumber: 1,
        status: "approved",
        title: "ISO/IEC 27001:2022 SoA v1",
        edition: "2022",
        revision: 2,
        createdAt: "2026-12-01T10:00:00Z",
        createdByMemberId: operator.memberId,
        createdBy: actorRef,
        updatedAt: "2026-12-02T10:00:00Z",
        updatedByMemberId: operator.memberId,
        updatedBy: actorRef,
        approvedAt: "2026-12-03T10:00:00Z",
        approvedByMemberId: operator.memberId,
        approvedBy: actorRef,
        singleOperator: false,
        approvalNote: "Approved for Stage 1 audit.",
        contentDigest: digestV1,
        seededFromAdopted: true,
      },
      soaEntries,
    );
  }

  type RecordedFeedbackEvent = {
    id: string;
    kind: "disposition";
    selection: { kind: "iso27001_soa"; soaVersionId: string } | { kind: "risk_snapshot"; snapshotId: string };
    disposition: "accepted" | "follow_up_requested" | "exception_noted";
    message: string;
    authorMemberId: string;
    author: typeof marcoReviewerRef;
    authorDisplayName: string;
    authorRole: "reviewer";
    recordedAt: string;
  };

  let selectedSoa = false;
  let selectedSnapshot = false;
  const feedbackEntries: RecordedFeedbackEvent[] = [];
  const selectSoaPayloads: Record<string, unknown>[] = [];
  const selectSnapshotPayloads: Record<string, unknown>[] = [];
  const feedbackPayloads: Record<string, unknown>[] = [];
  const reviewerOperatorUrls: string[] = [];

  page.on("request", (req) => {
    if (activeAccess.role === "reviewer") {
      const path = new URL(req.url()).pathname;
      if (path.startsWith("/api/iso-27001/") || path.startsWith("/api/program/risks")) {
        reviewerOperatorUrls.push(path);
      }
    }
  });

  await routeContinuity(page, operator);
  await page.route("**/api/audit-engagements/*/continuity", (route) =>
    route.fulfill({
      json: {
        access: activeAccess,
        from: "2026-01-01T00:00:00Z",
        until: "2026-07-01T00:00:00Z",
        githubConnected: false,
        uncheckedConnectors: [],
        checks: [],
      },
    }));

  await page.route("**/api/nonconformities*", (route) =>
    route.fulfill({ json: { access: activeAccess, nonconformities: [], total: 0, nextBefore: null } }));

  await page.route(`**/api/audit-engagements/${engagementId}`, (route) => {
    const isRev = activeAccess.role === "reviewer";
    const snap1 = sampleRiskSnapshot("10", "Q4 2026 ISO Risk Freeze", digestSnap1, isRev);
    const { method: _m, risks: _r, ...snap1Header } = snap1;
    return route.fulfill({
      json: {
        access: activeAccess,
        engagement: {
          id: engagementId,
          workspaceId: operator.workspaceId,
          title: "ISO 27001 Stage 1 Audit",
          ...releasedTeam,
          assuranceType: "iso27001_stage1",
          periodFrom: "2026-01-01",
          periodUntil: "2026-12-31",
          periodState: "in_progress",
          createdByMemberId: operator.memberId,
          createdBy: isRev ? priyaReviewerRef : priya,
          createdAt: "2026-12-01T09:00:00Z",
          revokedAt: null,
          revokedByMemberId: null,
        },
        selections: [],
        reviewers: [
          {
            memberId: reviewer.memberId,
            displayName: marco.displayName,
            lead: true,
            invitedAt: "2026-12-01T09:05:00Z",
            invitedByMemberId: operator.memberId,
            invitedByDisplayName: priya.displayName,
            removedAt: null,
            removedByDisplayName: null,
            signedIn: true,
          },
        ],
        ...(selectedSoa ? { iso27001Soa: approvedSoaHeader(isRev) } : {}),
        ...(selectedSnapshot ? { riskSnapshots: [snap1Header] } : {}),
      },
    });
  });

  await page.route(/\/api\/iso-27001\/soa-versions(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: activeAccess, versions: [approvedSoaHeader(false)], nextBefore: null } }));

  await page.route(/\/api\/program\/risks\/snapshots(?:\?|$)/, (route) => {
    const { method: _m1, risks: _r1, ...h1 } = sampleRiskSnapshot("10", "Q4 2026 ISO Risk Freeze", digestSnap1);
    const { method: _m2, risks: _r2, ...h2 } = sampleRiskSnapshot("11", "Unselected Q3 Snapshot", digestSnap2);
    return route.fulfill({ json: { access: activeAccess, snapshots: [h1, h2], nextBefore: null } });
  });

  await page.route(`**/api/audit-engagements/${engagementId}/iso-27001-soa`, async (route) => {
    const isRev = activeAccess.role === "reviewer";
    if (route.request().method() === "PUT") {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      selectSoaPayloads.push(body);
      selectedSoa = true;
      return route.fulfill({ json: { access: activeAccess, iso27001Soa: approvedSoaHeader(false) } });
    }
    return route.fulfill({
      json: { access: activeAccess, version: approvedSoaHeader(isRev), entries: soaEntries },
    });
  });

  await page.route(`**/api/audit-engagements/${engagementId}/risk-snapshots`, async (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    selectSnapshotPayloads.push(body);
    selectedSnapshot = true;
    const { method: _m, risks: _r, ...header } = sampleRiskSnapshot("10", "Q4 2026 ISO Risk Freeze", digestSnap1);
    return route.fulfill({ status: 201, json: { access: activeAccess, snapshot: header } });
  });

  await page.route(`**/api/audit-engagements/${engagementId}/risk-snapshots/10`, (route) =>
    route.fulfill({
      json: {
        access: activeAccess,
        snapshot: sampleRiskSnapshot("10", "Q4 2026 ISO Risk Freeze", digestSnap1, activeAccess.role === "reviewer"),
      },
    }));

  await page.route(new RegExp(`/api/audit-engagements/${engagementId}/feedback(?:\\?|$)`), async (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: { access: activeAccess, entries: feedbackEntries, nextBefore: null } });
    }
    const body = route.request().postDataJSON() as {
      selection: RecordedFeedbackEvent["selection"];
      disposition: RecordedFeedbackEvent["disposition"];
      rationale: string;
    };
    feedbackPayloads.push(body);
    const event: RecordedFeedbackEvent = {
      id: String(80 + feedbackEntries.length),
      kind: "disposition",
      selection: body.selection,
      disposition: body.disposition,
      message: body.rationale,
      authorMemberId: reviewer.memberId,
      author: marcoReviewerRef,
      authorDisplayName: marco.displayName,
      authorRole: "reviewer",
      recordedAt: `2026-12-08T11:3${feedbackEntries.length}:00Z`,
    };
    feedbackEntries.unshift(event);
    return route.fulfill({ status: 201, json: event });
  });

  await page.route(/\/api\/iso-27001\/readiness(?:\?|$)/, (route) =>
    route.fulfill({
      json: baseReadinessResponse(operator, {
        soaSummary: {
          latestApproved: approvedSoaHeader(false),
          activeDraft: null,
          approvedCount: 1,
          canSeedFromAdopted: false,
          adoptedIsoControlCount: 65,
        },
        reviewerDispositions: feedbackEntries.map((entry) => ({
          engagementId,
          engagementTitle: "ISO 27001 Stage 1 Audit",
          assuranceType: "iso27001_stage1",
          targetKind: entry.selection.kind,
          targetId: entry.selection.kind === "iso27001_soa"
            ? entry.selection.soaVersionId
            : entry.selection.snapshotId,
          targetTitle: entry.selection.kind === "iso27001_soa"
            ? "ISO/IEC 27001:2022 SoA v1"
            : "Q4 2026 ISO Risk Freeze",
          disposition: entry.disposition,
          rationale: entry.message,
          recordedAt: entry.recordedAt,
          reviewer: marco,
        })),
      }),
    }));

  // Part A: Operator selects approved ISO SoA v1 and frozen risk snapshot 10 on /audit-engagements
  await page.goto(`/audit-engagements?engagement=${engagementId}`);
  await expect(page.getByRole("heading", { level: 1, name: "ISO 27001 Stage 1 Audit" })).toBeVisible();

  await page.getByRole("button", { name: "Select version", exact: true }).click();
  const selectSoaDrawer = page.getByRole("dialog", { name: "Select ISO 27001 Statement of Applicability" });
  await selectSoaDrawer.getByRole("combobox", { name: /^Approved Statement of Applicability/ }).click();
  await page.getByRole("option", { name: /Version 1/ }).click();
  await selectSoaDrawer.getByRole("button", { name: "Select version", exact: true }).click();
  await expect(selectSoaDrawer).toHaveCount(0);
  expect(selectSoaPayloads).toEqual([expect.objectContaining({ soaVersionId: "1" })]);

  await page.getByRole("button", { name: "Select snapshot", exact: true }).click();
  const selectSnapDrawer = page.getByRole("dialog", { name: "Select risk assessment snapshot" });
  await selectSnapDrawer.getByRole("combobox", { name: /^Risk assessment snapshot/ }).click();
  await page.getByRole("option", { name: /Q4 2026 ISO Risk Freeze/ }).click();
  await selectSnapDrawer.getByRole("button", { name: "Select snapshot", exact: true }).click();
  await expect(selectSnapDrawer).toHaveCount(0);
  expect(selectSnapshotPayloads).toEqual([expect.objectContaining({ snapshotId: "10" })]);

  // Part B: Reviewer signs in on /audit-engagements — sees ONLY selected SoA & snapshot, zero operator endpoints called, records dispositions
  activeAccess = reviewer;
  await page.goto(`/audit-engagements?engagement=${engagementId}`);
  await expect(page.getByRole("heading", { level: 1, name: "ISO 27001 Stage 1 Audit" })).toBeVisible();
  await expect(page.getByText("Unselected Q3 Snapshot")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Replace version", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Select snapshot", exact: true })).toHaveCount(0);

  // Inspect selected SoA via engagement-scoped GET
  const soaRegion = page.getByRole("region", { name: "ISO 27001 Statement of Applicability" });
  const snapshotsRegion = page.getByRole("region", { name: "Risk assessment snapshots" });
  await soaRegion.getByRole("button", { name: "Inspect statement", exact: true }).click();
  const soaInspector = page.getByRole("dialog", { name: /ISO 27001 Statement of Applicability · Version 1/ });
  await expect(soaInspector).toBeVisible();
  await expect(soaInspector).toContainText("A.7.1");
  await expect(soaInspector).toContainText("Cloud-only infrastructure with no organisation-operated server rooms.");
  await page.keyboard.press("Escape");
  await expect(soaInspector).toHaveCount(0);

  // Inspect selected snapshot via engagement-scoped GET
  await snapshotsRegion.getByRole("button", { name: "Inspect Q4 2026 ISO Risk Freeze", exact: true }).click();
  const snapInspector = page.getByRole("dialog", { name: "Q4 2026 ISO Risk Freeze" });
  await expect(snapInspector).toBeVisible();
  await expect(snapInspector).toContainText("Original frozen mitigation plan enforcing peer review.");
  await page.keyboard.press("Escape");
  await expect(snapInspector).toHaveCount(0);

  // Record reviewer disposition on ISO SoA and verify rendered DispositionText
  await soaRegion.getByRole("button", { name: /Record disposition for ISO 27001 Statement of Applicability Version 1/ }).click();
  const soaDispDrawer = page.getByRole("dialog", { name: "Record disposition" });
  await soaDispDrawer.getByLabel(/^Disposition rationale/).fill("All 93 Annex A entries and exclusion rationales verified.");
  await soaDispDrawer.getByRole("button", { name: "Record disposition", exact: true }).click();
  await expect(soaDispDrawer).toHaveCount(0);
  await expect(soaRegion).toContainText("Accepted");
  await expect(soaRegion).toContainText("Marco Ruiz");

  // Record reviewer disposition on Risk Snapshot and verify rendered DispositionText
  await snapshotsRegion.getByRole("button", { name: /Record disposition for Q4 2026 ISO Risk Freeze/ }).click();
  const snapDispDrawer = page.getByRole("dialog", { name: "Record disposition" });
  await snapDispDrawer.getByRole("radio", { name: "Follow-up requested", exact: true }).click();
  await snapDispDrawer.getByLabel(/^Disposition rationale/).fill("Clarify residual impact scoring for change approvals.");
  await snapDispDrawer.getByRole("button", { name: "Record disposition", exact: true }).click();
  await expect(snapDispDrawer).toHaveCount(0);
  await expect(snapshotsRegion).toContainText("Follow-up requested");
  await expect(snapshotsRegion).toContainText("Marco Ruiz");

  expect(feedbackPayloads).toEqual([
    expect.objectContaining({
      action: "disposition",
      disposition: "accepted",
      selection: { kind: "iso27001_soa", soaVersionId: "1" },
    }),
    expect.objectContaining({
      action: "disposition",
      disposition: "follow_up_requested",
      selection: { kind: "risk_snapshot", snapshotId: "10" },
    }),
  ]);
  expect(reviewerOperatorUrls).toEqual([]);

  // Part C: Operator sees reviewer dispositions separately on /iso-27001?section=overview without merging into org readiness
  activeAccess = operator;
  await page.goto("/iso-27001?section=overview");
  await expect(page.getByLabel("ISO 27001 ISMS summary")).toContainText("0 of 100 requirements met (0%)");
  const dispTable = page.getByRole("table", { name: "External reviewer dispositions" });
  await expect(dispTable).toBeVisible();
  await expect(dispTable).toContainText("ISO/IEC 27001:2022 SoA v1");
  await expect(dispTable).toContainText("Accepted");
  await expect(dispTable).toContainText("Q4 2026 ISO Risk Freeze");
  await expect(dispTable).toContainText("Follow-up requested");
  await expect(dispTable).toContainText("Marco Ruiz");
});

test("AC 4 & AC 5: Clauses 4-10 links, Clause 6.2 ISMS Objectives creation and Treatment-to-Evidence Traceability chain", async ({ page }) => {
  await mockSession(page, () => operator);

  const objectivePayloads: Record<string, unknown>[] = [];
  let objectives: IsmsObjective[] = [];

  await page.route("**/api/controls*", (route) =>
    route.fulfill({ json: { access: operator, controls: [controlChangeMgmt], nextBefore: null } }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: memberPage(operator, [[operator.memberId, priya.displayName]]) }));

  await page.route(/\/api\/iso-27001\/objectives(?:\?|$)/, async (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: { access: operator, objectives, nextBefore: null } });
    }
    const body = route.request().postDataJSON() as Record<string, unknown>;
    objectivePayloads.push(body);
    const created: IsmsObjective = {
      id: "7",
      title: String(body.title),
      description: String(body.description),
      measurementMethod: String(body.measurementMethod),
      targetOn: String(body.targetOn),
      ownerMemberId: String(body.ownerMemberId),
      owner: priya,
      ownerActive: true,
      status: (body.status as IsmsObjective["status"]) ?? "active",
      linkedControlIds: Array.isArray(body.linkedControlIds) ? (body.linkedControlIds as string[]) : [],
      revision: 1,
      createdAt: "2026-12-08T10:00:00Z",
      createdByMemberId: operator.memberId,
      createdBy: priya,
      updatedAt: "2026-12-08T10:00:00Z",
      updatedByMemberId: operator.memberId,
      updatedBy: priya,
    };
    objectives = [created, ...objectives];
    return route.fulfill({ status: 201, json: { access: operator, objective: created } });
  });

  await page.route(/\/api\/iso-27001\/readiness(?:\?|$)/, (route) =>
    route.fulfill({
      json: baseReadinessResponse(operator, {
        traceability: [
          {
            riskId: "1",
            riskTitle: "Unapproved change reaches production",
            riskRevision: 2,
            inherentLikelihood: "medium",
            inherentImpact: "high",
            residualLikelihood: "low",
            residualImpact: "medium",
            treatmentRationale: "Enforce mandatory independent pull-request approval.",
            treatmentItems: [
              {
                id: "41",
                title: "Require branch protection on main",
                owner: priya,
                dueOn: "2026-12-30",
                status: "open",
                overdue: false,
              },
            ],
            controls: [
              {
                controlId: "101",
                controlRevision: 2,
                controlTitle: controlChangeMgmt.title,
                owner: priya,
                evidenceDefined: true,
                annexACodes: [{ edition: "2022", code: "A.8.32", source: "pack" }],
                inForcePolicies: [
                  {
                    policyId: "7",
                    title: "Change Management Policy",
                    revision: 3,
                    effectiveFrom: "2026-03-01",
                  },
                ],
                evidence: {
                  requiredItems: [{ id: "301", name: "Quarterly change sample review", state: "current" }],
                  checks: [
                    {
                      checkId: "chk-pr-42",
                      title: "Production merge independent review",
                      result: "passed",
                      checkedAt: "2026-12-08T08:00:00Z",
                    },
                  ],
                  documents: [
                    {
                      documentId: "501",
                      version: 1,
                      title: "Q4 Change Approval Log",
                      evidenceOn: "2026-12-01",
                    },
                  ],
                  manualEvidence: [
                    {
                      id: "601",
                      controlId: "101",
                      title: "Release freeze attestation",
                      evidenceOn: "2026-12-05",
                    },
                  ],
                },
              },
            ],
            traceGaps: [],
          },
        ],
      }),
    }));

  // AC 4: Clauses 4-10 links + create Clause 6.2 ISMS objective
  await page.goto("/iso-27001?section=clauses");
  const clausesRegion = page.getByLabel("ISO 27001 Clauses 4 to 10");
  await expect(clausesRegion.getByRole("link", { name: /Program scope/ })).toHaveAttribute("href", "/program-scope");
  await expect(clausesRegion.getByRole("link", { name: /Policies/ })).toHaveAttribute("href", "/policies");
  await expect(clausesRegion.getByRole("link", { name: /Members and roles/ })).toHaveAttribute("href", "/members");
  await expect(clausesRegion.getByRole("link", { name: /Risk register/ })).toHaveAttribute("href", "/risk-register");
  await expect(clausesRegion.getByRole("link", { name: /Internal audits & reviews/ })).toHaveAttribute("href", "/internal-audits");
  await expect(clausesRegion.getByRole("link", { name: /Corrective actions/ })).toHaveAttribute(
    "href",
    "/internal-audits?section=corrective-actions",
  );

  await page.getByRole("button", { name: "Add objective", exact: true }).first().click();
  const objDrawer = page.getByRole("dialog", { name: "Add ISMS objective" });
  await objDrawer.getByLabel("Objective title").fill("100% production change peer approval");
  await objDrawer.getByLabel("Description").fill("Ensure every production change has an independent review before deploy.");
  await objDrawer.getByLabel("Measurement method").fill("Automated GitHub branch-protection check pass rate across production repos.");
  await objDrawer.getByLabel("Target date (UTC)").fill("2027-06-30");
  await objDrawer.getByRole("button", { name: "Add objective", exact: true }).click();
  await expect(objDrawer).toHaveCount(0);

  expect(objectivePayloads).toHaveLength(1);
  expect(objectivePayloads[0]).toMatchObject({
    title: "100% production change peer approval",
    targetOn: "2027-06-30",
    ownerMemberId: operator.memberId,
  });
  await expect(page.getByRole("table", { name: "Clause 6.2 ISMS objectives" })).toContainText(
    "100% production change peer approval",
  );

  // AC 5: Traceability chain drawer with reachable links to control, Annex A citation with edition, in-force policy, and evidence
  await page.goto("/iso-27001?section=traceability");
  const traceTable = page.getByRole("table", { name: "Treatment-to-evidence traceability" });
  await expect(traceTable).toContainText("Unapproved change reaches production");
  await expect(traceTable).toContainText("A.8.32 (2022)");

  await traceTable
    .getByRole("button", { name: "Inspect traceability chain for Unapproved change reaches production", exact: true })
    .click();
  const traceDrawer = page.getByRole("dialog", { name: "Unapproved change reaches production" });
  await expect(traceDrawer).toBeVisible();
  await expect(traceDrawer.getByRole("link", { name: controlChangeMgmt.title })).toHaveAttribute(
    "href",
    "/controls?control=101&revision=2",
  );
  await expect(traceDrawer.getByRole("link", { name: /A\.8\.32 \(ISO 27001:2022\)/ })).toHaveAttribute(
    "href",
    "/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.8.32",
  );
  await expect(traceDrawer.getByRole("link", { name: "Change Management Policy" })).toHaveAttribute("href", "/policies");
  await expect(traceDrawer).toContainText("Revision 3");
  await expect(traceDrawer.getByRole("link", { name: "Quarterly change sample review" })).toHaveAttribute(
    "href",
    "/controls/101?tab=evidence",
  );
  await expect(traceDrawer.getByRole("link", { name: "Production merge independent review" })).toHaveAttribute(
    "href",
    "/evidence?check=chk-pr-42",
  );
  await expect(traceDrawer.getByRole("link", { name: "Q4 Change Approval Log" })).toHaveAttribute(
    "href",
    "/evidence?section=documents&document=501",
  );
  await expect(traceDrawer.getByRole("link", { name: "Release freeze attestation" })).toHaveAttribute(
    "href",
    "/controls/101?tab=evidence",
  );
});

test("AC 6 & C5.1-C5.4: Unified gaps filtering and ISO 27001 framework journey (Controls mapped, 0% readiness, Evidence not defined)", async ({ page }) => {
  await mockSession(page, () => operator);
  await mockConnectorCoverage(page, { access: operator, connectors: [], frameworks: [] });

  await page.route(/\/api\/iso-27001\/readiness(?:\?|$)/, (route) =>
    route.fulfill({
      json: baseReadinessResponse(operator, {
        gaps: [
          {
            id: "gap-1",
            kind: "annex_a_unlinked",
            severity: "high",
            referenceCode: "A.5.3",
            title: "Segregation of duties has no linked control",
            detail: "Link an applicable workspace control or exclude with justification.",
            targetKind: "soa_entry",
            targetId: "A.5.3",
            secondaryId: null,
          },
          {
            id: "gap-2",
            kind: "annex_a_evidence_not_defined",
            severity: "high",
            referenceCode: "A.5.2",
            title: "Security roles charter has no evidence defined",
            detail: "Define evidence items or checks so readiness can be assessed.",
            targetKind: "control",
            targetId: "102",
            secondaryId: null,
          },
          {
            id: "gap-3",
            kind: "risk_no_treatment",
            severity: "high",
            referenceCode: null,
            title: "Third-party DNS outage has no treatment option",
            detail: "Select Reduce, Accept, Avoid, or Transfer in the risk register.",
            targetKind: "risk",
            targetId: "9",
            secondaryId: null,
          },
          {
            id: "gap-4",
            kind: "risk_accepted_unapproved",
            severity: "high",
            referenceCode: null,
            title: "Legacy VPN cipher accepted without approval",
            detail: "Propose and obtain approval for this accepted risk.",
            targetKind: "risk",
            targetId: "10",
            secondaryId: null,
          },
          {
            id: "gap-5",
            kind: "treatment_item_overdue",
            severity: "medium",
            referenceCode: null,
            title: "Rotate staging signing key is overdue",
            detail: "Due date 2026-11-30 has passed.",
            targetKind: "risk",
            targetId: "1",
            secondaryId: "41",
          },
        ],
      }),
    }));

  // AC 6: Unified gaps register + filtering by ?gapKind=
  await page.goto("/iso-27001?section=gaps");
  const gapsTable = page.getByRole("table", { name: "ISO 27001 ISMS gaps" });
  await expect(gapsTable).toContainText("Annex A unlinked");
  await expect(gapsTable).toContainText("Evidence not defined");
  await expect(gapsTable).toContainText("Untreated risk");
  await expect(gapsTable).toContainText("Unapproved accepted risk");
  await expect(gapsTable).toContainText("Overdue treatment item");

  await expect(gapsTable.getByRole("link", { name: "Segregation of duties has no linked control" })).toHaveAttribute(
    "href",
    "/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.5.3",
  );
  await expect(gapsTable.getByRole("link", { name: "Security roles charter has no evidence defined" })).toHaveAttribute(
    "href",
    "/controls/102?tab=evidence",
  );
  await expect(gapsTable.getByRole("link", { name: "Third-party DNS outage has no treatment option" })).toHaveAttribute(
    "href",
    "/risk-register?risk=9",
  );

  // Filter via Selector and verify URL updates to ?gapKind=
  await page.getByRole("combobox", { name: /^Gap kind/ }).click();
  await page.getByRole("option", { name: "Evidence not defined", exact: true }).click();
  await expect(page).toHaveURL(/gapKind=annex_a_evidence_not_defined/);
  await expect(gapsTable).toContainText("Security roles charter has no evidence defined");
  await expect(gapsTable).not.toContainText("Third-party DNS outage has no treatment option");

  // Direct URL filter for overdue treatment item
  await page.goto("/iso-27001?section=gaps&gapKind=treatment_item_overdue");
  await expect(gapsTable).toContainText("Rotate staging signing key is overdue");
  await expect(gapsTable).not.toContainText("Security roles charter has no evidence defined");

  // C5.1-C5.4: ISO 27001 Framework Journey (/frameworks?pack=shipped%2Fiso-iec-27001%2F2022)
  const isoPack: PackSummary = {
    origin: "shipped",
    framework: "iso-iec-27001",
    edition: "2022",
    name: "ISO/IEC 27001",
    sourceNote: "Identifiers follow ISO/IEC 27001:2022.",
    licenceNote: "Copyright ISO and IEC.",
    requirementCount: 100,
    mappedRequirementCount: 2,
    active: true,
    activation: { active: true, recordedByMemberId: operator.memberId, recordedAt: "2026-12-08T09:00:00Z" },
    recorded: { recordedByMemberId: operator.memberId, recordedAt: "2026-12-08T09:00:00Z" },
    readiness: { met: 0, applicable: 100, percent: 0, dueSoon: 0, notMet: 100, notApplicable: 0 },
  };

  const requirements: Requirement[] = [
    { identifier: "A", title: "Annex A reference controls", parent: null, description: null, state: "section", controls: [], notAdopted: [], policies: [] },
    { identifier: "A.5", title: "Organisational controls", parent: "A", description: null, state: "section", controls: [], notAdopted: [], policies: [] },
    {
      identifier: "A.5.1",
      title: "Information security policies",
      parent: "A.5",
      description: null,
      state: "mapped",
      readiness: "not_met",
      controls: [
        {
          controlId: controlChangeMgmt.id,
          title: controlChangeMgmt.title,
          ownerMemberId: operator.memberId,
          owner: priya,
          applicability: "applicable",
          controlRevision: 2,
          mappedByMemberId: operator.memberId,
          mappedAt: "2026-12-08T09:05:00Z",
          evidence: {
            freshness: { state: "never_provided", date: null },
            checks: { passed: 0, failed: 0, insufficientEvidence: 0, notReported: 0 },
            documentsNotCollected: 1,
            evidenceNotDefined: false,
          },
        },
      ],
      notAdopted: [],
      policies: [],
    },
    {
      identifier: "A.5.2",
      title: "Information security roles and responsibilities",
      parent: "A.5",
      description: null,
      state: "mapped",
      readiness: "not_met",
      controls: [
        {
          controlId: controlUnconfigured.id,
          title: controlUnconfigured.title,
          ownerMemberId: operator.memberId,
          owner: priya,
          applicability: "applicable",
          controlRevision: 1,
          mappedByMemberId: operator.memberId,
          mappedAt: "2026-12-08T09:06:00Z",
          evidence: {
            freshness: { state: "never_provided", date: null },
            checks: { passed: 0, failed: 0, insufficientEvidence: 0, notReported: 0 },
            documentsNotCollected: 0,
            evidenceNotDefined: true,
          },
        },
      ],
      notAdopted: [],
      policies: [],
    },
    { identifier: "A.5.3", title: "Segregation of duties", parent: "A.5", description: null, state: "no_control", controls: [], notAdopted: [], policies: [] },
  ];

  const gapView: GapView = {
    access: operator,
    pack: isoPack,
    counts: { noControl: 98, mapped: 2 },
    requirements,
    unmappedCitations: [],
  };

  const fwReadiness: FrameworkReadiness = {
    asOf: "2026-12-08T10:00:00Z",
    judgedOn: "2026-12-08",
    figure: { met: 0, applicable: 100, percent: 0, dueSoon: 0, notMet: 100, notApplicable: 0 },
    controls: {
      met: 0,
      total: 2,
      missing: [
        {
          controlId: controlUnconfigured.id,
          title: controlUnconfigured.title,
          owner: priya,
          freshness: { state: "never_provided", date: null },
          documentsNotCollected: 0,
          evidenceNotDefined: true,
          requirements: ["A.5.2"],
        },
      ],
    },
    checks: { met: 0, total: 0, missing: [] },
    policies: { met: 0, total: 6, missing: [] },
    evidenceDocuments: { met: 0, total: 1, missing: [] },
    requirements: [
      { identifier: "A.5.1", title: "Information security policies", state: "not_met" },
      { identifier: "A.5.2", title: "Information security roles and responsibilities", state: "not_met" },
    ],
  };

  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, packs: [isoPack] } }));
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/requirements", (route) =>
    route.fulfill({ json: gapView }));
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/requirements/*/control-tests", (route) =>
    route.fulfill({ json: { access: operator, tests: [] } }));
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/readiness*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        pack: { origin: "shipped", framework: "iso-iec-27001", edition: "2022" },
        readiness: fwReadiness,
        ...TODAY_READING,
      },
    }));

  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.5.2");
  await expect(page.getByRole("heading", { level: 1, name: "ISO/IEC 27001" })).toBeVisible();
  await expect(page.getByText("Controls mapped", { exact: true })).toBeVisible();
  await expect(page.getByText("2 of 100 have a control")).toBeVisible();
  await expect(page.getByRole("link", { name: "Open ISO 27001 ISMS workspace", exact: true })).toHaveAttribute(
    "href",
    "/iso-27001",
  );
  await expect(page.getByText(/0% ready/)).toBeVisible();
  await expect(page.getByText("Evidence not defined").first()).toBeVisible();
  await expect(page.getByRole("link", { name: controlUnconfigured.title }).first()).toHaveAttribute(
    "href",
    "/controls?control=102",
  );

  // C5.3: Clicking "Controls with current evidence" (missing=controls) renders "Evidence not defined" in Readiness.tsx
  await page.getByRole("link", { name: "Controls with current evidence: 0 of 2" }).click();
  await expect(page).toHaveURL(/missing=controls/);
  const missingControls = page.getByRole("region", { name: "Controls without current evidence" });
  const unconfiguredRow = missingControls.getByRole("row").filter({ hasText: controlUnconfigured.title });
  await expect(unconfiguredRow).toContainText("Evidence not defined");
  await expect(unconfiguredRow.getByRole("link", { name: controlUnconfigured.title })).toHaveAttribute(
    "href",
    "/controls?control=102",
  );
});

test("Permission boundaries: participant, reviewer, contributor and server 403 are refused /iso-27001 without operator data reads", async ({ page }) => {
  let activeAccess: WorkspaceAccess = participant;
  let readinessCalls = 0;

  await mockSession(page, () => activeAccess);
  await page.route(/\/api\/iso-27001\//, (route) => {
    readinessCalls += 1;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });

  for (const deniedMember of [participant, reviewer, contributorOperator]) {
    activeAccess = deniedMember;
    await page.goto("/iso-27001");
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    await expect(page.getByRole("navigation", { name: "ISO 27001 ISMS sections" })).toHaveCount(0);
  }
  expect(readinessCalls).toBe(0);

  // Server-side 403 fallback when session has operator role without client-side block
  activeAccess = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" };
  await page.goto("/iso-27001");
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  expect(readinessCalls).toBeGreaterThan(0);
});
