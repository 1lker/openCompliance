import { expect, test, type Locator, type Page } from "@playwright/test";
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
import { continueToEvidence, fillEngagementScope, showTrayItems, trayCount } from "./support/engagementPicker";
import { policyCandidate, routeEvidenceCandidates } from "./support/evidenceCandidates";
import { memberPage } from "./support/personPicker";
import { TODAY_READING, type FrameworkReadiness } from "./support/readiness";
import { dismissToasts, notifications } from "./support/toast";
import { expectBlockedWithReason } from "./support/submitReason";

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
const alex = { id: "alex-chen", displayName: "Alex Chen", active: true };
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

const activeIsoPack: PackSummary = {
  origin: "shipped",
  framework: "iso-iec-27001",
  edition: "2022",
  name: "ISO/IEC 27001",
  sourceNote: "ISO/IEC 27001:2022",
  licenceNote: "Paraphrased",
  requirementCount: 100,
  mappedRequirementCount: 2,
  active: true,
  activation: { active: true, recordedByMemberId: operator.memberId, recordedAt: "2026-12-01T00:00:00Z" },
  recorded: { recordedByMemberId: operator.memberId, recordedAt: "2026-12-01T00:00:00Z" },
};

async function mockSession(page: Page, getAccess: () => WorkspaceAccess | undefined) {
  await page.route("**/api/iso-27001/registers*", route =>
    route.fulfill({ json: { access: operator, records: [], hasMore: false } }));
  await page.route("**/api/iso-27001/registers/approvals?*", route => route.fulfill({ json: {
    access: operator, kind: new URL(route.request().url()).searchParams.get("kind"), state: "not_approved",
    approval: null, changes: [], changeCount: 0, nextAfter: null, recordCount: 0, editedByYou: false,
    currentDigest: "d".repeat(64),
  } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => {
    const access = getAccess();
    return access
      ? route.fulfill({ json: access })
      : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => {
    const access = getAccess();
    return access
      ? route.fulfill({ json: { access, packs: [activeIsoPack] } })
      : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
}

async function markMounted(locator: Locator, token: string) {
  await locator.evaluate((el, value) => {
    (el as HTMLElement & { __ocMountToken?: string }).__ocMountToken = value;
  }, token);
}

function readMountToken(locator: Locator) {
  return locator.evaluate((el) => (el as HTMLElement & { __ocMountToken?: string }).__ocMountToken);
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
        : code === "A.7.2"
          ? "Physical entry"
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
  test.slow();
  await mockSession(page, () => operator);

  const versions = new Map<string, { header: Iso27001SoaHeader; entries: Iso27001SoaEntry[] }>();
  const seedPayloads: Record<string, unknown>[] = [];
  const updatePayloads: Record<string, unknown>[] = [];
  const approvePayloads: Record<string, unknown>[] = [];
  let approveAttempt = 0;

  let holdOverviewSeed = true;
  let seedStartedResolve = () => {};
  const seedStarted = new Promise<void>((resolve) => { seedStartedResolve = resolve; });
  let releaseOverviewSeed = () => {};
  const overviewSeedGate = new Promise<void>((resolve) => { releaseOverviewSeed = resolve; });
  let seedAborted = false;
  let soaSeedAttempt = 0;

  page.on("requestfailed", (req) => {
    if (req.url().includes("/api/iso-27001/soa-versions/seed-from-adopted")) {
      seedAborted = true;
    }
  });

  function createSeededV1() {
    const entries = buildAll93SoaEntries({
      "A.7.1": {
        applicable: true,
        justification: null,
        suggestedExclusion: {
          starterControlId: "physical-access",
          starterControlTitle: "Physical access to sites",
        },
      },
      "A.7.2": {
        applicable: true,
        justification: null,
        suggestedExclusion: {
          starterControlId: "physical-access",
          starterControlTitle: "Physical access to sites",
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
    return { header, entries };
  }

  await page.route("**/api/controls*", (route) =>
    route.fulfill({ json: { access: operator, controls: [controlChangeMgmt], nextBefore: null } }));
  await page.route("**/api/program/risks/method", (route) =>
    route.fulfill({ json: { access: operator, method: null } }));
  await page.route(/\/api\/program\/risks\/snapshots(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, snapshots: [], nextBefore: null } }));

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
    if (holdOverviewSeed) {
      holdOverviewSeed = false;
      seedStartedResolve();
      await overviewSeedGate;
      const seeded = createSeededV1();
      if (seedAborted) {
        await route.fulfill({ status: 201, json: { access: operator, version: seeded.header, entries: seeded.entries } }).catch(() => {});
        return;
      }
      versions.set("1", seeded);
      await route.fulfill({ status: 201, json: { access: operator, version: seeded.header, entries: seeded.entries } }).catch(() => {});
      return;
    }

    const body = route.request().postDataJSON() as Record<string, unknown>;
    seedPayloads.push(body);
    soaSeedAttempt += 1;
    if (soaSeedAttempt === 1) {
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    if (soaSeedAttempt === 2) {
      return route.fulfill({ status: 400, json: { error: "iso27001_no_adopted_controls" } });
    }
    const seeded = createSeededV1();
    versions.set("1", seeded);
    return route.fulfill({ status: 201, json: { access: operator, version: seeded.header, entries: seeded.entries } });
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
    const copiedEntries = v1.entries.map((entry) =>
      entry.annexACode === "A.8.30"
        ? { ...entry, applicable: true, justification: null }
        : { ...entry });
    const header = summarizeSoaHeader(
      {
        id: "2",
        versionNumber: 2,
        status: "draft",
        title: typeof body.title === "string" && body.title.trim() ? body.title.trim() : "ISO/IEC 27001:2022 SoA v2",
        edition: "2022",
        revision: 1,
        createdAt: "2026-12-08T11:00:00Z",
        createdByMemberId: alex.id,
        createdBy: alex,
        updatedAt: "2026-12-08T11:00:00Z",
        updatedByMemberId: alex.id,
        updatedBy: alex,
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
    if (body.expectedRevision !== record.header.revision) {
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
    if (id === "1") {
      approveAttempt += 1;
      if (approveAttempt === 1) {
        // Simulate a concurrent edit introducing an excluded control without justification so reload updates revision & warning banner.
        const concurrentEntries = record.entries.map((entry) =>
          entry.annexACode === "A.8.30"
            ? { ...entry, applicable: false, justification: null }
            : entry);
        const concurrentHeader = summarizeSoaHeader(
          {
            ...record.header,
            revision: record.header.revision + 1,
            updatedAt: "2026-12-08T10:20:00Z",
          },
          concurrentEntries,
        );
        versions.set(id, { header: concurrentHeader, entries: concurrentEntries });
        return route.fulfill({
          status: 409,
          json: { error: "revision_changed" },
        });
      }
      if (approveAttempt === 2) {
        return route.fulfill({
          status: 400,
          json: { error: "iso27001_soa_justification_required", annexACodes: ["A.8.30"] },
        });
      }
      if (approveAttempt === 3 && body.singleOperator !== true) {
        return route.fulfill({
          status: 403,
          json: { error: "independent_approver_required" },
        });
      }
    }
    const frozenEntries = record.entries.map((entry) => ({
      ...entry,
      ...(entry.annexACode === "A.8.30" && !entry.applicable && !entry.justification
        ? { justification: "All software engineering is performed in-house." }
        : {}),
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
        contentDigest: id === "1" ? digestV1 : "d".repeat(64),
      },
      frozenEntries,
    );
    versions.set(id, { header: approvedHeader, entries: frozenEntries });
    return route.fulfill({ json: { access: operator, version: approvedHeader, entries: frozenEntries } });
  });

  // 355-12: Leaving Overview while "Start first SoA from adopted ISO controls" is in flight aborts the request,
  // stays on the destination tab with zero toasts, and resets loading state on return.
  await page.goto("/iso-27001?section=overview");
  await expect(page.getByRole("heading", { level: 1, name: "ISO/IEC 27001" })).toBeVisible();
  const sectionNav = page.getByRole("navigation", { name: "ISO/IEC 27001 sections" });
  const overviewSeedBtn = page.getByRole("button", { name: "Start first SoA from adopted ISO controls", exact: true }).first();
  await expect(overviewSeedBtn).toBeVisible();
  await overviewSeedBtn.click();
  await seedStarted;
  await sectionNav.getByRole("link", { name: "Risk assessment", exact: true }).click();
  try {
    await expect.poll(() => seedAborted).toBe(true);
  } finally {
    releaseOverviewSeed();
  }
  await expect(page).toHaveURL(/section=risks/);
  await expect(page).not.toHaveURL(/section=soa/);
  await expect(notifications(page).getByRole("button", { name: "Dismiss notification" })).toHaveCount(0);
  await sectionNav.getByRole("link", { name: "Overview", exact: true }).click();
  await expect(page).toHaveURL(/\/frameworks\?pack=shipped%2Fiso-iec-27001%2F2022(?:&section=overview)?$/);
  await expect(overviewSeedBtn).toBeVisible();
  await expect(overviewSeedBtn).toBeEnabled();
  await expect(overviewSeedBtn).not.toHaveAttribute("aria-busy", "true");

  // 355-17: SoA seed retries reuse requestId after transient 500 and rotate requestId after non-replayable 400 refusal.
  await sectionNav.getByRole("link", { name: "Statement of Applicability", exact: true }).click();
  await expect(sectionNav.getByRole("link", { name: "Overview", exact: true })).toBeVisible();
  await expect(sectionNav.getByRole("link", { name: "Statement of Applicability", exact: true })).toHaveAttribute("aria-current", "page");
  await expect(sectionNav.getByRole("link", { name: "Risk assessment", exact: true })).toBeVisible();
  await expect(sectionNav.getByRole("link", { name: "Clauses 4–10", exact: true })).toBeVisible();
  await expect(sectionNav.getByRole("link", { name: "Traceability", exact: true })).toBeVisible();
  await expect(sectionNav.getByRole("link", { name: /^Gaps/ })).toBeVisible();

  const soaTable = page.getByRole("table", { name: "ISO 27001 Annex A Statement of Applicability" });
  const soaSeedBtn = page.getByRole("button", { name: "Start first SoA from adopted ISO controls", exact: true }).first();

  // With no Statement of Applicability yet, seeding from the adopted controls is the page's one first action; a blank
  // draft is the quieter way in from the empty state, and neither action is offered twice.
  const pageHeader = page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) });
  await expect(pageHeader.getByRole("button", { name: "Start first SoA from adopted ISO controls", exact: true })).toBeVisible();
  await expect(pageHeader.getByRole("button", { name: "New draft", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Start first SoA from adopted ISO controls", exact: true })).toHaveCount(1);
  await expect(page.getByRole("button", { name: "New draft", exact: true })).toHaveCount(1);
  await page.getByRole("button", { name: "New draft", exact: true }).click();
  const blankDraftDialog = page.getByRole("dialog", { name: "New Statement of Applicability draft" });
  await expect(blankDraftDialog).toBeVisible();
  await blankDraftDialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(blankDraftDialog).toHaveCount(0);

  // Attempt 1 -> 500 transient error
  await soaSeedBtn.click();
  await expect.poll(() => seedPayloads.length).toBe(1);
  await expect(soaTable).toHaveCount(0);
  await expect(soaSeedBtn).toBeEnabled();

  // Attempt 2 -> 400 refusal reuses identical requestId
  await soaSeedBtn.click();
  await expect.poll(() => seedPayloads.length).toBe(2);
  await expect(soaTable).toHaveCount(0);
  await expect(soaSeedBtn).toBeEnabled();
  expect(typeof seedPayloads[0]?.requestId).toBe("string");
  expect(seedPayloads[1]?.requestId).toBe(seedPayloads[0]?.requestId);

  // Attempt 3 -> 201 seeded rotates requestId after refusal
  await soaSeedBtn.click();
  await expect(page.getByText("93 of 93 controls")).toBeVisible();
  expect(seedPayloads).toHaveLength(3);
  expect(seedPayloads[0]).toMatchObject({ workspaceId: operator.workspaceId, memberId: operator.memberId });
  expect(typeof seedPayloads[2]?.requestId).toBe("string");
  expect(seedPayloads[2]?.requestId).not.toBe(seedPayloads[1]?.requestId);
  await dismissToasts(page);

  // 355-40: Opening ?entry= and pressing Browser Back keeps SoA mounted, preserves search filter, and restores focus.
  await markMounted(soaTable, "soa-draft-v1");
  const soaSearch = page.getByRole("searchbox", { name: "Search Annex A controls" });
  await soaSearch.fill("Physical");
  const a71Row = soaTable.getByRole("row").filter({ hasText: "A.7.1 Physical security perimeters" });
  await expect(a71Row).toContainText("Applicable");
  await expect(a71Row).toContainText("Suggested exclusion awaiting review");
  const a71Link = a71Row.getByRole("link", { name: /A\.7\.1/ });
  await expect(a71Link).toHaveAttribute("href", /entry=A\.7\.1/);
  await a71Link.click();
  await expect(page).toHaveURL(/entry=A\.7\.1/);
  const entryDrawer = page.getByRole("dialog", { name: /A\.7\.1/ });
  await expect(entryDrawer).toBeVisible();
  await page.goBack();
  await expect(entryDrawer).toHaveCount(0);
  await expect(page).not.toHaveURL(/entry=/);
  await expect.poll(() => readMountToken(soaTable)).toBe("soa-draft-v1");
  await expect(soaSearch).toHaveValue("Physical");
  await expect(a71Link).toBeFocused();
  await soaSearch.fill("");
  await expect(page.getByText("93 of 93 controls")).toBeVisible();

  // Open A.7.1 via URL-synced <Link>: verify human starter-control title (no raw slug or prefilled rationale/flipTrigger),
  // confirm exclusion keeps justification blank and focuses the textarea, then handle stale 409 and save.
  await a71Link.click();
  await expect(page).toHaveURL(/entry=A\.7\.1/);
  await expect(entryDrawer).toBeVisible();
  await expect(entryDrawer).toContainText("Physical access to sites");
  await expect(entryDrawer).not.toContainText("physical-access");
  await expect(entryDrawer).not.toContainText("Suggested rationale");
  await expect(entryDrawer).not.toContainText("When this flips back to applicable");
  await expect(entryDrawer.getByRole("combobox", { name: /^Applicability/ })).toContainText("Applicable");

  await entryDrawer.getByRole("button", { name: "Confirm exclusion", exact: true }).click();
  await expect(entryDrawer.getByRole("combobox", { name: /^Applicability/ })).toContainText("Excluded");
  const justificationInput = entryDrawer.getByLabel(/^Justification/);
  await expect(justificationInput).toHaveValue("");
  await expect(justificationInput).toBeFocused();

  const operatorJustification = "Hosted solely in managed third-party regions with no workspace-operated physical perimeter.";
  await justificationInput.fill(operatorJustification);

  // 355-51: While the drawer is open at revision 1, a concurrent operator edits A.7.1 (advancing server
  // revision to 2) and a background focus/visibility refetch completes. The drawer must keep what the
  // operator typed intact, stay pinned to opened revision 1, submit expectedRevision: 1 (triggering
  // 409 revision_changed and the reload-draft conflict banner), reload cleanly, and save without remounting.
  const currentV1 = versions.get("1")!;
  const concurrentEntries = currentV1.entries.map((entry) =>
    entry.annexACode === "A.7.1"
      ? {
          ...entry,
          implementationStatus: "implemented" as const,
          linkedControls: [
            {
              controlId: controlChangeMgmt.id,
              controlRevision: controlChangeMgmt.revision,
              controlTitle: controlChangeMgmt.title,
              evidenceDefined: true,
              readinessState: "not_met" as const,
            },
          ],
        }
      : entry);
  const concurrentHeader = summarizeSoaHeader(
    {
      ...currentV1.header,
      revision: 2,
      updatedAt: "2026-12-08T10:05:00Z",
      updatedByMemberId: alex.id,
      updatedBy: alex,
    },
    concurrentEntries,
  );
  versions.set("1", { header: concurrentHeader, entries: concurrentEntries });

  const backgroundRefetch = page.waitForResponse(
    (res) => res.request().method() === "GET" && /\/api\/iso-27001\/soa-versions\/1$/.test(res.url()) && res.status() === 200,
  );
  await page.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));
  await backgroundRefetch;
  await expect(page.getByLabel("Selected SoA version summary")).toContainText("Revision 2");

  // Background refetch must not alter typed inputs; saving still sends opened expectedRevision: 1
  // and receives 409 revision_changed with the reload-draft conflict banner.
  await expect(justificationInput).toHaveValue(operatorJustification);
  await expect(entryDrawer.getByRole("combobox", { name: /^Applicability/ })).toContainText("Excluded");

  await entryDrawer.getByRole("button", { name: "Save entry", exact: true }).click();
  await expect(entryDrawer.getByRole("alert")).toBeVisible();
  await expect(entryDrawer.getByRole("button", { name: "Reload draft", exact: true })).toBeVisible();
  await expect(entryDrawer).toContainText("Revision 1");
  await expect(justificationInput).toHaveValue(operatorJustification);
  expect(updatePayloads).toHaveLength(1);
  expect(updatePayloads[0]).toMatchObject({
    expectedRevision: 1,
    entries: [
      expect.objectContaining({
        annexACode: "A.7.1",
        applicable: false,
        justification: operatorJustification,
        clearSuggestedExclusion: true,
      }),
    ],
  });

  // Reload draft refetches and closes cleanly without discarding prompt; reopening mounts at revision 2.
  await entryDrawer.getByRole("button", { name: "Reload draft", exact: true }).click();
  await expect(entryDrawer).toHaveCount(0);
  await expect(a71Link).toBeFocused();

  await a71Link.click();
  await expect(entryDrawer).toBeVisible();
  await expect(entryDrawer).toContainText("Revision 2");
  await entryDrawer.getByRole("button", { name: "Confirm exclusion", exact: true }).click();
  await entryDrawer.getByLabel(/^Justification/).fill(operatorJustification);
  await entryDrawer.getByRole("button", { name: "Save entry", exact: true }).click();
  await expect(entryDrawer).toHaveCount(0);
  await expect(notifications(page).getByRole("button", { name: "Dismiss notification" })).toHaveCount(1);
  await expect(notifications(page)).toContainText("A.7.1");
  await expect(soaTable.getByRole("row").filter({ hasText: "A.7.1 Physical security perimeters" })).toContainText("Excluded");
  await expect(a71Link).toBeFocused();
  expect(updatePayloads).toHaveLength(2);
  expect(updatePayloads[1]).toMatchObject({ expectedRevision: 2 });

  // Open A.7.2 and dismiss suggestion: keeps Applicability as Applicable and focuses the Applicability combobox
  const a72Row = soaTable.getByRole("row").filter({ hasText: "A.7.2 Physical entry" });
  const a72Link = a72Row.getByRole("link", { name: /A\.7\.2/ });
  await a72Link.click();
  await expect(page).toHaveURL(/entry=A\.7\.2/);
  const a72Drawer = page.getByRole("dialog", { name: /A\.7\.2/ });
  await expect(a72Drawer).toBeVisible();
  await a72Drawer.getByRole("button", { name: "Keep applicable (dismiss suggestion)", exact: true }).click();
  const a72Applicability = a72Drawer.getByRole("combobox", { name: /^Applicability/ });
  await expect(a72Applicability).toContainText("Applicable");
  await expect(a72Applicability).toBeFocused();
  await a72Drawer.getByRole("button", { name: "Save entry", exact: true }).click();
  await expect(a72Drawer).toHaveCount(0);
  await expect(a72Row).not.toContainText("Suggested exclusion awaiting review");
  await expect(a72Link).toBeFocused();

  // Approve dialog: focus restore on Cancel -> stale 409 + reload -> pre-submit missing-justification warning -> 400 -> 403 -> single-operator 200
  const approveTrigger = page.getByRole("button", { name: "Approve version", exact: true });
  await approveTrigger.click();
  const approveDialog = page.getByRole("dialog", { name: /Approve Statement of Applicability v1/ });
  await expect(approveDialog).toBeVisible();
  await approveDialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(approveDialog).toHaveCount(0);
  await expect(approveTrigger).toBeFocused();

  await approveTrigger.click();
  await expect(approveDialog).toBeVisible();
  await approveDialog.getByRole("button", { name: "Approve version", exact: true }).click();
  await expect(approveDialog.getByRole("alert")).toContainText(/changed since you opened it/i);
  await approveDialog.getByRole("button", { name: "Reload draft", exact: true }).click();
  await expect(approveDialog).toHaveCount(0);
  await expect(page.getByLabel("Selected SoA version summary")).toContainText("Revision 5");

  await approveTrigger.click();
  await expect(approveDialog).toBeVisible();
  await expect(approveDialog).toContainText(/1 excluded control lacks a justification/i);

  await approveDialog.getByRole("button", { name: "Approve version", exact: true }).click();
  await expect(approveDialog.getByRole("alert")).toContainText("A.8.30");

  await approveDialog.getByRole("button", { name: "Approve version", exact: true }).click();
  await expect(approveDialog.getByRole("alert")).toContainText(/independent approver|latest edit/i);
  const singleOpCheckbox = approveDialog.getByRole("checkbox", { name: /Approve without an independent approver/ });
  await expect(singleOpCheckbox).toBeVisible();
  await singleOpCheckbox.check();
  await approveDialog.getByRole("button", { name: "Approve version", exact: true }).click();
  await expect(approveDialog).toHaveCount(0);

  expect(approvePayloads).toHaveLength(4);
  expect(approvePayloads[3]).toMatchObject({ expectedRevision: 5, singleOperator: true });

  // Create draft v2 (last edited by Alex Chen), verify 355-45 header CTA names target draft when viewing v1,
  // then verify independent-approver flow hides the single-operator checkbox and submits singleOperator: false.
  await page.getByRole("button", { name: "New draft", exact: true }).first().click();
  const newDraftDialog = page.getByRole("dialog", { name: "New Statement of Applicability draft" });
  await newDraftDialog.getByRole("button", { name: "Create draft", exact: true }).click();
  await expect(newDraftDialog).toHaveCount(0);

  const historyTable = page.getByRole("table", { name: "Statement of Applicability version history" });
  const v1HistoryRow = historyTable.getByRole("row").filter({ hasText: "Version 1" });
  const v2HistoryRow = historyTable.getByRole("row").filter({ hasText: "Version 2" });
  await expect(page.getByRole("button", { name: "Approve version", exact: true })).toBeVisible();
  await v1HistoryRow.getByRole("button", { name: "View", exact: true }).click();
  await expect(page).toHaveURL(/version=1/);
  await expect(page.getByRole("button", { name: "Approve draft v2", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Approve version", exact: true })).toHaveCount(0);
  await v2HistoryRow.getByRole("button", { name: "View", exact: true }).click();
  await expect(page).toHaveURL(/version=2/);
  await expect(page.getByRole("button", { name: "Approve version", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Approve draft v2", exact: true })).toHaveCount(0);

  await page.getByRole("button", { name: "Approve version", exact: true }).click();
  const approveV2Dialog = page.getByRole("dialog", { name: /Approve Statement of Applicability v2/ });
  await expect(approveV2Dialog).toBeVisible();
  await expect(approveV2Dialog.getByRole("checkbox", { name: /Approve without an independent approver/ })).toHaveCount(0);
  await approveV2Dialog.getByRole("button", { name: "Approve version", exact: true }).click();
  await expect(approveV2Dialog).toHaveCount(0);
  expect(approvePayloads).toHaveLength(5);
  expect(approvePayloads[4]).toMatchObject({ expectedRevision: 1 });
  expect(approvePayloads[4]?.singleOperator).not.toBe(true);

  // Switch back to earlier approved v1 and verify immutable read-only view, approver, and "Content fingerprint" label.
  await expect(v1HistoryRow).toContainText("Priya Shah");
  await v1HistoryRow.getByRole("button", { name: "View", exact: true }).click();

  const soaSummaryFacts = page.getByLabel("Selected SoA version summary");
  await expect(soaSummaryFacts).toContainText("Priya Shah");
  await expect(soaSummaryFacts).toContainText("Content fingerprint");
  await expect(soaSummaryFacts).not.toContainText("Content digest");
  await expect(page.getByRole("button", { name: "Export JSON", exact: true }).first()).toBeVisible();

  // 355-40: Approved InfoDrawer switches A.7.1 -> A.7.2 via replace: true, restores focus to A.7.2 on Escape,
  // and unwinds cleanly so 1 Browser Back returns to the prior view.
  await page.goto("/iso-27001?section=overview");
  await expect(page.getByLabel("ISO 27001 ISMS summary")).toBeVisible();
  await page.goto("/iso-27001?section=soa&version=1");
  await expect(soaTable).toBeVisible();
  await markMounted(soaTable, "soa-approved-v1");

  const readOnlyA71Link = soaTable.getByRole("row").filter({ hasText: "A.7.1 Physical security perimeters" }).getByRole("link", { name: /A\.7\.1/ });
  const readOnlyA72Link = soaTable.getByRole("row").filter({ hasText: "A.7.2 Physical entry" }).getByRole("link", { name: /A\.7\.2/ });
  await readOnlyA71Link.click();
  const readOnlyDrawer = page.getByRole("dialog", { name: /A\.7\.1/ });
  await expect(readOnlyDrawer).toContainText("Approved (immutable)");
  await expect(readOnlyDrawer.getByRole("button", { name: "Save entry", exact: true })).toHaveCount(0);

  await readOnlyA72Link.click();
  const readOnlyA72Drawer = page.getByRole("dialog", { name: /A\.7\.2/ });
  await expect(readOnlyA72Drawer).toBeVisible();
  await expect(readOnlyDrawer).toHaveCount(0);
  await expect(page).toHaveURL(/entry=A\.7\.2/);
  await page.keyboard.press("Escape");
  await expect(readOnlyA72Drawer).toHaveCount(0);
  await expect(page).not.toHaveURL(/entry=/);
  await expect.poll(() => readMountToken(soaTable)).toBe("soa-approved-v1");
  await expect(readOnlyA72Link).toBeFocused();
  await page.goBack();
  await expect(page).toHaveURL(/\/frameworks\?pack=shipped%2Fiso-iec-27001%2F2022(?:&section=overview)?$/);

  // 355-48 / 355-52: Invalid ?entry= Annex A code is rejected at parse time without opening a drawer,
  // and subsequent in-page navigation drops it from the URL rather than carrying an invalid route.entry.
  await page.goto("/iso-27001?section=soa&entry=A.6.99");
  await expect(soaTable).toBeVisible();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await page.getByRole("combobox", { name: "Domain" }).click();
  await page.getByRole("option", { name: /A\.6/ }).click();
  await expect(page).toHaveURL(/domain=A\.6/);
  await expect(page).not.toHaveURL(/entry=A\.6\.99/);

  // Invalid deep link ?version=999999 renders explicit unavailable state (no silent fallback, no Retry) and recovers via "Show latest version"
  await page.goto("/iso-27001?section=soa&version=999999");
  await expect(page.getByRole("heading", { level: 2, name: "Statement of Applicability version not found" })).toBeVisible();
  await expect(page.getByRole("table", { name: "ISO 27001 Annex A Statement of Applicability" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Retry", exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "Show latest version", exact: true }).click();
  await expect(page).not.toHaveURL(/version=999999/);
  await expect(page.getByRole("table", { name: "ISO 27001 Annex A Statement of Applicability" })).toBeVisible();
});

test("A Statement of Applicability draft with no decided control cannot be approved, and the approve dialog says why", async ({ page }) => {
  await mockSession(page, () => operator);
  const blankHeader = (entries: Iso27001SoaEntry[], revision: number) => summarizeSoaHeader(
    {
      id: "1",
      versionNumber: 1,
      status: "draft",
      title: "ISO/IEC 27001:2022 Statement of Applicability",
      edition: "2022",
      revision,
      createdAt: "2026-12-08T10:00:00Z",
      createdByMemberId: alex.id,
      createdBy: alex,
      updatedAt: "2026-12-08T10:00:00Z",
      updatedByMemberId: alex.id,
      updatedBy: alex,
      approvedAt: null,
      approvedByMemberId: null,
      approvedBy: null,
      singleOperator: false,
      approvalNote: null,
      contentDigest: null,
      seededFromAdopted: false,
    },
    entries,
  );
  let entries = buildAll93SoaEntries();
  let header = blankHeader(entries, 1);
  const approvePayloads: Record<string, unknown>[] = [];

  await page.route("**/api/controls*", (route) =>
    route.fulfill({ json: { access: operator, controls: [controlChangeMgmt], nextBefore: null } }));
  await page.route("**/api/program/risks/method", (route) =>
    route.fulfill({ json: { access: operator, method: null } }));
  await page.route(/\/api\/program\/risks\/snapshots(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, snapshots: [], nextBefore: null } }));
  await page.route(/\/api\/iso-27001\/readiness(?:\?|$)/, (route) => route.fulfill({
    json: baseReadinessResponse(operator, {
      soaSummary: {
        latestApproved: null,
        activeDraft: header,
        approvedCount: 0,
        canSeedFromAdopted: false,
        adoptedIsoControlCount: 65,
      },
    }),
  }));
  await page.route(/\/api\/iso-27001\/soa-versions(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, versions: [header], nextBefore: null } }));
  await page.route(/\/api\/iso-27001\/soa-versions\/1$/, (route) =>
    route.fulfill({ json: { access: operator, version: header, entries } satisfies Iso27001SoaDetail }));
  await page.route(/\/api\/iso-27001\/soa-versions\/1\/approve$/, (route) => {
    approvePayloads.push(route.request().postDataJSON() as Record<string, unknown>);
    return route.fulfill({ status: 400, json: { error: "iso27001_soa_no_decisions" } });
  });

  await page.goto("/iso-27001?section=soa&version=1");
  await page.getByRole("button", { name: "Approve version", exact: true }).click();
  const approveDialog = page.getByRole("dialog", { name: /Approve Statement of Applicability v1/ });
  await expect(approveDialog).toBeVisible();
  await expectBlockedWithReason(approveDialog, approveDialog.getByRole("button", { name: "Approve version", exact: true }));
  const reason = (await approveDialog.getByRole("status").filter({ hasText: /\S/ }).first().innerText()).trim();
  await expect(approveDialog).toContainText("0 of 93 applicable");
  await approveDialog.getByRole("button", { name: "Cancel", exact: true }).click();
  expect(approvePayloads).toHaveLength(0);

  // Once one control has an implementation status the draft can be approved; the server's refusal still reads plainly.
  entries = buildAll93SoaEntries({ "A.8.32": { implementationStatus: "in_progress" } });
  header = blankHeader(entries, 2);
  await page.reload();
  await page.getByRole("button", { name: "Approve version", exact: true }).click();
  await expect(approveDialog).toContainText("1 of 93 applicable");
  await approveDialog.getByRole("button", { name: "Approve version", exact: true }).click();
  // The server's refusal reads like the reason the dialog gave before.
  await expect(approveDialog.getByRole("alert")).toContainText(reason);
  expect(approvePayloads).toHaveLength(1);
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
    const id = String(10 + snapshots.size);
    const base = sampleRiskSnapshot(id, String(body.title), id === "10" ? digestSnap1 : digestSnap2);
    const frozen: RiskAssessmentSnapshot = id === "10"
      ? {
        ...base,
        riskCount: 2,
        risks: [
          ...base.risks,
          {
            riskId: "2",
            riskRevision: 1,
            title: "Legacy batch settlement signing",
            riskStatement: "Unsigned legacy batch awaits retirement.",
            ownerMemberId: operator.memberId,
            owner: priya,
            scopeEntries: [],
            likelihood: "low",
            impact: "low",
            residualLikelihood: "low",
            residualImpact: "low",
            treatment: { strategy: "accept", rationale: "Retires next quarter." },
            annexACodes: [],
            treatmentItems: [],
            linkedControls: [],
            acceptance: {
              id: "9",
              riskRevision: 1,
              reasonCode: "RESIDUAL_RISK_WITHIN_APPETITE",
              reason: "Draft proposal withdrawn before review.",
              reviewOn: "2027-06-01",
              proposedAt: "2026-12-07T14:00:00Z",
              proposedByMemberId: operator.memberId,
              proposedBy: priya,
              state: "withdrawn",
              decision: null,
              withdrawal: {
                withdrawnAt: "2026-12-07T15:30:00Z",
                withdrawnByMemberId: operator.memberId,
                withdrawnBy: priya,
              },
            },
            ownerAcceptance: null,
          },
        ],
      }
      : base;
    snapshots.set(id, frozen);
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

  // Part A: Save risk method from blank fields (no Pre-fill button), verify focus restore, freeze snapshot, mutate live risk, confirm frozen snapshot stays immutable.
  await page.goto("/iso-27001?section=risks");
  // Until a method is documented, documenting it is the one first action and it is offered once. Freezing a snapshot,
  // which the server allows without a method, stays one step away in the header's "..." and is never dropped.
  await expect(page.getByRole("button", { name: "Document method", exact: true })).toHaveCount(1);
  await expect(page.getByRole("button", { name: "Freeze snapshot", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Edit method", exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "More risk assessment actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Freeze snapshot", exact: true }).click();
  const earlyFreezeDialog = page.getByRole("dialog", { name: "Freeze risk assessment snapshot" });
  await expect(earlyFreezeDialog).toBeVisible();
  await earlyFreezeDialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(earlyFreezeDialog).toHaveCount(0);
  const documentMethodBtn = page.getByRole("button", { name: "Document method", exact: true }).first();
  await documentMethodBtn.click();
  const methodDrawer = page.getByRole("dialog", { name: "Document risk assessment method" });
  await expect(methodDrawer).toBeVisible();
  await expect(methodDrawer.getByRole("button", { name: "Pre-fill starting criteria" })).toHaveCount(0);
  await methodDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(methodDrawer).toHaveCount(0);
  await expect(documentMethodBtn).toBeFocused();

  await documentMethodBtn.click();
  await expect(methodDrawer).toBeVisible();
  await methodDrawer.getByLabel("Method title").fill("Information security risk assessment method");
  await methodDrawer.getByLabel("Low likelihood").fill("Unlikely under existing controls.");
  await methodDrawer.getByLabel("Medium likelihood").fill("Possible based on observed threats or prior incidents.");
  await methodDrawer.getByLabel("High likelihood").fill("Likely without additional controls.");
  await methodDrawer.getByLabel("Low impact").fill("Contained operational disruption.");
  await methodDrawer.getByLabel("Medium impact").fill("Material disruption or limited data exposure.");
  await methodDrawer.getByLabel("High impact").fill("Severe outage or widespread unauthorised disclosure.");
  await methodDrawer.getByLabel("Rating matrix and evaluation criteria").fill("Combine likelihood and impact on a 3x3 scale and re-score residual risk.");
  await methodDrawer.getByLabel("Risk acceptance criteria").fill("Accepted risks require independent approval before acceptance takes effect.");
  await methodDrawer.getByLabel("Review cadence").fill("Review on scheduled cycles and after significant architectural changes.");
  await methodDrawer.getByRole("button", { name: "Save method", exact: true }).click();
  await expect(methodDrawer).toHaveCount(0);

  expect(methodPayloads).toHaveLength(1);
  expect(methodPayloads[0]).toMatchObject({
    expectedRevision: 0,
    title: "Information security risk assessment method",
    likelihoodCriteria: {
      low: "Unlikely under existing controls.",
      medium: "Possible based on observed threats or prior incidents.",
      high: "Likely without additional controls.",
    },
    impactCriteria: {
      low: "Contained operational disruption.",
      medium: "Material disruption or limited data exposure.",
      high: "Severe outage or widespread unauthorised disclosure.",
    },
    ratingMatrixNote: "Combine likelihood and impact on a 3x3 scale and re-score residual risk.",
    acceptanceCriteria: "Accepted risks require independent approval before acceptance takes effect.",
    reviewCadenceNote: "Review on scheduled cycles and after significant architectural changes.",
  });
  await expect(page.getByText("Revision 1")).toBeVisible();
  // With the method documented, freezing a snapshot takes over as the first action and the method is edited from its own section.
  await expect(page.getByRole("button", { name: "Document method", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Edit method", exact: true })).toHaveCount(1);
  await expect(page.getByRole("button", { name: "More risk assessment actions", exact: true })).toHaveCount(0);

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
  await expect(snapDrawer).toContainText("Content fingerprint");
  await expect(snapDrawer).not.toContainText("Content digest");
  await expect(snapDrawer).toContainText("Original frozen mitigation plan enforcing peer review.");
  await expect(snapDrawer).not.toContainText("Live edited after freeze");
  await expect(snapDrawer).toContainText("Withdrawn");
  await expect(snapDrawer).toContainText("Withdrawn by");
  await expect(snapDrawer.locator('time[datetime="2026-12-07T15:30:00Z"]')).toBeVisible();
  await expect(snapDrawer).not.toContainText(/review on/i);

  // 355-46: Closing RiskSnapshotDrawer opened by FreezeSnapshotDialog restores focus inside the page (not document.body).
  await page.keyboard.press("Escape");
  await expect(snapDrawer).toHaveCount(0);
  await expect.poll(() =>
    page.evaluate(() => {
      const active = document.activeElement;
      return active instanceof HTMLElement
        && active !== document.body
        && active !== document.documentElement
        && document.body.contains(active);
    }),
  ).toBe(true);

  // Part B: Open /risk-register?risk=1 — create & complete treatment plan item, reassess residual rating + Annex A code.
  await page.goto("/risk-register?risk=1");
  await expect(page.getByRole("heading", { level: 1, name: liveRisk.title })).toBeVisible();
  await expect(page.getByText("A.8.32")).toBeVisible();

  await page.getByRole("button", { name: "Add treatment item", exact: true }).click();
  const addItemDrawer = page.getByRole("dialog", { name: "Add treatment item" });
  await addItemDrawer.getByLabel("Title").fill("Enable branch protection checks");
  await expect(addItemDrawer.getByRole("button", { name: /^Owner\b/ })).toContainText("Priya Shah");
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
  await expect(page.getByText("Enable branch protection checks", { exact: true })).toBeVisible();

  await page.getByRole("button", { name: "More actions for Enable branch protection checks", exact: true }).click();
  await page.getByRole("menuitem", { name: "Edit", exact: true }).click();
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
  await page.getByRole("option", { name: "1 Rare", exact: true }).click();
  await riskDrawer.getByRole("combobox", { name: /^Residual impact/ }).click();
  await page.getByRole("option", { name: "1 Negligible", exact: true }).click();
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

  // Re-open frozen snapshot "10" after the UI risk reassessment and treatment edits to confirm snapshot immutability,
  // 355-49 rating format, and 355-40 / 355-46 non-modal switch + Browser Back / Escape focus & mount preservation.
  await page.goto("/iso-27001?section=risks");
  await page.getByRole("button", { name: "Freeze snapshot", exact: true }).first().click();
  const freezeSecondDialog = page.getByRole("dialog", { name: "Freeze risk assessment snapshot" });
  await freezeSecondDialog.getByLabel("Snapshot title").fill("Q1 2027 Post-Reassessment Freeze");
  await freezeSecondDialog.getByRole("button", { name: "Freeze snapshot", exact: true }).click();
  await expect(freezeSecondDialog).toHaveCount(0);
  const secondCreatedDrawer = page.getByRole("dialog", { name: "Q1 2027 Post-Reassessment Freeze" });
  await expect(secondCreatedDrawer).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(secondCreatedDrawer).toHaveCount(0);

  const snapshotsTable = page.getByRole("table", { name: "Frozen risk assessment snapshots" });
  await expect(snapshotsTable).not.toContainText("Content digest");
  await markMounted(snapshotsTable, "risks-snapshots-mounted");
  const frozenRow = snapshotsTable.getByRole("row").filter({ hasText: "Q4 2026 ISO Risk Freeze" });
  const secondSnapRow = snapshotsTable.getByRole("row").filter({ hasText: "Q1 2027 Post-Reassessment Freeze" });
  await expect(frozenRow).toBeVisible();
  await expect(secondSnapRow).toBeVisible();
  const snapLink = frozenRow.getByRole("link", { name: "Q4 2026 ISO Risk Freeze", exact: true });
  const secondSnapLink = secondSnapRow.getByRole("link", { name: "Q1 2027 Post-Reassessment Freeze", exact: true });
  // The row's menu inspects a snapshot; the row's own link inspects it too.
  await frozenRow.getByRole("button", { name: "Actions for Q4 2026 ISO Risk Freeze" }).click();
  await page.getByRole("menuitem", { name: "Inspect", exact: true }).click();

  const reopenedSnapDrawer = page.getByRole("dialog", { name: "Q4 2026 ISO Risk Freeze" });
  await expect(reopenedSnapDrawer).toBeVisible();
  await expect(reopenedSnapDrawer).toContainText("Content fingerprint");
  await expect(reopenedSnapDrawer).not.toContainText("Content digest");
  await expect(reopenedSnapDrawer).toContainText("Original frozen mitigation plan enforcing peer review.");
  await expect(reopenedSnapDrawer).not.toContainText("Enable branch protection checks");
  await expect(reopenedSnapDrawer).not.toContainText("A.5.1");
  await page.keyboard.press("Escape");
  await expect(reopenedSnapDrawer).toHaveCount(0);
  await expect.poll(() => frozenRow.evaluate((row) => row.contains(document.activeElement))).toBe(true);

  await snapLink.click();
  await expect(reopenedSnapDrawer).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(reopenedSnapDrawer).toHaveCount(0);
  await expect(snapLink).toBeFocused();

  // Switch snapshot "10" -> "11" behind the non-modal InfoDrawer (replace: true), then verify Browser Back & Escape
  // keep RisksSection mounted and restore focus to snapshot "11"'s trigger.
  await snapLink.click();
  await expect(reopenedSnapDrawer).toBeVisible();
  await secondSnapLink.focus();
  await page.keyboard.press("Enter");
  const snap11Drawer = page.getByRole("dialog", { name: "Q1 2027 Post-Reassessment Freeze" });
  await expect(snap11Drawer).toBeVisible();
  await expect(reopenedSnapDrawer).toHaveCount(0);
  await expect(page).toHaveURL(/snapshot=11/);
  await page.goBack();
  await expect(snap11Drawer).toHaveCount(0);
  await expect(page).not.toHaveURL(/snapshot=/);
  await expect.poll(() => readMountToken(snapshotsTable)).toBe("risks-snapshots-mounted");
  await expect(secondSnapLink).toBeFocused();

  await snapLink.click();
  await expect(reopenedSnapDrawer).toBeVisible();
  await secondSnapLink.focus();
  await page.keyboard.press("Enter");
  await expect(snap11Drawer).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(snap11Drawer).toHaveCount(0);
  await expect(page).not.toHaveURL(/snapshot=/);
  await expect.poll(() => readMountToken(snapshotsTable)).toBe("risks-snapshots-mounted");
  await expect(secondSnapLink).toBeFocused();

  // Invalid deep link ?snapshot=999999 renders the not-found line, no Retry, and only the drawer's own Close
  await page.goto("/iso-27001?section=risks&snapshot=999999");
  const missingSnapDrawer = page.getByRole("dialog", { name: "Risk assessment snapshot" });
  await expect(missingSnapDrawer).toBeVisible();
  await expect(missingSnapDrawer.getByRole("heading", { name: "Risk assessment snapshot not found" })).toBeVisible();
  await expect(missingSnapDrawer.getByRole("alert")).toHaveCount(0);
  await expect(missingSnapDrawer.getByRole("button", { name: "Retry", exact: true })).toHaveCount(0);
  const notFoundCloseBtn = missingSnapDrawer.getByRole("button", { name: "Close", exact: true });
  await expect(notFoundCloseBtn).toHaveCount(1);
  await notFoundCloseBtn.click();
  await expect(missingSnapDrawer).toHaveCount(0);
  await expect(page).not.toHaveURL(/snapshot=999999/);
});

test("a snapshot's Export JSON in its row menu says it is busy, then downloads the file", { tag: "@webkit" }, async ({ page }) => {
  await mockSession(page, () => operator);
  const title = "Q1 2027 Post-Reassessment Freeze";
  const snapshot = sampleRiskSnapshot("11", title, digestSnap2);
  const { method: _method, risks: _risks, ...header } = snapshot;
  const exports: string[] = [];
  let releaseExport = () => {};
  const exportHeld = new Promise<void>((resolve) => { releaseExport = resolve; });

  await page.route(/\/api\/iso-27001\/readiness(?:\?|$)/, (route) => route.fulfill({
    json: baseReadinessResponse(operator, {
      riskSummary: {
        methodDocumented: false,
        methodUpdatedAt: null,
        totalRisks: 1,
        untreatedCount: 0,
        acceptedWithoutApprovalCount: 0,
        overdueTreatmentItemCount: 0,
        latestSnapshot: header,
        snapshotCount: 1,
      },
    }),
  }));
  await page.route("**/api/program/risks/method", (route) => route.fulfill({ json: { access: operator, method: null } }));
  await page.route(/\/api\/program\/risks\/snapshots(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, snapshots: [header], nextBefore: null } }));
  await page.route(/\/api\/program\/risks\/snapshots\/(\d+)\/export$/, async (route) => {
    exports.push(/\/snapshots\/(\d+)\/export$/.exec(route.request().url())?.[1] ?? "");
    await exportHeld;
    return route.fulfill({
      headers: { "Content-Disposition": 'attachment; filename="risk-assessment-snapshot-11.json"' },
      json: snapshot,
    });
  });

  await page.goto("/iso-27001?section=risks");
  const row = page.getByRole("table", { name: "Frozen risk assessment snapshots" }).getByRole("row").filter({ hasText: title });
  const rowMenu = row.getByRole("button", { name: `Actions for ${title}` });
  const download = page.waitForEvent("download");
  await rowMenu.click();
  await page.getByRole("menuitem", { name: "Export JSON", exact: true }).click();
  await expect.poll(() => exports).toEqual(["11"]);

  // While the file is made, the row's menu button reads as busy.
  await expect(rowMenu).toHaveAttribute("aria-busy", "true");

  // Until the file is made, the row says so and offers no second export.
  await rowMenu.click();
  await expect(page.getByRole("menuitem", { name: "Exporting…", exact: true })).toBeDisabled();
  await page.keyboard.press("Escape");

  releaseExport();
  expect((await download).suggestedFilename()).toBe("risk-assessment-snapshot-11.json");
  await expect(notifications(page)).toContainText("Risk assessment snapshot exported.");
  await expect(rowMenu).not.toHaveAttribute("aria-busy", "true");
  await rowMenu.click();
  await expect(page.getByRole("menuitem", { name: "Export JSON", exact: true })).toBeEnabled();
  expect(exports).toEqual(["11"]);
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

  function approvedSoaHeader(forReviewer: boolean, version: "1" | "2" = "1"): Iso27001SoaHeader {
    const actorRef = forReviewer ? priyaReviewerRef : priya;
    return summarizeSoaHeader(
      {
        id: version,
        versionNumber: Number(version),
        status: "approved",
        title: `ISO/IEC 27001:2022 SoA v${version}`,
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
        approvalNote: `Approved v${version} for Stage 1 audit.`,
        contentDigest: version === "1" ? digestV1 : "e".repeat(64),
        seededFromAdopted: version === "1",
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

  let selectedSoaId: "1" | "2" | null = null;
  let selectedSnapshotIds: string[] = [];
  let extraVendorIds: string[] = [];
  let failSoaReplaceOnce = true;
  let engagementDetailFetches = 0;
  let attachedPolicies: Array<{ policyId: string; revision: number; title: string; effectiveFrom: string }> = [];
  const digestSnap3 = "f".repeat(64);
  const feedbackEntries: RecordedFeedbackEvent[] = [];
  const selectSoaPayloads: Record<string, unknown>[] = [];
  const selectSnapshotPayloads: Record<string, unknown>[] = [];
  const addEvidencePayloads: Record<string, unknown>[] = [];
  const deleteSoaCalls: number[] = [];
  const deleteSnapshotCalls: string[] = [];
  const feedbackPayloads: Record<string, unknown>[] = [];
  const reviewerOperatorUrls: string[] = [];

  function buildEngagement(isRev: boolean) {
    return {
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
    };
  }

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
  await page.route(/\/api\/audit-engagements(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: activeAccess,
        engagements: [],
        nextAfter: null,
      },
    }));
  await page.route("**/api/members*", (route) =>
    route.fulfill({ json: { access: operator, signInMethod: "accessCode", members: [], totals: null, nextAfter: null } }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({
      json: memberPage(operator, [
        [operator.memberId, priya.displayName],
        [reviewer.memberId, marco.displayName],
      ]),
    }));
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, packs: [activeIsoPack] } }));

  await routeEvidenceCandidates(page, operator, [
    policyCandidate({
      id: "7",
      title: "Information Security Policy",
      lastPublishedAt: "2026-01-15T10:00:00Z",
      effectiveFrom: "2026-01-15",
    }),
  ]);
  await page.route("**/api/audit-engagements/period-preview", (route) => {
    const body = route.request().postDataJSON() as { records: Array<Record<string, unknown>> };
    return route.fulfill({
      json: {
        access: operator,
        records: body.records.map((record) => ({
          record,
          status: "in_period",
          governingDate: "2026-01-15",
          governingDateKind: "in_force",
        })),
      },
    });
  });

  await page.route(`**/api/audit-engagements/${engagementId}`, (route) => {
    engagementDetailFetches += 1;
    const isRev = activeAccess.role === "reviewer";
    const snap1 = sampleRiskSnapshot("10", "Q4 2026 ISO Risk Freeze", digestSnap1, isRev);
    const snap3 = sampleRiskSnapshot("12", "Q3 2026 Baseline Freeze", digestSnap3, isRev);
    const { method: _m1, risks: _r1, ...snap1Header } = snap1;
    const { method: _m3, risks: _r3, ...snap3Header } = snap3;
    const riskSnapshots = [snap1Header, snap3Header].filter((item) => selectedSnapshotIds.includes(item.id));
    return route.fulfill({
      json: {
        access: activeAccess,
        engagement: buildEngagement(isRev),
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
        ...(attachedPolicies.length > 0 ? { policies: attachedPolicies } : {}),
        ...(extraVendorIds.length > 0 ? { vendorIds: extraVendorIds } : {}),
        ...(selectedSoaId ? { iso27001Soa: approvedSoaHeader(isRev, selectedSoaId) } : {}),
        ...(riskSnapshots.length > 0 ? { riskSnapshots } : {}),
      },
    });
  });

  await page.route(`**/api/audit-engagements/${engagementId}/evidence`, async (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    addEvidencePayloads.push(body);
    if (Array.isArray(body.policyIds) && body.policyIds.includes("7")) {
      attachedPolicies = [
        { policyId: "7", revision: 1, title: "Information Security Policy", effectiveFrom: "2026-01-15" },
      ];
    }
    return route.fulfill({ status: 201, json: buildEngagement(false) });
  });

  await page.route(/\/api\/iso-27001\/soa-versions(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: activeAccess,
        versions: [approvedSoaHeader(false, "2"), approvedSoaHeader(false, "1")],
        nextBefore: null,
      },
    }));

  await page.route(/\/api\/program\/risks\/snapshots(?:\?|$)/, (route) => {
    const { method: _m1, risks: _r1, ...h1 } = sampleRiskSnapshot("10", "Q4 2026 ISO Risk Freeze", digestSnap1);
    const { method: _m2, risks: _r2, ...h2 } = sampleRiskSnapshot("11", "Unselected Q3 Snapshot", digestSnap2);
    return route.fulfill({ json: { access: activeAccess, snapshots: [h1, h2], nextBefore: null } });
  });

  await page.route(`**/api/audit-engagements/${engagementId}/iso-27001-soa`, async (route) => {
    const isRev = activeAccess.role === "reviewer";
    if (route.request().method() === "DELETE") {
      deleteSoaCalls.push(1);
      return route.fulfill({ status: 409, json: { error: "conflict" } });
    }
    if (route.request().method() === "PUT") {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      selectSoaPayloads.push(body);
      const requestedId = body.soaVersionId === "2" ? "2" : "1";
      if (requestedId === "2" && failSoaReplaceOnce) {
        failSoaReplaceOnce = false;
        return route.fulfill({ status: 500, json: { error: "internal_error" } });
      }
      selectedSoaId = requestedId;
      return route.fulfill({ json: { access: activeAccess, iso27001Soa: approvedSoaHeader(false, requestedId) } });
    }
    return route.fulfill({
      json: { access: activeAccess, version: approvedSoaHeader(isRev, selectedSoaId ?? "1"), entries: soaEntries },
    });
  });

  await page.route(`**/api/audit-engagements/${engagementId}/risk-snapshots`, async (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    selectSnapshotPayloads.push(body);
    if (!selectedSnapshotIds.includes("10")) selectedSnapshotIds.push("10");
    const { method: _m, risks: _r, ...header } = sampleRiskSnapshot("10", "Q4 2026 ISO Risk Freeze", digestSnap1);
    return route.fulfill({ status: 201, json: { access: activeAccess, snapshot: header } });
  });

  await page.route(new RegExp(`/api/audit-engagements/${engagementId}/risk-snapshots/(\\d+)$`), (route) => {
    const id = /\/risk-snapshots\/(\d+)$/.exec(route.request().url())?.[1] ?? "";
    if (route.request().method() === "DELETE") {
      deleteSnapshotCalls.push(id);
      return route.fulfill({ status: 409, json: { error: "conflict" } });
    }
    const isRev = activeAccess.role === "reviewer";
    const snapshot = id === "12"
      ? sampleRiskSnapshot("12", "Q3 2026 Baseline Freeze", digestSnap3, isRev)
      : (() => {
        const base = sampleRiskSnapshot("10", "Q4 2026 ISO Risk Freeze", digestSnap1, isRev);
        const actorRef = isRev ? priyaReviewerRef : priya;
        return {
          ...base,
          risks: base.risks.map((entry, idx) => (idx === 0 ? {
            ...entry,
            acceptance: {
              id: "77",
              riskRevision: 1,
              reasonCode: "RESIDUAL_RISK_WITHIN_APPETITE" as const,
              reason: "Temporarily accepted during cutover.",
              reviewOn: "2027-06-30",
              proposedAt: "2026-12-08T09:00:00Z",
              proposedByMemberId: operator.memberId,
              proposedBy: actorRef,
              state: "approved" as const,
              decision: {
                decision: "approved" as const,
                reason: "Solo operator sign-off during initial rollout.",
                decidedAt: "2026-12-08T09:05:00Z",
                decidedByMemberId: operator.memberId,
                decidedBy: actorRef,
                singleOperator: true,
              },
              withdrawal: null,
            },
          } : entry)),
        };
      })();
    return route.fulfill({ json: { access: activeAccess, snapshot } });
  });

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
  await page.goto(`/audit-engagements?engagement=${engagementId}&section=governance`);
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
  await page.goto(`/audit-engagements?engagement=${engagementId}&section=governance`);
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
  await expect(soaInspector).toContainText("Content fingerprint");
  await expect(soaInspector).not.toContainText("Content digest");
  await expect(soaInspector).toContainText("A.7.1");
  await expect(soaInspector).toContainText("Cloud-only infrastructure with no organisation-operated server rooms.");
  await page.keyboard.press("Escape");
  await expect(soaInspector).toHaveCount(0);

  // Inspect selected snapshot via engagement-scoped GET
  await snapshotsRegion.getByRole("button", { name: "Inspect Q4 2026 ISO Risk Freeze", exact: true }).click();
  const snapInspector = page.getByRole("dialog", { name: "Q4 2026 ISO Risk Freeze" });
  await expect(snapInspector).toBeVisible();
  await expect(snapInspector).toContainText("Content fingerprint");
  await expect(snapInspector).not.toContainText("Content digest");
  await expect(snapInspector).toContainText("Original frozen mitigation plan enforcing peer review.");
  await expect(snapInspector).toContainText("No independent approver");
  await page.keyboard.press("Escape");
  await expect(snapInspector).toHaveCount(0);

  // Record reviewer disposition on ISO SoA and verify rendered DispositionText
  await soaRegion.getByRole("button", { name: /Record disposition for ISO 27001 Statement of Applicability Version 1/ }).click();
  const soaDispDrawer = page.getByRole("dialog", { name: "Record disposition" });
  await soaDispDrawer.getByRole("radio", { name: "Accepted", exact: true }).check();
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

  // Part C: Operator encounters 409 conflict removing reviewed SoA/snapshot (with focus restore on ConfirmDialog close),
  // switches between two selected snapshots behind the non-modal inspector (355-46), and exercises 355-41 at 49->50/50
  // in AddEvidenceDrawer plus SelectionTray parity in CreateEngagementForm.
  activeAccess = operator;
  selectedSnapshotIds = ["10", "12"];
  extraVendorIds = Array.from({ length: 46 }, (_, idx) => String(1001 + idx));
  await page.goto(`/audit-engagements?engagement=${engagementId}&section=governance`);
  await expect(page.getByRole("heading", { level: 1, name: "ISO 27001 Stage 1 Audit" })).toBeVisible();

  const removeSoaMenuBtn = page.getByRole("button", { name: "More actions for ISO 27001 Statement of Applicability", exact: true });
  await removeSoaMenuBtn.click();
  await page.getByRole("menuitem", { name: "Remove from engagement", exact: true }).click();
  const removeSoaDialog = page.getByRole("alertdialog", { name: /Remove Version 1 from this engagement/ });
  await expect(removeSoaDialog).toBeVisible();
  await removeSoaDialog.getByRole("button", { name: "Remove", exact: true }).click();
  await expect(removeSoaDialog).toContainText(/already has reviewer feedback/i);
  expect(deleteSoaCalls).toHaveLength(1);
  await removeSoaDialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(removeSoaDialog).toHaveCount(0);
  await expect(removeSoaMenuBtn).toBeFocused();

  const removeSnapMenuBtn = page.getByRole("button", { name: "More actions for Q4 2026 ISO Risk Freeze", exact: true });
  await removeSnapMenuBtn.click();
  await page.getByRole("menuitem", { name: "Remove from engagement", exact: true }).click();
  const removeSnapDialog = page.getByRole("alertdialog", { name: /Remove Q4 2026 ISO Risk Freeze from this engagement/ });
  await expect(removeSnapDialog).toBeVisible();
  await removeSnapDialog.getByRole("button", { name: "Remove", exact: true }).click();
  await expect(removeSnapDialog).toContainText(/already has reviewer feedback/i);
  expect(deleteSnapshotCalls).toEqual(["10"]);
  await removeSnapDialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(removeSnapDialog).toHaveCount(0);
  await expect(removeSnapMenuBtn).toBeFocused();

  // 355-46: Switching selected risk snapshots behind the non-modal InfoDrawer restores focus to Snapshot 2's Inspect button on Escape.
  const opSnapshotsRegion = page.getByRole("region", { name: "Risk assessment snapshots" });
  const inspectSnap1Btn = opSnapshotsRegion.getByRole("button", { name: "Inspect Q4 2026 ISO Risk Freeze", exact: true });
  const inspectSnap2Btn = opSnapshotsRegion.getByRole("button", { name: "Inspect Q3 2026 Baseline Freeze", exact: true });
  await inspectSnap1Btn.click();
  const opSnap1Drawer = page.getByRole("dialog", { name: "Q4 2026 ISO Risk Freeze" });
  await expect(opSnap1Drawer).toBeVisible();
  // Activate Snapshot 2's Inspect button via keyboard behind the non-modal end-docked InfoDrawer.
  await inspectSnap2Btn.focus();
  await page.keyboard.press("Enter");
  const opSnap2Drawer = page.getByRole("dialog", { name: "Q3 2026 Baseline Freeze" });
  await expect(opSnap2Drawer).toBeVisible();
  await expect(opSnap1Drawer).toHaveCount(0);
  await page.keyboard.press("Escape");
  await expect(opSnap2Drawer).toHaveCount(0);
  await expect(inspectSnap2Btn).toBeFocused();

  // 355-41: AddEvidenceDrawer at 49/50 (heldIsoSoaVersionId = "1"): policy + SoA v2 replacement shows "2 of 2 selected"
  // with 2 removable tokens; partial commit brings engagement to 50/50 while keeping SoA replacement visible & submittable.
  await page
    .getByRole("navigation", { name: "Audit engagement sections", exact: true })
    .getByRole("link", { name: /^Selected evidence/ })
    .click();
  await expect.poll(() => new URL(page.url()).searchParams.get("section")).toBe("evidence");
  const openAddEvidenceBtn = page.getByRole("region", { name: /^Selected evidence/ }).getByRole("button", { name: "Add evidence", exact: true });
  await openAddEvidenceBtn.click();
  const addEvidenceDrawer = page.getByRole("dialog", { name: "Add evidence" });
  await expect(addEvidenceDrawer).toBeVisible();
  const policyCheckbox = addEvidenceDrawer
    .getByRole("table", { name: "Evidence records", exact: true })
    .getByRole("checkbox", { name: "Information Security Policy", exact: true });
  await policyCheckbox.check();

  await addEvidenceDrawer.getByRole("button", { name: "Browse ISO 27001 records", exact: true }).click();
  const soaReplaceCombo = addEvidenceDrawer.getByRole("combobox", { name: /^Approved ISO 27001 Statement of Applicability/ });
  await expect(soaReplaceCombo).toBeEnabled();
  await soaReplaceCombo.click();
  await page.getByRole("option", { name: /Version 2/ }).click();

  await expect(trayCount(addEvidenceDrawer)).toHaveText("2 of 2 selected");
  await showTrayItems(addEvidenceDrawer);
  const addTray = addEvidenceDrawer.getByLabel("Selected items", { exact: true });
  await expect(addTray.getByRole("listitem")).toHaveCount(2);
  await expect(addTray.getByRole("button", { name: /^Remove Information Security Policy/ })).toBeVisible();
  await expect(addTray.getByRole("button", { name: /^Remove Version 2/ })).toBeVisible();

  const fetchesBeforePartial = engagementDetailFetches;
  await addEvidenceDrawer.getByRole("button", { name: "Add evidence", exact: true }).click();
  await expect(addEvidenceDrawer.getByRole("alert")).toContainText(/Earlier selections were added/i);
  await expect.poll(() => engagementDetailFetches).toBeGreaterThan(fetchesBeforePartial);
  expect(addEvidencePayloads).toHaveLength(1);
  expect(addEvidencePayloads[0]).toMatchObject({ policyIds: ["7"] });

  // Engagement is now at 50/50: SoA replacement selector stays visible (not hidden behind EmptyState),
  // SelectionTray shows "1 of 1 selected" with 1 removable token, and "Add evidence" stays enabled.
  await expect(addEvidenceDrawer.getByRole("table", { name: "Evidence records", exact: true })).toHaveCount(0);
  await expect(soaReplaceCombo).toBeVisible();
  await expect(soaReplaceCombo).toBeEnabled();
  await expect(soaReplaceCombo).toContainText("Version 2");
  await expect(trayCount(addEvidenceDrawer)).toHaveText("1 of 1 selected");
  await showTrayItems(addEvidenceDrawer);
  await expect(addTray.getByRole("listitem")).toHaveCount(1);
  const removeSoaTokenBtn = addTray.getByRole("button", { name: /^Remove Version 2/ });
  await expect(removeSoaTokenBtn).toBeVisible();
  const submitAddEvidenceBtn = addEvidenceDrawer.getByRole("button", { name: "Add evidence", exact: true });
  await expect(submitAddEvidenceBtn).toBeEnabled();

  // Removing the SoA token clears isDirty so Cancel closes cleanly without "Discard changes?".
  await removeSoaTokenBtn.click();
  await expect(trayCount(addEvidenceDrawer)).toHaveText("0 of 1 selected");
  await expect(addTray.getByRole("listitem")).toHaveCount(0);
  await expect(submitAddEvidenceBtn).toBeDisabled();
  await addEvidenceDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(page.getByRole("alertdialog", { name: "Discard changes?" })).toHaveCount(0);
  await expect(addEvidenceDrawer).toHaveCount(0);

  // Re-opening at 50/50 keeps SoA replacement directly available and submits ONLY PUT /iso-27001-soa.
  await openAddEvidenceBtn.click();
  await expect(addEvidenceDrawer).toBeVisible();
  await expect(soaReplaceCombo).toBeVisible();
  await expect(soaReplaceCombo).toBeEnabled();
  await expect(trayCount(addEvidenceDrawer)).toHaveText("0 of 1 selected");
  await soaReplaceCombo.click();
  await page.getByRole("option", { name: /Version 2/ }).click();
  await expect(trayCount(addEvidenceDrawer)).toHaveText("1 of 1 selected");
  await submitAddEvidenceBtn.click();
  await expect(addEvidenceDrawer).toHaveCount(0);
  await page
    .getByRole("navigation", { name: "Audit engagement sections", exact: true })
    .getByRole("link", { name: "Policies & scope", exact: true })
    .click();
  await expect(page.locator("#engagement-detail").getByText("Information Security Policy")).toBeVisible();
  expect(addEvidencePayloads).toHaveLength(1);
  expect(selectSoaPayloads).toEqual([
    expect.objectContaining({ soaVersionId: "1" }),
    expect.objectContaining({ soaVersionId: "2" }),
    expect.objectContaining({ soaVersionId: "2" }),
  ]);

  // 355-41: CreateEngagementForm SelectionTray parity for ISO 27001 SoA + risk snapshots.
  await page.goto("/audit-engagements");
  await page.getByRole("button", { name: "New engagement", exact: true }).click();
  const createDrawer = page.getByRole("dialog", { name: "Create audit engagement" });
  await expect(createDrawer).toBeVisible();
  await createDrawer.getByRole("button", { name: "Choose ISO 27001 records", exact: true }).click();
  await createDrawer.getByRole("combobox", { name: /^Approved ISO 27001 Statement of Applicability/ }).click();
  await page.getByRole("option", { name: /Version 1/ }).click();
  await createDrawer.getByRole("combobox", { name: /^Frozen risk assessment snapshots/ }).click();
  await page.getByRole("option", { name: /Q4 2026 ISO Risk Freeze/ }).click();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("listbox")).toHaveCount(0);

  // The tray that totals every selection belongs to the evidence step.
  await fillEngagementScope(page);
  await continueToEvidence(createDrawer);
  await expect(trayCount(createDrawer)).toHaveText("2 of 50 selected");
  await showTrayItems(createDrawer);
  const createTray = createDrawer.getByLabel("Selected items", { exact: true });
  await expect(createTray.getByRole("listitem")).toHaveCount(2);
  const removeCreateSoaBtn = createTray.getByRole("button", { name: /^Remove Version 1/ });
  await expect(removeCreateSoaBtn).toBeVisible();
  await expect(createTray.getByRole("button", { name: /^Remove Q4 2026 ISO Risk Freeze/ })).toBeVisible();

  await removeCreateSoaBtn.click();
  await expect(trayCount(createDrawer)).toHaveText("1 of 50 selected");
  await expect(createTray.getByRole("listitem")).toHaveCount(1);
  await expect(createTray.getByRole("button", { name: /^Remove Version 1/ })).toHaveCount(0);

  // Part D: Operator sees reviewer dispositions separately on /iso-27001?section=overview without merging into org readiness
  await page.goto("/iso-27001?section=overview");
  await expect(page.getByLabel("ISO 27001 ISMS summary")).toContainText("0%");
  await expect(page.getByLabel("ISO 27001 ISMS summary")).toContainText("0 of 100");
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
  let objectives: IsmsObjective[] = [
    {
      id: "6",
      title: "Zero overdue high risks",
      description: "Close or approve every high-severity risk treatment action before its target date.",
      measurementMethod: "Monthly risk register overdue treatment audit.",
      targetOn: "2026-12-01",
      ownerMemberId: operator.memberId,
      owner: priya,
      ownerActive: true,
      status: "met",
      linkedControlIds: ["101"],
      revision: 1,
      createdAt: "2026-10-01T10:00:00Z",
      createdByMemberId: operator.memberId,
      createdBy: priya,
      updatedAt: "2026-12-01T10:00:00Z",
      updatedByMemberId: operator.memberId,
      updatedBy: priya,
    },
  ];

  await page.route("**/api/controls*", (route) =>
    route.fulfill({ json: { access: operator, controls: [controlChangeMgmt], nextBefore: null } }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: memberPage(operator, [[operator.memberId, priya.displayName]]) }));
  await page.route(/\/api\/iso-27001\/soa-versions(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, versions: [], nextBefore: null } }));
  await page.route(/\/api\/iso-27001\/soa-versions\/\d+$/, (route) =>
    route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/program/risks/method", (route) =>
    route.fulfill({ json: { access: operator, method: null } }));
  await page.route(/\/api\/program\/risks\/snapshots(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, snapshots: [], nextBefore: null } }));
  await page.route(/\/api\/program\/risks\/snapshots\/\d+$/, (route) =>
    route.fulfill({ status: 404, json: { error: "not_found" } }));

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

  await page.route(/\/api\/iso-27001\/readiness(?:\?|$)/, (route) => {
    const base = baseReadinessResponse(operator);
    return route.fulfill({
      json: {
        ...base,
        clauses: base.clauses.map((clause) =>
          clause.clause === "6"
            ? {
                ...clause,
                metrics: [
                  { key: "risk_method_documented", label: "Risk assessment method documented", count: 1 },
                  { key: "risks_total", label: "Total risks", count: 2 },
                  { key: "soa_approved_versions", label: "Approved SoA versions", count: 1 },
                  { key: "active_objectives", label: "Active objectives", count: 1 },
                  { key: "met_objectives", label: "Met objectives", count: 1 },
                  { key: "total_objectives", label: "Total objectives", count: 2 },
                ],
              }
            : clause),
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
          {
            riskId: "2",
            riskTitle: "Stale privileged access keys",
            riskRevision: 1,
            inherentLikelihood: "high",
            inherentImpact: "medium",
            residualLikelihood: "low",
            residualImpact: "low",
            treatmentRationale: "Rotate privileged API keys on a quarterly schedule.",
            treatmentItems: [],
            controls: [],
            traceGaps: ["no_linked_control"],
          },
        ],
      },
    });
  });

  // AC 4: Clauses 4-10 links, all Clause 6 metrics without truncation ("Documented" not ": 1"), Met objective Done mark, and ObjectiveDrawer focus restore
  await page.goto("/iso-27001?section=clauses");
  const clausesRegion = page.getByRole("region", { name: /^Clause \d+ — / });
  const clause6 = page.getByRole("region", { name: /^Clause 6 — / });
  await clause6.getByRole("button", { name: "Live metrics", exact: true }).click();
  await expect(clause6).toContainText(/Risk assessment method\s*Documented/);
  await expect(clause6).not.toContainText("Risk assessment method documented");
  await expect(clause6).toContainText(/Total risks\s*2/);
  await expect(clause6).toContainText(/Approved SoA versions\s*1/);
  await expect(clause6).toContainText(/Active objectives\s*1/);
  await expect(clause6).toContainText(/Met objectives\s*1/);
  await expect(clause6).toContainText(/Total objectives\s*2/);

  await expect(clausesRegion.getByRole("link", { name: /Program scope/ })).toHaveAttribute("href", "/settings/program-scope");
  await expect(clausesRegion.getByRole("link", { name: /Policies/ })).toHaveAttribute("href", "/policies");
  await expect(clausesRegion.getByRole("link", { name: /Members and roles/ })).toHaveAttribute("href", "/settings/members");
  await expect(clausesRegion.getByRole("link", { name: /Risk register/ })).toHaveAttribute("href", "/risk-register");
  await expect(clausesRegion.getByRole("link", { name: /Internal audits & reviews/ })).toHaveAttribute("href", "/audits/internal");
  await expect(clausesRegion.getByRole("link", { name: /Corrective actions/ })).toHaveAttribute(
    "href",
    "/corrective-actions",
  );

  // The objectives are a view of the tab, opened from their row under Clause 6.
  await clause6.getByRole("link", { name: "Information security objectives (6.2)", exact: true }).click();
  await expect(page).toHaveURL(/tab=objectives/);
  const objectivesTable = page.getByRole("table", { name: "Clause 6.2 ISMS objectives" });
  const metObjectiveRow = objectivesTable.getByRole("row").filter({ hasText: "Zero overdue high risks" });
  await expect(metObjectiveRow.locator('[data-status-form="done"]')).toContainText("Met");

  const addObjectiveBtn = page.getByRole("button", { name: "Add objective", exact: true }).first();
  await addObjectiveBtn.click();
  const objDrawer = page.getByRole("dialog", { name: "Add ISMS objective" });
  await expect(objDrawer).toBeVisible();
  await objDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(objDrawer).toHaveCount(0);
  await expect(addObjectiveBtn).toBeFocused();

  await addObjectiveBtn.click();
  await objDrawer.getByLabel("Objective title").fill("100% production change peer approval");
  await objDrawer.getByLabel("Description").fill("Ensure every production change has an independent review before deploy.");
  await objDrawer.getByLabel("Measurement method").fill("Automated GitHub branch-protection check pass rate across production repos.");
  await objDrawer.getByLabel("Target date").fill("2027-06-30");
  await objDrawer.getByRole("button", { name: "Add objective", exact: true }).click();
  await expect(objDrawer).toHaveCount(0);
  await expect(addObjectiveBtn).toBeFocused();

  expect(objectivePayloads).toHaveLength(1);
  expect(objectivePayloads[0]).toMatchObject({
    title: "100% production change peer approval",
    targetOn: "2027-06-30",
    ownerMemberId: operator.memberId,
  });
  await expect(objectivesTable).toContainText("100% production change peer approval");

  // Switching sections clears stale section-specific query params (version, domain, entry, snapshot, risk, gapKind) while preserving engagementId
  const sectionNav = page.getByRole("navigation", { name: "ISO/IEC 27001 sections" });
  await page.goto("/iso-27001?section=soa&version=1&domain=A.7&entry=A.7.1&engagementId=eng-iso-1");
  await sectionNav.getByRole("link", { name: "Risk assessment", exact: true }).click();
  await expect(page).toHaveURL(/section=risks/);
  await expect(page).toHaveURL(/engagementId=eng-iso-1/);
  await expect(page).not.toHaveURL(/(?:^|[?&])(version|domain|entry)=/);

  // The snapshot drawer opens over the end of the tab row, so the switch goes by keyboard.
  await page.goto("/iso-27001?section=risks&snapshot=10&engagementId=eng-iso-1");
  await sectionNav.getByRole("link", { name: "Traceability", exact: true }).press("Enter");
  await expect(page).toHaveURL(/section=traceability/);
  await expect(page).toHaveURL(/engagementId=eng-iso-1/);
  await expect(page).not.toHaveURL(/(?:^|[?&])snapshot=/);

  // AC 5: Traceability chain drawer with reachable links to control, Annex A citation with edition, in-force policy, and evidence,
  // plus 355-40 / 355-46 Browser Back & non-modal switch + Escape focus/mount/history unwind.
  const traceTable = page.getByRole("table", { name: "Treatment-to-evidence traceability" });
  await expect(traceTable).toContainText("Unapproved change reaches production");
  await expect(traceTable).toContainText("A.8.32 (2022)");
  await markMounted(traceTable, "traceability-table-mounted");

  const inspectTraceBtn = traceTable.getByRole("link", {
    name: "Unapproved change reaches production",
    exact: true,
  });
  const inspectTraceRow2Btn = traceTable.getByRole("link", {
    name: "Stale privileged access keys",
    exact: true,
  });
  await inspectTraceBtn.click();
  await expect(page).toHaveURL(/risk=1/);
  await expect(page).toHaveURL(/engagementId=eng-iso-1/);
  const traceDrawer = page.getByRole("dialog", { name: "Unapproved change reaches production" });
  await expect(traceDrawer).toBeVisible();
  await expect(traceDrawer.getByRole("link", { name: controlChangeMgmt.title })).toHaveAttribute(
    "href",
    "/controls/101?revision=2",
  );
  await expect(traceDrawer.getByRole("link", { name: /A\.8\.32 \(ISO 27001:2022\)/ })).toHaveAttribute(
    "href",
    "/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.8.32",
  );
  await expect(traceDrawer.getByRole("link", { name: "Change Management Policy" })).toHaveAttribute("href", "/policies/7");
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

  await page.goBack();
  await expect(traceDrawer).toHaveCount(0);
  await expect(page).not.toHaveURL(/(?:^|[?&])risk=/);
  await expect(page).toHaveURL(/section=traceability/);
  await expect.poll(() => readMountToken(traceTable)).toBe("traceability-table-mounted");
  await expect(inspectTraceBtn).toBeFocused();

  await inspectTraceBtn.click();
  await expect(traceDrawer).toBeVisible();
  // Activate Row 2's Inspect button via keyboard behind the non-modal end-docked InfoDrawer.
  await inspectTraceRow2Btn.focus();
  await page.keyboard.press("Enter");
  const traceRow2Drawer = page.getByRole("dialog", { name: "Stale privileged access keys" });
  await expect(traceRow2Drawer).toBeVisible();
  await expect(traceDrawer).toHaveCount(0);
  await expect(page).toHaveURL(/risk=2/);
  await page.keyboard.press("Escape");
  await expect(traceRow2Drawer).toHaveCount(0);
  await expect(page).not.toHaveURL(/(?:^|[?&])risk=/);
  await expect.poll(() => readMountToken(traceTable)).toBe("traceability-table-mounted");
  await expect(inspectTraceRow2Btn).toBeFocused();

  // 1 Browser Back returns to the prior view (clean peek history unwind); then return to Traceability with ?risk=1 for tab-switch check.
  await page.goBack();
  await expect(page).toHaveURL(/section=risks/);
  await page.goForward();
  await expect(page).toHaveURL(/section=traceability/);
  await inspectTraceBtn.click();
  await expect(page).toHaveURL(/risk=1/);
  await expect(traceDrawer).toBeVisible();

  // Switching sections from Traceability clears risk while preserving engagementId; switching from Gaps clears gapKind while preserving engagementId.
  // Once it has opened, the drawer covers the end of the tab row, so the switch goes by keyboard.
  await sectionNav.getByRole("link", { name: /^Gaps/ }).press("Enter");
  await expect(page).toHaveURL(/section=gaps/);
  await expect(page).toHaveURL(/engagementId=eng-iso-1/);
  await expect(page).not.toHaveURL(/(?:^|[?&])risk=/);

  await page.goto("/iso-27001?section=gaps&gapKind=annex_a_unlinked&engagementId=eng-iso-1");
  await sectionNav.getByRole("link", { name: "Overview", exact: true }).click();
  await expect(page).toHaveURL(/engagementId=eng-iso-1/);
  await expect(page).not.toHaveURL(/(?:^|[?&])gapKind=/);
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

  // AC 6: Unified gaps register stays in desktop column layout (Reference fits) + filtering by ?gapKind=
  await page.goto("/iso-27001?section=gaps");
  await expect(page.getByRole("status").filter({ hasText: /^5 gaps$/ })).toBeVisible();
  const gapsTable = page.getByRole("table", { name: "ISO 27001 ISMS gaps" });
  await expect(gapsTable.getByRole("columnheader", { name: "Gap", exact: true })).toBeVisible();
  await expect(gapsTable.getByRole("columnheader", { name: "Reference", exact: true })).toBeVisible();
  await expect(gapsTable.getByRole("columnheader", { name: "Gap kind", exact: true })).toBeVisible();
  await expect(gapsTable).toContainText("Annex A unlinked");
  await expect(gapsTable).toContainText("Evidence not defined");
  await expect(gapsTable).toContainText("Untreated risk");
  await expect(gapsTable).toContainText("Unapproved accepted risk");
  await expect(gapsTable).toContainText("Overdue treatment item");

  const gapBodyRows = gapsTable.locator("tbody tr");
  await expect(gapBodyRows).toHaveCount(5);
  for (let i = 0; i < 5; i += 1) {
    await expect(gapBodyRows.nth(i).getByRole("link")).toHaveCount(1);
  }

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

  // Overview keeps canonical readiness summary without redundant ISO pack self-links.
  await page.goto("/iso-27001?section=overview");
  await expect(page.getByLabel("ISO 27001 ISMS summary")).toContainText("0%");
  await expect(page.getByLabel("ISO 27001 ISMS summary")).toContainText("0 of 100");
  await expect(page.getByRole("link", { name: "Open ISO 27001 pack", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Open ISO 27001 pack" })).toHaveCount(0);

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
  await expect(page.getByText("Requirements with a control", { exact: true })).toBeVisible();
  await expect(page.getByText("2 of 100", { exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Open ISO 27001 ISMS workspace", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Open ISO 27001 ISMS workspace" })).toHaveCount(0);
  const readiness = page.getByRole("region", { name: "Readiness", exact: true });
  await expect(readiness.getByText("0%", { exact: true })).toBeVisible();
  await expect(readiness.getByText("0 of 100", { exact: true })).toBeVisible();
  await expect(page.getByText("Evidence not defined").first()).toBeVisible();
  await expect(page.getByRole("link", { name: controlUnconfigured.title }).first()).toHaveAttribute(
    "href",
    "/controls/102",
  );

  // C5.3: Clicking "Controls with current evidence" (missing=controls) renders "Evidence not defined" in Readiness.tsx
  await page.getByRole("link", { name: "Controls with current evidence: 0 of 2" }).click();
  await expect(page).toHaveURL(/missing=controls/);
  const missingControls = page.getByRole("region", { name: "Controls without current evidence" });
  const unconfiguredRow = missingControls.getByRole("row").filter({ hasText: controlUnconfigured.title });
  await expect(unconfiguredRow).toContainText("Evidence not defined");
  await expect(unconfiguredRow.getByRole("link", { name: controlUnconfigured.title })).toHaveAttribute(
    "href",
    "/controls/102",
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
    await expect(page.getByRole("navigation", { name: "ISO/IEC 27001 sections" })).toHaveCount(0);
  }
  expect(readinessCalls).toBe(0);

  // Server-side 403 fallback when session has operator role without client-side block
  activeAccess = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" };
  await page.goto("/iso-27001");
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  expect(readinessCalls).toBeGreaterThan(0);
});

test("355-39: Narrow page tab strip aligns active tab clear of arrows, keeps roving focus and manual scroll, and realigns on active tab change", { tag: "@narrow" }, async ({ page }) => {
  test.skip((page.viewportSize()?.width ?? 1440) >= 640, "Tab strip overflows only on narrow viewports");
  await page.clock.install();
  await mockSession(page, () => operator);

  await page.route(/\/api\/iso-27001\/readiness(?:\?|$)/, (route) =>
    route.fulfill({ json: baseReadinessResponse(operator) }));
  await page.route(/\/api\/iso-27001\/objectives(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, objectives: [], nextBefore: null } }));
  await page.route("**/api/controls/101/revisions*", (route) =>
    route.fulfill({ json: { access: operator, revisions: [controlChangeMgmt], nextBefore: null } }));
  await page.route("**/api/workspace/activity*", (route) =>
    route.fulfill({ json: { access: operator, events: [], nextBefore: null } }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: memberPage(operator, [[operator.memberId, priya.displayName]]) }));

  async function flushFrames() {
    await page.clock.fastForward(300);
    await page.evaluate(() => new Promise<void>((resolve) => {
      requestAnimationFrame(() => requestAnimationFrame(() => resolve()));
    }));
  }

  async function readTabGeometry(nav: Locator) {
    return nav.evaluate((container) => {
      const TAB_SELECTOR = '[role="tab"], [data-tab-value]';
      const TAB_STOP_SELECTOR = '[role="tab"], [data-tab-value], [data-tab-menu]';
      const tabs = Array.from(container.querySelectorAll<HTMLElement>(TAB_SELECTOR));
      const active = tabs.find(
        (tab) =>
          tab.getAttribute("aria-selected") === "true"
          || tab.getAttribute("aria-current") === "true"
          || tab.getAttribute("aria-current") === "page"
          || tab.hasAttribute("data-selected"),
      ) ?? tabs[0];
      if (!active) {
        return {
          scrollLeft: 0,
          maxScroll: 0,
          fullyVisible: false,
          clearOfArrows: false,
        };
      }
      let scroller: HTMLElement | null = active.parentElement;
      while (scroller && scroller !== container.parentElement) {
        if (scroller.scrollWidth > scroller.clientWidth + 1) break;
        scroller = scroller.parentElement;
      }
      if (!scroller || scroller.scrollWidth <= scroller.clientWidth + 1) {
        return {
          scrollLeft: 0,
          maxScroll: 0,
          fullyVisible: true,
          clearOfArrows: true,
        };
      }
      const scrollerRect = scroller.getBoundingClientRect();
      const activeRect = active.getBoundingClientRect();
      const scrollerMid = (scrollerRect.left + scrollerRect.right) / 2;
      const visibleArrows = Array.from(container.querySelectorAll<HTMLButtonElement>("button"))
        .filter((btn) => !btn.matches(TAB_STOP_SELECTOR) && !btn.closest(TAB_STOP_SELECTOR))
        .map((btn) => ({ rect: btn.getBoundingClientRect(), style: getComputedStyle(btn) }))
        .filter(({ rect, style }) => style.display !== "none" && style.visibility !== "hidden" && rect.width > 0 && rect.height > 0)
        .map(({ rect }) => ({
          left: rect.left,
          right: rect.right,
          side: ((rect.left + rect.right) / 2 < scrollerMid ? "start" : "end") as "start" | "end",
        }));

      const fullyVisible =
        activeRect.left >= scrollerRect.left - 1
        && activeRect.right <= scrollerRect.right + 1;
      const clearOfArrows = visibleArrows.every((arrow) =>
        arrow.side === "start"
          ? activeRect.left >= arrow.right
          : activeRect.right <= arrow.left,
      );
      return {
        scrollLeft: scroller.scrollLeft,
        maxScroll: Math.max(0, scroller.scrollWidth - scroller.clientWidth),
        fullyVisible,
        clearOfArrows,
      };
    });
  }

  async function expectActiveTabAligned(nav: Locator, edge?: "start" | "end") {
    await expect.poll(async () => {
      const geo = await readTabGeometry(nav);
      if (geo.maxScroll <= 0 || !geo.fullyVisible || !geo.clearOfArrows) return false;
      if (edge === "start") return geo.scrollLeft <= 1;
      if (edge === "end") return Math.abs(geo.scrollLeft - geo.maxScroll) <= 2;
      return true;
    }).toBe(true);
  }

  async function scrollTabsToStart(nav: Locator) {
    await nav.evaluate((container) => {
      const TAB_SELECTOR = '[role="tab"], [data-tab-value]';
      const tabs = Array.from(container.querySelectorAll<HTMLElement>(TAB_SELECTOR));
      const active = tabs.find(
        (tab) =>
          tab.getAttribute("aria-selected") === "true"
          || tab.getAttribute("aria-current") === "true"
          || tab.getAttribute("aria-current") === "page"
          || tab.hasAttribute("data-selected"),
      ) ?? tabs[0];
      if (!active) throw new Error("No tab button found");
      let scroller: HTMLElement | null = active.parentElement;
      while (scroller && scroller !== container.parentElement) {
        if (scroller.scrollWidth > scroller.clientWidth + 1) break;
        scroller = scroller.parentElement;
      }
      if (!scroller || scroller.scrollWidth <= scroller.clientWidth + 1) {
        throw new Error("Expected overflowing tab scroller");
      }
      scroller.scrollTo({ left: 0, behavior: "instant" });
      scroller.dispatchEvent(new Event("scroll"));
    });
  }

  // ISO/IEC 27001 below 1024 px keeps the same section link tabs under the framework's own h1.
  await page.goto("/iso-27001?section=overview");
  await expect(page.getByRole("heading", { level: 1, name: "ISO/IEC 27001", exact: true })).toBeVisible();
  await expect(page.getByRole("combobox", { name: "ISO/IEC 27001 sections" })).toHaveCount(0);
  const isoSections = page.getByRole("navigation", { name: "ISO/IEC 27001 sections" });
  await isoSections.getByRole("link", { name: "Clauses 4–10", exact: true }).click();
  await expect(page).toHaveURL(/section=clauses/);
  await expect(page.getByRole("heading", { level: 1, name: "ISO/IEC 27001", exact: true })).toBeVisible();
  await expect(isoSections.getByRole("link", { name: "Clauses 4–10", exact: true })).toHaveAttribute("aria-current", "page");

  // Narrow overflowing tab strip (/controls/101): roving focus, clipped-tab alignment, manual scroll, and resize reset.
  await page.goto("/controls/101");
  const controlNav = page.getByRole("tablist", { name: "Control sections" }).locator("..");
  const evidenceTab = controlNav.getByRole("tab", { name: "Evidence", exact: true });
  const historyTab = controlNav.getByRole("tab", { name: "History", exact: true });
  const activityTab = controlNav.getByRole("tab", { name: "Activity", exact: true });

  // 1. Roving focus right after mount stays where the user put it (355-54).
  await expect(evidenceTab).toHaveAttribute("aria-selected", "true");
  await expectActiveTabAligned(controlNav, "start");
  await evidenceTab.focus();
  for (let i = 0; i < 3; i += 1) {
    await page.keyboard.press("ArrowRight");
  }
  await expect(historyTab).toBeFocused();
  const mountRoveScroll = (await readTabGeometry(controlNav)).scrollLeft;
  expect(mountRoveScroll).toBeGreaterThan(0);
  await flushFrames();
  await expect(historyTab).toBeFocused();
  expect(Math.abs((await readTabGeometry(controlNav)).scrollLeft - mountRoveScroll)).toBeLessThanOrEqual(1);

  // 2. Activating a clipped tab aligns it clear of visible arrows (355-55),
  // and roving focus right after a tab switch stays where the user put it (355-54).
  await page.keyboard.press("Enter");
  await expect(historyTab).toHaveAttribute("aria-selected", "true");
  await expectActiveTabAligned(controlNav);

  await evidenceTab.click();
  await expect(evidenceTab).toHaveAttribute("aria-selected", "true");
  await expectActiveTabAligned(controlNav, "start");
  await evidenceTab.focus();
  for (let i = 0; i < 3; i += 1) {
    await page.keyboard.press("ArrowRight");
  }
  await expect(historyTab).toBeFocused();
  const switchRoveScroll = (await readTabGeometry(controlNav)).scrollLeft;
  expect(switchRoveScroll).toBeGreaterThan(0);
  await flushFrames();
  await expect(historyTab).toBeFocused();
  expect(Math.abs((await readTabGeometry(controlNav)).scrollLeft - switchRoveScroll)).toBeLessThanOrEqual(1);

  // 3. Switching to the clipped end tab aligns it clear of the start arrow; Home moves focus back to start.
  await activityTab.click();
  await expect(activityTab).toHaveAttribute("aria-selected", "true");
  await expectActiveTabAligned(controlNav, "end");

  await activityTab.focus();
  await page.keyboard.press("Home");
  await expect(evidenceTab).toBeFocused();
  await expect.poll(async () => (await readTabGeometry(controlNav)).scrollLeft).toBe(0);

  // 4. User scrolling (arrow button and direct scroll) stays put across frames until the active tab changes.
  await activityTab.click();
  await expectActiveTabAligned(controlNav, "end");
  const startArrow = controlNav.locator('button:not([role="tab"]):not([data-tab-value]):not([data-tab-menu])').first();
  await expect(startArrow).toBeVisible();
  const scrollBeforeArrow = (await readTabGeometry(controlNav)).scrollLeft;
  await startArrow.click();
  await expect.poll(async () => (await readTabGeometry(controlNav)).scrollLeft).toBeLessThan(scrollBeforeArrow);
  await flushFrames();
  expect((await readTabGeometry(controlNav)).scrollLeft).toBeLessThan(scrollBeforeArrow);

  await scrollTabsToStart(controlNav);
  await flushFrames();
  expect((await readTabGeometry(controlNav)).scrollLeft).toBe(0);
  const controlArrows = controlNav.locator('button:not([role="tab"]):not([data-tab-value]):not([data-tab-menu])');
  await expect(controlArrows).toHaveCount(1);

  // 5. ResizeObserver guards while overflowing: realigns active end tab on resize when untouched,
  //    leaves strip alone while focus sits on a sibling tab, and leaves a user-scrolled strip alone.
  await activityTab.click();
  await expect(activityTab).toHaveAttribute("aria-selected", "true");
  await expectActiveTabAligned(controlNav, "end");
  const at360 = await readTabGeometry(controlNav);

  try {
    await page.setViewportSize({ width: 400, height: 800 });
    await expect.poll(async () => {
      const geo = await readTabGeometry(controlNav);
      return geo.maxScroll > 0 && geo.maxScroll < at360.maxScroll && Math.abs(geo.scrollLeft - geo.maxScroll) <= 2 && geo.fullyVisible && geo.clearOfArrows;
    }).toBe(true);
    await flushFrames();

    // Sibling focus guard across active-tab growth at fixed width: focus stays on History and strip is not pulled away.
    await page.setViewportSize({ width: 360, height: 800 });
    await expectActiveTabAligned(controlNav, "end");
    await activityTab.focus();
    await page.keyboard.press("ArrowLeft");
    await expect(historyTab).toBeFocused();
    const activityTabNode = controlNav.locator('[data-tab-value="activity"]');
    const beforeSiblingResize = await readTabGeometry(controlNav);
    await activityTabNode.evaluate((el) => {
      el.textContent = "Activity (100)";
    });
    await flushFrames();
    await expect(historyTab).toBeFocused();
    const afterSiblingResize = await readTabGeometry(controlNav);
    expect(afterSiblingResize.maxScroll).toBeGreaterThan(beforeSiblingResize.maxScroll);
    expect(Math.abs(afterSiblingResize.scrollLeft - beforeSiblingResize.scrollLeft)).toBeLessThanOrEqual(1);

    // User-scroll guard across active-tab resize at fixed width with focus outside the tab strip.
    await scrollTabsToStart(controlNav);
    await page.getByRole("heading", { level: 1 }).click();
    await flushFrames();
    const beforeUserScrolledResize = await readTabGeometry(controlNav);
    expect(beforeUserScrolledResize.scrollLeft).toBe(0);
    await activityTabNode.evaluate((el) => {
      el.textContent = "Activity";
    });
    await flushFrames();
    const afterUserScrolledResize = await readTabGeometry(controlNav);
    expect(afterUserScrolledResize.maxScroll).toBeGreaterThan(0);
    expect(afterUserScrolledResize.maxScroll).toBeLessThan(beforeUserScrolledResize.maxScroll);
    expect(afterUserScrolledResize.scrollLeft).toBe(0);
  } finally {
    await controlNav.locator('[data-tab-value="activity"]').evaluate((el) => {
      el.textContent = "Activity";
    }).catch(() => undefined);
    await page.setViewportSize({ width: 360, height: 800 });
  }

  // 6. Switching active tab and Browser Back/Forward align the active tab clear of arrows.
  await historyTab.click();
  await expect(historyTab).toHaveAttribute("aria-selected", "true");
  await expectActiveTabAligned(controlNav);
  await page.evaluate(() => {
    const link = document.createElement("a");
    link.href = "/controls/101?tab=activity";
    link.textContent = "Jump to Activity";
    link.setAttribute("data-test-tab-link", "1");
    document.querySelector('[role="main"]')?.appendChild(link);
  });
  await page.locator('a[data-test-tab-link="1"]').click();
  await page.evaluate(() => document.querySelector('a[data-test-tab-link="1"]')?.remove());
  await expect(activityTab).toHaveAttribute("aria-selected", "true");
  await expectActiveTabAligned(controlNav, "end");
  await scrollTabsToStart(controlNav);
  await page.goBack();
  await expect(historyTab).toHaveAttribute("aria-selected", "true");
  await expectActiveTabAligned(controlNav);
  await scrollTabsToStart(controlNav);
  await page.goForward();
  await expect(activityTab).toHaveAttribute("aria-selected", "true");
  await expectActiveTabAligned(controlNav, "end");

  // 7. Narrow -> wide (no overflow) -> narrow resize realigns the end tab.
  try {
    await page.setViewportSize({ width: 1440, height: 800 });
    await expect.poll(async () => (await readTabGeometry(controlNav)).maxScroll).toBe(0);
    await expect(controlArrows).toHaveCount(0);
  } finally {
    await page.setViewportSize({ width: 360, height: 800 });
  }
  await expectActiveTabAligned(controlNav, "end");
});

test("omits the stale-data refresh notice when a refetched engagement filter returns 404, while showing load time on transient 500", async ({ page }) => {
  await mockSession(page, () => operator);
  let mode: "ok" | "500" | "404" = "ok";
  await page.route(/\/api\/iso-27001\/readiness(?:\?|$)/, (route) => {
    if (mode === "500") return route.fulfill({ status: 500, json: { error: "internal_error" } });
    if (mode === "404") return route.fulfill({ status: 404, json: { error: "not_found" } });
    return route.fulfill({ json: baseReadinessResponse(operator) });
  });

  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&section=overview&engagementId=eng-1");
  const main = page.getByRole("main");
  await expect(main.getByLabel("ISO 27001 ISMS summary")).toBeVisible();

  // Transient 500 keeps Overview visible with a refresh notice carrying the last load time and Retry.
  mode = "500";
  await Promise.all([
    page.waitForResponse((res) => res.url().includes("/api/iso-27001/readiness") && res.status() === 500),
    page.evaluate(() => window.dispatchEvent(new Event("visibilitychange"))),
  ]);
  const refreshNotice = main.getByRole("status").filter({ has: page.locator("time") });
  await expect(refreshNotice).toBeVisible();
  await expect(refreshNotice.locator("time")).toHaveCount(1);
  const refreshRetry = main.getByRole("button", { name: "Retry", exact: true });
  await expect(refreshRetry).toBeVisible();
  await expect(main.getByLabel("ISO 27001 ISMS summary")).toBeVisible();

  // Refetch returning 404 for the engagement replaces the body with not-found and shows NO refresh notice.
  mode = "404";
  await Promise.all([
    page.waitForResponse((res) => res.url().includes("/api/iso-27001/readiness") && res.status() === 404),
    refreshRetry.click(),
  ]);
  await expect(main.getByRole("button", { name: "Clear engagement filter", exact: true })).toBeVisible();
  await expect(refreshNotice).toHaveCount(0);
  await expect(main.getByRole("status").filter({ hasText: /\S/ })).toHaveCount(0);
  await expect(main.locator(".astryx-banner")).toHaveCount(1);
  await expect(main.getByRole("button", { name: "Retry", exact: true })).toHaveCount(0);
  await expect(main.getByLabel("ISO 27001 ISMS summary")).toHaveCount(0);
});

test("ISMS registers recover from a failed load and save a reviewed revision", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, () => operator);
  await page.route("**/api/iso-27001/readiness*", route =>
    route.fulfill({ json: baseReadinessResponse(operator) }));
  await page.route("**/api/iso-27001/objectives*", route =>
    route.fulfill({ json: { access: operator, objectives: [], nextBefore: null } }));
  await page.route("**/api/workspace/members*", route =>
    route.fulfill({ json: memberPage(operator, [[operator.memberId, priya.displayName]]) }));
  let fail = true;
  const writes: Record<string, unknown>[] = [];
  const records: Record<string, unknown>[] = [];
  await page.route("**/api/iso-27001/registers**", route => {
    if (route.request().url().includes("/registers/approvals")) return route.fallback();
    const request = route.request();
    if (fail) {
      fail = false;
      return route.fulfill({ status: 500, json: { error: "database_unavailable" } });
    }
    if (request.method() === "GET") {
      const params = new URL(request.url()).searchParams;
      const rows = params.has("history") ? records : records.slice(0, 1);
      return route.fulfill({ json: { access: operator, records: rows, hasMore: false } });
    }
    const body = request.postDataJSON();
    writes.push(body);
    const revision = records.length + 1;
    records.unshift({
      ...body, id: "45", overdue: false, revision, actor: priya, owner: priya, controls: [],
      recordedAt: "2026-12-15T08:00:00Z", reviewNote: body.reviewNote ?? null, source: body.source ?? null,
    });
    return route.fulfill({ json: { access: operator, id: "45", revision } });
  });

  await page.goto("/iso-27001?section=clauses&tab=metrics");
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(page.getByText("No records yet", { exact: true })).toBeVisible();
  const add = page.getByRole("button", { name: "Add metric", exact: true });
  await add.click();
  const form = page.getByRole("dialog", { name: "Add metric" });
  await form.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(form).toHaveCount(0);
  await expect(add).toBeFocused();
  await add.click();
  await form.getByLabel("Metric", { exact: true }).fill("Response time");
  await form.getByLabel("Data source, calculation and frequency").fill("Monthly mean from tickets");
  await form.getByLabel("Target and how results are evaluated").fill("Under two hours");
  await form.getByLabel("Next review").fill("2027-04-01");
  await form.getByRole("button", { name: "Add metric", exact: true }).click();
  const history = page.getByRole("dialog", { name: "Response time" });
  await history.getByRole("button", { name: "Edit", exact: true }).click();
  const edit = page.getByRole("dialog", { name: "Edit metric" });
  await edit.getByLabel("Metric", { exact: true }).fill("First response time");
  await edit.getByRole("button", { name: "Save changes" }).click();
  const updated = page.getByRole("dialog", { name: "First response time" });
  await updated.getByRole("button", { name: "Review", exact: true }).click();
  const review = page.getByRole("dialog", { name: "Review metric" });
  await review.getByLabel("Review findings and decision").fill("Keep the target");
  await review.getByRole("button", { name: "Record review" }).click();
  await expect(updated).toContainText("Keep the target");
  expect(writes).toHaveLength(3);
  expect(writes[0]).toMatchObject({ kind: "metrics", ownerMemberId: operator.memberId, reviewOn: "2027-04-01" });
  expect(writes[1]).toMatchObject({ expectedRevision: 1, title: "First response time" });
  expect(writes[2]).toMatchObject({ expectedRevision: 2, reviewNote: "Keep the target" });
  expect(new Set(writes.map(write => write.requestId)).size).toBe(3);
  await expect(page).toHaveURL(/peek=45/);
  await page.reload();
  await expect(updated).toContainText("Keep the target");
  await page.goBack();
  await expect(updated).toHaveCount(0);
  await expect(page.getByText("First response time", { exact: true })).toBeVisible();
});

test("clause links reset register filters and keep list and history pages on reload", async ({ page }) => {
  await mockSession(page, () => operator);
  const readiness = baseReadinessResponse(operator);
  const clause = readiness.clauses.find(row => row.clause === "9")!;
  clause.links.push({ label: "Measurement metrics", view: "iso27001-register", section: "metrics", count: 31 });
  await page.route("**/api/iso-27001/readiness*", route => route.fulfill({ json: readiness }));
  await page.route("**/api/iso-27001/objectives*", route =>
    route.fulfill({ json: { access: operator, objectives: [], nextBefore: null } }));
  await page.route("**/api/iso-27001/registers**", route => {
    if (route.request().url().includes("/registers/approvals")) return route.fallback();
    const params = new URL(route.request().url()).searchParams;
    const history = params.has("history");
    const first = params.get("page") === "0";
    const record = {
      kind: "metrics", id: history || !first ? "45" : "46", title: history && !first ? "Old target" : "Review time",
      revision: history && !first ? 1 : 31, status: "active", owner: priya, actor: priya, controls: [],
      recordedAt: "2026-12-15T08:00:00Z", reviewOn: "2026-11-01", overdue: true,
      details: "Average hours", response: "Review monthly", reviewNote: null, source: null,
    };
    const rows = params.get("kind") === "metrics" ? [record] : [];
    return route.fulfill({ json: { access: operator, records: rows, hasMore: first && rows.length > 0 } });
  });
  await page.goto("/iso-27001?section=clauses&tab=roles&q=lead&state=draft");
  // The way back to the list of clauses drops the register and its filters; a register opened from there starts clean.
  await page.getByRole("navigation", { name: "Back to Clauses 4–10" }).getByRole("link").click();
  await expect(page).not.toHaveURL(/[?&](tab|q|state)=/);
  const clause9 = page.getByRole("region", { name: /^Clause 9 — / });
  await expect(clause9.getByRole("listitem").filter({ hasText: "Measurement metrics (9.1)" })).toContainText("31");
  await clause9.getByRole("link", { name: "Measurement metrics (9.1)", exact: true }).click();
  await expect(page).toHaveURL(/tab=metrics/);
  await expect(page).not.toHaveURL(/[?&](q|state)=/);
  const region = page.getByRole("region", { name: "Measurement metrics (9.1)" });
  await region.getByRole("button", { name: "Next", exact: true }).click();
  await expect(page).toHaveURL(/page=2/);
  await expect(region).toContainText("Overdue");
  await region.getByText("Review time", { exact: true }).click();
  const panel = page.getByRole("dialog");
  await panel.getByRole("button", { name: "Next", exact: true }).click();
  await expect(page).toHaveURL(/page=2&peek=45&historyPage=2/);
  await page.reload();
  await panel.getByText("Show full revision").click();
  await expect(panel).toContainText("Old target");
});

test("a clause shows the counts that wait on someone without opening its metrics", async ({ page }) => {
  await mockSession(page, () => operator);
  const readiness = baseReadinessResponse(operator);
  const metrics: Record<string, { key: string; label: string; count: number }[]> = {
    "5": [
      { key: "policies_in_force", label: "Policies in force", count: 2 },
      { key: "required_policies_missing", label: "Required ISO policies missing", count: 3 },
    ],
    "6": [
      { key: "risk_method_documented", label: "Risk assessment method documented", count: 0 },
      { key: "soa_approved_count", label: "Approved SoA versions", count: 1 },
    ],
    "8": [
      { key: "treatment_items_open", label: "Open treatment plan items", count: 0 },
      { key: "treatment_items_overdue", label: "Overdue treatment plan items", count: 0 },
    ],
    "10": [
      { key: "nonconformities_open", label: "Open nonconformities", count: 2 },
      { key: "nonconformities_overdue", label: "Overdue nonconformities", count: 1 },
    ],
  };
  for (const clause of readiness.clauses) clause.metrics = metrics[clause.clause] ?? clause.metrics;
  await page.route("**/api/iso-27001/readiness*", route => route.fulfill({ json: readiness }));
  await page.route("**/api/iso-27001/objectives*", route =>
    route.fulfill({ json: { access: operator, objectives: [], nextBefore: null } }));

  await page.goto("/iso-27001?section=clauses");
  const clause = (number: string) => page.getByRole("region", { name: new RegExp(`^Clause ${number} — `) });
  await expect(clause("5").getByText("Required ISO policies missing: 3", { exact: true })).toBeVisible();
  await expect(clause("5").getByText("Policies in force", { exact: true })).not.toBeVisible();
  await expect(clause("6").getByText("Risk assessment method: Not documented", { exact: true })).toBeVisible();
  await expect(clause("6").getByText("Approved SoA versions", { exact: true })).not.toBeVisible();
  await expect(clause("10").getByText("Open nonconformities: 2", { exact: true })).toBeVisible();
  await expect(clause("10").getByText("Overdue nonconformities: 1", { exact: true })).toBeVisible();
  // Nothing waits under Clause 8, so its counts stay with the rest of its metrics.
  await expect(clause("8").getByText(/^(Open|Overdue) treatment plan items: /)).toHaveCount(0);
  await clause("8").getByRole("button", { name: "Live metrics", exact: true }).click();
  await expect(clause("8").getByText("Open treatment plan items", { exact: true })).toBeVisible();
});

test("register suggestions start a prefilled record and can be set aside and restored", async ({ page }) => {
  await mockSession(page, () => operator);
  await page.route("**/api/iso-27001/readiness*", route =>
    route.fulfill({ json: baseReadinessResponse(operator) }));
  await page.route("**/api/iso-27001/objectives*", route =>
    route.fulfill({ json: { access: operator, objectives: [], nextBefore: null } }));
  await page.route("**/api/workspace/members*", route =>
    route.fulfill({ json: memberPage(operator, [[operator.memberId, priya.displayName]]) }));
  const vendor = (id: string, title: string) => ({
    source: "vendor:" + id, title, details: "Email delivery", vendor: { id, name: title }, owner: null,
    response: "Approved in the vendor register. It holds personal data.", dismissed: false,
  });
  let suggestions = [vendor("7", "Mailer"), vendor("8", "Hosting")];
  const writes: Record<string, unknown>[] = [];
  const dismissals: Record<string, unknown>[] = [];
  const records: Record<string, unknown>[] = [];
  await page.route("**/api/iso-27001/registers**", route => {
    if (route.request().url().includes("/registers/approvals")) return route.fallback();
    const request = route.request();
    if (request.method() === "GET") {
      return route.fulfill({ json: { access: operator, records, hasMore: false } });
    }
    const body = request.postDataJSON();
    writes.push(body);
    suggestions = suggestions.filter(s => s.source !== body.source);
    records.unshift({
      ...body, id: "45", overdue: false, revision: 1, actor: priya, owner: priya, controls: [],
      recordedAt: "2026-12-15T08:00:00Z", reviewNote: null, source: body.source ?? null,
    });
    return route.fulfill({ status: 201, json: { access: operator, id: "45", revision: 1 } });
  });
  await page.route("**/api/iso-27001/registers/suggestions?*", route =>
    route.fulfill({ json: { access: operator, profileStarted: true, suggestions } }));
  await page.route("**/api/iso-27001/registers/suggestions/dismissals", route => {
    const body = route.request().postDataJSON();
    dismissals.push(body);
    suggestions = suggestions.map(s => s.source === body.source ? { ...s, dismissed: body.dismissed } : s);
    return route.fulfill({ json: { access: operator, source: body.source, dismissed: body.dismissed } });
  });

  await page.goto("/iso-27001?section=clauses&tab=software");
  const region = page.getByRole("region", { name: "Suggested software" });
  const mailer = region.getByRole("button", { name: "Mailer — add to the register" });
  await mailer.click();
  const form = page.getByRole("dialog", { name: "Add software" });
  await expect(form.getByLabel("Software or service", { exact: true })).toHaveValue("Mailer");
  await expect(form.getByLabel("What it is used for")).toHaveValue("Email delivery");
  await form.getByLabel("Next review").fill("2027-04-01");
  await form.getByRole("button", { name: "Add software", exact: true }).click();
  await expect(form).toHaveCount(0);
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({ kind: "software", source: "vendor:7", title: "Mailer", status: "draft" });
  await page.keyboard.press("Escape");
  await expect(mailer).toHaveCount(0);

  await region.getByRole("button", { name: "Dismiss Hosting" }).click();
  await expect(region.getByRole("button", { name: "1 dismissed" })).toBeVisible();
  await page.getByRole("button", { name: "Undo", exact: true }).click();
  await expect(region.getByRole("button", { name: "Dismiss Hosting" })).toBeVisible();
  expect(dismissals).toEqual([
    expect.objectContaining({ kind: "software", source: "vendor:8", dismissed: true }),
    expect.objectContaining({ kind: "software", source: "vendor:8", dismissed: false }),
  ]);
});

function registerRecord(id: string, title: string) {
  return {
    kind: "context", id, title, revision: 1, status: "active", owner: priya, actor: priya, controls: [],
    recordedAt: "2026-12-15T08:00:00Z", reviewOn: "2027-03-20", overdue: false,
    details: "New region", response: "Plan capacity", reviewNote: null, source: null,
  };
}

const registerApproval = {
  id: "7", kind: "context", sequence: 1, recordCount: 1, contentDigest: "e".repeat(64),
  note: "Signed off at the management review", approvedBy: priya, singleOperator: false,
  approvedAt: "2026-12-16T09:00:00Z",
};

const notApproved = {
  state: "not_approved", approval: null, changes: [], changeCount: 0, nextAfter: null, recordCount: 1,
  editedByYou: false, currentDigest: "e".repeat(64),
};

async function mockRegisterPage(page: Page) {
  await page.route("**/api/iso-27001/readiness*", route =>
    route.fulfill({ json: baseReadinessResponse(operator) }));
  await page.route("**/api/iso-27001/objectives*", route =>
    route.fulfill({ json: { access: operator, objectives: [], nextBefore: null } }));
  await page.route("**/api/iso-27001/registers?*", route =>
    route.fulfill({ json: { access: operator, records: [registerRecord("45", "Growth")], hasMore: false } }));
}

test("an ISMS register is approved as a whole, then lists what changed since its approval", async ({ page }) => {
  await mockSession(page, () => operator);
  await mockRegisterPage(page);
  const approvals: Record<string, unknown>[] = [];
  let state: Record<string, unknown> = notApproved;
  await page.route("**/api/iso-27001/registers/approvals**", route => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: { access: operator, kind: "context", ...state } });
    }
    const body = route.request().postDataJSON();
    approvals.push(body);
    const approval = {
      ...registerApproval, id: String(6 + approvals.length), sequence: approvals.length,
      contentDigest: body.expectedDigest, recordCount: state.recordCount,
    };
    state = { ...state, state: "unchanged", approval, changes: [], changeCount: 0 };
    return route.fulfill({ status: 201, json: { access: operator, approval } });
  });

  await page.goto("/iso-27001?section=clauses&tab=context");
  const region = page.getByRole("region", { name: "Context issues (4.1)", exact: true });
  await expect(region).toContainText("Not approved");
  await region.getByRole("button", { name: "Approve register", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Approve register" });
  await expect(dialog).toContainText("1 record");
  await expect(dialog.getByRole("checkbox", { name: /Approve without an independent approver/ })).toHaveCount(0);
  await dialog.getByLabel("Approval note").fill("Signed off at the management review");
  await dialog.getByRole("button", { name: "Approve register", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  expect(approvals).toHaveLength(1);
  expect(approvals[0]).toMatchObject({
    workspaceId: operator.workspaceId, memberId: operator.memberId, kind: "context",
    expectedDigest: "e".repeat(64), note: "Signed off at the management review",
  });
  expect(approvals[0]!.requestId).toEqual(expect.any(String));
  expect(approvals[0]!.singleOperator).toBeUndefined();
  await expect(region).not.toContainText("Not approved");
  await expect(region).toContainText("Approved");
  await expect(region.getByRole("button", { name: "Approve register", exact: true })).toHaveCount(0);

  state = {
    ...state, state: "changed_since_approval", recordCount: 2, currentDigest: "f".repeat(64), changeCount: 2, changes: [
      { recordId: "45", title: "Growth", change: "edited", fields: ["title", "review_on"] },
      { recordId: "46", title: "Remote work", change: "added", fields: [] },
    ],
  };
  await page.reload();
  await expect(region).toContainText("Changed since approval");
  await region.getByRole("button", { name: "View 2 changes" }).click();
  const changes = page.getByRole("dialog", { name: "Changes since approval" });
  await expect(changes.getByRole("listitem")).toHaveCount(2);
  await expect(changes.getByRole("listitem").filter({ hasText: "Growth" }))
    .toContainText("Edited · Internal or external issue, Next review");
  await expect(changes.getByRole("listitem").filter({ hasText: "Remote work" })).toContainText("Added");
  await changes.getByRole("button", { name: "Growth" }).click();
  await expect(changes).toHaveCount(0);
  await expect(page).toHaveURL(/peek=45/);
  await expect(page.getByRole("dialog", { name: "Growth" })).toBeVisible();

  await page.getByRole("dialog", { name: "Growth" }).getByRole("button", { name: "Close", exact: true }).click();
  await region.getByRole("button", { name: "Approve register", exact: true }).click();
  await expect(dialog).toContainText("2 records");
  await dialog.getByRole("button", { name: "Approve register", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  expect(approvals).toHaveLength(2);
  expect(approvals[1]).toMatchObject({ expectedDigest: "f".repeat(64) });
  expect(approvals[1]!.note).toBeUndefined();
  expect(approvals[1]!.requestId).not.toBe(approvals[0]!.requestId);
  await expect(region).not.toContainText("Changed since approval");
  await expect(region).toContainText("Approved");
});

test("a register changed since its approval downloads as approved or as it is now", { tag: "@webkit" }, async ({ page }) => {
  await mockSession(page, () => operator);
  await mockRegisterPage(page);
  await page.route("**/api/iso-27001/registers/approvals?*", route => route.fulfill({ json: {
    access: operator, kind: "context", state: "changed_since_approval", approval: registerApproval, recordCount: 1,
    currentDigest: "f".repeat(64), changes: [{ recordId: "45", title: "Growth", change: "edited", fields: ["title"] }],
    changeCount: 1, nextAfter: null, editedByYou: false,
  } }));
  const exports: Record<string, unknown>[] = [];
  await page.route("**/api/iso-27001/registers/exports", route => {
    const body = route.request().postDataJSON();
    exports.push(body);
    const name = body.approvalId ? "isms-register-context-approval-1." : "isms-register-context-2026-12-16.";
    return route.fulfill({
      headers: {
        "Content-Type": body.format === "pdf" ? "application/pdf" : "application/octet-stream",
        "Content-Disposition": `attachment; filename="${name}${body.format}"`,
      },
      body: body.format === "pdf" ? "%PDF-1.7\n%%EOF\n" : "PK",
    });
  });

  await page.goto("/iso-27001?section=clauses&tab=context");
  const region = page.getByRole("region", { name: "Context issues (4.1)", exact: true });
  const menu = region.getByRole("button", { name: "Download Context issues (4.1)" });
  let download = page.waitForEvent("download");
  await menu.click();
  await page.getByRole("menuitem", { name: "Download approved PDF", exact: true }).click();
  expect((await download).suggestedFilename()).toBe("isms-register-context-approval-1.pdf");
  await expect(notifications(page)).toContainText("Downloaded isms-register-context-approval-1.pdf");

  download = page.waitForEvent("download");
  await menu.click();
  await page.getByRole("menuitem", { name: "Download current DOCX", exact: true }).click();
  expect((await download).suggestedFilename()).toBe("isms-register-context-2026-12-16.docx");
  expect(exports).toEqual([
    { workspaceId: operator.workspaceId, memberId: operator.memberId, kind: "context", format: "pdf", approvalId: "7" },
    { workspaceId: operator.workspaceId, memberId: operator.memberId, kind: "context", format: "docx", approvalId: null },
  ]);
});

test("a register approver who made the latest edit approves only as a single operator", async ({ page }) => {
  await mockSession(page, () => operator);
  await mockRegisterPage(page);
  const approvals: Record<string, unknown>[] = [];
  let state: Record<string, unknown> = { ...notApproved, editedByYou: true };
  await page.route("**/api/iso-27001/registers/approvals**", route => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: { access: operator, kind: "context", ...state } });
    }
    const body = route.request().postDataJSON();
    approvals.push(body);
    if (body.singleOperator !== true) {
      return route.fulfill({ status: 403, json: { error: "independent_approver_required" } });
    }
    const approval = { ...registerApproval, singleOperator: true };
    state = { ...state, state: "unchanged", approval };
    return route.fulfill({ status: 201, json: { access: operator, approval } });
  });

  await page.goto("/iso-27001?section=clauses&tab=context");
  const region = page.getByRole("region", { name: "Context issues (4.1)", exact: true });
  await region.getByRole("button", { name: "Approve register", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Approve register" });
  const single = dialog.getByRole("checkbox", { name: /Approve without an independent approver/ });
  await expect(single).not.toBeChecked();
  await dialog.getByRole("button", { name: "Approve register", exact: true }).click();
  await expect(dialog.getByRole("alert")).toContainText(/independent approver|latest edit/i);
  await expect(dialog).toBeVisible();
  expect(approvals[0]!.singleOperator).toBeUndefined();

  await single.check();
  await dialog.getByRole("button", { name: "Approve register", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  expect(approvals).toHaveLength(2);
  expect(approvals[1]).toMatchObject({ singleOperator: true, expectedDigest: "e".repeat(64) });
  expect(approvals[1]!.requestId).not.toBe(approvals[0]!.requestId);
  await expect(region.getByLabel("Register approval")).toContainText("No independent approver");
});

test("a register's approval recovers from a failed read and keeps what it showed when a refresh fails", async ({ page }) => {
  await mockSession(page, () => operator);
  await mockRegisterPage(page);
  let failWith = 500;
  let state: Record<string, unknown> = notApproved;
  await page.route("**/api/iso-27001/registers/approvals**", route => {
    if (route.request().method() === "GET") {
      if (failWith) return route.fulfill({ status: failWith, json: { error: "access_unavailable" } });
      return route.fulfill({ json: { access: operator, kind: "context", ...state } });
    }
    const approval = { ...registerApproval, contentDigest: "e".repeat(64) };
    state = { ...state, state: "unchanged", approval };
    failWith = 503;
    return route.fulfill({ status: 201, json: { access: operator, approval } });
  });

  await page.goto("/iso-27001?section=clauses&tab=context");
  const region = page.getByRole("region", { name: "Context issues (4.1)", exact: true });
  await expect(region.getByText("Could not load the register's approval")).toBeVisible();
  await expect(region.getByRole("button", { name: "Approve register", exact: true })).toHaveCount(0);
  failWith = 0;
  await region.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(region).toContainText("Not approved");
  await expect(region.getByText("Could not load the register's approval")).toHaveCount(0);

  // The approval is read again after it is recorded; that read fails on the way, twice.
  await region.getByRole("button", { name: "Approve register", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Approve register" });
  await dialog.getByRole("button", { name: "Approve register", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await expect(region.getByText("Could not refresh the register's approval")).toBeVisible();
  await expect(region).toContainText("Not approved");
  failWith = 0;
  await region.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(region.getByText("Could not refresh the register's approval")).toHaveCount(0);
  await expect(region.getByLabel("Register approval")).toContainText("Approved");
});

test("approving a register that changed since it was read approves the register as it is now", async ({ page }) => {
  await mockSession(page, () => operator);
  await mockRegisterPage(page);
  const approvals: Record<string, unknown>[] = [];
  let state: Record<string, unknown> = notApproved;
  await page.route("**/api/iso-27001/registers/approvals**", route => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: { access: operator, kind: "context", ...state } });
    }
    const body = route.request().postDataJSON();
    approvals.push(body);
    if (body.expectedDigest !== state.currentDigest) {
      return route.fulfill({ status: 409, json: { error: "revision_changed" } });
    }
    const approval = { ...registerApproval, contentDigest: body.expectedDigest, recordCount: state.recordCount };
    state = { ...state, state: "unchanged", approval };
    return route.fulfill({ status: 201, json: { access: operator, approval } });
  });

  await page.goto("/iso-27001?section=clauses&tab=context");
  const region = page.getByRole("region", { name: "Context issues (4.1)", exact: true });
  await region.getByRole("button", { name: "Approve register", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Approve register" });
  await expect(dialog).toContainText("1 record");
  // Someone adds a record while the dialog is open.
  state = { ...state, recordCount: 2, currentDigest: "f".repeat(64) };
  await dialog.getByRole("button", { name: "Approve register", exact: true }).click();
  await expect(dialog.getByRole("alert")).toContainText(/changed/i);
  await expect(dialog).toContainText("2 records");
  await dialog.getByRole("button", { name: "Approve register", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  expect(approvals).toHaveLength(2);
  expect(approvals[0]).toMatchObject({ expectedDigest: "e".repeat(64) });
  expect(approvals[1]).toMatchObject({ expectedDigest: "f".repeat(64) });
  expect(approvals[1]!.requestId).not.toBe(approvals[0]!.requestId);
  await expect(region.getByLabel("Register approval")).toContainText("Approved");
});

test("the changes since a register's approval page in record order", async ({ page }) => {
  await mockSession(page, () => operator);
  await mockRegisterPage(page);
  const changes = Array.from({ length: 32 }, (_, index) => ({
    recordId: String(100 + index), title: "Change " + (index + 1), change: "added", fields: [],
  }));
  const afters: (string | null)[] = [];
  await page.route("**/api/iso-27001/registers/approvals**", route => {
    const after = new URL(route.request().url()).searchParams.get("after");
    afters.push(after);
    const rest = changes.filter(change => after === null || Number(change.recordId) > Number(after));
    const shown = rest.slice(0, 30);
    return route.fulfill({ json: {
      access: operator, kind: "context", state: "changed_since_approval", approval: registerApproval, recordCount: 33,
      currentDigest: "f".repeat(64), changes: shown, changeCount: changes.length, editedByYou: false,
      nextAfter: rest.length > 30 ? shown.at(-1)!.recordId : null,
    } });
  });

  await page.goto("/iso-27001?section=clauses&tab=context");
  const region = page.getByRole("region", { name: "Context issues (4.1)", exact: true });
  await region.getByRole("button", { name: "View 32 changes" }).click();
  const drawer = page.getByRole("dialog", { name: "Changes since approval" });
  await expect(drawer.getByRole("listitem")).toHaveCount(30);
  await expect(drawer.getByRole("listitem").first()).toContainText("Change 1");
  await drawer.getByRole("button", { name: "Next page" }).click();
  await expect(drawer.getByRole("listitem")).toHaveCount(2);
  await expect(drawer.getByRole("listitem").first()).toContainText("Change 31");
  expect(afters).toContain("129");
});
