import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import { MANAGEMENT_REVIEW_INPUTS } from "../src/internal-audits/constants";
import type {
  InternalAuditStatus,
  ManagementReviewStatus,
  NonconformityStatus,
  Severity,
} from "../src/internal-audits/types";
import { releasedTeam } from "./support/auditTeam";
import { routeContinuity } from "./support/engagementAssurance";
import { followRailLink, showSection } from "./support/workspaceNavigation";
import {
  internalAuditCandidate,
  managementReviewCandidate,
  nonconformityCandidate,
  routeEvidenceCandidates,
} from "./support/engagementPicker";
import { memberPage } from "./support/personPicker";
import { expectBlockedWithReason } from "./support/submitReason";
import { expectSelectedTabPanel } from "./support/tabs";

const operator: WorkspaceAccess = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" };
const secondOperator: WorkspaceAccess = { workspaceId: "northwind", memberId: "lena-fischer", role: "operator" };
const reviewer: WorkspaceAccess = { workspaceId: "northwind", memberId: "marco-ruiz", role: "reviewer" };
const tester: WorkspaceAccess = { workspaceId: "northwind", memberId: "daniel-okafor", role: "tester" };

type OperatorPerson = { id: string; displayName: string; active: boolean };
type ReviewerPerson = { id: string; displayName: string };
type MockPerson = OperatorPerson | ReviewerPerson;

const priya: OperatorPerson = { id: "priya-shah", displayName: "Priya Shah", active: true };
const lena: OperatorPerson = { id: "lena-fischer", displayName: "Lena Fischer", active: true };
const marco: OperatorPerson = { id: "marco-ruiz", displayName: "Marco Ruiz", active: true };

function asReviewerPerson(person: MockPerson): ReviewerPerson {
  return { id: person.id, displayName: person.displayName };
}

interface MockCadenceResponse {
  access: WorkspaceAccess;
  cadence: {
    internalAudit: { intervalMonths: number | null; nextDueOn: string | null; lastCompletedOn: string | null; state: string };
    managementReview: { intervalMonths: number | null; nextDueOn: string | null; lastCompletedOn: string | null; state: string };
    effectivenessCheckDays: number | null;
    dueSoonDays: number;
    asOf: string;
    updatedAt: string | null;
    updatedBy: typeof priya | null;
  };
}

function unsetCadence(access: WorkspaceAccess): MockCadenceResponse {
  return {
    access,
    cadence: {
      internalAudit: { intervalMonths: null, nextDueOn: null, lastCompletedOn: null, state: "not_set" },
      managementReview: { intervalMonths: null, nextDueOn: null, lastCompletedOn: null, state: "not_set" },
      effectivenessCheckDays: null,
      dueSoonDays: 30,
      asOf: "2026-12-06",
      updatedAt: null,
      updatedBy: null,
    },
  };
}

interface MockAuditFinding {
  id: string;
  auditId: string;
  auditRevision: number;
  grade: string;
  title: string;
  description: string;
  controlId: string | null;
  controlTitle: string | null;
  clauseRef: string | null;
  recordedByMemberId: string;
  recordedBy: MockPerson;
  recordedAt: string;
  nonconformityIds: string[];
}

interface MockAuditCore {
  id: string;
  revision: number;
  title: string;
  scope: string;
  criteria: string;
  frameworkCodes: string[];
  plannedDate: string;
  status: string;
  auditorMemberId: string | null;
  auditor: MockPerson | null;
  auditorName: string;
  auditorAffiliation: string | null;
  independenceNote: string;
  independenceConflictControlIds: string[];
  independenceConflictReason: string | null;
  independenceAcknowledgedBy: MockPerson | null;
  independenceAcknowledgedAt: string | null;
  testingGuardrails: string | null;
  auditDate: string | null;
  areasCovered: string | null;
  evidenceReviewed: string | null;
  summary: string | null;
  completedBy: MockPerson | null;
  completedAt: string | null;
  revisedBy: MockPerson;
  revisedAt: string;
}

interface MockAuditSummary extends MockAuditCore {
  overdue: boolean;
  revisedByMemberId: string;
  createdByMemberId: string;
  createdAt: string;
  findingsCount: number;
}

interface MockAuditDetail extends MockAuditCore {
  overdue: boolean;
  revisedByMemberId: string;
  createdByMemberId: string;
  createdAt: string;
  revisionCount: number;
  auditedControls: Array<{ id: string; title: string; ownerMemberId: string; owner: MockPerson; independenceConflict: boolean }>;
  scopeEntries: Array<{ id: string; name: string }>;
  findings: MockAuditFinding[];
}

interface MockSelectedAudit extends MockAuditCore {
  findings: MockAuditFinding[];
}

function sampleAuditCore(): MockAuditCore {
  return {
    id: "11",
    revision: 1,
    title: "Q4 access control internal audit",
    scope: "Production identity and privileged access workflows",
    criteria: "ISO/IEC 27001:2022 Annex A.5 and internal access policy",
    frameworkCodes: ["iso-iec-27001:2022"],
    plannedDate: "2026-12-20",
    status: "in_progress",
    auditorMemberId: lena.id,
    auditor: lena,
    auditorName: lena.displayName,
    auditorAffiliation: "Internal quality assurance",
    independenceNote: "Auditor does not own any audited access control.",
    independenceConflictControlIds: [],
    independenceConflictReason: null,
    independenceAcknowledgedBy: null,
    independenceAcknowledgedAt: null,
    testingGuardrails: "Read-only sample verification against staging exports.",
    auditDate: null,
    areasCovered: null,
    evidenceReviewed: null,
    summary: null,
    completedBy: null,
    completedAt: null,
    revisedBy: priya,
    revisedAt: "2026-12-01T10:00:00Z",
  };
}

function sampleAuditSummary(overrides: Partial<MockAuditSummary> = {}): MockAuditSummary {
  return {
    ...sampleAuditCore(),
    overdue: false,
    revisedByMemberId: priya.id,
    createdByMemberId: priya.id,
    createdAt: "2026-12-01T10:00:00Z",
    findingsCount: 0,
    ...overrides,
  };
}

function sampleAuditDetail(overrides: Partial<MockAuditDetail> = {}): MockAuditDetail {
  return {
    ...sampleAuditCore(),
    overdue: false,
    revisedByMemberId: priya.id,
    createdByMemberId: priya.id,
    createdAt: "2026-12-01T10:00:00Z",
    revisionCount: 1,
    auditedControls: [
      { id: "12", title: "Quarterly access review", ownerMemberId: priya.id, owner: priya, independenceConflict: false },
    ],
    scopeEntries: [{ id: "1", name: "Core production platform" }],
    findings: [],
    ...overrides,
  };
}

function sampleSelectedAudit(overrides: Partial<MockSelectedAudit> = {}): MockSelectedAudit {
  return {
    ...sampleAuditCore(),
    findings: [],
    ...overrides,
  };
}

function toAuditSummary(detail: MockAuditDetail): MockAuditSummary {
  const { revisionCount: _revisionCount, auditedControls: _auditedControls, scopeEntries: _scopeEntries, findings, ...rest } = detail;
  return { ...rest, findingsCount: findings.length };
}

function toSelectedAudit(detail: MockAuditDetail): MockSelectedAudit {
  const {
    overdue: _overdue,
    revisedByMemberId: _revisedByMemberId,
    createdByMemberId: _createdByMemberId,
    createdAt: _createdAt,
    revisionCount: _revisionCount,
    auditedControls: _auditedControls,
    scopeEntries: _scopeEntries,
    ...rest
  } = detail;
  return rest;
}

interface MockReviewInput {
  key: string;
  status: string;
  summary: string | null;
  notApplicableReason: string | null;
}

interface MockReviewAction {
  id: string;
  reviewId: string;
  title: string;
  description: string | null;
  ownerMemberId: string;
  owner: MockPerson;
  dueOn: string;
  overdue: boolean;
  status: string;
  completedBy: MockPerson | null;
  completedAt: string | null;
  createdByMemberId: string;
  createdBy: MockPerson;
  createdAt: string;
}

interface MockReviewCore {
  id: string;
  revision: number;
  title: string;
  reviewDate: string;
  status: string;
  attendees: Array<{ memberId: string | null; name: string; roleTitle: string }>;
  inputs: MockReviewInput[];
  decisions: Array<{ category: string; summary: string }>;
  summary: string | null;
  completedBy: MockPerson | null;
  completedAt: string | null;
  revisedBy: MockPerson;
  revisedAt: string;
}

interface MockReviewSummary extends MockReviewCore {
  overdue: boolean;
  addressedCount: number;
  notApplicableCount: number;
  pendingCount: number;
  revisedByMemberId: string;
  createdByMemberId: string;
  createdAt: string;
  actionsCount: number;
  openActionsCount: number;
}

interface MockReviewDetail extends MockReviewCore {
  overdue: boolean;
  addressedCount: number;
  notApplicableCount: number;
  pendingCount: number;
  revisedByMemberId: string;
  createdByMemberId: string;
  createdAt: string;
  revisionCount: number;
  actions: MockReviewAction[];
  linkedAudits: Array<{ id: string; title: string; status: string; plannedDate: string; auditDate: string | null }>;
  linkedNonconformities: Array<{ id: string; title: string; status: string; severity: string; dueOn: string }>;
}

interface MockSelectedReview extends MockReviewCore {
  actions: MockReviewAction[];
  linkedAudits: Array<{ id: string; title: string; status: string; plannedDate: string; auditDate: string | null }>;
  linkedNonconformities: Array<{ id: string; title: string; status: string; severity: string; dueOn: string }>;
}

function buildReviewInputs(pendingKeys: readonly string[] = []): MockReviewInput[] {
  const pending = new Set(pendingKeys);
  return MANAGEMENT_REVIEW_INPUTS.map((item) =>
    pending.has(item.key)
      ? { key: item.key, status: "pending", summary: null, notApplicableReason: null }
      : { key: item.key, status: "addressed", summary: `Reviewed ${item.topic.toLowerCase()}.`, notApplicableReason: null },
  );
}

function sampleReviewCore(pendingKeys: readonly string[] = []): MockReviewCore {
  return {
    id: "21",
    revision: 1,
    title: "Q4 ISMS management review",
    reviewDate: "2026-12-15",
    status: "draft",
    attendees: [
      { memberId: priya.id, name: priya.displayName, roleTitle: "Head of Security" },
      { memberId: null, name: "Samira Patel", roleTitle: "VP Engineering" },
    ],
    inputs: buildReviewInputs(pendingKeys),
    decisions: [
      { category: "continual_improvement", summary: "Automate quarterly privilege attestation exports." },
      { category: "isms_changes", summary: "Extend ISMS scope to include EU analytics cluster." },
      { category: "resource_allocation", summary: "Assign dedicated engineering capacity for logging retention." },
    ],
    summary: "Executive leadership reviewed program performance and upcoming audit readiness.",
    completedBy: null,
    completedAt: null,
    revisedBy: priya,
    revisedAt: "2026-12-05T14:00:00Z",
  };
}

function sampleReviewSummary(pendingKeys: readonly string[] = [], overrides: Partial<MockReviewSummary> = {}): MockReviewSummary {
  const core = sampleReviewCore(pendingKeys);
  const addressedCount = core.inputs.filter((item) => item.status === "addressed").length;
  const notApplicableCount = core.inputs.filter((item) => item.status === "not_applicable").length;
  const pendingCount = core.inputs.filter((item) => item.status === "pending").length;
  return {
    ...core,
    overdue: false,
    addressedCount,
    notApplicableCount,
    pendingCount,
    revisedByMemberId: priya.id,
    createdByMemberId: priya.id,
    createdAt: "2026-12-05T14:00:00Z",
    actionsCount: 0,
    openActionsCount: 0,
    ...overrides,
  };
}

function sampleReviewDetail(pendingKeys: readonly string[] = [], overrides: Partial<MockReviewDetail> = {}): MockReviewDetail {
  const core = sampleReviewCore(pendingKeys);
  const addressedCount = core.inputs.filter((item) => item.status === "addressed").length;
  const notApplicableCount = core.inputs.filter((item) => item.status === "not_applicable").length;
  const pendingCount = core.inputs.filter((item) => item.status === "pending").length;
  return {
    ...core,
    overdue: false,
    addressedCount,
    notApplicableCount,
    pendingCount,
    revisedByMemberId: priya.id,
    createdByMemberId: priya.id,
    createdAt: "2026-12-05T14:00:00Z",
    revisionCount: 1,
    actions: [],
    linkedAudits: [],
    linkedNonconformities: [],
    ...overrides,
  };
}

function sampleSelectedReview(pendingKeys: readonly string[] = [], overrides: Partial<MockSelectedReview> = {}): MockSelectedReview {
  return {
    ...sampleReviewCore(pendingKeys),
    actions: [],
    linkedAudits: [],
    linkedNonconformities: [],
    ...overrides,
  };
}

function toReviewSummary(detail: MockReviewDetail): MockReviewSummary {
  const { revisionCount: _revisionCount, actions, linkedAudits: _linkedAudits, linkedNonconformities: _linkedNonconformities, ...rest } = detail;
  return {
    ...rest,
    actionsCount: actions.length,
    openActionsCount: actions.filter((action) => action.status === "open").length,
  };
}

interface MockEngagementSource {
  engagementId: string;
  engagementTitle: string;
  feedbackId: string;
  selection:
    | { kind: "check"; checkId: string; evidenceRevisionDigest: string }
    | { kind: "report"; findingId: string; reportId: string }
    | null;
  auditor: MockPerson;
  recordedAt: string;
  rationale: string | null;
}

interface MockEffectivenessReview {
  id: string;
  nonconformityId: string;
  nonconformityRevision: number;
  reviewedOwnerMemberId: string;
  reviewedOwner: MockPerson;
  reviewerMemberId: string;
  reviewer: MockPerson;
  reviewedOn: string;
  outcome: string;
  notes: string;
  evidenceDocument: { documentId: string; version: number } | null;
  recordedAt: string;
}

interface MockNonconformityCore {
  id: string;
  revision: number;
  sourceKind: string;
  discoveredOn: string;
  title: string;
  description: string;
  correction: string | null;
  rootCause: string | null;
  correctiveAction: string | null;
  severity: string;
  ownerMemberId: string;
  owner: MockPerson;
  dueOn: string;
  dueReason: string | null;
  status: string;
  controlId: string | null;
  controlTitle: string | null;
  revisedBy: MockPerson;
  revisedAt: string;
}

interface MockNonconformitySummary extends MockNonconformityCore {
  remediationTaskId: string | null;
  defaultDueOn: string;
  overdue: boolean;
  internalAuditId: string | null;
  internalAuditFindingId: string | null;
  auditEngagementId: string | null;
  auditFeedbackId: string | null;
  checkId: string | null;
  managementReviewId: string | null;
  revisedByMemberId: string;
  createdByMemberId: string;
  createdAt: string;
  effectivenessReviewsCount: number;
}

interface MockNonconformityDetail extends MockNonconformityCore {
  remediationTaskId: string | null;
  defaultDueOn: string;
  overdue: boolean;
  revisionCount: number;
  internalAuditSource: { auditId: string; auditTitle: string; findingId: string | null; findingTitle: string | null } | null;
  engagementSource: MockEngagementSource | null;
  checkSource: { checkId: string; title: string } | null;
  managementReviewSource: { reviewId: string; reviewDate: string; title: string } | null;
  revisedByMemberId: string;
  createdByMemberId: string;
  createdAt: string;
  effectivenessReviews: MockEffectivenessReview[];
}

interface MockSelectedNonconformity extends MockNonconformityCore {
  internalAuditSource: { auditId: string; auditTitle: string; findingId: string | null; findingTitle: string | null } | null;
  engagementSource: MockEngagementSource | null;
  checkSource: { checkId: string; title: string } | null;
  managementReviewSource: { reviewId: string; reviewDate: string; title: string } | null;
  effectivenessReviews: MockEffectivenessReview[];
}

function sampleNonconformityCore(): MockNonconformityCore {
  return {
    id: "31",
    revision: 1,
    sourceKind: "internal_audit",
    discoveredOn: "2026-12-01",
    title: "Stale admin sessions not revoked within SLA",
    description: "Three departed contractors retained console sessions past offboarding.",
    correction: "Manually terminated the three active sessions immediately.",
    rootCause: "Identity webhook skipped contractors without payroll IDs.",
    correctiveAction: "Trigger instant token revocation from directory deactivation events.",
    severity: "high",
    ownerMemberId: priya.id,
    owner: priya,
    dueOn: "2026-12-31",
    dueReason: null,
    status: "action_completed",
    controlId: "12",
    controlTitle: "Quarterly access review",
    revisedBy: priya,
    revisedAt: "2026-12-03T11:00:00Z",
  };
}

function sampleNonconformitySummary(overrides: Partial<MockNonconformitySummary> = {}): MockNonconformitySummary {
  return {
    ...sampleNonconformityCore(),
    remediationTaskId: "501",
    defaultDueOn: "2026-12-31",
    overdue: false,
    internalAuditId: "11",
    internalAuditFindingId: null,
    auditEngagementId: null,
    auditFeedbackId: null,
    checkId: null,
    managementReviewId: null,
    revisedByMemberId: priya.id,
    createdByMemberId: priya.id,
    createdAt: "2026-12-01T11:00:00Z",
    effectivenessReviewsCount: 0,
    ...overrides,
  };
}

function sampleNonconformityDetail(overrides: Partial<MockNonconformityDetail> = {}): MockNonconformityDetail {
  return {
    ...sampleNonconformityCore(),
    remediationTaskId: "501",
    defaultDueOn: "2026-12-31",
    overdue: false,
    revisionCount: 1,
    internalAuditSource: { auditId: "11", auditTitle: "Q4 access control internal audit", findingId: null, findingTitle: null },
    engagementSource: null,
    checkSource: null,
    managementReviewSource: null,
    revisedByMemberId: priya.id,
    createdByMemberId: priya.id,
    createdAt: "2026-12-01T11:00:00Z",
    effectivenessReviews: [],
    ...overrides,
  };
}

function sampleSelectedNonconformity(overrides: Partial<MockSelectedNonconformity> = {}): MockSelectedNonconformity {
  return {
    ...sampleNonconformityCore(),
    internalAuditSource: { auditId: "11", auditTitle: "Q4 access control internal audit", findingId: null, findingTitle: null },
    engagementSource: null,
    checkSource: null,
    managementReviewSource: null,
    effectivenessReviews: [],
    ...overrides,
  };
}

function toNonconformitySummary(detail: MockNonconformityDetail): MockNonconformitySummary {
  const {
    revisionCount: _revisionCount,
    internalAuditSource,
    engagementSource,
    checkSource,
    managementReviewSource,
    effectivenessReviews,
    ...rest
  } = detail;
  return {
    ...rest,
    internalAuditId: internalAuditSource?.auditId ?? null,
    internalAuditFindingId: internalAuditSource?.findingId ?? null,
    auditEngagementId: engagementSource?.engagementId ?? null,
    auditFeedbackId: engagementSource?.feedbackId ?? null,
    checkId: checkSource?.checkId ?? null,
    managementReviewId: managementReviewSource?.reviewId ?? null,
    effectivenessReviewsCount: effectivenessReviews.length,
  };
}

async function mockBaseWorkspace(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/checks*", (route) => route.fulfill({ json: { access, checks: [], nextCursor: null } }));
  await page.route("**/api/check-summaries*", (route) => route.fulfill({ json: { access, checks: [], nextCursor: null } }));
  await page.route("**/api/external-findings*", (route) => route.fulfill({ json: { findings: [], nextAfter: null } }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: memberPage(access, [[priya.id, priya.displayName], [lena.id, lena.displayName]]) }));
}

test("cadences start unset and can be configured from the page header menu", async ({ page }) => {
  await mockBaseWorkspace(page, operator);
  let cadenceState = unsetCadence(operator);
  const cadenceWrites: Record<string, unknown>[] = [];
  await page.route("**/api/governance/cadence", (route) => {
    if (route.request().method() === "PUT") {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      cadenceWrites.push(body);
      cadenceState = {
        access: operator,
        cadence: {
          internalAudit: {
            intervalMonths: Number(body.internalAuditIntervalMonths),
            nextDueOn: String(body.internalAuditNextDueOn),
            lastCompletedOn: null,
            state: "upcoming",
          },
          managementReview: {
            intervalMonths: Number(body.managementReviewIntervalMonths),
            nextDueOn: String(body.managementReviewNextDueOn),
            lastCompletedOn: null,
            state: "upcoming",
          },
          effectivenessCheckDays: Number(body.effectivenessCheckDays),
          dueSoonDays: 30,
          asOf: "2026-12-06",
          updatedAt: "2026-12-06T12:00:00Z",
          updatedBy: priya,
        },
      };
      return route.fulfill({ json: cadenceState });
    }
    return route.fulfill({ json: cadenceState });
  });
  await page.route(/\/api\/internal-audits(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, audits: [], total: 0, nextBefore: null } }));
  await page.route(/\/api\/management-reviews(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, reviews: [], total: 0, nextBefore: null } }));

  await page.goto("/internal-audits");
  const cadenceList = page.getByLabel("Governance review cadences");
  await expect(cadenceList).toBeVisible();
  await expect(cadenceList).not.toContainText("Every");

  await page.getByRole("button", { name: "More internal audit actions" }).click();
  await page.getByRole("menuitem", { name: "Set review cadences" }).click();
  const dialog = page.getByRole("dialog", { name: "Set review cadences" });
  await dialog.getByLabel("Internal audit interval (months)").fill("6");
  await dialog.getByLabel("Next internal audit due (UTC)").fill("2027-06-01");
  await dialog.getByLabel("Management review interval (months)").fill("12");
  await dialog.getByLabel("Next management review due (UTC)").fill("2027-09-01");
  await dialog.getByLabel("Effectiveness check target (days)").fill("30");
  await dialog.getByRole("button", { name: "Save cadences" }).click();

  await expect(dialog).toHaveCount(0);
  expect(cadenceWrites).toEqual([expect.objectContaining({
    internalAuditIntervalMonths: 6,
    internalAuditNextDueOn: "2027-06-01",
    managementReviewIntervalMonths: 12,
    managementReviewNextDueOn: "2027-09-01",
    effectivenessCheckDays: 30,
  })]);
  await expect(cadenceList).toContainText("Every 6 months");
  await expect(cadenceList).not.toContainText("Every 12 months");
  await page.goto("/internal-audits?section=reviews");
  await expect(page.getByLabel("Governance review cadences")).toContainText("Every 12 months");
});

test("a rejected typed cadence date is never saved, and the stored date stays until a real date replaces it", async ({ page }) => {
  await mockBaseWorkspace(page, operator);
  const stored: MockCadenceResponse = {
    access: operator,
    cadence: {
      internalAudit: { intervalMonths: 6, nextDueOn: "2027-06-01", lastCompletedOn: null, state: "upcoming" },
      managementReview: { intervalMonths: 12, nextDueOn: "2027-09-01", lastCompletedOn: null, state: "upcoming" },
      effectivenessCheckDays: 30,
      dueSoonDays: 30,
      asOf: "2026-12-06",
      updatedAt: "2026-12-01T12:00:00Z",
      updatedBy: priya,
    },
  };
  const cadenceWrites: Record<string, unknown>[] = [];
  await page.route("**/api/governance/cadence", (route) => {
    if (route.request().method() === "PUT") cadenceWrites.push(route.request().postDataJSON() as Record<string, unknown>);
    return route.fulfill({ json: stored });
  });
  await page.route(/\/api\/internal-audits(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, audits: [], total: 0, nextBefore: null } }));

  await page.goto("/internal-audits");
  await expect(page.getByLabel("Governance review cadences")).toContainText("Every 6 months");
  await page.getByRole("button", { name: "More internal audit actions" }).click();
  await page.getByRole("menuitem", { name: "Set review cadences" }).click();
  const dialog = page.getByRole("dialog", { name: "Set review cadences" });
  const nextAuditDue = dialog.getByLabel("Next internal audit due (UTC)");
  await expect(nextAuditDue).toHaveValue("1 Jun 2027");

  // The date is optional, but text the field rejects is neither saved as it was nor saved as a cleared date.
  await nextAuditDue.fill("31 Feb 2027");
  await dialog.getByRole("button", { name: "Save cadences" }).click();
  await expect(nextAuditDue).toBeFocused();
  await expect(nextAuditDue).toHaveAttribute("aria-invalid", "true");
  await expect(nextAuditDue).toHaveValue("31 Feb 2027");
  expect(cadenceWrites).toEqual([]);

  await nextAuditDue.fill("2027-08-01");
  await nextAuditDue.press("Tab");
  await dialog.getByRole("button", { name: "Save cadences" }).click();
  await expect(dialog).toHaveCount(0);
  expect(cadenceWrites).toEqual([expect.objectContaining({
    internalAuditIntervalMonths: 6,
    internalAuditNextDueOn: "2027-08-01",
    managementReviewIntervalMonths: 12,
    managementReviewNextDueOn: "2027-09-01",
    effectivenessCheckDays: 30,
  })]);
});

test("internal audit warns when the chosen auditor owns an audited control and requires a written reason (Acc 2)", async ({ page }) => {
  await mockBaseWorkspace(page, operator);
  await page.route("**/api/governance/cadence", (route) => route.fulfill({ json: unsetCadence(operator) }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) => route.fulfill({
    json: {
      access: operator,
      controls: [{
        id: "12",
        title: "Quarterly access review",
        objective: "Confirm timely access reviews.",
        scope: "Production",
        ownerMemberId: priya.id,
        ownerActive: true,
        owner: priya,
        applicability: "applicable",
        applicabilityRationale: null,
        nextReviewOn: "2027-03-01",
        createdAt: "2026-01-05T09:00:00Z",
        createdByMemberId: priya.id,
        revision: 1,
        revisedAt: "2026-01-05T09:00:00Z",
        revisedByMemberId: priya.id,
        revisedBy: priya,
      }],
      nextBefore: null,
    },
  }));
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, entries: [], nextBefore: null } }));

  const audits: MockAuditDetail[] = [];
  const createBodies: Record<string, unknown>[] = [];
  await page.route(/\/api\/internal-audits(?:\?|$)/, (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      createBodies.push(body);
      const created = sampleAuditDetail({
        id: "19",
        title: String(body.title),
        scope: String(body.scope),
        criteria: String(body.criteria),
        auditorMemberId: priya.id,
        auditor: priya,
        auditorName: priya.displayName,
        independenceNote: String(body.independenceNote),
        independenceConflictControlIds: ["12"],
        independenceConflictReason: typeof body.independenceConflictReason === "string" ? body.independenceConflictReason : null,
        independenceAcknowledgedBy: priya,
        independenceAcknowledgedAt: "2026-12-06T12:00:00Z",
        auditedControls: [
          { id: "12", title: "Quarterly access review", ownerMemberId: priya.id, owner: priya, independenceConflict: true },
        ],
      });
      audits.unshift(created);
      return route.fulfill({ status: 201, json: { access: operator, audit: created } });
    }
    return route.fulfill({ json: { access: operator, audits: audits.map(toAuditSummary), total: audits.length, nextBefore: null } });
  });
  await page.route("**/api/internal-audits/19", (route) =>
    route.fulfill({ json: { access: operator, audit: audits[0] } }));
  await page.route("**/api/internal-audits/19/findings", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    const current = audits[0]!;
    const nextRevision = current.revision + 1;
    const updated: MockAuditDetail = {
      ...current,
      revision: nextRevision,
      revisionCount: current.revisionCount + 1,
      findings: [{
        id: "70",
        auditId: "19",
        auditRevision: nextRevision,
        grade: String(body.grade),
        title: String(body.title),
        description: String(body.description),
        controlId: typeof body.controlId === "string" ? body.controlId : null,
        controlTitle: typeof body.controlId === "string" ? "Quarterly access review" : null,
        clauseRef: typeof body.clauseRef === "string" ? body.clauseRef : null,
        recordedByMemberId: priya.id,
        recordedBy: priya,
        recordedAt: "2026-12-06T12:15:00Z",
        nonconformityIds: [],
      }],
    };
    audits[0] = updated;
    return route.fulfill({ status: 201, json: { access: operator, audit: updated } });
  });

  await page.goto("/internal-audits");
  await page.getByRole("button", { name: "Plan internal audit" }).first().click();
  const drawer = page.getByRole("dialog", { name: "Plan internal audit" });
  const submit = drawer.getByRole("button", { name: "Plan internal audit", exact: true });

  await drawer.getByLabel("Audit title").fill("Annual IAM audit");
  await drawer.getByLabel("Audit scope").fill("Production IAM controls");
  await drawer.getByLabel("Audit criteria").fill("ISO/IEC 27001 clause 9.2 and A.5.18");

  await drawer.getByRole("combobox", { name: /^Audited controls/ }).click();
  await page.getByRole("option", { name: "Quarterly access review" }).click();
  await page.keyboard.press("Escape");

  const auditorPicker = drawer.getByRole("combobox", { name: /^Workspace member as auditor/ });
  await auditorPicker.click();
  await page.getByRole("option", { name: /^Priya Shah/ }).click();
  await drawer.getByLabel("Independence note").fill("Secondary peer reviewer will counter-check sample testing.");

  // Live independence warning appears and blocks saving until written reason is provided.
  await expect(drawer.getByRole("alert").filter({ hasText: /Quarterly access review/ })).toBeVisible();
  await expect(submit).toHaveAttribute("aria-disabled", "true");

  await drawer.getByLabel("Reason for acknowledging independence conflict").fill(
    "Small security team; Finance controller will independently inspect sample evidence.",
  );
  await expect(submit).not.toHaveAttribute("aria-disabled", "true");
  await submit.click();

  await expect(drawer).toHaveCount(0);
  expect(createBodies).toEqual([expect.objectContaining({
    title: "Annual IAM audit",
    auditorMemberId: priya.id,
    auditedControlIds: ["12"],
    independenceConflictReason: "Small security team; Finance controller will independently inspect sample evidence.",
  })]);

  // Opens peek drawer from the register row, then navigates to full record and records a finding.
  await page.getByRole("link", { name: "Annual IAM audit" }).click();
  const peek = page.getByRole("dialog", { name: "Annual IAM audit" });
  await expect(peek).toBeVisible();
  await peek.getByRole("link", { name: "Open full record" }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Annual IAM audit" })).toBeVisible();

  await page.getByRole("tab", { name: /^Findings/ }).click();
  await expectSelectedTabPanel(page, "Internal audit sections", /^Findings/);
  await page.getByRole("button", { name: "Record finding" }).first().click();
  const findingDrawer = page.getByRole("dialog", { name: "Record audit finding" });
  await findingDrawer.getByLabel("Finding title").fill("Missing manager sign-off on two accounts");
  await findingDrawer.getByLabel("Description").fill("Two sampled privilege renewals lacked written manager approval.");
  await findingDrawer.getByRole("button", { name: "Record finding", exact: true }).click();

  await expect(findingDrawer).toHaveCount(0);
  await expect(page.getByText("Missing manager sign-off on two accounts", { exact: true })).toBeVisible();
});

test("management review blocks completion until all 8 required inputs are addressed or marked N/A with reason (Acc 1)", async ({ page }) => {
  await mockBaseWorkspace(page, operator);
  await page.route("**/api/governance/cadence", (route) => route.fulfill({ json: unsetCadence(operator) }));
  await page.route(/\/api\/internal-audits(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, audits: [], total: 0, nextBefore: null } }));
  await page.route(/\/api\/nonconformities(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, nonconformities: [], total: 0, nextBefore: null } }));

  const missingKeys = ["audit_results_and_nonconformities", "stakeholder_feedback_and_improvement"] as const;
  let currentReview = sampleReviewDetail(missingKeys);
  const completeAttempts: number[] = [];

  await page.route(/\/api\/management-reviews(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, reviews: [toReviewSummary(currentReview)], total: 1, nextBefore: null } }));
  await page.route("**/api/management-reviews/21", (route) =>
    route.fulfill({ json: { access: operator, review: currentReview } }));
  await page.route("**/api/management-reviews/21/revisions", (route) => {
    const body = route.request().postDataJSON() as { inputs: MockReviewInput[] };
    const addressedCount = body.inputs.filter((item) => item.status === "addressed").length;
    const notApplicableCount = body.inputs.filter((item) => item.status === "not_applicable").length;
    const pendingCount = body.inputs.filter((item) => item.status === "pending").length;
    currentReview = {
      ...currentReview,
      revision: currentReview.revision + 1,
      revisionCount: currentReview.revisionCount + 1,
      inputs: body.inputs,
      addressedCount,
      notApplicableCount,
      pendingCount,
    };
    return route.fulfill({ status: 201, json: { access: operator, review: currentReview } });
  });
  await page.route("**/api/management-reviews/21/complete", (route) => {
    completeAttempts.push(currentReview.revision);
    const incomplete = currentReview.inputs
      .filter((item) => item.status === "pending")
      .map((item) => item.key);
    if (incomplete.length > 0) {
      return route.fulfill({
        status: 409,
        json: { error: "management_review_inputs_incomplete", missingInputKeys: incomplete },
      });
    }
    currentReview = {
      ...currentReview,
      revision: currentReview.revision + 1,
      revisionCount: currentReview.revisionCount + 1,
      status: "completed",
      completedBy: priya,
      completedAt: "2026-12-06T15:00:00Z",
    };
    return route.fulfill({ status: 201, json: { access: operator, review: currentReview } });
  });

  await page.goto("/internal-audits?review=21");
  await expect(page.getByRole("heading", { level: 1, name: currentReview.title })).toBeVisible();

  // First completion attempt fails because 2 required inputs remain pending.
  await page.getByRole("button", { name: "Mark complete" }).click();
  const incompleteBanner = page.getByRole("alert").filter({ hasText: /Internal and external audit results/i });
  await expect(incompleteBanner).toBeVisible();
  await expect(incompleteBanner).toContainText(/Stakeholder feedback/i);

  // Edit draft to address one input and mark the other N/A with reason.
  await page.getByRole("button", { name: "Edit draft" }).click();
  const drawer = page.getByRole("dialog", { name: "Edit management review" });

  await drawer.getByRole("combobox", { name: /^Status for Internal and external audit results/i }).click();
  await page.getByRole("option", { name: "Addressed" }).click();
  await drawer.getByLabel(/^Summary for Internal and external audit results/i).fill("Reviewed Q4 internal audit results and open findings.");

  await drawer.getByRole("combobox", { name: /^Status for Stakeholder feedback/i }).click();
  await page.getByRole("option", { name: "Not applicable" }).click();
  await drawer.getByLabel(/^Reason not applicable for Stakeholder feedback/i).fill(
    "Tracked separately in the Q1 annual roadmap review.",
  );

  await drawer.getByRole("button", { name: "Save draft" }).click();
  await expect(drawer).toHaveCount(0);

  // Second completion attempt succeeds.
  await page.getByRole("button", { name: "Mark complete" }).click();
  await expect(page.getByText("Completed", { exact: true }).first()).toBeVisible();
  await expect(page.getByRole("button", { name: "Mark complete" })).toHaveCount(0);
  expect(completeAttempts).toEqual([1, 2]);
});

test("corrective action refuses same-person effectiveness review and closes once reviewed by another operator (Acc 3)", async ({ page }) => {
  await mockBaseWorkspace(page, operator);
  let nc = sampleNonconformityDetail();
  await page.route("**/api/nonconformities/31", (route) =>
    route.fulfill({ json: { access: operator, nonconformity: nc } }));

  // Signed-in operator IS the owner (priya-shah): effectiveness review must be blocked.
  await page.goto("/internal-audits?nonconformity=31");
  await expect(page.getByRole("heading", { level: 1, name: nc.title })).toBeVisible();
  await page.getByRole("button", { name: "Record effectiveness review" }).first().click();

  const blockedDrawer = page.getByRole("dialog", { name: "Record effectiveness review" });
  await expect(blockedDrawer.getByRole("alert").filter({ hasText: /Independent reviewer required/i })).toBeVisible();
  await expect(blockedDrawer.getByRole("button", { name: "Record review", exact: true })).toHaveAttribute("aria-disabled", "true");
  await blockedDrawer.getByRole("button", { name: "Cancel" }).click();
  await expect(blockedDrawer).toHaveCount(0);

  // Switch session to a different operator (lena-fischer) who does NOT own the corrective action.
  await page.unroute("**/api/session");
  await page.unroute("**/api/nonconformities/31");
  await page.route("**/api/session", (route) => route.fulfill({ json: secondOperator }));
  await page.route("**/api/nonconformities/31", (route) =>
    route.fulfill({ json: { access: secondOperator, nonconformity: nc } }));
  const reviewWrites: Record<string, unknown>[] = [];
  await page.route("**/api/nonconformities/31/effectiveness-reviews", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    reviewWrites.push(body);
    const nextRevision = nc.revision + 1;
    nc = {
      ...nc,
      revision: nextRevision,
      revisionCount: nc.revisionCount + 1,
      status: "closed",
      effectivenessReviews: [{
        id: "90",
        nonconformityId: nc.id,
        nonconformityRevision: nextRevision,
        reviewedOwnerMemberId: priya.id,
        reviewedOwner: priya,
        reviewerMemberId: lena.id,
        reviewer: lena,
        reviewedOn: String(body.reviewedOn),
        outcome: String(body.outcome),
        notes: String(body.notes),
        evidenceDocument: null,
        recordedAt: "2026-12-06T16:00:00Z",
      }],
    };
    return route.fulfill({ status: 201, json: { access: secondOperator, nonconformity: nc } });
  });

  await page.goto("/internal-audits?nonconformity=31");
  await page.getByRole("button", { name: "Record effectiveness review" }).first().click();
  const drawer = page.getByRole("dialog", { name: "Record effectiveness review" });
  await expect(drawer.getByRole("alert").filter({ hasText: /Independent reviewer required/i })).toHaveCount(0);
  // It opens with no outcome picked, so even with notes written the review cannot be recorded.
  await expect(drawer.getByRole("radio", { checked: true })).toHaveCount(0);
  await drawer.getByLabel("Effectiveness review notes").fill(
    "Verified 100% of contractor deactivations over 30 days revoked sessions within 2 minutes.",
  );
  const recordReview = drawer.getByRole("button", { name: "Record review", exact: true });
  await expectBlockedWithReason(drawer, recordReview);
  await recordReview.dispatchEvent("click");
  expect(reviewWrites).toHaveLength(0);
  await drawer.getByRole("radio", { name: /^Effective/ }).check();
  await drawer.getByRole("button", { name: "Verify and close" }).click();

  await expect(drawer).toHaveCount(0);
  expect(reviewWrites).toEqual([expect.objectContaining({
    outcome: "effective",
    notes: "Verified 100% of contractor deactivations over 30 days revoked sessions within 2 minutes.",
  })]);
  await expect(page.getByText("Closed", { exact: true }).first()).toBeVisible();
  await expect(page.getByRole("button", { name: "Record effectiveness review" })).toHaveCount(0);
});

test("auditor exception noted disposition raises a linked nonconformity and engagements can pin governance records (Acc 4)", async ({ page }) => {
  await mockBaseWorkspace(page, operator);
  await routeContinuity(page, operator);

  const engagement = {
    id: "audit-1",
    workspaceId: operator.workspaceId,
    title: "2026 ISO 27001 surveillance audit",
    ...releasedTeam,
    createdByMemberId: operator.memberId,
    periodFrom: "2026-07-01",
    periodUntil: "2026-10-01",
    periodState: "ended",
    createdAt: "2026-10-04T12:00:00Z",
    createdBy: priya,
  };
  const selection = {
    kind: "check",
    checkId: "chk-mfa",
    evidenceRevisionDigest: `sha256:${"a".repeat(64)}`,
    title: "Production SSO MFA enforcement",
  };
  const exceptionEvent = {
    id: "88",
    engagementId: engagement.id,
    kind: "disposition",
    disposition: "exception_noted",
    selection: { kind: "check" as const, checkId: selection.checkId, evidenceRevisionDigest: selection.evidenceRevisionDigest },
    authorMemberId: marco.id,
    authorRole: "reviewer",
    author: marco,
    authorDisplayName: marco.displayName,
    message: "Two break-glass accounts lacked hardware MFA enrollment.",
    recordedAt: "2026-12-02T10:30:00Z",
    followUpId: null,
  };

  let raisedNc: MockNonconformityDetail | null = null;
  let pinnedGovernance = false;
  const auditItem = sampleAuditDetail();
  const reviewItem = sampleReviewSummary();
  const ncItem = sampleNonconformitySummary();

  await page.route("**/api/audit-engagements*", (route) =>
    route.fulfill({ json: { access: operator, engagements: [engagement], nextAfter: null } }));
  await page.route("**/api/audit-engagements/audit-1", (route) => route.fulfill({
    json: {
      access: operator,
      engagement,
      selections: [selection],
      ...(pinnedGovernance ? {
        internalAudits: [toSelectedAudit(auditItem)],
        managementReviews: [sampleSelectedReview()],
        nonconformities: [sampleSelectedNonconformity()],
      } : {}),
    },
  }));
  await page.route(/\/api\/audit-engagements\/audit-1\/feedback(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, entries: [exceptionEvent], nextBefore: null } }));
  await page.route("**/api/audit-engagements/audit-1/checks/**", (route) => route.fulfill({
    json: {
      access: operator,
      evidenceRevisionDigest: selection.evidenceRevisionDigest,
      captureDigest: null,
      evidence: {
        id: selection.checkId,
        title: selection.title,
        description: "Verify MFA enforcement on production SSO.",
        repository: "northwind/iam",
        checkedAt: "2026-09-15T12:00:00Z",
        status: "failed",
        rule: "mfa_required",
        bundleAvailable: false,
        observations: [],
      },
      exception: null,
      coveredBy: null,
    },
  }));
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, policies: [], nextBefore: null } }));
  await page.route(/\/api\/program\/risks(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, risks: [], nextBefore: null } }));
  await page.route(/\/api\/internal-audits(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, audits: [toAuditSummary(auditItem)], total: 1, nextBefore: null } }));
  await page.route(/\/api\/management-reviews(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, reviews: [reviewItem], total: 1, nextBefore: null } }));
  await page.route(/\/api\/nonconformities(?:\?|$)/, (route) => {
    const url = new URL(route.request().url());
    if (url.searchParams.get("auditEngagementId") === engagement.id) {
      return route.fulfill({
        json: {
          access: operator,
          nonconformities: raisedNc ? [toNonconformitySummary(raisedNc)] : [],
          total: raisedNc ? 1 : 0,
          nextBefore: null,
        },
      });
    }
    return route.fulfill({ json: { access: operator, nonconformities: [ncItem], total: 1, nextBefore: null } });
  });

  const feedbackWrites: Record<string, unknown>[] = [];
  await page.route("**/api/audit-engagements/audit-1/feedback/88/nonconformity", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    feedbackWrites.push(body);
    raisedNc = sampleNonconformityDetail({
      id: "44",
      sourceKind: "external_audit",
      title: String(body.title),
      description: String(body.description),
      ownerMemberId: lena.id,
      owner: lena,
      internalAuditSource: null,
      engagementSource: {
        engagementId: engagement.id,
        engagementTitle: engagement.title,
        feedbackId: exceptionEvent.id,
        selection: exceptionEvent.selection,
        auditor: marco,
        recordedAt: exceptionEvent.recordedAt,
        rationale: exceptionEvent.message,
      },
    });
    return route.fulfill({ status: 201, json: { access: operator, nonconformity: raisedNc } });
  });

  await routeEvidenceCandidates(page, operator, [
    internalAuditCandidate({
      id: auditItem.id,
      title: auditItem.title,
      revision: auditItem.revision,
      status: auditItem.status as InternalAuditStatus,
      plannedDate: auditItem.plannedDate,
      auditDate: auditItem.auditDate,
      revisedAt: auditItem.revisedAt,
    }),
    managementReviewCandidate({
      id: reviewItem.id,
      title: reviewItem.title,
      revision: reviewItem.revision,
      status: reviewItem.status as ManagementReviewStatus,
      reviewDate: reviewItem.reviewDate,
      revisedAt: reviewItem.revisedAt,
    }),
    nonconformityCandidate({
      id: ncItem.id,
      title: ncItem.title,
      revision: ncItem.revision,
      status: ncItem.status as NonconformityStatus,
      severity: ncItem.severity as Severity,
      discoveredOn: ncItem.discoveredOn,
      dueOn: ncItem.dueOn,
      revisedAt: ncItem.revisedAt,
    }),
  ]);
  const evidenceWrites: Record<string, unknown>[] = [];
  await page.route("**/api/audit-engagements/audit-1/evidence", (route) => {
    evidenceWrites.push(route.request().postDataJSON() as Record<string, unknown>);
    pinnedGovernance = true;
    return route.fulfill({ status: 201, json: engagement });
  });

  await page.goto("/?view=engagements&engagement=audit-1&section=feedback");
  const feedbackSection = page.getByRole("region", { name: "Reviewer feedback" });
  await feedbackSection.getByRole("button", { name: /^Actions for / }).click();
  await page.getByRole("menuitem", { name: "Raise nonconformity" }).click();

  const ncDrawer = page.getByRole("dialog", { name: "Raise nonconformity" });
  const ownerInput = ncDrawer.getByRole("combobox", { name: /^Owner/ });
  await ownerInput.click();
  await page.getByRole("option", { name: /^Lena Fischer/ }).click();
  await ncDrawer.getByRole("button", { name: "Raise nonconformity", exact: true }).click();

  await expect(ncDrawer).toHaveCount(0);
  expect(feedbackWrites).toEqual([expect.objectContaining({
    ownerMemberId: lena.id,
    description: exceptionEvent.message,
  })]);
  await expect(feedbackSection.getByRole("link", { name: "View nonconformity" })).toHaveAttribute(
    "href",
    "/corrective-actions?nonconformity=44",
  );

  // Pin internal audits, management reviews and corrective actions to the engagement.
  const engagementNav = page.getByRole("navigation", { name: "Audit engagement sections", exact: true });
  await engagementNav.getByRole("link", { name: /^Selected evidence/ }).click();
  await page.getByRole("region", { name: /^Selected evidence/ }).getByRole("button", { name: "Add evidence", exact: true }).click();
  const addDrawer = page.getByRole("dialog", { name: "Add evidence" });
  const addTable = addDrawer.getByRole("table", { name: "Evidence records", exact: true });
  await addTable.getByRole("checkbox", { name: auditItem.title, exact: true }).check();
  await addTable.getByRole("checkbox", { name: reviewItem.title, exact: true }).check();
  await addTable.getByRole("checkbox", { name: ncItem.title, exact: true }).check();

  await addDrawer.getByRole("button", { name: "Add evidence", exact: true }).click();
  await expect(addDrawer).toHaveCount(0);
  expect(evidenceWrites).toEqual([expect.objectContaining({
    internalAuditIds: [auditItem.id],
    managementReviewIds: [reviewItem.id],
    nonconformityIds: [ncItem.id],
  })]);

  await engagementNav.getByRole("link", { name: /^Governance records/ }).click();
  const pinnedSection = page.getByRole("region", { name: /Internal audits, management reviews and corrective actions/ });
  await expect(pinnedSection.getByRole("link", { name: auditItem.title })).toBeVisible();
  await expect(pinnedSection.getByRole("link", { name: reviewItem.title })).toBeVisible();
  await expect(pinnedSection.getByRole("link", { name: ncItem.title })).toBeVisible();
});

test("reviewers inspect selected governance records read-only without requesting cadences, and testers are denied", async ({ page }) => {
  await mockBaseWorkspace(page, reviewer);
  let cadenceCalled = false;
  await page.route("**/api/governance/cadence", (route) => {
    cadenceCalled = true;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });
  const reviewerPriya = asReviewerPerson(priya);
  const reviewerLena = asReviewerPerson(lena);
  const sharedAudit = sampleAuditDetail({
    auditor: reviewerLena,
    revisedBy: reviewerPriya,
    auditedControls: [
      { id: "12", title: "Quarterly access review", ownerMemberId: priya.id, owner: reviewerPriya, independenceConflict: false },
    ],
  });
  await page.route(/\/api\/internal-audits(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: reviewer, audits: [toAuditSummary(sharedAudit)], total: 1, nextBefore: null } }));
  await page.route("**/api/internal-audits/11", (route) =>
    route.fulfill({ json: { access: reviewer, audit: sharedAudit } }));

  await page.goto("/internal-audits");
  await expect(page.getByRole("heading", { level: 1, name: "Audits", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Plan internal audit" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "More internal audit actions" })).toHaveCount(0);
  await expect(page.getByText(sharedAudit.title)).toBeVisible();
  expect(cadenceCalled).toBe(false);

  // Tester role cannot open /internal-audits.
  await page.unroute("**/api/session");
  await page.route("**/api/session", (route) => route.fulfill({ json: tester }));
  let testerReadAudit = false;
  await page.unroute(/\/api\/internal-audits(?:\?|$)/);
  await page.route(/\/api\/internal-audits(?:\?|$)/, (route) => {
    testerReadAudit = true;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });

  await page.goto("/internal-audits");
  await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
  expect(testerReadAudit).toBe(false);
});

test("overdue management reviews and corrective actions appear in Overview and My work with direct links (Acc 5)", async ({ page }) => {
  await mockBaseWorkspace(page, operator);
  await page.route("**/api/overview", (route) => route.fulfill({
    json: {
      access: operator,
      total: 0,
      passed: 0,
      failed: 0,
      insufficientEvidence: 0,
      tenantCount: 0,
      repositoryCount: 0,
      latestCheckedAt: null,
      recentChecks: [],
    },
  }));
  await page.route("**/api/framework-packs*", (route) =>
    route.fulfill({ json: { access: operator, packs: [] } }));
  await page.route("**/api/workspace/setup-checklist*", (route) =>
    route.fulfill({ json: { access: operator, asOf: "2026-12-06T12:00:00Z", complete: false, stages: [] } }));
  await page.route("**/api/workspace/readiness/evidence-requests*", (route) => route.fulfill({
    json: { access: operator, scope: "mine", asOf: "2026-12-06", totalOverdue: 0, requests: [], nextAfter: null },
  }));
  await page.route("**/api/my-work*", (route) => route.fulfill({
    json: {
      access: operator,
      asOf: "2026-12-06T12:00:00Z",
      dueSoonDays: 30,
      asked: ["management_review", "internal_audit", "corrective_action"],
      groups: {
        overdue: {
          total: 3,
          nextCursor: null,
          items: [
            {
              kind: "management_review",
              primaryAction: "open_management_review",
              id: "21",
              parentId: null,
              revision: 1,
              checkId: null,
              evidenceRevisionDigest: null,
              title: "Q4 ISMS management review",
              detail: null,
              dueOn: "2026-11-20",
              waitingSince: null,
              count: 1,
            },
            {
              kind: "management_review",
              primaryAction: "open_management_review",
              id: "cadence",
              parentId: null,
              revision: null,
              checkId: null,
              evidenceRevisionDigest: null,
              title: "Scheduled management review",
              detail: null,
              dueOn: "2026-11-25",
              waitingSince: null,
              count: 1,
            },
            {
              kind: "corrective_action",
              primaryAction: "open_corrective_action",
              id: "31",
              parentId: null,
              revision: 1,
              checkId: null,
              evidenceRevisionDigest: null,
              title: "Stale admin sessions not revoked within SLA",
              detail: null,
              dueOn: "2026-11-28",
              waitingSince: null,
              count: 1,
            },
          ],
        },
        waiting: { total: 0, nextCursor: null, items: [] },
        dueSoon: { total: 0, nextCursor: null, items: [] },
        upcoming: { total: 0, nextCursor: null, items: [] },
        noDate: { total: 0, nextCursor: null, items: [] },
      },
    },
  }));

  await page.goto("/");
  const homeQueue = page.getByRole("region", { name: /Needs attention/i });
  await expect(homeQueue.getByRole("link", { name: "Q4 ISMS management review" })).toHaveAttribute(
    "href",
    "/audits/internal?review=21",
  );
  await expect(homeQueue.getByRole("link", { name: "Scheduled management review" })).toHaveAttribute(
    "href",
    "/audits/internal?section=reviews",
  );
  await expect(homeQueue.getByRole("link", { name: "Stale admin sessions not revoked within SLA" })).toHaveAttribute(
    "href",
    "/corrective-actions?nonconformity=31",
  );

  await page.goto("/my-work");
  const overdueRegion = page.getByRole("region", { name: /Overdue/i });
  await expect(overdueRegion.getByRole("link", { name: "Q4 ISMS management review" })).toHaveAttribute(
    "href",
    "/audits/internal?review=21",
  );
  await expect(overdueRegion.getByRole("link", { name: "Stale admin sessions not revoked within SLA" })).toHaveAttribute(
    "href",
    "/corrective-actions?nonconformity=31",
  );
});

function sampleControl(id: string, title: string) {
  return {
    id,
    title,
    objective: "Confirm timely access reviews.",
    scope: "Production",
    ownerMemberId: priya.id,
    ownerActive: true,
    owner: priya,
    applicability: "applicable",
    applicabilityRationale: null,
    nextReviewOn: "2027-03-01",
    createdAt: "2026-01-05T09:00:00Z",
    createdByMemberId: priya.id,
    revision: 1,
    revisedAt: "2026-01-05T09:00:00Z",
    revisedByMemberId: priya.id,
    revisedBy: priya,
  };
}

test("converts a prior-day auditor exception using the exception date default and requires a due reason on nonconformity edits", async ({ page }) => {
  await mockBaseWorkspace(page, operator);
  await routeContinuity(page, operator);

  const engagement = {
    id: "eng-1",
    workspaceId: operator.workspaceId,
    title: "2026 ISO 27001 surveillance audit",
    ...releasedTeam,
    createdByMemberId: operator.memberId,
    periodFrom: "2026-07-01",
    periodUntil: "2026-10-01",
    periodState: "ended",
    createdAt: "2026-10-04T12:00:00Z",
    createdBy: priya,
  };
  const selection = {
    kind: "check",
    checkId: "chk-mfa",
    evidenceRevisionDigest: `sha256:${"a".repeat(64)}`,
    title: "Production SSO MFA enforcement",
  };
  const exceptionEvent = {
    id: "88",
    engagementId: engagement.id,
    kind: "disposition",
    disposition: "exception_noted",
    selection: { kind: "check" as const, checkId: selection.checkId, evidenceRevisionDigest: selection.evidenceRevisionDigest },
    authorMemberId: marco.id,
    authorRole: "reviewer",
    author: marco,
    authorDisplayName: marco.displayName,
    message: "Two break-glass accounts lacked hardware MFA enrollment.",
    recordedAt: "2026-12-02T10:30:00Z",
    followUpId: null,
  };

  let raisedNc: MockNonconformityDetail | null = null;
  const conversionAttempts: Array<{ status: number; dueOn: unknown; ownerMemberId: unknown }> = [];

  await page.route("**/api/audit-engagements*", (route) =>
    route.fulfill({ json: { access: operator, engagements: [engagement], nextAfter: null } }));
  await page.route("**/api/audit-engagements/eng-1", (route) =>
    route.fulfill({ json: { access: operator, engagement, selections: [selection] } }));
  await page.route(/\/api\/audit-engagements\/eng-1\/feedback(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, entries: [exceptionEvent], nextBefore: null } }));
  await page.route("**/api/audit-engagements/eng-1/checks/**", (route) => route.fulfill({
    json: {
      access: operator,
      evidenceRevisionDigest: selection.evidenceRevisionDigest,
      captureDigest: null,
      evidence: {
        id: selection.checkId,
        title: selection.title,
        description: "Verify MFA enforcement on production SSO.",
        repository: "northwind/iam",
        checkedAt: "2026-09-15T12:00:00Z",
        status: "failed",
        rule: "mfa_required",
        bundleAvailable: false,
        observations: [],
      },
      exception: null,
      coveredBy: null,
    },
  }));
  await page.route(/\/api\/nonconformities(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        nonconformities: raisedNc ? [toNonconformitySummary(raisedNc)] : [],
        total: raisedNc ? 1 : 0,
        nextBefore: null,
      },
    }));
  await page.route("**/api/audit-engagements/eng-1/feedback/88/nonconformity", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    const dueOn = body.dueOn ?? null;
    const dueReason = typeof body.dueReason === "string" ? body.dueReason.trim() : "";
    if (dueOn !== null && dueOn !== "2027-01-01" && dueReason === "") {
      conversionAttempts.push({ status: 400, dueOn: body.dueOn, ownerMemberId: body.ownerMemberId });
      return route.fulfill({ status: 400, json: { error: "due_reason_required" } });
    }
    raisedNc = sampleNonconformityDetail({
      id: "44",
      sourceKind: "external_audit",
      discoveredOn: "2026-12-02",
      severity: "high",
      defaultDueOn: "2027-01-01",
      dueOn: typeof dueOn === "string" ? dueOn : "2027-01-01",
      dueReason: dueReason || null,
      status: "open",
      title: String(body.title ?? ""),
      description: String(body.description ?? ""),
      ownerMemberId: lena.id,
      owner: lena,
      internalAuditSource: null,
      engagementSource: {
        engagementId: engagement.id,
        engagementTitle: engagement.title,
        feedbackId: exceptionEvent.id,
        selection: exceptionEvent.selection,
        auditor: marco,
        recordedAt: exceptionEvent.recordedAt,
        rationale: exceptionEvent.message,
      },
    });
    conversionAttempts.push({ status: 201, dueOn: body.dueOn, ownerMemberId: body.ownerMemberId });
    return route.fulfill({ status: 201, json: { access: operator, nonconformity: raisedNc } });
  });

  // Part A: Prior-day exception conversion defaults from exception recordedAt ("2026-12-02" -> "2027-01-01").
  await page.goto("/audit-engagements?engagement=eng-1&section=feedback");
  const feedbackSection = page.getByRole("region", { name: "Reviewer feedback" });
  await feedbackSection.getByRole("button", { name: /^Actions for / }).click();
  await page.getByRole("menuitem", { name: "Raise nonconformity" }).click();

  const ncDrawer = page.getByRole("dialog", { name: "Raise nonconformity" });
  await ncDrawer.getByRole("combobox", { name: /^Owner/ }).click();
  await page.getByRole("option", { name: /^Lena Fischer/ }).click();
  await ncDrawer.getByRole("button", { name: "Raise nonconformity", exact: true }).click();

  await expect(ncDrawer).toHaveCount(0);
  expect(conversionAttempts).toHaveLength(1);
  expect(conversionAttempts[0]).toEqual(expect.objectContaining({ status: 201, ownerMemberId: lena.id }));
  expect([undefined, null, "2027-01-01"]).toContain(conversionAttempts[0]?.dueOn);

  // Part B: Editing a default-due-date nonconformity and moving its due date requires a due reason.
  let editableNc = sampleNonconformityDetail({
    id: "301",
    discoveredOn: "2026-11-10",
    severity: "high",
    defaultDueOn: "2026-12-10",
    dueOn: "2026-12-10",
    dueReason: null,
    status: "open",
  });
  const revisionAttempts: Array<{ status: number; body: Record<string, unknown> }> = [];
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, controls: [], nextBefore: null } }));
  await page.route("**/api/nonconformities/301", (route) =>
    route.fulfill({ json: { access: operator, nonconformity: editableNc } }));
  await page.route("**/api/nonconformities/301/revisions", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    const nextDueOn = typeof body.dueOn === "string" ? body.dueOn : "";
    const nextDueReason = typeof body.dueReason === "string" ? body.dueReason.trim() : "";
    if (nextDueOn !== "2026-12-10" && nextDueReason === "") {
      revisionAttempts.push({ status: 400, body });
      return route.fulfill({ status: 400, json: { error: "due_reason_required" } });
    }
    editableNc = {
      ...editableNc,
      revision: editableNc.revision + 1,
      revisionCount: editableNc.revisionCount + 1,
      dueOn: nextDueOn,
      dueReason: nextDueReason || null,
    };
    revisionAttempts.push({ status: 201, body });
    return route.fulfill({ status: 201, json: { access: operator, nonconformity: editableNc } });
  });

  await page.goto("/internal-audits?nonconformity=301");
  await expect(page.getByRole("heading", { level: 1, name: editableNc.title })).toBeVisible();
  await page.getByRole("button", { name: "Edit details" }).click();

  const editDrawer = page.getByRole("dialog", { name: "Edit corrective action" });
  await editDrawer.getByLabel("Due date (UTC)").fill("2026-12-24");

  const dueReasonInput = editDrawer.getByLabel("Reason for due date override");
  await expect(dueReasonInput).toBeVisible();
  await dueReasonInput.fill("Waiting for scheduled maintenance window");
  await editDrawer.getByRole("button", { name: "Save revision", exact: true }).click();

  await expect(editDrawer).toHaveCount(0);
  expect(revisionAttempts).toEqual([expect.objectContaining({
    status: 201,
    body: expect.objectContaining({
      dueOn: "2026-12-24",
      dueReason: "Waiting for scheduled maintenance window",
    }),
  })]);
});

test("pages through three register pages, searches past page one, and loads every selector page past thirty items", async ({ page }) => {
  await mockBaseWorkspace(page, operator);
  await page.route("**/api/governance/cadence", (route) => route.fulfill({ json: unsetCadence(operator) }));

  const allAudits = Array.from({ length: 65 }, (_, index) => {
    const id = String(65 - index);
    return sampleAuditSummary({ id, title: `Synthetic audit ${id}` });
  });

  await page.route(/\/api\/internal-audits(?:\?|$)/, (route) => {
    const url = new URL(route.request().url());
    const before = url.searchParams.get("before");
    const term = (url.searchParams.get("q") ?? url.searchParams.get("search") ?? "").trim().toLowerCase();
    const matching = term
      ? allAudits.filter((audit) => (
        audit.title.toLowerCase().includes(term)
        || audit.auditorName.toLowerCase().includes(term)
        || audit.scope.toLowerCase().includes(term)
      ))
      : allAudits;
    const afterCursor = before
      ? matching.filter((audit) => Number(audit.id) < Number(before))
      : matching;
    const slice = afterCursor.slice(0, 30);
    const last = slice.at(-1);
    const nextBefore = afterCursor.length > 30 && last ? last.id : null;
    return route.fulfill({
      json: { access: operator, audits: slice, total: matching.length, nextBefore },
    });
  });

  const controlsPage1 = Array.from({ length: 30 }, (_, index) => {
    const id = String(index + 1);
    return sampleControl(id, `Control ${id}`);
  });
  const controlsPage2 = Array.from({ length: 5 }, (_, index) => {
    const id = String(31 + index);
    return sampleControl(id, id === "35" ? "Control 35: Privileged vault review" : `Control ${id}`);
  });
  await page.route(/\/api\/controls(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    if (before === "30") {
      return route.fulfill({ json: { access: operator, controls: controlsPage2, nextBefore: null } });
    }
    return route.fulfill({ json: { access: operator, controls: controlsPage1, nextBefore: "30" } });
  });
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, entries: [], nextBefore: null } }));

  // Part A: 3-page register pagination and full-register search past page one.
  await page.goto("/internal-audits");
  const table = page.getByRole("table", { name: "Internal audits" });
  await expect(table.getByRole("link", { name: "Synthetic audit 65", exact: true })).toBeVisible();
  await expect(page.getByRole("status").filter({ hasText: /\b65\b/ })).toBeVisible();

  const pager = page.getByRole("navigation", { name: "Internal audit pages" });
  const nextPage = pager.getByRole("button", { name: /next/i }).or(pager.getByRole("link", { name: /next/i }));
  const previousPage = pager.getByRole("button", { name: /previous/i }).or(pager.getByRole("link", { name: /previous/i }));
  const currentRows = pager.locator("xpath=..").getByRole("status").filter({ hasText: /\d/ });

  await nextPage.click();
  await expect(table.getByRole("link", { name: "Synthetic audit 35", exact: true })).toBeVisible();
  await expect(currentRows).toHaveText(/^31-60\b/);

  await nextPage.click();
  await expect(table.getByRole("link", { name: "Synthetic audit 5", exact: true })).toBeVisible();
  await expect(currentRows).toHaveText(/^61-65\b/);

  await previousPage.click();
  await expect(table.getByRole("link", { name: "Synthetic audit 35", exact: true })).toBeVisible();
  await expect(currentRows).toHaveText(/^31-60\b/);
  await expect(table.getByRole("link", { name: "Synthetic audit 65", exact: true })).toHaveCount(0);

  await page.getByLabel("Search internal audits").fill("Synthetic audit 2");
  await expect(table.getByRole("link", { name: "Synthetic audit 2", exact: true })).toBeVisible();

  // Part B: Selector loads every page past thirty items.
  await page.getByRole("button", { name: "Plan internal audit" }).first().click();
  const drawer = page.getByRole("dialog", { name: "Plan internal audit" });
  await expect(drawer).toBeVisible();
  await drawer.getByRole("combobox", { name: /^Audited controls/ }).click();
  const control35 = page.getByRole("option", { name: "Control 35: Privileged vault review" });
  await expect(control35).toBeVisible();
  await control35.click();
  await page.keyboard.press("Escape");
});

test("fails closed on mismatched person payloads or unknown enum values and renders every linked corrective action on a finding", async ({ page }) => {
  await mockBaseWorkspace(page, operator);

  const multiLinkedAudit = sampleAuditDetail({
    id: "1",
    title: "Multi-action internal audit",
    findings: [{
      id: "70",
      auditId: "1",
      auditRevision: 1,
      grade: "major_nonconformity",
      title: "Shared admin credentials in deployment pipeline",
      description: "Two build runners authenticated with a shared break-glass token.",
      controlId: "12",
      controlTitle: "Quarterly access review",
      clauseRef: "A.5.18",
      recordedByMemberId: priya.id,
      recordedBy: priya,
      recordedAt: "2026-12-06T12:15:00Z",
      nonconformityIds: ["401", "402"],
    }],
  });
  await page.route("**/api/internal-audits/1", (route) =>
    route.fulfill({ json: { access: operator, audit: multiLinkedAudit } }));

  const mismatchedOwnerNc = sampleNonconformityDetail({
    id: "1",
    title: "Mismatched owner payload check",
    ownerMemberId: "priya",
    owner: { id: "omar", displayName: "Omar Haddad", active: true },
  });
  await page.route("**/api/nonconformities/1", (route) =>
    route.fulfill({ json: { access: operator, nonconformity: mismatchedOwnerNc } }));

  const unknownSeverityNc = sampleNonconformityDetail({
    id: "2",
    title: "Unknown severity nonconformity",
    severity: "unknown_tier",
  });
  await page.route("**/api/nonconformities/2", (route) =>
    route.fulfill({ json: { access: operator, nonconformity: unknownSeverityNc } }));

  const unknownActionStatusReview = sampleReviewDetail([], {
    id: "2",
    title: "Review with unknown action status",
    actions: [{
      id: "901",
      reviewId: "2",
      title: "Verify backup restore runbook",
      description: "Confirm quarterly restore drill notes.",
      ownerMemberId: priya.id,
      owner: priya,
      dueOn: "2026-12-30",
      overdue: false,
      status: "unknown_state",
      completedBy: null,
      completedAt: null,
      createdByMemberId: priya.id,
      createdBy: priya,
      createdAt: "2026-12-05T14:00:00Z",
    }],
  });
  await page.route("**/api/management-reviews/2", (route) =>
    route.fulfill({ json: { access: operator, review: unknownActionStatusReview } }));

  const invalidInputs = buildReviewInputs();
  const firstInput = invalidInputs[0];
  if (firstInput) {
    invalidInputs[0] = { ...firstInput, status: "unexpected_input" };
  }
  const unknownInputStatusReview = sampleReviewDetail([], {
    id: "3",
    title: "Review with unknown input status",
    inputs: invalidInputs,
  });
  await page.route("**/api/management-reviews/3", (route) =>
    route.fulfill({ json: { access: operator, review: unknownInputStatusReview } }));

  // Sub-check 1: Every linked corrective action on a finding renders its own link.
  await page.goto("/internal-audits?audit=1&tab=findings");
  await expect(page.locator('a[href="/corrective-actions?nonconformity=401"]')).toBeVisible();
  await expect(page.locator('a[href="/corrective-actions?nonconformity=402"]')).toBeVisible();

  // Sub-check 2: Mismatched person payload never displays the mismatched person's name.
  await page.goto("/internal-audits?nonconformity=1");
  const ownerCheckSettled = page
    .getByRole("alert")
    .or(page.getByRole("heading", { level: 1, name: mismatchedOwnerNc.title }));
  await expect(ownerCheckSettled.first()).toBeVisible();
  await expect(page.getByText("Omar Haddad")).toHaveCount(0);

  // Sub-check 3: Unknown enum values fail closed instead of coercing to Medium / Open / Pending.
  await page.goto("/internal-audits?nonconformity=2");
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.getByRole("heading", { level: 1, name: unknownSeverityNc.title })).toHaveCount(0);
  await expect(page.getByText("Medium", { exact: true })).toHaveCount(0);

  await page.goto("/internal-audits?review=2&tab=decisions");
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.getByRole("heading", { level: 1, name: unknownActionStatusReview.title })).toHaveCount(0);
  await expect(page.getByText("Open", { exact: true })).toHaveCount(0);

  await page.goto("/internal-audits?review=3");
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.getByRole("heading", { level: 1, name: unknownInputStatusReview.title })).toHaveCount(0);
  await expect(page.getByText("Pending", { exact: true })).toHaveCount(0);
});

test("governance drawers use FormDrawer with accurate clean and dirty close guards and no invented cadence cap", async ({ page }) => {
  await mockBaseWorkspace(page, operator);
  await page.route("**/api/governance/cadence", (route) => route.fulfill({ json: unsetCadence(operator) }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) => route.fulfill({
    json: {
      access: operator,
      controls: [sampleControl("12", "Quarterly access review"), sampleControl("13", "Production key rotation")],
      nextBefore: null,
    },
  }));
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, entries: [], nextBefore: null } }));

  const auditWithFinding = sampleAuditDetail({
    id: "11",
    findings: [{
      id: "70",
      auditId: "11",
      auditRevision: 1,
      grade: "minor_nonconformity",
      title: "Access review evidence lacked manager timestamp",
      description: "One quarterly export did not capture reviewer sign-off time.",
      controlId: "12",
      controlTitle: "Quarterly access review",
      clauseRef: "A.5.18",
      recordedByMemberId: priya.id,
      recordedBy: priya,
      recordedAt: "2026-12-06T12:15:00Z",
      nonconformityIds: [],
    }],
  });
  const draftReview = sampleReviewDetail();

  await page.route(/\/api\/internal-audits(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, audits: [toAuditSummary(auditWithFinding)], total: 1, nextBefore: null } }));
  await page.route("**/api/internal-audits/11", (route) =>
    route.fulfill({ json: { access: operator, audit: auditWithFinding } }));
  await page.route("**/api/management-reviews/21", (route) =>
    route.fulfill({ json: { access: operator, review: draftReview } }));
  await page.route(/\/api\/nonconformities(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, nonconformities: [], total: 0, nextBefore: null } }));

  // 1. Cadence FormDrawer: clean cancel closes without prompt; dirty value (including >120 months) triggers Discard prompt.
  await page.goto("/internal-audits");
  await page.getByRole("button", { name: "More internal audit actions" }).click();
  await page.getByRole("menuitem", { name: "Set review cadences" }).click();
  const cadenceDrawer = page.getByRole("dialog", { name: "Set review cadences" });
  await cadenceDrawer.getByRole("button", { name: "Cancel" }).click();
  await expect(cadenceDrawer).toHaveCount(0);

  await page.getByRole("button", { name: "More internal audit actions" }).click();
  await page.getByRole("menuitem", { name: "Set review cadences" }).click();
  await cadenceDrawer.getByLabel("Internal audit interval (months)").fill("180");
  await expect(cadenceDrawer.getByRole("button", { name: "Save cadences" })).not.toHaveAttribute("aria-disabled", "true");
  await cadenceDrawer.getByRole("button", { name: "Cancel" }).click();
  const discardCadence = page.getByRole("alertdialog", { name: "Discard changes?" });
  await expect(discardCadence).toBeVisible();
  await discardCadence.getByRole("button", { name: "Discard changes" }).click();
  await expect(cadenceDrawer).toHaveCount(0);

  // 2. Edit management review opens clean and warns only after a field changes.
  await page.goto("/internal-audits?review=21");
  await page.getByRole("button", { name: "Edit draft" }).click();
  const reviewDrawer = page.getByRole("dialog", { name: "Edit management review" });
  await reviewDrawer.getByRole("button", { name: "Cancel" }).click();
  await expect(reviewDrawer).toHaveCount(0);

  await page.getByRole("button", { name: "Edit draft" }).click();
  await reviewDrawer.getByLabel("Review title").fill("Updated Q4 ISMS management review");
  await reviewDrawer.getByRole("button", { name: "Cancel" }).click();
  const discardReview = page.getByRole("alertdialog", { name: "Discard changes?" });
  await expect(discardReview).toBeVisible();
  await discardReview.getByRole("button", { name: "Discard changes" }).click();
  await expect(reviewDrawer).toHaveCount(0);

  // 3. Seeded nonconformity drawer opens clean, and changing audited controls marks revise-audit dirty.
  await page.goto("/internal-audits?audit=11&tab=findings");
  await page.getByRole("button", { name: "Raise corrective action" }).click();
  const seededNcDrawer = page.getByRole("dialog", { name: "New corrective action" });
  await seededNcDrawer.getByRole("button", { name: "Cancel" }).click();
  await expect(seededNcDrawer).toHaveCount(0);

  await page.getByRole("button", { name: "Revise audit" }).click();
  const reviseDrawer = page.getByRole("dialog", { name: "Revise internal audit" });
  await reviseDrawer.getByRole("combobox", { name: /^Audited controls/ }).click();
  await page.getByRole("option", { name: "Production key rotation" }).click();
  await page.keyboard.press("Escape");
  await reviseDrawer.getByRole("button", { name: "Cancel" }).click();
  const discardAudit = page.getByRole("alertdialog", { name: "Discard changes?" });
  await expect(discardAudit).toBeVisible();
  await discardAudit.getByRole("button", { name: "Discard changes" }).click();
  await expect(reviseDrawer).toHaveCount(0);
});

test("pinned governance records display frozen revision details inline and open their pinned revision", async ({ page }) => {
  await mockBaseWorkspace(page, operator);
  await routeContinuity(page, operator);

  const engagement = {
    id: "eng-pin",
    workspaceId: operator.workspaceId,
    title: "2026 ISO 27001 certification audit",
    ...releasedTeam,
    createdByMemberId: operator.memberId,
    periodFrom: "2026-07-01",
    periodUntil: "2026-10-01",
    periodState: "ended",
    createdAt: "2026-10-04T12:00:00Z",
    createdBy: priya,
  };

  const pinnedFinding: MockAuditFinding = {
    id: "71",
    auditId: "11",
    auditRevision: 1,
    grade: "observation",
    title: "Frozen rev 1 finding",
    description: "Break-glass alerts needed weekly digest.",
    controlId: null,
    controlTitle: null,
    clauseRef: "9.2",
    recordedByMemberId: priya.id,
    recordedBy: priya,
    recordedAt: "2026-10-01T09:00:00Z",
    nonconformityIds: [],
  };
  const pinnedAuditSelected = sampleSelectedAudit({
    id: "11",
    revision: 1,
    title: "Frozen rev 1 internal audit",
    scope: "Frozen rev 1 identity scope",
    findings: [pinnedFinding],
  });
  const pinnedAuditDetail = sampleAuditDetail({
    id: "11",
    revision: 1,
    title: "Frozen rev 1 internal audit",
    scope: "Frozen rev 1 identity scope",
    findings: [pinnedFinding],
  });
  const liveAuditRev2 = sampleAuditDetail({
    id: "11",
    revision: 2,
    revisionCount: 2,
    title: "Live rev 2 internal audit",
    scope: "Live rev 2 expanded scope",
  });
  const pinnedReview = sampleSelectedReview([], {
    id: "21",
    revision: 1,
    title: "Frozen rev 1 management review",
    actions: [{
      id: "91",
      reviewId: "21",
      title: "Frozen follow-up action",
      description: "Publish updated access matrix.",
      ownerMemberId: lena.id,
      owner: lena,
      dueOn: "2026-12-20",
      overdue: false,
      status: "open",
      completedBy: null,
      completedAt: null,
      createdByMemberId: priya.id,
      createdBy: priya,
      createdAt: "2026-10-02T09:00:00Z",
    }],
  });
  const pinnedNc = sampleSelectedNonconformity({
    id: "31",
    revision: 1,
    title: "Frozen rev 1 corrective action",
    rootCause: "Frozen rev 1 root cause text",
  });

  await page.route("**/api/audit-engagements*", (route) =>
    route.fulfill({ json: { access: operator, engagements: [engagement], nextAfter: null } }));
  await page.route("**/api/audit-engagements/eng-pin", (route) =>
    route.fulfill({
      json: {
        access: operator,
        engagement,
        selections: [],
        internalAudits: [pinnedAuditSelected],
        managementReviews: [pinnedReview],
        nonconformities: [pinnedNc],
      },
    }));

  const requestedAuditUrls: string[] = [];
  await page.route(/\/api\/internal-audits\/11(?:\?|$)/, (route) => {
    const url = new URL(route.request().url());
    requestedAuditUrls.push(url.search);
    if (url.searchParams.get("revision") === "1" && url.searchParams.get("engagementId") === "eng-pin") {
      return route.fulfill({ json: { access: operator, audit: pinnedAuditDetail } });
    }
    return route.fulfill({ json: { access: operator, audit: liveAuditRev2 } });
  });

  await page.goto("/audit-engagements?engagement=eng-pin&section=records");
  const pinnedSection = page.getByRole("region", { name: /Internal audits, management reviews and corrective actions/ });
  await expect(pinnedSection.getByText("Frozen rev 1 identity scope")).toBeVisible();
  await expect(pinnedSection.getByText("Frozen rev 1 finding")).toBeVisible();
  await expect(pinnedSection.getByText("Frozen follow-up action")).toBeVisible();
  await expect(pinnedSection.getByText("Frozen rev 1 root cause text")).toBeVisible();

  const auditLink = pinnedSection.getByRole("link", { name: "Frozen rev 1 internal audit" });
  await expect(auditLink).toHaveAttribute("href", "/audits/internal?audit=11&revision=1&engagementId=eng-pin");
  await auditLink.click();

  await expect(page.getByRole("heading", { level: 1, name: "Frozen rev 1 internal audit" })).toBeVisible();
  await expect(page.getByText("Live rev 2 internal audit")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Revise audit" })).toHaveCount(0);
  expect(requestedAuditUrls).toContain("?revision=1&engagementId=eng-pin");
});

test("completing a management review invalidates the My work queue cache", async ({ page }) => {
  await mockBaseWorkspace(page, operator);
  await page.route("**/api/governance/cadence", (route) => route.fulfill({ json: unsetCadence(operator) }));
  await page.route("**/api/workspace/setup-checklist*", (route) =>
    route.fulfill({ json: { access: operator, asOf: "2026-12-06T12:00:00Z", complete: false, stages: [] } }));

  let currentReview = sampleReviewDetail();
  let myWorkReads = 0;

  await page.route("**/api/my-work", (route) => {
    myWorkReads += 1;
    const overdueItems = currentReview.status === "completed"
      ? []
      : [{
          kind: "management_review",
          primaryAction: "open_management_review",
          id: "21",
          parentId: null,
          revision: 1,
          checkId: null,
          evidenceRevisionDigest: null,
          title: currentReview.title,
          detail: null,
          dueOn: "2026-11-20",
          waitingSince: null,
          count: 1,
        }];
    return route.fulfill({
      json: {
        access: operator,
        asOf: "2026-12-06T12:00:00Z",
        dueSoonDays: 30,
        asked: ["management_review"],
        groups: {
          overdue: { total: overdueItems.length, nextCursor: null, items: overdueItems },
          waiting: { total: 0, nextCursor: null, items: [] },
          dueSoon: { total: 0, nextCursor: null, items: [] },
          upcoming: { total: 0, nextCursor: null, items: [] },
          noDate: { total: 0, nextCursor: null, items: [] },
        },
      },
    });
  });
  await page.route("**/api/management-reviews/21", (route) =>
    route.fulfill({ json: { access: operator, review: currentReview } }));
  await page.route("**/api/management-reviews/21/complete", (route) => {
    currentReview = {
      ...currentReview,
      revision: currentReview.revision + 1,
      revisionCount: currentReview.revisionCount + 1,
      status: "completed",
      completedBy: priya,
      completedAt: "2026-12-06T15:00:00Z",
    };
    return route.fulfill({ status: 201, json: { access: operator, review: currentReview } });
  });

  await page.goto("/my-work");
  const overdueRegion = page.getByRole("region", { name: /Overdue/i });
  await expect(overdueRegion.getByRole("link", { name: currentReview.title })).toBeVisible();
  const initialReads = myWorkReads;

  await overdueRegion.getByRole("link", { name: currentReview.title }).click();
  // My work opens the item in a peek first; its full record holds Mark complete.
  await page.getByRole("dialog", { name: currentReview.title }).getByRole("link", { name: "Open full record" }).click();
  await expect(page.getByRole("heading", { level: 1, name: currentReview.title })).toBeVisible();
  await page.getByRole("button", { name: "Mark complete" }).click();
  await expect(page.getByText("Completed", { exact: true }).first()).toBeVisible();

  await followRailLink(page.getByRole("navigation", { name: "Workspace navigation" }), "My work");
  await expect(page.getByText("Nothing is assigned to you.")).toBeVisible();
  await expect(page.getByText(currentReview.title)).toHaveCount(0);
  expect(myWorkReads).toBeGreaterThan(initialReads);
});

test("contributors edit their assigned corrective actions without requesting program-management endpoints", async ({ page }) => {
  const contributor: WorkspaceAccess = {
    workspaceId: "northwind",
    memberId: "elena-vargas",
    role: "operator",
    presets: ["contributor"],
    capabilities: [{ capability: "contribution", reach: "assigned_work" }],
  };
  const elena = { id: "elena-vargas", displayName: "Elena Vargas", active: true };
  await mockBaseWorkspace(page, contributor);

  const forbiddenHits: string[] = [];
  for (const pattern of [
    /\/api\/internal-audits(?:\?|$|\/)/,
    /\/api\/management-reviews(?:\?|$|\/)/,
    /\/api\/governance\/cadence(?:\?|$)/,
    /\/api\/controls(?:\?|$|\/)/,
    /\/api\/workspace\/members(?:\?|$)/,
  ]) {
    await page.unroute(pattern);
    await page.route(pattern, (route) => {
      forbiddenHits.push(new URL(route.request().url()).pathname);
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });
  }

  let assignedNc = sampleNonconformityDetail({
    id: "31",
    ownerMemberId: elena.id,
    owner: elena,
    status: "open",
  });
  const revisionBodies: Record<string, unknown>[] = [];

  await page.route("**/api/nonconformities/31", (route) =>
    route.fulfill({ json: { access: contributor, nonconformity: assignedNc } }));
  await page.route("**/api/nonconformities/31/revisions", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    revisionBodies.push(body);
    assignedNc = {
      ...assignedNc,
      revision: assignedNc.revision + 1,
      revisionCount: assignedNc.revisionCount + 1,
      correctiveAction: typeof body.correctiveAction === "string" ? body.correctiveAction : assignedNc.correctiveAction,
    };
    return route.fulfill({ status: 201, json: { access: contributor, nonconformity: assignedNc } });
  });

  await page.goto("/internal-audits?nonconformity=31");
  await expect(page.getByRole("heading", { level: 1, name: assignedNc.title })).toBeVisible();
  await expect(page.getByRole("button", { name: "Record effectiveness review" })).toHaveCount(0);

  await page.getByRole("button", { name: "Edit details" }).click();
  const editDrawer = page.getByRole("dialog", { name: "Edit corrective action" });
  await editDrawer.getByLabel("Corrective action plan").fill("Automated contractor revocation deployed and verified in staging.");
  await editDrawer.getByRole("button", { name: "Save revision", exact: true }).click();

  await expect(editDrawer).toHaveCount(0);
  expect(revisionBodies).toEqual([expect.objectContaining({
    ownerMemberId: elena.id,
    dueOn: assignedNc.dueOn,
    correctiveAction: "Automated contractor revocation deployed and verified in staging.",
  })]);
  expect(forbiddenHits).toEqual([]);
});

test("pages through revision history past thirty revisions using numbered pagination", async ({ page }) => {
  await mockBaseWorkspace(page, operator);

  const allRevisions: MockAuditSummary[] = Array.from({ length: 65 }, (_, index) => {
    const rev = 65 - index;
    return sampleAuditSummary({
      id: "11",
      revision: rev,
      summary: `Audit revision summary ${rev}`,
    });
  });
  const detail = sampleAuditDetail({
    id: "11",
    revision: 65,
    revisionCount: 65,
    summary: "Audit revision summary 65",
  });
  const revisionCursors: Array<string | null> = [];

  await page.route(/\/api\/internal-audits\/11(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, audit: detail } }));
  await page.route(/\/api\/internal-audits\/11\/revisions(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    revisionCursors.push(before);
    const remaining = before
      ? allRevisions.filter((item) => item.revision < Number(before))
      : allRevisions;
    const slice = remaining.slice(0, 30);
    const last = slice.at(-1);
    const nextBefore = remaining.length > 30 && last ? String(last.revision) : null;
    return route.fulfill({ json: { access: operator, revisions: slice, nextBefore } });
  });

  await page.goto("/internal-audits?audit=11&tab=history");
  const revisionList = page.getByRole("list", { name: "Internal audit revisions" });
  await expect(revisionList.getByText("Revision 65", { exact: true })).toBeVisible();
  await expect(revisionList.getByText("Revision 36", { exact: true })).toBeVisible();
  await expect(revisionList.getByText("Revision 35", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /load more/i })).toHaveCount(0);

  const pager = page.getByRole("navigation", { name: "Internal audit revision pages" });
  const nextPage = pager.getByRole("button", { name: /next/i }).or(pager.getByRole("link", { name: /next/i }));
  const previousPage = pager.getByRole("button", { name: /previous/i }).or(pager.getByRole("link", { name: /previous/i }));
  const currentRows = pager.locator("xpath=..").getByRole("status").filter({ hasText: /\d/ });
  await expect(currentRows).toHaveText(/^1-30\b/);

  await nextPage.click();
  await expect(revisionList.getByText("Revision 35", { exact: true })).toBeVisible();
  await expect(revisionList.getByText("Revision 6", { exact: true })).toBeVisible();
  await expect(revisionList.getByText("Revision 65", { exact: true })).toHaveCount(0);
  await expect(currentRows).toHaveText(/^31-60\b/);

  await nextPage.click();
  await expect(revisionList.getByText("Revision 5", { exact: true })).toBeVisible();
  await expect(revisionList.getByText("Revision 1", { exact: true })).toBeVisible();
  await expect(revisionList.getByText("Revision 35", { exact: true })).toHaveCount(0);
  await expect(currentRows).toHaveText(/^61-65\b/);

  await previousPage.click();
  await expect(revisionList.getByText("Revision 35", { exact: true })).toBeVisible();
  await expect(currentRows).toHaveText(/^31-60\b/);
  expect(revisionCursors).toEqual([null, "36", "6"]);
});

test(
  "a management review action row keeps its owner and due date on one meta line, in order",
  { tag: ["@narrow", "@tablet"] },
  async ({ page }) => {
    await mockBaseWorkspace(page, operator);
    const review = sampleReviewDetail([], {
      id: "2",
      title: "Q2 ISMS management review",
      status: "draft",
      actions: [{
        id: "901",
        reviewId: "2",
        title: "Refresh the supplier risk assessment",
        description: "Reassess tier-1 suppliers before the next review.",
        ownerMemberId: priya.id,
        owner: priya,
        dueOn: "2027-01-31",
        overdue: false,
        status: "open",
        completedBy: null,
        completedAt: null,
        createdByMemberId: priya.id,
        createdBy: priya,
        createdAt: "2026-12-05T14:00:00Z",
      }],
    });
    await page.route("**/api/management-reviews/2", (route) =>
      route.fulfill({ json: { access: operator, review } }));

    await page.goto("/internal-audits?review=2&tab=decisions");
    const row = page.getByRole("list", { name: "Management review actions" }).getByRole("listitem");
    const owner = row.locator(".oc-list-row-meta .oc-fact").filter({ hasText: "Priya Shah (owner)" });
    const due = row.locator(".oc-list-row-meta .oc-fact").filter({ hasText: "Due" });
    await expect(owner).toHaveCount(1);
    await expect(due).toHaveCount(1);
    await expect(due).toContainText("31 Jan 2027");

    const ownerBox = (await owner.boundingBox())!;
    const dueBox = (await due.boundingBox())!;
    expect(Math.abs(dueBox.y - ownerBox.y), "owner and due date share one line").toBeLessThanOrEqual(4);
    expect(dueBox.x, "the due date follows the owner").toBeGreaterThan(ownerBox.x + ownerBox.width - 1);
  },
);

test(
  "a list row shows a long title in full at every width instead of cutting it off",
  { tag: ["@narrow", "@tablet"] },
  async ({ page }) => {
    await mockBaseWorkspace(page, operator);
    const ending = "before the next surveillance audit starts on the first working day of the new year";
    const review = sampleReviewDetail([], {
      id: "2",
      title: "Q2 ISMS management review",
      status: "draft",
      actions: [{
        id: "901",
        reviewId: "2",
        title: `Refresh the supplier risk assessment, collect the signed security questionnaire from every vendor with access to production data, record the reviewer's sign-off for each one and file the evidence ${ending}`,
        description: "",
        ownerMemberId: priya.id,
        owner: priya,
        dueOn: "2026-11-30",
        overdue: true,
        status: "open",
        completedBy: null,
        completedAt: null,
        createdByMemberId: priya.id,
        createdBy: priya,
        createdAt: "2026-11-05T14:00:00Z",
      }],
    });
    await page.route("**/api/management-reviews/2", (route) =>
      route.fulfill({ json: { access: operator, review } }));

    await page.goto("/internal-audits?review=2&tab=decisions");
    const row = page.getByRole("list", { name: "Management review actions" }).getByRole("listitem");
    const title = row.locator(".oc-list-row-title");
    await expect(title).toContainText(ending);

    // The whole title is on screen: nothing is clipped by its box and nothing sticks out of the row.
    const cut = await title.evaluate((element) => {
      const rowBox = element.closest("li")?.getBoundingClientRect();
      const walker = document.createTreeWalker(element, NodeFilter.SHOW_TEXT);
      let outside = false;
      for (let node = walker.nextNode(); node; node = walker.nextNode()) {
        const range = document.createRange();
        range.selectNodeContents(node);
        outside ||= Array.from(range.getClientRects()).some((rect) => !rowBox || rect.right > rowBox.right + 1 || rect.left < rowBox.left - 1);
      }
      return outside || element.scrollWidth > element.clientWidth + 1 || element.scrollHeight > element.clientHeight + 1;
    });
    expect(cut, "the row title is shown in full").toBe(false);
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow).toBeLessThanOrEqual(0);
  },
);

test(
  "an audit finding row keeps its meta on one line and its clause reference readable in the body on a narrow screen",
  { tag: ["@narrow", "@tablet"] },
  async ({ page }) => {
    await mockBaseWorkspace(page, operator);
    await page.route(/\/api\/controls(?:\?|$)/, (route) =>
      route.fulfill({ json: { access: operator, controls: [], nextBefore: null } }));

    const finding: MockAuditFinding = {
      id: "71",
      auditId: "11",
      auditRevision: 2,
      grade: "major_nonconformity",
      title: "Unreviewed break-glass key",
      description: "Break-glass key lacked quarterly sign-off.",
      controlId: "12",
      controlTitle: "Quarterly access review",
      clauseRef: "A.5.18",
      recordedByMemberId: priya.id,
      recordedBy: priya,
      recordedAt: "2026-12-12T18:05:00Z",
      nonconformityIds: [],
    };
    const audit = sampleAuditDetail({ id: "11", title: "Q4 access control internal audit", findings: [finding] });
    await page.route(/\/api\/internal-audits\/11(?:\?|$)/, (route) =>
      route.fulfill({ json: { access: operator, audit } }));

    await page.goto("/internal-audits?audit=11&tab=findings");
    const row = page.getByRole("list", { name: "Audit findings" }).getByRole("listitem");
    await expect(row).toHaveCount(1);
    const meta = row.locator(".oc-list-row-meta");
    const facts = row.locator(".oc-list-row-body .oc-facts-line");
    await expect(meta).not.toContainText("Clause");
    await expect(meta).not.toContainText("Revision");
    await expect(facts).toContainText("Revision 2");
    await expect(facts).toContainText("Clause A.5.18");

    const lines = (element: Element) => {
      const tops = new Set<number>();
      const walker = document.createTreeWalker(element, NodeFilter.SHOW_TEXT);
      for (let node = walker.nextNode(); node; node = walker.nextNode()) {
        if (!(node.nodeValue ?? "").trim()) continue;
        const range = document.createRange();
        range.selectNodeContents(node);
        for (const rect of Array.from(range.getClientRects())) tops.add(Math.round(rect.top));
      }
      return tops.size;
    };
    expect(await meta.evaluate(lines), "the meta line stays one line").toBe(1);

    // Every piece of the facts line sits inside the row: the clause is never cut off at the end of a line.
    const rowBox = (await row.boundingBox())!;
    const cutOff = await facts.evaluate((element, limit) => {
      const walker = document.createTreeWalker(element, NodeFilter.SHOW_TEXT);
      const outside: string[] = [];
      for (let node = walker.nextNode(); node; node = walker.nextNode()) {
        if (!(node.nodeValue ?? "").trim()) continue;
        const range = document.createRange();
        range.selectNodeContents(node);
        if (Array.from(range.getClientRects()).some((rect) => rect.right > limit + 1)) outside.push(node.nodeValue ?? "");
      }
      return outside;
    }, rowBox.x + rowBox.width);
    expect(cutOff, "the clause and every other fact stay inside the row").toEqual([]);
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow).toBeLessThanOrEqual(0);
  },
);

test("raising and updating a nonconformity linked to an internal audit invalidates cached audit detail", async ({ page }) => {
  await mockBaseWorkspace(page, operator);
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, controls: [], nextBefore: null } }));

  const finding: MockAuditFinding = {
    id: "70",
    auditId: "11",
    auditRevision: 1,
    grade: "major_nonconformity",
    title: "Unreviewed break-glass key",
    description: "Break-glass key lacked quarterly sign-off.",
    controlId: "12",
    controlTitle: "Quarterly access review",
    clauseRef: "A.5.18",
    recordedByMemberId: priya.id,
    recordedBy: priya,
    recordedAt: "2026-12-02T09:00:00Z",
    nonconformityIds: [],
  };
  let currentAudit = sampleAuditDetail({
    id: "11",
    title: "Q4 access control internal audit",
    findings: [finding],
  });
  let currentNc: MockNonconformityDetail | null = null;
  let auditDetailReads = 0;

  await page.route(/\/api\/internal-audits\/11(?:\?|$)/, (route) => {
    auditDetailReads += 1;
    return route.fulfill({ json: { access: operator, audit: currentAudit } });
  });
  await page.route(/\/api\/nonconformities(?:\?|$)/, (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      currentNc = sampleNonconformityDetail({
        id: "45",
        sourceKind: "internal_audit",
        title: String(body.title),
        description: String(body.description),
        ownerMemberId: lena.id,
        owner: lena,
        status: "open",
        internalAuditSource: {
          auditId: currentAudit.id,
          auditTitle: currentAudit.title,
          findingId: finding.id,
          findingTitle: finding.title,
        },
      });
      currentAudit = {
        ...currentAudit,
        findings: [{ ...finding, nonconformityIds: [currentNc.id] }],
      };
      return route.fulfill({ status: 201, json: { access: operator, nonconformity: currentNc } });
    }
    return route.fulfill({
      json: {
        access: operator,
        nonconformities: currentNc ? [toNonconformitySummary(currentNc)] : [],
        total: currentNc ? 1 : 0,
        nextBefore: null,
      },
    });
  });
  await page.route("**/api/nonconformities/45", (route) =>
    route.fulfill({ json: { access: operator, nonconformity: currentNc } }));
  await page.route("**/api/nonconformities/45/revisions", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    currentNc = {
      ...currentNc!,
      revision: currentNc!.revision + 1,
      revisionCount: currentNc!.revisionCount + 1,
      correctiveAction: typeof body.correctiveAction === "string" ? body.correctiveAction : currentNc!.correctiveAction,
    };
    currentAudit = {
      ...currentAudit,
      title: "Q4 access control internal audit — refreshed",
    };
    return route.fulfill({ status: 201, json: { access: operator, nonconformity: currentNc } });
  });

  // Raise a linked nonconformity directly from the mounted audit record; detail payload has NO flat internalAuditId.
  await page.goto("/internal-audits?audit=11&tab=findings");
  await expect(page.getByRole("button", { name: "Raise corrective action" })).toBeVisible();
  expect(auditDetailReads).toBe(1);

  await page.getByRole("button", { name: "Raise corrective action" }).click();
  const createDrawer = page.getByRole("dialog", { name: "New corrective action" });
  await createDrawer.getByRole("combobox", { name: /^Owner/ }).click();
  await page.getByRole("option", { name: /^Lena Fischer/ }).click();
  await createDrawer.getByRole("button", { name: "Create corrective action", exact: true }).click();

  await expect(createDrawer).toHaveCount(0);
  expect(currentNc).not.toBeNull();
  expect("internalAuditId" in currentNc!).toBe(false);
  const viewActionLink = page.getByRole("link", { name: "Corrective action NC-45" });
  await expect(viewActionLink).toHaveAttribute("href", "/corrective-actions?nonconformity=45");
  expect(auditDetailReads).toBe(2);

  // Navigate to the linked nonconformity, update it, and return to verify audit detail refreshes again.
  await viewActionLink.click();
  await expect(page.getByRole("heading", { level: 1, name: finding.title })).toBeVisible();
  await page.getByRole("button", { name: "Edit details" }).click();
  const editDrawer = page.getByRole("dialog", { name: "Edit corrective action" });
  await editDrawer.getByLabel("Corrective action plan").fill("Enforced automated quarterly break-glass key attestation.");
  await editDrawer.getByRole("button", { name: "Save revision", exact: true }).click();
  await expect(editDrawer).toHaveCount(0);

  await page.getByRole("link", { name: /IA-11/ }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Q4 access control internal audit — refreshed" })).toBeVisible();
  expect(auditDetailReads).toBeGreaterThanOrEqual(3);
});

test("pinned record History tabs request and display only revisions up to the pin without cache bleed", async ({ page }) => {
  await mockBaseWorkspace(page, operator);

  const iaRev1 = sampleAuditSummary({ id: "11", revision: 1, title: "IA Rev 1", summary: "Pinned IA rev 1" });
  const iaRev2 = sampleAuditSummary({ id: "11", revision: 2, title: "IA Rev 2", summary: "Post-pin IA rev 2" });
  const iaRev3 = sampleAuditSummary({ id: "11", revision: 3, title: "IA Rev 3", summary: "Post-pin IA rev 3" });
  const iaDetailPinned = sampleAuditDetail({ id: "11", revision: 1, revisionCount: 1, title: "IA Rev 1", summary: "Pinned IA rev 1" });
  const iaDetailLatest = sampleAuditDetail({ id: "11", revision: 3, revisionCount: 3, title: "IA Rev 3", summary: "Post-pin IA rev 3" });

  const mrRev1 = sampleReviewSummary([], { id: "21", revision: 1, title: "MR Rev 1" });
  const mrRev2 = sampleReviewSummary([], { id: "21", revision: 2, title: "MR Rev 2" });
  const mrRev3 = sampleReviewSummary([], { id: "21", revision: 3, title: "MR Rev 3" });
  const mrDetailPinned = sampleReviewDetail([], { id: "21", revision: 1, revisionCount: 1, title: "MR Rev 1" });
  const mrDetailLatest = sampleReviewDetail([], { id: "21", revision: 3, revisionCount: 3, title: "MR Rev 3" });

  const ncRev1 = sampleNonconformitySummary({ id: "31", revision: 1, title: "NC Rev 1" });
  const ncRev2 = sampleNonconformitySummary({ id: "31", revision: 2, title: "NC Rev 2" });
  const ncRev3 = sampleNonconformitySummary({ id: "31", revision: 3, title: "NC Rev 3" });
  const ncDetailPinned = sampleNonconformityDetail({ id: "31", revision: 1, revisionCount: 1, title: "NC Rev 1" });
  const ncDetailLatest = sampleNonconformityDetail({ id: "31", revision: 3, revisionCount: 3, title: "NC Rev 3" });

  const iaRevisionQueries: string[] = [];
  const mrRevisionQueries: string[] = [];
  const ncRevisionQueries: string[] = [];

  await page.route(/\/api\/internal-audits\/11\/revisions(?:\?|$)/, (route) => {
    const url = new URL(route.request().url());
    iaRevisionQueries.push(url.search);
    const pinned = url.searchParams.get("revision") === "1" && url.searchParams.get("engagementId") === "eng-a";
    return route.fulfill({ json: { access: operator, revisions: pinned ? [iaRev1] : [iaRev3, iaRev2, iaRev1], nextBefore: null } });
  });
  await page.route(/\/api\/internal-audits\/11(?:\?|$)/, (route) => {
    const url = new URL(route.request().url());
    const pinned = url.searchParams.get("revision") === "1" && url.searchParams.get("engagementId") === "eng-a";
    return route.fulfill({ json: { access: operator, audit: pinned ? iaDetailPinned : iaDetailLatest } });
  });

  await page.route(/\/api\/management-reviews\/21\/revisions(?:\?|$)/, (route) => {
    const url = new URL(route.request().url());
    mrRevisionQueries.push(url.search);
    const pinned = url.searchParams.get("revision") === "1" && url.searchParams.get("engagementId") === "eng-a";
    return route.fulfill({ json: { access: operator, revisions: pinned ? [mrRev1] : [mrRev3, mrRev2, mrRev1], nextBefore: null } });
  });
  await page.route(/\/api\/management-reviews\/21(?:\?|$)/, (route) => {
    const url = new URL(route.request().url());
    const pinned = url.searchParams.get("revision") === "1" && url.searchParams.get("engagementId") === "eng-a";
    return route.fulfill({ json: { access: operator, review: pinned ? mrDetailPinned : mrDetailLatest } });
  });

  await page.route(/\/api\/nonconformities\/31\/revisions(?:\?|$)/, (route) => {
    const url = new URL(route.request().url());
    ncRevisionQueries.push(url.search);
    const pinned = url.searchParams.get("revision") === "1" && url.searchParams.get("engagementId") === "eng-a";
    return route.fulfill({ json: { access: operator, revisions: pinned ? [ncRev1] : [ncRev3, ncRev2, ncRev1], nextBefore: null } });
  });
  await page.route(/\/api\/nonconformities\/31(?:\?|$)/, (route) => {
    const url = new URL(route.request().url());
    const pinned = url.searchParams.get("revision") === "1" && url.searchParams.get("engagementId") === "eng-a";
    return route.fulfill({ json: { access: operator, nonconformity: pinned ? ncDetailPinned : ncDetailLatest } });
  });

  // 1. Pinned internal audit History shows only revision 1; switching to latest shows revisions 3, 2, 1.
  await page.goto("/internal-audits?audit=11&revision=1&engagementId=eng-a&tab=history");
  const iaList = page.getByRole("list", { name: "Internal audit revisions" });
  await expect(iaList.getByText("Revision 1", { exact: true })).toBeVisible();
  await expect(iaList.getByText("Revision 2", { exact: true })).toHaveCount(0);
  await expect(iaList.getByText("Revision 3", { exact: true })).toHaveCount(0);
  expect(iaRevisionQueries).toContain("?revision=1&engagementId=eng-a");

  await page.getByRole("link", { name: "View latest revision" }).click();
  await page.getByRole("tab", { name: /^History/ }).click();
  await expect(iaList.getByText("Revision 3", { exact: true })).toBeVisible();
  await expect(iaList.getByText("Revision 2", { exact: true })).toBeVisible();
  await expect(iaList.getByText("Revision 1", { exact: true })).toBeVisible();

  // Returning to pinned view must still show only revision 1 (separate query key, no stale latest cache).
  await page.goto("/internal-audits?audit=11&revision=1&engagementId=eng-a&tab=history");
  await expect(iaList.getByText("Revision 1", { exact: true })).toBeVisible();
  await expect(iaList.getByText("Revision 3", { exact: true })).toHaveCount(0);

  // 2. Pinned management review History shows only revision 1.
  await page.goto("/internal-audits?review=21&revision=1&engagementId=eng-a&tab=history");
  const mrList = page.getByRole("list", { name: "Management review revisions" });
  await expect(mrList.getByText("Revision 1", { exact: true })).toBeVisible();
  await expect(mrList.getByText("Revision 2", { exact: true })).toHaveCount(0);
  await expect(mrList.getByText("Revision 3", { exact: true })).toHaveCount(0);
  expect(mrRevisionQueries).toContain("?revision=1&engagementId=eng-a");

  // 3. Pinned corrective action History shows only revision 1.
  await page.goto("/internal-audits?nonconformity=31&revision=1&engagementId=eng-a&tab=history");
  const ncList = page.getByRole("list", { name: "Corrective action revisions" });
  await expect(ncList.getByText("Revision 1", { exact: true })).toBeVisible();
  await expect(ncList.getByText("Revision 2", { exact: true })).toHaveCount(0);
  await expect(ncList.getByText("Revision 3", { exact: true })).toHaveCount(0);
  expect(ncRevisionQueries).toContain("?revision=1&engagementId=eng-a");
});

test("record pages render each action button only once when empty or populated", async ({ page }) => {
  await mockBaseWorkspace(page, operator);

  const emptyNc = sampleNonconformityDetail({ id: "31", status: "open", effectivenessReviews: [] });
  const populatedNc = sampleNonconformityDetail({
    id: "32",
    status: "open",
    effectivenessReviews: [{
      id: "81",
      nonconformityId: "32",
      nonconformityRevision: 2,
      reviewedOwnerMemberId: priya.id,
      reviewedOwner: priya,
      reviewerMemberId: lena.id,
      reviewer: lena,
      reviewedOn: "2026-12-06",
      outcome: "not_effective",
      notes: "Retry needed after staging verification.",
      evidenceDocument: null,
      recordedAt: "2026-12-06T12:00:00Z",
    }],
  });
  const emptyAudit = sampleAuditDetail({ id: "11", status: "in_progress", findings: [] });
  const emptyReview = sampleReviewDetail([], { id: "21", status: "draft", actions: [] });

  await page.route("**/api/nonconformities/31", (route) =>
    route.fulfill({ json: { access: operator, nonconformity: emptyNc } }));
  await page.route("**/api/nonconformities/32", (route) =>
    route.fulfill({ json: { access: operator, nonconformity: populatedNc } }));
  await page.route("**/api/internal-audits/11", (route) =>
    route.fulfill({ json: { access: operator, audit: emptyAudit } }));
  await page.route("**/api/management-reviews/21", (route) =>
    route.fulfill({ json: { access: operator, review: emptyReview } }));

  // Corrective action with 0 effectiveness reviews: "Record effectiveness review" stays once (in PageHeader).
  await page.goto("/internal-audits?nonconformity=31&tab=effectiveness");
  await expect(page.getByRole("heading", { level: 1, name: emptyNc.title })).toBeVisible();
  await expect(page.getByRole("button", { name: "Record effectiveness review" })).toHaveCount(1);

  // Corrective action with an existing review (still open): still only once.
  await page.goto("/internal-audits?nonconformity=32&tab=effectiveness");
  await expect(page.getByRole("heading", { level: 1, name: populatedNc.title })).toBeVisible();
  await expect(page.getByRole("button", { name: "Record effectiveness review" })).toHaveCount(1);

  // Internal audit with 0 findings: "Record finding" appears once.
  await page.goto("/internal-audits?audit=11&tab=findings");
  await expect(page.getByRole("heading", { level: 1, name: emptyAudit.title })).toBeVisible();
  await expect(page.getByRole("button", { name: "Record finding" })).toHaveCount(1);

  // Management review with 0 actions: "Add action" appears once.
  await page.goto("/internal-audits?review=21&tab=decisions");
  await expect(page.getByRole("heading", { level: 1, name: emptyReview.title })).toBeVisible();
  await expect(page.getByRole("button", { name: "Add action" })).toHaveCount(1);
});

test("assigned owner saves edits to a corrective action that already has a due reason on the default due date", async ({ page }) => {
  const contributor: WorkspaceAccess = {
    workspaceId: "northwind",
    memberId: "elena-vargas",
    role: "operator",
    presets: ["contributor"],
    capabilities: [{ capability: "contribution", reach: "assigned_work" }],
  };
  const elena = { id: "elena-vargas", displayName: "Elena Vargas", active: true };
  await mockBaseWorkspace(page, contributor);

  let assignedNc = sampleNonconformityDetail({
    id: "31",
    ownerMemberId: elena.id,
    owner: elena,
    status: "open",
    dueOn: "2026-12-31",
    defaultDueOn: "2026-12-31",
    dueReason: "Approved window aligned with quarterly access review.",
    controlId: "12",
    controlTitle: "Quarterly access review",
  });
  const submittedBodies: Record<string, unknown>[] = [];

  await page.route("**/api/nonconformities/31", (route) =>
    route.fulfill({ json: { access: contributor, nonconformity: assignedNc } }));
  await page.route("**/api/nonconformities/31/revisions", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    submittedBodies.push(body);
    if (
      body.ownerMemberId !== assignedNc.ownerMemberId
      || body.dueOn !== assignedNc.dueOn
      || body.dueReason !== assignedNc.dueReason
      || body.controlId !== assignedNc.controlId
    ) {
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    }
    assignedNc = {
      ...assignedNc,
      revision: assignedNc.revision + 1,
      revisionCount: assignedNc.revisionCount + 1,
      rootCause: typeof body.rootCause === "string" ? body.rootCause : assignedNc.rootCause,
    };
    return route.fulfill({ status: 201, json: { access: contributor, nonconformity: assignedNc } });
  });

  await page.goto("/internal-audits?nonconformity=31");
  await expect(page.getByRole("heading", { level: 1, name: assignedNc.title })).toBeVisible();

  await page.getByRole("button", { name: "Edit details" }).click();
  const editDrawer = page.getByRole("dialog", { name: "Edit corrective action" });
  await editDrawer.getByLabel("Root cause").fill("Offboarding webhook skipped contractor accounts without employee IDs.");
  await editDrawer.getByRole("button", { name: "Save revision", exact: true }).click();

  await expect(editDrawer).toHaveCount(0);
  await expect(page.getByText("Offboarding webhook skipped contractor accounts without employee IDs.")).toBeVisible();
  expect(submittedBodies).toEqual([expect.objectContaining({
    ownerMemberId: elena.id,
    dueOn: "2026-12-31",
    dueReason: "Approved window aligned with quarterly access review.",
    controlId: "12",
    rootCause: "Offboarding webhook skipped contractor accounts without employee IDs.",
  })]);
});

test("Audits keeps five sections and Program links to both moved registers", async ({ page }) => {
  await mockBaseWorkspace(page, operator);
  await page.route(/\/api\/internal-audits(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, audits: [], total: 0, nextBefore: null } }));
  await page.route(/\/api\/management-reviews(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, reviews: [], total: 0, nextBefore: null } }));
  await page.route(/\/api\/nonconformities(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, nonconformities: [], total: 0, nextBefore: null } }));

  await page.goto("/audits/internal");
  await expect(page.getByRole("heading", { level: 1, name: "Audits", exact: true })).toBeVisible();

  const auditsNav = page.getByRole("navigation", { name: "Audits sections", exact: true });
  await expect(auditsNav).toBeVisible();
  await expect(page.getByRole("tablist")).toHaveCount(0);
  await expect(page.getByRole("radiogroup", { name: "Internal audit sections" })).toHaveCount(0);
  await expect(auditsNav.getByRole("link")).toHaveCount(5);
  await expect(auditsNav.getByRole("link", { name: "Audit engagements", exact: true })).toHaveAttribute(
    "href",
    "/audits/engagements",
  );
  await expect(auditsNav.getByRole("link", { name: "Internal audits", exact: true })).toHaveAttribute(
    "href",
    "/audits/internal",
  );
  await expect(auditsNav.getByRole("link", { name: "Internal audits", exact: true })).toHaveAttribute(
    "aria-current",
    "page",
  );
  await expect(auditsNav.getByRole("link", { name: "Management reviews", exact: true })).toHaveAttribute(
    "href",
    "/audits/internal?section=reviews",
  );
  const workspaceNav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  await showSection(workspaceNav, "Program");
  const actions = workspaceNav.getByRole("link", { name: "Corrective actions", exact: true });
  await expect(actions).toHaveAttribute("href", "/corrective-actions");
  await expect(workspaceNav.getByRole("link", { name: "Access reviews", exact: true })).toHaveAttribute("href", "/access-reviews");
  await expect(auditsNav.getByRole("link", { name: "Questionnaires", exact: true })).toHaveAttribute("href", "/audits/questionnaires");
  await expect(auditsNav.getByRole("link", { name: "External findings", exact: true })).toHaveAttribute(
    "href",
    "/audits/findings",
  );

  await auditsNav.getByRole("link", { name: "Management reviews", exact: true }).click();
  await expect.poll(() => new URL(page.url()).searchParams.get("section")).toBe("reviews");
  await expect(page.getByRole("heading", { level: 1, name: "Audits", exact: true })).toBeVisible();
  await expect(auditsNav.getByRole("link", { name: "Management reviews", exact: true })).toHaveAttribute("aria-current", "page");

  await showSection(workspaceNav, "Program");
  await actions.click();
  await expect(page).toHaveURL("/corrective-actions");
  await expect(page.getByRole("heading", { level: 1, name: "Corrective actions", exact: true })).toBeVisible();
  await expect(actions).toHaveAttribute("aria-current", "page");
  await expect(auditsNav).toHaveCount(0);
  await page.goto("/audits/internal?section=corrective-actions&status=open&q=owner");
  await expect(page).toHaveURL("/corrective-actions?status=open&q=owner");
});

test("a governance record opened from an engagement links back to it, and every trail names Internal audits", async ({ page }) => {
  await mockBaseWorkspace(page, operator);
  await routeContinuity(page, operator);
  const engagement = {
    id: "eng-pin",
    workspaceId: operator.workspaceId,
    title: "2026 ISO 27001 certification audit",
    ...releasedTeam,
    createdByMemberId: operator.memberId,
    periodFrom: "2026-07-01",
    periodUntil: "2026-10-01",
    periodState: "ended",
    createdAt: "2026-10-04T12:00:00Z",
    createdBy: priya,
  };
  await page.route("**/api/audit-engagements*", (route) =>
    route.fulfill({ json: { access: operator, engagements: [engagement], nextAfter: null } }));
  await page.route("**/api/audit-engagements/eng-pin", (route) =>
    route.fulfill({
      json: { access: operator, engagement, selections: [], internalAudits: [], managementReviews: [], nonconformities: [] },
    }));
  const audit = sampleAuditDetail({ id: "11", title: "Pinned internal audit" });
  const review = sampleReviewDetail([], { id: "21", title: "Pinned management review" });
  const nonconformity = sampleNonconformityDetail({ id: "31", title: "Pinned corrective action" });
  await page.route(/\/api\/internal-audits\/11(?:\?|$)/, (route) => route.fulfill({ json: { access: operator, audit } }));
  await page.route(/\/api\/management-reviews\/21(?:\?|$)/, (route) => route.fulfill({ json: { access: operator, review } }));
  await page.route(/\/api\/nonconformities\/31(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, nonconformity } }));

  const backLink = page.getByRole("navigation", { name: "Back to previous location" })
    .getByRole("link", { name: "Back to audit engagement" });
  const records = [
    { query: "audit=11", title: audit.title, trail: "Internal audit navigation" },
    { query: "review=21", title: review.title, trail: "Management review navigation" },
    { query: "nonconformity=31", title: nonconformity.title, trail: "Corrective action navigation" },
  ];
  for (const record of records) {
    await page.goto(`/audits/internal?${record.query}&revision=1&engagementId=eng-pin`);
    await expect(page.getByRole("heading", { level: 1, name: record.title })).toBeVisible();
    await expect(backLink).toHaveAttribute("href", /^\/audits\/engagements\?(?=.*engagement=eng-pin)(?=.*section=records)/);
    await expect(page.getByRole("navigation", { name: record.trail }).getByRole("link", { name: "Internal audits" }))
      .toHaveAttribute("href", "/audits/internal");

    // A record opened on its own has no engagement to go back to.
    await page.goto(`/audits/internal?${record.query}`);
    await expect(page.getByRole("heading", { level: 1, name: record.title })).toBeVisible();
    await expect(backLink).toHaveCount(0);
  }

  await page.goto("/audits/internal?review=21&revision=1&engagementId=eng-pin");
  await expect(page.getByRole("heading", { level: 1, name: review.title })).toBeVisible();
  await backLink.click();
  await expect(page).toHaveURL(/\/audits\/engagements\?(?=.*engagement=eng-pin)(?=.*section=records)/);
  await expect(page.getByRole("heading", { level: 1, name: engagement.title })).toBeVisible();
});

test("Add review action and Set review cadences open without a complaint and say what is wrong once the person acts", async ({ page }) => {
  await mockBaseWorkspace(page, operator);
  const review = sampleReviewDetail([], { id: "21", status: "draft", actions: [] });
  await page.route("**/api/governance/cadence", (route) => route.fulfill({ json: unsetCadence(operator) }));
  await page.route(/\/api\/internal-audits(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, audits: [], total: 0, nextBefore: null } }));
  await page.route(/\/api\/management-reviews(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, reviews: [toReviewSummary(review)], total: 1, nextBefore: null } }));
  const actionPosts: unknown[] = [];
  const cadencePuts: unknown[] = [];
  await page.route(/\/api\/management-reviews\/21(?:\?|$)/, (route) => route.fulfill({ json: { access: operator, review } }));
  await page.route(/\/api\/management-reviews\/21\/actions/, (route) => {
    actionPosts.push(route.request().postDataJSON());
    return route.fulfill({ status: 500, json: { error: "unavailable" } });
  });
  await page.route("**/api/governance/cadence", (route) => {
    if (route.request().method() === "PUT") cadencePuts.push(route.request().postDataJSON());
    return route.fulfill({ json: unsetCadence(operator) });
  });
  const reasons = (drawer: ReturnType<Page["getByRole"]>) => drawer.getByRole("status").filter({ hasText: /\S/ });

  await page.goto("/internal-audits?review=21&tab=decisions");
  await page.getByRole("button", { name: "Add action", exact: true }).click();
  const actionDrawer = page.getByRole("dialog", { name: "Add review action" });
  const addAction = actionDrawer.getByRole("button", { name: "Add action", exact: true });
  await expect(addAction).toBeEnabled();
  await expect(actionDrawer.locator('[aria-invalid="true"]')).toHaveCount(0);
  await expect(reasons(actionDrawer)).toHaveCount(0);

  // The title is judged when the person leaves it, not while it is typed in.
  const actionTitle = actionDrawer.getByLabel("Action title");
  await actionTitle.fill("x");
  await actionTitle.fill("");
  await expect(actionTitle).not.toHaveAttribute("aria-invalid", "true");
  await actionTitle.press("Tab");
  await expect(actionTitle).toHaveAttribute("aria-invalid", "true");

  await addAction.click();
  await expect(actionDrawer.getByLabel("Action title")).toHaveAttribute("aria-invalid", "true");
  expect(actionPosts).toHaveLength(0);
  await actionDrawer.getByLabel("Action title").fill("Publish the access matrix");
  await expect(actionDrawer.getByLabel("Action title")).not.toHaveAttribute("aria-invalid", "true");
  await actionDrawer.getByRole("button", { name: "Cancel" }).click();
  await page.getByRole("alertdialog", { name: "Discard changes?" }).getByRole("button", { name: "Discard changes" }).click();

  await page.goto("/internal-audits");
  await page.getByRole("button", { name: "More internal audit actions" }).click();
  await page.getByRole("menuitem", { name: "Set review cadences" }).click();
  const cadence = page.getByRole("dialog", { name: "Set review cadences" });
  const months = cadence.getByLabel("Internal audit interval (months)");
  await expect(cadence.getByRole("button", { name: "Save cadences", exact: true })).toBeEnabled();
  await expect(cadence.locator('[aria-invalid="true"]')).toHaveCount(0);

  // A value is judged when the person leaves the field or saves, not while it is being typed.
  await months.fill("0");
  await expect(months).not.toHaveAttribute("aria-invalid", "true");
  await months.press("Tab");
  await expect(months).toHaveAttribute("aria-invalid", "true");
  await months.fill("6");
  await expect(months).not.toHaveAttribute("aria-invalid", "true");
  await cadence.getByLabel("Effectiveness check target (days)").fill("abc");
  await cadence.getByRole("button", { name: "Save cadences", exact: true }).click();
  await expect(cadence.getByLabel("Effectiveness check target (days)")).toBeFocused();
  expect(cadencePuts).toHaveLength(0);
});

test("Set review cadences opens as wide as Plan internal audit", async ({ page }) => {
  await mockBaseWorkspace(page, operator);
  await page.route("**/api/governance/cadence", (route) => route.fulfill({ json: unsetCadence(operator) }));
  await page.route(/\/api\/internal-audits(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, audits: [], total: 0, nextBefore: null } }));
  await page.route(/\/api\/management-reviews(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, reviews: [], total: 0, nextBefore: null } }));
  const width = (dialog: ReturnType<Page["getByRole"]>) => dialog.evaluate((node) => Math.round(node.getBoundingClientRect().width));

  await page.goto("/internal-audits");
  await page.getByRole("button", { name: "Plan internal audit" }).first().click();
  const plan = page.getByRole("dialog", { name: "Plan internal audit" });
  await expect(plan).toBeVisible();
  const siblingWidth = await width(plan);
  await plan.getByRole("button", { name: "Cancel" }).click();
  await expect(plan).toHaveCount(0);

  await page.getByRole("button", { name: "More internal audit actions" }).click();
  await page.getByRole("menuitem", { name: "Set review cadences" }).click();
  const cadence = page.getByRole("dialog", { name: "Set review cadences" });
  await expect(cadence).toBeVisible();
  await expect.poll(() => width(cadence)).toBe(siblingWidth);
});
