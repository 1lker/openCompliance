import { expect, test, type Locator, type Page } from "@playwright/test";
import type { Check, WorkspaceAccess } from "../src/api";
import type { ChangeRecord, ChangeSettings } from "../src/change-records/types";
import type { Control } from "../src/controls/transport";
import type {
  DataSubjectRequestDetail,
  DataSubjectRequestPage,
  DataSubjectRequestSummary,
} from "../src/data-subject-requests/types";
import type { DocumentVersion, EvidenceDocument } from "../src/evidence-documents/transport";
import type { Finding, FindingDetails } from "../src/external-findings/transport";
import type { components } from "../src/generated/schema";
import {
  DEFAULT_ART33_CHECKLIST,
  DEFAULT_ART34_CHECKLIST,
  DEFAULT_SEVERITY_TIERS,
} from "../src/incidents/constants";
import type {
  IncidentDetail,
  IncidentRegisterSummary,
  IncidentSettings,
  IncidentSummary,
} from "../src/incidents/types";
import { MANAGEMENT_REVIEW_INPUTS } from "../src/internal-audits/constants";
import type { ProcessingActivity, ProcessingActivitySummary } from "../src/processing-activities/types";
import type { ScopeRegisterEntry } from "../src/program-scope/transport";
import type {
  FindingVerificationReceipt,
  ProwlerCatalogResponse,
  ProwlerFindingsPage,
  ProwlerFindingView,
  ProwlerScanImportDetailResponse,
  ProwlerScanImportSummary,
  ProwlerScopeAssessmentView,
} from "../src/prowler-scans/prowlerRecordTransport";
import type { Risk as DecodedRisk, RiskException } from "../src/risk-register/transport";
import type { TrustCenterDocument, TrustCenterOverview } from "../src/trust-center/types";
import type { Vulnerability, VulnerabilityDetail, VulnerabilitySummary } from "../src/vulnerabilities/types";
import { releasedTeam } from "./support/auditTeam";
import { routeChecks } from "./support/checkRoutes";
import { mockConnectorCoverage } from "./support/connectorCoverage";
import { routeContinuity } from "./support/engagementAssurance";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";
import { mockTestCatalog } from "./support/testCatalog";

type Risk = Omit<DecodedRisk, "exceptions" | "acceptance" | "ownerAcceptance"> & {
  exceptions?: RiskException[];
  acceptance?: DecodedRisk["acceptance"];
  ownerAcceptance?: DecodedRisk["ownerAcceptance"];
};
type StatementHeader = components["schemas"]["StatementHeader"];
type StatementEntry = components["schemas"]["StatementEntry"];
type Vendor = components["schemas"]["Vendor"];
type VendorDetail = components["schemas"]["VendorDetail"];
type VendorPage = components["schemas"]["VendorPage"];
type Tiering = components["schemas"]["Tiering"];

const operator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
  presets: ["administrator", "compliance_manager"],
  capabilities: [
    { capability: "workspace_administration", reach: "workspace" },
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
    { capability: "test_settings", reach: "workspace" },
    { capability: "privacy", reach: "workspace" },
  ],
};

const priya = person("priya-shah", "Priya Shah");
const omar = person("omar-haddad", "Omar Haddad");
const lena = person("lena-fischer", "Lena Fischer");
const digestA = `sha256:${"a".repeat(64)}`;
const digestB = `sha256:${"b".repeat(64)}`;

async function mockSession(page: Page) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/example/roster", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({
      json: memberPage(operator, [
        [priya.id, priya.displayName],
        [omar.id, omar.displayName],
        [lena.id, lena.displayName],
      ]),
    }));
  await page.route(/\/api\/overview(?:\?|$)/, (route) =>
    route.fulfill({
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
  await page.route("**/api/remediations*", (route) => route.fulfill({ json: { tasks: [] } }));
}

async function markMounted(locator: Locator, token: string) {
  await locator.evaluate((el, value) => {
    (el as HTMLElement & { __ocMountToken?: string }).__ocMountToken = value;
  }, token);
}

function readMountToken(locator: Locator) {
  return locator.evaluate((el) => (el as HTMLElement & { __ocMountToken?: string }).__ocMountToken);
}

// ---------------------------------------------------------------------------
// Register API fixtures (minimal 2-row schema-valid fixtures per register)
// ---------------------------------------------------------------------------

const control1: Control = {
  id: "12",
  title: "Approve production release jobs",
  objective: "Every production release job receives independent peer approval.",
  scope: "Production repositories",
  ownerMemberId: priya.id,
  ownerActive: true,
  owner: priya,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2026-11-20",
  reviewDueOn: "2026-11-20",
  reviewState: "overdue",
  freshness: { state: "current", date: "2026-12-01" },
  evidenceCadence: "continuous_automated",
  createdByMemberId: priya.id,
  createdAt: "2026-06-01T09:00:00Z",
  revision: 2,
  revisedByMemberId: priya.id,
  revisedBy: priya,
  revisedAt: "2026-11-01T09:00:00Z",
};

const control2: Control = {
  ...control1,
  id: "14",
  title: "Quarterly access review jobs",
  objective: "Review privileged workspace membership jobs every quarter.",
  scope: "Production identity providers",
  ownerMemberId: omar.id,
  owner: omar,
  nextReviewOn: "2026-12-12",
  reviewDueOn: "2026-12-12",
  reviewState: "due_soon",
  freshness: { state: "stale", date: "2026-06-30" },
  evidenceCadence: "periodic_manual",
};

async function mockControls(page: Page, controls: Control[] = [control1, control2]) {
  await page.route(/\/api\/controls(?:\?|$)/, (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    const params = new URL(route.request().url()).searchParams;
    const q = params.get("q")?.trim().toLowerCase() ?? "";
    const owner = params.get("owner");
    const filtered = controls.filter((item) =>
      (!q || `${item.title} ${item.objective} ${item.scope}`.toLowerCase().includes(q))
      && (!owner || item.ownerMemberId === owner),
    );
    return route.fulfill({
      json: { access: operator, controls: filtered, nextBefore: null, hasMore: false, owners: [omar, priya] },
    });
  });
  await page.route("**/api/controls/*/revisions*", (route) => {
    const id = /\/api\/controls\/([^/]+)\/revisions/.exec(route.request().url())?.[1];
    const match = controls.find((item) => item.id === id) ?? control1;
    return route.fulfill({ json: { access: operator, revisions: [match], nextBefore: null } });
  });
  await page.route("**/api/controls/*/evidence-items/library-changes*", (route) =>
    route.fulfill({ json: { access: operator, version: 1, changes: [] } }));
  await page.route("**/api/controls/*/evidence-items*", (route) =>
    route.fulfill({ json: { access: operator, items: [], nextAfter: null } }));
  await page.route("**/api/controls/*/evidence-links*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/controls/*/evidence-requests*", (route) =>
    route.fulfill({ json: { access: operator, requests: [], nextBefore: null } }));
  await page.route("**/api/controls/*/manual-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], nextBefore: null } }));
  await page.route("**/api/controls/*/document-pins*", (route) =>
    route.fulfill({ json: { access: operator, pins: [], nextBefore: null } }));
  await page.route("**/api/controls/*/prowler-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], configuredAccountId: null, nextBefore: null } }));
  await page.route("**/api/controls/*/prowler-findings*", (route) => {
    const controlId = /\/api\/controls\/([^/]+)\/prowler-findings/.exec(route.request().url())?.[1] ?? "12";
    return route.fulfill({
      json: {
        access: operator,
        controlId,
        catalogRuleIds: [],
        summary: {
          passingCount: 0,
          failingCount: 0,
          exceptedCount: 0,
          insufficientEvidenceCount: 0,
          notAssessedCount: 0,
          hasPassingEvidence: false,
        },
        scopeAssessments: [],
        findings: [],
        nextAfter: null,
      },
    });
  });
  await page.route("**/api/controls/*/framework-references*", (route) =>
    route.fulfill({ json: { access: operator, references: [], nextBefore: null } }));
  await page.route("**/api/controls/*/policies*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/controls/*/scope-links*", (route) =>
    route.fulfill({ json: { access: operator, assignments: [], nextBefore: null } }));
  await page.route("**/api/controls/*/reviews*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        reviews: [],
        nextBefore: null,
        schedule: { intervalMonths: 12, dueOn: "2027-02-01", state: null, revision: 2, intervalMonthsMax: 95_676 },
      },
    }));
}

// Descending numeric IDs match usePagedRecordsQuery's newest-first BigInt ordering.
const risk1: Risk = {
  id: "30",
  title: "Restore job can miss its window",
  riskStatement: "A stalled job can delay data recovery.",
  ownerMemberId: priya.id,
  ownerActive: true,
  owner: priya,
  scopeEntries: [],
  likelihood: "medium",
  impact: "high",
  treatment: { strategy: "mitigate", rationale: "Automated backup verification alerts on stalled jobs." },
  createdAt: "2026-12-01T10:11:12Z",
  createdByMemberId: priya.id,
  createdBy: priya,
  revision: 1,
  revisedAt: "2026-12-01T10:11:12Z",
  revisedByMemberId: priya.id,
  revisedBy: priya,
};

const risk2: Risk = {
  ...risk1,
  id: "29",
  title: "Single-region failover delay",
  riskStatement: "Regional outage increases recovery time.",
  ownerMemberId: omar.id,
  owner: omar,
};

async function mockRisks(page: Page) {
  const risks = [risk1, risk2];
  await page.route(/\/api\/program\/risks(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, risks, nextBefore: null } }));
  await page.route(/\/api\/program\/risks\/(\d+)(?:\?|$)/, (route) => {
    const id = /\/api\/program\/risks\/(\d+)/.exec(route.request().url())?.[1];
    const match = risks.find((item) => item.id === id);
    if (!match) return route.fulfill({ status: 404, json: { error: "not_found" } });
    return route.fulfill({ json: { access: operator, risk: match } });
  });
  await page.route("**/api/program/risks/*/revisions*", (route) =>
    route.fulfill({ json: { access: operator, revisions: [risk1], nextBefore: null } }));
  await page.route("**/api/program/risks/*/treatment-controls*", (route) =>
    route.fulfill({ json: { access: operator, controls: [], nextBefore: null } }));
}

const engagement1 = {
  id: "eng-1",
  workspaceId: operator.workspaceId,
  title: "FY2026 SOC 2 Type II",
  ...releasedTeam,
  assuranceType: "soc2_type2" as const,
  periodFrom: "2026-01-01",
  periodUntil: "2026-12-31",
  periodState: "in_progress" as const,
  accessStartsOn: "2026-11-01",
  accessEndsOn: "2027-03-31",
  auditorFirm: "Halden & Partners LLP",
  frameworkPack: { origin: "shipped" as const, framework: "aicpa-soc2-security", edition: "2017", name: "SOC 2 Security" },
  createdByMemberId: operator.memberId,
  createdBy: priya,
  createdAt: "2026-11-01T09:00:00Z",
  revokedAt: null,
  revokedByMemberId: null,
  activeReviewers: 2,
  removedReviewers: 0,
  reviewItems: 4,
  itemsToReview: 2,
  invitedByDisplayName: "Priya Shah",
};

const engagement2 = {
  ...engagement1,
  id: "eng-2",
  title: "ISO 27001 surveillance audit",
  itemsToReview: 1,
  reviewItems: 3,
};

async function mockEngagements(page: Page) {
  await routeContinuity(page, operator);
  const engagements = [engagement1, engagement2];
  await page.route(/\/api\/audit-engagements(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, engagements, nextAfter: null } }));
  await page.route(/\/api\/audit-engagements\/(eng-\d+)(?:\?|$)/, (route) => {
    const id = /\/api\/audit-engagements\/(eng-\d+)/.exec(route.request().url())?.[1];
    const match = engagements.find((item) => item.id === id);
    if (!match) return route.fulfill({ status: 404, json: { error: "not_found" } });
    return route.fulfill({
      json: {
        access: operator,
        engagement: match,
        reviewers: [],
        selections: [],
        reviewSummary: { accepted: 0, waitingForReview: 0, flagged: 0 },
      },
    });
  });
}

const statement1: StatementHeader = {
  id: "48",
  title: "SOC 2 applicability statement",
  entryCount: 1,
  createdAt: "2026-12-03T11:12:13Z",
  createdByMemberId: operator.memberId,
  createdBy: priya,
};

const statement2: StatementHeader = {
  ...statement1,
  id: "47",
  title: "ISO 27001 applicability statement",
  entryCount: 1,
};

const statementEntry: StatementEntry = {
  controlId: "12",
  controlRevision: 2,
  controlTitle: "Approve production release jobs",
  controlScope: "Production repositories",
  applicability: "applicable",
  controlApplicabilityRationale: null,
  rationale: "Every production deployment requires peer review.",
  implementationStatus: "implemented",
};

async function mockStatements(page: Page) {
  const statements = [statement1, statement2];
  await page.route(/\/api\/program\/applicability-statements(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, statements, nextBefore: null } }));
  await page.route(/\/api\/program\/applicability-statements\/(\d+)(?:\?|$)/, (route) => {
    const id = /\/api\/program\/applicability-statements\/(\d+)/.exec(route.request().url())?.[1];
    const match = statements.find((item) => item.id === id);
    if (!match) return route.fulfill({ status: 404, json: { error: "not_found" } });
    return route.fulfill({ json: { access: operator, statement: match, entries: [statementEntry], nextBefore: null } });
  });
}

const docLimits = {
  maxBytes: 8 * 1024 * 1024,
  contentTypes: ["application/pdf", "image/png", "image/jpeg", "text/plain", "text/csv"],
};

const docVersion1: DocumentVersion = {
  version: 2,
  digest: digestA,
  sizeBytes: 2048,
  contentType: "application/pdf",
  fileName: "access-review-v2.pdf",
  uploadedByMemberId: priya.id,
  uploadedBy: priya,
  uploadedAt: "2026-12-03T09:00:00Z",
};

const docVersion2: DocumentVersion = {
  version: 1,
  digest: digestB,
  sizeBytes: 1024,
  contentType: "application/pdf",
  fileName: "backup-procedure.pdf",
  uploadedByMemberId: omar.id,
  uploadedBy: omar,
  uploadedAt: "2026-12-02T09:00:00Z",
};

const document1: EvidenceDocument = {
  id: "1",
  title: "Access review",
  classification: "confidential",
  ownerMemberId: priya.id,
  owner: priya,
  createdByMemberId: priya.id,
  createdBy: priya,
  createdAt: "2026-12-01T09:00:00Z",
  versionCount: 2,
  currentVersion: docVersion1,
};

const document2: EvidenceDocument = {
  id: "2",
  title: "Backup procedure",
  classification: "internal",
  ownerMemberId: omar.id,
  owner: omar,
  createdByMemberId: priya.id,
  createdBy: priya,
  createdAt: "2026-12-01T09:00:00Z",
  versionCount: 1,
  currentVersion: docVersion2,
};

async function mockDocuments(page: Page) {
  const documents = [document1, document2];
  await page.route(/\/api\/documents(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, limits: docLimits, documents, total: documents.length, nextBefore: null } }));
  await page.route(/\/api\/documents\/(\d+)(?:\?|$)/, (route) => {
    const id = /\/api\/documents\/(\d+)/.exec(route.request().url())?.[1];
    const match = documents.find((item) => item.id === id);
    if (!match) return route.fulfill({ status: 404, json: { error: "not_found" } });
    return route.fulfill({
      json: { access: operator, limits: docLimits, document: match, versions: [match.currentVersion], nextBefore: null },
    });
  });
}

const finding1: Finding = {
  id: "finding-1",
  workspaceId: operator.workspaceId,
  title: "TLS 1.1 enabled on legacy ingress",
  scope: "Verify external TLS termination on api-legacy.example.com:443.",
  createdByMemberId: priya.id,
  createdBy: priya,
  testerMemberId: lena.id,
  tester: lena,
  remediationOwnerMemberId: omar.id,
  remediationOwner: omar,
  createdAt: "2026-10-10T09:00:00Z",
  latestOutcome: "resolved",
};

const finding2: Finding = {
  ...finding1,
  id: "finding-2",
  title: "Missing HSTS preload header",
  scope: "Assess Strict-Transport-Security response headers across edge endpoints.",
  createdAt: "2026-10-11T10:30:00Z",
  latestOutcome: "finding_confirmed",
};

async function mockExternalFindings(page: Page) {
  const findings = [finding1, finding2];
  await page.route(/\/api\/external-findings(?:\?|$)/, (route) =>
    route.fulfill({ json: { findings, nextAfter: null } }));
  await page.route(/\/api\/external-findings\/(finding-\d+)(?:\?|$)/, (route) => {
    const id = /\/api\/external-findings\/(finding-\d+)/.exec(route.request().url())?.[1];
    const match = findings.find((item) => item.id === id);
    if (!match) return route.fulfill({ status: 404, json: { error: "not_found" } });
    const detail: FindingDetails = {
      ...match,
      reports: [
        {
          id: `report-${match.id}`,
          findingId: match.id,
          revisionNumber: 1,
          recordedByMemberId: lena.id,
          recordedBy: lena,
          assessedOn: "2026-10-15",
          recordedAt: "2026-10-15T14:20:00Z",
          documentReference: `REPORT-${match.id}.pdf`,
          documentDigest: digestA,
          summary: "Confirmed during external assessment.",
          outcome: match.latestOutcome ?? "finding_confirmed",
        },
      ],
      nextBeforeRevision: null,
      reportFileLimits: null,
    };
    return route.fulfill({ json: detail });
  });
}

const scopeEntry1: ScopeRegisterEntry = {
  id: "22",
  kind: "environment",
  name: "Production",
  description: "Customer-facing deployments.",
  createdAt: "2026-12-01T10:11:12Z",
  createdByMemberId: priya.id,
  createdBy: priya,
  revision: 1,
  revisedAt: "2026-12-01T10:11:12Z",
  revisedByMemberId: priya.id,
  revisedBy: priya,
  status: "active",
  latestPeriodId: "7",
  inScopeFrom: "2026-12-01",
  retiredOn: null,
  linkedControls: 2,
  linkedRisks: 1,
};

const scopeEntry2: ScopeRegisterEntry = {
  ...scopeEntry1,
  id: "20",
  kind: "system",
  name: "Payments API",
  description: "Processes customer payments.",
};

async function mockProgramScope(page: Page) {
  const entries = [scopeEntry1, scopeEntry2];
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, entries, nextBefore: null } }));
  await page.route(/\/api\/program\/scope\/(\d+)\/revisions(?:\?|$)/, (route) => {
    const id = /\/api\/program\/scope\/(\d+)\/revisions/.exec(route.request().url())?.[1];
    const match = entries.find((item) => item.id === id) ?? scopeEntry1;
    return route.fulfill({
      json: {
        access: operator,
        revisions: [
          {
            revision: 1,
            name: match.name,
            description: match.description,
            revisedAt: match.revisedAt,
            revisedByMemberId: priya.id,
            revisedBy: priya,
          },
        ],
        nextBefore: null,
      },
    });
  });
  await page.route(/\/api\/program\/scope\/(\d+)(?:\?|$)/, (route) => {
    const id = /\/api\/program\/scope\/(\d+)/.exec(route.request().url())?.[1];
    const match = entries.find((item) => item.id === id);
    if (!match) return route.fulfill({ status: 404, json: { error: "not_found" } });
    return route.fulfill({
      json: {
        access: operator,
        entry: match,
        periods: [
          {
            id: "7",
            inScopeFrom: match.inScopeFrom,
            enteredAt: match.createdAt,
            enteredByMemberId: priya.id,
            enteredBy: priya,
            entryReason: null,
            retiredOn: null,
            retiredAt: null,
            retiredByMemberId: null,
            retiredBy: null,
            retirementReason: null,
          },
        ],
      },
    });
  });
}

const prowlerAccountId = "111122223333";
const prowlerFinding1: ProwlerFindingView = {
  id: "f-1",
  scanId: "77",
  findingIndex: 0,
  findingUid: `prowler-aws-s3_account_level_public_access_blocks-${prowlerAccountId}-us-east-1-1`,
  prowlerCheckId: "s3_account_level_public_access_blocks",
  catalogRuleId: "aws.s3-account-public-access-block",
  catalogRuleVersion: "1",
  region: "us-east-1",
  service: "s3",
  resourceId: `arn:aws:s3:us-east-1:${prowlerAccountId}:account`,
  resourceType: "AwsAccount",
  checkTitle: "S3 account-level Block Public Access enabled",
  observedAt: "2026-12-06T09:05:00Z",
  rawStatusCode: "PASS",
  scannerSuppressed: false,
  suppressionNote: null,
  reportedVerdict: "pass",
  exceptionActive: false,
  effectiveVerdict: "passed",
  countsAsFailure: false,
  superseded: false,
  supersededByScanId: null,
  checkId: "prowler-s3-block-public-0001",
};

const prowlerFinding2: ProwlerFindingView = {
  ...prowlerFinding1,
  id: "f-2",
  findingIndex: 1,
  findingUid: `prowler-aws-cloudtrail_multi_region_enabled-${prowlerAccountId}-us-east-1-2`,
  prowlerCheckId: "cloudtrail_multi_region_enabled",
  catalogRuleId: "aws.cloudtrail-multi-region",
  service: "cloudtrail",
  resourceId: `arn:aws:cloudtrail:us-east-1:${prowlerAccountId}:trail/org-main`,
  resourceType: "AwsCloudTrailTrail",
  checkTitle: "CloudTrail multi-region logging enabled",
  observedAt: "2026-12-06T09:10:00Z",
  rawStatusCode: "FAIL",
  reportedVerdict: "fail",
  effectiveVerdict: "failed",
  countsAsFailure: true,
  checkId: "prowler-cloudtrail-multi-0002",
};

async function mockProwlerScanFindings(page: Page) {
  const findings = [prowlerFinding1, prowlerFinding2];
  const scanSummary: ProwlerScanImportSummary = {
    id: "77",
    sourceDigest: digestA,
    sourceSizeBytes: 512,
    fileName: "aws-prod-2026-12-06.ocsf.json",
    scannerVersion: "5.54.0",
    ocsfSchemaVersion: "1.5.0",
    accountId: prowlerAccountId,
    accountSource: "aws_connector",
    observedFrom: "2026-12-06T09:00:00Z",
    observedAt: "2026-12-06T09:15:00Z",
    findingCount: 2,
    passedCount: 1,
    failedCount: 1,
    mutedCount: 0,
    insufficientEvidenceCount: 0,
    expectedChecks: ["s3_account_level_public_access_blocks", "cloudtrail_multi_region_enabled"],
    expectedRegions: ["us-east-1"],
    expectedServices: ["s3", "cloudtrail"],
    importedByMemberId: priya.id,
    importedAt: "2026-12-06T09:20:00Z",
    isLatestByObservationTime: true,
    supersededByScanId: null,
  };
  const assessments: ProwlerScopeAssessmentView[] = [
    {
      itemKind: "check",
      itemKey: "s3_account_level_public_access_blocks",
      catalogRuleId: "aws.s3-account-public-access-block",
      assessmentState: "assessed",
      verdict: "passed",
      effectiveVerdict: "passed",
      findingCount: 1,
      passedCount: 1,
      failedCount: 0,
      mutedCount: 0,
      exceptedCount: 0,
      insufficientEvidenceCount: 0,
    },
  ];
  const catalogResponse: ProwlerCatalogResponse = {
    access: operator,
    version: "5.54.0",
    supportedVersionRange: "5.51.0..=5.54.0",
    supportedReleases: [
      {
        version: "5.54.0",
        releaseDate: "2026-11-15",
        ocsfVersion: "1.5.0",
        releaseNotesUrl: "https://github.com/prowler-cloud/prowler/releases/tag/5.54.0",
        reportingDocsUrl: "https://github.com/prowler-cloud/prowler/blob/5.54.0/docs/user-guide/cli/tutorials/reporting.mdx",
        mutelistDocsUrl: "https://github.com/prowler-cloud/prowler/blob/5.54.0/docs/user-guide/cli/tutorials/mutelist.mdx",
        ocsfSchemaUrl: "https://schema.ocsf.io/1.5.0/classes/detection_finding",
      },
    ],
    checks: [
      {
        prowlerCheckId: "s3_account_level_public_access_blocks",
        service: "s3",
        scopeKind: "global",
        minProwlerVersion: "5.51.0",
        catalogRuleId: "aws.s3-account-public-access-block",
        catalogRuleVersion: "1",
        matchedControls: [{ controlId: "12", title: control1.title }],
      },
    ],
    services: ["s3", "cloudtrail"],
  };
  const detailResponse: ProwlerScanImportDetailResponse = {
    access: operator,
    import: scanSummary,
    scopeAssessments: assessments,
    frameworkSuggestions: { total: 0, pending: 0, confirmed: 0, dismissed: 0 },
  };
  await page.route("**/api/prowler-imports/77", (route) => route.fulfill({ json: detailResponse }));
  await page.route("**/api/prowler-imports/catalog*", (route) => route.fulfill({ json: catalogResponse }));
  await page.route("**/api/prowler-imports/*/framework-suggestions*", (route) =>
    route.fulfill({ json: { access: operator, suggestions: [], nextAfter: null } }));
  await page.route(/\/api\/prowler-imports\/77\/findings(?:\?|$)/, (route) => {
    const body: ProwlerFindingsPage = { access: operator, findings, nextAfter: null };
    return route.fulfill({ json: body });
  });
  await page.route(/\/api\/prowler-imports\/77\/findings\/(f-\d+)\/verification(?:\?|$)/, (route) => {
    const id = /\/findings\/(f-\d+)\/verification/.exec(route.request().url())?.[1];
    const match = findings.find((item) => item.id === id) ?? prowlerFinding1;
    const receipt: FindingVerificationReceipt = {
      format: "open-compliance.prowler-finding.v1",
      finding: {
        sourceDigest: digestA,
        findingIndex: match.findingIndex,
        findingUid: match.findingUid,
        scannerVersion: "5.54.0",
        ocsfSchemaVersion: "1.5.0",
        accountId: prowlerAccountId,
        prowlerCheckId: match.prowlerCheckId,
        region: match.region,
        service: match.service,
        resourceId: match.resourceId,
        observedAt: match.observedAt,
        rawStatusCode: match.rawStatusCode,
        scannerSuppressed: false,
        reportedVerdict: match.reportedVerdict,
        checkId: match.checkId,
      },
    };
    return route.fulfill({ json: receipt });
  });
}

const changeSettings: ChangeSettings = {
  emergencyApprovalWindowHours: null,
  updatedAt: null,
  updatedBy: null,
};

const change1: ChangeRecord = {
  id: "102",
  title: "Rotate Okta SAML signing certificate",
  description: "Roll over the SAML signing certificate for the HR SSO application.",
  systemScopeEntryId: "14",
  systemName: "Corporate Identity Provider",
  systemKind: "system",
  category: "idp-and-sso-policies",
  changeType: "normal",
  state: "awaiting_approval",
  implementedWithoutApproval: false,
  requesterMemberId: omar.id,
  requester: omar,
  plannedAt: "2026-12-05T14:00:00Z",
  actualAt: null,
  riskImpactNote: "Touches SSO signing trust metadata.",
  testingNote: "Verified certificate rollover in staging tenant.",
  rollbackPlan: "Re-activate prior SAML signing certificate.",
  linkedTicketRef: "IAM-89",
  checklist: [true, true, true, false, false, false],
  source: "manual",
  sourceName: null,
  importedAt: null,
  externalRef: null,
  submittedAt: "2026-12-04T09:00:00Z",
  submittedBy: omar,
  approvedAt: null,
  approvedBy: null,
  approvalNote: null,
  rejectedAt: null,
  rejectedBy: null,
  rejectionReason: null,
  implementedAt: null,
  implementedBy: null,
  outcome: null,
  implementationNotes: null,
  closedAt: null,
  closedBy: null,
  closureNote: null,
  emergencyApprovalWindowHours: null,
  emergencyApprovalDueAt: null,
  emergencyApprovalStatus: "not_applicable",
  evidenceDocumentCount: 0,
  createdAt: "2026-12-04T09:00:00Z",
  updatedAt: "2026-12-04T09:00:00Z",
};

const change2: ChangeRecord = {
  ...change1,
  id: "101",
  title: "Update production egress firewall allowlist",
  description: "Open TCP 443 to payment processor webhook endpoints.",
  state: "implemented_without_approval",
  implementedWithoutApproval: true,
  implementedAt: "2026-12-03T10:20:00Z",
  implementedBy: priya,
  outcome: "successful",
};

async function mockChanges(page: Page) {
  const changes = [change1, change2];
  await page.route(/\/api\/changes(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, changes, total: changes.length, nextAfter: null, settings: changeSettings } }));
  await page.route(/\/api\/changes\/(\d+)(?:\?|$)/, (route) => {
    const id = /\/api\/changes\/(\d+)/.exec(route.request().url())?.[1];
    const match = changes.find((item) => item.id === id);
    if (!match) return route.fulfill({ status: 404, json: { error: "not_found" } });
    return route.fulfill({ json: { access: operator, change: match, evidenceDocuments: [], history: [], nextHistoryBefore: null } });
  });
}

const incidentSettings: IncidentSettings = {
  breachDueSoonHours: null,
  severityTiers: [...DEFAULT_SEVERITY_TIERS],
  art33Checklist: [...DEFAULT_ART33_CHECKLIST],
  art34Checklist: [...DEFAULT_ART34_CHECKLIST],
};

const incidentSummaryStats: IncidentRegisterSummary = {
  totalIncidents: 2,
  openIncidents: 2,
  criticalOrHighOpen: 2,
  openBreaches: 0,
  breachDecisionPending: 0,
  breachesPastDeadline: 0,
  breachesDueSoon: 0,
  exerciseCount: 0,
};

const incident1: IncidentSummary = {
  id: "101",
  reference: "INC-0001",
  kind: "security",
  isExercise: false,
  title: "Customer export bucket exposed",
  description: "Temporary read policy allowed external downloads.",
  severity: "critical",
  state: "investigating",
  csfFunction: "respond",
  detectedAt: "2026-12-01T09:15:00Z",
  reportedAt: "2026-12-01T09:30:00Z",
  containedAt: null,
  resolvedAt: null,
  closedAt: null,
  ownerMemberId: priya.id,
  owner: priya,
  ownerActive: true,
  reporterMemberId: omar.id,
  reporter: omar,
  affectedSystemsCount: 1,
  timelineCount: 1,
  openFollowUpCount: 0,
  engagementCount: 0,
  breach: null,
  createdAt: "2026-12-01T09:30:00Z",
  updatedAt: "2026-12-04T11:00:00Z",
};

const incident2: IncidentSummary = {
  ...incident1,
  id: "102",
  reference: "INC-0002",
  title: "Compromised CI deploy token",
  description: "Build runner token leaked in a workflow log.",
  severity: "high",
  state: "open",
  ownerMemberId: omar.id,
  owner: omar,
};

function makeIncidentDetail(summary: IncidentSummary): IncidentDetail {
  return {
    ...summary,
    affectedSystems: [{ id: "sys-1", kind: "service", name: "CI build pipeline" }],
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
    createdBy: priya,
    updatedBy: priya,
  };
}

async function mockIncidents(page: Page) {
  const incidents = [incident1, incident2];
  await page.route(/\/api\/incidents(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        asOf: "2026-12-04T12:00:00Z",
        settings: incidentSettings,
        summary: incidentSummaryStats,
        incidents,
        total: incidents.length,
        nextBefore: null,
      },
    }));
  await page.route(/\/api\/incidents\/(\d+)(?:\?|$)/, (route) => {
    const id = /\/api\/incidents\/(\d+)/.exec(route.request().url())?.[1];
    const match = incidents.find((item) => item.id === id);
    if (!match) return route.fulfill({ status: 404, json: { error: "not_found" } });
    return route.fulfill({
      json: {
        access: operator,
        asOf: "2026-12-04T12:00:00Z",
        settings: incidentSettings,
        incident: makeIncidentDetail(match),
      },
    });
  });
}

const activitySummaryStats: ProcessingActivitySummary = {
  totalActive: 2,
  controllerCount: 1,
  processorCount: 1,
  withoutLegalBasis: 0,
  withoutRetention: 0,
  overdueReview: 0,
  dueSoonReview: 0,
  neverReviewed: 0,
  dpiaRequiredPending: 0,
  dpiaCompleted: 1,
  allActiveReviewedWithinInterval: true,
};

const activity1: ProcessingActivity = {
  id: "102",
  revision: 2,
  change: "edited",
  name: "Customer billing records",
  purpose: "Issue invoices and maintain statutory accounting records.",
  role: "controller",
  status: "active",
  legalBasis: "contract",
  legalBasisNotes: "Necessary to perform subscription agreements.",
  controllerDetails: null,
  categoriesOfDataSubjects: ["Customers"],
  categoriesOfPersonalData: ["Name", "Email address"],
  specialCategories: false,
  largeScale: false,
  recipients: ["Payment gateway"],
  processors: [{ id: "12", name: "Courier Mail", country: "Ireland" }],
  thirdCountryTransfers: "United States",
  transferSafeguard: "EU Standard Contractual Clauses (2021)",
  retentionPeriod: "7 years after contract termination",
  securityMeasures: [{ id: "12", title: control1.title }],
  systems: [{ id: "20", kind: "system", name: "Payments API" }],
  ownerMemberId: priya.id,
  ownerActive: true,
  owner: priya,
  reviewIntervalDays: 365,
  lastReviewedOn: "2026-06-01",
  lastReviewedAt: "2026-06-01T10:00:00Z",
  reviewNote: "Verified retention rule.",
  nextReviewDueOn: "2027-06-01",
  reviewState: "upcoming",
  overdue: false,
  dpiaStatus: "completed",
  dpiaScreeningStale: false,
  createdByMemberId: priya.id,
  createdBy: priya,
  createdAt: "2026-01-10T09:00:00Z",
  revisedByMemberId: omar.id,
  revisedBy: omar,
  revisedAt: "2026-11-15T14:30:00Z",
};

const activity2: ProcessingActivity = {
  ...activity1,
  id: "101",
  name: "Clinical diagnostics ingestion",
  purpose: "Ingest pseudonymised telemetry for enterprise hospitals.",
  role: "processor",
  legalBasis: null,
  legalBasisNotes: null,
  controllerDetails: "Nordic Health Trust",
  ownerMemberId: omar.id,
  owner: omar,
};

async function mockProcessingActivities(page: Page) {
  const activities = [activity1, activity2];
  await page.route(/\/api\/processing-activities(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, summary: activitySummaryStats, activities, nextBefore: null } }));
  await page.route(/\/api\/processing-activities\/(\d+)(?:\?|$)/, (route) => {
    const id = /\/api\/processing-activities\/(\d+)/.exec(route.request().url())?.[1];
    const match = activities.find((item) => item.id === id);
    if (!match) return route.fulfill({ status: 404, json: { error: "not_found" } });
    return route.fulfill({ json: { access: operator, activity: match, latestScreening: null, latestDpia: null } });
  });
}

const publishedDoc1: TrustCenterDocument = {
  id: "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
  documentId: "42",
  documentTitle: "SOC 2 Type II Report",
  documentVersion: 2,
  fileName: "soc2-type-ii-2026.pdf",
  contentType: "application/pdf",
  sizeBytes: 245760,
  digest: digestA,
  publicTitle: "SOC 2 Type II Report (2026)",
  publicSummary: "Independent auditor report covering the 2026 observation period.",
  status: "published",
  publishedAt: "2026-12-05T10:00:00Z",
  publishedBy: priya,
  withdrawnAt: null,
  withdrawnBy: null,
};

const publishedDoc2: TrustCenterDocument = {
  ...publishedDoc1,
  id: "f6e5d4c3b2a1f6e5d4c3b2a1f6e5d4c3",
  documentId: "19",
  documentTitle: "Penetration test summary 2025",
  documentVersion: 1,
  fileName: "pentest-2025.pdf",
  sizeBytes: 98304,
  digest: digestB,
  publicTitle: "Penetration test summary (2025)",
  publicSummary: null,
  status: "withdrawn",
  withdrawnAt: "2026-12-02T14:15:00Z",
  withdrawnBy: priya,
};

async function mockTrustCenter(page: Page, documents: TrustCenterDocument[] = [publishedDoc1, publishedDoc2]) {
  const overview: TrustCenterOverview = {
    access: operator,
    documentStorageAvailable: true,
    settings: {
      slug: operator.workspaceId,
      title: "Trust Center",
      summary: null,
      subprocessorsEnabled: false,
      updatedAt: null,
      updatedBy: null,
    },
    documents,
    publishedCount: documents.filter((doc) => doc.status === "published").length,
    withdrawnCount: documents.filter((doc) => doc.status === "withdrawn").length,
    subprocessors: [],
  };
  await page.route(/\/api\/trust-center(?:\?|$)/, (route) => route.fulfill({ json: overview }));
}

function makeAudit(id: string, title: string) {
  return {
    id,
    revision: 1,
    title,
    scope: "Production identity and privileged access workflows",
    criteria: "ISO/IEC 27001:2022 Annex A.5",
    frameworkCodes: ["iso-iec-27001:2022"],
    plannedDate: "2026-12-20",
    status: "in_progress",
    auditorMemberId: lena.id,
    auditor: lena,
    auditorName: lena.displayName,
    auditorAffiliation: "Internal quality assurance",
    independenceNote: "Auditor does not own audited controls.",
    independenceConflictControlIds: [],
    independenceConflictReason: null,
    independenceAcknowledgedBy: null,
    independenceAcknowledgedAt: null,
    testingGuardrails: "Read-only verification.",
    auditDate: null,
    areasCovered: null,
    evidenceReviewed: null,
    summary: null,
    completedBy: null,
    completedAt: null,
    revisedBy: priya,
    revisedAt: "2026-12-01T10:00:00Z",
    overdue: false,
    revisedByMemberId: priya.id,
    createdByMemberId: priya.id,
    createdAt: "2026-12-01T10:00:00Z",
    findingsCount: 0,
    revisionCount: 1,
    auditedControls: [],
    scopeEntries: [],
    findings: [],
  };
}

function makeManagementReview(id: string, title: string) {
  const inputs = MANAGEMENT_REVIEW_INPUTS.map((item) => ({
    key: item.key,
    status: "addressed",
    summary: `Reviewed ${item.topic.toLowerCase()}.`,
    notApplicableReason: null,
  }));
  return {
    id,
    revision: 1,
    title,
    reviewDate: "2026-12-15",
    status: "draft",
    attendees: [{ memberId: priya.id, name: priya.displayName, roleTitle: "Head of Security" }],
    inputs,
    decisions: [{ category: "continual_improvement", summary: "Automate quarterly privilege attestation exports." }],
    summary: "Executive leadership reviewed program performance.",
    completedBy: null,
    completedAt: null,
    revisedBy: priya,
    revisedAt: "2026-12-05T14:00:00Z",
    overdue: false,
    addressedCount: inputs.length,
    notApplicableCount: 0,
    pendingCount: 0,
    revisedByMemberId: priya.id,
    createdByMemberId: priya.id,
    createdAt: "2026-12-05T14:00:00Z",
    actionsCount: 0,
    openActionsCount: 0,
    revisionCount: 1,
    actions: [],
    linkedAudits: [],
    linkedNonconformities: [],
  };
}

function makeNonconformity(id: string, title: string) {
  return {
    id,
    revision: 1,
    sourceKind: "internal_audit",
    discoveredOn: "2026-12-01",
    title,
    description: "Three departed contractors retained console sessions past offboarding.",
    correction: "Terminated active sessions immediately.",
    rootCause: "Identity webhook skipped contractors without payroll IDs.",
    correctiveAction: "Trigger instant token revocation on directory deactivation.",
    severity: "high",
    ownerMemberId: priya.id,
    owner: priya,
    dueOn: "2026-12-31",
    dueReason: null,
    status: "action_completed",
    controlId: "12",
    controlTitle: control1.title,
    revisedBy: priya,
    revisedAt: "2026-12-03T11:00:00Z",
    remediationTaskId: "501",
    defaultDueOn: "2026-12-31",
    overdue: false,
    internalAuditId: "12",
    internalAuditFindingId: null,
    auditEngagementId: null,
    auditFeedbackId: null,
    checkId: null,
    managementReviewId: null,
    revisedByMemberId: priya.id,
    createdByMemberId: priya.id,
    createdAt: "2026-12-01T11:00:00Z",
    effectivenessReviewsCount: 0,
    revisionCount: 1,
    internalAuditSource: { auditId: "12", auditTitle: "Q4 access control internal audit", findingId: null, findingTitle: null },
    engagementSource: null,
    checkSource: null,
    managementReviewSource: null,
    effectivenessReviews: [],
  };
}

async function mockInternalAudits(page: Page) {
  // Descending numeric IDs match useGovernancePagedList / usePagedRecordsQuery newest-first BigInt ordering.
  const audits = [
    makeAudit("12", "Q4 access control internal audit"),
    makeAudit("11", "Q3 cloud backup internal audit"),
  ];
  const reviews = [
    makeManagementReview("22", "Q4 ISMS management review"),
    makeManagementReview("21", "Q3 ISMS management review"),
  ];
  const nonconformities = [
    makeNonconformity("32", "Stale admin sessions not revoked within SLA"),
    makeNonconformity("31", "Backup restore drill missed monthly schedule"),
  ];

  await page.route("**/api/governance/cadence", (route) =>
    route.fulfill({
      json: {
        access: operator,
        cadence: {
          internalAudit: { intervalMonths: null, nextDueOn: null, lastCompletedOn: null, state: "not_set" },
          managementReview: { intervalMonths: null, nextDueOn: null, lastCompletedOn: null, state: "not_set" },
          effectivenessCheckDays: null,
          dueSoonDays: 30,
          asOf: "2026-12-06",
          updatedAt: null,
          updatedBy: null,
        },
      },
    }));
  await page.route(/\/api\/internal-audits(?:\?|$)/, (route) => {
    const status = new URL(route.request().url()).searchParams.get("status");
    const matching = status ? audits.filter((item) => item.status === status) : audits;
    return route.fulfill({ json: { access: operator, audits: matching, total: matching.length, nextBefore: null } });
  });
  await page.route(/\/api\/internal-audits\/(\d+)(?:\?|$)/, (route) => {
    const id = /\/api\/internal-audits\/(\d+)/.exec(route.request().url())?.[1];
    const match = audits.find((item) => item.id === id);
    if (!match) return route.fulfill({ status: 404, json: { error: "not_found" } });
    return route.fulfill({ json: { access: operator, audit: match } });
  });
  await page.route(/\/api\/management-reviews(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, reviews, total: reviews.length, nextBefore: null } }));
  await page.route(/\/api\/management-reviews\/(\d+)(?:\?|$)/, (route) => {
    const id = /\/api\/management-reviews\/(\d+)/.exec(route.request().url())?.[1];
    const match = reviews.find((item) => item.id === id);
    if (!match) return route.fulfill({ status: 404, json: { error: "not_found" } });
    return route.fulfill({ json: { access: operator, review: match } });
  });
  await page.route(/\/api\/nonconformities(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, nonconformities, total: nonconformities.length, nextBefore: null } }));
  await page.route(/\/api\/nonconformities\/(\d+)(?:\?|$)/, (route) => {
    const id = /\/api\/nonconformities\/(\d+)/.exec(route.request().url())?.[1];
    const match = nonconformities.find((item) => item.id === id);
    if (!match) return route.fulfill({ status: 404, json: { error: "not_found" } });
    return route.fulfill({ json: { access: operator, nonconformity: match } });
  });
}

const vendorTiering: Tiering = {
  formatVersion: 1,
  note: "Proposed defaults awaiting product owner approval.",
  dataShared: { source: "GDPR Art. 28", tiers: { none: "low", internal: "medium", personal: "high", special_category: "high" } },
  questions: [],
  tiers: [{ id: "high", reviewInterval: "yearly", reviewMustExamineOneOf: ["report", "certificate"], source: "GDPR Art. 28(3)(h)" }],
};

const vendor1: Vendor = {
  id: "12",
  name: "Courier Mail",
  service: "Transactional email for receipts",
  ownerMemberId: priya.id,
  owner: priya,
  status: "proposed",
  dataShared: "personal",
  processingRole: "subprocessor",
  country: "Ireland",
  contractReference: null,
  contractSignedOn: null,
  dpaReference: null,
  dpaSignedOn: null,
  dpaExemptionReason: null,
  tier: "high",
  tierAnswers: {},
  tierAssessedOn: "2026-11-02",
  lastReviewedOn: null,
  nextReviewOn: null,
  reviewState: "not_scheduled",
  certificateState: "no_certificate",
  certificateName: null,
  certificateExpiresOn: null,
  approvedOn: null,
  approvedByMemberId: null,
  approvedBy: null,
  approvalConditions: null,
  endedOn: null,
  dataDisposition: null,
  dispositionConfirmation: null,
  change: "tiered",
  revision: 2,
  legalEntity: null,
  website: null,
  trustPageUrl: null,
  securityPageUrl: null,
  dpaUrl: null,
  subprocessorsUrl: null,
  catalogVendorId: null,
  createdAt: "2026-11-02T09:00:00Z",
  createdByMemberId: priya.id,
  revisedAt: "2026-11-02T09:05:00Z",
  revisedByMemberId: priya.id,
  revisedBy: priya,
};

const vendor2: Vendor = {
  ...vendor1,
  id: "9",
  name: "Ledger Payroll",
  service: "Payroll processing",
  status: "in_use",
  processingRole: "processor",
  ownerMemberId: omar.id,
  owner: omar,
};

async function mockVendors(page: Page) {
  const vendors = [vendor1, vendor2];
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, packs: [] } }));
  await page.route(/\/api\/vendors(?:\?|$)/, (route) => {
    const pageData: VendorPage = {
      access: operator,
      tiering: vendorTiering,
      vendors,
      total: vendors.length,
      nextBefore: null,
      owners: [omar, priya],
    };
    return route.fulfill({ json: pageData });
  });
  await page.route(/\/api\/vendors\/(\d+)(?:\?|$)/, (route) => {
    const id = /\/api\/vendors\/(\d+)/.exec(route.request().url())?.[1];
    const match = vendors.find((item) => item.id === id);
    if (!match) return route.fulfill({ status: 404, json: { error: "not_found" } });
    const detail: VendorDetail = {
      access: operator,
      tiering: vendorTiering,
      vendor: match,
      reviews: [],
      revisions: [match],
      revisionsNextBefore: null,
    };
    return route.fulfill({ json: detail });
  });
}

const dsrSettings = { dueSoonDays: 7, retentionDays: 365, updatedAt: null };
const dsr1: DataSubjectRequestSummary = {
  id: "101",
  requesterRef: "DSR-2026-001",
  receivedOn: "2026-11-01",
  intakeChannel: "email",
  processingRole: "controller",
  requesterType: "customer_user",
  requestTypes: ["access"],
  summary: "Copy of account profile and billing history.",
  ownerMemberId: priya.id,
  owner: priya,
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

const dsr2: DataSubjectRequestSummary = {
  ...dsr1,
  id: "102",
  requesterRef: "DSR-2026-002",
  requestTypes: ["erasure"],
  summary: "Delete closed customer workspace account.",
  ownerMemberId: omar.id,
  owner: omar,
  queueState: "due_soon",
};

function makeDsrDetail(summary: DataSubjectRequestSummary): DataSubjectRequestDetail {
  return {
    ...summary,
    identityVerificationMethod: "Authenticated account session",
    identityVerifiedOn: "2026-11-02",
    extensionReason: null,
    extensionNotifiedOn: null,
    extendedDueOn: null,
    extensionNoticeDueOn: summary.initialDueOn,
    deadlineRuleSummary: "One calendar month from receipt under GDPR Art. 12(3).",
    pauses: [],
    activePause: null,
    steps: {
      intakeDone: true,
      verificationDone: true,
      assessmentDone: false,
      executionDone: false,
      deliveryDone: false,
    },
    art19RecipientsNote: null,
    art19NotifiedOn: null,
    thirdPartyRightsRedacted: false,
    refusalReason: null,
    refusalLegalBasis: null,
    responseEvidenceRef: null,
    effectiveDueOnAtClose: null,
    closedBy: null,
    anonymisedBy: null,
    createdBy: priya,
    updatedBy: priya,
    affectedSystems: [],
    selectedEngagementIds: [],
    events: [],
    eventsTotal: 0,
    eventsNextBefore: null,
  };
}

async function mockDsrs(page: Page) {
  const requests = [dsr1, dsr2];
  await page.route(/\/api\/data-subject-requests(?:\?|$)/, (route) => {
    const body: DataSubjectRequestPage = {
      access: operator,
      canReadRequesterDetails: true,
      canManage: true,
      settings: dsrSettings,
      counts: {
        total: 2,
        open: 2,
        onTrack: 0,
        dueSoon: 1,
        overdue: 1,
        closedOnTime: 0,
        closedLate: 0,
        eligibleForRetention: 0,
      },
      requests,
      total: requests.length,
      nextBefore: null,
    };
    return route.fulfill({ json: body });
  });
  await page.route(/\/api\/data-subject-requests\/(\d+)(?:\?|$)/, (route) => {
    const id = /\/api\/data-subject-requests\/(\d+)/.exec(route.request().url())?.[1];
    const match = requests.find((item) => item.id === id);
    if (!match) return route.fulfill({ status: 404, json: { error: "not_found" } });
    return route.fulfill({
      json: {
        access: operator,
        canReadRequesterDetails: true,
        canManage: true,
        settings: dsrSettings,
        request: makeDsrDetail(match),
      },
    });
  });
}

const vulnerability1: Vulnerability = {
  id: "101",
  source: "scanner_import",
  title: "OpenSSL TLS heap overflow in payments gateway",
  description: "Unpatched OpenSSL library on payments gateway container image.",
  affectedScopeId: "20",
  affectedScope: { id: "20", kind: "system", name: "Payments API" },
  severity: "high",
  severityScale: "cvss_v3",
  cvssScore: 8.1,
  cvssVector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
  foundAt: "2026-11-01",
  dueDate: "2026-12-01",
  policyDaysAtRecording: 30,
  ownerMemberId: priya.id,
  owner: priya,
  ownerActive: true,
  status: "open",
  timeliness: "open_past_due",
  closedTimeliness: null,
  everClosedLate: false,
  closedAt: null,
  closedByMemberId: null,
  closedBy: null,
  closureEvidenceNote: null,
  closureEvidenceReference: null,
  closureEvidenceDocumentId: null,
  closureEvidenceDocumentTitle: null,
  closureScanBatchId: null,
  references: ["CVE-2026-41001"],
  scannerName: "Trivy",
  externalKey: "trivy:payments-api:CVE-2026-41001",
  importBatchId: "batch-7",
  acceptance: null,
  acceptanceExpired: false,
  falsePositiveProposal: null,
  createdAt: "2026-11-01T09:00:00Z",
  createdByMemberId: priya.id,
  createdBy: priya,
  updatedAt: "2026-11-01T09:00:00Z",
  updatedByMemberId: priya.id,
  updatedBy: priya,
};

const vulnerability2: Vulnerability = {
  ...vulnerability1,
  id: "102",
  source: "penetration_test",
  title: "Missing CSRF token on billing settings endpoint",
  severity: "medium",
  cvssScore: 6.4,
  ownerMemberId: omar.id,
  owner: omar,
  status: "in_progress",
  timeliness: "within_deadline",
};

const vulnerabilitySummary: VulnerabilitySummary = {
  total: 2,
  open: 1,
  inProgress: 1,
  openPastDue: 1,
  fixedOnTime: 0,
  fixedLate: 0,
  accepted: 0,
  falsePositive: 0,
};

async function mockVulnerabilities(page: Page) {
  const vulnerabilities = [vulnerability1, vulnerability2];
  await page.route(/\/api\/vulnerabilities(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, vulnerabilities, nextBefore: null, summary: vulnerabilitySummary } }));
  await page.route(/\/api\/vulnerabilities\/(\d+)(?:\?|$)/, (route) => {
    const id = /\/api\/vulnerabilities\/(\d+)/.exec(route.request().url())?.[1];
    const match = vulnerabilities.find((item) => item.id === id);
    if (!match) return route.fulfill({ status: 404, json: { error: "not_found" } });
    const detail: VulnerabilityDetail = {
      access: operator,
      vulnerability: match,
      acceptances: [],
      falsePositiveProposals: [],
      history: [],
      historyNextBefore: null,
      reviewerSelections: [],
    };
    return route.fulfill({ json: detail });
  });
}

// ---------------------------------------------------------------------------
// Contrast & colour helpers for IAN-469 (handles rgb/rgba and WebKit color(srgb ...))
// ---------------------------------------------------------------------------

async function installContrastEvaluator(page: Page) {
  await page.addInitScript(() => {
    type Rgba = { r: number; g: number; b: number; a: number };

    function clampByte(value: number): number {
      return Math.max(0, Math.min(255, value));
    }

    function parseCssColor(raw: string): Rgba | null {
      const value = raw.trim();
      if (!value || value === "transparent" || value === "none") {
        return { r: 0, g: 0, b: 0, a: 0 };
      }
      const srgb = value.match(
        /color\(srgb\s+([+-]?[\d.]+)\s+([+-]?[\d.]+)\s+([+-]?[\d.]+)(?:\s*\/\s*([+-]?[\d.]+%?))?\)/,
      );
      if (srgb) {
        const alphaRaw = srgb[4];
        const a = alphaRaw === undefined
          ? 1
          : alphaRaw.endsWith("%")
            ? Number(alphaRaw.slice(0, -1)) / 100
            : Number(alphaRaw);
        return {
          r: clampByte(Number(srgb[1]) * 255),
          g: clampByte(Number(srgb[2]) * 255),
          b: clampByte(Number(srgb[3]) * 255),
          a,
        };
      }
      const rgb = value.match(
        /rgba?\(\s*([\d.]+)[\s,]+([\d.]+)[\s,]+([\d.]+)(?:[\s,/]+([\d.]+%?))?\s*\)/,
      );
      if (rgb) {
        const alphaRaw = rgb[4];
        const a = alphaRaw === undefined
          ? 1
          : alphaRaw.endsWith("%")
            ? Number(alphaRaw.slice(0, -1)) / 100
            : Number(alphaRaw);
        return {
          r: clampByte(Number(rgb[1])),
          g: clampByte(Number(rgb[2])),
          b: clampByte(Number(rgb[3])),
          a,
        };
      }
      return null;
    }

    function compositeOver(fg: Rgba, bg: Rgba): Rgba {
      const outA = fg.a + bg.a * (1 - fg.a);
      if (outA <= 0) return { r: 0, g: 0, b: 0, a: 0 };
      return {
        r: (fg.r * fg.a + bg.r * bg.a * (1 - fg.a)) / outA,
        g: (fg.g * fg.a + bg.g * bg.a * (1 - fg.a)) / outA,
        b: (fg.b * fg.a + bg.b * bg.a * (1 - fg.a)) / outA,
        a: outA,
      };
    }

    function extractGradientOverlays(bgImage: string): Rgba[] {
      if (!bgImage || bgImage === "none") return [];
      const colors: Rgba[] = [];
      const tokenRe = /color\(srgb[^)]+\)|rgba?\([^)]+\)/g;
      let depth = 0;
      let current = "";
      const layers: string[] = [];
      for (const ch of bgImage) {
        if (ch === "(") depth += 1;
        if (ch === ")") depth = Math.max(0, depth - 1);
        if (ch === "," && depth === 0) {
          layers.push(current.trim());
          current = "";
        } else {
          current += ch;
        }
      }
      if (current.trim()) layers.push(current.trim());
      for (const layer of layers) {
        if (!layer.startsWith("linear-gradient(")) continue;
        const firstMatch = layer.match(tokenRe)?.[0];
        if (!firstMatch) continue;
        const parsed = parseCssColor(firstMatch);
        if (parsed && parsed.a > 0) colors.push(parsed);
      }
      return colors;
    }

    function resolveElementPaint(el: Element): Rgba {
      const chain: Element[] = [];
      let cur: Element | null = el;
      while (cur) {
        chain.push(cur);
        cur = cur.parentElement;
      }
      chain.reverse();
      const isDark = getComputedStyle(document.documentElement).colorScheme === "dark";
      let acc: Rgba = isDark
        ? { r: 38, g: 38, b: 38, a: 1 }
        : { r: 255, g: 255, b: 255, a: 1 };
      for (const node of chain) {
        const cs = getComputedStyle(node);
        const bg = parseCssColor(cs.backgroundColor);
        if (bg && bg.a > 0) acc = compositeOver(bg, acc);
        const gradients = extractGradientOverlays(cs.backgroundImage);
        for (const overlay of [...gradients].reverse()) {
          acc = compositeOver(overlay, acc);
        }
      }
      return acc;
    }

    function relativeLuminance(c: Rgba): number {
      const ch = (v: number) => {
        const s = v / 255;
        return s <= 0.04045 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
      };
      return 0.2126 * ch(c.r) + 0.7152 * ch(c.g) + 0.0722 * ch(c.b);
    }

    function contrastRatio(fgRaw: Rgba, bgOpaque: Rgba): number {
      const fg = fgRaw.a < 1 ? compositeOver(fgRaw, bgOpaque) : fgRaw;
      const l1 = relativeLuminance(fg);
      const l2 = relativeLuminance(bgOpaque);
      return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
    }

    Object.assign(window, {
      __ocPeekContrast: {
        measureRowTextContrasts(row: Element): Array<{ text: string; ratio: number }> {
          const results: Array<{ text: string; ratio: number }> = [];
          const walker = document.createTreeWalker(row, NodeFilter.SHOW_TEXT);
          const seen = new Set<Element>();
          let textNode = walker.nextNode();
          while (textNode) {
            const content = textNode.textContent?.trim() ?? "";
            const el = textNode.parentElement;
            if (content.length > 0 && el && !seen.has(el) && !el.closest('[aria-hidden="true"]')) {
              seen.add(el);
              const rect = el.getBoundingClientRect();
              const cs = getComputedStyle(el);
              if (rect.width > 1 && rect.height > 1 && cs.visibility !== "hidden" && Number(cs.opacity) > 0) {
                const fg = parseCssColor(cs.color);
                if (fg) {
                  results.push({ text: content, ratio: contrastRatio(fg, resolveElementPaint(el)) });
                }
              }
            }
            textNode = walker.nextNode();
          }
          return results;
        },
      },
    });
  });
}

type RegisterCheck = {
  label: string;
  url: string;
  tableName: string;
  firstTitle: string | RegExp;
  secondTitle: string | RegExp;
  setup: (page: Page) => Promise<void>;
};

async function verifySharedPeekFlow(page: Page, spec: RegisterCheck) {
  await spec.setup(page);
  await page.goto(spec.url);

  const table = page.getByRole("table", { name: spec.tableName, exact: true });
  const firstLink = table.getByRole("link", { name: spec.firstTitle });
  const secondLink = table.getByRole("link", { name: spec.secondTitle });
  await expect(firstLink, `${spec.label}: first row link visible`).toBeVisible();
  await expect(secondLink, `${spec.label}: second row link visible`).toBeVisible();

  const mountToken = `mounted-${spec.label}`;
  await markMounted(table, mountToken);

  // Open row 1 into the shared non-modal PeekPanel.
  await firstLink.click();
  const firstPeek = page.getByRole("dialog", { name: spec.firstTitle });
  await expect(firstPeek, `${spec.label}: first peek opens`).toBeVisible();
  await expect(firstPeek, `${spec.label}: peek is non-modal`).not.toHaveAttribute("aria-modal", "true");
  await expect(firstLink, `${spec.label}: first row marked aria-current`).toHaveAttribute("aria-current", "true");
  await expect(firstPeek.getByRole("button", { name: "Close", exact: true }), `${spec.label}: single close button`).toHaveCount(1);
  await expect(firstPeek.getByRole("button", { name: "Previous", exact: true }), `${spec.label}: Previous disabled at start`).toBeDisabled();
  await expect(firstPeek.getByRole("button", { name: "Next", exact: true }), `${spec.label}: Next enabled at start`).toBeEnabled();

  // Step forward via standardized header Next button, then move pointer away so the Next (J) hover tooltip
  // cannot reopen after K re-enables Next and swallow Escape under heavy parallel load.
  await firstPeek.getByRole("button", { name: "Next", exact: true }).click();
  await page.mouse.move(0, 0);
  const secondPeek = page.getByRole("dialog", { name: spec.secondTitle });
  await expect(secondPeek, `${spec.label}: second peek opens on Next`).toBeVisible();
  await expect(secondLink, `${spec.label}: second row marked aria-current`).toHaveAttribute("aria-current", "true");
  await expect(firstLink, `${spec.label}: first row clears aria-current`).not.toHaveAttribute("aria-current", "true");
  await expect(secondPeek.getByRole("button", { name: "Next", exact: true }), `${spec.label}: Next disabled at end`).toBeDisabled();
  await expect(secondPeek.getByRole("button", { name: "Previous", exact: true }), `${spec.label}: Previous enabled at end`).toBeEnabled();
  await expect(
    secondPeek.getByRole("heading", { name: spec.secondTitle }),
    `${spec.label}: focus moves to updated heading on Next`,
  ).toBeFocused();

  // Step backward via K keyboard shortcut.
  await page.keyboard.press("k");
  await expect(firstPeek, `${spec.label}: first peek returns on K`).toBeVisible();
  await expect(firstLink, `${spec.label}: first row marked aria-current after K`).toHaveAttribute("aria-current", "true");
  await expect(
    firstPeek.getByRole("heading", { name: spec.firstTitle }),
    `${spec.label}: focus moves to updated heading on K`,
  ).toBeFocused();

  // Dismiss via Escape: list stays mounted, aria-current clears, and focus returns to opening row link.
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog"), `${spec.label}: Escape closes peek`).toHaveCount(0);
  await expect(firstLink, `${spec.label}: aria-current cleared after Escape`).not.toHaveAttribute("aria-current", "true");
  await expect.poll(() => readMountToken(table), { message: `${spec.label}: list stayed mounted` }).toBe(mountToken);
  await expect(firstLink, `${spec.label}: focus restored to opening row link`).toBeFocused();
}

// ===========================================================================
// IAN-450 — Shared record peek across migrated registers
// ===========================================================================

test.describe("IAN-450 shared record peek contract", () => {
  test(
    "shared PeekPanel opens non-modally, steps with Previous/Next and J/K with heading focus, ignores J/K in inputs, and restores focus on Escape and Close",
    { tag: "@matrix" },
    async ({ page }) => {
      test.skip((page.viewportSize()?.width ?? 1440) < 640, "Below 640 px heavy register rows open the full record instead of a side peek.");
      await mockSession(page);
      await mockControls(page);

      await page.goto("/controls");
      const table = page.getByRole("table", { name: "Control definitions", exact: true });
      const firstLink = table.getByRole("link", { name: control1.title, exact: true });
      const secondLink = table.getByRole("link", { name: control2.title, exact: true });
      await expect(firstLink).toBeVisible();
      await markMounted(table, "controls-shared-peek");

      // Open row 1 via mouse click.
      await firstLink.click();
      const firstPeek = page.getByRole("dialog", { name: control1.title });
      await expect(firstPeek).toBeVisible();
      await expect(firstPeek).not.toHaveAttribute("aria-modal", "true");
      await expect(firstLink).toHaveAttribute("aria-current", "true");
      await expect(firstPeek.getByRole("button", { name: "Previous", exact: true })).toBeDisabled();
      await expect(firstPeek.getByRole("button", { name: "Next", exact: true })).toBeEnabled();

      // Step to row 2 via Next button; focus moves to the updated heading.
      await firstPeek.getByRole("button", { name: "Next", exact: true }).click();
      await page.mouse.move(0, 0);
      const secondPeek = page.getByRole("dialog", { name: control2.title });
      await expect(secondPeek).toBeVisible();
      await expect(secondPeek.getByRole("heading", { name: control2.title })).toBeFocused();
      await expect(secondPeek.getByRole("button", { name: "Next", exact: true })).toBeDisabled();
      await expect(secondLink).toHaveAttribute("aria-current", "true");

      // Step back to row 1 via K shortcut; focus moves to updated heading.
      await page.keyboard.press("k");
      await expect(firstPeek).toBeVisible();
      await expect(firstPeek.getByRole("heading", { name: control1.title })).toBeFocused();

      // Typing J/K inside the register's search input must NOT step the open peek (both controls still match "jobs").
      const searchBox = page.getByRole("searchbox", { name: "Search controls" });
      await searchBox.click();
      await searchBox.pressSequentially("j");
      await expect(searchBox).toHaveValue("j");
      await expect(firstPeek).toBeVisible();
      await expect(secondPeek).toHaveCount(0);
      await searchBox.fill("");
      await expect(secondLink).toBeVisible();

      // Clicking another row behind the non-modal peek switches directly without closing first.
      await secondLink.click();
      await expect(secondPeek).toBeVisible();
      await expect(secondPeek.getByRole("heading", { name: control2.title })).toBeFocused();

      // Escape dismisses the peek, keeps the list mounted, and restores focus to the opening row link (Chromium & WebKit).
      await page.keyboard.press("Escape");
      await expect(page.getByRole("dialog")).toHaveCount(0);
      await expect.poll(() => readMountToken(table)).toBe("controls-shared-peek");
      await expect(firstLink).toBeFocused();

      // Mouse open + Close button also keeps the list mounted and restores focus to the opening row link.
      await firstLink.click();
      await expect(firstPeek).toBeVisible();
      await firstPeek.getByRole("button", { name: "Close", exact: true }).click();
      await expect(page.getByRole("dialog")).toHaveCount(0);
      await expect.poll(() => readMountToken(table)).toBe("controls-shared-peek");
      await expect(firstLink).toBeFocused();
    },
  );

  test(
    "Peek -> FormDrawer -> Cancel -> Peek -> Escape never steals focus from the modal drawer and still restores focus to the row link",
    { tag: "@matrix" },
    async ({ page }) => {
      test.skip((page.viewportSize()?.width ?? 1440) < 640, "Below 640 px heavy register rows open the full record instead of a side peek.");
      await mockSession(page);
      await mockControls(page);
      await mockDocuments(page);

      // 1. Controls: ControlPeek -> Request evidence (modal FormDrawer) -> Cancel -> ControlPeek -> Escape.
      await page.goto("/controls");
      const controlLink = page.getByRole("table", { name: "Control definitions", exact: true })
        .getByRole("link", { name: control1.title, exact: true });
      await controlLink.click();
      const controlPeek = page.getByRole("dialog", { name: control1.title });
      await expect(controlPeek).toBeVisible();

      await controlPeek.getByRole("button", { name: "Request evidence", exact: true }).click();
      const requestDrawer = page.getByRole("dialog", { name: "Request evidence" });
      await expect(requestDrawer).toBeVisible();
      await expect(requestDrawer).toHaveAttribute("aria-modal", "true");
      await expect(controlPeek).toHaveCount(0);

      // Focus stays inside the modal FormDrawer and is never stolen back to the row link.
      await expect.poll(() => requestDrawer.evaluate((el) => el.contains(document.activeElement))).toBe(true);
      await expect(controlLink).not.toBeFocused();

      // Pressing J on a non-editable control inside the modal drawer must not step the underlying peek.
      const cancelRequest = requestDrawer.getByRole("button", { name: "Cancel", exact: true });
      await cancelRequest.focus();
      await page.keyboard.press("j");
      await expect(requestDrawer).toBeVisible();
      expect(new URL(page.url()).searchParams.get("peek")).toBe("control:12");

      // Cancelling the modal drawer restores ControlPeek; Escape afterward still returns focus to the row link.
      await cancelRequest.click();
      await expect(requestDrawer).toHaveCount(0);
      await expect(controlPeek).toBeVisible();
      await expect.poll(() => controlPeek.evaluate((el) => el.contains(document.activeElement))).toBe(true);
      await page.keyboard.press("Escape");
      await expect(page.getByRole("dialog")).toHaveCount(0);
      await expect(controlLink).toBeFocused();

      // 2. Evidence documents: DocumentPeek -> Upload new version (modal FormDrawer) -> Cancel -> DocumentPeek -> Escape.
      await page.goto("/evidence?section=documents");
      const docLink = page.getByRole("table", { name: "Documents", exact: true })
        .getByRole("link", { name: document1.title, exact: true });
      await docLink.click();
      const docPeek = page.getByRole("dialog", { name: document1.title });
      await expect(docPeek).toBeVisible();

      await docPeek.getByRole("button", { name: "Upload new version", exact: true }).click();
      const uploadDrawer = page.getByRole("dialog", { name: "Upload new version" });
      await expect(uploadDrawer).toBeVisible();
      await expect(uploadDrawer).toHaveAttribute("aria-modal", "true");
      await expect(docPeek).toHaveCount(0);
      await expect.poll(() => uploadDrawer.evaluate((el) => el.contains(document.activeElement))).toBe(true);
      await expect(docLink).not.toBeFocused();

      await uploadDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
      await expect(uploadDrawer).toHaveCount(0);
      await expect(docPeek).toBeVisible();
      await expect.poll(() => docPeek.evaluate((el) => el.contains(document.activeElement))).toBe(true);
      await page.keyboard.press("Escape");
      await expect(page.getByRole("dialog")).toHaveCount(0);
      await expect(docLink).toBeFocused();
    },
  );

  test("migrated core and governance registers share PeekPanel stepping, single close button, and focus return", async ({ page }) => {
    test.setTimeout(120_000);
    await mockSession(page);
    const registers: RegisterCheck[] = [
      {
        label: "risks",
        url: "/risk-register",
        tableName: "Recorded risks",
        firstTitle: risk1.title,
        secondTitle: risk2.title,
        setup: mockRisks,
      },
      {
        label: "engagements",
        url: "/audit-engagements",
        tableName: "Engagements",
        firstTitle: engagement1.title,
        secondTitle: engagement2.title,
        setup: mockEngagements,
      },
      {
        label: "statements",
        url: "/applicability-statements",
        tableName: "Applicability statements",
        firstTitle: statement1.title,
        secondTitle: statement2.title,
        setup: mockStatements,
      },
      {
        label: "documents",
        url: "/evidence?section=documents",
        tableName: "Documents",
        firstTitle: document1.title,
        secondTitle: document2.title,
        setup: mockDocuments,
      },
      {
        label: "external-findings",
        url: "/external-findings",
        tableName: "Findings",
        firstTitle: finding1.title,
        secondTitle: finding2.title,
        setup: mockExternalFindings,
      },
      {
        label: "program-scope",
        url: "/program-scope",
        tableName: "Scope entries",
        firstTitle: scopeEntry1.name,
        secondTitle: scopeEntry2.name,
        setup: mockProgramScope,
      },
      {
        label: "prowler-findings",
        url: "/prowler-scans/77",
        tableName: "Findings",
        firstTitle: prowlerFinding1.checkTitle,
        secondTitle: prowlerFinding2.checkTitle,
        setup: mockProwlerScanFindings,
      },
    ];

    for (const register of registers) {
      await verifySharedPeekFlow(page, register);
    }
  });

  test("migrated operational and remaining registers share PeekPanel stepping, single close button, and focus return", async ({ page }) => {
    test.setTimeout(120_000);
    await mockSession(page);
    await mockInternalAudits(page);

    const registers: RegisterCheck[] = [
      {
        label: "changes",
        url: "/changes",
        tableName: "Change records",
        firstTitle: change1.title,
        secondTitle: change2.title,
        setup: mockChanges,
      },
      {
        label: "incidents",
        url: "/incidents",
        tableName: "Incidents",
        firstTitle: incident1.title,
        secondTitle: incident2.title,
        setup: mockIncidents,
      },
      {
        label: "processing-activities",
        url: "/processing-activities",
        tableName: "Processing activities",
        firstTitle: activity1.name,
        secondTitle: activity2.name,
        setup: mockProcessingActivities,
      },
      {
        label: "trust-center-documents",
        url: "/trust-center",
        tableName: "Trust Center documents",
        firstTitle: publishedDoc1.publicTitle,
        secondTitle: publishedDoc2.publicTitle,
        setup: mockTrustCenter,
      },
      {
        label: "internal-audits",
        url: "/internal-audits",
        tableName: "Internal audits",
        firstTitle: "Q4 access control internal audit",
        secondTitle: "Q3 cloud backup internal audit",
        setup: async () => undefined,
      },
      {
        label: "management-reviews",
        url: "/internal-audits?section=reviews",
        tableName: "Management reviews",
        firstTitle: "Q4 ISMS management review",
        secondTitle: "Q3 ISMS management review",
        setup: async () => undefined,
      },
      {
        label: "corrective-actions",
        url: "/internal-audits?section=corrective-actions",
        tableName: "Corrective actions",
        firstTitle: "Stale admin sessions not revoked within SLA",
        secondTitle: "Backup restore drill missed monthly schedule",
        setup: async () => undefined,
      },
      {
        label: "vendors",
        url: "/vendors",
        tableName: "Vendors",
        firstTitle: vendor1.name,
        secondTitle: vendor2.name,
        setup: mockVendors,
      },
      {
        label: "data-subject-requests",
        url: "/data-subject-requests",
        tableName: "Data subject requests",
        firstTitle: /DSR-2026-001/,
        secondTitle: /DSR-2026-002/,
        setup: mockDsrs,
      },
      {
        label: "vulnerabilities",
        url: "/vulnerabilities",
        tableName: "Vulnerabilities",
        firstTitle: vulnerability1.title,
        secondTitle: vulnerability2.title,
        setup: mockVulnerabilities,
      },
    ];

    for (const register of registers) {
      await verifySharedPeekFlow(page, register);
    }
  });

  test(
    "always-mounted peeks (ScopeEntryDetail and DocumentPeek) restore focus to the opening row link across repeated Close button cycles",
    { tag: "@matrix" },
    async ({ page }) => {
      await mockSession(page);
      await mockProgramScope(page);
      await mockDocuments(page);

      const alwaysMountedRegisters = [
        {
          label: "program-scope",
          url: "/program-scope",
          tableName: "Scope entries",
          firstTitle: scopeEntry1.name,
          secondTitle: scopeEntry2.name,
        },
        {
          label: "evidence-documents",
          url: "/evidence?section=documents",
          tableName: "Documents",
          firstTitle: document1.title,
          secondTitle: document2.title,
        },
      ] as const;

      for (const spec of alwaysMountedRegisters) {
        await page.goto(spec.url);
        const table = page.getByRole("table", { name: spec.tableName, exact: true });
        const firstLink = table.getByRole("link", { name: spec.firstTitle, exact: true });
        const secondLink = table.getByRole("link", { name: spec.secondTitle, exact: true });
        await expect(firstLink, `${spec.label}: first row visible`).toBeVisible();
        await expect(secondLink, `${spec.label}: second row visible`).toBeVisible();
        await markMounted(table, `always-mounted-${spec.label}`);

        // Cycle 1 and Cycle 2 on the same row via Close button.
        for (const cycle of [1, 2] as const) {
          await firstLink.click();
          const peek = page.getByRole("dialog", { name: spec.firstTitle });
          await expect(peek, `${spec.label} cycle ${cycle}: peek open`).toBeVisible();
          await peek.getByRole("button", { name: "Close", exact: true }).click();
          await expect(page.getByRole("dialog"), `${spec.label} cycle ${cycle}: peek closed`).toHaveCount(0);
          await expect.poll(() => readMountToken(table)).toBe(`always-mounted-${spec.label}`);
          await expect(firstLink, `${spec.label} cycle ${cycle}: focus returned to first link`).toBeFocused();
        }

        // Opening a different row afterward captures the new opener and returns focus to row 2 on Close.
        await secondLink.click();
        const secondPeek = page.getByRole("dialog", { name: spec.secondTitle });
        await expect(secondPeek, `${spec.label}: second peek open`).toBeVisible();
        await secondPeek.getByRole("button", { name: "Close", exact: true }).click();
        await expect(page.getByRole("dialog"), `${spec.label}: second peek closed`).toHaveCount(0);
        await expect.poll(() => readMountToken(table)).toBe(`always-mounted-${spec.label}`);
        await expect(secondLink, `${spec.label}: focus returned to second link`).toBeFocused();
      }
    },
  );

  test("J and K shortcuts are ignored while a peek header MoreMenu or a modal ConfirmDialog over an open peek is active", async ({ page }) => {
    await mockSession(page);
    const secondPublished: TrustCenterDocument = {
      ...publishedDoc2,
      status: "published",
      withdrawnAt: null,
      withdrawnBy: null,
    };
    await mockTrustCenter(page, [publishedDoc1, secondPublished]);

    await page.goto("/trust-center");
    const table = page.getByRole("table", { name: "Trust Center documents", exact: true });
    await table.getByRole("link", { name: publishedDoc1.publicTitle, exact: true }).click();

    const firstPeek = page.getByRole("dialog", { name: publishedDoc1.publicTitle });
    const secondPeek = page.getByRole("dialog", { name: secondPublished.publicTitle });
    await expect(firstPeek).toBeVisible();
    await expect(firstPeek.getByRole("button", { name: "Next", exact: true })).toBeEnabled();

    // 1. Open the peek header MoreMenu ([role="menu"]): J/K must be ignored while menu has focus.
    const moreMenuButton = firstPeek.getByRole("button", { name: `More actions for ${publishedDoc1.publicTitle}`, exact: true });
    await moreMenuButton.click();
    const withdrawItem = page.getByRole("menuitem", { name: "Withdraw document", exact: true });
    await expect(withdrawItem).toBeVisible();
    await withdrawItem.focus();
    await page.keyboard.press("j");
    expect(new URL(page.url()).searchParams.get("document")).toBe(publishedDoc1.id);
    await expect(firstPeek).toBeVisible();
    await expect(secondPeek).toHaveCount(0);

    // 2. Open modal ConfirmDialog over the STILL-OPEN peek: J/K must be ignored while modal dialog is open.
    await withdrawItem.click();
    const confirmDialog = page.getByRole("alertdialog", { name: `Withdraw ${publishedDoc1.publicTitle}?` });
    await expect(confirmDialog).toBeVisible();
    const cancelButton = confirmDialog.getByRole("button", { name: "Cancel", exact: true });
    await cancelButton.focus();
    await page.keyboard.press("j");
    await expect(confirmDialog).toBeVisible();
    expect(new URL(page.url()).searchParams.get("document")).toBe(publishedDoc1.id);

    // 3. Dismissing ConfirmDialog leaves the original peek open and restores normal J stepping.
    await cancelButton.click();
    await expect(confirmDialog).toHaveCount(0);
    await expect(firstPeek).toBeVisible();
    await expect(secondPeek).toHaveCount(0);
    await page.keyboard.press("j");
    await expect(secondPeek).toBeVisible();
    expect(new URL(page.url()).searchParams.get("document")).toBe(secondPublished.id);
  });

  test(
    "opening a peek from a row MoreMenu (View details) restores focus to the row opener on Escape",
    { tag: "@matrix" },
    async ({ page }) => {
      await mockSession(page);
      await mockTrustCenter(page);

      await page.goto("/trust-center");
      const table = page.getByRole("table", { name: "Trust Center documents", exact: true });
      const rowLink = table.getByRole("link", { name: publishedDoc1.publicTitle, exact: true });
      const actionsButton = page.getByRole("button", { name: `Actions for ${publishedDoc1.publicTitle}`, exact: true });
      await expect(rowLink).toBeVisible();

      // 1. Mouse click on row MoreMenu -> "View details": returns focus to the triggering MoreMenu button on Escape.
      await actionsButton.click();
      await page.getByRole("menuitem", { name: "View details", exact: true }).click();
      const peek = page.getByRole("dialog", { name: publishedDoc1.publicTitle });
      await expect(peek).toBeVisible();
      await expect(rowLink).toHaveAttribute("aria-current", "true");
      await page.mouse.move(0, 0);

      await page.keyboard.press("Escape");
      await expect(page.getByRole("dialog")).toHaveCount(0);
      await expect(actionsButton).toBeFocused();

      // 2. Keyboard Enter on [role="menuitem"] also returns focus to a row opener control (actionsButton or rowLink), never document.body.
      await actionsButton.focus();
      await page.keyboard.press("Enter");
      const viewDetailsItem = page.getByRole("menuitem", { name: "View details", exact: true });
      await expect(viewDetailsItem).toBeVisible();
      await viewDetailsItem.focus();
      await page.keyboard.press("Enter");
      await expect(peek).toBeVisible();
      await expect(rowLink).toHaveAttribute("aria-current", "true");

      await page.keyboard.press("Escape");
      await expect(page.getByRole("dialog")).toHaveCount(0);
      await expect.poll(() =>
        rowLink.evaluate((link) => {
          const row = link.closest("tr");
          const active = document.activeElement;
          if (row !== null && active instanceof HTMLElement && row.contains(active) && active.matches("a, button")) {
            return "row-opener";
          }
          if (!(active instanceof Element)) return `none:${String(active)}`;
          return JSON.stringify({
            tag: active.tagName,
            role: active.getAttribute("role"),
            ariaLabel: active.getAttribute("aria-label"),
            tabindex: active.getAttribute("tabindex"),
            text: (active.textContent ?? "").trim().slice(0, 40),
            inRow: row !== null && row.contains(active),
          });
        }),
      ).toBe("row-opener");
    },
  );

  test(
    "opening a peek before RegisterTable mounts or returning from a full record still restores focus to the row link on Escape",
    { tag: "@matrix" },
    async ({ page }) => {
      test.setTimeout(120_000);
      test.skip((page.viewportSize()?.width ?? 1440) < 640, "Below 640 px heavy register rows open the full record instead of a side peek.");
      await mockSession(page);

      let releaseList = () => {};
      const listGate = new Promise<void>((resolve) => {
        releaseList = resolve;
      });
      let holdFirstList = true;

      const changes = [change1, change2];
      await page.route(/\/api\/changes(?:\?|$)/, async (route) => {
        if (holdFirstList) {
          holdFirstList = false;
          await listGate;
        }
        await route.fulfill({
          json: { access: operator, changes, total: changes.length, nextAfter: null, settings: changeSettings },
        });
      });
      await page.route(/\/api\/changes\/(\d+)(?:\?|$)/, (route) => {
        const id = /\/api\/changes\/(\d+)/.exec(route.request().url())?.[1];
        const match = changes.find((item) => item.id === id);
        if (!match) return route.fulfill({ status: 404, json: { error: "not_found" } });
        return route.fulfill({
          json: { access: operator, change: match, evidenceDocuments: [], history: [], nextHistoryBefore: null },
        });
      });

      // 1. Direct deep-link while GET /api/changes is delayed: PeekPanel mounts before RegisterTable exists.
      await page.goto("/changes?peek=change%3A102");
      const peek = page.getByRole("dialog", { name: change1.title });
      const table = page.getByRole("table", { name: "Change records", exact: true });
      await expect(peek).toBeVisible({ timeout: 15_000 });
      await expect(table).toHaveCount(0);

      // Release the list request so RegisterTable mounts behind the already-open peek, then press Escape.
      releaseList();
      const firstLink = table.getByRole("link", { name: change1.title, exact: true });
      await expect(firstLink).toBeVisible({ timeout: 15_000 });
      await expect(firstLink).toHaveAttribute("aria-current", "true");
      await page.keyboard.press("Escape");
      await expect(page.getByRole("dialog")).toHaveCount(0);
      await expect(firstLink).toBeFocused();

      // 2. Post-full-record Back return: open peek -> Open full record -> Back -> Escape restores focus to row link.
      await firstLink.click();
      await expect(peek).toBeVisible();
      await peek.getByRole("link", { name: "Open full record", exact: true }).click();
      await expect(page).toHaveURL(/\/changes\/102/);
      await expect(page.getByRole("heading", { name: change1.title, level: 1 })).toBeVisible({ timeout: 15_000 });

      await page.goBack();
      await expect(peek).toBeVisible({ timeout: 15_000 });
      await expect(firstLink).toBeVisible({ timeout: 15_000 });
      await expect(firstLink).toHaveAttribute("aria-current", "true");
      await page.keyboard.press("Escape");
      await expect(page.getByRole("dialog")).toHaveCount(0);
      await expect(firstLink).toBeFocused();
    },
  );

  test(
    "closing a peek whose opening row was removed from the register moves focus to a remaining row link instead of document.body",
    { tag: "@matrix" },
    async ({ page }) => {
      test.skip((page.viewportSize()?.width ?? 1440) < 640, "Below 640 px heavy register rows open the full record instead of a side peek.");
      await mockSession(page);

      // 1. Real UI withdrawal on /trust-center?status=published removes Row 1 from the table while the peek stays open.
      const secondPublished: TrustCenterDocument = {
        ...publishedDoc2,
        status: "published",
        withdrawnAt: null,
        withdrawnBy: null,
      };
      let docs: TrustCenterDocument[] = [publishedDoc1, secondPublished];
      await page.route(/\/api\/trust-center(?:\?|$)/, (route) =>
        route.fulfill({
          json: {
            access: operator,
            documentStorageAvailable: true,
            settings: {
              slug: operator.workspaceId,
              title: "Trust Center",
              summary: null,
              subprocessorsEnabled: false,
              updatedAt: null,
              updatedBy: null,
            },
            documents: docs,
            publishedCount: docs.filter((doc) => doc.status === "published").length,
            withdrawnCount: docs.filter((doc) => doc.status === "withdrawn").length,
            subprocessors: [],
          } satisfies TrustCenterOverview,
        }));
      await page.route(`**/api/trust-center/documents/${publishedDoc1.id}/withdraw`, (route) => {
        const withdrawn: TrustCenterDocument = {
          ...publishedDoc1,
          status: "withdrawn",
          withdrawnAt: "2026-12-06T12:00:00Z",
          withdrawnBy: priya,
        };
        docs = [withdrawn, secondPublished];
        return route.fulfill({ status: 200, json: { access: operator, document: withdrawn } });
      });

      await page.goto("/trust-center?status=published");
      const trustTable = page.getByRole("table", { name: "Trust Center documents", exact: true });
      const firstDocLink = trustTable.getByRole("link", { name: publishedDoc1.publicTitle, exact: true });
      const secondDocLink = trustTable.getByRole("link", { name: secondPublished.publicTitle, exact: true });
      await expect(firstDocLink).toBeVisible();
      await expect(secondDocLink).toBeVisible();

      await firstDocLink.click();
      const docPeek = page.getByRole("dialog", { name: publishedDoc1.publicTitle });
      await expect(docPeek).toBeVisible();
      await docPeek.getByRole("button", { name: `More actions for ${publishedDoc1.publicTitle}`, exact: true }).click();
      await page.getByRole("menuitem", { name: "Withdraw document", exact: true }).click();
      const withdrawDialog = page.getByRole("alertdialog", { name: `Withdraw ${publishedDoc1.publicTitle}?` });
      await withdrawDialog.getByRole("button", { name: "Withdraw document", exact: true }).click();
      await expect(withdrawDialog).toHaveCount(0);
      await expect(docPeek).toBeVisible();
      await expect(firstDocLink).toHaveCount(0);
      await expect(secondDocLink).toBeVisible();

      await page.keyboard.press("Escape");
      await expect(page.getByRole("dialog")).toHaveCount(0);
      await expect(secondDocLink).toBeFocused();

      // 2. Background list refresh on /changes removing Row 1 while ChangeRecordPeek stays open falls back to Row 2 on Close.
      let changeRows: ChangeRecord[] = [change1, change2];
      await page.route(/\/api\/changes(?:\?|$)/, (route) =>
        route.fulfill({
          json: { access: operator, changes: changeRows, total: changeRows.length, nextAfter: null, settings: changeSettings },
        }));
      await page.route(/\/api\/changes\/(\d+)(?:\?|$)/, (route) => {
        const id = /\/api\/changes\/(\d+)/.exec(route.request().url())?.[1];
        const match = [change1, change2].find((item) => item.id === id);
        if (!match) return route.fulfill({ status: 404, json: { error: "not_found" } });
        return route.fulfill({
          json: { access: operator, change: match, evidenceDocuments: [], history: [], nextHistoryBefore: null },
        });
      });

      await page.goto("/changes");
      const changeTable = page.getByRole("table", { name: "Change records", exact: true });
      const firstChangeLink = changeTable.getByRole("link", { name: change1.title, exact: true });
      const secondChangeLink = changeTable.getByRole("link", { name: change2.title, exact: true });
      await expect(firstChangeLink).toBeVisible();
      await expect(secondChangeLink).toBeVisible();

      await firstChangeLink.click();
      const changePeek = page.getByRole("dialog", { name: change1.title });
      await expect(changePeek).toBeVisible();

      changeRows = [change2];
      await page.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));
      await expect(firstChangeLink).toHaveCount(0);
      await expect(secondChangeLink).toBeVisible();
      await expect(changePeek).toBeVisible();

      await changePeek.getByRole("button", { name: "Close", exact: true }).click();
      await expect(page.getByRole("dialog")).toHaveCount(0);
      await expect(secondChangeLink).toBeFocused();
    },
  );
});

// ===========================================================================
// IAN-469 — RegisterTable shared current-row state & WCAG AA contrast
// ===========================================================================

test.describe("IAN-469 RegisterTable current-row state", () => {
  test(
    "visually distinguishes the peek-open row with WCAG AA text contrast in light and dark mode across registers and accents, and clears on close",
    { tag: "@matrix" },
    async ({ page }) => {
      test.setTimeout(120_000);
      test.skip((page.viewportSize()?.width ?? 1440) < 640, "Below 640 px heavy registers open the full record instead of a side peek.");
      await installContrastEvaluator(page);
      await mockSession(page);
      await mockTestCatalog(page);
      await mockConnectorCoverage(page);
      await mockControls(page);
      await mockRisks(page);
      await mockDocuments(page);

      const checks: Array<{
        label: string;
        url: string;
        tableName: string;
        firstTitle: string;
        secondTitle: string;
        themes: ReadonlyArray<{ mode: "light" | "dark"; accent: "monochrome" | "blue" }>;
      }> = [
        {
          label: "tests",
          url: "/tests",
          tableName: "Tests",
          firstTitle: "Change approval",
          secondTitle: "Super admin 2-Step Verification",
          themes: [
            { mode: "light", accent: "monochrome" },
            { mode: "light", accent: "blue" },
            { mode: "dark", accent: "monochrome" },
            { mode: "dark", accent: "blue" },
          ],
        },
        {
          label: "connector-coverage",
          url: "/connector-coverage",
          tableName: "Connectors",
          firstTitle: "GitHub",
          secondTitle: "Google Workspace",
          themes: [
            { mode: "light", accent: "monochrome" },
            { mode: "dark", accent: "blue" },
          ],
        },
        {
          label: "controls",
          url: "/controls",
          tableName: "Control definitions",
          firstTitle: control1.title,
          secondTitle: control2.title,
          themes: [
            { mode: "light", accent: "blue" },
            { mode: "dark", accent: "monochrome" },
          ],
        },
        {
          label: "risks",
          url: "/risk-register",
          tableName: "Recorded risks",
          firstTitle: risk1.title,
          secondTitle: risk2.title,
          themes: [
            { mode: "light", accent: "monochrome" },
            { mode: "dark", accent: "blue" },
          ],
        },
        {
          label: "documents",
          url: "/evidence?section=documents",
          tableName: "Documents",
          firstTitle: document1.title,
          secondTitle: document2.title,
          themes: [
            { mode: "light", accent: "blue" },
            { mode: "dark", accent: "monochrome" },
          ],
        },
      ];

      const rowBg = (row: Locator) => row.evaluate((el) => getComputedStyle(el).backgroundColor);

      // Navigate once to establish the origin before switching localStorage appearance cleanly per theme.
      await page.goto("/tests");

      for (const spec of checks) {
        for (const theme of spec.themes) {
          const tag = `${spec.label} (${theme.mode}/${theme.accent})`;
          await page.emulateMedia({ colorScheme: theme.mode });
          await page.evaluate((appearance) => {
            window.localStorage.setItem("open-compliance.appearance", JSON.stringify(appearance));
          }, theme);
          const currentUrl = new URL(page.url());
          if (`${currentUrl.pathname}${currentUrl.search}` === spec.url) {
            await page.reload();
          } else {
            await page.goto(spec.url);
          }
          await expect(page.locator("html")).toHaveAttribute("data-theme", theme.mode);

          const table = page.getByRole("table", { name: spec.tableName, exact: true });
          const firstRow = table.getByRole("row").filter({ has: page.getByRole("link", { name: spec.firstTitle, exact: true }) });
          const secondRow = table.getByRole("row").filter({ has: page.getByRole("link", { name: spec.secondTitle, exact: true }) });
          const firstLink = firstRow.getByRole("link", { name: spec.firstTitle, exact: true });

          await expect(firstRow, `${tag}: first row visible`).toBeVisible();
          await expect(secondRow, `${tag}: second row visible`).toBeVisible();

          await firstLink.click();
          await expect(page.getByRole("dialog", { name: spec.firstTitle }), `${tag}: peek open`).toBeVisible();
          await expect(firstLink, `${tag}: aria-current set`).toHaveAttribute("aria-current", "true");

          // Move pointer away from the table so hover cannot mask the current-row surface.
          await page.mouse.move(0, 0);
          await expect.poll(
            async () => (await rowBg(firstRow)) !== (await rowBg(secondRow)),
            { message: `${tag}: current row background differs from non-current row` },
          ).toBe(true);

          const textContrasts = await firstRow.evaluate((row) => {
            const api = (
              window as unknown as {
                __ocPeekContrast: { measureRowTextContrasts(el: Element): Array<{ text: string; ratio: number }> };
              }
            ).__ocPeekContrast;
            return api.measureRowTextContrasts(row);
          });
          expect(textContrasts.length, `${tag}: measured visible row text`).toBeGreaterThan(0);
          for (const sample of textContrasts) {
            expect(sample.ratio, `${tag} contrast for "${sample.text}"`).toBeGreaterThanOrEqual(4.5);
          }

          // Closing the peek clears aria-current and restores the resting row background.
          await page.keyboard.press("Escape");
          await expect(page.getByRole("dialog"), `${tag}: peek closed`).toHaveCount(0);
          await expect(firstLink, `${tag}: aria-current cleared`).not.toHaveAttribute("aria-current", "true");
          await page.mouse.move(0, 0);
          await expect.poll(
            async () => (await rowBg(firstRow)) === (await rowBg(secondRow)),
            { message: `${tag}: current row background cleared on close` },
          ).toBe(true);
        }
      }
    },
  );

  test(
    "split-view CheckTable rows using .oc-row-trigger are not double-painted by RegisterTable current-row rules",
    { tag: "@matrix" },
    async ({ page }) => {
      test.skip((page.viewportSize()?.width ?? 1440) < 640, "Split-view CheckTable renders beside the detail pane at tablet/desktop widths.");
      await mockSession(page);
      const checks: Check[] = [
        {
          id: "check-44",
          title: "Infrastructure change approval",
          description: "Compare review and merge timestamps.",
          repository: "example/infra",
          checkedAt: "2026-12-03T09:00:00Z",
          status: "failed",
          rule: "An independent approval must precede the merge.",
          observations: [],
        },
        {
          id: "check-43",
          title: "Emergency change approval",
          description: "Check independent review record.",
          repository: "example/dispatch",
          checkedAt: "2026-12-03T08:00:00Z",
          status: "passed",
          rule: "An emergency change needs an independent review.",
          observations: [],
        },
      ];
      await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks } }));
      await page.route("**/api/checks/*/review*", (route) =>
        route.fulfill({ json: { access: operator, checkId: "check-44", review: null, exceptions: [] } }));
      await page.route("**/api/checks/*/controls*", (route) =>
        route.fulfill({ json: { access: operator, controls: [] } }));

      await page.goto("/evidence?check=check-44");
      const checksTable = page.getByRole("table", { name: "Checks", exact: true });
      const selectedButton = checksTable.locator('button.oc-row-trigger[aria-current="true"]').first();
      const unselectedButton = checksTable.locator('button.oc-row-trigger:not([aria-current="true"])').first();
      await expect(selectedButton).toBeVisible();
      await expect(unselectedButton).toBeVisible();

      await page.mouse.move(0, 0);
      const rowBackgroundOf = (button: Locator) =>
        button.evaluate((el) => {
          const row = el.closest("tr");
          if (!row) throw new Error("CheckTable trigger button is not inside a <tr>");
          return getComputedStyle(row).backgroundColor;
        });
      const selectedTrBg = await rowBackgroundOf(selectedButton);
      const unselectedTrBg = await rowBackgroundOf(unselectedButton);
      expect(selectedTrBg).toBe(unselectedTrBg);
    },
  );
});

// ===========================================================================
// IAN-468 — Peek history unwind (7-case matrix across Chromium & WebKit)
// ===========================================================================

test.describe("IAN-468 peek history unwind", { tag: "@matrix" }, () => {
  const historyTargets = [
    {
      label: "tests",
      listPath: "/tests",
      listUrlPattern: /\/tests$/,
      tableName: "Tests",
      firstTitle: "Change approval",
      secondTitle: "Super admin 2-Step Verification",
      deepLink: "/tests?peek=test%3Agithub.change-approval",
      setup: async (page: Page) => {
        await mockTestCatalog(page);
      },
    },
    {
      label: "connector-coverage",
      listPath: "/connector-coverage",
      listUrlPattern: /\/connector-coverage$/,
      tableName: "Connectors",
      firstTitle: "GitHub",
      secondTitle: "Google Workspace",
      deepLink: "/connector-coverage?peek=connector%3Agithub",
      setup: async (page: Page) => {
        await mockConnectorCoverage(page);
      },
    },
  ] as const;

  for (const target of historyTargets) {
    test(`cases 1-3 & 7 on ${target.label}: Escape, Close, stepped/switched rows, and rapid double-Escape leave one Back to prior view`, async ({ page }) => {
      test.setTimeout(120_000);
      test.skip((page.viewportSize()?.width ?? 1440) < 640, "Below 640 px heavy register rows open the full record instead of a side peek.");
      await mockSession(page);
      await mockControls(page);
      await target.setup(page);

      const table = page.getByRole("table", { name: target.tableName, exact: true });
      const firstLink = table.getByRole("link", { name: target.firstTitle, exact: true });
      const secondLink = table.getByRole("link", { name: target.secondTitle, exact: true });

      // Case 1: Prior view -> list -> open peek -> Escape -> list stays mounted, focus returns, 1 Back leaves list.
      await page.goto("/controls");
      await expect(page.getByRole("heading", { name: "Controls", exact: true, level: 1 })).toBeVisible({ timeout: 15_000 });
      await page.goto(target.listPath);
      await expect(firstLink).toBeVisible({ timeout: 15_000 });
      await markMounted(table, `${target.label}-case1`);

      await firstLink.click();
      await expect(page.getByRole("dialog", { name: target.firstTitle })).toBeVisible();
      await page.keyboard.press("Escape");
      await expect(page.getByRole("dialog")).toHaveCount(0);
      await expect(page).toHaveURL(target.listUrlPattern);
      await expect.poll(() => readMountToken(table)).toBe(`${target.label}-case1`);
      await expect(firstLink).toBeFocused();
      await page.goBack();
      await expect(page).toHaveURL(/\/controls$/);

      // Case 2: Prior view -> list -> open peek -> Close button -> list stays mounted, focus returns, 1 Back leaves list.
      await page.goto(target.listPath);
      await expect(firstLink).toBeVisible({ timeout: 15_000 });
      await markMounted(table, `${target.label}-case2`);

      await firstLink.click();
      const peekCase2 = page.getByRole("dialog", { name: target.firstTitle });
      await expect(peekCase2).toBeVisible();
      await peekCase2.getByRole("button", { name: "Close", exact: true }).click();
      await expect(page.getByRole("dialog")).toHaveCount(0);
      await expect(page).toHaveURL(target.listUrlPattern);
      await expect.poll(() => readMountToken(table)).toBe(`${target.label}-case2`);
      await expect(firstLink).toBeFocused();
      await page.goBack();
      await expect(page).toHaveURL(/\/controls$/);

      // Case 3: Prior view -> list -> open peek -> J / Next AND click row 2 behind peek -> Escape -> 1 Back leaves list.
      await page.goto(target.listPath);
      await expect(firstLink).toBeVisible({ timeout: 15_000 });
      await markMounted(table, `${target.label}-case3`);

      await firstLink.click();
      await expect(page.getByRole("dialog", { name: target.firstTitle })).toBeVisible();
      await page.keyboard.press("j");
      const peekRow2 = page.getByRole("dialog", { name: target.secondTitle });
      await expect(peekRow2).toBeVisible();
      await expect(peekRow2.getByRole("heading", { name: target.secondTitle })).toBeFocused();
      await firstLink.click();
      const peekRow1Again = page.getByRole("dialog", { name: target.firstTitle });
      await expect(peekRow1Again).toBeVisible();
      await expect(peekRow1Again.getByRole("heading", { name: target.firstTitle })).toBeFocused();
      await secondLink.click();
      await expect(peekRow2).toBeVisible();
      await expect(peekRow2.getByRole("heading", { name: target.secondTitle })).toBeFocused();

      await page.keyboard.press("Escape");
      await expect(page.getByRole("dialog")).toHaveCount(0);
      await expect(page).toHaveURL(target.listUrlPattern);
      await expect.poll(() => readMountToken(table)).toBe(`${target.label}-case3`);
      await expect(firstLink).toBeFocused();
      await page.goBack();
      await expect(page).toHaveURL(/\/controls$/);

      // Case 7: Rapid double-Escape on open peek stays on list and never bounces past list to /controls.
      await page.goto(target.listPath);
      await expect(firstLink).toBeVisible({ timeout: 15_000 });
      await firstLink.click();
      const peekCase7 = page.getByRole("dialog", { name: target.firstTitle });
      await expect(peekCase7).toBeVisible();
      await expect.poll(() => peekCase7.evaluate((el) => el.contains(document.activeElement))).toBe(true);
      await Promise.all([
        page.keyboard.press("Escape"),
        page.keyboard.press("Escape"),
      ]);
      await expect(page.getByRole("dialog")).toHaveCount(0);
      await expect(page).toHaveURL(target.listUrlPattern);
      await expect(firstLink).toBeVisible();
      // Confirm /controls is still exactly one Back step behind.
      await page.goBack();
      await expect(page).toHaveURL(/\/controls$/);
    });

    test(`cases 4 & 5 on ${target.label}: direct deep-link and cross-page arrival fall back to replace without leaving the list`, async ({ page, context }) => {
      test.setTimeout(120_000);
      // Case 4: Fresh tab with no prior history (history.length === 1) loads deep-link directly.
      const freshPage = await context.newPage();
      try {
        await mockSession(freshPage);
        await target.setup(freshPage);
        await freshPage.goto(target.deepLink);
        const deepPeek = freshPage.getByRole("dialog", { name: target.firstTitle });
        await expect(deepPeek).toBeVisible({ timeout: 15_000 });
        await freshPage.keyboard.press("Escape");
        await expect(freshPage.getByRole("dialog")).toHaveCount(0);
        await expect(freshPage).toHaveURL(target.listUrlPattern);

        // Close button fallback on fresh direct deep-link also stays on the list.
        await freshPage.goto(target.deepLink);
        await expect(deepPeek).toBeVisible({ timeout: 15_000 });
        await deepPeek.getByRole("button", { name: "Close", exact: true }).click();
        await expect(freshPage.getByRole("dialog")).toHaveCount(0);
        await expect(freshPage).toHaveURL(target.listUrlPattern);
      } finally {
        await freshPage.close();
      }

      // Case 5: Cross-page arrival (/overview -> deep-link peek) falls back to replace and stays on the list.
      await mockSession(page);
      await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks: [] } }));
      await target.setup(page);

      await page.goto("/overview");
      await expect(page).toHaveURL(/\/$/);
      await page.goto(target.deepLink);
      const crossPeek = page.getByRole("dialog", { name: target.firstTitle });
      await expect(crossPeek).toBeVisible({ timeout: 15_000 });
      await page.keyboard.press("Escape");
      await expect(page.getByRole("dialog")).toHaveCount(0);
      await expect(page).toHaveURL(target.listUrlPattern);
      // One Back from the list now returns to /overview (/).
      await page.goBack();
      await expect(page).toHaveURL(/\/$/);
    });
  }

  test("case 6 on tests and controls: Peek -> Open full record -> Back -> Escape -> one Back leaves the list", async ({ page }) => {
    test.setTimeout(120_000);
    test.skip((page.viewportSize()?.width ?? 1440) < 640, "Below 640 px heavy register rows open the full record instead of a side peek.");
    await mockSession(page);
    await mockTestCatalog(page);
    await mockControls(page);
    await mockConnectorCoverage(page);

    // 1. /connector-coverage -> /tests -> open peek -> Open full record -> Back -> Escape -> 1 Back returns to /connector-coverage.
    await page.goto("/connector-coverage");
    await expect(page.getByRole("heading", { name: "Connector coverage", exact: true, level: 1 })).toBeVisible({ timeout: 15_000 });

    await page.goto("/tests");
    const testsTable = page.getByRole("table", { name: "Tests", exact: true });
    await expect(testsTable.getByRole("link", { name: "Change approval", exact: true })).toBeVisible({ timeout: 15_000 });
    await testsTable.getByRole("link", { name: "Change approval", exact: true }).click();
    const testPeek = page.getByRole("dialog", { name: "Change approval" });
    await expect(testPeek).toBeVisible();

    await testPeek.getByRole("link", { name: "Open full record", exact: true }).click();
    await expect(page).toHaveURL(/\/tests\?rule=github\.change-approval/);
    await expect(page.getByRole("heading", { name: "Change approval", level: 1 })).toBeVisible();

    await page.goBack();
    await expect(testPeek).toBeVisible();
    await expect(testsTable.getByRole("link", { name: "Change approval", exact: true })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await expect(page).toHaveURL(/\/tests$/);

    await page.goBack();
    await expect(page).toHaveURL(/\/connector-coverage$/);

    // 2. /connector-coverage -> /controls -> open peek -> Open full record -> Back -> Escape -> 1 Back returns to /connector-coverage.
    await page.goto("/controls");
    const controlsTable = page.getByRole("table", { name: "Control definitions", exact: true });
    await controlsTable.getByRole("link", { name: control1.title, exact: true }).click();
    const controlPeek = page.getByRole("dialog", { name: control1.title });
    await expect(controlPeek).toBeVisible();

    await controlPeek.getByRole("link", { name: "Open full record", exact: true }).click();
    await expect(page).toHaveURL(/\/controls\/12/);
    await expect(page.getByRole("heading", { name: control1.title, level: 1 })).toBeVisible();

    await page.goBack();
    await expect(controlPeek).toBeVisible();
    await expect(controlsTable.getByRole("link", { name: control1.title, exact: true })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await expect(page).toHaveURL(/\/controls$/);

    await page.goBack();
    await expect(page).toHaveURL(/\/connector-coverage$/);
  });

  test("migrated registers unwind peek cleanly on Escape and Close leaving one Back to prior view", async ({ page }) => {
    test.setTimeout(120_000);
    test.skip((page.viewportSize()?.width ?? 1440) < 640, "Below 640 px heavy register rows open the full record instead of a side peek.");
    await mockSession(page);
    await mockConnectorCoverage(page);
    await mockControls(page);
    await mockDocuments(page);
    await mockChanges(page);
    await mockIncidents(page);
    await mockProgramScope(page);
    await mockTrustCenter(page);

    const spotChecks: Array<{
      label: string;
      url: string;
      listUrlPattern: RegExp;
      tableName: string;
      title: string;
      dismiss: "escape" | "close";
    }> = [
      {
        label: "controls",
        url: "/controls",
        listUrlPattern: /\/controls$/,
        tableName: "Control definitions",
        title: control1.title,
        dismiss: "escape",
      },
      {
        label: "evidence-documents",
        url: "/evidence?section=documents",
        listUrlPattern: /\/evidence\?section=documents$/,
        tableName: "Documents",
        title: document1.title,
        dismiss: "close",
      },
      {
        label: "changes",
        url: "/changes",
        listUrlPattern: /\/changes$/,
        tableName: "Change records",
        title: change1.title,
        dismiss: "escape",
      },
      {
        label: "incidents",
        url: "/incidents",
        listUrlPattern: /\/incidents$/,
        tableName: "Incidents",
        title: incident1.title,
        dismiss: "close",
      },
      {
        label: "program-scope",
        url: "/program-scope",
        listUrlPattern: /\/program-scope$/,
        tableName: "Scope entries",
        title: scopeEntry1.name,
        dismiss: "escape",
      },
      {
        label: "trust-center",
        url: "/trust-center",
        listUrlPattern: /\/trust-center$/,
        tableName: "Trust Center documents",
        title: publishedDoc1.publicTitle,
        dismiss: "close",
      },
    ];

    for (const check of spotChecks) {
      await page.goto("/connector-coverage");
      await expect(page.getByRole("heading", { name: "Connector coverage", exact: true, level: 1 })).toBeVisible({ timeout: 15_000 });

      await page.goto(check.url);
      const table = page.getByRole("table", { name: check.tableName, exact: true });
      const rowLink = table.getByRole("link", { name: check.title, exact: true });
      await expect(rowLink, `${check.label}: row link visible`).toBeVisible({ timeout: 15_000 });
      await markMounted(table, `unwind-${check.label}`);

      await rowLink.click();
      const peek = page.getByRole("dialog", { name: check.title });
      await expect(peek, `${check.label}: peek open`).toBeVisible();

      if (check.dismiss === "escape") {
        await page.keyboard.press("Escape");
      } else {
        await peek.getByRole("button", { name: "Close", exact: true }).click();
      }
      await expect(page.getByRole("dialog"), `${check.label}: peek closed`).toHaveCount(0);
      await expect(page, `${check.label}: returned to list URL`).toHaveURL(check.listUrlPattern);
      await expect.poll(() => readMountToken(table), { message: `${check.label}: list stayed mounted` }).toBe(`unwind-${check.label}`);
      await expect(rowLink, `${check.label}: focus returned to opening row link`).toBeFocused();

      await page.goBack();
      await expect(page, `${check.label}: 1 Back leaves list for prior view`).toHaveURL(/\/connector-coverage$/);
    }
  });

  test("filtered registers with reordered query parameters keep list mounted, restore focus, and unwind in one Back", async ({ page }) => {
    test.setTimeout(120_000);
    test.skip((page.viewportSize()?.width ?? 1440) < 640, "Below 640 px heavy register rows open the full record instead of a side peek.");
    await mockSession(page);
    await mockConnectorCoverage(page);
    const secondPublished: TrustCenterDocument = {
      ...publishedDoc2,
      status: "published",
      withdrawnAt: null,
      withdrawnBy: null,
    };
    await mockTrustCenter(page, [publishedDoc1, secondPublished]);
    await mockControls(page, [control1, { ...control2, ownerMemberId: priya.id, owner: priya }]);
    await mockInternalAudits(page);

    const filteredCases: Array<{
      label: string;
      url: string;
      tableName: string;
      firstTitle: string;
      secondTitle: string;
      dismiss: "escape" | "close";
      assertFilteredUrl: (url: URL) => boolean;
    }> = [
      {
        label: "trust-center-published",
        url: "/trust-center?status=published",
        tableName: "Trust Center documents",
        firstTitle: publishedDoc1.publicTitle,
        secondTitle: secondPublished.publicTitle,
        dismiss: "escape",
        assertFilteredUrl: (url) =>
          url.pathname === "/trust-center"
          && url.searchParams.get("status") === "published"
          && !url.searchParams.has("document"),
      },
      {
        label: "controls-reordered-params",
        url: "/controls?owner=priya-shah&q=jobs",
        tableName: "Control definitions",
        firstTitle: control1.title,
        secondTitle: control2.title,
        dismiss: "escape",
        assertFilteredUrl: (url) =>
          url.pathname === "/controls"
          && url.searchParams.get("owner") === "priya-shah"
          && url.searchParams.get("q") === "jobs"
          && !url.searchParams.has("peek"),
      },
      {
        label: "internal-audits-status-filter",
        url: "/internal-audits?status=in_progress",
        tableName: "Internal audits",
        firstTitle: "Q4 access control internal audit",
        secondTitle: "Q3 cloud backup internal audit",
        dismiss: "close",
        assertFilteredUrl: (url) =>
          url.pathname === "/internal-audits"
          && url.searchParams.get("status") === "in_progress"
          && !url.searchParams.has("peek"),
      },
    ];

    for (const item of filteredCases) {
      await page.goto("/connector-coverage");
      await expect(page.getByRole("heading", { name: "Connector coverage", exact: true, level: 1 })).toBeVisible({ timeout: 15_000 });

      await page.goto(item.url);
      const table = page.getByRole("table", { name: item.tableName, exact: true });
      const firstLink = table.getByRole("link", { name: item.firstTitle, exact: true });
      await expect(firstLink, `${item.label}: first row visible`).toBeVisible({ timeout: 15_000 });
      await markMounted(table, `filtered-unwind-${item.label}`);

      await firstLink.click();
      const firstPeek = page.getByRole("dialog", { name: item.firstTitle });
      await expect(firstPeek, `${item.label}: first peek open`).toBeVisible();
      await firstPeek.getByRole("button", { name: "Next", exact: true }).click();
      await page.mouse.move(0, 0);
      const secondPeek = page.getByRole("dialog", { name: item.secondTitle });
      await expect(secondPeek, `${item.label}: stepped to second peek`).toBeVisible();
      await expect(secondPeek.getByRole("heading", { name: item.secondTitle })).toBeFocused();

      if (item.dismiss === "escape") {
        await page.keyboard.press("Escape");
      } else {
        await secondPeek.getByRole("button", { name: "Close", exact: true }).click();
      }
      await expect(page.getByRole("dialog"), `${item.label}: peek closed`).toHaveCount(0);
      await expect(page, `${item.label}: filtered URL preserved without peek`).toHaveURL(item.assertFilteredUrl);
      await expect.poll(() => readMountToken(table), { message: `${item.label}: list stayed mounted` }).toBe(`filtered-unwind-${item.label}`);
      await expect(firstLink, `${item.label}: focus returned to opening link`).toBeFocused();

      await page.goBack();
      await expect(page, `${item.label}: 1 Back leaves filtered register for prior view`).toHaveURL(/\/connector-coverage$/);
    }
  });

  test("default-equivalent params and multi-value filter encodings unwind cleanly in one Back to Overview", async ({ page }) => {
    test.setTimeout(120_000);
    test.skip((page.viewportSize()?.width ?? 1440) < 640, "Below 640 px heavy register rows open the full record instead of a side peek.");
    await mockSession(page);
    await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks: [] } }));
    await mockIncidents(page);
    await mockControls(page);
    await mockVendors(page);
    await mockTestCatalog(page);

    const cases = [
      {
        label: "incidents-default-mode",
        url: "/incidents?mode=incidents",
        tableName: "Incidents",
        title: incident1.title,
      },
      {
        label: "controls-default-sort",
        url: "/controls?sort=newest",
        tableName: "Control definitions",
        title: control1.title,
      },
      {
        label: "vendors-repeated-status",
        url: "/vendors?status=proposed&status=approved",
        tableName: "Vendors",
        title: vendor1.name,
      },
      {
        label: "tests-comma-providers",
        url: "/tests?provider=aws,github",
        tableName: "Tests",
        title: "Change approval",
      },
    ] as const;

    for (const item of cases) {
      await page.goto("/overview");
      await expect(page).toHaveURL(/\/$/);

      await page.goto(item.url);
      const table = page.getByRole("table", { name: item.tableName, exact: true });
      const rowLink = table.getByRole("link", { name: item.title, exact: true });
      await expect(rowLink, `${item.label}: row link visible`).toBeVisible({ timeout: 15_000 });
      await markMounted(table, `default-multi-${item.label}`);

      await rowLink.click();
      await expect(page.getByRole("dialog", { name: item.title }), `${item.label}: peek open`).toBeVisible();
      await page.keyboard.press("Escape");
      await expect(page.getByRole("dialog"), `${item.label}: peek closed`).toHaveCount(0);
      await expect.poll(() => readMountToken(table), { message: `${item.label}: list stayed mounted` }).toBe(`default-multi-${item.label}`);
      await expect(rowLink, `${item.label}: focus returned to opening row link`).toBeFocused();

      await page.goBack();
      await expect(page, `${item.label}: 1 Back returns to Overview`).toHaveURL(/\/$/);
    }
  });
});
