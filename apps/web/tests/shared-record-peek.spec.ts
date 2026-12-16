import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { ChangeRecord, ChangeSettings } from "../src/change-records/types";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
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
import type { TrustCenterDocument, TrustCenterOverview } from "../src/trust-center/types";
import { listSearchWithoutPeek, normalizedSearchKey } from "../src/workspace-session/peekHistory";
import { mockConnectorCoverage } from "./support/connectorCoverage";
import { person } from "./support/people";
import { overlaysOverSettings } from "./support/settingsDialog";
import { mockTestCatalog } from "./support/testCatalog";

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
const digestA = `sha256:${"a".repeat(64)}`;
const digestB = `sha256:${"b".repeat(64)}`;

async function mockSession(page: Page) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/example/roster", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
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
// Minimal register fixtures used by the kept tests. The controls share one health group (Current), so the
// Controls register stays one list.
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
  nextReviewOn: "2027-01-20",
  reviewDueOn: "2027-01-20",
  reviewState: "upcoming",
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
  freshness: { state: "current", date: "2026-12-01" },
  evidenceCadence: "periodic_manual",
};

const control3: Control = {
  ...control1,
  id: "18",
  title: "Rotate production signing keys",
  objective: "Rotate production signing keys on a documented schedule.",
  scope: "Production key management",
  ownerMemberId: priya.id,
  owner: priya,
  nextReviewOn: "2026-12-20",
  reviewDueOn: "2026-12-20",
  reviewState: "upcoming",
  freshness: { state: "current", date: "2026-12-01" },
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
  await page.route(/\/api\/controls\/(\d+)\/revisions(?:\?|$)/, (route) => {
    const id = /\/api\/controls\/(\d+)\/revisions/.exec(route.request().url())?.[1];
    const match = controls.find((item) => item.id === id);
    if (!match) return route.fulfill({ status: 404, json: { error: "not_found" } });
    return route.fulfill({ json: { access: operator, revisions: [match], nextBefore: null } });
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
  access: "public",
  downloadCount: 0,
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
  access: "public",
  downloadCount: 0,
};

async function mockTrustCenter(page: Page, documents: TrustCenterDocument[] = [publishedDoc1, publishedDoc2]) {
  const overview: TrustCenterOverview = {
    access: operator,
    documentStorageAvailable: true,
    settings: {
      slug: operator.workspaceId,
      publicUrl: `http://127.0.0.1:3000/trust/${operator.workspaceId}`,
      title: "Trust Center",
      summary: null,
      subprocessorsEnabled: false,
      updatedAt: null,
      updatedBy: null,
      frameworksEnabled: false,
      ndaText: null,
      ndaVersion: null,
      accessDays: 30,
      contactEmail: null,
      privacyUrl: null,
      links: [],
      autoApproveDomains: [],
      ndaExempt: [],
      brandAccent: null,
      faviconUrl: null,
      faqs: [],
      customDomain: null,
    },
    documents,
    publishedCount: documents.filter((doc) => doc.status === "published").length,
    withdrawnCount: documents.filter((doc) => doc.status === "withdrawn").length,
    subprocessors: [],
    frameworks: [],
    pendingRequestCount: 0,
    emailAvailable: false,
  };
  await page.route(/\/api\/trust-center(?:\?|$)/, (route) => route.fulfill({ json: overview }));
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
  await page.route(/\/api\/vendors(?:\?|$)/, (route) => {
    const pageData: VendorPage = {
      access: operator,
      tiering: vendorTiering,
      vendors,
      total: vendors.length,
      nextBefore: null,
      hasMore: false,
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

// ===========================================================================
// IAN-450 — Shared record peek contract
// ===========================================================================

test.describe("IAN-450 shared record peek contract", () => {
  test("shared PeekPanel focuses its heading on initial open, steps with Previous/Next and J/K, ignores J/K in inputs, and restores focus on Escape, Close, and Browser Back", async ({ page }) => {
    await mockSession(page);
    await mockTrustCenter(page, [publishedDoc1]);
    await mockControls(page, [control1, control2, control3]);

    // Visit /controls directly for the interactive stepping, search-input, synthetic-click, and
    // Close checks; the Browser Back history check below starts cleanly from /trust-center -> /controls.
    await page.goto("/controls");
    const table = page.getByRole("table", { name: "Control definitions", exact: true });
    const row1Link = table.getByRole("link", { name: control1.title, exact: true });
    const row2Link = table.getByRole("link", { name: control2.title, exact: true });
    const row3Link = table.getByRole("link", { name: control3.title, exact: true });
    await expect(row1Link).toBeVisible();
    await markMounted(table, "controls-shared-peek");

    // Open row 1 via mouse click: heading receives focus immediately upon initial open (348-6).
    await row1Link.click();
    const row1Peek = page.getByRole("dialog", { name: control1.title });
    const row2Peek = page.getByRole("dialog", { name: control2.title });
    const row3Peek = page.getByRole("dialog", { name: control3.title });
    await expect(row1Peek).toBeVisible();
    await expect(row1Peek.getByRole("heading", { level: 2, name: control1.title })).toBeFocused();
    await expect(row1Peek).not.toHaveAttribute("aria-modal", "true");
    await expect(row1Link).toHaveAttribute("aria-current", "true");
    await expect(row1Peek.getByRole("button", { name: "Previous", exact: true })).toBeDisabled();
    await expect(row1Peek.getByRole("button", { name: "Next", exact: true })).toBeEnabled();

    // Step to row 2 via Next button; focus moves to the updated heading.
    await row1Peek.getByRole("button", { name: "Next", exact: true }).click();
    await page.mouse.move(0, 0);
    await expect(row2Peek).toBeVisible();
    await expect(row2Peek.getByRole("heading", { level: 2, name: control2.title })).toBeFocused();
    await expect(row2Link).toHaveAttribute("aria-current", "true");

    // Step back to row 1 via K shortcut; focus moves to updated heading.
    await page.keyboard.press("k");
    await expect(row1Peek).toBeVisible();
    await expect(row1Peek.getByRole("heading", { level: 2, name: control1.title })).toBeFocused();

    // Typing J inside the register's search input must not step the open peek.
    const searchBox = page.getByRole("searchbox", { name: "Search controls" });
    await searchBox.click();
    await searchBox.pressSequentially("j");
    await expect(searchBox).toHaveValue("j");
    await expect(row1Peek).toBeVisible();
    await expect(row2Peek).toHaveCount(0);
    await searchBox.fill("");
    await expect(row2Link).toBeVisible();

    // Clicking another row behind the non-modal peek switches directly without closing first.
    await row2Link.click();
    await expect(row2Peek).toBeVisible();
    await expect(row2Peek.getByRole("heading", { level: 2, name: control2.title })).toBeFocused();

    // Escape dismisses the peek, keeps the list mounted, and restores focus to the last-shown row link.
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await expect.poll(() => readMountToken(table)).toBe("controls-shared-peek");
    await expect(row2Link).toBeFocused();

    // Clicking a row link while `<table tabindex="-1">` holds focus (as in macOS WebKit) still
    // returns focus to the clicked row link on Escape, never the outer table.
    await table.evaluate((tableEl) => {
      (tableEl as HTMLElement).focus();
      const firstRowLink = tableEl.querySelector<HTMLAnchorElement>("tbody a[href]");
      firstRowLink?.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true, button: 0 }));
    });
    await expect(row1Peek).toBeVisible();
    await expect(row1Peek.getByRole("heading", { level: 2, name: control1.title })).toBeFocused();
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await expect.poll(() => readMountToken(table)).toBe("controls-shared-peek");
    await expect(row1Link).toBeFocused();

    // Open row 1 via Enter, press J twice to reach row 3 (Next disabled), then Escape: focus lands on row 3.
    await page.keyboard.press("Enter");
    await expect(row1Peek).toBeVisible();
    await expect(row1Peek.getByRole("heading", { level: 2, name: control1.title })).toBeFocused();
    await page.keyboard.press("j");
    await expect(row2Peek).toBeVisible();
    await expect(row2Peek.getByRole("heading", { level: 2, name: control2.title })).toBeFocused();
    await page.keyboard.press("j");
    await expect(row3Peek).toBeVisible();
    await expect(row3Peek.getByRole("heading", { level: 2, name: control3.title })).toBeFocused();
    await expect(row3Peek.getByRole("button", { name: "Next", exact: true })).toBeDisabled();
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await expect.poll(() => readMountToken(table)).toBe("controls-shared-peek");
    await expect(row3Link).toBeFocused();

    // Reopen row 3 via Enter, step K -> Next -> Previous to row 2, then Escape: focus lands on row 2.
    await page.keyboard.press("Enter");
    await expect(row3Peek).toBeVisible();
    await expect(row3Peek.getByRole("heading", { level: 2, name: control3.title })).toBeFocused();
    await page.keyboard.press("k");
    await expect(row2Peek).toBeVisible();
    await expect(row2Peek.getByRole("heading", { level: 2, name: control2.title })).toBeFocused();
    await row2Peek.getByRole("button", { name: "Next", exact: true }).click();
    await page.mouse.move(0, 0);
    await expect(row3Peek).toBeVisible();
    await expect(row3Peek.getByRole("heading", { level: 2, name: control3.title })).toBeFocused();
    await row3Peek.getByRole("button", { name: "Previous", exact: true }).click();
    await page.mouse.move(0, 0);
    await expect(row2Peek).toBeVisible();
    await expect(row2Peek.getByRole("heading", { level: 2, name: control2.title })).toBeFocused();
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await expect.poll(() => readMountToken(table)).toBe("controls-shared-peek");
    await expect(row2Link).toBeFocused();

    // Mouse open + Close button keeps the list mounted and restores focus to the opening row link.
    await row1Link.click();
    await expect(row1Peek).toBeVisible();
    await row1Peek.getByRole("button", { name: "Close", exact: true }).click();
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await expect.poll(() => readMountToken(table)).toBe("controls-shared-peek");
    await expect(row1Link).toBeFocused();

    // Browser Back after stepping closes the peek straight to the list, puts focus on the last-shown
    // row link, keeps the table mounted, and leaves no second history entry: start cleanly from a
    // prior view (`/trust-center` -> `/controls`) so one further Back leaves `/controls`.
    await page.goto("/trust-center");
    await expect(page.getByRole("heading", { level: 1, name: "Trust Center" })).toBeVisible();
    await page.goto("/controls");
    await expect(row1Link).toBeVisible();
    await markMounted(table, "controls-back-peek");

    await row1Link.click();
    await expect(row1Peek).toBeVisible();
    await page.keyboard.press("j");
    await expect(row2Peek).toBeVisible();
    await page.keyboard.press("j");
    await expect(row3Peek).toBeVisible();
    await expect(row3Peek.getByRole("heading", { level: 2, name: control3.title })).toBeFocused();
    await page.goBack();
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await expect(page).toHaveURL(/\/controls$/);
    await expect.poll(() => readMountToken(table)).toBe("controls-back-peek");
    await expect(row3Link).toBeFocused();
    await page.goBack();
    await expect(page).toHaveURL(/\/trust-center$/);
    await expect(page.getByRole("heading", { level: 1, name: "Trust Center" })).toBeVisible();
  });

  // Tagged @webkit because macOS WebKit focuses `<table tabindex="-1">` instead of the clicked
  // row `<a>` on pointer click, which only reproduces under WebKit's native mouse-focus behaviour.
  test("WebKit mouse click on a register row link returns focus to that link on Escape", { tag: "@webkit" }, async ({ page }) => {
    await mockSession(page);
    await mockControls(page, [control1, control2]);

    await page.goto("/controls");
    const table = page.getByRole("table", { name: "Control definitions", exact: true });
    const row1Link = table.getByRole("link", { name: control1.title, exact: true });
    await expect(row1Link).toBeVisible();

    await row1Link.click();
    const row1Peek = page.getByRole("dialog", { name: control1.title });
    await expect(row1Peek).toBeVisible();
    await expect(row1Peek.getByRole("heading", { level: 2, name: control1.title })).toBeFocused();

    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await expect(row1Link).toBeFocused();
  });

  test("PeekPanel hands focus cleanly to FormDrawer, preserves filter focus, and falls back off body when rows disappear or opener is null", async ({ page }) => {
    await mockSession(page);
    await mockControls(page);

    // 1. Controls: ControlPeek -> Request evidence (modal FormDrawer) -> Cancel -> ControlPeek -> Escape.
    await page.goto("/controls");
    const controlTable = page.getByRole("table", { name: "Control definitions", exact: true });
    const controlLink = controlTable.getByRole("link", { name: control1.title, exact: true });
    await controlLink.click();
    const controlPeek = page.getByRole("dialog", { name: control1.title });
    await expect(controlPeek).toBeVisible();

    await controlPeek.getByRole("button", { name: `Actions for ${control1.title}`, exact: true }).click();
    await page.getByRole("menuitem", { name: "Request evidence", exact: true }).click();
    const requestDrawer = page.getByRole("dialog", { name: "Request evidence" });
    await expect(requestDrawer).toBeVisible();
    await expect(requestDrawer).toHaveAttribute("aria-modal", "true");
    await expect(controlPeek).toHaveCount(0);

    // Focus stays inside the modal FormDrawer and is never stolen back to the row link.
    await expect.poll(() => requestDrawer.evaluate((el) => el.contains(document.activeElement))).toBe(true);
    await expect(controlLink).not.toBeFocused();

    const cancelRequest = requestDrawer.getByRole("button", { name: "Cancel", exact: true });
    await cancelRequest.focus();
    await page.keyboard.press("j");
    await expect(requestDrawer).toBeVisible();
    expect(new URL(page.url()).searchParams.get("peek")).toBe("control:12");

    await cancelRequest.click();
    await expect(requestDrawer).toHaveCount(0);
    await expect(controlPeek).toBeVisible();
    await expect.poll(() => controlPeek.evaluate((el) => el.contains(document.activeElement))).toBe(true);
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await expect(controlLink).toBeFocused();

    // 2. Guard: closing the peek while the user has focused a filter control never steals focus from it.
    await controlLink.click();
    await expect(controlPeek).toBeVisible();
    const searchBox = page.getByRole("searchbox", { name: "Search controls" });
    await searchBox.click();
    await expect(searchBox).toBeFocused();
    await page.goBack();
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await expect(searchBox).toBeFocused();

    // 3. Filtering out all rows behind an open peek unmounts `<RegisterTable>` for `<EmptyState>`;
    //    closing the peek falls back to the empty-state action button rather than `document.body`.
    await controlLink.click();
    await expect(controlPeek).toBeVisible();
    await searchBox.fill("no-such-control");
    const clearFiltersButton = page.getByRole("button", { name: "Clear filters", exact: true });
    await expect(clearFiltersButton).toBeVisible();
    await expect(controlTable).toHaveCount(0);
    await controlPeek.getByRole("heading", { level: 2, name: control1.title }).focus();
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await expect(clearFiltersButton).toBeFocused();

    // 4. Deep-linking to an unavailable control leaves `opener` null; closing falls back to the first
    //    live row link on `/controls` instead of leaving focus on `document.body`.
    await page.goto("/controls?peek=control:999");
    const unavailablePeek = page.getByRole("dialog", { name: "Control", exact: true });
    await expect(unavailablePeek).toBeVisible();
    await expect(unavailablePeek.getByRole("heading", { level: 2, name: "Control", exact: true })).toBeFocused();
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await expect(controlLink).toBeFocused();

    // 5. Trust Center withdrawal removes Row 1 -> Escape moves focus to Row 2; withdrawing the last
    //    published document unmounts `<RegisterTable>` -> Escape moves focus to `Show all`, not `body`.
    const secondPublished: TrustCenterDocument = {
      ...publishedDoc2,
      status: "published",
      withdrawnAt: null,
      withdrawnBy: null,
      access: "public",
      downloadCount: 0,
    };
    let docs: TrustCenterDocument[] = [publishedDoc1, secondPublished];
    await page.route(/\/api\/trust-center(?:\?|$)/, (route) =>
      route.fulfill({
        json: {
          access: operator,
          documentStorageAvailable: true,
          settings: {
            slug: operator.workspaceId,
            publicUrl: `http://127.0.0.1:3000/trust/${operator.workspaceId}`,
            title: "Trust Center",
            summary: null,
            subprocessorsEnabled: false,
            updatedAt: null,
            updatedBy: null,
            frameworksEnabled: false,
            ndaText: null,
            ndaVersion: null,
            accessDays: 30,
            contactEmail: null,
            privacyUrl: null,
            links: [],
            autoApproveDomains: [],
            ndaExempt: [],
            brandAccent: null,
            faviconUrl: null,
            faqs: [],
            customDomain: null,
          },
          documents: docs,
          publishedCount: docs.filter((doc) => doc.status === "published").length,
          withdrawnCount: docs.filter((doc) => doc.status === "withdrawn").length,
          subprocessors: [],
          frameworks: [],
          pendingRequestCount: 0,
          emailAvailable: false,
        } satisfies TrustCenterOverview,
      }));
    await page.route(`**/api/trust-center/documents/${publishedDoc1.id}/withdraw`, (route) => {
      const withdrawn: TrustCenterDocument = {
        ...publishedDoc1,
        status: "withdrawn",
        withdrawnAt: "2026-12-06T12:00:00Z",
        withdrawnBy: priya,
        access: "public",
        downloadCount: 0,
      };
      docs = docs.map((doc) => (doc.id === publishedDoc1.id ? withdrawn : doc));
      return route.fulfill({ status: 200, json: { access: operator, document: withdrawn } });
    });
    await page.route(`**/api/trust-center/documents/${secondPublished.id}/withdraw`, (route) => {
      const withdrawn: TrustCenterDocument = {
        ...secondPublished,
        status: "withdrawn",
        withdrawnAt: "2026-12-06T12:05:00Z",
        withdrawnBy: priya,
        access: "public",
        downloadCount: 0,
      };
      docs = docs.map((doc) => (doc.id === secondPublished.id ? withdrawn : doc));
      return route.fulfill({ status: 200, json: { access: operator, document: withdrawn } });
    });

    await page.goto("/trust-center?status=published");
    const trustTable = page.getByRole("table", { name: "Trust Center documents", exact: true });
    const firstDocLink = trustTable.getByRole("link", { name: publishedDoc1.publicTitle, exact: true });
    const secondDocLink = trustTable.getByRole("link", { name: secondPublished.publicTitle, exact: true });
    await firstDocLink.click();
    const docPeek = page.getByRole("dialog", { name: publishedDoc1.publicTitle });
    await expect(docPeek).toBeVisible();

    await docPeek.getByRole("button", { name: `More actions for ${publishedDoc1.publicTitle}`, exact: true }).click();
    await page.getByRole("menuitem", { name: "Withdraw document", exact: true }).click();
    const withdrawDialog = page.getByRole("alertdialog", { name: `Withdraw ${publishedDoc1.publicTitle}?` });
    await withdrawDialog.getByRole("button", { name: "Withdraw document", exact: true }).click();
    await expect(withdrawDialog).toHaveCount(0);
    await expect(firstDocLink).toHaveCount(0);
    await expect(secondDocLink).toBeVisible();

    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await expect(secondDocLink).toBeFocused();

    await secondDocLink.click();
    const secondDocPeek = page.getByRole("dialog", { name: secondPublished.publicTitle });
    await expect(secondDocPeek).toBeVisible();
    await secondDocPeek.getByRole("button", { name: `More actions for ${secondPublished.publicTitle}`, exact: true }).click();
    await page.getByRole("menuitem", { name: "Withdraw document", exact: true }).click();
    const withdrawSecondDialog = page.getByRole("alertdialog", { name: `Withdraw ${secondPublished.publicTitle}?` });
    await withdrawSecondDialog.getByRole("button", { name: "Withdraw document", exact: true }).click();
    await expect(withdrawSecondDialog).toHaveCount(0);
    await expect(trustTable).toHaveCount(0);
    const showAllButton = page.getByRole("button", { name: "Show all", exact: true });
    await expect(showAllButton).toBeVisible();

    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await expect(showAllButton).toBeFocused();
  });

  test("J and K shortcuts are ignored while a filter listbox, header MoreMenu, modal dialog, contenteditable, or IME composition is active", async ({ page }) => {
    await mockSession(page);
    await mockControls(page);
    const secondPublished: TrustCenterDocument = {
      ...publishedDoc2,
      status: "published",
      withdrawnAt: null,
      withdrawnBy: null,
      access: "public",
      downloadCount: 0,
    };
    await mockTrustCenter(page, [publishedDoc1, secondPublished]);

    // 1. Open toolbar filter Selector behind a non-modal peek on /controls (348-1):
    // J/K must be ignored even when focus sits outside the listbox on document.body.
    await page.goto("/controls");
    const controlsTable = page.getByRole("table", { name: "Control definitions", exact: true });
    await controlsTable.getByRole("link", { name: control1.title, exact: true }).click();
    const control1Peek = page.getByRole("dialog", { name: control1.title });
    const control2Peek = page.getByRole("dialog", { name: control2.title });
    await expect(control1Peek).toBeVisible();

    const ownerFilter = page.getByRole("combobox", { name: "Owner" });
    await ownerFilter.click();
    await expect(page.getByRole("listbox")).toBeVisible();
    await page.evaluate(() => {
      if (document.activeElement instanceof HTMLElement) document.activeElement.blur();
    });
    await page.keyboard.press("j");
    expect(new URL(page.url()).searchParams.get("peek")).toBe("control:12");
    await expect(control1Peek).toBeVisible();
    await expect(control2Peek).toHaveCount(0);

    // Dismissing the listbox restores normal J stepping.
    await control1Peek.getByRole("heading", { level: 2, name: control1.title }).click();
    await expect(page.getByRole("listbox")).toHaveCount(0);
    await expect(control1Peek).toBeVisible();
    await page.keyboard.press("j");
    await expect(control2Peek).toBeVisible();
    expect(new URL(page.url()).searchParams.get("peek")).toBe("control:14");

    // 2. isContentEditable (plaintext-only) and IME event.isComposing suppress J/K (348-1).
    await page.evaluate(() => {
      const editable = document.createElement("div");
      editable.setAttribute("contenteditable", "plaintext-only");
      document.body.appendChild(editable);
      editable.focus();
      editable.dispatchEvent(new KeyboardEvent("keydown", { key: "k", bubbles: true, cancelable: true }));
      editable.remove();
      window.dispatchEvent(new KeyboardEvent("keydown", { key: "k", isComposing: true, bubbles: true, cancelable: true }));
    });
    expect(new URL(page.url()).searchParams.get("peek")).toBe("control:14");
    await expect(control2Peek).toBeVisible();

    // 3. Peek header MoreMenu (without manual item focus) and modal ConfirmDialog suppress J/K.
    await page.goto("/trust-center");
    const trustTable = page.getByRole("table", { name: "Trust Center documents", exact: true });
    await trustTable.getByRole("link", { name: publishedDoc1.publicTitle, exact: true }).click();
    const firstPeek = page.getByRole("dialog", { name: publishedDoc1.publicTitle });
    const secondPeek = page.getByRole("dialog", { name: secondPublished.publicTitle });
    await expect(firstPeek).toBeVisible();

    await firstPeek.getByRole("button", { name: `More actions for ${publishedDoc1.publicTitle}`, exact: true }).click();
    const withdrawItem = page.getByRole("menuitem", { name: "Withdraw document", exact: true });
    await expect(withdrawItem).toBeVisible();
    await page.keyboard.press("j");
    expect(new URL(page.url()).searchParams.get("document")).toBe(publishedDoc1.id);
    await expect(secondPeek).toHaveCount(0);

    await withdrawItem.click();
    const confirmDialog = page.getByRole("alertdialog", { name: `Withdraw ${publishedDoc1.publicTitle}?` });
    await expect(confirmDialog).toBeVisible();
    const cancelButton = confirmDialog.getByRole("button", { name: "Cancel", exact: true });
    await cancelButton.focus();
    await page.keyboard.press("j");
    await expect(confirmDialog).toBeVisible();
    expect(new URL(page.url()).searchParams.get("document")).toBe(publishedDoc1.id);

    await cancelButton.click();
    await expect(confirmDialog).toHaveCount(0);
    await page.keyboard.press("j");
    await expect(secondPeek).toBeVisible();
    expect(new URL(page.url()).searchParams.get("document")).toBe(secondPublished.id);
  });

  test("always-mounted peeks and row MoreMenu openers restore focus cleanly across repeated Close and Escape cycles", async ({ page }) => {
    await mockSession(page);
    await mockProgramScope(page);
    await mockTrustCenter(page);

    // 1. Always-mounted ScopeEntryDetail restores focus across repeated Close cycles and row switches.
    await page.goto("/program-scope");
    const scopeTable = page.getByRole("table", { name: "Scope entries", exact: true });
    const firstScopeLink = scopeTable.getByRole("link", { name: scopeEntry1.name, exact: true });
    const secondScopeLink = scopeTable.getByRole("link", { name: scopeEntry2.name, exact: true });
    await expect(firstScopeLink).toBeVisible();
    await markMounted(scopeTable, "always-mounted-scope");

    for (const cycle of [1, 2] as const) {
      await firstScopeLink.click();
      const peek = page.getByRole("dialog", { name: scopeEntry1.name });
      await expect(peek, `cycle ${cycle}: peek open`).toBeVisible();
      await peek.getByRole("button", { name: "Back to Program scope", exact: true }).click();
      await expect(overlaysOverSettings(page)).toHaveCount(0);
      await expect.poll(() => readMountToken(scopeTable)).toBe("always-mounted-scope");
      await expect(firstScopeLink).toBeFocused();
    }

    await secondScopeLink.click();
    const secondScopePeek = page.getByRole("dialog", { name: scopeEntry2.name });
    await expect(secondScopePeek).toBeVisible();
    await secondScopePeek.getByRole("button", { name: "Back to Program scope", exact: true }).click();
    await expect(overlaysOverSettings(page)).toHaveCount(0);
    await expect(secondScopeLink).toBeFocused();

    // 2. Row MoreMenu -> View details restores focus to the row opener for mouse and keyboard opens.
    await page.goto("/trust-center");
    const trustTable = page.getByRole("table", { name: "Trust Center documents", exact: true });
    const rowLink = trustTable.getByRole("link", { name: publishedDoc1.publicTitle, exact: true });
    const actionsButton = page.getByRole("button", { name: `Actions for ${publishedDoc1.publicTitle}`, exact: true });
    await expect(rowLink).toBeVisible();

    await actionsButton.click();
    await page.getByRole("menuitem", { name: "View details", exact: true }).click();
    const peek = page.getByRole("dialog", { name: publishedDoc1.publicTitle });
    await expect(peek).toBeVisible();
    await expect(rowLink).toHaveAttribute("aria-current", "true");
    await page.mouse.move(0, 0);
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await expect(actionsButton).toBeFocused();

    await actionsButton.focus();
    await page.keyboard.press("Enter");
    const viewDetailsItem = page.getByRole("menuitem", { name: "View details", exact: true });
    await expect(viewDetailsItem).toBeVisible();
    await viewDetailsItem.focus();
    await page.keyboard.press("Enter");
    await expect(peek).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await expect.poll(() =>
      rowLink.evaluate((link) => {
        const row = link.closest("tr");
        const active = document.activeElement;
        return row !== null && active instanceof HTMLElement && row.contains(active) && active.matches("a, button");
      }),
    ).toBe(true);
  });

  test("opening a peek before RegisterTable mounts or returning from a full record restores focus to the row link on Escape", async ({ page }) => {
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

    // 1. Direct deep-link while GET /api/changes is delayed: PeekPanel mounts before RegisterTable.
    await page.goto("/changes?peek=change%3A102");
    const peek = page.getByRole("dialog", { name: change1.title });
    const table = page.getByRole("table", { name: "Change records", exact: true });
    await expect(peek).toBeVisible();
    await expect(table).toHaveCount(0);

    releaseList();
    const firstLink = table.getByRole("link", { name: change1.title, exact: true });
    await expect(firstLink).toBeVisible();
    await expect(firstLink).toHaveAttribute("aria-current", "true");
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await expect(firstLink).toBeFocused();

    // 2. Open full record -> Back -> Escape restores focus to the row link.
    await firstLink.click();
    await expect(peek).toBeVisible();
    await peek.getByRole("link", { name: "Open full record", exact: true }).click();
    await expect(page).toHaveURL(/\/changes\/102/);
    await expect(page.getByRole("heading", { name: change1.title, level: 1 })).toBeVisible();

    await page.goBack();
    await expect(peek).toBeVisible();
    await expect(firstLink).toHaveAttribute("aria-current", "true");
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await expect(firstLink).toBeFocused();
  });
});

// ===========================================================================
// IAN-468 — Peek history unwind (edge cases, param shapes, normalization & filter change)
// ===========================================================================

test.describe("IAN-468 peek history unwind", () => {
  test("deep-links, cross-page arrivals, full-record Back returns, and rapid double-Escape handle history safely", async ({ page, context }) => {
    await mockSession(page);
    await mockControls(page);
    await mockTestCatalog(page);

    const testsTable = page.getByRole("table", { name: "Failed", exact: true });
    const firstLink = testsTable.getByRole("link", { name: "Change approval", exact: true });
    const testPeek = page.getByRole("dialog", { name: "Change approval" });

    // Case 7: Rapid double-Escape stays on /tests and leaves 1 Back to /controls.
    await page.goto("/controls");
    await expect(page.getByRole("heading", { name: "Controls", exact: true, level: 1 })).toBeVisible();
    await page.goto("/tests");
    await expect(firstLink).toBeVisible();
    await firstLink.click();
    await expect(testPeek).toBeVisible();
    await expect(testPeek.getByRole("heading", { level: 2, name: "Change approval" })).toBeFocused();
    await Promise.all([
      page.keyboard.press("Escape"),
      page.keyboard.press("Escape"),
    ]);
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await expect(page).toHaveURL(/\/tests$/);
    await page.goBack();
    await expect(page).toHaveURL(/\/controls$/);

    // Case 4: Fresh tab direct deep-link falls back to replace on Escape and Close without leaving the list.
    const freshPage = await context.newPage();
    try {
      await mockSession(freshPage);
      await mockTestCatalog(freshPage);
      await freshPage.goto("/tests?peek=test%3Agithub.change-approval");
      const deepPeek = freshPage.getByRole("dialog", { name: "Change approval" });
      await expect(deepPeek).toBeVisible();
      await freshPage.keyboard.press("Escape");
      await expect(freshPage.getByRole("dialog")).toHaveCount(0);
      await expect(freshPage).toHaveURL(/\/tests$/);

      await freshPage.goto("/tests?peek=test%3Agithub.change-approval");
      await expect(deepPeek).toBeVisible();
      await deepPeek.getByRole("button", { name: "Close", exact: true }).click();
      await expect(freshPage.getByRole("dialog")).toHaveCount(0);
      await expect(freshPage).toHaveURL(/\/tests$/);
    } finally {
      await freshPage.close();
    }

    // Case 5: Cross-page arrival (/controls -> deep-link) replaces on Escape, then 1 Back returns to /controls.
    await page.goto("/tests?peek=test%3Agithub.change-approval");
    await expect(testPeek).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await expect(page).toHaveURL(/\/tests$/);
    await page.goBack();
    await expect(page).toHaveURL(/\/controls$/);

    // Case 6: /controls -> /tests -> Peek -> Open full record -> Back -> Escape -> 1 Back returns to /controls.
    await page.goto("/tests");
    await firstLink.click();
    await expect(testPeek).toBeVisible();
    await testPeek.getByRole("link", { name: "Open full record", exact: true }).click();
    await expect(page).toHaveURL(/\/tests\?rule=github\.change-approval/);
    await page.goBack();
    await expect(testPeek).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await expect(page).toHaveURL(/\/tests$/);
    await page.goBack();
    await expect(page).toHaveURL(/\/controls$/);
  });

  test("unwind works cleanly for every distinct peek parameter shape (entry, document, finding)", async ({ page }) => {
    await mockSession(page);
    await mockConnectorCoverage(page);
    await mockProgramScope(page);
    await mockTrustCenter(page);
    await mockProwlerScanFindings(page);

    const representatives = [
      {
        label: "program-scope (entry)",
        url: "/settings/program-scope",
        listUrlPattern: /\/settings\/program-scope$/,
        tableName: "Scope entries",
        title: scopeEntry1.name,
        dismiss: "escape" as const,
      },
      {
        label: "trust-center (document)",
        url: "/trust-center",
        listUrlPattern: /\/trust-center$/,
        tableName: "Trust Center documents",
        title: publishedDoc1.publicTitle,
        dismiss: "close" as const,
      },
      {
        label: "prowler-scans (finding)",
        url: "/connectors/prowler-scans/77",
        listUrlPattern: /\/connectors\/prowler-scans\/77$/,
        tableName: "Findings",
        title: prowlerFinding1.checkTitle,
        dismiss: "escape" as const,
      },
    ];

    await page.goto("/connector-coverage");
    await expect(page.getByRole("heading", { name: "Connectors", exact: true, level: 1 })).toBeVisible();

    for (const rep of representatives) {
      await page.goto(rep.url);
      const table = page.getByRole("table", { name: rep.tableName, exact: true });
      const rowLink = table.getByRole("link", { name: rep.title, exact: true });
      await expect(rowLink, `${rep.label}: row link visible`).toBeVisible();
      await markMounted(table, `shape-${rep.label}`);

      await rowLink.click();
      const peek = page.getByRole("dialog", { name: rep.title });
      await expect(peek, `${rep.label}: peek open`).toBeVisible();

      if (rep.dismiss === "escape") {
        // As a keyboard user would: Escape once the peek has taken focus, not while it is still being drawn.
        await expect.poll(() => peek.evaluate((el) => el.contains(document.activeElement)), `${rep.label}: peek focused`).toBe(true);
        await page.keyboard.press("Escape");
      } else {
        await peek.getByRole("button", { name: "Close", exact: true }).click();
      }
      await expect(overlaysOverSettings(page), `${rep.label}: peek closed`).toHaveCount(0);
      await expect(page, `${rep.label}: returned to list URL`).toHaveURL(rep.listUrlPattern);
      await expect.poll(() => readMountToken(table)).toBe(`shape-${rep.label}`);
      await expect(rowLink, `${rep.label}: focus returned to opening link`).toBeFocused();

      await page.goBack();
      await expect(page, `${rep.label}: 1 Back returns to prior view`).toHaveURL(/\/connectors\/coverage$/);
    }
  });

  test("Escape from the Settings list behind an open peek never closes Settings under the peek", async ({ page }) => {
    await mockSession(page);
    await mockProgramScope(page);

    await page.goto("/settings/program-scope");
    const settings = page.getByRole("dialog", { name: "Settings", exact: true });
    const rowLink = page.getByRole("table", { name: "Scope entries", exact: true })
      .getByRole("link", { name: scopeEntry1.name, exact: true });
    await rowLink.click();
    await expect(page.getByRole("dialog", { name: scopeEntry1.name })).toBeVisible();

    // The list beside the peek stays usable; Escape pressed there must not reach Settings while a peek is over it.
    await rowLink.focus();
    await page.keyboard.press("Escape");
    await expect(settings).toBeVisible();
    await expect(page).toHaveURL(/\/settings\/program-scope(?:\?|$)/);
  });

  test("normalizes reordered, default, multi-value, and cursor-implied params and keeps filters changed while a peek is open", async ({ page }) => {
    await mockSession(page);
    await mockConnectorCoverage(page);
    await mockControls(page, [control1, { ...control2, ownerMemberId: priya.id, owner: priya }]);
    await mockVendors(page);
    await mockTestCatalog(page);
    await mockChanges(page);

    const normalizedCases = [
      {
        label: "controls-reordered",
        url: "/controls?owner=priya-shah&q=jobs",
        tableName: "Control definitions",
        title: control1.title,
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
        tableName: "Failed",
        title: "Change approval",
      },
      {
        label: "changes-cursor-implied-page-2",
        url: "/changes?after=42",
        tableName: "Change records",
        title: change1.title,
      },
    ] as const;

    await page.goto("/connector-coverage");
    await expect(page.getByRole("heading", { name: "Connectors", exact: true, level: 1 })).toBeVisible();

    for (const item of normalizedCases) {
      await page.goto(item.url);
      const table = page.getByRole("table", { name: item.tableName, exact: true });
      const rowLink = table.getByRole("link", { name: item.title, exact: true });
      await expect(rowLink, `${item.label}: row link visible`).toBeVisible();
      await markMounted(table, `norm-${item.label}`);

      await rowLink.click();
      await expect(page.getByRole("dialog", { name: item.title }), `${item.label}: peek open`).toBeVisible();
      await page.keyboard.press("Escape");
      await expect(page.getByRole("dialog"), `${item.label}: peek closed`).toHaveCount(0);
      await expect.poll(() => readMountToken(table)).toBe(`norm-${item.label}`);
      await expect(rowLink, `${item.label}: focus returned`).toBeFocused();

      await page.goBack();
      await expect(page, `${item.label}: 1 Back returns to prior view`).toHaveURL(/\/connectors\/coverage$/);
    }

    // Changed-filter-while-open fallback (348-7):
    // Open a peek from an unfiltered register, change a filter while the peek is open,
    // close with Escape, and verify the filtered URL stays via replace instead of unwinding.
    await page.goto("/controls");
    const controlsTable = page.getByRole("table", { name: "Control definitions", exact: true });
    const controlLink = controlsTable.getByRole("link", { name: control1.title, exact: true });
    await expect(controlLink).toBeVisible();

    await controlLink.click();
    const peek = page.getByRole("dialog", { name: control1.title });
    await expect(peek).toBeVisible();

    await page.getByRole("combobox", { name: "Owner" }).click();
    await page.getByRole("option", { name: "Priya Shah", exact: true }).click();
    await expect(page).toHaveURL((url) =>
      url.pathname === "/controls"
      && url.searchParams.get("owner") === "priya-shah"
      && url.searchParams.get("peek") === "control:12",
    );
    await expect(peek).toBeVisible();

    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await expect(page).toHaveURL((url) =>
      url.pathname === "/controls"
      && url.searchParams.get("owner") === "priya-shah"
      && !url.searchParams.has("peek"),
    );

    // Direct peekHistory contract for iso27001-isms (355-40):
    // strips entry, snapshot, and risk peek params and normalizes default section=overview.
    expect(listSearchWithoutPeek("?view=iso27001-isms&section=soa&version=1&entry=A.7.1")).toEqual({
      hasPeek: true,
      listSearch: "?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022&section=soa&version=1",
    });
    expect(listSearchWithoutPeek("?view=iso27001-isms&section=risks&snapshot=10")).toEqual({
      hasPeek: true,
      listSearch: "?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022&section=risks",
    });
    expect(listSearchWithoutPeek("?view=iso27001-isms&section=traceability&risk=1&engagementId=eng-1")).toEqual({
      hasPeek: true,
      listSearch: "?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022&section=traceability&engagementId=eng-1",
    });
    expect(listSearchWithoutPeek("?view=iso27001-isms&section=soa")).toEqual({
      hasPeek: false,
      listSearch: "?view=iso27001-isms&section=soa",
    });
    expect(normalizedSearchKey("?view=iso27001-isms&section=overview")).toBe(
      normalizedSearchKey("?view=iso27001-isms"),
    );
    expect(normalizedSearchKey("?view=iso27001-isms&section=overview")).toBe(
      "pack=shipped%2Fiso-iec-27001%2F2022&view=frameworks",
    );
    expect(normalizedSearchKey("?view=iso27001-isms&section=soa")).toBe(
      "pack=shipped%2Fiso-iec-27001%2F2022&section=soa&view=frameworks",
    );
  });
});
