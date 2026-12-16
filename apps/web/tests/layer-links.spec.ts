import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import type {
  Iso27001IsmsReadinessResponse,
  Iso27001SoaDetail,
  Iso27001SoaEntry,
  Iso27001SoaHeader,
} from "../src/iso27001-isms/transport";
import type { MyWork, WorkGroup, WorkItem } from "../src/my-work/transport";
import { ANNEX_A_CODES } from "../src/risk-register/transport";
import type { TrustCenterDocument, TrustCenterOverview } from "../src/trust-center/types";
import { person } from "./support/people";
import { previewFramework } from "./support/frameworkCatalogue";
import { notifications, PROMPT_TOAST_DISMISS_MS } from "./support/toast";

type Pack = components["schemas"]["PackSummary"];
type SetupCheck = components["schemas"]["SetupCheck"];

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

const control: Control = {
  id: "12",
  title: "Approve production releases",
  objective: "Every production deployment receives independent peer approval.",
  scope: "Production repositories",
  ownerMemberId: priya.id,
  ownerActive: true,
  owner: priya,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-03-01",
  reviewIntervalMonths: 12,
  reviewDueOn: "2027-03-01",
  reviewState: "overdue",
  freshness: { state: "current", date: "2026-12-01" },
  evidenceCadence: "continuous_automated",
  createdByMemberId: priya.id,
  createdAt: "2026-03-01T09:00:00Z",
  revision: 2,
  revisedByMemberId: priya.id,
  revisedBy: priya,
  revisedAt: "2026-06-01T09:00:00Z",
};

const publishedDoc: TrustCenterDocument = {
  id: "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
  documentId: "42",
  documentTitle: "SOC 2 Type II Report",
  documentVersion: 2,
  fileName: "soc2-type-ii-2026.pdf",
  contentType: "application/pdf",
  sizeBytes: 245760,
  digest: `sha256:${"ab".repeat(32)}`,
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

async function setWindowMarker(page: Page, value: string) {
  await page.evaluate((marker) => {
    (window as Window & { __layerNavMarker?: string }).__layerNavMarker = marker;
  }, value);
}

function readWindowMarker(page: Page) {
  return page.evaluate(() => (window as Window & { __layerNavMarker?: string }).__layerNavMarker);
}

async function mockSession(page: Page) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/example/roster", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
}

async function mockControlWorkspace(page: Page) {
  await mockSession(page);
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        memberIds: [priya.id],
        members: [{ memberId: priya.id, displayName: priya.displayName }],
        nextAfter: null,
      },
    }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, controls: [control], nextBefore: null, hasMore: false, owners: [priya] } }));
  await page.route("**/api/controls/12/revisions*", (route) =>
    route.fulfill({ json: { access: operator, revisions: [control], nextBefore: null } }));
  await page.route("**/api/controls/12/policies*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/controls/12/scope-links*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/controls/12/evidence-items/library-changes*", (route) =>
    route.fulfill({ json: { access: operator, version: 1, changes: [] } }));
  await page.route("**/api/controls/12/evidence-items*", (route) =>
    route.fulfill({ json: { access: operator, items: [], nextAfter: null } }));
  await page.route("**/api/controls/12/evidence-links*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/controls/12/evidence-requests*", (route) =>
    route.fulfill({ json: { access: operator, requests: [], nextBefore: null } }));
  await page.route("**/api/controls/12/manual-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], nextBefore: null } }));
  await page.route("**/api/controls/12/document-pins*", (route) =>
    route.fulfill({ json: { access: operator, pins: [], nextBefore: null } }));
  await page.route("**/api/controls/12/prowler-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], configuredAccountId: null, nextBefore: null } }));
  await page.route("**/api/controls/12/prowler-findings*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        controlId: "12",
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
    }));
  await page.route("**/api/controls/12/reviews", (route) =>
    route.fulfill({
      json: {
        access: operator,
        reviews: [],
        nextBefore: null,
        schedule: { intervalMonths: 12, dueOn: "2027-03-01", state: null, revision: control.revision, intervalMonthsMax: 12 },
      },
    }));
  await page.route("**/api/remediations?*", (route) => route.fulfill({ json: { tasks: [] } }));
}

test("control peek Open full record navigates inside the app while modified clicks open a new tab", async ({ page, context }) => {
  await mockControlWorkspace(page);
  await page.goto("/controls");
  await page.getByRole("table", { name: "Control definitions", exact: true })
    .getByRole("link", { name: control.title, exact: true })
    .click();

  const peek = page.getByRole("dialog", { name: control.title });
  const openFull = peek.getByRole("link", { name: "Open full record", exact: true });
  await expect(openFull).toBeVisible();
  await expect(openFull).toHaveAttribute("href", "/controls/12");

  await setWindowMarker(page, "control-peek");

  // Modified click opens a new tab without navigating or reloading the current tab.
  const [newPage] = await Promise.all([
    context.waitForEvent("page"),
    openFull.click({ modifiers: ["ControlOrMeta"] }),
  ]);
  await expect(newPage).toHaveURL(/\/controls\/12(?:\?|$)/);
  await newPage.close();
  await expect(page).toHaveURL(/\/controls\?peek=control%3A12$|\/controls\?peek=control:12$/);
  await expect(peek).toBeVisible();
  expect(await readWindowMarker(page)).toBe("control-peek");

  // Every browser-modified or non-primary click is left alone (never prevented by the router).
  for (const init of [
    { metaKey: true },
    { ctrlKey: true },
    { shiftKey: true },
    { altKey: true },
    { button: 1 },
  ] as const) {
    const prevented = await openFull.evaluate((anchor, options) => {
      let preventedByApp = false;
      window.addEventListener("click", (event) => {
        preventedByApp = event.defaultPrevented;
        event.preventDefault();
      }, { once: true });
      anchor.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true, button: 0, ...options }));
      return preventedByApp;
    }, init);
    expect(prevented, JSON.stringify(init)).toBe(false);
    await expect(peek).toBeVisible();
  }

  // Plain click routes inside the app without reloading the document.
  await openFull.click();
  await expect(page).toHaveURL(/\/controls\/12(?:\?|$)/);
  await expect(page.getByRole("heading", { level: 1, name: control.title })).toBeVisible();
  expect(await readWindowMarker(page)).toBe("control-peek");
});

test("drawer and peek links navigate inside the app while API download links keep browser default", async ({ page }) => {
  await mockSession(page);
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
    documents: [publishedDoc],
    publishedCount: 1,
    withdrawnCount: 0,
    subprocessors: [],
    frameworks: [],
    pendingRequestCount: 0,
    emailAvailable: false,
  };
  await page.route(/\/api\/trust-center(?:\?|$)/, (route) => route.fulfill({ json: overview }));
  await page.route(/\/api\/documents(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, documents: [], total: 0, nextBefore: null, limits: { maxBytes: 8388608, contentTypes: ["application/pdf"] } } }));
  await page.route("**/api/documents/42", (route) =>
    route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route(/\/api\/checks(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, checks: [] } }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: { access: operator, memberIds: [priya.id], members: [{ memberId: priya.id, displayName: priya.displayName }], nextAfter: null } }));

  // 1. Link inside a FormDrawer routes in-app.
  await page.goto("/trust-center");
  await page.getByRole("button", { name: "Publish document", exact: true }).click();
  const formDrawer = page.getByRole("dialog", { name: "Publish document" });
  const openDocs = formDrawer.getByRole("link", { name: "Open Evidence documents", exact: true });
  await expect(openDocs).toBeVisible();

  await setWindowMarker(page, "form-drawer");
  await openDocs.click();
  await expect(page).toHaveURL(/\/evidence\?section=documents$/);
  expect(await readWindowMarker(page)).toBe("form-drawer");

  // 2. Peek keeps /api/ download link as browser default while routing its in-app link.
  await page.goto(`/trust-center?document=${publishedDoc.id}`);
  const peek = page.getByRole("dialog", { name: publishedDoc.publicTitle });
  const downloadLink = peek.getByRole("link", { name: "Download public copy", exact: true });
  await expect(downloadLink).toBeVisible();
  const downloadPrevented = await downloadLink.evaluate((anchor) => {
    let preventedByApp = false;
    window.addEventListener("click", (event) => {
      preventedByApp = event.defaultPrevented;
      event.preventDefault();
    }, { once: true });
    anchor.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true, button: 0 }));
    return preventedByApp;
  });
  expect(downloadPrevented).toBe(false);

  await setWindowMarker(page, "published-peek");
  await peek.getByRole("link", { name: "Open in Evidence", exact: true }).click();
  await expect(page).toHaveURL(/\/evidence\?section=documents&document=42$/);
  expect(await readWindowMarker(page)).toBe("published-peek");
});

test("dirty FormDrawer discard-link completes in-app navigation without snapping back", async ({ page }) => {
  await mockControlWorkspace(page);

  const isoPack: Pack = {
    origin: "shipped",
    framework: "iso-iec-27001",
    edition: "2022",
    name: "ISO/IEC 27001",
    sourceNote: "Identifiers only.",
    licenceNote: "Titles are paraphrased.",
    requirementCount: 100,
    mappedRequirementCount: 1,
    active: true,
    activation: { active: true, recordedByMemberId: operator.memberId, recordedAt: "2026-12-01T00:00:00Z" },
    recorded: { recordedByMemberId: operator.memberId, recordedAt: "2026-12-01T00:00:00Z" },
  };
  const soaEntries: Iso27001SoaEntry[] = ANNEX_A_CODES.map((code, index) => ({
    annexACode: code,
    annexATitle: code === "A.8.32" ? "Change management" : `Control ${code}`,
    domain: code.split(".").slice(0, 2).join("."),
    position: index + 1,
    applicable: true,
    justification: null,
    implementationStatus: code === "A.8.32" ? "implemented" : null,
    linkedControls: code === "A.8.32"
      ? [{
        controlId: control.id,
        controlRevision: control.revision,
        controlTitle: control.title,
        evidenceDefined: true,
        readinessState: "met",
      }]
      : [],
    suggestedExclusion: null,
  }));
  const soaHeader: Iso27001SoaHeader = {
    id: "1",
    versionNumber: 1,
    status: "draft",
    title: "ISO/IEC 27001:2022 SoA v1",
    edition: "2022",
    revision: 1,
    createdAt: "2026-12-08T10:00:00Z",
    createdByMemberId: priya.id,
    createdBy: priya,
    updatedAt: "2026-12-08T10:00:00Z",
    updatedByMemberId: priya.id,
    updatedBy: priya,
    approvedAt: null,
    approvedByMemberId: null,
    approvedBy: null,
    singleOperator: false,
    approvalNote: null,
    contentDigest: null,
    seededFromAdopted: false,
    applicableCount: soaEntries.length,
    excludedCount: 0,
    missingJustificationCount: 0,
    implementedCount: 1,
    inProgressCount: 0,
    notImplementedCount: 0,
    unlinkedApplicableCount: soaEntries.length - 1,
  };
  const readiness: Iso27001IsmsReadinessResponse = {
    access: operator,
    packActivated: true,
    readiness: {
      asOf: "2026-12-08T10:00:00Z",
      judgedOn: "2026-12-08",
      figure: { met: 1, applicable: 100, percent: 1, dueSoon: 0, notMet: 99, notApplicable: 0 },
      evidenceNotDefinedCount: 0,
      clausesSummary: { total: 7, met: 0, dueSoon: 0, notMet: 7, notApplicable: 0 },
      annexASummary: { total: 93, met: 1, dueSoon: 0, notMet: 92, notApplicable: 0 },
    },
    soaSummary: {
      latestApproved: null,
      activeDraft: soaHeader,
      approvedCount: 0,
      canSeedFromAdopted: false,
      adoptedIsoControlCount: 1,
    },
    riskSummary: {
      methodDocumented: false,
      methodUpdatedAt: null,
      totalRisks: 0,
      untreatedCount: 0,
      acceptedWithoutApprovalCount: 0,
      overdueTreatmentItemCount: 0,
      latestSnapshot: null,
      snapshotCount: 0,
    },
    clauses: [],
    traceability: [],
    gaps: [],
    reviewerDispositions: [],
  };
  const soaDetail: Iso27001SoaDetail = { access: operator, version: soaHeader, entries: soaEntries };
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, packs: [isoPack], nextBefore: null } }));
  await page.route(/\/api\/iso-27001\/readiness(?:\?|$)/, (route) => route.fulfill({ json: readiness }));
  await page.route(/\/api\/iso-27001\/soa-versions(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, versions: [soaHeader], nextBefore: null } }));
  await page.route("**/api/iso-27001/soa-versions/1", (route) => route.fulfill({ json: soaDetail }));

  // URL-backed dirty FormDrawer (SoaEntryDrawer) completes navigation to the linked control without snapping back.
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&section=soa");
  await page.getByRole("searchbox", { name: "Search Annex A controls" }).fill("A.8.32");
  await page.getByRole("link", { name: /A\.8\.32/ }).click();
  const soaDrawer = page.getByRole("dialog", { name: /A\.8\.32/ });
  await expect(soaDrawer).toBeVisible();
  await soaDrawer.getByLabel(/^Justification/).fill("Draft justification before following link");

  await setWindowMarker(page, "soa-dirty-link");
  await soaDrawer.getByRole("link", { name: control.title, exact: true }).click();
  const discardDialog = page.getByRole("alertdialog", { name: "Discard changes?" });
  await expect(discardDialog).toBeVisible();
  await discardDialog.getByRole("button", { name: "Discard changes", exact: true }).click();

  await expect(page).toHaveURL(/\/controls(?:\?control=12&revision=2|\/12\?revision=2)$/);
  await expect(page.getByRole("heading", { level: 1, name: control.title })).toBeVisible();
  await expect(soaDrawer).toHaveCount(0);
  expect(await readWindowMarker(page)).toBe("soa-dirty-link");
});

test("remediation task drawer omits Open request on that request's detail page and keeps it in My work", async ({ page }) => {
  await mockSession(page);
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        memberIds: [priya.id],
        members: [{ memberId: priya.id, displayName: priya.displayName }],
        nextAfter: null,
      },
    }));
  await page.route("**/api/data-subject-requests/212", (route) =>
    route.fulfill({
      json: {
        access: operator,
        canReadRequesterDetails: true,
        canManage: true,
        settings: { dueSoonDays: 7, retentionDays: 365, updatedAt: null },
        request: {
          id: "212",
          requesterRef: "DSR-2026-012",
          receivedOn: "2026-01-31",
          intakeChannel: "email",
          processingRole: "controller",
          requesterType: "customer_user",
          requestTypes: ["erasure"],
          summary: "Erase customer billing profile.",
          ownerMemberId: priya.id,
          owner: priya,
          identityVerificationStatus: "verified",
          identityVerificationMethod: "signed_in_account",
          identityVerifiedOn: "2026-02-01",
          initialDueOn: "2026-02-28",
          effectiveDueOn: "2026-02-28",
          extensionApplied: false,
          extensionMonths: 0,
          extensionReason: null,
          extensionNotifiedOn: null,
          extendedDueOn: null,
          extensionNoticeDueOn: "2026-02-28",
          clockPaused: false,
          totalPausedDays: 0,
          pauses: [],
          activePause: null,
          queueState: "on_track",
          outcome: null,
          respondedOn: null,
          answeredLate: false,
          closedAt: null,
          anonymisedAt: null,
          art19Applicable: false,
          art19NoticeStatus: "not_applicable",
          art19RecipientsNote: null,
          art19NotifiedOn: null,
          thirdPartyRightsRedacted: false,
          refusalReason: null,
          refusalLegalBasis: null,
          responseEvidenceRef: null,
          effectiveDueOnAtClose: null,
          closedBy: null,
          anonymisedBy: null,
          createdAt: "2026-01-31T09:00:00Z",
          updatedAt: "2026-02-02T09:00:00Z",
          createdBy: priya,
          updatedBy: priya,
          acceptedAt: "2026-02-02T09:00:00Z",
          acceptedBy: priya,
          deadlineRuleSummary: "One calendar month from receipt.",
          steps: {
            intakeDone: true,
            verificationDone: true,
            assessmentDone: true,
            executionDone: false,
            deliveryDone: false,
          },
          affectedSystems: [{
            scopeEntryId: "51",
            name: "Customer billing service",
            kind: "system",
            executionStatus: "pending",
            completedOn: null,
            note: null,
            remediationTask: {
              id: "901",
              status: "open",
              owner: priya,
              unowned: false,
              severity: null,
              dueOn: "2026-02-28",
              overdue: false,
              closureNote: null,
            },
          }],
          selectedEngagementIds: [],
          events: [{
            id: "ev-1",
            kind: "created",
            actor: priya,
            occurredAt: "2026-01-31T09:00:00Z",
            detail: {
              requesterRef: "DSR-2026-012",
              receivedOn: "2026-01-31",
              initialDueOn: "2026-02-28",
              requestTypes: ["erasure"],
            },
          }],
          eventsTotal: 1,
          eventsNextBefore: null,
          requesterDetails: {
            fullName: "Nadia Kowalski",
            contactEmail: "nadia.kowalski@example.test",
            contactDetails: null,
            identifyingNotes: null,
          },
        },
      },
    }));
  await page.route("**/api/remediations/901", (route) =>
    route.fulfill({
      json: {
        id: "901",
        sourceKind: "data_subject_request",
        sourceId: "212:51",
        checkId: null,
        title: "DSR-2026-012 · Customer billing service",
        targetName: "Customer billing service",
        provider: null,
        failedAt: "2026-02-02T09:00:00Z",
        owner: priya,
        unowned: false,
        severity: null,
        defaultDueOn: null,
        dueOn: "2026-02-28",
        dueReason: null,
        overdue: false,
        status: "open",
        closedBy: null,
        proofCheckId: null,
        proofCheckedAt: null,
        fixDocument: null,
        fixedAt: null,
        fixedBy: null,
        selfVerified: false,
        fixerMayVerify: false,
        closureNote: null,
        vendor: null,
        dataSubjectRequest: {
          dsrId: "212",
          requesterRef: "DSR-2026-012",
          requestTypes: ["erasure"],
          scopeEntryId: "51",
          systemName: "Customer billing service",
          systemKind: "system",
        },
        checkDetail: null,
        verifiedAt: null,
        verifiedBy: null,
        history: [{
          kind: "assigned",
          actor: priya,
          owner: priya,
          recordedAt: "2026-02-02T09:00:00Z",
          dueOn: "2026-02-28",
          note: null,
          fixDocument: null,
        }],
      },
    }));

  const dsrWorkItem: WorkItem = {
    kind: "remediation_task",
    primaryAction: "open_check",
    id: "901",
    parentId: "dsr:212",
    revision: null,
    checkId: null,
    evidenceRevisionDigest: null,
    title: "DSR-2026-012 · Customer billing service",
    detail: "Data subject request",
    dueOn: "2026-02-28",
    waitingSince: null,
    count: 1,
  };
  const emptyGroup: WorkGroup = { total: 0, items: [], nextCursor: null };
  const myWork: MyWork = {
    access: operator,
    asOf: "2026-02-03T12:00:00Z",
    dueSoonDays: 7,
    asked: ["remediation_task"],
    groups: {
      overdue: emptyGroup,
      dueToday: emptyGroup,
      dueSoon: emptyGroup,
      upcoming: { total: 1, items: [dsrWorkItem], nextCursor: null },
      waiting: emptyGroup,
      noDate: emptyGroup,
    },
  };
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => route.fulfill({ json: myWork }));

  // 1. Opened from that same request's detail page: omit the redundant Open request link.
  await page.goto("/privacy/requests?request=212");
  await page.getByRole("button", { name: /Open task$/ }).click();
  const taskDrawer = page.getByRole("dialog", { name: "DSR-2026-012 · Customer billing service" });
  await expect(taskDrawer).toBeVisible();
  await expect(taskDrawer.getByText("Erasure", { exact: true })).toBeVisible();
  await expect(taskDrawer.getByRole("link", { name: "Open request", exact: true })).toHaveCount(0);
  await taskDrawer.getByRole("button", { name: "Cancel", exact: true }).last().click();
  await expect(taskDrawer).toHaveCount(0);

  // 2. Opened from My work: keep Open request and navigate in-app without reloading.
  await page.goto("/my-work");
  await page.getByRole("listitem").filter({ hasText: dsrWorkItem.title })
    .getByRole("link", { name: dsrWorkItem.title, exact: true }).click();
  await expect(taskDrawer).toBeVisible();
  const openRequest = taskDrawer.getByRole("link", { name: "Open request", exact: true });
  await expect(openRequest).toBeVisible();
  await expect(openRequest).toHaveAttribute("href", "/privacy/requests?request=212");

  await setWindowMarker(page, "my-work-dsr-task");
  await openRequest.click();
  await expect(page).toHaveURL(/\/privacy\/requests\?request=212$/);
  await expect(taskDrawer).toHaveCount(0);
  expect(await readWindowMarker(page)).toBe("my-work-dsr-task");
});

test("menu links navigate inside the app at desktop and narrow viewports", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page);
  const setupCheck: SetupCheck = {
    access: operator,
    checkedAt: "2026-12-03T09:30:00Z",
    ready: true,
    probes: [{ id: "active_operator", status: "ok", code: "operator_present" }],
    nextStep: "open_evidence",
  };
  await page.route(/\/api\/connectors\/aws(?:\?|$)/, (route) => route.fulfill({
    json: {
      access: operator,
      configured: true,
      accountId: "123456789012",
      roleName: "OpenComplianceReadOnly",
      regions: ["us-east-1"],
      health: "verified",
      disconnected: false,
      running: false,
      schedule: null,
      latestRun: null,
      tests: [],
    },
  }));
  await page.route(/\/api\/workspace\/setup-check(?:\?|$)/, (route) => route.fulfill({ json: setupCheck }));
  await page.route("**/api/handoff-signing-keys", (route) =>
    route.fulfill({ json: { access: operator, configured: true, keys: [], nextAfter: null } }));

  await page.goto("/aws");
  const actionsButton = page.getByRole("button", { name: "AWS connection actions", exact: true });
  await expect(actionsButton).toBeVisible();

  await setWindowMarker(page, "menu-link");
  await actionsButton.click();
  const setupCheckItem = page
    .getByRole("menuitem", { name: "Open Workspace settings", exact: true })
    .or(page.getByRole("link", { name: "Open Workspace settings", exact: true }));
  await expect(setupCheckItem).toBeVisible();
  await setupCheckItem.click();

  await expect(page).toHaveURL(/\/settings\/workspace\?section=server-health$/);
  expect(await readWindowMarker(page)).toBe("menu-link");
});

test("toast View link navigates inside the app and dismisses the toast promptly", async ({ page }) => {
  await mockSession(page);
  const recordedAt = "2026-12-03T10:00:00Z";
  let active = false;
  const makePack = (): Pack => ({
    origin: "shipped",
    framework: "eu-gdpr",
    edition: "2016-679",
    name: "GDPR",
    sourceNote: "Identifiers only.",
    licenceNote: "Titles are paraphrased.",
    requirementCount: 43,
    mappedRequirementCount: 0,
    active,
    activation: active ? { active: true, recordedByMemberId: operator.memberId, recordedAt } : null,
    recorded: null,
  });

  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, packs: [makePack()], nextBefore: null } }));
  await page.route(/\/api\/framework-packs\/shipped\/[^/]+\/[^/]+\/activation$/, (route) => {
    active = true;
    return route.fulfill({ json: { access: operator, pack: makePack() } });
  });
  await page.route(/\/api\/framework-packs\/shipped\/[^/]+\/[^/]+\/requirements$/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        pack: makePack(),
        counts: { noControl: 43, mapped: 0 },
        requirements: [{ identifier: "ART-32", title: "Security of processing", parent: null, description: null, state: "no_control", controls: [], notAdopted: [] }],
        unmappedCitations: [],
      },
    }));

  await page.goto("/frameworks");
  await previewFramework(page, "Privacy", "GDPR");
  await page.getByRole("dialog", { name: "GDPR", exact: true }).getByRole("button", { name: "Activate GDPR", exact: true }).click();
  const confirm = page.getByRole("alertdialog", { name: "Activate GDPR?" });
  await confirm.getByRole("button", { name: "Activate GDPR", exact: true }).click();

  const viewLink = notifications(page).getByRole("link", { name: "View", exact: true });
  await expect(viewLink).toBeVisible();

  // Modified click leaves browser default alone and keeps the toast open.
  const modifiedPrevented = await viewLink.evaluate((anchor) => {
    let preventedByApp = false;
    window.addEventListener("click", (event) => {
      preventedByApp = event.defaultPrevented;
      event.preventDefault();
    }, { once: true });
    anchor.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true, button: 0, metaKey: true }));
    return preventedByApp;
  });
  expect(modifiedPrevented).toBe(false);
  await expect(viewLink).toBeVisible();

  await setWindowMarker(page, "toast-link");
  await viewLink.click();

  await expect(page).toHaveURL(/\/frameworks\?pack=shipped%2Feu-gdpr%2F2016-679/);
  await expect(notifications(page).getByRole("button", { name: "Dismiss notification" }))
    .toHaveCount(0, { timeout: PROMPT_TOAST_DISMISS_MS });
  expect(await readWindowMarker(page)).toBe("toast-link");
});
