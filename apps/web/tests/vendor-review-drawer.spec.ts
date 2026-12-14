import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components, paths } from "../src/generated/schema";
import { discardDialog } from "./support/discard";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";
import { documentSlotTrigger, pickDocument } from "./support/documentSlot";

type Vendor = components["schemas"]["Vendor"];
type VendorDetail = components["schemas"]["VendorDetail"];
type VendorPage = components["schemas"]["VendorPage"];
type Tiering = components["schemas"]["Tiering"];

const operator = { workspaceId: "vendor-fixture", memberId: "priya", role: "operator" } satisfies WorkspaceAccess;
const listPath = /\/api\/vendors(?:\?|$)/;
const documentLimits = { maxBytes: 8388608, contentTypes: ["application/pdf"] };

const tiering: Tiering = {
  formatVersion: 1,
  note: "Proposed defaults awaiting product owner approval.",
  dataShared: { source: "GDPR Art. 28", tiers: { none: "low", internal: "medium", personal: "high", special_category: "high" } },
  questions: [{
    id: "system_access",
    text: "Does the vendor get access to your systems or networks?",
    source: "ISO/IEC 27001:2022 A.5.19 and A.5.20; SOC 2 CC9.2",
    options: [{ id: "no", label: "No", tier: "low" }, { id: "yes", label: "Yes", tier: "medium" }],
  }],
  tiers: [{ id: "high", reviewInterval: "yearly", reviewMustExamineOneOf: ["report", "certificate"], source: "GDPR Art. 28(3)(h)" }],
};

const payroll: Vendor = {
  id: "9",
  name: "Ledger Payroll",
  service: "Payroll processing",
  ownerMemberId: "priya",
  owner: person("priya", "Priya Shah"),
  status: "in_use",
  dataShared: "personal",
  processingRole: "processor",
  country: "Ireland",
  contractReference: null,
  contractSignedOn: null,
  dpaReference: "DPA-2026-04",
  dpaSignedOn: "2026-04-01",
  dpaExemptionReason: null,
  tier: "high",
  tierAnswers: { system_access: "no" },
  tierAssessedOn: "2026-11-02",
  lastReviewedOn: "2025-11-01",
  nextReviewOn: "2026-11-01",
  reviewState: "overdue",
  certificateState: "expiring",
  certificateName: "ISO/IEC 27001",
  certificateExpiresOn: "2026-12-20",
  approvedOn: "2026-04-02",
  approvedByMemberId: "priya",
  approvedBy: person("priya", "Priya Shah"),
  approvalConditions: null,
  endedOn: null,
  dataDisposition: null,
  dispositionConfirmation: null,
  change: "reviewed",
  revision: 5,
  legalEntity: null,
  website: null,
  trustPageUrl: null,
  securityPageUrl: null,
  dpaUrl: null,
  subprocessorsUrl: null,
  catalogVendorId: null,
  createdAt: "2026-11-02T09:00:00Z",
  createdByMemberId: "priya",
  revisedAt: "2026-11-02T09:05:00Z",
  revisedByMemberId: "priya",
  revisedBy: person("priya", "Priya Shah"),
};

const reportDocument = {
  id: "4",
  title: "Ledger SOC 2 Type II report",
  ownerMemberId: "priya",
  createdByMemberId: "priya",
  classification: "internal",
  owner: person("priya", "Priya Shah"),
  createdBy: person("priya", "Priya Shah"),
  createdAt: "2026-01-10T09:00:00Z",
  versionCount: 2,
  currentVersion: {
    version: 2,
    digest: `sha256:${"a7".repeat(32)}`,
    sizeBytes: 50211,
    contentType: "application/pdf",
    fileName: "soc2-2026.pdf",
    uploadedByMemberId: "priya",
    uploadedBy: person("priya", "Priya Shah"),
    uploadedAt: "2026-10-02T08:00:00Z",
    retentionDueAt: null,
    tombstonedAt: null,
  },
} satisfies components["schemas"]["Document"];

const reportVersions = [
  reportDocument.currentVersion,
  {
    ...reportDocument.currentVersion,
    version: 1,
    digest: `sha256:${"4e".repeat(32)}`,
    fileName: "soc2-2025.pdf",
    uploadedAt: "2025-10-04T08:00:00Z",
  },
] satisfies components["schemas"]["DocumentVersion"][];

const certificateDocument = {
  ...reportDocument,
  id: "5",
  title: "Ledger ISO 27001 certificate",
  versionCount: 1,
  currentVersion: {
    ...reportDocument.currentVersion,
    version: 1,
    digest: `sha256:${"9b".repeat(32)}`,
    fileName: "iso-27001.pdf",
    uploadedAt: "2026-09-15T08:00:00Z",
  },
} satisfies components["schemas"]["Document"];

async function openVendorRecord(page: Page) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: memberPage(operator, [[operator.memberId, "Priya Shah"]]) }));
  await page.route(/\/api\/program\/risks(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, risks: [], nextBefore: null } }));
  await page.route(listPath, (route) =>
    route.fulfill({ json: { access: operator, tiering, vendors: [payroll], owners: [], total: 1, nextBefore: null, hasMore: false } satisfies VendorPage }));
  await page.route("**/api/vendors/9", (route) =>
    route.fulfill({ json: { access: operator, tiering, vendor: payroll, reviews: [], revisions: [payroll], revisionsNextBefore: null } satisfies VendorDetail }));
  await page.goto("/vendors?vendor=9");
  await expect(page.getByRole("heading", { name: payroll.name, level: 1 })).toBeVisible();
}

async function routeStandardDocuments(page: Page) {
  await page.route(/\/api\/documents(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, documents: [reportDocument, certificateDocument], total: 2, nextBefore: null, limits: documentLimits },
  }));
  await page.route(/\/api\/documents\/4(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, document: reportDocument, versions: reportVersions, nextBefore: null, limits: documentLimits },
  }));
  await page.route(/\/api\/documents\/5(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, document: certificateDocument, versions: [certificateDocument.currentVersion], nextBefore: null, limits: documentLimits },
  }));
}

test("picking review documents keeps one drawer open, disables Use this version with a reason until chosen, and preserves review fields", async ({ page }) => {
  const writes: Array<Record<string, unknown>> = [];
  let releaseVersions = () => {};
  const holdVersions = new Promise<void>((resolve) => { releaseVersions = resolve; });

  await openVendorRecord(page);
  await routeStandardDocuments(page);
  await page.route(/\/api\/documents\/4(?:\?|$)/, async (route) => {
    await holdVersions;
    await route.fulfill({
      json: { access: operator, document: reportDocument, versions: reportVersions, nextBefore: null, limits: documentLimits },
    });
  });
  await page.route("**/api/vendors/9/reviews", (route) => {
    writes.push(route.request().postDataJSON() as Record<string, unknown>);
    return route.fulfill({ status: 201, json: { access: operator, vendor: { ...payroll, revision: 6, change: "reviewed" } } });
  });

  await page.getByRole("button", { name: "Record review", exact: true }).first().click();
  const reviewDrawer = page.getByRole("dialog", { name: "Record review", exact: true });
  await expect(reviewDrawer).toBeVisible();
  await expect(page.getByRole("dialog")).toHaveCount(1);

  // Fill review fields before opening any document picker.
  await reviewDrawer.getByLabel("Reviewed on").fill("2026-11-20");
  await reviewDrawer.getByRole("textbox", { name: /^Certificate(?! expires)/ }).fill("ISO/IEC 27001");
  await reviewDrawer.getByLabel("Certificate expires").fill("2027-12-31");
  await reviewDrawer.getByRole("radio", { name: "Continue with conditions", exact: true }).check();
  await reviewDrawer.getByRole("textbox", { name: /^Notes/ }).fill("Reviewed annual assurance report.");
  await reviewDrawer.getByRole("textbox", { name: /^Finding/ }).fill("Missing subprocessor notice");

  // Report picker replaces the open drawer view instead of stacking a second dialog.
  await pickDocument(page, reviewDrawer, "report received", "Choose document");
  await expect(page.getByRole("dialog")).toHaveCount(1);
  await expect(reviewDrawer).toHaveCount(0);
  const reportPicker = page.getByRole("dialog", { name: "Choose report", exact: true });
  await expect(reportPicker).toBeVisible();

  const confirmReport = reportPicker.getByRole("button", { name: "Use this version", exact: true });
  await expect(confirmReport).toBeDisabled();
  await expect(reportPicker.getByRole("status").filter({ hasText: /\S/ })).toBeVisible();
  await expect(reportPicker.getByRole("combobox", { name: "Document" })).not.toHaveAttribute("aria-invalid", "true");
  await expect(reportPicker.getByRole("combobox", { name: "Version" })).not.toHaveAttribute("aria-invalid", "true");

  // Selecting a document keeps Use this version disabled while versions are still loading.
  await reportPicker.getByRole("combobox", { name: "Document" }).click();
  await page.getByRole("option", { name: reportDocument.title, exact: true }).click();
  await expect(confirmReport).toBeDisabled();
  await expect(reportPicker.getByRole("status").filter({ hasText: /\S/ })).toBeVisible();

  // Once versions load, Use this version becomes enabled and returns the chosen version to the review form.
  releaseVersions();
  await expect(confirmReport).toBeEnabled();
  await reportPicker.getByRole("combobox", { name: "Version" }).click();
  await page.getByRole("option", { name: /^Version 1/ }).click();
  await confirmReport.click();

  await expect(page.getByRole("dialog")).toHaveCount(1);
  await expect(reportPicker).toHaveCount(0);
  await expect(reviewDrawer).toBeVisible();
  await expect(reviewDrawer.getByRole("group", { name: "Report received" })).toContainText(`${reportDocument.title}, version 1`);
  await expect(reviewDrawer.getByRole("button", { name: "Change document for report received" })).toBeFocused();

  // Every previously entered review field stays intact.
  await expect(reviewDrawer.getByRole("textbox", { name: /^Certificate(?! expires)/ })).toHaveValue("ISO/IEC 27001");
  await expect(reviewDrawer.getByRole("radio", { name: "Continue with conditions", exact: true })).toBeChecked();
  await expect(reviewDrawer.getByRole("textbox", { name: /^Notes/ })).toHaveValue("Reviewed annual assurance report.");
  await expect(reviewDrawer.getByRole("textbox", { name: /^Finding/ })).toHaveValue("Missing subprocessor notice");

  // Questionnaire picker also keeps one dialog open and disables Use this version until chosen.
  await pickDocument(page, reviewDrawer, "questionnaire", "Choose document");
  await expect(page.getByRole("dialog")).toHaveCount(1);
  const questionnairePicker = page.getByRole("dialog", { name: "Choose questionnaire", exact: true });
  await expect(questionnairePicker).toBeVisible();
  await expect(questionnairePicker.getByRole("button", { name: "Use this version", exact: true })).toBeDisabled();
  await expect(questionnairePicker.getByRole("status").filter({ hasText: /\S/ })).toBeVisible();
  await questionnairePicker.getByRole("button", { name: "Back", exact: true }).click();
  await expect(page.getByRole("dialog")).toHaveCount(1);
  await expect(reviewDrawer).toBeVisible();

  // Certificate document picker keeps one dialog open, requires a chosen version, and fills the field.
  await pickDocument(page, reviewDrawer, "certificate document", "Choose document");
  await expect(page.getByRole("dialog")).toHaveCount(1);
  const certPicker = page.getByRole("dialog", { name: "Choose certificate document", exact: true });
  await expect(certPicker).toBeVisible();
  const confirmCert = certPicker.getByRole("button", { name: "Use this version", exact: true });
  await expect(confirmCert).toBeDisabled();
  await expect(certPicker.getByRole("status").filter({ hasText: /\S/ })).toBeVisible();
  await certPicker.getByRole("combobox", { name: "Document" }).click();
  await page.getByRole("option", { name: certificateDocument.title, exact: true }).click();
  await expect(confirmCert).toBeEnabled();
  await confirmCert.click();

  await expect(page.getByRole("dialog")).toHaveCount(1);
  await expect(reviewDrawer).toBeVisible();
  await expect(reviewDrawer.getByRole("group", { name: "Certificate document" })).toContainText(`${certificateDocument.title}, version 1`);

  // Submitting sends both chosen document versions and all preserved review fields.
  await reviewDrawer.getByRole("button", { name: "Record review", exact: true }).click();
  await expect(reviewDrawer).toHaveCount(0);
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({
    reviewedOn: "2026-11-20",
    report: { documentId: "4", version: 1 },
    questionnaire: null,
    certificate: {
      name: "ISO/IEC 27001",
      expiresOn: "2027-12-31",
      document: { documentId: "5", version: 1 },
    },
    decision: "continue_with_conditions",
    notes: "Reviewed annual assurance report.",
    findings: [{ title: "Missing subprocessor notice", riskId: null }],
  });
});

test("cancelling the document picker preserves review form state and keeps discard prompts working in both views", async ({ page }) => {
  await openVendorRecord(page);
  await routeStandardDocuments(page);

  const openReview = async () => {
    await page.getByRole("button", { name: "Record review", exact: true }).first().click();
    const drawer = page.getByRole("dialog", { name: "Record review", exact: true });
    await expect(drawer).toBeVisible();
    return drawer;
  };
  const discard = discardDialog(page);

  // An untouched Record review drawer closes at once; changing only the decision asks first.
  const untouched = await openReview();
  await untouched.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(untouched).toHaveCount(0);
  await expect(discard).toHaveCount(0);

  const decisionDrawer = await openReview();
  await decisionDrawer.getByRole("radio", { name: "End the relationship", exact: true }).check();
  await decisionDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(discard).toBeVisible();
  await discard.getByRole("button", { name: "Keep editing", exact: true }).click();
  await expect(discard).toBeHidden();
  await expect(decisionDrawer.getByRole("radio", { name: "End the relationship", exact: true })).toBeChecked();
  await decisionDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await discard.getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(decisionDrawer).toHaveCount(0);

  const reviewDrawer = await openReview();
  const notes = reviewDrawer.getByRole("textbox", { name: /^Notes/ });
  await notes.fill("Draft notes before picking");

  // Leaving an untouched picker returns immediately to Record review without a discard prompt.
  await pickDocument(page, reviewDrawer, "report received", "Choose document");
  const picker = page.getByRole("dialog", { name: "Choose report", exact: true });
  await expect(picker).toBeVisible();
  await picker.getByRole("button", { name: "Back", exact: true }).click();
  await expect(discard).toHaveCount(0);
  await expect(reviewDrawer).toBeVisible();
  await expect(notes).toHaveValue("Draft notes before picking");

  // Leaving a picker with a chosen document asks before discarding only the picker selection.
  await pickDocument(page, reviewDrawer, "report received", "Choose document");
  await picker.getByRole("combobox", { name: "Document" }).click();
  await page.getByRole("option", { name: reportDocument.title, exact: true }).click();
  await expect(picker.getByRole("button", { name: "Use this version", exact: true })).toBeEnabled();
  await picker.getByRole("button", { name: "Back", exact: true }).click();

  await expect(discard).toBeVisible();
  await discard.getByRole("button", { name: "Keep editing", exact: true }).click();
  await expect(discard).toBeHidden();
  await expect(picker).toBeVisible();
  await expect(picker.getByRole("button", { name: "Use this version", exact: true })).toBeEnabled();

  await picker.getByRole("button", { name: "Back", exact: true }).click();
  await discard.getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(discard).toBeHidden();
  await expect(picker).toHaveCount(0);
  await expect(reviewDrawer).toBeVisible();
  await expect(reviewDrawer.getByRole("group", { name: "Report received" })).not.toContainText(reportDocument.title);
  await expect(notes).toHaveValue("Draft notes before picking");

  // Closing the dirty Record review drawer still prompts before discarding the review.
  await reviewDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(discard).toBeVisible();
  await discard.getByRole("button", { name: "Keep editing", exact: true }).click();
  await expect(reviewDrawer).toBeVisible();
  await expect(notes).toHaveValue("Draft notes before picking");

  await reviewDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await discard.getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(reviewDrawer).toHaveCount(0);
});

test("the in-drawer document picker retries a failed document load and restores focus on Escape", async ({ page }) => {
  await openVendorRecord(page);
  let failDocuments = true;
  await page.route(/\/api\/documents(?:\?|$)/, (route) => {
    if (failDocuments) return route.fulfill({ status: 503, json: { error: "unavailable" } });
    return route.fulfill({
      json: { access: operator, documents: [reportDocument], total: 1, nextBefore: null, limits: documentLimits },
    });
  });
  await page.route(/\/api\/documents\/4(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, document: reportDocument, versions: reportVersions, nextBefore: null, limits: documentLimits },
  }));

  await page.getByRole("button", { name: "Record review", exact: true }).first().click();
  const reviewDrawer = page.getByRole("dialog", { name: "Record review", exact: true });
  const chooseReport = documentSlotTrigger(reviewDrawer, "report received");
  await chooseReport.focus();
  // Enter opens the slot's menu; once it holds focus on its first action, Choose document, Enter takes it.
  await page.keyboard.press("Enter");
  await expect(page.getByRole("menuitem", { name: "Choose document", exact: true })).toBeFocused();
  await page.keyboard.press("Enter");

  const picker = page.getByRole("dialog", { name: "Choose report", exact: true });
  await expect(page.getByRole("dialog")).toHaveCount(1);
  await expect(picker).toBeVisible();
  await expect(picker.getByRole("alert")).toBeVisible();
  await expect(picker.getByRole("button", { name: "Use this version", exact: true })).toBeDisabled();

  failDocuments = false;
  await picker.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(picker.getByRole("alert")).toHaveCount(0);

  await page.keyboard.press("Escape");
  await expect(picker).toHaveCount(0);
  await expect(reviewDrawer).toBeVisible();
  await expect(chooseReport).toBeFocused();
});

test("finding risk picker queries /api/program/risks?q= to link risks beyond page 1", async ({ page }) => {
  const riskQueries: Array<string | null> = [];
  const writes: Array<Record<string, unknown>> = [];
  const searchedRisk: paths["/api/program/risks"]["get"]["responses"][200]["content"]["application/json"]["risks"][number] = {
    id: "42",
    title: "Unnotified subprocessor change",
    riskStatement: "A subprocessor changes without prior notice.",
    ownerMemberId: "priya",
    owner: person("priya", "Priya Shah"),
    ownerActive: true,
    scopeEntries: [],
    likelihood: "medium",
    impact: "high",
    residualLikelihood: null,
    residualImpact: null,
    treatment: { strategy: "mitigate", rationale: "Require 30-day advance notice." },
    annexACodes: [],
    exceptions: [],
    acceptance: null,
    ownerAcceptance: null,
    revision: 1,
    createdAt: "2026-11-01T09:00:00Z",
    createdByMemberId: "priya",
    createdBy: person("priya", "Priya Shah"),
    revisedAt: "2026-11-01T09:00:00Z",
    revisedByMemberId: "priya",
    revisedBy: person("priya", "Priya Shah"),
  };

  await openVendorRecord(page);
  await routeStandardDocuments(page);
  await page.unroute(/\/api\/program\/risks(?:\?|$)/);
  await page.route(/\/api\/program\/risks(?:\?|$)/, (route) => {
    const q = new URL(route.request().url()).searchParams.get("q");
    riskQueries.push(q);
    return route.fulfill({
      json: {
        access: operator,
        risks: q && q.toLowerCase().includes("subproc") ? [searchedRisk] : [],
        nextBefore: null,
      },
    });
  });
  await page.route("**/api/vendors/9/reviews", (route) => {
    writes.push(route.request().postDataJSON() as Record<string, unknown>);
    return route.fulfill({ status: 201, json: { access: operator, vendor: { ...payroll, revision: 6, change: "reviewed" } } });
  });

  await page.getByRole("button", { name: "Record review", exact: true }).first().click();
  const reviewDrawer = page.getByRole("dialog", { name: "Record review", exact: true });
  await pickDocument(page, reviewDrawer, "report received", "Choose document");
  const reportPicker = page.getByRole("dialog", { name: "Choose report", exact: true });
  await reportPicker.getByRole("combobox", { name: "Document" }).click();
  await page.getByRole("option", { name: reportDocument.title, exact: true }).click();
  await reportPicker.getByRole("button", { name: "Use this version", exact: true }).click();

  await reviewDrawer.getByRole("textbox", { name: /^Finding/ }).fill("Missing subprocessor notice");
  await reviewDrawer.getByRole("radio", { name: "Continue", exact: true }).check();
  const riskInput = reviewDrawer.getByRole("combobox", { name: /^Linked risk/ });
  await riskInput.click();
  await riskInput.fill("subproc");
  await expect(page.getByRole("option", { name: searchedRisk.title, exact: true })).toBeVisible();
  await page.getByRole("option", { name: searchedRisk.title, exact: true }).click();
  expect(riskQueries).toContain("subproc");

  await reviewDrawer.getByRole("button", { name: "Record review", exact: true }).click();
  await expect(reviewDrawer).toHaveCount(0);
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({
    decision: "continue",
    findings: [{ title: "Missing subprocessor notice", riskId: "42" }],
  });
});

test("finding risk picker renders all returned page items without a 10-item cap, hints when more match, surfaces load failures with Retry, and rechecks access on scope mismatch", async ({ page }) => {
  type RiskRow = paths["/api/program/risks"]["get"]["responses"][200]["content"]["application/json"]["risks"][number];
  const makeRisk = (index: number): RiskRow => ({
    id: String(200 - index),
    title: `Vendor exposure risk ${index}`,
    riskStatement: `Risk statement ${index}.`,
    ownerMemberId: "priya",
    owner: person("priya", "Priya Shah"),
    ownerActive: true,
    scopeEntries: [],
    likelihood: "medium",
    impact: "high",
    residualLikelihood: null,
    residualImpact: null,
    treatment: { strategy: "mitigate", rationale: "Mitigate." },
    annexACodes: [],
    exceptions: [],
    acceptance: null,
    ownerAcceptance: null,
    revision: 1,
    createdAt: "2026-11-01T09:00:00Z",
    createdByMemberId: "priya",
    createdBy: person("priya", "Priya Shah"),
    revisedAt: "2026-11-01T09:00:00Z",
    revisedByMemberId: "priya",
    revisedBy: person("priya", "Priya Shah"),
  });
  const fifteenRisks = Array.from({ length: 15 }, (_, index) => makeRisk(index + 1));

  let mode: "page" | "error" | "scope" = "page";
  let sessionReads = 0;

  await openVendorRecord(page);
  await routeStandardDocuments(page);
  await page.unroute("**/api/session");
  await page.route("**/api/session", (route) => {
    sessionReads += 1;
    return route.fulfill({ json: operator });
  });
  await page.unroute(/\/api\/program\/risks(?:\?|$)/);
  await page.route(/\/api\/program\/risks(?:\?|$)/, (route) => {
    if (mode === "error") {
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    if (mode === "scope") {
      return route.fulfill({
        json: {
          access: { ...operator, workspaceId: "different-workspace" },
          risks: [],
          nextBefore: null,
        },
      });
    }
    return route.fulfill({
      json: {
        access: operator,
        risks: fifteenRisks,
        nextBefore: fifteenRisks[fifteenRisks.length - 1]!.id,
      },
    });
  });

  await page.getByRole("button", { name: "Record review", exact: true }).first().click();
  const reviewDrawer = page.getByRole("dialog", { name: "Record review", exact: true });
  await reviewDrawer.getByRole("textbox", { name: /^Finding/ }).fill("Subprocessor visibility gap");

  const riskInput = reviewDrawer.getByRole("combobox", { name: /^Linked risk/ });
  await riskInput.click();
  await expect(page.getByRole("option", { name: "Vendor exposure risk 15", exact: true })).toBeVisible();
  await expect(page.getByRole("option")).toHaveCount(15);
  await expect(page.getByText(/More risks match/i)).toBeVisible();

  // Server 500 surfaces a retryable failure instead of hiding behind "No matching risks".
  const riskAlert = reviewDrawer.getByRole("alert").filter({ hasText: "Could not load risks" });
  mode = "error";
  await riskInput.fill("outage");
  await expect(riskAlert).toBeVisible();
  const retryButton = reviewDrawer.getByRole("button", { name: "Retry", exact: true });
  await expect(retryButton).toBeVisible();

  mode = "page";
  await retryButton.click();
  await expect(riskAlert).toHaveCount(0);
  await expect(page.getByRole("option", { name: "Vendor exposure risk 1", exact: true })).toBeVisible();

  // Scope mismatch (ControlScopeError) forwards to access revalidation instead of swallowing it.
  const sessionReadsBeforeScope = sessionReads;
  mode = "scope";
  await riskInput.fill("scope-check");
  await expect.poll(() => sessionReads).toBeGreaterThan(sessionReadsBeforeScope);
});

test("opening Record review from a Medium-tier VendorRecord surfaces saved in-app questionnaire draft without marking required evidence Optional", async ({ page }) => {
  const mediumTiering: Tiering = {
    ...tiering,
    tiers: [
      { id: "medium", reviewInterval: "yearly", reviewMustExamineOneOf: ["report", "questionnaire", "certificate"], source: "ISO/IEC 27001" },
      ...tiering.tiers,
    ],
  };
  const mediumVendor: Vendor = {
    ...payroll,
    id: "19",
    name: "Linear Tracker",
    dataShared: "internal",
    processingRole: "none",
    tier: "medium",
    tierAnswers: { system_access: "yes" },
  };
  const writes: Array<Record<string, unknown>> = [];

  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: memberPage(operator, [[operator.memberId, "Priya Shah"]]) }));
  await page.route(/\/api\/program\/risks(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, risks: [], nextBefore: null } }));
  await page.route("**/api/vendors/19", (route) =>
    route.fulfill({ json: { access: operator, tiering: mediumTiering, vendor: mediumVendor, reviews: [], revisions: [mediumVendor], revisionsNextBefore: null } satisfies VendorDetail }));
  await page.route("**/api/vendors/19/review-questions", (route) =>
    route.fulfill({
      json: {
        access: operator,
        vendorId: "19",
        tier: "medium",
        dataShared: "internal",
        reviewMustExamineOneOf: ["report", "questionnaire", "certificate"],
        sourceNote: "Starter questions.",
        licenceNote: "Apache License 2.0.",
        domains: [{ id: "governance-and-assurance", title: "Governance & Assurance", description: "Security governance." }],
        questions: [
          {
            id: "VRQ-GOV-01",
            domain: "governance-and-assurance",
            text: "Who holds named responsibility for information security?",
            findingTitle: "No named information security owner",
            answerType: "short_text",
            requiredForTiers: ["low", "medium", "high"],
            conditionalOn: null,
            evidenceExpected: "Named owner.",
            findingTrigger: "Blank.",
            starterControls: ["supplier-security"],
            frameworkRequirements: {},
            sources: [{ title: "UK NCSC", url: "https://www.ncsc.gov.uk/", dateRead: "2026-12-05" }],
          },
          {
            id: "VRQ-GOV-05",
            domain: "governance-and-assurance",
            text: "Does the vendor maintain an approved information security policy?",
            findingTitle: "No approved information security policy",
            answerType: "yes_no",
            requiredForTiers: ["medium", "high"],
            conditionalOn: null,
            evidenceExpected: "Approved policy.",
            findingTrigger: "No policy.",
            starterControls: ["supplier-security"],
            frameworkRequirements: {},
            sources: [{ title: "UK NCSC", url: "https://www.ncsc.gov.uk/", dateRead: "2026-12-05" }],
          },
        ],
      },
    }));
  await page.route("**/api/vendors/19/review-questions/draft", (route) =>
    route.fulfill({
      json: {
        access: operator,
        vendorId: "19",
        draft: {
          answers: {
            "VRQ-GOV-01": "security@linear.example",
            "VRQ-GOV-05": "no",
            "VRQ-PRI-03": "yes",
          },
          excludedRuleIds: [],
          questionnaire: null,
          updatedAt: "2026-11-10T10:00:00Z",
          updatedBy: person("priya", "Priya Shah"),
        },
      },
    }));
  await page.route("**/api/vendors/19/reviews", (route) => {
    writes.push(route.request().postDataJSON() as Record<string, unknown>);
    return route.fulfill({ status: 201, json: { access: operator, vendor: { ...mediumVendor, revision: 6, change: "reviewed" } } });
  });

  await page.goto("/vendors?vendor=19");
  await expect(page.getByRole("heading", { name: mediumVendor.name, level: 1 })).toBeVisible();
  await page.getByRole("button", { name: "Record review", exact: true }).first().click();

  const reviewDrawer = page.getByRole("dialog", { name: "Record review", exact: true });
  await expect(reviewDrawer).toBeVisible();

  // Required tier evidence slots must not contradict the tier requirement by reading Optional.
  await expect(reviewDrawer.locator("#vendor-review-report-label")).not.toContainText("Optional");
  await expect(reviewDrawer.locator("#vendor-review-questionnaire-label")).not.toContainText("Optional");
  await expect(reviewDrawer.getByText(/Certificate\s*·\s*Optional/)).toHaveCount(0);

  // Saved in-app draft surfaces automatically and satisfies Medium-tier submit without file upload.
  const draftCheckbox = reviewDrawer.getByRole("checkbox", { name: /Include in-app questionnaire answers \(2 answers\)/ });
  await expect(draftCheckbox).toBeVisible();
  await expect(draftCheckbox).toBeChecked();

  const submitButton = reviewDrawer.getByRole("button", { name: "Record review", exact: true });
  await reviewDrawer.getByRole("radio", { name: "Continue", exact: true }).check();
  await expect(submitButton).toBeEnabled();
  await submitButton.click();
  await expect(reviewDrawer).toHaveCount(0);
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({ decision: "continue", useQuestionnaireDraft: true });
});
