import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { discardDialog } from "./support/discard";
import { apiDocument, documentVersion } from "./support/documents";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";
import { pickDocument } from "./support/documentSlot";
import { expectBlockedWithReason } from "./support/submitReason";

type Vendor = components["schemas"]["Vendor"];
type VendorDetail = components["schemas"]["VendorDetail"];
type VendorPage = components["schemas"]["VendorPage"];
type Tiering = components["schemas"]["Tiering"];

const operator = { workspaceId: "vendor-fixture", memberId: "priya", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "vendor-fixture", memberId: "auditor", role: "reviewer" } satisfies WorkspaceAccess;
const listPath = /\/api\/vendors(?:\?|$)/;
const today = new Date().toISOString().slice(0, 10);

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

const courier: Vendor = {
  id: "12", name: "Courier Mail", service: "Transactional email for receipts", ownerMemberId: "priya", owner: person("priya", "Priya Shah"),
  status: "proposed", dataShared: "personal", processingRole: "subprocessor", country: "Ireland",
  contractReference: null, contractSignedOn: null, dpaReference: null, dpaSignedOn: null, dpaExemptionReason: null,
  tier: "high", tierAnswers: { system_access: "no" }, tierAssessedOn: "2026-11-02", lastReviewedOn: null,
  nextReviewOn: null, reviewState: "not_scheduled", certificateState: "no_certificate", certificateName: null,
  certificateExpiresOn: null, approvedOn: null, approvedByMemberId: null, approvedBy: null, approvalConditions: null,
  endedOn: null, dataDisposition: null, dispositionConfirmation: null, change: "tiered", revision: 2,
  legalEntity: null, website: null, trustPageUrl: null, securityPageUrl: null, dpaUrl: null, subprocessorsUrl: null,
  catalogVendorId: null,
  createdAt: "2026-11-02T09:00:00Z", createdByMemberId: "priya", revisedAt: "2026-11-02T09:05:00Z",
  revisedByMemberId: "priya", revisedBy: person("priya", "Priya Shah"),
};

const payroll: Vendor = {
  ...courier, id: "9", name: "Ledger Payroll", service: "Payroll processing", status: "in_use", processingRole: "processor",
  dpaReference: "DPA-2026-04", dpaSignedOn: "2026-04-01", approvedOn: "2026-04-02", approvedByMemberId: "priya",
  approvedBy: person("priya", "Priya Shah"), lastReviewedOn: "2025-11-01", nextReviewOn: "2026-11-01", reviewState: "overdue",
  certificateState: "expiring", certificateName: "ISO/IEC 27001", certificateExpiresOn: "2026-12-20", change: "reviewed", revision: 5,
};

function vendorPage(access: WorkspaceAccess, vendors: Vendor[]): VendorPage {
  const owners = [...new Map(vendors.map((vendor) => [vendor.owner.id, vendor.owner])).values()];
  return { access, tiering, vendors, total: vendors.length, nextBefore: null, hasMore: false, owners };
}

function detail(access: WorkspaceAccess, vendor: Vendor): VendorDetail {
  return { access, tiering, vendor, reviews: [], revisions: [vendor], revisionsNextBefore: null };
}

async function routeSession(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  // The owner field opens with the signed-in member chosen and asks the server for their name; a refused read would clear it.
  await page.route("**/api/workspace/members*", (route) => route.fulfill({ json: memberPage(access, [[operator.memberId, "Priya Shah"]]) }));
}

/**
 * The toast card itself. Its text is also written to a screen-reader live region (`role="status"`)
 * that clears after two seconds and, while a dialog is closing, is written into that dialog's own
 * region and lost with it, so the live region is no place to wait for a toast.
 */
function toast(page: Page, text: string) {
  return page.getByRole("region", { name: "Notifications" }).getByText(text);
}

const ledgerDocument = {
  id: "4", title: "Ledger SOC 2 Type II report", ownerMemberId: "priya", createdByMemberId: "priya", classification: "internal",
  owner: person("priya", "Priya Shah"), createdBy: person("priya", "Priya Shah"),
  createdAt: "2026-01-10T09:00:00Z", versionCount: 2,
  currentVersion: { version: 2, digest: `sha256:${"a7".repeat(32)}`, sizeBytes: 50211, contentType: "application/pdf", fileName: "soc2-2026.pdf", uploadedByMemberId: "priya", uploadedBy: person("priya", "Priya Shah"), uploadedAt: "2026-10-02T08:00:00Z", retentionDueAt: null, tombstonedAt: null },
} satisfies components["schemas"]["Document"];
const ledgerVersions = [
  ledgerDocument.currentVersion,
  { ...ledgerDocument.currentVersion, version: 1, digest: `sha256:${"4e".repeat(32)}`, fileName: "soc2-2025.pdf", uploadedAt: "2025-10-04T08:00:00Z" },
] satisfies components["schemas"]["DocumentVersion"][];

async function routeDocuments(page: Page) {
  const limits = { maxBytes: 8388608, contentTypes: ["application/pdf"] };
  await page.route(/\/api\/documents(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, documents: [ledgerDocument], total: 1, nextBefore: null, limits },
  }));
  await page.route(/\/api\/documents\/4(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, document: ledgerDocument, versions: ledgerVersions, nextBefore: null, limits },
  }));
}

test("operator approves a personal-data vendor only with a recorded reason, then offboards it after confirming", async ({ page }) => {
  await routeSession(page, operator);
  // A review exists, so approval is the vendor's next step.
  let current = { ...courier, lastReviewedOn: "2026-11-05" };
  const writes: Array<{ path: string; body: Record<string, unknown> }> = [];
  await page.route(listPath, (route) => route.fulfill({ json: vendorPage(operator, [current, payroll]) }));
  await page.route("**/api/vendors/12", (route) => route.fulfill({ json: detail(operator, current) }));
  let approvals = 0;
  await page.route("**/api/vendors/12/approval", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    writes.push({ path: "approval", body });
    approvals += 1;
    if (approvals === 1) return route.fulfill({ status: 409, json: { error: "revision_changed" } });
    current = {
      ...current, status: "approved", approvedOn: today, approvedByMemberId: "priya", approvedBy: person("priya", "Priya Shah"),
      dpaExemptionReason: String(body.dpaExemptionReason), change: "approved", revision: 3,
    };
    return route.fulfill({ status: 201, json: { access: operator, vendor: current } });
  });
  await page.route("**/api/vendors/12/offboarding", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    writes.push({ path: "offboarding", body });
    current = {
      ...current, status: "ended", endedOn: today, dataDisposition: "deleted", dispositionConfirmation: String(body.confirmation),
      nextReviewOn: null, reviewState: "not_scheduled", change: "ended", revision: 4,
    };
    return route.fulfill({ status: 201, json: { access: operator, vendor: current } });
  });

  await page.goto("/?view=vendors");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(["Vendors"]);
  await expect(page).toHaveTitle(/^Vendors · /);
  await expect(page.getByRole("button", { name: "Add vendor", exact: true })).toBeVisible();
  const table = page.getByRole("table", { name: "Vendors" });
  await expect(table.getByRole("link", { name: "Ledger Payroll" })).toBeVisible();
  await expect(table.getByText("Overdue", { exact: false }).first()).toBeVisible();
  await expect(table.getByRole("row", { name: /Courier Mail/ }).getByText("Proposed", { exact: true })).toBeVisible();
  // In use is the resting state, so the row draws no status for it; only states that differ show.
  await expect(table.getByRole("row", { name: /Ledger Payroll/ }).getByText("In use", { exact: true })).toHaveCount(0);

  await table.getByRole("link", { name: "Courier Mail" }).click();
  if ((page.viewportSize()?.width ?? 1440) >= 640) {
    const peek = page.getByRole("dialog", { name: "Courier Mail" });
    await expect(peek).toBeVisible();
    await peek.getByRole("link", { name: "Open full record" }).click();
  }
  await expect(page).toHaveURL(/\/vendors\?vendor=12/);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(["Courier Mail"]);
  await expect(page).toHaveTitle(/^Courier Mail · Vendors · /);
  await page.getByRole("button", { name: "Approve", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Approve vendor" });
  await expect(drawer.getByText("Record why there is no data processing agreement.")).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Approve", exact: true })).toBeDisabled();
  await drawer.getByRole("textbox", { name: /^Reason there is no data processing agreement/ }).fill("Covered by the master services agreement.");
  await drawer.getByRole("button", { name: "Approve", exact: true }).click();
  await expect(drawer.getByRole("alert").filter({ hasText: "The vendor changed since you opened it." })).toBeVisible();
  await drawer.getByRole("button", { name: "Approve", exact: true }).click();
  await expect(toast(page, "Courier Mail approved.")).toBeVisible();
  expect(writes.map(({ path }) => path)).toEqual(["approval", "approval"]);
  expect(writes[0]!.body).toEqual({
    workspaceId: operator.workspaceId, memberId: operator.memberId, requestId: expect.any(String), expectedRevision: 2,
    approvedOn: today, conditions: null, dpaExemptionReason: "Covered by the master services agreement.",
  });
  expect(writes[1]!.body.requestId).toBe(writes[0]!.body.requestId);
  await expect(page.getByRole("button", { name: "Mark in use", exact: true })).toBeVisible();

  await page.getByRole("button", { name: "More actions for Courier Mail" }).click();
  await page.getByRole("menuitem", { name: "Offboard" }).click();
  const offboard = page.getByRole("dialog", { name: "Offboard vendor" });
  const offboardSubmit = offboard.getByRole("button", { name: "Offboard", exact: true });
  await expect(offboard.getByRole("radio", { name: "Data returned", exact: true })).not.toBeChecked();
  await expect(offboard.getByRole("radio", { name: "Data deleted", exact: true })).not.toBeChecked();
  await offboard.getByRole("textbox", { name: /^Confirmation/ }).fill("Deletion certificate received.");
  await expectBlockedWithReason(offboard, offboardSubmit);
  await offboardSubmit.dispatchEvent("click");
  await expect(page.getByRole("alertdialog", { name: "Offboard Courier Mail?" })).toHaveCount(0);
  expect(writes).toHaveLength(2);
  await offboard.getByRole("radio", { name: "Data deleted", exact: true }).check();
  await expect(offboardSubmit).toBeEnabled();
  await offboardSubmit.click();
  const confirm = page.getByRole("alertdialog", { name: "Offboard Courier Mail?" });
  await expect(confirm).toContainText("Its reviews and history stay.");
  expect(writes).toHaveLength(2);
  await confirm.getByRole("button", { name: "Offboard vendor" }).click();
  await expect(toast(page, "Courier Mail ended.")).toBeVisible();
  expect(writes[2]!.body).toMatchObject({ expectedRevision: 3, endedOn: today, dataDisposition: "deleted", confirmation: "Deletion certificate received." });
  await expect(page.getByRole("button", { name: "Record review", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "More actions for Courier Mail" })).toBeVisible();
});

test("subprocessor list is its own tab and a reviewer reads only vendors shared through an engagement", async ({ page }) => {
  await routeSession(page, reviewer);
  const lists: string[] = [];
  await page.route(listPath, (route) => {
    const view = new URL(route.request().url()).searchParams.get("view") ?? "all";
    lists.push(view);
    return route.fulfill({ json: vendorPage(reviewer, view === "subprocessors" ? [] : [payroll]) });
  });
  await page.route("**/api/vendors/12", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));

  await page.goto("/?view=vendors");
  await expect(page.getByRole("table", { name: "Vendors" }).getByRole("link", { name: "Ledger Payroll" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Add vendor" })).toHaveCount(0);
  await page.getByRole("navigation", { name: "Vendor lists" }).getByRole("link", { name: "Subprocessors", exact: true }).click();
  await expect(page).toHaveURL(/list=subprocessors/);
  await expect(page.getByRole("heading", { name: "No subprocessors in use" })).toBeVisible();
  expect(lists).toEqual(["all", "subprocessors"]);

  await page.goto("/?view=vendors&vendor=12");
  await expect(page.getByRole("heading", { name: "Vendor not found", level: 1 })).toBeVisible();
  await expect(page.getByRole("button", { name: "Approve" })).toHaveCount(0);
});

test("testers and participants never request vendors", async ({ page }) => {
  for (const role of ["tester", "participant"] as const) {
    let requested = false;
    await page.unrouteAll();
    await routeSession(page, { ...operator, role });
    await page.route(/\/api\/vendors/, (route) => {
      requested = true;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });
    await page.goto("/?view=vendors");
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    await expect(page.getByRole("table")).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Add vendor" })).toHaveCount(0);
    expect(requested).toBe(false);
  }
});

const helpdesk: Vendor = {
  ...payroll, id: "21", name: "Atlas Support Desk", service: "Customer support tooling", dataShared: "internal",
  dpaReference: null, dpaSignedOn: null, reviewState: "upcoming", nextReviewOn: "2027-06-01", certificateState: "no_certificate",
  certificateName: null, certificateExpiresOn: null, change: "in_use", revision: 3,
};

function revisionOf(vendor: Vendor, revision: number, change: Vendor["change"], changes: Partial<Vendor>): Vendor {
  return { ...vendor, revision, change, revisedAt: `2026-0${revision}-15T10:00:00Z`, ...changes };
}

test("a 403 on vendor list, detail, or older revisions shows the shared refusal with the session kept and nothing to retry", async ({ page }) => {
  await routeSession(page, operator);
  await page.route(listPath, (route) => route.fulfill({ status: 403, json: { error: "role_not_allowed" } }));
  await page.route("**/api/vendors/9", (route) => route.fulfill({ status: 403, json: { error: "role_not_allowed" } }));
  const refusal = page.getByRole("alert").filter({ has: page.getByRole("heading", { level: 2, name: "View unavailable" }) });
  for (const path of ["/vendors", "/vendors?vendor=9"]) {
    await page.goto(path);
    await expect(refusal).toBeVisible();
    await expect(page.getByRole("navigation", { name: "Workspace navigation", exact: true })).toBeVisible();
    await expect(page.getByRole("main").getByRole("button", { name: "Retry" })).toHaveCount(0);
  }

  await page.unrouteAll({ behavior: "wait" });
  await routeSession(page, operator);
  const inUseRevision = revisionOf(payroll, 3, "in_use", { status: "in_use" });
  const editedRevision = revisionOf(inUseRevision, 4, "edited", {
    dpaReference: null, dpaSignedOn: null, dpaExemptionReason: "Standard contractual clauses cover the transfer.",
  });
  await page.route(listPath, (route) => route.fulfill({ json: vendorPage(operator, [editedRevision]) }));
  await page.route("**/api/vendors/9", (route) => route.fulfill({
    json: { ...detail(operator, editedRevision), revisions: [editedRevision, inUseRevision], revisionsNextBefore: "cursor-2" },
  }));
  await page.route(/\/api\/vendors\/9\/revisions\?/, (route) => route.fulfill({
    status: 403, json: { error: "role_not_allowed" },
  }));

  await page.goto("/vendors?vendor=9&tab=history");
  await page.getByRole("button", { name: "Show earlier revisions" }).click();
  await expect(refusal).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Workspace navigation", exact: true })).toBeVisible();
  await expect(page.getByRole("main").getByRole("button", { name: "Retry" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Show earlier revisions" })).toHaveCount(0);
});

test("an in-use vendor that starts receiving personal data records why there is no agreement, and a proposed vendor is never asked", async ({ page }) => {
  await routeSession(page, operator);
  let current = helpdesk;
  const edits: Array<Record<string, unknown>> = [];
  await page.route(listPath, (route) => route.fulfill({ json: vendorPage(operator, [current, courier]) }));
  await page.route("**/api/vendors/21", (route) => route.fulfill({ json: detail(operator, current) }));
  await page.route("**/api/vendors/12", (route) => route.fulfill({ json: detail(operator, courier) }));
  await page.route("**/api/vendors/21/revisions", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    edits.push(body);
    current = { ...current, dataShared: "personal", dpaExemptionReason: String(body.dpaExemptionReason), change: "edited", revision: 4 };
    return route.fulfill({ status: 201, json: { access: operator, vendor: current } });
  });

  await page.goto("/?view=vendors&vendor=12");
  await page.getByRole("button", { name: "More actions for Courier Mail" }).click();
  await page.getByRole("menuitem", { name: "Edit details" }).click();
  const proposed = page.getByRole("dialog", { name: "Edit vendor" });
  await expect(proposed.getByRole("textbox", { name: /^Name/ })).toHaveValue("Courier Mail");
  await expect(proposed.getByRole("textbox", { name: /^Reason there is no data processing agreement/ })).toHaveCount(0);
  await proposed.getByRole("button", { name: "Cancel" }).click();

  await page.goto("/?view=vendors&vendor=21");
  await page.getByRole("button", { name: "More actions for Atlas Support Desk" }).click();
  await page.getByRole("menuitem", { name: "Edit details" }).click();
  const drawer = page.getByRole("dialog", { name: "Edit vendor" });
  const reason = drawer.getByRole("textbox", { name: /^Reason there is no data processing agreement/ });
  await expect(reason).toHaveCount(0);
  await drawer.getByRole("combobox", { name: /^Data shared/ }).click();
  await page.getByRole("option", { name: "Personal data", exact: true }).click();
  await expect(reason).toBeVisible();
  const save = drawer.getByRole("button", { name: "Save changes" });
  await expect(save).toBeDisabled();
  await reason.fill("Standard contractual clauses cover the transfer.");
  await expect(save).toBeEnabled();
  await save.click();
  await expect(toast(page, "Atlas Support Desk updated.")).toBeVisible();
  expect(edits).toHaveLength(1);
  expect(edits[0]).toMatchObject({
    expectedRevision: 3, dataShared: "personal", dpaReference: null, dpaExemptionReason: "Standard contractual clauses cover the transfer.",
  });
});

test("a high-tier review states what it must examine and cannot be saved until a report or a certificate with its document is given", async ({ page }) => {
  await routeSession(page, operator);
  await routeDocuments(page);
  const reviews: Array<Record<string, unknown>> = [];
  await page.route(listPath, (route) => route.fulfill({ json: vendorPage(operator, [payroll]) }));
  await page.route("**/api/vendors/9", (route) => route.fulfill({ json: detail(operator, payroll) }));
  const refusals = ["review_date_in_future", "review_evidence_required"];
  await page.route("**/api/vendors/9/reviews", (route) => {
    reviews.push(route.request().postDataJSON() as Record<string, unknown>);
    const refusal = refusals.shift();
    if (refusal) return route.fulfill({ status: 400, json: { error: refusal } });
    return route.fulfill({ status: 201, json: { access: operator, vendor: { ...payroll, revision: 6, change: "reviewed" } } });
  });

  await page.goto("/?view=vendors&vendor=9");
  await page.getByRole("button", { name: "Record review", exact: true }).first().click();
  const drawer = page.getByRole("dialog", { name: "Record review" });
  const submit = drawer.getByRole("button", { name: "Record review", exact: true });
  await expect(submit).toBeDisabled();
  await drawer.getByRole("textbox", { name: /^Certificate/ }).fill("ISO/IEC 27001");
  await expect(submit).toBeDisabled();
  await drawer.getByLabel("Certificate expires").fill("2027-12-31");
  // A typed certificate without its document is a note; it does not meet the tier.
  await expect(submit).toBeDisabled();
  await pickDocument(page, drawer, "certificate document", "Choose document");
  const picker = page.getByRole("dialog", { name: "Choose certificate document" });
  await picker.getByRole("combobox", { name: "Document" }).click();
  await page.getByRole("option", { name: ledgerDocument.title }).click();
  await picker.getByRole("button", { name: "Use this version" }).click();
  await expect(picker).toHaveCount(0);
  // The evidence is complete, but the decision is still the reviewer's to make.
  await expect(drawer.getByRole("radio", { name: "Continue", exact: true })).not.toBeChecked();
  await expect(drawer.getByRole("radio", { name: "Continue with conditions", exact: true })).not.toBeChecked();
  await expect(drawer.getByRole("radio", { name: "End the relationship", exact: true })).not.toBeChecked();
  await expectBlockedWithReason(drawer, submit);
  await submit.dispatchEvent("click");
  expect(reviews).toHaveLength(0);
  await drawer.getByRole("radio", { name: "Continue", exact: true }).check();
  await expect(submit).toBeEnabled();

  const reviewedOn = drawer.getByLabel("Reviewed on");
  await submit.click();
  await expect(reviewedOn).toHaveAttribute("aria-invalid", "true");
  await expect(reviewedOn).toHaveAccessibleDescription(/\S/);
  const certificate = drawer.getByRole("group", { name: "Certificate document" });
  await expect(certificate).not.toHaveAttribute("aria-describedby", /vendor-review-certificate-status/);
  await reviewedOn.fill("2026-11-20");
  await expect(reviewedOn).not.toHaveAttribute("aria-invalid", "true");

  await submit.click();
  await expect(certificate).toHaveAttribute("aria-describedby", /vendor-review-certificate-status/);
  await expect(reviewedOn).not.toHaveAttribute("aria-invalid", "true");
  await submit.click();
  await expect(toast(page, "Review of Ledger Payroll recorded.")).toBeVisible();
  expect(reviews).toHaveLength(3);
  expect(reviews[2]).toMatchObject({
    expectedRevision: 5, decision: "continue", report: null, questionnaire: null,
    certificate: { name: "ISO/IEC 27001", expiresOn: "2027-12-31", document: { documentId: "4", version: 2 } },
  });
});

test("history shows only the fields each revision changed with old and new values, and pages back to earlier revisions", async ({ page }) => {
  await routeSession(page, operator);
  const proposedRevision = revisionOf(payroll, 1, "created", {
    status: "proposed", dpaReference: null, dpaSignedOn: null, approvedOn: null, approvedByMemberId: null, approvedBy: null,
    tier: null, tierAnswers: null, lastReviewedOn: null, certificateName: null, certificateExpiresOn: null,
  });
  const approvedRevision = revisionOf(proposedRevision, 2, "approved", {
    status: "approved", dpaReference: "DPA-2026-04", dpaSignedOn: "2026-04-01", approvedOn: "2026-04-02", approvedByMemberId: "priya", approvedBy: person("priya", "Priya Shah"),
  });
  const inUseRevision = revisionOf(approvedRevision, 3, "in_use", { status: "in_use" });
  const editedRevision = revisionOf(inUseRevision, 4, "edited", {
    dpaReference: null, dpaSignedOn: null, dpaExemptionReason: "Standard contractual clauses cover the transfer.",
  });
  const requests: string[] = [];
  await page.route(listPath, (route) => route.fulfill({ json: vendorPage(operator, [editedRevision]) }));
  await page.route("**/api/vendors/9", (route) => route.fulfill({
    json: { ...detail(operator, editedRevision), revisions: [editedRevision, inUseRevision], revisionsNextBefore: "cursor-2" },
  }));
  await page.route(/\/api\/vendors\/9\/revisions\?/, (route) => {
    requests.push(new URL(route.request().url()).searchParams.get("before") ?? "");
    return route.fulfill({ json: { access: operator, revisions: [approvedRevision, proposedRevision], nextBefore: null } });
  });

  await page.goto("/?view=vendors&vendor=9&tab=history");
  const items = page.getByRole("list").getByRole("listitem").filter({ hasText: /^Revision/ });
  await expect(items).toHaveCount(2);
  const edited = items.filter({ hasText: "Revision 4" });
  await expect(edited.getByRole("term")).toHaveCount(2);
  await expect(edited.getByText("DPA-2026-04")).toBeVisible();
  await expect(edited.getByText("Standard contractual clauses cover the transfer.")).toBeVisible();
  await expect(edited.getByRole("button", { name: "Show full revision" })).toBeVisible();
  await edited.getByRole("button", { name: "Show full revision" }).click();
  expect(await edited.getByRole("term").count()).toBeGreaterThan(2);

  const oldest = items.filter({ hasText: "Revision 3" });
  await expect(oldest.getByRole("term")).toHaveCount(0);
  await expect(oldest.getByRole("button", { name: "Show full revision" })).toBeVisible();
  expect(requests).toEqual([]);
  await page.getByRole("button", { name: "Show earlier revisions" }).click();
  await expect(items).toHaveCount(4);
  expect(requests).toEqual(["cursor-2"]);
  await expect(page.getByRole("button", { name: "Show earlier revisions" })).toHaveCount(0);
  await expect(items.filter({ hasText: "Revision 3" }).getByRole("term")).toHaveCount(1);
  const first = items.filter({ hasText: "Revision 1" });
  await expect(first.getByRole("term")).toHaveCount(0);
  await expect(first.getByRole("button", { name: "Show full revision" })).toBeVisible();
});

test("the Vendors breadcrumb and 404 Back to vendors link carry the active list and search back to the register", async ({ page }) => {
  await routeSession(page, operator);
  await page.route(listPath, (route) => route.fulfill({ json: vendorPage(operator, [payroll]) }));
  await page.route("**/api/vendors/9", (route) => route.fulfill({ json: detail(operator, payroll) }));
  await page.route("**/api/vendors/999", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));

  await page.goto("/?view=vendors&list=subprocessors&q=ledger");
  await page.getByRole("link", { name: "Ledger Payroll" }).click();
  const peek = page.getByRole("dialog", { name: "Ledger Payroll" });
  await expect(peek).toBeVisible();
  await peek.getByRole("link", { name: "Open full record" }).click();
  await expect(page.getByRole("heading", { name: "Ledger Payroll", level: 1 })).toBeVisible();
  const crumb = page.getByRole("navigation", { name: "Vendor navigation" }).getByRole("link", { name: "Vendors" });
  await expect(crumb).toHaveAttribute("href", "/vendors?list=subprocessors&q=ledger");
  await crumb.click();
  await expect(page).toHaveURL(/list=subprocessors&q=ledger$/);
  await expect(page.getByRole("searchbox", { name: "Search vendors" })).toHaveValue("ledger");
  await expect(page.getByRole("link", { name: "Ledger Payroll" })).toBeVisible();

  await page.goto("/vendors?list=subprocessors&q=ledger&vendor=999");
  await expect(page.getByRole("heading", { name: "Vendor not found", level: 1 })).toBeVisible();
  await expect(page.getByRole("button", { name: "Back to vendors" })).toHaveCount(0);
  const back = page.getByRole("link", { name: "Back to vendors", exact: true });
  await expect(back).toHaveAttribute("href", "/vendors?list=subprocessors&q=ledger");
  await back.click();
  await expect(page).toHaveURL("/vendors?list=subprocessors&q=ledger");
  await expect(page.getByRole("searchbox", { name: "Search vendors" })).toHaveValue("ledger");
});

async function openPayroll(page: Page) {
  await routeSession(page, operator);
  await routeDocuments(page);
  await page.route(listPath, (route) => route.fulfill({ json: vendorPage(operator, [payroll]) }));
  await page.route("**/api/vendors/9", (route) => route.fulfill({ json: detail(operator, payroll) }));
  await page.goto("/?view=vendors&vendor=9");
  await expect(page.getByRole("heading", { name: "Ledger Payroll", level: 1 })).toBeVisible();
}

test("a vendor reference typed and cleared again is not a change, and offboarding tracks unsaved disposition changes", async ({ page }) => {
  await openPayroll(page);
  const discard = discardDialog(page);

  await page.getByRole("button", { name: "More actions for Ledger Payroll" }).click();
  await page.getByRole("menuitem", { name: "Edit details" }).click();
  const edit = page.getByRole("dialog", { name: "Edit vendor", exact: true });
  await expect(edit).toBeVisible();
  const contract = edit.getByRole("textbox", { name: /^Contract reference/ });
  await contract.fill("MSA-2026");
  await contract.fill("");
  await page.keyboard.press("Escape");
  await expect(edit).toBeHidden();
  await expect(discard).toHaveCount(0);

  const openOffboard = async () => {
    await page.getByRole("button", { name: "More actions for Ledger Payroll" }).click();
    await page.getByRole("menuitem", { name: "Offboard" }).click();
    const drawer = page.getByRole("dialog", { name: "Offboard vendor", exact: true });
    await expect(drawer).toBeVisible();
    return drawer;
  };
  const untouched = await openOffboard();
  await page.keyboard.press("Escape");
  await expect(untouched).toBeHidden();
  await expect(discard).toHaveCount(0);

  const offboard = await openOffboard();
  await offboard.getByRole("radio", { name: "Data returned", exact: true }).check();
  await offboard.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(discard).toBeVisible();
  await discard.getByRole("button", { name: "Keep editing", exact: true }).click();
  await expect(discard).toBeHidden();
  await expect(offboard.getByRole("radio", { name: "Data returned", exact: true })).toBeChecked();
  await offboard.getByRole("button", { name: "Cancel", exact: true }).click();
  await discard.getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(offboard).toBeHidden();
});

test("vendor reviews and the review form's document field name the API token for token-uploaded documents", async ({ page }) => {
  const tokenName = "Vendor report sync";
  const tokenReview: components["schemas"]["VendorReview"] = {
    id: "70",
    vendorId: payroll.id,
    vendorRevision: payroll.revision,
    reviewedOn: "2026-11-20",
    reviewerMemberId: operator.memberId,
    reviewer: person(operator.memberId, "Priya Shah"),
    decision: "continue",
    decisionNotes: "Checked the latest assurance report.",
    report: { documentId: "4", version: 1, title: "SOC 2 Type II report", fileName: "soc2.pdf", uploadedThrough: tokenName },
    questionnaire: { documentId: "5", version: 1, title: "Security questionnaire", fileName: "sig.pdf" },
    certificate: {
      name: "ISO/IEC 27001",
      expiresOn: "2027-11-20",
      document: { documentId: "6", version: 1, title: "ISO certificate", fileName: "iso.pdf", uploadedThrough: tokenName },
    },
    documentsNotShared: 0,
    findings: [],
    recordedAt: "2026-11-20T12:00:00Z",
  };

  for (const session of [operator, reviewer]) {
    await routeSession(page, session);
    await page.route(listPath, (route) => route.fulfill({ json: vendorPage(session, [payroll]) }));
    await page.route("**/api/vendors/9", (route) => route.fulfill({
      json: { ...detail(session, payroll), reviews: [tokenReview] },
    }));
    await page.goto("/?view=vendors&vendor=9");
    const reviewItem = page.getByRole("list", { name: "Reviews" }).getByRole("listitem").first();
    const examined = (label: string) => reviewItem.getByRole("term").filter({ hasText: label }).locator("+ dd");
    await expect(examined("Report")).toContainText("SOC 2 Type II report");
    await expect(examined("Report")).toContainText(tokenName);
    await expect(examined("Certificate")).toContainText("ISO/IEC 27001");
    await expect(examined("Certificate")).toContainText(tokenName);
    const questionnaire = examined("Questionnaire");
    await expect(questionnaire).toContainText("Security questionnaire");
    await expect(questionnaire).not.toContainText(/API token/);
  }

  // Picking a token-uploaded version in the Record review drawer shows the token label in DocumentField immediately.
  const memberVersion = documentVersion({
    version: 2, digest: `sha256:${"b".repeat(64)}`, sizeBytes: 1024, contentType: "application/pdf", fileName: "soc2-v2.pdf",
    uploadedByMemberId: operator.memberId, uploadedAt: "2026-11-25T10:00:00Z",
  });
  const tokenVersions = [
    memberVersion,
    { ...memberVersion, version: 1, digest: `sha256:${"a".repeat(64)}`, fileName: "soc2-v1.pdf", uploadedAt: "2026-11-20T10:00:00Z", uploadedThrough: tokenName },
  ];
  const tokenDocument = apiDocument("4", "SOC 2 Type II report", memberVersion);
  const documentLimits = { maxBytes: 8388608, contentTypes: ["application/pdf"] };
  await routeSession(page, operator);
  await page.route(listPath, (route) => route.fulfill({ json: vendorPage(operator, [payroll]) }));
  await page.route("**/api/vendors/9", (route) => route.fulfill({ json: detail(operator, payroll) }));
  await page.route("**/api/documents", (route) => route.fulfill({
    json: {
      access: operator,
      documents: [tokenDocument],
      total: 1,
      nextBefore: null,
      limits: documentLimits,
    } satisfies components["schemas"]["DocumentPage"],
  }));
  await page.route("**/api/documents/4", (route) => route.fulfill({
    json: {
      access: operator,
      document: tokenDocument,
      nextBefore: null,
      limits: documentLimits,
      versions: tokenVersions,
    } satisfies components["schemas"]["DocumentDetail"],
  }));
  await page.goto("/?view=vendors&vendor=9");
  await page.getByRole("button", { name: "Record review", exact: true }).first().click();
  const drawer = page.getByRole("dialog", { name: "Record review" });
  await pickDocument(page, drawer, "report received", "Choose document");
  const picker = page.getByRole("dialog", { name: "Choose report" });
  await picker.getByRole("combobox", { name: "Document" }).click();
  await page.getByRole("option", { name: "SOC 2 Type II report" }).click();
  await picker.getByRole("combobox", { name: "Version" }).click();
  await page.getByRole("option", { name: /^Version 1/ }).click();
  await picker.getByRole("button", { name: "Use this version" }).click();
  await expect(picker).toHaveCount(0);
  const reportField = drawer.getByRole("group", { name: "Report received" });
  await expect(reportField).toContainText(tokenName);
  // Picking a member-uploaded version clears the token attribution.
  await pickDocument(page, drawer, "report received", "Choose document");
  const picker2 = page.getByRole("dialog", { name: "Choose report" });
  await picker2.getByRole("combobox", { name: "Document" }).click();
  await page.getByRole("option", { name: "SOC 2 Type II report" }).click();
  await picker2.getByRole("button", { name: "Use this version" }).click();
  await expect(reportField).toContainText("version 2");
  await expect(reportField).not.toContainText(/API token/);
});

const reviewedCourier: Vendor = { ...courier, lastReviewedOn: "2026-11-05" };

test("a vendor with a tier and no review starts its review first, and approval is the primary only once a review exists", async ({ page }) => {
  await routeSession(page, operator);
  let current = courier;
  await page.route(listPath, (route) => route.fulfill({ json: vendorPage(operator, [current]) }));
  await page.route("**/api/vendors/12", (route) => route.fulfill({ json: detail(operator, current) }));

  await page.goto("/?view=vendors&vendor=12");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(["Courier Mail"]);
  // The one primary is Start review; it opens the review questionnaire, and neither Approve nor a second review button competes with it.
  const start = page.getByRole("link", { name: "Start review", exact: true });
  await expect(start).toHaveAttribute("href", /tab=questionnaire/);
  await expect(page.getByRole("button", { name: "Approve", exact: true })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Review questionnaire", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Review questionnaire", exact: true })).toHaveCount(0);
  // Nothing is taken away: a review can still be recorded directly, and the vendor can still be approved.
  await page.getByRole("button", { name: "More actions for Courier Mail" }).click();
  await expect(page.getByRole("menuitem", { name: "Record review", exact: true })).toBeVisible();
  await page.getByRole("menuitem", { name: "Approve", exact: true }).click();
  await expect(page.getByRole("dialog", { name: "Approve vendor" })).toBeVisible();
  await page.getByRole("dialog", { name: "Approve vendor" }).getByRole("button", { name: "Cancel" }).click();

  // Once a review exists, the primary is the next step of the vendor's life.
  current = reviewedCourier;
  await page.goto("/?view=vendors&vendor=12");
  await expect(page.getByRole("button", { name: "Approve", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Start review", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Start review", exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "More actions for Courier Mail" }).click();
  await expect(page.getByRole("menuitem", { name: "Approve", exact: true })).toHaveCount(0);
  await expect(page.getByRole("menuitem", { name: "Record review", exact: true })).toBeVisible();
});

test("the vendor peek offers Start review as its one primary until a review exists", async ({ page }) => {
  await routeSession(page, operator);
  await page.route(listPath, (route) => route.fulfill({ json: vendorPage(operator, [courier]) }));
  await page.route("**/api/vendors/12", (route) => route.fulfill({ json: detail(operator, courier) }));

  await page.goto("/?view=vendors&peek=vendor:12");
  const peek = page.getByRole("dialog", { name: "Courier Mail" });
  await expect(peek.getByRole("link", { name: "Start review", exact: true })).toHaveAttribute("href", /tab=questionnaire/);
  await expect(peek.getByRole("button", { name: "Approve", exact: true })).toHaveCount(0);
});

test("an ended vendor offers no review action", async ({ page }) => {
  await routeSession(page, operator);
  const ended: Vendor = {
    ...courier, status: "ended", endedOn: today, dataDisposition: "deleted", dispositionConfirmation: "Deletion certificate received.",
    nextReviewOn: null, reviewState: "not_scheduled", change: "ended", revision: 4,
  };
  await page.route(listPath, (route) => route.fulfill({ json: vendorPage(operator, [ended]) }));
  await page.route("**/api/vendors/12", (route) => route.fulfill({ json: detail(operator, ended) }));

  await page.goto("/?view=vendors&vendor=12");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(["Courier Mail"]);
  for (const name of ["Start review", "Record review", "Review questionnaire", "Approve", "Mark in use"]) {
    await expect(page.getByRole("button", { name, exact: true })).toHaveCount(0);
    await expect(page.getByRole("link", { name, exact: true })).toHaveCount(0);
  }
  await page.getByRole("button", { name: "More actions for Courier Mail" }).click();
  await expect(page.getByRole("menuitem")).toHaveText(["Reopen vendor"]);
});

test("a vendor with a linked data processing agreement is approved without asking for a reason, and the reason recorded earlier stays", async ({ page }) => {
  await routeSession(page, operator);
  const linked: Vendor = {
    ...reviewedCourier, dpaUrl: "https://courier.example.com/legal/dpa", dpaExemptionReason: "Recorded before the agreement was linked.",
  };
  const approvals: Array<Record<string, unknown>> = [];
  await page.route(listPath, (route) => route.fulfill({ json: vendorPage(operator, [linked]) }));
  await page.route("**/api/vendors/12", (route) => route.fulfill({ json: detail(operator, linked) }));
  await page.route("**/api/vendors/12/approval", (route) => {
    approvals.push(route.request().postDataJSON() as Record<string, unknown>);
    return route.fulfill({ status: 201, json: { access: operator, vendor: { ...linked, status: "approved", revision: 3 } } });
  });

  // The agreement is linked, and the reason given while there was none is still on the record.
  await page.goto("/?view=vendors&vendor=12&tab=details");
  await expect(page.getByText(/Linked below\. Earlier reason there was none: Recorded before the agreement was linked\./)).toBeVisible();

  await page.getByRole("button", { name: "Approve", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Approve vendor" });
  await expect(drawer.getByRole("textbox", { name: /^Reason there is no data processing agreement/ })).toHaveCount(0);
  const approve = drawer.getByRole("button", { name: "Approve", exact: true });
  await expect(approve).toBeEnabled();
  await approve.click();
  await expect(toast(page, "Courier Mail approved.")).toBeVisible();
  expect(approvals).toHaveLength(1);
  expect(approvals[0]).toMatchObject({ dpaExemptionReason: "Recorded before the agreement was linked." });
});

test("an edit that does not touch the data processing agreement keeps the reason recorded for it", async ({ page }) => {
  await routeSession(page, operator);
  const linked: Vendor = {
    ...reviewedCourier, status: "in_use", approvedOn: "2026-11-06", approvedByMemberId: "priya", approvedBy: person("priya", "Priya Shah"),
    dpaUrl: "https://courier.example.com/legal/dpa", dpaExemptionReason: "Recorded before the agreement was linked.",
  };
  const edits: Array<Record<string, unknown>> = [];
  await page.route(listPath, (route) => route.fulfill({ json: vendorPage(operator, [linked]) }));
  await page.route("**/api/vendors/12", (route) => route.fulfill({ json: detail(operator, linked) }));
  await page.route("**/api/vendors/12/revisions", (route) => {
    edits.push(route.request().postDataJSON() as Record<string, unknown>);
    return route.fulfill({ status: 201, json: { access: operator, vendor: { ...linked, revision: 4 } } });
  });

  await page.goto("/?view=vendors&vendor=12");
  await page.getByRole("button", { name: "More actions for Courier Mail" }).click();
  await page.getByRole("menuitem", { name: "Edit details" }).click();
  const drawer = page.getByRole("dialog", { name: "Edit vendor" });
  // The agreement is linked, so the form does not ask for a reason; the one on the record is not shown as a field.
  await expect(drawer.getByRole("textbox", { name: /^Reason there is no data processing agreement/ })).toHaveCount(0);
  await drawer.getByRole("textbox", { name: /^Service provided/ }).fill("Transactional email for receipts and invoices");
  await drawer.getByRole("button", { name: "Save changes" }).click();
  await expect(toast(page, "Courier Mail updated.")).toBeVisible();
  expect(edits).toHaveLength(1);
  expect(edits[0]).toMatchObject({
    service: "Transactional email for receipts and invoices",
    dpaUrl: "https://courier.example.com/legal/dpa",
    dpaExemptionReason: "Recorded before the agreement was linked.",
  });
});

test("giving an in-use vendor that shares personal data a data processing agreement link takes the reason field away", async ({ page }) => {
  await routeSession(page, operator);
  const edits: Array<Record<string, unknown>> = [];
  await page.route(listPath, (route) => route.fulfill({ json: vendorPage(operator, [helpdesk]) }));
  await page.route("**/api/vendors/21", (route) => route.fulfill({ json: detail(operator, helpdesk) }));
  await page.route("**/api/vendors/21/revisions", (route) => {
    edits.push(route.request().postDataJSON() as Record<string, unknown>);
    return route.fulfill({ status: 201, json: { access: operator, vendor: { ...helpdesk, dataShared: "personal", revision: 4 } } });
  });

  await page.goto("/?view=vendors&vendor=21");
  await page.getByRole("button", { name: "More actions for Atlas Support Desk" }).click();
  await page.getByRole("menuitem", { name: "Edit details" }).click();
  const drawer = page.getByRole("dialog", { name: "Edit vendor" });
  await drawer.getByRole("combobox", { name: /^Data shared/ }).click();
  await page.getByRole("option", { name: "Personal data", exact: true }).click();
  const reason = drawer.getByRole("textbox", { name: /^Reason there is no data processing agreement/ });
  const save = drawer.getByRole("button", { name: "Save changes" });
  await expect(reason).toBeVisible();
  await expect(save).toBeDisabled();
  await drawer.getByRole("textbox", { name: /^Data processing agreement link/ }).fill("https://atlas.example.com/legal/dpa");
  await expect(reason).toHaveCount(0);
  await expect(save).toBeEnabled();
  await save.click();
  await expect(toast(page, "Atlas Support Desk updated.")).toBeVisible();
  expect(edits).toHaveLength(1);
  expect(edits[0]).toMatchObject({
    dataShared: "personal", dpaReference: null, dpaUrl: "https://atlas.example.com/legal/dpa", dpaExemptionReason: null,
  });
});
