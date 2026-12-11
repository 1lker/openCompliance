import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";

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
  return { access, tiering, vendors, total: vendors.length, nextBefore: null, owners };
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
  let current = courier;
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
  await expect(page.getByRole("heading", { name: "Vendors", exact: true, level: 1 })).toBeVisible();
  await expect(page.getByRole("button", { name: "Add vendor", exact: true })).toBeVisible();
  const table = page.getByRole("table", { name: "Vendors" });
  await expect(table.getByRole("link", { name: "Ledger Payroll" })).toBeVisible();
  await expect(table.getByText("Overdue", { exact: false }).first()).toBeVisible();
  await expect(table.getByRole("row", { name: /Courier Mail/ }).getByText("Proposed", { exact: true })).toBeVisible();
  await expect(table.getByRole("row", { name: /Ledger Payroll/ }).getByText("In use", { exact: true })).toBeVisible();

  await table.getByRole("link", { name: "Courier Mail" }).click();
  if ((page.viewportSize()?.width ?? 1440) >= 640) {
    const peek = page.getByRole("dialog", { name: "Courier Mail" });
    await expect(peek).toBeVisible();
    await peek.getByRole("link", { name: "Open full record" }).click();
  }
  await expect(page).toHaveURL(/\/vendors\?vendor=12/);
  await expect(page.getByRole("heading", { name: "Courier Mail", level: 1 })).toBeVisible();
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
  await offboard.getByRole("textbox", { name: /^Confirmation/ }).fill("Deletion certificate received.");
  await offboard.getByRole("button", { name: "Offboard", exact: true }).click();
  const confirm = page.getByRole("alertdialog", { name: "Offboard Courier Mail?" });
  await expect(confirm).toContainText("Its reviews and history stay.");
  expect(writes).toHaveLength(2);
  await confirm.getByRole("button", { name: "Offboard vendor" }).click();
  await expect(toast(page, "Courier Mail offboarded.")).toBeVisible();
  expect(writes[2]!.body).toMatchObject({ expectedRevision: 3, endedOn: today, dataDisposition: "deleted", confirmation: "Deletion certificate received." });
  await expect(page.getByRole("button", { name: "Record review", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "More actions for Courier Mail" })).toHaveCount(0);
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
  await page.getByRole("tab", { name: "Subprocessors", exact: true }).click();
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
  await drawer.getByRole("button", { name: "Choose certificate document" }).click();
  const picker = page.getByRole("dialog", { name: "Choose certificate document" });
  await picker.getByRole("combobox", { name: "Document" }).click();
  await page.getByRole("option", { name: ledgerDocument.title }).click();
  await picker.getByRole("button", { name: "Use this version" }).click();
  await expect(picker).toHaveCount(0);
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
    expectedRevision: 5, report: null, questionnaire: null,
    certificate: { name: "ISO/IEC 27001", expiresOn: "2027-12-31", document: { documentId: "4", version: 2 } },
  });
});
