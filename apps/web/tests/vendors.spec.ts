import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";
import { expectBlockedWithReason } from "./support/submitReason";

type Vendor = components["schemas"]["Vendor"];
type VendorDetail = components["schemas"]["VendorDetail"];
type VendorPage = components["schemas"]["VendorPage"];
type Tiering = components["schemas"]["Tiering"];

const operator = { workspaceId: "vendor-fixture", memberId: "priya", role: "operator" } satisfies WorkspaceAccess;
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
  await expect(table.getByRole("row", { name: /Ledger Payroll/ }).getByText("In use", { exact: true })).toBeVisible();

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
