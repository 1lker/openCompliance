import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";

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
  id: "12", name: "Courier Mail", service: "Transactional email for receipts", ownerMemberId: "priya", ownerName: "Priya Shah",
  status: "proposed", dataShared: "personal", processingRole: "subprocessor", country: "Ireland",
  contractReference: null, contractSignedOn: null, dpaReference: null, dpaSignedOn: null, dpaExemptionReason: null,
  tier: "high", tierAnswers: { system_access: "no" }, tierAssessedOn: "2026-11-02", lastReviewedOn: null,
  nextReviewOn: "2027-11-02", reviewState: "upcoming", certificateState: "no_certificate", certificateName: null,
  certificateExpiresOn: null, approvedOn: null, approvedByMemberId: null, approvedByName: null, approvalConditions: null,
  endedOn: null, dataDisposition: null, dispositionConfirmation: null, change: "tiered", revision: 2,
  createdAt: "2026-11-02T09:00:00Z", createdByMemberId: "priya", revisedAt: "2026-11-02T09:05:00Z",
  revisedByMemberId: "priya", revisedByName: "Priya Shah",
};

const payroll: Vendor = {
  ...courier, id: "9", name: "Ledger Payroll", service: "Payroll processing", status: "in_use", processingRole: "processor",
  dpaReference: "DPA-2026-04", dpaSignedOn: "2026-04-01", approvedOn: "2026-04-02", approvedByMemberId: "priya",
  approvedByName: "Priya Shah", lastReviewedOn: "2025-11-01", nextReviewOn: "2026-11-01", reviewState: "overdue",
  certificateState: "expiring", certificateName: "ISO/IEC 27001", certificateExpiresOn: "2026-12-20", change: "reviewed", revision: 5,
};

function vendorPage(access: WorkspaceAccess, vendors: Vendor[]): VendorPage {
  return { access, tiering, vendors, total: vendors.length, nextBefore: null };
}

function detail(access: WorkspaceAccess, vendor: Vendor): VendorDetail {
  return { access, tiering, vendor, reviews: [], revisions: [vendor] };
}

async function routeSession(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

async function expectNoViolations(page: Page) {
  const scan = await scanAccessibility(page, (axe) => axe.include(".vendors-page").withTags(["wcag2a", "wcag2aa", "wcag22aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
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
      ...current, status: "approved", approvedOn: today, approvedByMemberId: "priya", approvedByName: "Priya Shah",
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
  await expectNoViolations(page);

  await table.getByRole("link", { name: "Courier Mail" }).click();
  await expect(page).toHaveURL(/view=vendors&vendor=12/);
  await expect(page.getByRole("heading", { name: "Courier Mail", level: 1 })).toBeVisible();
  await page.getByRole("button", { name: "Approve", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Approve vendor" });
  await expect(drawer.getByText("Record why there is no data processing agreement.")).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Approve", exact: true })).toBeDisabled();
  await drawer.getByRole("textbox", { name: /^Reason there is no data processing agreement/ }).fill("Covered by the master services agreement.");
  await drawer.getByRole("button", { name: "Approve", exact: true }).click();
  await expect(drawer.getByRole("alert").filter({ hasText: "The vendor changed since you opened it." })).toBeVisible();
  await drawer.getByRole("button", { name: "Approve", exact: true }).click();
  await expect(page.getByRole("status").filter({ hasText: "Courier Mail approved." })).toBeVisible();
  expect(writes.map(({ path }) => path)).toEqual(["approval", "approval"]);
  expect(writes[0]!.body).toEqual({
    workspaceId: operator.workspaceId, memberId: operator.memberId, requestId: expect.any(String), expectedRevision: 2,
    approvedOn: today, conditions: null, dpaExemptionReason: "Covered by the master services agreement.",
  });
  expect(writes[1]!.body.requestId).toBe(writes[0]!.body.requestId);
  await expect(page.getByRole("button", { name: "Mark in use", exact: true })).toBeVisible();
  await expectNoViolations(page);

  await page.getByRole("button", { name: "More actions for Courier Mail" }).click();
  await page.getByRole("menuitem", { name: "Offboard" }).click();
  const offboard = page.getByRole("dialog", { name: "Offboard vendor" });
  await offboard.getByRole("textbox", { name: /^Confirmation/ }).fill("Deletion certificate received.");
  await offboard.getByRole("button", { name: "Offboard", exact: true }).click();
  const confirm = page.getByRole("alertdialog", { name: "Offboard Courier Mail?" });
  await expect(confirm).toContainText("Its reviews and history stay.");
  expect(writes).toHaveLength(2);
  await confirm.getByRole("button", { name: "Offboard vendor" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Courier Mail offboarded." })).toBeVisible();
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
  await page.route("**/api/vendors/12", (route) => route.fulfill({ status: 403, json: { error: "vendor_access_denied" } }));

  await page.goto("/?view=vendors");
  await expect(page.getByRole("table", { name: "Vendors" }).getByRole("link", { name: "Ledger Payroll" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Add vendor" })).toHaveCount(0);
  await page.getByRole("button", { name: "Subprocessors", exact: true }).click();
  await expect(page).toHaveURL(/list=subprocessors/);
  await expect(page.getByRole("heading", { name: "No subprocessors in use" })).toBeVisible();
  expect(lists).toEqual(["all", "subprocessors"]);
  await expectNoViolations(page);

  await page.goto("/?view=vendors&vendor=12");
  await expect(page.getByRole("heading", { name: "This vendor is not shared with you", level: 1 })).toBeVisible();
  await expect(page.getByRole("button", { name: "Approve" })).toHaveCount(0);
});

test("testers and participants never request vendors", async ({ page }) => {
  for (const role of ["tester", "participant"] as const) {
    let requested = false;
    await page.unrouteAll();
    await routeSession(page, { ...operator, role });
    await page.route(/\/api\/vendors/, (route) => {
      requested = true;
      return route.fulfill({ status: 403, json: { error: "vendor_access_denied" } });
    });
    await page.goto("/?view=vendors");
    await page.waitForLoadState("networkidle");
    await expect(page.getByRole("table")).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Add vendor" })).toHaveCount(0);
    expect(requested).toBe(false);
  }
});
