import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { person } from "./support/people";

type Vendor = components["schemas"]["Vendor"];
type VendorDetail = components["schemas"]["VendorDetail"];
type VendorReview = components["schemas"]["VendorReview"];
type FindingRemediation = components["schemas"]["FindingRemediation"];

const operator = { workspaceId: "northwind", memberId: "priya", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "auditor", role: "reviewer" } satisfies WorkspaceAccess;
const priya = person("priya", "Priya Shah");
const omar = person("omar", "Omar Haddad");
const note = "Ledger Payroll signed a 72-hour breach notice addendum on 3 Dec 2026.";

const vendor: Vendor = {
  id: "9", name: "Ledger Payroll", service: "Payroll processing", ownerMemberId: "priya", owner: priya,
  status: "in_use", dataShared: "personal", processingRole: "processor", country: "Ireland",
  contractReference: "MSA-2026-11", contractSignedOn: "2026-03-30", dpaReference: "DPA-2026-04", dpaSignedOn: "2026-04-01",
  dpaExemptionReason: null, tier: "high", tierAnswers: { system_access: "no" }, tierAssessedOn: "2026-03-30",
  lastReviewedOn: "2026-11-20", nextReviewOn: "2027-11-20", reviewState: "upcoming", certificateState: "valid",
  certificateName: "ISO/IEC 27001", certificateExpiresOn: "2027-06-30", approvedOn: "2026-04-02", approvedByMemberId: "priya",
  approvedBy: priya, approvalConditions: null, endedOn: null, dataDisposition: null, dispositionConfirmation: null,
  legalEntity: null, website: null, trustPageUrl: null, securityPageUrl: null, dpaUrl: null, subprocessorsUrl: null,
  catalogVendorId: null,
  change: "reviewed", revision: 5, createdAt: "2026-03-30T09:00:00Z", createdByMemberId: "priya",
  revisedAt: "2026-11-20T10:00:00Z", revisedByMemberId: "priya", revisedBy: priya,
};

function review(remediation: FindingRemediation | null): VendorReview {
  return {
    id: "31", vendorId: vendor.id, vendorRevision: 5, reviewedOn: "2026-11-20", reviewerMemberId: "priya",
    reviewer: priya, report: { documentId: "7", version: 2, title: "SOC 2 Type II report 2026", fileName: "soc2.pdf" },
    questionnaire: null, certificate: null, documentsNotShared: 0, decision: "continue_with_conditions",
    decisionNotes: "Continue while the notice window is agreed.",
    findings: [{
      id: "54", title: "No breach notice window in the contract", description: null, riskId: null, riskTitle: null, remediation,
    }],
    recordedAt: "2026-11-20T10:00:00Z",
  };
}

const opened: FindingRemediation = {
  id: "41", status: "open", owner: priya, unowned: false, severity: "high", dueOn: "2026-12-20", overdue: false,
  closureNote: null,
};
const ownerLeft: FindingRemediation = { ...opened, owner: person("omar", "Omar Haddad", false), unowned: true };
const ownerNowReviewer: FindingRemediation = { ...opened, owner: omar, unowned: true };

function detail(access: WorkspaceAccess, remediation: FindingRemediation | null): VendorDetail {
  return {
    access, vendor, reviews: [review(remediation)], revisions: [vendor], revisionsNextBefore: null,
    tiering: {
      formatVersion: 1, note: "Proposed defaults.", questions: [],
      dataShared: { source: "GDPR Art. 28", tiers: { none: "low", internal: "medium", personal: "high", special_category: "high" } },
      tiers: [{ id: "high", reviewInterval: "yearly", reviewMustExamineOneOf: ["report", "certificate"], source: "GDPR Art. 28(3)(h)" }],
    },
  };
}

function task(status: "open" | "verified", owner = priya) {
  return {
    id: "41", sourceKind: "vendor_finding", sourceId: "54", checkId: null, title: "No breach notice window in the contract",
    targetName: null, provider: null, failedAt: "2026-11-20T00:00:00Z", owner, unowned: false, severity: "high",
    defaultDueOn: "2026-12-20", dueOn: "2026-12-20", dueReason: null, overdue: false, status,
    closedBy: status === "verified" ? "decision" : null, proofCheckId: null, proofCheckedAt: null, fixDocument: null,
    closureNote: status === "verified" ? note : null,
    vendor: { vendorId: vendor.id, vendorName: vendor.name, reviewId: "31", reviewedOn: "2026-11-20", findingId: "54",
      findingTitle: "No breach notice window in the contract" },
    verifiedAt: status === "verified" ? "2026-12-04T09:00:00Z" : null, verifiedBy: status === "verified" ? priya : null,
    history: [],
  };
}

async function routeVendor(page: Page, access: WorkspaceAccess, read: () => FindingRemediation | null) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(`**/api/vendors/${vendor.id}`, (route) => route.fulfill({ json: detail(access, read()) }));
}

function toast(page: Page, text: string) {
  return page.getByRole("region", { name: "Notifications" }).getByText(text);
}

async function expectNoViolations(page: Page, include: string) {
  const scan = await scanAccessibility(page, (axe) => axe.include(include).withTags(["wcag2a", "wcag2aa", "wcag22aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
}

test("an operator opens an item from a vendor finding and closes it with a note", { tag: "@narrow" }, async ({ page }) => {
  let current: FindingRemediation | null = null;
  const writes: unknown[] = [];
  await routeVendor(page, operator, () => current);
  await page.route("**/api/remediations/due-dates?*", (route) => {
    const query = new URL(route.request().url()).searchParams;
    expect([query.get("sourceKind"), query.get("sourceId")]).toEqual(["vendor_finding", "54"]);
    return route.fulfill({ json: {
      discoveredOn: "2026-11-20", today: "2026-12-04",
      defaults: [
        { severity: "critical", dueOn: "2026-12-20" }, { severity: "high", dueOn: "2026-12-20" },
        { severity: "medium", dueOn: "2027-02-18" }, { severity: "low", dueOn: "2027-05-19" },
      ],
    } });
  });
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({ json: {
    access: operator, memberIds: ["priya"], members: [{ memberId: "priya", displayName: "Priya Shah" }], nextAfter: null,
  } }));
  await page.route(/\/api\/remediations$/, (route) => {
    writes.push(route.request().postDataJSON());
    current = opened;
    return route.fulfill({ json: task("open") });
  });
  await page.route("**/api/remediations/41/close", (route) => {
    writes.push(route.request().postDataJSON());
    current = { ...opened, status: "verified", closureNote: note };
    return route.fulfill({ json: task("verified") });
  });

  await page.goto(`/?view=vendors&vendor=${vendor.id}`);
  const finding = page.getByRole("group", { name: "No breach notice window in the contract" });
  await expect(finding.getByRole("button", { name: "Open item" })).toBeVisible();
  await finding.getByRole("button", { name: "Open item" }).click();
  const drawer = page.getByRole("dialog", { name: "Open item" });
  await drawer.getByRole("combobox", { name: "Owner" }).click();
  await page.getByRole("option", { name: /Priya Shah/ }).click();
  await drawer.getByText("High", { exact: true }).click();
  await drawer.getByRole("button", { name: "Open item" }).click();
  await expect(toast(page, "Remediation item opened.")).toBeVisible();
  expect(writes[0]).toMatchObject({
    workspaceId: "northwind", memberId: "priya", sourceKind: "vendor_finding", sourceId: "54", ownerMemberId: "priya",
    severity: "high", dueOn: "2026-12-20",
  });
  await expect(finding.getByText("Open", { exact: true })).toBeVisible();
  await expect(finding.getByText("Priya Shah")).toBeVisible();
  await expect(finding.getByRole("button", { name: "Open item" })).toHaveCount(0);
  // The button that opened the drawer is gone, so focus lands on the item's new state.
  await expect(finding.locator(":focus")).toContainText("Owner");
  await expect(finding.locator(":focus")).toContainText("Open");
  await expectNoViolations(page, "#astryx-app-shell-main");
  // On a narrow screen the toast sits over the finding, so it is dismissed first.
  await page.getByRole("region", { name: "Notifications" }).getByRole("button", { name: "Dismiss notification" }).click();
  await expect(toast(page, "Remediation item opened.")).toBeHidden();

  await finding.getByRole("button", { name: "More actions for the remediation item" }).click();
  await page.getByRole("menuitem", { name: "Close item" }).click();
  const closing = page.getByRole("dialog", { name: "Close item" });
  await expect(closing.getByRole("button", { name: "Close item" })).toBeDisabled();
  await closing.getByRole("textbox", { name: "Note" }).fill(note);
  await expectNoViolations(page, "dialog");
  await closing.getByRole("button", { name: "Close item" }).click();
  await expect(toast(page, "Remediation item closed.")).toBeVisible();
  expect(writes[1]).toEqual({ workspaceId: "northwind", memberId: "priya", note });
  await expect(finding.getByText("Closed", { exact: true })).toBeVisible();
  await expect(finding.getByText(note)).toBeVisible();
  await expect(finding.getByRole("button", { name: "More actions for the remediation item" })).toHaveCount(0);
  await expect(finding.locator(":focus")).toContainText("Closed");
});

test("an operator gives an open item whose owner left a new owner, with severity and due date unchanged", async ({ page }) => {
  let current: FindingRemediation = ownerLeft;
  const writes: unknown[] = [];
  await routeVendor(page, operator, () => current);
  await page.route("**/api/remediations/due-dates?*", (route) => route.fulfill({ status: 500, json: { error: "unused" } }));
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({ json: {
    access: operator, memberIds: ["priya", "omar"], nextAfter: null,
    members: [{ memberId: "priya", displayName: "Priya Shah" }, { memberId: "omar", displayName: "Omar Haddad" }],
  } }));
  await page.route(/\/api\/remediations$/, (route) => {
    writes.push(route.request().postDataJSON());
    current = { ...opened, owner: omar };
    return route.fulfill({ json: task("open", omar) });
  });

  await page.goto(`/?view=vendors&vendor=${vendor.id}`);
  const finding = page.getByRole("group", { name: "No breach notice window in the contract" });
  await expect(finding.getByText("No owner", { exact: true })).toBeVisible();
  await expect(finding).not.toContainText("Omar Haddad");
  await expect(finding.getByText(/Needs a new owner|Left the workspace|No longer an operator/)).toHaveCount(0);
  await expect(finding.getByRole("button", { name: "Open item" })).toHaveCount(0);
  const more = finding.getByRole("button", { name: "More actions for the remediation item" });
  await more.click();
  await page.getByRole("menuitem", { name: "Change owner" }).click();
  const drawer = page.getByRole("dialog", { name: "Change owner" });
  await expect(drawer.getByText("High · fixed when the task was recorded")).toBeVisible();
  await expect(drawer.getByText("20 Dec 2026 · fixed when the task was recorded")).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Change owner" })).toBeDisabled();
  await expectNoViolations(page, "dialog");
  // Cancel leaves the item as it was and returns to the menu that opened the drawer.
  await drawer.getByRole("button", { name: "Cancel" }).click();
  await expect(drawer).toBeHidden();
  await expect(more).toBeFocused();
  expect(writes).toHaveLength(0);

  await more.click();
  await page.getByRole("menuitem", { name: "Change owner" }).click();
  await drawer.getByRole("combobox", { name: "Owner" }).click();
  await page.getByRole("option", { name: /Omar Haddad/ }).click();
  await drawer.getByRole("button", { name: "Change owner" }).click();
  await expect(toast(page, "Owner changed.")).toBeVisible();
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({
    workspaceId: "northwind", memberId: "priya", sourceKind: "vendor_finding", sourceId: "54", ownerMemberId: "omar",
    severity: "high",
  });
  expect(writes[0]).not.toHaveProperty("dueOn");
  await expect(finding.getByText("Omar Haddad")).toBeVisible();
  await expect(finding.getByText("No owner", { exact: true })).toHaveCount(0);
  await expect(finding.getByText("Needs a new owner")).toHaveCount(0);
  await expect(finding.locator(":focus")).toContainText("Omar Haddad");
  await expectNoViolations(page, "#astryx-app-shell-main");
});

test("an open item whose former owner lost the operator role reads No owner without naming them", async ({ page }) => {
  await routeVendor(page, operator, () => ownerNowReviewer);
  await page.goto(`/?view=vendors&vendor=${vendor.id}`);
  const finding = page.getByRole("group", { name: "No breach notice window in the contract" });
  await expect(finding.getByText("No owner", { exact: true })).toBeVisible();
  await expect(finding).not.toContainText("Omar Haddad");
  await expect(finding.getByText(/Needs a new owner|No longer an operator|Left the workspace/)).toHaveCount(0);
});

test("a reviewer sees No owner on an open unowned item and sees a fixed item's owner without membership details", async ({ page }) => {
  // The response names the owner without membership status for a reviewer.
  let current: FindingRemediation = { ...ownerNowReviewer, owner: { id: "omar", displayName: "Omar Haddad" } };
  await routeVendor(page, reviewer, () => current);
  await page.goto(`/?view=vendors&vendor=${vendor.id}`);
  const finding = page.getByRole("group", { name: "No breach notice window in the contract" });
  await expect(finding.getByText("No owner", { exact: true })).toBeVisible();
  await expect(finding).not.toContainText("Omar Haddad");
  await expect(finding.getByText(/Needs a new owner|No longer an operator|Left the workspace/)).toHaveCount(0);

  current = { ...ownerNowReviewer, status: "fixed", owner: { id: "omar", displayName: "Omar Haddad" } };
  await page.reload();
  await expect(finding.getByText("Omar Haddad")).toBeVisible();
  await expect(finding.getByText(/No longer an operator|Left the workspace/)).toHaveCount(0);
});

test("a link to a remediation item opens the vendor at that item", { tag: "@webkit" }, async ({ page }) => {
  await routeVendor(page, operator, () => ownerLeft);
  await page.goto(`/?view=vendors&vendor=${vendor.id}&item=${opened.id}`);
  const finding = page.getByRole("group", { name: "No breach notice window in the contract" });
  await expect(finding.getByText("No owner", { exact: true })).toBeVisible();
  await expect(finding.locator(":focus")).toContainText("No owner");
  // The status line takes focus for screen readers, but it is not a control, so it draws no ring.
  await expect(finding.locator(":focus")).toHaveCSS("outline-style", "none");
  await expect(page.getByRole("heading", { level: 1, name: vendor.name })).not.toBeFocused();
  // A link to an item the vendor no longer shows lands on the vendor, as any vendor link does.
  await page.goto(`/?view=vendors&vendor=${vendor.id}&item=999`);
  await expect(page.getByRole("heading", { level: 1, name: vendor.name })).toBeFocused();
});

test("a reviewer of the vendor's engagement sees the item but cannot open or close one", async ({ page }) => {
  let current: FindingRemediation = opened;
  await routeVendor(page, reviewer, () => current);
  await page.goto(`/?view=vendors&vendor=${vendor.id}`);
  const finding = page.getByRole("group", { name: "No breach notice window in the contract" });
  await expect(finding.getByText("Open", { exact: true })).toBeVisible();
  await expect(finding.getByText("Priya Shah")).toBeVisible();
  await expect(finding.getByRole("button")).toHaveCount(0);

  current = { ...opened, status: "fixed" };
  await page.reload();
  await expect(finding.getByText("Awaiting verification", { exact: true })).toBeVisible();
  await expect(finding.getByRole("button")).toHaveCount(0);
  await expect(finding.getByText(/My work/i)).toHaveCount(0);
});

test("a fixed vendor finding item hides the decision-close menu while keeping overdue and assignee facts, and a fix-verified item renders Verified without a decision note", async ({ page }) => {
  const fixedItem: FindingRemediation = {
    ...opened,
    status: "fixed",
    owner: person("omar", "Omar Haddad", false),
    unowned: true,
    dueOn: "2026-11-25",
    overdue: true,
    closureNote: null,
  };
  const verifiedByFix: FindingRemediation = {
    ...opened,
    status: "verified",
    owner: priya,
    unowned: false,
    overdue: false,
    closureNote: null,
  };
  let current: FindingRemediation = fixedItem;
  await routeVendor(page, operator, () => current);

  await page.goto(`/?view=vendors&vendor=${vendor.id}`);
  const finding = page.getByRole("group", { name: "No breach notice window in the contract" });
  await expect(finding.getByText("Awaiting verification", { exact: true })).toBeVisible();
  await expect(finding.getByText("Needs a new owner")).toHaveCount(0);
  await expect(finding.getByText("Left the workspace")).toBeVisible();
  await expect(finding.getByText("Omar Haddad")).toBeVisible();
  await expect(finding.locator('time[datetime="2026-11-25"]')).toBeVisible();
  await expect(finding.getByRole("button", { name: "More actions for the remediation item" })).toHaveCount(0);
  await expect(finding.getByRole("button", { name: "Open item" })).toHaveCount(0);

  // Once verified through a fix document (closureNote: null), status distinguishes from decision-closed.
  current = verifiedByFix;
  await page.reload();
  await expect(finding.getByText("Verified", { exact: true })).toBeVisible();
  await expect(finding.getByText("Closed", { exact: true })).toHaveCount(0);
  await expect(finding.getByRole("button", { name: "More actions for the remediation item" })).toHaveCount(0);
});
