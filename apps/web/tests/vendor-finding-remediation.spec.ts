import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { person } from "./support/people";

type Vendor = components["schemas"]["Vendor"];
type VendorDetail = components["schemas"]["VendorDetail"];
type VendorReview = components["schemas"]["VendorReview"];
type FindingRemediation = components["schemas"]["FindingRemediation"];

const operator = { workspaceId: "northwind", memberId: "priya", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "auditor", role: "reviewer" } satisfies WorkspaceAccess;
const priya = person("priya", "Priya Shah");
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

test("an operator opens an item from a vendor finding and closes it with a note", async ({ page }) => {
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
  // On a narrow screen the toast sits over the finding, so it is dismissed first.
  await page.getByRole("region", { name: "Notifications" }).getByRole("button", { name: "Dismiss notification" }).click();
  await expect(toast(page, "Remediation item opened.")).toBeHidden();

  await finding.getByRole("button", { name: "More actions for the remediation item" }).click();
  await page.getByRole("menuitem", { name: "Close item" }).click();
  const closing = page.getByRole("dialog", { name: "Close item" });
  await expect(closing.getByRole("button", { name: "Close item" })).toBeDisabled();
  await closing.getByRole("textbox", { name: "Note" }).fill(note);
  await closing.getByRole("button", { name: "Close item" }).click();
  await expect(toast(page, "Remediation item closed.")).toBeVisible();
  expect(writes[1]).toEqual({ workspaceId: "northwind", memberId: "priya", note });
  await expect(finding.getByText("Closed", { exact: true })).toBeVisible();
  await expect(finding.getByText(note)).toBeVisible();
  await expect(finding.getByRole("button", { name: "More actions for the remediation item" })).toHaveCount(0);
  await expect(finding.locator(":focus")).toContainText("Closed");

  // Merged reviewer read-only boundary: engagement reviewer sees the item but cannot open or close one.
  await page.unrouteAll({ behavior: "wait" });
  let reviewerCurrent: FindingRemediation = opened;
  await routeVendor(page, reviewer, () => reviewerCurrent);
  await page.goto(`/?view=vendors&vendor=${vendor.id}`);
  const reviewerFinding = page.getByRole("group", { name: "No breach notice window in the contract" });
  await expect(reviewerFinding.getByText("Open", { exact: true })).toBeVisible();
  await expect(reviewerFinding.getByText("Priya Shah")).toBeVisible();
  await expect(reviewerFinding.getByRole("button")).toHaveCount(0);

  reviewerCurrent = { ...opened, status: "fixed" };
  await page.reload();
  await expect(reviewerFinding.getByText("Awaiting verification", { exact: true })).toBeVisible();
  await expect(reviewerFinding.getByRole("button")).toHaveCount(0);
  await expect(reviewerFinding.getByText(/My work/i)).toHaveCount(0);
});
