import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { person } from "./support/people";

type Vendor = components["schemas"]["Vendor"];
type VendorDetail = components["schemas"]["VendorDetail"];
type VendorReview = components["schemas"]["VendorReview"];
type Tiering = components["schemas"]["Tiering"];

const operator = { workspaceId: "northwind", memberId: "priya", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "auditor", role: "reviewer" } satisfies WorkspaceAccess;
const priya = person("priya", "Priya Shah");
const today = new Date().toISOString().slice(0, 10);

const tiering: Tiering = {
  formatVersion: 1,
  note: "Proposed defaults.",
  dataShared: { source: "GDPR Art. 28", tiers: { none: "low", internal: "medium", personal: "high", special_category: "high" } },
  questions: [],
  tiers: [{ id: "high", reviewInterval: "yearly", reviewMustExamineOneOf: ["report", "certificate"], source: "GDPR Art. 28(3)(h)" }],
};

const activeVendor: Vendor = {
  id: "9",
  name: "Ledger Payroll",
  service: "Payroll processing for EU and UK staff",
  ownerMemberId: "priya",
  owner: priya,
  status: "in_use",
  dataShared: "personal",
  processingRole: "processor",
  country: "Ireland",
  contractReference: "MSA-2026-11",
  contractSignedOn: "2026-03-30",
  dpaReference: "DPA-2026-04",
  dpaSignedOn: "2026-04-01",
  dpaExemptionReason: null,
  tier: "high",
  tierAnswers: {},
  tierAssessedOn: "2026-03-30",
  lastReviewedOn: "2026-11-20",
  nextReviewOn: "2027-11-20",
  reviewState: "upcoming",
  certificateState: "valid",
  certificateName: "ISO/IEC 27001",
  certificateExpiresOn: "2027-09-30",
  approvedOn: "2026-04-02",
  approvedByMemberId: "priya",
  approvedBy: priya,
  approvalConditions: "Annual SOC 2 review required.",
  endedOn: null,
  dataDisposition: null,
  dispositionConfirmation: null,
  legalEntity: "Ledger Payroll Ltd",
  website: "https://ledger.example",
  trustPageUrl: null,
  securityPageUrl: null,
  dpaUrl: null,
  subprocessorsUrl: null,
  catalogVendorId: null,
  change: "reviewed",
  revision: 5,
  createdAt: "2026-03-30T09:00:00Z",
  createdByMemberId: "priya",
  revisedAt: "2026-11-20T10:00:00Z",
  revisedByMemberId: "priya",
  revisedBy: priya,
};

const fullReview: VendorReview = {
  id: "31",
  vendorId: activeVendor.id,
  vendorRevision: 5,
  reviewedOn: "2026-11-20",
  reviewerMemberId: "priya",
  reviewer: priya,
  report: { documentId: "7", version: 2, title: "SOC 2 Type II report 2026", fileName: "soc2.pdf" },
  questionnaire: { documentId: "8", version: 1, title: "SIG Lite questionnaire", fileName: "sig.pdf" },
  certificate: {
    name: "ISO/IEC 27001",
    expiresOn: "2027-09-30",
    document: { documentId: "9", version: 3, title: "ISO 27001 certificate", fileName: "iso.pdf" },
  },
  documentsNotShared: 0,
  decision: "continue_with_conditions",
  decisionNotes: "Continue while the breach notice addendum is finalised.",
  findings: [{
    id: "54",
    title: "No breach notice window in the contract",
    description: null,
    riskId: "12",
    riskTitle: "Processor breach exposes payroll data",
    remediation: {
      id: "41",
      status: "open",
      owner: priya,
      unowned: false,
      severity: "high",
      dueOn: "2026-12-20",
      overdue: false,
      closureNote: null,
    },
  }],
  recordedAt: "2026-11-20T10:00:00Z",
};

function makeDetail(access: WorkspaceAccess, vendor: Vendor, reviews: VendorReview[], revisions: Vendor[] = [vendor]): VendorDetail {
  return { access, tiering, vendor, reviews, revisions, revisionsNextBefore: null };
}

async function routeVendorDetail(page: Page, access: WorkspaceAccess, getDetail: () => VendorDetail) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/vendors\/[^/?]+$/, (route) => route.fulfill({ json: getDetail() }));
}

async function expectNoViolations(page: Page) {
  const scan = await scanAccessibility(page, (axe) => axe.include("#astryx-app-shell-main").withTags(["wcag2a", "wcag2aa", "wcag22aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
}

test("vendor detail uses a summary region with five facts, H1->H2->H3 headings with no H4, and ARIA tabs", { tag: "@matrix" }, async ({ page }) => {
  const rev4: Vendor = { ...activeVendor, revision: 4, change: "in_use", status: "in_use", lastReviewedOn: null, certificateName: null, certificateExpiresOn: null, certificateState: "no_certificate" };
  const rev3: Vendor = { ...rev4, revision: 3, change: "approved", status: "approved", dpaReference: null, dpaSignedOn: null, dpaExemptionReason: "Covered by SCCs." };
  await routeVendorDetail(page, operator, () => makeDetail(operator, activeVendor, [fullReview], [activeVendor, rev4, rev3]));

  await page.goto(`/?view=vendors&vendor=${activeVendor.id}`);
  await expect(page.getByRole("heading", { level: 1, name: activeVendor.name })).toBeVisible();

  // Summary strip lives in a named region with 5 facts (Status, Owner, Tier, Next review, Certificate), never a Card.
  const summary = page.getByRole("region", { name: "Vendor summary" });
  await expect(summary).toBeVisible();
  await expect(summary.getByRole("term")).toHaveCount(5);
  await expect(summary.getByText("Valid until 30 Sep 2027")).toBeVisible();

  // Heading hierarchy on Reviews: H1 -> H2 (Review of <date>) -> H3 (Findings), no H4.
  await expect(page.getByRole("heading", { level: 2, name: /Review of 20 Nov 2026/ })).toBeVisible();
  await expect(page.getByRole("heading", { level: 3, name: "Findings" })).toBeVisible();
  await expect(page.getByRole("heading", { level: 4 })).toHaveCount(0);

  // ARIA tabs: role="tablist", role="tab", aria-selected, aria-controls -> visible role="tabpanel", keyboard arrows.
  const tablist = page.getByRole("tablist", { name: "Vendor sections" });
  const reviewsTab = tablist.getByRole("tab", { name: /^Reviews/ });
  const detailsTab = tablist.getByRole("tab", { name: "Details", exact: true });
  const historyTab = tablist.getByRole("tab", { name: "History", exact: true });
  await expect(reviewsTab).toHaveAttribute("aria-selected", "true");
  await expect(detailsTab).toHaveAttribute("aria-selected", "false");
  await expect(historyTab).toHaveAttribute("aria-selected", "false");

  const reviewsPanelId = await reviewsTab.getAttribute("aria-controls");
  expect(reviewsPanelId).toBeTruthy();
  await expect(page.getByRole("tabpanel")).toHaveAttribute("id", reviewsPanelId!);
  await expectNoViolations(page);

  await reviewsTab.focus();
  await page.keyboard.press("ArrowRight");
  await expect(detailsTab).toBeFocused();

  await detailsTab.click();
  await expect(page).toHaveURL(/tab=details/);
  await expect(detailsTab).toHaveAttribute("aria-selected", "true");
  await expect(reviewsTab).toHaveAttribute("aria-selected", "false");
  await expect(page.getByRole("heading", { level: 2, name: "Links", exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { level: 4 })).toHaveCount(0);
  await expectNoViolations(page);

  await historyTab.click();
  await expect(page).toHaveURL(/tab=history/);
  await expect(historyTab).toHaveAttribute("aria-selected", "true");
  await expect(page.getByRole("heading", { level: 2, name: /Revision 5/ })).toBeVisible();
  await expect(page.getByRole("heading", { level: 2, name: /Revision 4/ })).toBeVisible();
  await expect(page.getByRole("heading", { level: 4 })).toHaveCount(0);
  const rev5 = page.getByRole("list", { name: "Revisions" }).getByRole("listitem").filter({ hasText: "Revision 5" });
  await expect(rev5.getByText("Was", { exact: true }).first()).toBeVisible();
  await expect(rev5.getByText("Now", { exact: true }).first()).toBeVisible();
  await expectNoViolations(page);
});

test("review documents and linked risks are navigable links for operators and plain text for reviewers", async ({ page }) => {
  await routeVendorDetail(page, operator, () => makeDetail(operator, activeVendor, [fullReview]));
  await page.goto(`/?view=vendors&vendor=${activeVendor.id}`);

  const reviews = page.getByRole("list", { name: "Reviews" });
  await expect(reviews.getByRole("link", { name: "SOC 2 Type II report 2026, version 2" }))
    .toHaveAttribute("href", "/evidence?section=documents&document=7");
  await expect(reviews.getByRole("link", { name: "SIG Lite questionnaire, version 1" }))
    .toHaveAttribute("href", "/evidence?section=documents&document=8");
  await expect(reviews.getByRole("link", { name: "ISO 27001 certificate, version 3" }))
    .toHaveAttribute("href", "/evidence?section=documents&document=9");
  await expect(reviews.getByRole("link", { name: "Processor breach exposes payroll data" }))
    .toHaveAttribute("href", "/risk-register");

  // Remediation actions stay in MoreMenu, never inline secondary buttons beside metadata.
  const finding = reviews.getByRole("group", { name: "No breach notice window in the contract" });
  await expect(finding.getByRole("button", { name: "Change owner" })).toHaveCount(0);
  await expect(finding.getByRole("button", { name: "Close item" })).toHaveCount(0);
  await expect(finding.getByRole("button", { name: "More actions for the remediation item" })).toBeVisible();

  // A reviewer cannot open the document library or risk register, so neither is rendered as a dead link.
  await page.unrouteAll();
  const reviewerReview: VendorReview = {
    ...fullReview,
    findings: [{ ...fullReview.findings[0]!, riskId: null }],
  };
  await routeVendorDetail(page, reviewer, () => makeDetail(reviewer, activeVendor, [reviewerReview]));
  await page.goto(`/?view=vendors&vendor=${activeVendor.id}`);
  await expect(reviews.getByText(/SOC 2 Type II report 2026, version 2/)).toBeVisible();
  await expect(reviews.getByText(/SIG Lite questionnaire, version 1/)).toBeVisible();
  await expect(reviews.getByText(/ISO 27001 certificate, version 3/)).toBeVisible();
  await expect(reviews.getByText(/Processor breach exposes payroll data/)).toBeVisible();
  await expect(reviews.getByRole("link")).toHaveCount(0);
});

test("an offboarded vendor without a tier is not told to answer tier questions, while an active one still is", async ({ page }) => {
  const endedUntiered: Vendor = {
    ...activeVendor,
    id: "14",
    name: "Legacy Archive",
    status: "ended",
    tier: null,
    tierAnswers: null,
    tierAssessedOn: null,
    lastReviewedOn: null,
    nextReviewOn: null,
    reviewState: "not_scheduled",
    certificateState: "no_certificate",
    certificateName: null,
    certificateExpiresOn: null,
    endedOn: "2026-11-01",
    dataDisposition: "deleted",
    dispositionConfirmation: "Data purged.",
    change: "ended",
  };
  await routeVendorDetail(page, operator, () => makeDetail(operator, endedUntiered, []));
  await page.goto("/?view=vendors&vendor=14");

  const panel = page.getByRole("tabpanel");
  await expect(panel.getByRole("heading", { level: 2 })).toBeVisible();
  await expect(panel).not.toContainText(/answer the tier questions/i);
  await expect(panel.getByRole("button", { name: /Answer questions|Record review/i })).toHaveCount(0);

  // Active untiered vendor keeps its next step to answer tier questions.
  await page.unrouteAll();
  const activeUntiered: Vendor = {
    ...endedUntiered,
    id: "15",
    name: "New Mailer",
    status: "proposed",
    endedOn: null,
    dataDisposition: null,
    dispositionConfirmation: null,
    change: "created",
  };
  await routeVendorDetail(page, operator, () => makeDetail(operator, activeUntiered, []));
  await page.goto("/?view=vendors&vendor=15");
  await expect(page.getByRole("tabpanel").getByRole("button", { name: "Answer questions" })).toBeVisible();
});

test("offboarding a vendor preserves its recorded certificate in the summary strip instead of showing No certificate", async ({ page }) => {
  let current: Vendor = { ...activeVendor };
  await routeVendorDetail(page, operator, () => makeDetail(operator, current, [fullReview]));
  await page.route(`**/api/vendors/${activeVendor.id}/offboarding`, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    current = {
      ...current,
      status: "ended",
      endedOn: today,
      dataDisposition: "deleted",
      dispositionConfirmation: String(body.confirmation),
      nextReviewOn: null,
      reviewState: "not_scheduled",
      certificateState: "valid",
      change: "ended",
      revision: 6,
    };
    return route.fulfill({ status: 201, json: { access: operator, vendor: current } });
  });

  await page.goto(`/?view=vendors&vendor=${activeVendor.id}`);
  const summary = page.getByRole("region", { name: "Vendor summary" });
  await expect(summary.getByText("Valid until 30 Sep 2027")).toBeVisible();

  await page.getByRole("button", { name: `More actions for ${activeVendor.name}` }).click();
  await page.getByRole("menuitem", { name: "Offboard" }).click();
  const drawer = page.getByRole("dialog", { name: "Offboard vendor" });
  await drawer.getByRole("textbox", { name: /^Confirmation/ }).fill("Deletion certificate on file.");
  await drawer.getByRole("button", { name: "Offboard", exact: true }).click();
  const confirm = page.getByRole("alertdialog", { name: `Offboard ${activeVendor.name}?` });
  await confirm.getByRole("button", { name: "Offboard vendor" }).click();

  await expect(summary.getByText("Ended", { exact: true })).toBeVisible();
  await expect(summary.getByText("Valid until 30 Sep 2027")).toBeVisible();
  await expect(summary.getByText("No certificate")).toHaveCount(0);

  // Even if a payload carries an ended vendor's recorded expiry alongside `no_certificate`, the summary still shows the certificate.
  await page.unrouteAll();
  const endedStaleState: Vendor = {
    ...current,
    id: "18",
    certificateState: "no_certificate",
    certificateExpiresOn: "2027-09-30",
  };
  await routeVendorDetail(page, operator, () => makeDetail(operator, endedStaleState, [fullReview]));
  await page.goto("/?view=vendors&vendor=18");
  await expect(summary.getByText("Valid until 30 Sep 2027")).toBeVisible();
  await expect(summary.getByText("No certificate")).toHaveCount(0);

  // Even when a recorded certificate is already expired, an offboarded vendor shows its expiry rather than No certificate.
  await page.unrouteAll();
  const endedExpired: Vendor = {
    ...current,
    id: "16",
    certificateState: "expired",
    certificateExpiresOn: "2025-12-31",
  };
  await routeVendorDetail(page, operator, () => makeDetail(operator, endedExpired, [fullReview]));
  await page.goto("/?view=vendors&vendor=16");
  await expect(summary.getByText("Expired 31 Dec 2025")).toBeVisible();
  await expect(summary.getByText("No certificate")).toHaveCount(0);

  // An offboarded vendor that never recorded a certificate still shows No certificate.
  await page.unrouteAll();
  const endedWithoutCert: Vendor = {
    ...current,
    id: "17",
    certificateState: "no_certificate",
    certificateName: null,
    certificateExpiresOn: null,
  };
  await routeVendorDetail(page, operator, () => makeDetail(operator, endedWithoutCert, []));
  await page.goto("/?view=vendors&vendor=17");
  await expect(summary.getByText("No certificate")).toBeVisible();
});
