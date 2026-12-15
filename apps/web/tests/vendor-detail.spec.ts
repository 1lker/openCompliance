import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { expectChangedAsksFirst, expectUntouchedClosesAtOnce } from "./support/discard";
import { person } from "./support/people";
import { notifications } from "./support/toast";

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
  publicSignals: null,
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

const tieringWithQuestions: Tiering = {
  ...tiering,
  questions: [
    {
      id: "system_access",
      text: "Does the vendor get access to your systems or networks?",
      source: "ISO/IEC 27001:2022 A.5.19",
      options: [
        { id: "no", label: "No system access", tier: "low" },
        { id: "yes", label: "Has system access", tier: "medium" },
      ],
    },
    {
      id: "operational_criticality",
      text: "Would an outage stop core operations?",
      source: "ISO/IEC 27001:2022 A.5.30",
      options: [
        { id: "low", label: "No operational impact", tier: "low" },
        { id: "high", label: "Stops core operations", tier: "high" },
      ],
    },
  ],
};

function makeDetail(
  access: WorkspaceAccess,
  vendor: Vendor,
  reviews: VendorReview[],
  revisions: Vendor[] = [vendor],
  tieringFixture: Tiering = tiering,
): VendorDetail {
  return { access, tiering: tieringFixture, vendor, reviews, revisions, revisionsNextBefore: null };
}

function factValue(scope: Locator, label: string) {
  return scope.getByRole("term").filter({ hasText: label }).locator("+ dd");
}

async function routeVendorDetail(page: Page, access: WorkspaceAccess, getDetail: () => VendorDetail) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/vendors\/[^/?]+$/, (route) => route.fulfill({ json: getDetail() }));
}

test("vendor detail uses a summary region with five facts, H1->H2->H3 headings with no H4, and ARIA tabs", async ({ page }) => {
  const rev4: Vendor = { ...activeVendor, revision: 4, change: "in_use", status: "in_use", lastReviewedOn: null, certificateName: null, certificateExpiresOn: null, certificateState: "no_certificate" };
  const rev3: Vendor = { ...rev4, revision: 3, change: "approved", status: "approved", dpaReference: null, dpaSignedOn: null, dpaExemptionReason: "Covered by SCCs." };
  await routeVendorDetail(page, operator, () => makeDetail(operator, activeVendor, [fullReview], [activeVendor, rev4, rev3]));

  await page.goto(`/?view=vendors&vendor=${activeVendor.id}`);
  await expect(page.getByRole("heading", { level: 1, name: activeVendor.name })).toBeVisible();

  // Summary strip lives in a named region with 5 facts (Status, Owner, Tier, Next review, Certificate), never a Card;
  // Treatment joins them once the vendor's risk has one.
  const summary = page.getByRole("region", { name: "Vendor summary" });
  await expect(summary).toBeVisible();
  await expect(summary.getByRole("term")).toHaveCount(5);
  await expect(summary.getByText("Valid until 30 Sep 2027")).toBeVisible();

  // Heading hierarchy on Reviews: calm H3 visual scale with aria-level=2 for Review headings, label for Findings, no H4.
  await expect(page.getByRole("heading", { name: /Review of 20 Nov 2026/ })).toHaveAttribute("aria-level", "2");
  await expect(page.getByText("Findings", { exact: true })).toBeVisible();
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

  await reviewsTab.focus();
  await page.keyboard.press("ArrowRight");
  await expect(detailsTab).toBeFocused();

  await detailsTab.click();
  await expect(page).toHaveURL(/tab=details/);
  await expect(detailsTab).toHaveAttribute("aria-selected", "true");
  await expect(reviewsTab).toHaveAttribute("aria-selected", "false");
  await expect(page.getByRole("heading", { level: 2, name: "Links", exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { level: 4 })).toHaveCount(0);

  await historyTab.click();
  await expect(page).toHaveURL(/tab=history/);
  await expect(historyTab).toHaveAttribute("aria-selected", "true");
  await expect(page.getByRole("heading", { name: /Revision 5/ })).toHaveAttribute("aria-level", "2");
  await expect(page.getByRole("heading", { name: /Revision 4/ })).toHaveAttribute("aria-level", "2");
  await expect(page.getByRole("heading", { level: 4 })).toHaveCount(0);
  const rev5 = page.getByRole("list", { name: "Revisions" }).getByRole("listitem").filter({ hasText: "Revision 5" });
  await expect(factValue(rev5, "Last reviewed")).toContainText("20 Nov 2026");
  await expect(factValue(rev5, "Certificate")).toContainText("ISO/IEC 27001");
  await expect(factValue(rev5, "Certificate")).toContainText("30 Sep 2027");
});

test("review documents and linked risks are navigable links for operators and plain text for reviewers", async ({ page }) => {
  const linkedRisk = {
    id: "12",
    title: "Processor breach exposes payroll data",
    riskStatement: "A payroll processor breach could expose employee personal data.",
    ownerMemberId: "priya",
    ownerActive: true,
    owner: priya,
    scopeEntries: [],
    likelihood: "high",
    impact: "high",
    residualLikelihood: "medium",
    residualImpact: "medium",
    treatment: { strategy: "mitigate", rationale: "Require 72-hour breach notification in the contract." },
    createdAt: "2026-11-20T10:00:00Z",
    createdByMemberId: "priya",
    createdBy: priya,
    revision: 1,
    revisedAt: "2026-11-20T10:00:00Z",
    revisedByMemberId: "priya",
    revisedBy: priya,
    exceptions: [],
    acceptance: null,
    ownerAcceptance: null,
  };
  const otherRisk = {
    ...linkedRisk,
    id: "99",
    title: "Unrelated supply chain outage",
    riskStatement: "A regional supplier outage could disrupt operations.",
  };

  await routeVendorDetail(page, operator, () => makeDetail(operator, activeVendor, [fullReview]));
  await page.route(/\/api\/program\/risks(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, risks: [otherRisk, linkedRisk], nextBefore: null } }));
  await page.route(/\/api\/program\/risks\/12\/revisions(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, revisions: [linkedRisk], nextBefore: null } }));
  await page.route("**/api/program/risks/12/treatment-controls*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/program/risks/12/treatment-items*", (route) =>
    route.fulfill({ json: { access: operator, items: [], nextAfter: null } }));

  await page.goto(`/?view=vendors&vendor=${activeVendor.id}`);

  const reviews = page.getByRole("list", { name: "Reviews" });
  await expect(reviews.getByRole("link", { name: "SOC 2 Type II report 2026, version 2" }))
    .toHaveAttribute("href", "/evidence?section=documents&document=7");
  await expect(reviews.getByRole("link", { name: "SIG Lite questionnaire, version 1" }))
    .toHaveAttribute("href", "/evidence?section=documents&document=8");
  await expect(reviews.getByRole("link", { name: "ISO 27001 certificate, version 3" }))
    .toHaveAttribute("href", "/evidence?section=documents&document=9");
  const riskLink = reviews.getByRole("link", { name: "Processor breach exposes payroll data" });
  await expect(riskLink).toHaveAttribute("href", "/risk-register?risk=12");

  // Remediation actions stay in MoreMenu, never inline secondary buttons beside metadata.
  const finding = reviews.getByRole("group", { name: "No breach notice window in the contract" });
  await expect(finding.getByRole("button", { name: "Change owner" })).toHaveCount(0);
  await expect(finding.getByRole("button", { name: "Close item" })).toHaveCount(0);
  await expect(finding.getByRole("button", { name: "More actions for the remediation item" })).toBeVisible();

  // Clicking the linked risk opens that specific risk record, not the whole risk register.
  await riskLink.click();
  await expect(page).toHaveURL("/risk-register?risk=12");
  await expect(page.getByRole("heading", { level: 1, name: "Processor breach exposes payroll data", exact: true })).toBeVisible();
  await expect(page.getByRole("table", { name: "Recorded risks" })).toHaveCount(0);
  await expect(page.getByText("Unrelated supply chain outage")).toHaveCount(0);

  // A reviewer cannot open the document library or risk register, so neither is rendered as a dead link.
  // Keep riskId populated so the test exercises !isRoleRestricted(access, "risk-register").
  await page.unrouteAll();
  await routeVendorDetail(page, reviewer, () => makeDetail(reviewer, activeVendor, [fullReview]));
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
  await expect(panel.getByRole("button", { name: /Answer tier questions|Record review/i })).toHaveCount(0);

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
  await expect(page.getByRole("tabpanel")).toContainText(/answer the tier questions/i);
  await expect(page.getByRole("button", { name: "Answer tier questions", exact: true })).toHaveCount(1);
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
  await drawer.getByRole("radio", { name: "Data deleted", exact: true }).check();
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

test("tier drawer requires every question, prompts before discarding answers, and retries with the same requestId on failure", async ({ page }) => {
  let current: Vendor = {
    ...activeVendor,
    id: "19",
    name: "Untiered Relay",
    status: "proposed",
    dataShared: "none",
    tier: null,
    tierAnswers: null,
    tierAssessedOn: null,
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
    change: "created",
    revision: 1,
  };
  const writes: Array<Record<string, unknown>> = [];
  await routeVendorDetail(page, operator, () => makeDetail(operator, current, [], [current], tieringWithQuestions));
  await page.route("**/api/vendors/19/tier", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    writes.push(body);
    if (writes.length === 1) return route.fulfill({ status: 500, json: { error: "internal_error" } });
    current = {
      ...current,
      tier: "high",
      tierAnswers: body.answers as Record<string, string>,
      tierAssessedOn: today,
      change: "tiered",
      revision: 2,
    };
    return route.fulfill({ status: 201, json: { access: operator, vendor: current } });
  });

  await page.goto("/?view=vendors&vendor=19");
  await expect(page.getByRole("heading", { level: 1, name: "Untiered Relay" })).toBeVisible();

  const open = async () => {
    await page.getByRole("button", { name: "Answer tier questions", exact: true }).click();
    const drawer = page.getByRole("dialog", { name: "Answer tier questions", exact: true });
    await expect(drawer).toBeVisible();
    return drawer;
  };
  await expectUntouchedClosesAtOnce(page, open);
  await expectChangedAsksFirst(
    page,
    open,
    (drawer) => drawer.getByRole("radio", { name: "Has system access", exact: true }).check(),
    (drawer) => expect(drawer.getByRole("radio", { name: "Has system access", exact: true })).toBeChecked(),
  );

  const drawer = await open();
  const submit = drawer.getByRole("button", { name: "Set tier", exact: true });
  await expect(submit).toBeDisabled();

  await drawer.getByRole("radio", { name: "Has system access", exact: true }).check();
  await expect(submit).toBeDisabled();

  await drawer.getByRole("radio", { name: "Stops core operations", exact: true }).check();
  await expect(submit).toBeEnabled();

  await submit.click();
  await expect(drawer.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  await expect(drawer).toBeVisible();
  await expect(drawer.getByRole("radio", { name: "Has system access", exact: true })).toBeChecked();
  await expect(drawer.getByRole("radio", { name: "Stops core operations", exact: true })).toBeChecked();
  expect(writes).toHaveLength(1);

  await submit.click();
  await expect(drawer).toBeHidden();
  await expect(notifications(page)).toContainText(/Untiered Relay/);
  expect(writes).toHaveLength(2);
  expect(writes[0]).toEqual({
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    requestId: expect.any(String),
    expectedRevision: 1,
    answers: { system_access: "yes", operational_criticality: "high" },
  });
  expect(writes[1]!.requestId).toBe(writes[0]!.requestId);

  const summary = page.getByRole("region", { name: "Vendor summary" });
  await expect(factValue(summary, "Tier")).toHaveText("High");
  // With a tier and no review yet, the vendor's one primary action starts its review.
  await expect(page.getByRole("link", { name: "Start review", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Approve", exact: true })).toHaveCount(0);
});

test("start-use drawer surfaces write errors, retries with the same requestId, and transitions an approved vendor to in use", async ({ page }) => {
  let current: Vendor = {
    ...activeVendor,
    id: "20",
    name: "Approved Cloud",
    status: "approved",
    lastReviewedOn: "2026-11-20",
    nextReviewOn: null,
    reviewState: "not_scheduled",
    certificateState: "no_certificate",
    certificateName: null,
    certificateExpiresOn: null,
    change: "approved",
    revision: 3,
  };
  const writes: Array<Record<string, unknown>> = [];
  await routeVendorDetail(page, operator, () => makeDetail(operator, current, [], [current]));
  await page.route("**/api/vendors/20/use", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    writes.push(body);
    if (writes.length === 1) return route.fulfill({ status: 409, json: { error: "revision_changed" } });
    current = {
      ...current,
      status: "in_use",
      change: "in_use",
      revision: 4,
    };
    return route.fulfill({ status: 201, json: { access: operator, vendor: current } });
  });

  await page.goto("/?view=vendors&vendor=20");
  await expect(page.getByRole("heading", { level: 1, name: "Approved Cloud" })).toBeVisible();
  const summary = page.getByRole("region", { name: "Vendor summary" });
  await expect(factValue(summary, "Status")).toHaveText("Approved");

  await page.getByRole("button", { name: "Mark in use", exact: true }).click();
  const drawer = page.getByRole("alertdialog", { name: "Mark Approved Cloud in use?", exact: true });
  await expect(drawer).toBeVisible();
  const submit = drawer.getByRole("button", { name: "Mark in use", exact: true });
  await expect(submit).toBeEnabled();

  await submit.click();
  await expect(drawer.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  await expect(drawer).toBeVisible();
  expect(writes).toHaveLength(1);

  await submit.click();
  await expect(drawer).toBeHidden();
  await expect(notifications(page)).toContainText(/Approved Cloud/);
  expect(writes).toHaveLength(2);
  expect(writes[0]).toEqual({
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    requestId: expect.any(String),
    expectedRevision: 3,
  });
  expect(writes[1]!.requestId).toBe(writes[0]!.requestId);

  await expect(factValue(summary, "Status")).toHaveText("In use");
  await expect(page.locator("header").getByRole("button", { name: "Record review", exact: true })).toBeVisible();
});

test("assessing a vendor's risk records inherent and residual scores and the treatment, and keeps every other field", async ({ page }) => {
  let current: Vendor = {
    ...activeVendor,
    id: "21",
    name: "Scored Cloud",
    revision: 2,
    // A server from before scores sends only the band: high reads as 5 × 5.
    risk: { inherent: "high", residual: null },
  };
  const writes: Array<Record<string, unknown>> = [];
  await routeVendorDetail(page, operator, () => makeDetail(operator, current, [], [current]));
  await page.route("**/api/vendors/21/revisions", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    writes.push(body);
    current = {
      ...current,
      revision: 3,
      risk: {
        inherent: "high", residual: "low",
        inherentScores: { likelihood: 4, impact: 3 }, residualScores: { likelihood: 2, impact: 2 }, treatment: "mitigate",
      },
    };
    return route.fulfill({ status: 201, json: { access: operator, vendor: current } });
  });

  await page.goto("/?view=vendors&vendor=21&tab=details");
  await expect(page.getByRole("heading", { level: 1, name: "Scored Cloud" })).toBeVisible();
  const summary = page.getByRole("region", { name: "Vendor summary" });
  await expect(summary.getByRole("term").filter({ hasText: "Treatment" })).toHaveCount(0);
  const risk = page.getByRole("list", { name: "Risk" }).or(page.getByRole("region", { name: "Risk" })).first();
  await expect(risk).toContainText("Almost certain (5) × Severe (5)");

  await page.getByRole("button", { name: "More actions for Scored Cloud", exact: true }).click();
  await page.getByRole("menuitem", { name: "Assess risk", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Assess risk", exact: true });
  await expect(drawer.getByRole("combobox", { name: /^Inherent likelihood/ })).toContainText("5 Almost certain");

  async function choose(field: RegExp, option: string) {
    await drawer.getByRole("combobox", { name: field }).click();
    await page.getByRole("option", { name: option, exact: true }).click();
  }
  await choose(/^Inherent likelihood/, "4 Likely");
  await choose(/^Inherent impact/, "3 Moderate");
  // 5 × 3 is above the inherent 4 × 3: the assessment cannot be saved.
  await choose(/^Residual likelihood/, "5 Almost certain");
  await choose(/^Residual impact/, "3 Moderate");
  const save = drawer.getByRole("button", { name: "Save assessment", exact: true });
  await expect(save).toBeDisabled();
  await choose(/^Residual likelihood/, "2 Unlikely");
  await choose(/^Residual impact/, "2 Minor");
  await choose(/^Treatment/, "Mitigate");
  await save.click();
  await expect(drawer).toBeHidden();

  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({
    expectedRevision: 2,
    name: "Scored Cloud",
    service: activeVendor.service,
    country: activeVendor.country,
    dataShared: activeVendor.dataShared,
    dpaReference: activeVendor.dpaReference,
    risk: {
      inherentScores: { likelihood: 4, impact: 3 },
      residualScores: { likelihood: 2, impact: 2 },
      treatment: "mitigate",
    },
  });
  await expect(factValue(summary, "Treatment")).toHaveText("Mitigate");
  await expect(risk).toContainText("Likely (4) × Moderate (3)");
  await expect(risk).toContainText("Unlikely (2) × Minor (2)");
});

test("details tab for a minimal untiered unapproved vendor shows unanswered tier questions, no stale values, and zero links", async ({ page }) => {
  const minimalVendor: Vendor = {
    ...activeVendor,
    id: "22",
    name: "Minimal Draft",
    service: "Internal status notifier",
    status: "proposed",
    dataShared: "internal",
    processingRole: "none",
    country: "Netherlands",
    contractReference: null,
    contractSignedOn: null,
    dpaReference: null,
    dpaSignedOn: null,
    dpaExemptionReason: null,
    tier: null,
    tierAnswers: null,
    tierAssessedOn: null,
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
    legalEntity: null,
    website: null,
    trustPageUrl: null,
    securityPageUrl: null,
    dpaUrl: null,
    subprocessorsUrl: null,
    catalogVendorId: null,
    change: "created",
    revision: 1,
  };
  const populatedVendor: Vendor = {
    ...activeVendor,
    tierAnswers: { system_access: "yes", operational_criticality: "high" },
  };
  const byId: Record<string, Vendor> = { [populatedVendor.id]: populatedVendor, [minimalVendor.id]: minimalVendor };

  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/vendors\/([^/?]+)$/, (route) => {
    const id = route.request().url().split("/").pop() ?? "";
    const vendor = byId[id];
    if (!vendor) return route.fulfill({ status: 404, json: { error: "not_found" } });
    return route.fulfill({ json: makeDetail(operator, vendor, [], [vendor], tieringWithQuestions) });
  });

  // Visit a populated approved vendor first so any stale detail state across navigations would be caught.
  await page.goto(`/?view=vendors&vendor=${populatedVendor.id}&tab=details`);
  await expect(page.getByRole("heading", { level: 1, name: populatedVendor.name })).toBeVisible();
  const panel = page.getByRole("tabpanel");
  await expect(factValue(panel, "Legal entity")).toHaveText("Ledger Payroll Ltd");

  await page.goto(`/?view=vendors&vendor=${minimalVendor.id}&tab=details`);
  await expect(page.getByRole("heading", { level: 1, name: minimalVendor.name })).toBeVisible();

  await expect(factValue(panel, "Data shared")).toHaveText("Internal data");
  await expect(factValue(panel, "Processing role")).toHaveText("Not a processor");
  await expect(factValue(panel, "Country")).toHaveText("Netherlands");

  const legalEntityFact = factValue(panel, "Legal entity");
  await expect(legalEntityFact).toContainText(/not recorded/i);
  await expect(legalEntityFact).not.toContainText("Ledger Payroll Ltd");

  const contractFact = factValue(panel, "Contract");
  await expect(contractFact).toContainText(/no contract/i);
  await expect(contractFact).not.toContainText("MSA-2026-11");
  await expect(contractFact.locator("time")).toHaveCount(0);

  const dpaFact = factValue(panel, "Data processing agreement");
  await expect(dpaFact).toContainText(/no agreement/i);
  await expect(dpaFact).not.toContainText("DPA-2026-04");
  await expect(dpaFact.locator("time")).toHaveCount(0);

  const operationalFact = factValue(panel, tieringWithQuestions.questions[1]!.text);
  await expect(operationalFact).toContainText(/not answered/i);
  for (const option of tieringWithQuestions.questions[1]!.options) {
    await expect(operationalFact, option.label).not.toContainText(option.label);
  }

  const approvalFact = factValue(panel, "Approval");
  await expect(approvalFact).toContainText(/not approved/i);
  await expect(approvalFact).not.toContainText("Priya Shah");
  await expect(approvalFact).not.toContainText("Annual SOC 2");
  await expect(approvalFact.locator("time")).toHaveCount(0);

  await expect(panel.getByRole("term").filter({ hasText: /^Offboarding$/ })).toHaveCount(0);

  const links = panel.getByRole("region", { name: "Links", exact: true });
  await expect(links).toBeVisible();
  await expect(links.getByRole("link")).toHaveCount(0);
  await expect(links.locator("a")).toHaveCount(0);
  await expect(links).toContainText(/none/i);
});

test("a vendor fact with no value is left out of the details facts", { tag: "@narrow" }, async ({ page }) => {
  const noCountry: Vendor = { ...activeVendor, country: "" };
  await routeVendorDetail(page, operator, () => makeDetail(operator, noCountry, [], [noCountry]));

  await page.goto(`/?view=vendors&vendor=${noCountry.id}&tab=details`);
  await expect(page.getByRole("heading", { level: 1, name: noCountry.name })).toBeVisible();

  const panel = page.getByRole("tabpanel");
  await expect(factValue(panel, "Data shared")).toBeVisible();
  await expect(factValue(panel, "Processing role")).toBeVisible();
  await expect(panel.getByRole("term").filter({ hasText: /^Country$/ })).toHaveCount(0);
});

test("vendor details facts read as label over value at every width, two to a row at 360", { tag: "@narrow" }, async ({ page }) => {
  const viewportWidth = page.viewportSize()?.width ?? 1440;
  await routeVendorDetail(page, operator, () => makeDetail(operator, activeVendor, [], [activeVendor]));

  await page.goto(`/?view=vendors&vendor=${activeVendor.id}&tab=details`);
  await expect(page.getByRole("heading", { level: 1, name: activeVendor.name })).toBeVisible();

  const panel = page.getByRole("tabpanel");
  const term = panel.getByRole("term").filter({ hasText: /^Data shared$/ });
  const value = factValue(panel, "Data shared");
  await expect(value).toBeVisible();
  const termBox = (await term.boundingBox())!;
  const valueBox = (await value.boundingBox())!;
  expect(valueBox.y, "the value sits under its label").toBeGreaterThanOrEqual(termBox.y + termBox.height - 1);
  if (viewportWidth < 640) {
    const nextBox = (await panel.getByRole("term").filter({ hasText: /^Processing role$/ }).boundingBox())!;
    expect(Math.abs(nextBox.y - termBox.y), "the next fact shares the row").toBeLessThanOrEqual(1);
    expect(nextBox.x, "the next fact sits in the second column").toBeGreaterThan(valueBox.x);
  }
});

test("failed earlier vendor revisions page retries in place without re-reading vendor detail and restores paging until exhausted", async ({ page }) => {
  const rev4: Vendor = {
    ...activeVendor,
    revision: 4,
    change: "in_use",
    status: "in_use",
    lastReviewedOn: null,
    certificateName: null,
    certificateExpiresOn: null,
    certificateState: "no_certificate",
    revisedAt: "2026-10-15T10:00:00Z",
  };
  const rev3: Vendor = {
    ...rev4,
    revision: 3,
    change: "approved",
    status: "approved",
    dpaReference: null,
    dpaSignedOn: null,
    dpaExemptionReason: "Covered by SCCs.",
    revisedAt: "2026-09-15T10:00:00Z",
  };
  const rev2: Vendor = {
    ...rev3,
    revision: 2,
    change: "tiered",
    status: "proposed",
    approvedOn: null,
    approvedByMemberId: null,
    approvedBy: null,
    approvalConditions: null,
    revisedAt: "2026-08-15T10:00:00Z",
  };

  let detailReads = 0;
  let remainingPage2Failures = 2;
  const revisionCursors: string[] = [];

  await routeVendorDetail(page, operator, () => {
    detailReads += 1;
    return {
      ...makeDetail(operator, activeVendor, [fullReview], [activeVendor, rev4]),
      revisionsNextBefore: "cursor-4",
    };
  });
  await page.route(new RegExp(`/api/vendors/${activeVendor.id}/revisions\\?`), (route) => {
    const before = new URL(route.request().url()).searchParams.get("before") ?? "";
    revisionCursors.push(before);
    if (before === "cursor-4") {
      if (remainingPage2Failures > 0) {
        remainingPage2Failures -= 1;
        return route.fulfill({ status: 500, json: { error: "internal_error" } });
      }
      return route.fulfill({ json: { access: operator, revisions: [rev3], nextBefore: "cursor-3" } });
    }
    if (before === "cursor-3") {
      return route.fulfill({ json: { access: operator, revisions: [rev2], nextBefore: null } });
    }
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  await page.goto(`/?view=vendors&vendor=${activeVendor.id}&tab=history`);
  const panel = page.getByRole("tabpanel");
  const list = panel.getByRole("list", { name: "Revisions", exact: true });
  const showEarlier = panel.getByRole("button", { name: "Show earlier revisions", exact: true });
  const alert = panel.getByRole("alert");
  const banner = panel.locator(".astryx-banner").filter({ has: page.getByRole("alert") });
  const retry = banner.getByRole("button", { name: "Retry", exact: true });

  await expect(list.getByRole("heading", { name: /Revision 5/ })).toBeVisible();
  await expect(list.getByRole("heading", { name: /Revision 4/ })).toBeVisible();
  await expect(showEarlier).toBeVisible();
  expect(detailReads).toBe(1);

  await showEarlier.click();
  await expect(alert).toBeVisible();
  await expect(retry).toBeVisible();
  await expect(showEarlier).toHaveCount(0);
  await expect(list.getByRole("heading", { name: /Revision 5/ })).toBeVisible();
  await expect(list.getByRole("heading", { name: /Revision 4/ })).toBeVisible();
  expect(revisionCursors).toEqual(["cursor-4"]);
  expect(detailReads).toBe(1);

  // A consecutive failure on Retry keeps the banner, Retry button, loaded revisions, and cursor intact.
  await retry.click();
  await expect.poll(() => revisionCursors.length).toBe(2);
  await expect(alert).toBeVisible();
  await expect(retry).toBeVisible();
  await expect(showEarlier).toHaveCount(0);
  await expect(list.getByRole("heading", { name: /Revision 5/ })).toBeVisible();
  await expect(list.getByRole("heading", { name: /Revision 4/ })).toBeVisible();
  expect(revisionCursors).toEqual(["cursor-4", "cursor-4"]);
  expect(detailReads).toBe(1);

  await retry.click();
  await expect(alert).toHaveCount(0);
  await expect(list.getByRole("heading", { name: /Revision 5/ })).toBeVisible();
  await expect(list.getByRole("heading", { name: /Revision 4/ })).toBeVisible();
  await expect(list.getByRole("heading", { name: /Revision 3/ })).toBeVisible();
  expect(revisionCursors).toEqual(["cursor-4", "cursor-4", "cursor-4"]);
  expect(detailReads).toBe(1);
  await expect(showEarlier).toBeVisible();

  await showEarlier.click();
  await expect(list.getByRole("heading", { name: /Revision 2/ })).toBeVisible();
  await expect(showEarlier).toHaveCount(0);
  await expect(alert).toHaveCount(0);
  expect(revisionCursors).toEqual(["cursor-4", "cursor-4", "cursor-4", "cursor-3"]);
  expect(detailReads).toBe(1);
});

test("reopen vendor dialog requires a reason, keeps consequence copy above error alerts, sends reason, and shows it in History", async ({ page }) => {
  const endedVendor: Vendor = {
    ...activeVendor,
    status: "ended",
    endedOn: "2026-11-25",
    dataDisposition: "deleted",
    dispositionConfirmation: "Signed deletion certificate.",
    change: "ended",
    revision: 6,
  };
  const reopenedVendor: Vendor = {
    ...activeVendor,
    status: "proposed",
    endedOn: null,
    dataDisposition: null,
    dispositionConfirmation: null,
    approvedOn: null,
    approvedByMemberId: null,
    approvedBy: null,
    approvalConditions: null,
    nextReviewOn: null,
    change: "reopened",
    revision: 7,
    reopenReason: "Contract renewed for 2027.",
  };

  let current: Vendor = endedVendor;
  let revisions: Vendor[] = [endedVendor, activeVendor];
  let failOnce = true;
  const reopenBodies: Array<Record<string, unknown>> = [];

  await routeVendorDetail(page, operator, () => makeDetail(operator, current, [], revisions));
  await page.route(`**/api/vendors/${activeVendor.id}/reopen`, (route) => {
    reopenBodies.push(route.request().postDataJSON() as Record<string, unknown>);
    if (failOnce) {
      failOnce = false;
      return route.fulfill({ status: 409, json: { error: "revision_changed" } });
    }
    current = reopenedVendor;
    revisions = [reopenedVendor, endedVendor, activeVendor];
    return route.fulfill({ status: 201, json: { access: operator, vendor: reopenedVendor } });
  });

  await page.goto(`/?view=vendors&vendor=${activeVendor.id}`);
  await page.getByRole("button", { name: `More actions for ${endedVendor.name}`, exact: true }).click();
  await page.getByRole("menuitem", { name: "Reopen vendor", exact: true }).click();

  const dialog = page.getByRole("dialog", { name: `Reopen ${endedVendor.name}?`, exact: true });
  await expect(dialog).toBeVisible();
  const reasonInput = dialog.getByRole("textbox", { name: /Reason/i });
  const submitButton = dialog.getByRole("button", { name: "Reopen vendor", exact: true });
  await expect(submitButton).toBeDisabled();

  await reasonInput.fill("Contract renewed for 2027.");
  await expect(submitButton).toBeEnabled();
  await submitButton.click();

  // Error renders in an alert Banner while preserving the consequence description.
  await expect(dialog.getByRole("alert")).toBeVisible();
  await expect(dialog.getByText(/returns to Proposed/i)).toBeVisible();

  await submitButton.click();
  await expect(dialog).toHaveCount(0);
  expect(reopenBodies).toHaveLength(2);
  expect(reopenBodies[1]).toMatchObject({ reason: "Contract renewed for 2027." });

  await page.getByRole("tab", { name: "History", exact: true }).click();
  const panel = page.getByRole("tabpanel");
  await expect(panel.getByText("Contract renewed for 2027.", { exact: true })).toBeVisible();
});

test("inline owner change applies updated vendor revision before resolving so consecutive changes never send stale expectedRevision", async ({ page }) => {
  const omar = person("omar", "Omar Haddad");
  const sara = person("sara", "Sara Lin");
  let current: Vendor = activeVendor;
  let detailReads = 0;
  let releaseSecondDetail = () => {};
  const holdSecondDetail = new Promise<void>((resolve) => { releaseSecondDetail = resolve; });
  const ownerBodies: Array<Record<string, unknown>> = [];

  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members*", (route) => route.fulfill({
    json: {
      access: operator,
      memberIds: ["priya", "omar", "sara"],
      members: [
        { memberId: "priya", displayName: "Priya Shah" },
        { memberId: "omar", displayName: "Omar Haddad" },
        { memberId: "sara", displayName: "Sara Lin" },
      ],
      nextAfter: null,
    },
  }));
  await page.route(`**/api/vendors/${activeVendor.id}`, async (route) => {
    detailReads += 1;
    if (detailReads === 2) await holdSecondDetail;
    return route.fulfill({ json: makeDetail(operator, current, [], [current]) });
  });
  await page.route(`**/api/vendors/${activeVendor.id}/owner`, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    ownerBodies.push(body);
    const nextOwner = body.ownerMemberId === "omar" ? omar : sara;
    current = {
      ...current,
      ownerMemberId: nextOwner.id,
      owner: nextOwner,
      revision: current.revision + 1,
      change: "edited",
    };
    return route.fulfill({ status: 201, json: { access: operator, vendor: current } });
  });

  try {
    await page.goto(`/?view=vendors&vendor=${activeVendor.id}`);
    const ownerTrigger = page.getByRole("combobox", { name: "Owner: Priya Shah" });
    await expect(ownerTrigger).toBeVisible();

    // First owner change: follow-up GET is still held, yet the screen must reflect Omar and revision 6 immediately.
    await ownerTrigger.click();
    await page.getByRole("option", { name: /Omar Haddad/ }).click();
    await expect(notifications(page).getByText("Owner updated.")).toBeVisible();
    const omarTrigger = page.getByRole("combobox", { name: "Owner: Omar Haddad" });
    await expect(omarTrigger).toBeVisible();

    // Second owner change while the first follow-up GET is still pending must send expectedRevision: 6.
    await omarTrigger.click();
    await page.getByRole("option", { name: /Sara Lin/ }).click();
    await expect(page.getByRole("combobox", { name: "Owner: Sara Lin" })).toBeVisible();

    expect(ownerBodies).toHaveLength(2);
    expect(ownerBodies[0]).toMatchObject({ expectedRevision: 5, ownerMemberId: "omar" });
    expect(ownerBodies[1]).toMatchObject({ expectedRevision: 6, ownerMemberId: "sara" });
  } finally {
    releaseSecondDetail();
  }
});
