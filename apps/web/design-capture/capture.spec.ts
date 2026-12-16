import fs from "node:fs";
import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "../tests/support/accessibility";
import { fieldError } from "../tests/support/fields";
import { person } from "../tests/support/people";
import { memberPage } from "../tests/support/personPicker";
import { expectSelectedTabPanel } from "../tests/support/tabs";
import { notifications } from "../tests/support/toast";

const operator: WorkspaceAccess = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" };
const priya = person("priya-shah", "Priya Shah");

const automatedControl: Control = {
  id: "12",
  title: "Independent approval of production changes",
  objective: "Production changes are approved by someone other than the author.",
  scope: "Production repositories",
  ownerMemberId: "priya-shah",
  ownerActive: true,
  owner: priya,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2026-11-20",
  reviewIntervalMonths: 12,
  reviewDueOn: "2026-11-20",
  reviewState: "overdue",
  freshness: { state: "current", date: "2026-12-02" },
  evidenceCadence: "continuous_automated",
  automatedRule: "github.change-approval@1",
  createdByMemberId: "priya-shah",
  createdAt: "2026-03-01T09:00:00Z",
  revision: 2,
  revisedByMemberId: "priya-shah",
  revisedBy: priya,
  revisedAt: "2026-06-01T09:00:00Z",
};

const excludedControl: Control = {
  ...automatedControl,
  id: "14",
  title: "Physical data center access",
  applicability: "excluded",
  applicabilityRationale: "Infrastructure runs in managed cloud regions with no company-operated data centers.",
  nextReviewOn: "2027-03-01",
  reviewDueOn: "2027-03-01",
  reviewState: "upcoming",
  evidenceCadence: null,
  automatedRule: null,
};

const catalog: components["schemas"]["TestCatalog"] = {
  access: operator,
  entries: [
    {
      ruleId: "github.change-approval",
      title: "Change approval",
      provider: "github",
      version: "github.change-approval@1",
      permissions: [],
      resourceScope: "Merged pull requests.",
      cadence: { kind: "scheduled", intervalHours: 24 },
      requirements: [],
      howToFix: "Connect GitHub and run the test.",
      versions: [{ version: "github.change-approval@1", checks: "Checks.", passesWhen: "Passes.", failsWhen: "Fails.", insufficientWhen: "Insufficient." }],
      connectorHealth: "configured",
      state: "never_run",
      scopes: [],
    },
  ],
  unknown: [],
};

async function mockControlRecord(page: Page, getControl: () => Control = () => automatedControl) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members?*", (route) =>
    route.fulfill({ json: memberPage(operator, [["priya-shah", "Priya Shah"]]) }));
  await page.route("**/api/test-catalog", (route) => route.fulfill({ json: catalog }));
  await page.route(/\/api\/controls\/\d+\/revisions(?:\?|$)/, (route) => route.request().method() === "GET"
    ? route.fulfill({ json: { access: operator, revisions: [getControl()], nextBefore: null } })
    : route.fallback());
  await page.route("**/api/controls/*/evidence-items*", (route) =>
    route.fulfill({ json: { access: operator, items: [], nextAfter: null } }));
  await page.route("**/api/controls/*/evidence-items/library-changes*", (route) =>
    route.fulfill({ json: { access: operator, version: 1, changes: [] } }));
  await page.route("**/api/controls/*/evidence-links*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/controls/*/evidence-requests*", (route) =>
    route.fulfill({ json: { access: operator, requests: [], nextBefore: null } }));
  await page.route("**/api/controls/*/manual-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], nextBefore: null } }));
  await page.route("**/api/controls/*/document-pins*", (route) =>
    route.fulfill({ json: { access: operator, pins: [], nextBefore: null } }));
  await page.route("**/api/controls/*/prowler-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], configuredAccountId: null, nextBefore: null } }));
  await page.route("**/api/controls/*/prowler-findings*", (route) => {
    const controlId = /\/api\/controls\/([^/]+)\/prowler-findings/.exec(route.request().url())?.[1] ?? "12";
    return route.fulfill({
      json: {
        access: operator, controlId, catalogRuleIds: [],
        summary: { passingCount: 0, failingCount: 0, exceptedCount: 0, insufficientEvidenceCount: 0, notAssessedCount: 0, hasPassingEvidence: false },
        scopeAssessments: [], findings: [], nextAfter: null,
      },
    });
  });
  await page.route("**/api/controls/*/reviews*", (route) =>
    route.fulfill({ json: {
      access: operator,
      reviews: [],
      nextBefore: null,
      schedule: { intervalMonths: 12, dueOn: getControl().reviewDueOn ?? null, state: null, revision: getControl().revision, intervalMonthsMax: 95_676 },
    } }));
  await page.route("**/api/controls/*/framework-references*", (route) =>
    route.fulfill({ json: { access: operator, references: [], nextBefore: null } }));
  await page.route("**/api/framework-packs/controls/*/requirements*", (route) =>
    route.fulfill({ json: { access: operator, requirements: [], nextBefore: null } }));
  await page.route("**/api/controls/*/policies*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/controls/*/scope-links*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/workspace/activity*", (route) =>
    route.fulfill({ json: {
      access: operator,
      events: [
        {
          id: "501",
          recordedAt: "2026-12-03T10:00:00Z",
          kind: "control_revised",
          memberId: "priya-shah",
          member: priya,
          controlId: getControl().id,
          controlRevision: getControl().revision,
          controlTitle: getControl().title,
          checkId: null,
          externalFindingId: null,
          auditEngagementId: null,
          auditItemId: null,
          applicabilityStatementId: null,
          policyId: null,
          policyRevision: null,
          documentId: null,
          documentVersion: null,
          previousMemberId: null,
          actorMemberId: null,
        },
        {
          id: "500",
          recordedAt: "2026-12-02T10:00:00Z",
          kind: "control_created",
          memberId: "priya-shah",
          member: priya,
          controlId: "999",
          controlRevision: 1,
          controlTitle: "Unrelated control",
          checkId: null,
          externalFindingId: null,
          auditEngagementId: null,
          auditItemId: null,
          applicabilityStatementId: null,
          policyId: null,
          policyRevision: null,
          documentId: null,
          documentVersion: null,
          previousMemberId: null,
          actorMemberId: null,
        },
      ],
      nextBefore: null,
    } }));
  await page.route("**/api/documents*", (route) =>
    route.fulfill({ json: { access: operator, documents: [], total: 0, nextBefore: null, limits: { maxBytes: 8388608, contentTypes: ["application/pdf"] } } }));
}

type Vendor = components["schemas"]["Vendor"];
type VendorDetail = components["schemas"]["VendorDetail"];
const vOperator = { workspaceId: "northwind", memberId: "priya", role: "operator" } satisfies WorkspaceAccess;
const vPriya = person("priya", "Priya Shah");
const vendor: Vendor = {
  id: "9", name: "Ledger Payroll", service: "Payroll processing for EU and UK staff",
  ownerMemberId: "priya", owner: vPriya, status: "in_use", dataShared: "personal", processingRole: "processor",
  country: "Ireland", contractReference: "MSA-2026-11", contractSignedOn: "2026-03-30", dpaReference: "DPA-2026-04",
  dpaSignedOn: "2026-04-01", dpaExemptionReason: null, tier: "high", tierAnswers: {}, tierAssessedOn: "2026-03-30",
  lastReviewedOn: "2026-11-20", nextReviewOn: "2027-11-20", reviewState: "upcoming", certificateState: "valid",
  certificateName: "ISO/IEC 27001", certificateExpiresOn: "2027-09-30", approvedOn: "2026-04-02",
  approvedByMemberId: "priya", approvedBy: vPriya, approvalConditions: "Annual SOC 2 review required.",
  endedOn: null, dataDisposition: null, dispositionConfirmation: null, legalEntity: "Ledger Payroll Ltd",
  website: "https://ledger.example", trustPageUrl: null, securityPageUrl: null, dpaUrl: null, subprocessorsUrl: null,
  catalogVendorId: null, change: "reviewed", revision: 5, createdAt: "2026-03-30T09:00:00Z",
  createdByMemberId: "priya", revisedAt: "2026-11-20T10:00:00Z", revisedByMemberId: "priya", revisedBy: vPriya,
};
const review: components["schemas"]["VendorReview"] = {
  id: "31", vendorId: "9", vendorRevision: 5, reviewedOn: "2026-11-20", reviewerMemberId: "priya", reviewer: vPriya,
  report: { documentId: "7", version: 2, title: "SOC 2 Type II report 2026", fileName: "soc2.pdf" },
  questionnaire: { documentId: "8", version: 1, title: "SIG Lite questionnaire", fileName: "sig.pdf" },
  certificate: { name: "ISO/IEC 27001", expiresOn: "2027-09-30", document: { documentId: "9", version: 3, title: "ISO 27001 certificate", fileName: "iso.pdf" } },
  documentsNotShared: 0, decision: "continue_with_conditions", decisionNotes: "Continue while the breach notice addendum is finalised.",
  publicSignals: null,
  findings: [{ id: "54", title: "No breach notice window in the contract", description: null, riskId: "12", riskTitle: "Processor breach exposes payroll data",
    remediation: { id: "41", status: "open", owner: vPriya, unowned: false, severity: "high", dueOn: "2026-12-20", overdue: false, closureNote: null } }],
  recordedAt: "2026-11-20T10:00:00Z",
};
const vendorDetail: VendorDetail = {
  access: vOperator,
  tiering: { formatVersion: 1, note: "Proposed defaults.", dataShared: { source: "GDPR Art. 28", tiers: { none: "low", internal: "medium", personal: "high", special_category: "high" } }, questions: [], tiers: [{ id: "high", reviewInterval: "yearly", reviewMustExamineOneOf: ["report", "certificate"], source: "GDPR Art. 28(3)(h)" }] },
  vendor, reviews: [review], revisions: [vendor, { ...vendor, revision: 4 }], revisionsNextBefore: null,
};
async function mockVendor(page: Page) {
  await page.route(/:4173\/api\//, (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: vOperator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/vendors\/[^/?]+$/, (route) => route.fulfill({ json: vendorDetail }));
}

const designs = (process.env.DESIGNS ?? "before,a,b,c").split(",");
const out = process.env.OUT ?? "/tmp/shots";
const sizes = [{ w: 1728, h: 1080 }, { w: 360, h: 1500 }];
for (const design of designs) for (const s of sizes) {
  test(`capture ${design} ${s.w}`, async ({ page }) => {
    test.setTimeout(60_000);
    await page.setViewportSize({ width: s.w, height: s.h });
    page.on("console", (m) => { if (m.type() === "error") console.log("CONSOLE", m.text().slice(0, 300), m.args().length); });
    page.on("pageerror", (e) => console.log("PAGEERROR", e.message.slice(0, 400)));
    await page.addInitScript((d) => { localStorage.setItem("oc-record-design", d); localStorage.setItem("oc-demo-arrival", "My work"); }, design);
    const shown = { ...automatedControl, title: "Processor and joint controller arrangements", objective: "Processors, joint controllers and representatives work under written terms that set out each party's duties.", scope: "Suppliers and service providers that handle data or affect production." };
    await page.route(/:4173\/api\//, (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
    await mockControlRecord(page, () => shown);
    for (const tab of ["details", "evidence"]) {
      await page.goto(`/controls/12?tab=${tab}`);
      await expect(page.getByRole("heading", { level: 1 })).toContainText("Processor", { timeout: 20_000 }).catch(async (e) => { await page.screenshot({ path: `/tmp/fail.png` }); throw e; });
      await page.waitForTimeout(800);
      await page.screenshot({ path: `${out}/${design}-control-${tab}-${s.w}.png` });
    }
  });
  test(`capture vendor ${design} ${s.w}`, async ({ page }) => {
    await page.setViewportSize({ width: s.w, height: s.h });
    await page.addInitScript((d) => { localStorage.setItem("oc-record-design", d); localStorage.setItem("oc-demo-arrival", "My work"); }, design);
    await mockVendor(page);
    for (const tab of ["", "&tab=details"]) {
      await page.goto(`/?view=vendors&vendor=9${tab}`);
      await expect(page.getByRole("heading", { level: 1, name: "Ledger Payroll" })).toBeVisible({ timeout: 20_000 });
      await page.waitForTimeout(800);
      await page.screenshot({ path: `${out}/${design}-vendor-${tab ? "details" : "overview"}-${s.w}.png` });
    }
  });
}

test("dom", async ({ page }) => {
  await page.setViewportSize({ width: 1728, height: 1080 });
  await page.addInitScript(() => { localStorage.setItem("oc-demo-arrival", "My work"); });
  await page.route(/:4173\/api\//, (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await mockVendor(page);
  await page.goto("/?view=vendors&vendor=9");
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  await page.waitForTimeout(800);
  const html = await page.locator(".oc-layout-header").evaluate((e) => e.outerHTML);
  const body = await page.locator(".oc-page-regions").first().evaluate((e) => e.outerHTML);
  fs.writeFileSync("/tmp/header.html", html); fs.writeFileSync("/tmp/body.html", body);
});
