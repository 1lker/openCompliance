import { expect, test, type Locator, type Page } from "@playwright/test";
import { readFile } from "node:fs/promises";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { expectChangedAsksFirst, expectUntouchedClosesAtOnce } from "./support/discard";
import { person } from "./support/people";
import { notifications } from "./support/toast";

type Vendor = components["schemas"]["Vendor"];
type VendorDetail = components["schemas"]["VendorDetail"];
type VendorReview = components["schemas"]["VendorReview"];
type Tiering = components["schemas"]["Tiering"];
type ReviewQuestion = components["schemas"]["ReviewQuestion"];
type QuestionDomain = components["schemas"]["QuestionDomain"];
type VendorReviewQuestionsResponse = components["schemas"]["VendorReviewQuestionsResponse"];

const operator = { workspaceId: "northwind", memberId: "priya", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "auditor", role: "reviewer" } satisfies WorkspaceAccess;
const contributorOnly = {
  workspaceId: "northwind",
  memberId: "sam",
  role: "operator",
  capabilities: [{ capability: "contribution", reach: "workspace" }],
} satisfies WorkspaceAccess;

const priya = person("priya", "Priya Shah");
const today = new Date().toISOString().slice(0, 10);

const tiering: Tiering = {
  formatVersion: 1,
  note: "Proposed defaults.",
  dataShared: { source: "GDPR Art. 28", tiers: { none: "low", internal: "medium", personal: "high", special_category: "high" } },
  questions: [
    {
      id: "system_access",
      text: "Does the vendor get access to your systems or networks?",
      source: "ISO/IEC 27001:2022 A.5.19",
      options: [
        { id: "no", label: "No", tier: "low" },
        { id: "yes", label: "Yes", tier: "medium" },
      ],
    },
  ],
  tiers: [
    { id: "low", reviewInterval: "yearly", reviewMustExamineOneOf: [], source: "ISO/IEC 27001:2022 A.5.19" },
    {
      id: "medium",
      reviewInterval: "yearly",
      reviewMustExamineOneOf: ["report", "questionnaire", "certificate"],
      source: "ISO/IEC 27001:2022 A.5.22",
    },
    {
      id: "high",
      reviewInterval: "yearly",
      reviewMustExamineOneOf: ["report", "certificate"],
      source: "GDPR Art. 28(3)(h)",
    },
  ],
};

const mediumVendor: Vendor = {
  id: "21",
  name: "Atlas Support Desk",
  service: "Customer support ticketing",
  ownerMemberId: "priya",
  owner: priya,
  status: "in_use",
  dataShared: "internal",
  processingRole: "none",
  country: "Germany",
  contractReference: "MSA-2026-21",
  contractSignedOn: "2026-04-01",
  dpaReference: null,
  dpaSignedOn: null,
  dpaExemptionReason: null,
  tier: "medium",
  tierAnswers: { system_access: "yes" },
  tierAssessedOn: "2026-04-01",
  lastReviewedOn: null,
  nextReviewOn: "2027-04-01",
  reviewState: "upcoming",
  certificateState: "no_certificate",
  certificateName: null,
  certificateExpiresOn: null,
  approvedOn: "2026-04-02",
  approvedByMemberId: "priya",
  approvedBy: priya,
  approvalConditions: null,
  endedOn: null,
  dataDisposition: null,
  dispositionConfirmation: null,
  legalEntity: "Atlas Support GmbH",
  website: "https://atlas.example",
  trustPageUrl: null,
  securityPageUrl: null,
  dpaUrl: null,
  subprocessorsUrl: null,
  catalogVendorId: null,
  change: "in_use",
  revision: 3,
  createdAt: "2026-04-01T09:00:00Z",
  createdByMemberId: "priya",
  revisedAt: "2026-04-02T10:00:00Z",
  revisedByMemberId: "priya",
  revisedBy: priya,
};

const highVendor: Vendor = {
  ...mediumVendor,
  id: "9",
  name: "Ledger Payroll",
  service: "Payroll processing for EU and UK staff",
  dataShared: "personal",
  processingRole: "processor",
  country: "Ireland",
  dpaReference: "DPA-2026-04",
  dpaSignedOn: "2026-04-01",
  tier: "high",
  revision: 5,
};

const domains: QuestionDomain[] = [
  { id: "governance-and-assurance", title: "Governance & Assurance", description: "Security ownership and assurance." },
  { id: "access-and-identity", title: "Access & Identity", description: "Authentication and least privilege." },
  { id: "logging-and-incident-response", title: "Logging & Incident Response", description: "Monitoring and breach history." },
  { id: "ai-and-data-handling", title: "AI & Data Handling", description: "AI processing and retention safeguards." },
];

const sampleSource = [{ title: "UK NCSC: Supplier Assurance Questions (OGL v3.0)", url: "https://www.ncsc.gov.uk/", dateRead: "2026-12-05" }];

const baseQuestions: ReviewQuestion[] = [
  {
    id: "VRQ-GOV-01",
    domain: "governance-and-assurance",
    text: "Who holds named responsibility for information security?",
    answerType: "short_text",
    requiredForTiers: ["low", "medium", "high"],
    conditionalOn: null,
    evidenceExpected: "Named security owner and direct contact address.",
    findingTrigger: "Blank response or no identifiable security owner.",
    starterControls: ["supplier-security"],
    frameworkRequirements: { "aicpa-soc2-security": ["CC9.2"] },
    sources: sampleSource,
  },
  {
    id: "VRQ-GOV-02",
    domain: "governance-and-assurance",
    text: "Which current security certifications or assurance reports cover the service?",
    answerType: "multi_choice",
    options: [
      { id: "soc2_type2", label: "SOC 2 Type II" },
      { id: "iso_27001", label: "ISO/IEC 27001" },
      { id: "none", label: "None currently held" },
    ],
    requiredForTiers: ["low", "medium", "high"],
    conditionalOn: null,
    evidenceExpected: "Active certifications covering the in-scope service.",
    findingTrigger: "No current certification or assurance report for a High-tier vendor.",
    starterControls: ["supplier-security"],
    frameworkRequirements: { "aicpa-soc2-security": ["CC9.2"] },
    sources: sampleSource,
  },
  {
    id: "VRQ-GOV-04",
    domain: "governance-and-assurance",
    text: "When does the latest assurance report or certificate expire?",
    answerType: "date",
    requiredForTiers: ["medium", "high"],
    conditionalOn: null,
    evidenceExpected: "Valid expiry date for the latest report or certificate.",
    findingTrigger: "Certificate or report is expired for a High-tier vendor.",
    starterControls: ["supplier-security"],
    frameworkRequirements: { "aicpa-soc2-security": ["CC9.2"] },
    sources: sampleSource,
  },
  {
    id: "VRQ-GOV-05",
    domain: "governance-and-assurance",
    text: "Does the vendor maintain an approved information security policy?",
    answerType: "yes_no",
    requiredForTiers: ["medium", "high"],
    conditionalOn: null,
    evidenceExpected: "Approved security policy with a defined review cycle.",
    findingTrigger: "No approved information security policy.",
    starterControls: ["supplier-security"],
    frameworkRequirements: { "iso-iec-27001": ["A.5.1"] },
    sources: sampleSource,
  },
  {
    id: "VRQ-IAM-01",
    domain: "access-and-identity",
    text: "Which customer authentication options are supported on our plan?",
    answerType: "single_choice",
    options: [
      { id: "sso_and_mfa_included", label: "SSO and MFA included" },
      { id: "mfa_only", label: "MFA only" },
      { id: "password_only", label: "Password only" },
    ],
    requiredForTiers: ["medium", "high"],
    conditionalOn: null,
    evidenceExpected: "SSO or MFA available for all customer users.",
    findingTrigger: "Password-only authentication with no MFA or SSO.",
    starterControls: ["supplier-security"],
    frameworkRequirements: { "aicpa-soc2-security": ["CC6.1"] },
    sources: sampleSource,
  },
  {
    id: "VRQ-LOG-07",
    domain: "logging-and-incident-response",
    text: "Has the vendor experienced a security incident affecting customer data in the past 12 months?",
    answerType: "yes_no",
    requiredForTiers: ["medium", "high"],
    conditionalOn: null,
    evidenceExpected: "Summary of any disclosed incidents and remediation.",
    findingTrigger: "Disclosed incident requires residual-risk review.",
    starterControls: ["supplier-security"],
    frameworkRequirements: { "aicpa-soc2-security": ["CC7.4"] },
    sources: sampleSource,
  },
  {
    id: "VRQ-AI-01",
    domain: "ai-and-data-handling",
    text: "Does the service use AI or machine-learning models on our data?",
    answerType: "yes_no",
    requiredForTiers: ["low", "medium", "high"],
    conditionalOn: null,
    evidenceExpected: "Disclosure of AI features processing customer data.",
    findingTrigger: "Informational gate for AI follow-up questions.",
    starterControls: ["supplier-security"],
    frameworkRequirements: { "eu-gdpr": ["ART-28"] },
    sources: sampleSource,
  },
  {
    id: "VRQ-AI-02",
    domain: "ai-and-data-handling",
    text: "Does the vendor prohibit training shared AI models on our data?",
    answerType: "yes_no_na",
    requiredForTiers: ["medium", "high"],
    conditionalOn: {
      field: "answers.VRQ-AI-01",
      operator: "eq",
      value: "yes",
      note: "Asked when the vendor uses AI models on your data.",
    },
    evidenceExpected: "Contractual no-training guarantee.",
    findingTrigger: "Customer data may be used to train shared models.",
    starterControls: ["supplier-security"],
    frameworkRequirements: { "eu-gdpr": ["ART-28"] },
    sources: sampleSource,
  },
];

const questionnaireDocument: components["schemas"]["Document"] = {
  id: "14",
  title: "Atlas completed review questionnaire 2026",
  ownerMemberId: "priya",
  createdByMemberId: "priya",
  classification: "internal",
  owner: priya,
  createdBy: priya,
  createdAt: "2026-12-01T09:00:00Z",
  versionCount: 2,
  currentVersion: {
    version: 2,
    digest: `sha256:${"b2".repeat(32)}`,
    sizeBytes: 18420,
    contentType: "text/csv",
    fileName: "atlas-questionnaire-v2.csv",
    uploadedByMemberId: "priya",
    uploadedBy: priya,
    uploadedAt: "2026-12-02T08:00:00Z",
    retentionDueAt: null,
    tombstonedAt: null,
  },
};

const questionnaireVersions: components["schemas"]["DocumentVersion"][] = [
  questionnaireDocument.currentVersion,
  {
    ...questionnaireDocument.currentVersion,
    version: 1,
    digest: `sha256:${"a1".repeat(32)}`,
    fileName: "atlas-questionnaire-v1.csv",
    uploadedAt: "2026-12-01T09:00:00Z",
  },
];

function makeDetail(access: WorkspaceAccess, vendor: Vendor, reviews: VendorReview[] = []): VendorDetail {
  return { access, tiering, vendor, reviews, revisions: [vendor], revisionsNextBefore: null };
}

function makeQuestionsResponse(
  access: WorkspaceAccess,
  vendor: Vendor,
  answersQuery: string | null,
): VendorReviewQuestionsResponse {
  const answers = new Map<string, string>();
  if (answersQuery) {
    for (const pair of answersQuery.split(",")) {
      const [id, value] = pair.split(":");
      if (id && value) answers.set(id, value);
    }
  }
  const tier = vendor.tier ?? "medium";
  const questions = baseQuestions.filter((question) => {
    if (!question.requiredForTiers.includes(tier)) return false;
    const condition = question.conditionalOn;
    if (condition?.field.startsWith("answers.")) {
      const gateId = condition.field.slice("answers.".length);
      const answered = answers.get(gateId);
      if (answered !== undefined && answered !== condition.value) return false;
    }
    return true;
  });
  const usedDomains = new Set(questions.map((question) => question.domain));
  const tierRule = tiering.tiers.find((rule) => rule.id === tier);
  return {
    access,
    vendorId: vendor.id,
    tier,
    dataShared: vendor.dataShared,
    reviewMustExamineOneOf: tierRule?.reviewMustExamineOneOf ?? [],
    sourceNote: "Written fresh by Open Compliance using UK NCSC OGL v3.0 and ENISA references.",
    licenceNote: "Apache License 2.0.",
    domains: domains.filter((domain) => usedDomains.has(domain.id)),
    questions,
  };
}

async function routeBase(page: Page, access: WorkspaceAccess, vendor: Vendor, getDetail: () => VendorDetail) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(new RegExp(`/api/vendors/${vendor.id}$`), (route) => route.fulfill({ json: getDetail() }));
}

async function routeDocuments(page: Page, access: WorkspaceAccess) {
  const limits = { maxBytes: 8388608, contentTypes: ["application/pdf", "text/csv"] };
  await page.route(/\/api\/documents(?:\?|$)/, (route) => route.fulfill({
    json: { access, documents: [questionnaireDocument], total: 1, nextBefore: null, limits },
  }));
  await page.route(/\/api\/documents\/14(?:\?|$)/, (route) => route.fulfill({
    json: { access, document: questionnaireDocument, versions: questionnaireVersions, nextBefore: null, limits },
  }));
}

function questionGroup(drawer: Locator, questionId: string) {
  return drawer.getByRole("radiogroup", { name: new RegExp(`^${questionId}:`) });
}

test("opens the vendor review questionnaire and re-evaluates conditional follow-ups via ?answers=", { tag: "@narrow" }, async ({ page }) => {
  const queries: Array<string | null> = [];
  await routeBase(page, operator, mediumVendor, () => makeDetail(operator, mediumVendor));
  await page.route(new RegExp(`/api/vendors/${mediumVendor.id}/review-questions(?:\\?|$)`), (route) => {
    const answersQuery = new URL(route.request().url()).searchParams.get("answers");
    queries.push(answersQuery);
    return route.fulfill({ json: makeQuestionsResponse(operator, mediumVendor, answersQuery) });
  });

  await page.goto(`/?view=vendors&vendor=${mediumVendor.id}`);
  await page.getByRole("button", { name: "Review questionnaire", exact: true }).click();

  const drawer = page.getByRole("dialog", { name: "Review questionnaire", exact: true });
  await expect(drawer).toBeVisible();
  await expect(questionGroup(drawer, "VRQ-AI-01")).toBeVisible();
  await expect(questionGroup(drawer, "VRQ-AI-02")).toBeVisible();
  expect(queries).toEqual([null]);

  // No horizontal overflow at both desktop and narrow 360px viewports.
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);

  const a11y = await scanAccessibility(page, (axe) => axe.include("dialog").withTags(["wcag2a", "wcag2aa", "wcag22aa"]));
  expect(a11y.violations.map(({ id }) => id)).toEqual([]);

  // Answering No to VRQ-AI-01 sends ?answers=VRQ-AI-01:no and removes conditional follow-up VRQ-AI-02.
  await questionGroup(drawer, "VRQ-AI-01").getByRole("radio", { name: "No", exact: true }).check();
  await expect(questionGroup(drawer, "VRQ-AI-02")).toHaveCount(0);
  expect(queries.at(-1)).toBe("VRQ-AI-01:no");

  // Switching to Yes sends ?answers=VRQ-AI-01:yes and brings VRQ-AI-02 back.
  await questionGroup(drawer, "VRQ-AI-01").getByRole("radio", { name: "Yes", exact: true }).check();
  await expect(questionGroup(drawer, "VRQ-AI-02")).toBeVisible();
  expect(queries.at(-1)).toBe("VRQ-AI-01:yes");

  // Clearing the gate answer queries without ?answers= again.
  await drawer.getByRole("button", { name: "Clear VRQ-AI-01", exact: true }).click();
  await expect(questionGroup(drawer, "VRQ-AI-02")).toBeVisible();
  expect(queries.at(-1)).toBeNull();
});

test("exports the questionnaire as CSV (formula-safe), JSON (no scores/weights), and printable HTML", { tag: "@webkit" }, async ({ page }) => {
  await routeBase(page, operator, mediumVendor, () => makeDetail(operator, mediumVendor));
  await page.route(new RegExp(`/api/vendors/${mediumVendor.id}/review-questions(?:\\?|$)`), (route) => {
    const answersQuery = new URL(route.request().url()).searchParams.get("answers");
    return route.fulfill({ json: makeQuestionsResponse(operator, mediumVendor, answersQuery) });
  });

  await page.goto(`/?view=vendors&vendor=${mediumVendor.id}`);
  await page.getByRole("button", { name: "Review questionnaire", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Review questionnaire", exact: true });
  await expect(drawer.getByRole("textbox", { name: /^VRQ-GOV-01:/ })).toBeVisible();

  // Fill a formula-prefixed answer containing quotes, commas, and HTML tags to verify safe escaping across all 3 formats.
  const trickyAnswer = "=SUM(A1:A2), \"<script>alert(1)</script>\"";
  await drawer.getByRole("textbox", { name: /^VRQ-GOV-01:/ }).fill(trickyAnswer);

  // CSV export
  const [csvDownload] = await Promise.all([
    page.waitForEvent("download"),
    drawer.getByRole("button", { name: "Export CSV", exact: true }).click(),
  ]);
  expect(csvDownload.suggestedFilename()).toMatch(/atlas-support-desk-medium-review-questionnaire\.csv$/);
  const csvPath = await csvDownload.path();
  expect(csvPath).toBeTruthy();
  const csvText = await readFile(csvPath!, "utf8");
  expect(csvText).toContain("question_id,domain,question,answer_type,options,condition,evidence_expected,answer");
  expect(csvText).toContain("VRQ-GOV-01");
  expect(csvText).toContain("\"'=SUM(A1:A2), \"\"<script>alert(1)</script>\"\"\"");

  // JSON export
  const [jsonDownload] = await Promise.all([
    page.waitForEvent("download"),
    drawer.getByRole("button", { name: "Export JSON", exact: true }).click(),
  ]);
  expect(jsonDownload.suggestedFilename()).toMatch(/atlas-support-desk-medium-review-questionnaire\.json$/);
  const jsonPath = await jsonDownload.path();
  expect(jsonPath).toBeTruthy();
  const parsed = JSON.parse(await readFile(jsonPath!, "utf8")) as Record<string, unknown>;
  expect(parsed).toMatchObject({
    vendorId: mediumVendor.id,
    vendorName: mediumVendor.name,
    tier: "medium",
    dataShared: "internal",
  });
  expect(parsed).not.toHaveProperty("score");
  expect(parsed).not.toHaveProperty("weight");
  expect(parsed).not.toHaveProperty("passMark");
  const exportedQuestions = parsed.questions as Array<{ id: string; answer: string | null }>;
  expect(exportedQuestions.find((item) => item.id === "VRQ-GOV-01")?.answer).toBe(trickyAnswer);

  // Printable export via popup renders escaped HTML with vendor name, domain headings, and entered answers.
  const [popup] = await Promise.all([
    page.waitForEvent("popup"),
    drawer.getByRole("button", { name: "Print", exact: true }).click(),
  ]);
  await popup.waitForLoadState("domcontentloaded");
  await expect(popup.getByRole("heading", { level: 1 })).toContainText(mediumVendor.name);
  await expect(popup.getByRole("heading", { level: 2, name: "Governance & Assurance" })).toBeVisible();
  await expect(popup.locator("script")).toHaveCount(0);
  await expect(popup.locator("body")).toContainText(trickyAnswer);
  await popup.close();

  // Blocked popup falls back cleanly to downloading a standalone printable HTML file.
  await page.evaluate(() => {
    window.open = () => null;
  });
  const [htmlDownload] = await Promise.all([
    page.waitForEvent("download"),
    drawer.getByRole("button", { name: "Print", exact: true }).click(),
  ]);
  expect(htmlDownload.suggestedFilename()).toMatch(/atlas-support-desk-medium-review-questionnaire\.html$/);
  const htmlPath = await htmlDownload.path();
  expect(htmlPath).toBeTruthy();
  const htmlText = await readFile(htmlPath!, "utf8");
  expect(htmlText).toContain(mediumVendor.name);
  expect(htmlText).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
  expect(htmlText).not.toContain("<script>alert(1)</script>");
});

test("attaches completed questionnaire, surfaces triggered finding rules, records review, and lets reviewer open a remediation task", async ({ page }) => {
  let reviews: VendorReview[] = [];
  const recordedReviews: Array<Record<string, unknown>> = [];
  const remediationWrites: Array<Record<string, unknown>> = [];

  await routeBase(page, operator, mediumVendor, () => makeDetail(operator, mediumVendor, reviews));
  await routeDocuments(page, operator);
  await page.route(new RegExp(`/api/vendors/${mediumVendor.id}/review-questions(?:\\?|$)`), (route) => {
    const answersQuery = new URL(route.request().url()).searchParams.get("answers");
    return route.fulfill({ json: makeQuestionsResponse(operator, mediumVendor, answersQuery) });
  });
  await page.route("**/api/program/risks*", (route) => route.fulfill({
    json: { access: operator, items: [], nextBefore: null },
  }));
  await page.route(`**/api/vendors/${mediumVendor.id}/reviews`, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    recordedReviews.push(body);
    const bodyFindings = (body.findings as Array<{ title: string; description?: string | null; riskId?: string | null }>) ?? [];
    reviews = [{
      id: "88",
      vendorId: mediumVendor.id,
      vendorRevision: 4,
      reviewedOn: String(body.reviewedOn),
      reviewerMemberId: operator.memberId,
      reviewer: priya,
      report: null,
      questionnaire: {
        documentId: questionnaireDocument.id,
        version: 1,
        title: questionnaireDocument.title,
        fileName: "atlas-questionnaire-v1.csv",
      },
      certificate: null,
      documentsNotShared: 0,
      decision: body.decision as VendorReview["decision"],
      decisionNotes: (body.notes as string | null) ?? null,
      findings: bodyFindings.map((item, idx) => ({
        id: String(700 + idx),
        title: item.title,
        description: item.description ?? null,
        riskId: item.riskId ?? null,
        riskTitle: null,
        remediation: null,
      })),
      recordedAt: "2026-12-10T10:00:00Z",
    }];
    return route.fulfill({
      status: 201,
      json: { access: operator, vendor: { ...mediumVendor, revision: 4, change: "reviewed" }, review: reviews[0] },
    });
  });
  await page.route("**/api/remediations/due-dates?*", (route) => route.fulfill({
    json: {
      discoveredOn: today,
      today,
      defaults: [
        { severity: "critical", dueOn: "2026-12-20" },
        { severity: "high", dueOn: "2026-12-24" },
        { severity: "medium", dueOn: "2027-02-18" },
        { severity: "low", dueOn: "2027-05-19" },
      ],
    },
  }));
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({
    json: { access: operator, memberIds: ["priya"], members: [{ memberId: "priya", displayName: "Priya Shah" }], nextAfter: null },
  }));
  await page.route(/\/api\/remediations$/, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    remediationWrites.push(body);
    const targetId = String(body.sourceId);
    reviews = reviews.map((review) => ({
      ...review,
      findings: review.findings.map((finding) => (
        finding.id === targetId
          ? {
            ...finding,
            remediation: {
              id: "901",
              status: "open",
              owner: priya,
              unowned: false,
              severity: "high",
              dueOn: "2026-12-24",
              overdue: false,
              closureNote: null,
            },
          }
          : finding
      )),
    }));
    return route.fulfill({
      json: {
        id: "901",
        sourceKind: "vendor_finding",
        sourceId: targetId,
        checkId: null,
        title: "VRQ-GOV-05",
        targetName: null,
        provider: null,
        failedAt: "2026-12-10T10:00:00Z",
        owner: priya,
        unowned: false,
        severity: "high",
        defaultDueOn: "2026-12-24",
        dueOn: "2026-12-24",
        dueReason: null,
        overdue: false,
        status: "open",
        closedBy: null,
        proofCheckId: null,
        proofCheckedAt: null,
        fixDocument: null,
        closureNote: null,
        vendor: {
          vendorId: mediumVendor.id,
          vendorName: mediumVendor.name,
          reviewId: "88",
          reviewedOn: today,
          findingId: targetId,
          findingTitle: "VRQ-GOV-05",
        },
        verifiedAt: null,
        verifiedBy: null,
        history: [],
      },
    });
  });

  await page.goto(`/?view=vendors&vendor=${mediumVendor.id}`);
  await page.getByRole("button", { name: "Review questionnaire", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Review questionnaire", exact: true });

  // Attach completed questionnaire version via reused VendorDocumentPicker.
  await drawer.getByRole("button", { name: "Choose completed questionnaire", exact: true }).click();
  const picker = page.getByRole("dialog", { name: "Choose questionnaire", exact: true });
  await picker.getByRole("combobox", { name: "Document" }).click();
  await page.getByRole("option", { name: questionnaireDocument.title }).click();
  await picker.getByRole("combobox", { name: "Version" }).click();
  await page.getByRole("option", { name: /^Version 1/ }).click();
  await picker.getByRole("button", { name: "Use this version", exact: true }).click();
  await expect(drawer.getByText(`${questionnaireDocument.title}, version 1`)).toBeVisible();

  // Trigger 3 finding rules: yes_no -> No (VRQ-GOV-05), single_choice -> password_only (VRQ-IAM-01), yes_no -> Yes (VRQ-LOG-07).
  await questionGroup(drawer, "VRQ-GOV-05").getByRole("radio", { name: "No", exact: true }).check();
  await drawer.getByRole("combobox", { name: /^VRQ-IAM-01:/ }).click();
  await page.getByRole("option", { name: "Password only", exact: true }).click();
  await questionGroup(drawer, "VRQ-LOG-07").getByRole("radio", { name: "Yes", exact: true }).check();

  const rulesSection = drawer.getByRole("region", { name: "Triggered finding rules", exact: true });
  await expect(rulesSection).toBeVisible();
  await expect(rulesSection.getByRole("listitem")).toHaveCount(3);

  // Reviewer unchecks VRQ-LOG-07 so only the other 2 triggered rules become review findings.
  await rulesSection.getByRole("checkbox", { name: "Include VRQ-LOG-07 as review finding", exact: true }).uncheck();

  // Handoff to Record review drawer carries attached questionnaire + 2 chosen findings.
  await drawer.getByRole("button", { name: "Continue to review", exact: true }).click();
  const reviewDrawer = page.getByRole("dialog", { name: "Record review", exact: true });
  await expect(reviewDrawer).toBeVisible();
  await expect(reviewDrawer.getByText(`${questionnaireDocument.title}, version 1`)).toBeVisible();
  const findingSection = reviewDrawer.getByRole("region", { name: "Questionnaire findings", exact: true });
  await expect(findingSection.getByRole("textbox", { name: "Finding 1", exact: true })).toHaveValue(/VRQ-GOV-05/);
  await expect(findingSection.getByRole("textbox", { name: "Finding 2", exact: true })).toHaveValue(/VRQ-IAM-01/);
  await expect(findingSection.getByRole("textbox", { name: "Finding 3", exact: true })).toHaveCount(0);

  // Medium-tier review can be saved with just the attached questionnaire.
  const submitReview = reviewDrawer.getByRole("button", { name: "Record review", exact: true });
  await expect(submitReview).toBeEnabled();
  await submitReview.click();
  await expect(reviewDrawer).toBeHidden();
  await expect(notifications(page)).toContainText(mediumVendor.name);

  expect(recordedReviews).toHaveLength(1);
  expect(recordedReviews[0]).toMatchObject({
    expectedRevision: 3,
    questionnaire: { documentId: questionnaireDocument.id, version: 1 },
    report: null,
    certificate: null,
  });
  const sentFindings = recordedReviews[0]!.findings as Array<{ title: string }>;
  expect(sentFindings).toHaveLength(2);
  expect(sentFindings.map((item) => item.title)).toEqual([
    expect.stringContaining("VRQ-GOV-05"),
    expect.stringContaining("VRQ-IAM-01"),
  ]);

  // Recorded review shows the attached questionnaire and both findings; reviewer chooses to open remediation for finding 1 only.
  const reviewsList = page.getByRole("list", { name: "Reviews" });
  await expect(reviewsList.getByText(`${questionnaireDocument.title}, version 1`)).toBeVisible();
  const firstFindingGroup = reviewsList.getByRole("group", { name: /VRQ-GOV-05/ });
  const secondFindingGroup = reviewsList.getByRole("group", { name: /VRQ-IAM-01/ });
  await expect(firstFindingGroup.getByRole("button", { name: "Open item", exact: true })).toBeVisible();
  await expect(secondFindingGroup.getByRole("button", { name: "Open item", exact: true })).toBeVisible();

  await firstFindingGroup.getByRole("button", { name: "Open item", exact: true }).click();
  const assignDrawer = page.getByRole("dialog", { name: "Open item", exact: true });
  await assignDrawer.getByRole("combobox", { name: "Owner" }).click();
  await page.getByRole("option", { name: /Priya Shah/ }).click();
  await assignDrawer.getByText("High", { exact: true }).click();
  await assignDrawer.getByRole("button", { name: "Open item", exact: true }).click();

  await expect(assignDrawer).toBeHidden();
  expect(remediationWrites).toHaveLength(1);
  expect(remediationWrites[0]).toMatchObject({
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    sourceKind: "vendor_finding",
    sourceId: "700",
    ownerMemberId: "priya",
    severity: "high",
  });
  await expect(firstFindingGroup.getByText("Open", { exact: true })).toBeVisible();
  await expect(secondFindingGroup.getByRole("button", { name: "Open item", exact: true })).toBeVisible();
});

test("High-tier review still requires a report or certificate even with a completed questionnaire, and flags expired dates and missing certifications", async ({ page }) => {
  await routeBase(page, operator, highVendor, () => makeDetail(operator, highVendor));
  await routeDocuments(page, operator);
  await page.route(new RegExp(`/api/vendors/${highVendor.id}/review-questions(?:\\?|$)`), (route) => {
    const answersQuery = new URL(route.request().url()).searchParams.get("answers");
    return route.fulfill({ json: makeQuestionsResponse(operator, highVendor, answersQuery) });
  });
  await page.route("**/api/program/risks*", (route) => route.fulfill({
    json: { access: operator, items: [], nextBefore: null },
  }));

  await page.goto(`/?view=vendors&vendor=${highVendor.id}`);
  await page.getByRole("button", { name: "Review questionnaire", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Review questionnaire", exact: true });
  await expect(drawer).toBeVisible();

  // Attach completed questionnaire.
  await drawer.getByRole("button", { name: "Choose completed questionnaire", exact: true }).click();
  const picker = page.getByRole("dialog", { name: "Choose questionnaire", exact: true });
  await picker.getByRole("combobox", { name: "Document" }).click();
  await page.getByRole("option", { name: questionnaireDocument.title }).click();
  await picker.getByRole("button", { name: "Use this version", exact: true }).click();

  // Trigger High-tier multi_choice ("none") and expired date rules.
  await drawer.getByRole("checkbox", { name: "None currently held", exact: true }).check();
  await drawer.getByLabel(/^VRQ-GOV-04:/).fill("2020-01-15");

  const rulesSection = drawer.getByRole("region", { name: "Triggered finding rules", exact: true });
  await expect(rulesSection.getByRole("listitem")).toHaveCount(2);
  await expect(rulesSection).toContainText("VRQ-GOV-02");
  await expect(rulesSection).toContainText("VRQ-GOV-04");

  // Continuing to ReviewDrawer keeps submit disabled for High tier without a report or certificate.
  await drawer.getByRole("button", { name: "Continue to review", exact: true }).click();
  const reviewDrawer = page.getByRole("dialog", { name: "Record review", exact: true });
  await expect(reviewDrawer.getByText(`${questionnaireDocument.title}, version 2`)).toBeVisible();
  await expect(reviewDrawer.getByRole("button", { name: "Record review", exact: true })).toBeDisabled();
});

test("enforces role permissions, hides entry for untiered or offboarded vendors, handles errors and retries, and guards unsaved answers", async ({ page }) => {
  // 1. Reviewer role cannot open /review-questions and never sends a request to it, while still seeing recorded questionnaire docs.
  let questionRequests = 0;
  const reviewWithQuestionnaire: VendorReview = {
    id: "31",
    vendorId: mediumVendor.id,
    vendorRevision: 3,
    reviewedOn: "2026-11-20",
    reviewerMemberId: "priya",
    reviewer: priya,
    report: null,
    questionnaire: { documentId: "14", version: 2, title: questionnaireDocument.title, fileName: "atlas-questionnaire-v2.csv" },
    certificate: null,
    documentsNotShared: 0,
    decision: "continue",
    decisionNotes: null,
    findings: [],
    recordedAt: "2026-11-20T10:00:00Z",
  };
  await routeBase(page, reviewer, mediumVendor, () => makeDetail(reviewer, mediumVendor, [reviewWithQuestionnaire]));
  await page.route(/\/review-questions/, (route) => {
    questionRequests += 1;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });
  await page.goto(`/?view=vendors&vendor=${mediumVendor.id}`);
  await expect(page.getByRole("heading", { level: 1, name: mediumVendor.name })).toBeVisible();
  await expect(page.getByRole("button", { name: "Review questionnaire" })).toHaveCount(0);
  await expect(page.getByText(`${questionnaireDocument.title}, version 2`)).toBeVisible();
  expect(questionRequests).toBe(0);

  // 2. Operator without program_management capability does not see Review questionnaire.
  await page.unrouteAll();
  await routeBase(page, contributorOnly, mediumVendor, () => makeDetail(contributorOnly, mediumVendor));
  await page.goto(`/?view=vendors&vendor=${mediumVendor.id}`);
  await expect(page.getByRole("button", { name: "Review questionnaire" })).toHaveCount(0);

  // 3. Untiered and offboarded vendors do not offer Review questionnaire.
  const untiered: Vendor = { ...mediumVendor, id: "44", tier: null, tierAnswers: null, status: "proposed" };
  await page.unrouteAll();
  await routeBase(page, operator, untiered, () => makeDetail(operator, untiered));
  await page.goto(`/?view=vendors&vendor=${untiered.id}`);
  await expect(page.getByRole("heading", { level: 1, name: untiered.name })).toBeVisible();
  await expect(page.getByRole("button", { name: "Review questionnaire" })).toHaveCount(0);

  const ended: Vendor = { ...mediumVendor, id: "45", status: "ended", endedOn: "2026-11-01", dataDisposition: "deleted", dispositionConfirmation: "Purged." };
  await page.unrouteAll();
  await routeBase(page, operator, ended, () => makeDetail(operator, ended));
  await page.goto(`/?view=vendors&vendor=${ended.id}`);
  await expect(page.getByRole("heading", { level: 1, name: ended.name })).toBeVisible();
  await expect(page.getByRole("button", { name: "Review questionnaire" })).toHaveCount(0);

  // 4. 500 error shows alert Banner with Retry, and Retry recovers cleanly; discard guard protects unsaved answers.
  await page.unrouteAll();
  let attempts = 0;
  await routeBase(page, operator, mediumVendor, () => makeDetail(operator, mediumVendor));
  await page.route(new RegExp(`/api/vendors/${mediumVendor.id}/review-questions(?:\\?|$)`), (route) => {
    attempts += 1;
    if (attempts === 1) return route.fulfill({ status: 500, json: { error: "vendor_review_questions_unavailable" } });
    return route.fulfill({ json: makeQuestionsResponse(operator, mediumVendor, null) });
  });
  await page.goto(`/?view=vendors&vendor=${mediumVendor.id}`);
  const openDrawer = async () => {
    await page.getByRole("button", { name: "Review questionnaire", exact: true }).click();
    const dialog = page.getByRole("dialog", { name: "Review questionnaire", exact: true });
    await expect(dialog).toBeVisible();
    return dialog;
  };
  const firstDrawer = await openDrawer();
  await expect(firstDrawer.getByRole("alert")).toBeVisible();
  await firstDrawer.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(questionGroup(firstDrawer, "VRQ-GOV-05")).toBeVisible();
  await firstDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(firstDrawer).toBeHidden();

  await expectUntouchedClosesAtOnce(page, openDrawer);
  await expectChangedAsksFirst(
    page,
    openDrawer,
    (dialog) => questionGroup(dialog, "VRQ-GOV-05").getByRole("radio", { name: "No", exact: true }).check(),
    (dialog) => expect(questionGroup(dialog, "VRQ-GOV-05").getByRole("radio", { name: "No", exact: true })).toBeChecked(),
    "Review questionnaire",
  );

  // 5. 409 tier_required opens Tier drawer from its action, and 404 shows not-found without Retry.
  await page.unrouteAll();
  await routeBase(page, operator, mediumVendor, () => makeDetail(operator, mediumVendor));
  await page.route(new RegExp(`/api/vendors/${mediumVendor.id}/review-questions(?:\\?|$)`), (route) =>
    route.fulfill({ status: 409, json: { error: "tier_required" } }),
  );
  await page.goto(`/?view=vendors&vendor=${mediumVendor.id}`);
  await page.getByRole("button", { name: "Review questionnaire", exact: true }).click();
  const conflictDrawer = page.getByRole("dialog", { name: "Review questionnaire", exact: true });
  await conflictDrawer.getByRole("button", { name: "Answer tier questions", exact: true }).click();
  await expect(page.getByRole("dialog", { name: "Answer tier questions", exact: true })).toBeVisible();

  await page.unrouteAll();
  await routeBase(page, operator, mediumVendor, () => makeDetail(operator, mediumVendor));
  await page.route(new RegExp(`/api/vendors/${mediumVendor.id}/review-questions(?:\\?|$)`), (route) =>
    route.fulfill({ status: 404, json: { error: "not_found" } }),
  );
  await page.goto(`/?view=vendors&vendor=${mediumVendor.id}`);
  await page.getByRole("button", { name: "Review questionnaire", exact: true }).click();
  const missingDrawer = page.getByRole("dialog", { name: "Review questionnaire", exact: true });
  await expect(missingDrawer.getByRole("heading", { level: 2, name: "Vendor not found" })).toBeVisible();
  await expect(missingDrawer.getByRole("button", { name: "Retry" })).toHaveCount(0);

  // 6. 403 refusal hands off to session refusal with no retry.
  await page.unrouteAll();
  await routeBase(page, operator, mediumVendor, () => makeDetail(operator, mediumVendor));
  await page.route(new RegExp(`/api/vendors/${mediumVendor.id}/review-questions(?:\\?|$)`), (route) =>
    route.fulfill({ status: 403, json: { error: "role_not_allowed" } }),
  );
  await page.goto(`/?view=vendors&vendor=${mediumVendor.id}`);
  await page.getByRole("button", { name: "Review questionnaire", exact: true }).click();
  await expect(page.getByRole("alert").filter({ has: page.getByRole("heading", { level: 2, name: "View unavailable" }) })).toBeVisible();
});
