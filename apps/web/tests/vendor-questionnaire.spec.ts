import { expect, test, type Locator, type Page } from "@playwright/test";
import { readFile } from "node:fs/promises";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { TEXT_MAX } from "../src/shared/limits";
import { buildQuestionnaireCsv, csvSafeCell } from "../src/vendors/questionnaireExport";
import { canReadReviewQuestions } from "../src/vendors/questionnaireRules";
import type {
  ExaminedDocument,
  QuestionnaireDraftAnswer,
  VendorQuestionnaireDraft,
  VendorQuestionnaireDraftResponse,
} from "../src/vendors/transport";
import { scanAccessibility } from "./support/accessibility";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";
import { notifications } from "./support/toast";

/** The record header's way into the questionnaire: "Start review" until a review exists, "Review questionnaire" after. */
const startReviewLink = (page: Page) => page.getByRole("link", { name: /^(Start review|Review questionnaire)$/ });
import { chooseExport, pickDocument } from "./support/documentSlot";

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
    findingTitle: "No named information security owner",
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
    findingTitle: "No active security certification or assurance report",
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
    findingTitle: "Security assurance report or certificate expired",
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
    findingTitle: "No approved information security policy",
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
    findingTitle: "Password-only customer authentication",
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
    findingTitle: "Recent security incident affecting customer data",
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
    findingTitle: "AI models process customer data",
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
    findingTitle: "No prohibition on training shared AI models",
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

function resolveExaminedDoc(ref: { documentId: string; version: number } | null | undefined): ExaminedDocument | null {
  if (!ref) return null;
  if (ref.documentId === questionnaireDocument.id) {
    const version = questionnaireVersions.find((item) => item.version === ref.version) ?? questionnaireDocument.currentVersion;
    return {
      documentId: questionnaireDocument.id,
      version: version.version,
      title: questionnaireDocument.title,
      fileName: version.fileName,
    };
  }
  return {
    documentId: ref.documentId,
    version: ref.version,
    title: `Document ${ref.documentId}`,
    fileName: `doc-${ref.documentId}.pdf`,
  };
}

async function routeDraft(
  page: Page,
  access: WorkspaceAccess,
  vendor: Vendor,
  initial: VendorQuestionnaireDraft | null = null,
  options?: {
    onGet?: () => Promise<void> | void;
    failGet?: () => boolean;
    onPut?: () => Promise<void> | void;
    failPut?: () => boolean;
    onDelete?: () => Promise<void> | void;
    failDelete?: () => boolean;
  },
) {
  let stored: VendorQuestionnaireDraft | null = initial;
  const reads: number[] = [];
  const saves: Array<Record<string, unknown>> = [];
  let deletes = 0;

  await page.route(new RegExp(`/api/vendors/${vendor.id}/review-questions/draft$`), async (route) => {
    const method = route.request().method();
    if (method === "GET") {
      reads.push(reads.length + 1);
      await options?.onGet?.();
      if (options?.failGet?.()) {
        return route.fulfill({ status: 500, json: { error: "vendor_review_questions_unavailable" } }).catch(() => undefined);
      }
      return route.fulfill({
        json: { access, vendorId: vendor.id, draft: stored } satisfies VendorQuestionnaireDraftResponse,
      }).catch(() => undefined);
    }
    if (method === "PUT") {
      const body = route.request().postDataJSON() as {
        answers?: Record<string, QuestionnaireDraftAnswer>;
        excludedRuleIds?: string[];
        questionnaire?: { documentId: string; version: number } | null;
      };
      saves.push(body);
      await options?.onPut?.();
      if (options?.failPut?.()) {
        return route.fulfill({ status: 500, json: { error: "vendor_review_questions_unavailable" } }).catch(() => undefined);
      }
      const answers = body.answers ?? {};
      const excludedRuleIds = body.excludedRuleIds ?? [];
      const questionnaire = resolveExaminedDoc(body.questionnaire);
      const hasContent = Object.keys(answers).length > 0 || excludedRuleIds.length > 0 || questionnaire !== null;
      stored = hasContent
        ? {
          answers,
          excludedRuleIds,
          questionnaire,
          updatedAt: "2026-12-10T10:00:00Z",
          updatedBy: priya,
        }
        : null;
      return route.fulfill({
        json: { access, vendorId: vendor.id, draft: stored } satisfies VendorQuestionnaireDraftResponse,
      }).catch(() => undefined);
    }
    if (method === "DELETE") {
      deletes += 1;
      await options?.onDelete?.();
      if (options?.failDelete?.()) {
        return route.fulfill({ status: 500, json: { error: "vendor_review_questions_unavailable" } }).catch(() => undefined);
      }
      stored = null;
      return route.fulfill({
        json: { access, vendorId: vendor.id, draft: null } satisfies VendorQuestionnaireDraftResponse,
      }).catch(() => undefined);
    }
    return route.fallback();
  });

  return {
    get stored() { return stored; },
    clear() { stored = null; },
    reads,
    saves,
    get deletes() { return deletes; },
  };
}

async function routeDocuments(page: Page, access: WorkspaceAccess) {
  const limits = { maxBytes: 8388608, contentTypes: ["application/pdf", "text/csv"] };
  await page.route(/\/api\/documents(?:\?|$)/, (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    return route.fulfill({
      json: { access, documents: [questionnaireDocument], total: 1, nextBefore: null, limits },
    });
  });
  await page.route(/\/api\/documents\/14(?:\?|$)/, (route) => route.fulfill({
    json: { access, document: questionnaireDocument, versions: questionnaireVersions, nextBefore: null, limits },
  }));
}

function questionnaireMain(page: Page) {
  return page.locator("#astryx-app-shell-main");
}

function questionTextById(questionId: string): string {
  const known = baseQuestions.find((question) => question.id === questionId);
  if (known) return known.text;
  if (questionId === "VRQ-PRI-01") {
    return "Does the vendor enforce regional data residency for personal data?";
  }
  throw new Error(`Unknown question ID in test fixture: ${questionId}`);
}

function findingTitleById(questionId: string): string {
  const known = baseQuestions.find((question) => question.id === questionId);
  if (known?.findingTitle) return known.findingTitle;
  if (questionId === "VRQ-PRI-01") {
    return "No regional data residency for personal data";
  }
  throw new Error(`Unknown finding title in test fixture: ${questionId}`);
}

function questionGroup(container: Locator, questionId: string) {
  return container.getByRole("radiogroup", { name: questionTextById(questionId), exact: true });
}

function ruleRow(rulesSection: Locator, questionId: string) {
  return rulesSection.getByRole("listitem").filter({ hasText: findingTitleById(questionId) });
}

async function selectDomain(page: Page, main: Locator, labelPattern: RegExp) {
  await main.getByRole("combobox", { name: "Domain", exact: true }).click();
  await page.getByRole("option", { name: labelPattern }).click();
}

async function selectAllDomains(page: Page, main: Locator) {
  await selectDomain(page, main, /^All domains/);
}

function errorAlert(container: Locator) {
  // DateField mounts an empty VisuallyHidden role="alert" for date-entry validation; filter to non-empty alert banners.
  return container.getByRole("alert").filter({ hasText: /\S/ });
}

function deferred<T = void>() {
  let resolve!: (value: T | PromiseLike<T>) => void;
  const promise = new Promise<T>((res) => {
    resolve = res;
  });
  return { promise, resolve };
}

test("opens the vendor review questionnaire page and re-evaluates conditional follow-ups via ?answers=", { tag: "@narrow" }, async ({ page }) => {
  const queries: Array<string | null> = [];
  await routeBase(page, operator, mediumVendor, () => makeDetail(operator, mediumVendor));
  await routeDraft(page, operator, mediumVendor);
  await page.route(new RegExp(`/api/vendors/${mediumVendor.id}/review-questions(?:\\?|$)`), (route) => {
    const answersQuery = new URL(route.request().url()).searchParams.get("answers");
    queries.push(answersQuery);
    return route.fulfill({ json: makeQuestionsResponse(operator, mediumVendor, answersQuery) });
  });

  await page.goto(`/?view=vendors&vendor=${mediumVendor.id}`);
  // A vendor with no review yet starts it here, at every width.
  const questionnaireLink = page.getByRole("link", { name: "Start review", exact: true });
  await expect(questionnaireLink).toHaveAttribute("href", /tab=questionnaire/);
  await questionnaireLink.click();
  await expect(page).toHaveURL(/tab=questionnaire/);

  const main = questionnaireMain(page);
  await expect(main.getByRole("heading", { level: 1, name: "Review questionnaire", exact: true })).toBeVisible();
  await expect(page.getByRole("dialog", { name: "Review questionnaire", exact: true })).toHaveCount(0);
  // Defaults to the first domain to keep initial scan calm, with Next domain stepping and Triggered findings count.
  await expect(questionGroup(main, "VRQ-GOV-05")).toBeVisible();
  await expect(questionGroup(main, "VRQ-AI-01")).toHaveCount(0);
  await expect(main.getByText("Domain 1 of 4", { exact: true })).toBeVisible();
  await expect(main.getByRole("button", { name: "Next domain", exact: true })).toBeVisible();
  await expect(main.getByRole("region", { name: "Questionnaire summary", exact: true })).toContainText("Triggered findings");
  await selectDomain(page, main, /^AI & Data Handling$/);
  await expect(main.getByRole("button", { name: "Previous domain", exact: true })).toBeVisible();
  await expect(questionGroup(main, "VRQ-AI-01")).toBeVisible();
  await expect(questionGroup(main, "VRQ-AI-02")).toBeVisible();
  await expect(main).not.toContainText(/VRQ-/);
  expect(queries).toEqual([null]);

  // No horizontal overflow at both desktop and narrow 360px viewports.
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  expect(await main.evaluate((el) => el.scrollWidth <= el.clientWidth)).toBe(true);

  // Unique disclosure names and collapsed "Applies when" condition metadata (not expanded helper prose).
  const ai01Disclosure = main.getByRole("button", { name: `Guidance for ${questionTextById("VRQ-AI-01")}`, exact: true });
  const ai02Disclosure = main.getByRole("button", { name: `Guidance for ${questionTextById("VRQ-AI-02")}`, exact: true });
  await expect(ai01Disclosure).toBeVisible();
  await expect(ai02Disclosure).toBeVisible();
  await expect(ai02Disclosure).toHaveAttribute("aria-expanded", "false");
  const ai02Note = baseQuestions.find((question) => question.id === "VRQ-AI-02")!.conditionalOn!.note;
  await expect(main.getByText(ai02Note, { exact: true })).toBeHidden();
  await ai02Disclosure.click();
  const ai02HideDisclosure = main.getByRole("button", { name: `Hide guidance for ${questionTextById("VRQ-AI-02")}`, exact: true });
  await expect(ai02HideDisclosure).toHaveAttribute("aria-expanded", "true");
  await expect(main.getByRole("term").filter({ hasText: "Applies when" })).toBeVisible();
  await expect(main.getByText(ai02Note, { exact: true })).toBeVisible();
  await ai02HideDisclosure.click();
  await expect(ai02Disclosure).toHaveAttribute("aria-expanded", "false");
  await expect(main.getByText(ai02Note, { exact: true })).toBeHidden();

  // Polite live status region starts silent on initial load.
  const liveStatus = main.getByRole("status", { name: "Questionnaire updates", exact: true });
  await expect(liveStatus).toHaveCount(1);
  await expect(liveStatus).toHaveAttribute("aria-live", "polite");
  await expect(liveStatus).toHaveText("");

  const a11y = await scanAccessibility(page, (axe) => axe.include("#astryx-app-shell-main").withTags(["wcag2a", "wcag2aa", "wcag22aa"]));
  expect(a11y.violations.map(({ id }) => id)).toEqual([]);

  // Answering No to VRQ-AI-01 sends ?answers=VRQ-AI-01:no, removes VRQ-AI-02, and updates the live status region.
  await questionGroup(main, "VRQ-AI-01").getByRole("radio", { name: "No", exact: true }).check();
  await expect(questionGroup(main, "VRQ-AI-02")).toHaveCount(0);
  expect(queries.at(-1)).toBe("VRQ-AI-01:no");
  await expect(liveStatus).toHaveText(/\S/);
  const hiddenAnnouncement = (await liveStatus.textContent())?.trim() ?? "";
  expect(hiddenAnnouncement.length).toBeGreaterThan(0);

  // Switching to Yes sends ?answers=VRQ-AI-01:yes, brings VRQ-AI-02 back, and updates the live status region.
  await questionGroup(main, "VRQ-AI-01").getByRole("radio", { name: "Yes", exact: true }).check();
  await expect(questionGroup(main, "VRQ-AI-02")).toBeVisible();
  expect(queries.at(-1)).toBe("VRQ-AI-01:yes");
  await expect(liveStatus).toHaveText(/\S/);
  await expect(liveStatus).not.toHaveText(hiddenAnnouncement);

  // Clearing the gate answer queries without ?answers= again.
  await main.getByRole("button", { name: `Clear answer for ${questionTextById("VRQ-AI-01")}`, exact: true }).click();
  await expect(questionGroup(main, "VRQ-AI-02")).toBeVisible();
  await expect.poll(() => queries.at(-1)).toBeNull();

  // Breadcrumb navigates back to the vendor record.
  await main.getByRole("navigation", { name: "Vendor navigation" }).getByRole("link", { name: mediumVendor.name, exact: true }).click();
  await expect(page.getByRole("heading", { level: 1, name: mediumVendor.name, exact: true })).toBeVisible();
});

test("persists questionnaire draft answers across review Cancel, leaving, browser Back, and reload, and clears on Clear draft", async ({ page }) => {
  await routeBase(page, operator, mediumVendor, () => makeDetail(operator, mediumVendor));
  await routeDocuments(page, operator);
  const draftStore = await routeDraft(page, operator, mediumVendor);
  await page.route(new RegExp(`/api/vendors/${mediumVendor.id}/review-questions(?:\\?|$)`), (route) => {
    const answersQuery = new URL(route.request().url()).searchParams.get("answers");
    return route.fulfill({ json: makeQuestionsResponse(operator, mediumVendor, answersQuery) });
  });
  await page.route("**/api/program/risks*", (route) => route.fulfill({
    json: { access: operator, items: [], nextBefore: null },
  }));

  await page.goto(`/?view=vendors&vendor=${mediumVendor.id}`);
  await startReviewLink(page).click();
  const main = questionnaireMain(page);
  await expect(main.getByRole("heading", { level: 1, name: "Review questionnaire", exact: true })).toBeVisible();
  // With no draft yet, the header has no menu: its one item, Clear draft, would have nothing to clear.
  const draftMenu = main.getByRole("button", { name: `More actions for ${mediumVendor.name} review questionnaire`, exact: true });
  await expect(draftMenu).toHaveCount(0);
  await selectAllDomains(page, main);

  const gov01Input = main.getByRole("textbox", { name: questionTextById("VRQ-GOV-01"), exact: true });
  const iam01Select = main.getByRole("combobox", { name: questionTextById("VRQ-IAM-01"), exact: true });
  const continueButton = main.getByRole("button", { name: "Continue to review", exact: true });

  // Over-length short_text answer surfaces an inline field error, disables Continue to review,
  // and does not send a doomed 400 draft save; trimming back clears it and saves cleanly.
  const savesBeforeOverLimit = draftStore.saves.length;
  await gov01Input.fill("x".repeat(TEXT_MAX + 1));
  await expect(gov01Input).toHaveAttribute("aria-invalid", "true");
  await expect(continueButton).toBeDisabled();
  expect(draftStore.saves.length).toBe(savesBeforeOverLimit);

  // Fill several answers, attach a completed questionnaire document, and opt out of one triggered rule.
  await gov01Input.fill("security@atlas.example");
  await expect(gov01Input).not.toHaveAttribute("aria-invalid", "true");
  await expect(continueButton).toBeEnabled();
  await questionGroup(main, "VRQ-GOV-05").getByRole("radio", { name: "No", exact: true }).check();
  await iam01Select.click();
  await page.getByRole("option", { name: "Password only", exact: true }).click();
  await questionGroup(main, "VRQ-AI-01").getByRole("radio", { name: "No", exact: true }).check();
  await expect(questionGroup(main, "VRQ-AI-02")).toHaveCount(0);

  await pickDocument(page, main, "completed questionnaire", "Choose document");
  const picker = page.getByRole("dialog", { name: "Choose questionnaire", exact: true });
  await picker.getByRole("combobox", { name: "Document" }).click();
  await page.getByRole("option", { name: questionnaireDocument.title }).click();
  await picker.getByRole("button", { name: "Use this version", exact: true }).click();
  await expect(main.getByText(`${questionnaireDocument.title}, version 2`)).toBeVisible();

  const rulesSection = main.getByRole("region", { name: "Triggered finding rules", exact: true });
  await ruleRow(rulesSection, "VRQ-IAM-01").getByRole("checkbox", { name: "Include as review finding", exact: true }).uncheck();

  const summary = main.getByRole("region", { name: "Questionnaire summary", exact: true });
  await expect(summary.getByText("Saved", { exact: true })).toBeVisible();
  expect(draftStore.saves.length).toBeGreaterThan(0);

  // Continue to review, then Cancel without editing: closes cleanly and preserves every draft entry.
  await continueButton.click();
  const reviewDrawer = page.getByRole("dialog", { name: "Record review", exact: true });
  await expect(reviewDrawer).toBeVisible();
  await reviewDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(reviewDrawer).toBeHidden();
  await expect(gov01Input).toHaveValue("security@atlas.example");
  await expect(questionGroup(main, "VRQ-GOV-05").getByRole("radio", { name: "No", exact: true })).toBeChecked();
  await expect(questionGroup(main, "VRQ-AI-02")).toHaveCount(0);
  await expect(ruleRow(rulesSection, "VRQ-IAM-01").getByRole("checkbox", { name: "Include as review finding", exact: true })).not.toBeChecked();
  await expect(main.getByText(`${questionnaireDocument.title}, version 2`)).toBeVisible();

  // Leave to the vendor record via browser Back, then return via Review questionnaire.
  await page.goBack();
  await expect(page.getByRole("heading", { level: 1, name: mediumVendor.name, exact: true })).toBeVisible();
  await startReviewLink(page).click();
  await selectAllDomains(page, main);
  await expect(gov01Input).toHaveValue("security@atlas.example");
  await expect(questionGroup(main, "VRQ-GOV-05").getByRole("radio", { name: "No", exact: true })).toBeChecked();
  await expect(questionGroup(main, "VRQ-AI-02")).toHaveCount(0);
  await expect(ruleRow(rulesSection, "VRQ-IAM-01").getByRole("checkbox", { name: "Include as review finding", exact: true })).not.toBeChecked();
  await expect(main.getByText(`${questionnaireDocument.title}, version 2`)).toBeVisible();

  // Reload the page completely: answers, conditional follow-up state, excluded rules, and document hydrate from server draft.
  await page.reload();
  await expect(main.getByRole("heading", { level: 1, name: "Review questionnaire", exact: true })).toBeVisible();
  await selectAllDomains(page, main);
  await expect(gov01Input).toHaveValue("security@atlas.example");
  await expect(questionGroup(main, "VRQ-GOV-05").getByRole("radio", { name: "No", exact: true })).toBeChecked();
  await expect(questionGroup(main, "VRQ-AI-01").getByRole("radio", { name: "No", exact: true })).toBeChecked();
  await expect(questionGroup(main, "VRQ-AI-02")).toHaveCount(0);
  await expect(ruleRow(rulesSection, "VRQ-IAM-01").getByRole("checkbox", { name: "Include as review finding", exact: true })).not.toBeChecked();
  await expect(main.getByText(`${questionnaireDocument.title}, version 2`)).toBeVisible();

  // Clear draft removes persisted server state and resets the page cleanly.
  await main.getByRole("button", { name: `More actions for ${mediumVendor.name} review questionnaire`, exact: true }).click();
  await page.getByRole("menuitem", { name: "Clear draft", exact: true }).click();
  const confirm = page.getByRole("alertdialog", { name: "Clear questionnaire draft?", exact: true });
  await expect(confirm).toBeVisible();
  await confirm.getByRole("button", { name: "Clear draft", exact: true }).click();
  await expect(confirm).toBeHidden();
  expect(draftStore.deletes).toBe(1);
  expect(draftStore.stored).toBeNull();
  await expect(gov01Input).toHaveValue("");
  await expect(questionGroup(main, "VRQ-GOV-05").getByRole("radio", { name: "No", exact: true })).not.toBeChecked();
  await expect(questionGroup(main, "VRQ-AI-02")).toBeVisible();
  await expect(main.getByText("No document chosen", { exact: true })).toBeVisible();
  // With the draft gone, so is the menu, and focus waits on the page heading.
  await expect(draftMenu).toHaveCount(0);
  await expect(main.getByRole("heading", { level: 1, name: "Review questionnaire", exact: true })).toBeFocused();
});

test("exports the questionnaire as CSV (formula-safe), JSON (no scores/weights), and printable HTML", { tag: "@webkit" }, async ({ page }) => {
  const exportVendor: Vendor = { ...mediumVendor, name: 'Atlas & <"Support"> Desk' };
  const expectedActiveIds = [
    "VRQ-GOV-01",
    "VRQ-GOV-02",
    "VRQ-GOV-04",
    "VRQ-GOV-05",
    "VRQ-IAM-01",
    "VRQ-LOG-07",
    "VRQ-AI-01",
  ];
  await routeBase(page, operator, exportVendor, () => makeDetail(operator, exportVendor));
  await routeDraft(page, operator, exportVendor);
  await page.route(new RegExp(`/api/vendors/${exportVendor.id}/review-questions(?:\\?|$)`), (route) => {
    const answersQuery = new URL(route.request().url()).searchParams.get("answers");
    return route.fulfill({ json: makeQuestionsResponse(operator, exportVendor, answersQuery) });
  });

  await page.goto(`/?view=vendors&vendor=${exportVendor.id}`);
  await startReviewLink(page).click();
  const main = questionnaireMain(page);
  await selectAllDomains(page, main);
  const gov01Input = main.getByRole("textbox", { name: questionTextById("VRQ-GOV-01"), exact: true });
  await expect(gov01Input).toBeVisible();
  await expect(questionGroup(main, "VRQ-AI-02")).toBeVisible();

  // Exclude conditional follow-up VRQ-AI-02 before exporting so all 3 formats prove conditional-filter parity.
  await questionGroup(main, "VRQ-AI-01").getByRole("radio", { name: "No", exact: true }).check();
  await expect(questionGroup(main, "VRQ-AI-02")).toHaveCount(0);
  await expect(main.getByRole("button", { name: "Export", exact: true })).toBeEnabled();

  // Fill a formula-prefixed answer containing quotes, commas, and HTML tags to verify safe escaping across all 3 formats.
  const trickyAnswer = "=SUM(A1:A2), \"<script>alert(1)</script>\"";
  await gov01Input.fill(trickyAnswer);

  // CSV export
  const [csvDownload] = await Promise.all([
    page.waitForEvent("download"),
    chooseExport(page, main, "Export CSV"),
  ]);
  expect(csvDownload.suggestedFilename()).toMatch(/atlas-support-desk-medium-review-questionnaire\.csv$/);
  const csvPath = await csvDownload.path();
  expect(csvPath).toBeTruthy();
  const csvText = await readFile(csvPath!, "utf8");
  expect(csvText).toContain("question_id,domain,question,answer_type,options,condition,evidence_expected,answer");
  for (const id of expectedActiveIds) {
    expect(csvText).toContain(id);
  }
  expect(csvText).not.toContain("VRQ-AI-02");
  expect(csvText).toContain("\"'=SUM(A1:A2), \"\"<script>alert(1)</script>\"\"\"");

  // Direct formula-injection neutralization checks across all dangerous prefixes and benign values.
  for (const dangerous of [
    "=1+1",
    "+cmd|'/C calc'!A0",
    "-2+3",
    "@SUM(1,2)",
    "\tfoo",
    "\rfoo",
    "\nfoo",
    "\t=1+1",
    "\r=1+1",
    "\n=1+1",
    "  =1+1",
    " +cmd",
    " -2",
    " @SUM(1)",
  ]) {
    expect(csvSafeCell(dangerous), dangerous).toBe(`'${dangerous}`);
  }
  for (const benign of ["Alice", "2026-12-10", ""]) {
    expect(csvSafeCell(benign), benign).toBe(benign);
  }
  const filteredQuestionSet = makeQuestionsResponse(operator, exportVendor, "VRQ-AI-01:no");
  for (const answer of ["=1+1", "+cmd", "-2+3", "@SUM(1)"]) {
    const builtCsv = buildQuestionnaireCsv(filteredQuestionSet, { "VRQ-GOV-01": answer });
    expect(builtCsv).toContain(`,'${answer}\r\n`);
  }
  for (const rawCell of ["\tfoo", "\rfoo", "\nfoo", "\t=1+1", "\r=1+1", "\n=1+1", "  =1+1", " +cmd", " -2", " @SUM(1)"]) {
    const withRawCell: VendorReviewQuestionsResponse = {
      ...filteredQuestionSet,
      questions: filteredQuestionSet.questions.map((question, index) => (
        index === 0 ? { ...question, evidenceExpected: rawCell } : question
      )),
    };
    const builtCsv = buildQuestionnaireCsv(withRawCell, {});
    expect(builtCsv).toContain(`'${rawCell}`);
  }

  // JSON export
  const [jsonDownload] = await Promise.all([
    page.waitForEvent("download"),
    chooseExport(page, main, "Export JSON"),
  ]);
  expect(jsonDownload.suggestedFilename()).toMatch(/atlas-support-desk-medium-review-questionnaire\.json$/);
  const jsonPath = await jsonDownload.path();
  expect(jsonPath).toBeTruthy();
  const parsed = JSON.parse(await readFile(jsonPath!, "utf8")) as Record<string, unknown>;
  expect(parsed).toMatchObject({
    vendorId: exportVendor.id,
    vendorName: exportVendor.name,
    tier: "medium",
    dataShared: "internal",
  });
  expect(parsed).not.toHaveProperty("score");
  expect(parsed).not.toHaveProperty("weight");
  expect(parsed).not.toHaveProperty("passMark");
  const exportedQuestions = parsed.questions as Array<{ id: string; answer: string | null }>;
  expect(exportedQuestions.map((item) => item.id)).toEqual(expectedActiveIds);
  expect(exportedQuestions.find((item) => item.id === "VRQ-GOV-01")?.answer).toBe(trickyAnswer);

  // Printable export via popup renders escaped HTML with vendor name, domain headings, and entered answers.
  const [popup] = await Promise.all([
    page.waitForEvent("popup"),
    chooseExport(page, main, "Print"),
  ]);
  await popup.waitForLoadState("domcontentloaded");
  await expect(popup.getByRole("heading", { level: 1 })).toContainText(exportVendor.name);
  await expect(popup.getByRole("heading", { level: 2, name: "Governance & Assurance" })).toBeVisible();
  await expect(popup.locator("script")).toHaveCount(0);
  await expect(popup.locator("body")).toContainText(trickyAnswer);
  await expect(popup.locator("body")).not.toContainText(questionTextById("VRQ-AI-02"));
  await expect(popup.locator("body")).not.toContainText(/VRQ-/);
  await popup.close();

  // Blocked popup falls back cleanly to downloading a standalone printable HTML file.
  await page.evaluate(() => {
    window.open = () => null;
  });
  const [htmlDownload] = await Promise.all([
    page.waitForEvent("download"),
    chooseExport(page, main, "Print"),
  ]);
  expect(htmlDownload.suggestedFilename()).toMatch(/atlas-support-desk-medium-review-questionnaire\.html$/);
  const htmlPath = await htmlDownload.path();
  expect(htmlPath).toBeTruthy();
  const htmlText = await readFile(htmlPath!, "utf8");
  const escapedVendorName = 'Atlas &amp; &lt;"Support"&gt; Desk';
  expect(htmlText).toContain(`<title>${escapedVendorName}`);
  expect(htmlText).toContain(`<h1>${escapedVendorName}`);
  expect(htmlText).not.toContain('<"Support">');
  expect(htmlText).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
  expect(htmlText).not.toContain("<script>alert(1)</script>");
  for (const id of expectedActiveIds) {
    expect(htmlText).toContain(questionTextById(id));
  }
  expect(htmlText).not.toContain(questionTextById("VRQ-AI-02"));
  expect(htmlText).not.toMatch(/VRQ-/);
});

test("attaches completed questionnaire, surfaces triggered finding rules, records review, clears draft, and lets reviewer open a remediation task", async ({ page }) => {
  let currentVendor: Vendor = { ...mediumVendor };
  let reviews: VendorReview[] = [];
  const recordedReviews: Array<Record<string, unknown>> = [];
  const remediationWrites: Array<Record<string, unknown>> = [];
  let holdReopenDraft = false;
  const reopenDraftStarted = deferred();
  const releaseReopenDraft = deferred();

  await routeBase(page, operator, mediumVendor, () => makeDetail(operator, currentVendor, reviews));
  await routeDocuments(page, operator);
  const draftStore = await routeDraft(page, operator, mediumVendor, null, {
    onGet: async () => {
      if (!holdReopenDraft) return;
      holdReopenDraft = false;
      reopenDraftStarted.resolve();
      await releaseReopenDraft.promise;
    },
  });
  await page.route(new RegExp(`/api/vendors/${mediumVendor.id}/review-questions(?:\\?|$)`), (route) => {
    const answersQuery = new URL(route.request().url()).searchParams.get("answers");
    return route.fulfill({ json: makeQuestionsResponse(operator, currentVendor, answersQuery) });
  });
  await page.route("**/api/program/risks*", (route) => route.fulfill({
    json: { access: operator, items: [], nextBefore: null },
  }));
  await page.route(`**/api/vendors/${mediumVendor.id}/reviews`, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    recordedReviews.push(body);
    const answerCount = Object.keys(draftStore.stored?.answers ?? {}).length;
    draftStore.clear();
    const nextRevision = currentVendor.revision + 1;
    currentVendor = { ...currentVendor, revision: nextRevision, change: "reviewed", lastReviewedOn: String(body.reviewedOn) };
    const bodyFindings = (body.findings as Array<{ title: string; description?: string | null; riskId?: string | null }>) ?? [];
    const createdReview: VendorReview = {
      id: String(87 + recordedReviews.length),
      vendorId: mediumVendor.id,
      vendorRevision: nextRevision,
      reviewedOn: String(body.reviewedOn),
      reviewerMemberId: operator.memberId,
      reviewer: priya,
      report: null,
      questionnaire: body.questionnaire
        ? {
          documentId: questionnaireDocument.id,
          version: Number((body.questionnaire as { version: number }).version),
          title: questionnaireDocument.title,
          fileName: "atlas-questionnaire-v1.csv",
        }
        : null,
      questionnaireAnswerCount: body.useQuestionnaireDraft ? answerCount : 0,
      certificate: null,
      documentsNotShared: 0,
      decision: body.decision as VendorReview["decision"],
      decisionNotes: (body.notes as string | null) ?? null,
      publicSignals: null,
      findings: bodyFindings.map((item, idx) => ({
        id: String(700 + idx),
        title: item.title,
        description: item.description ?? null,
        riskId: item.riskId ?? null,
        riskTitle: null,
        remediation: null,
      })),
      recordedAt: "2026-12-10T10:00:00Z",
    };
    reviews = [createdReview, ...reviews];
    return route.fulfill({
      status: 201,
      json: { access: operator, vendor: currentVendor, review: createdReview },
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
        title: findingTitleById("VRQ-GOV-05"),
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
          findingTitle: findingTitleById("VRQ-GOV-05"),
        },
        verifiedAt: null,
        verifiedBy: null,
        history: [],
      },
    });
  });

  try {
    await page.goto(`/?view=vendors&vendor=${mediumVendor.id}`);
    await startReviewLink(page).click();
    const main = questionnaireMain(page);
    await expect(questionGroup(main, "VRQ-GOV-05")).toBeVisible();
    await selectAllDomains(page, main);

    // Document picker cancel-close restores focus to the document trigger button.
    await pickDocument(page, main, "completed questionnaire", "Choose document");
    const picker = page.getByRole("dialog", { name: "Choose questionnaire", exact: true });
    await expect(picker).toBeVisible();
    await picker.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(main.locator("#vendor-questionnaire-document")).toBeFocused();

    // Attach completed questionnaire version via the reused document version picker and verify confirm-close focus restore.
    await pickDocument(page, main, "completed questionnaire", "Choose document");
    await picker.getByRole("combobox", { name: "Document" }).click();
    await page.getByRole("option", { name: questionnaireDocument.title }).click();
    await picker.getByRole("combobox", { name: "Version" }).click();
    await page.getByRole("option", { name: /^Version 1/ }).click();
    await picker.getByRole("button", { name: "Use this version", exact: true }).click();
    await expect(main.getByText(`${questionnaireDocument.title}, version 1`)).toBeVisible();
    await expect(main.locator("#vendor-questionnaire-document")).toBeFocused();

    // Trigger 4 finding rules: VRQ-GOV-05 = No, VRQ-IAM-01 = Password only, VRQ-LOG-07 = Yes, VRQ-AI-02 = No.
    const gov05 = baseQuestions.find((question) => question.id === "VRQ-GOV-05")!;
    const iam01 = baseQuestions.find((question) => question.id === "VRQ-IAM-01")!;
    const gov05Title = findingTitleById("VRQ-GOV-05");
    const iam01Title = findingTitleById("VRQ-IAM-01");
    const ai02Title = findingTitleById("VRQ-AI-02");
    const liveStatus = main.getByRole("status", { name: "Questionnaire updates", exact: true });
    await expect(liveStatus).toHaveText("");
    await questionGroup(main, "VRQ-GOV-05").getByRole("radio", { name: "No", exact: true }).check();
    await expect(liveStatus).toContainText(gov05Title);
    await expect(liveStatus).not.toContainText(/VRQ-/);
    await main.getByRole("combobox", { name: iam01.text, exact: true }).click();
    await page.getByRole("option", { name: "Password only", exact: true }).click();
    await questionGroup(main, "VRQ-LOG-07").getByRole("radio", { name: "Yes", exact: true }).check();
    await questionGroup(main, "VRQ-AI-02").getByRole("radio", { name: "No", exact: true }).check();
    await expect(liveStatus).toContainText(ai02Title);
    await expect(liveStatus).not.toContainText(/VRQ-/);

    const rulesSection = main.getByRole("region", { name: "Triggered finding rules", exact: true });
    await expect(rulesSection).toBeVisible();
    await expect(rulesSection.getByRole("listitem")).toHaveCount(4);
    await expect(rulesSection).toContainText(gov05Title);
    await expect(rulesSection).not.toContainText(/VRQ-/);

    // Reviewer unchecks VRQ-LOG-07 so 3 triggered rules (VRQ-GOV-05, VRQ-IAM-01, VRQ-AI-02) carry into ReviewDrawer.
    await ruleRow(rulesSection, "VRQ-LOG-07").getByRole("checkbox", { name: "Include as review finding", exact: true }).uncheck();

    // Handoff to Record review drawer carries attached questionnaire + 3 concise finding titles (plain text, no VRQ- codes).
    await main.getByRole("button", { name: "Continue to review", exact: true }).click();
    const reviewDrawer = page.getByRole("dialog", { name: "Record review", exact: true });
    await expect(reviewDrawer).toBeVisible();
    await expect(reviewDrawer.getByText(`${questionnaireDocument.title}, version 1`)).toBeVisible();
    await expect(reviewDrawer.getByRole("checkbox", { name: "Include in-app questionnaire answers (4 answers)", exact: true })).toBeChecked();
    const findingSection = reviewDrawer.getByRole("region", { name: "Questionnaire findings", exact: true });
    const finding1 = findingSection.getByRole("textbox", { name: "Finding 1", exact: true });
    await expect(finding1).toHaveValue(gov05Title);
    expect(await finding1.evaluate((el) => el.tagName)).toBe("TEXTAREA");
    await expect(findingSection.getByRole("textbox", { name: "Finding 2", exact: true })).toHaveValue(iam01Title);
    await expect(findingSection.getByRole("textbox", { name: "Finding 3", exact: true })).toHaveValue(ai02Title);
    await expect(findingSection).not.toContainText(/VRQ-/);

    // Removing Finding 3 drops VRQ-AI-02 before recording the review.
    await findingSection.getByRole("button", { name: "Remove finding 3", exact: true }).click();
    await expect(findingSection.getByRole("textbox", { name: "Finding 3", exact: true })).toHaveCount(0);

    // Medium-tier review saves with the attached questionnaire and returns to the vendor record's Reviews tab.
    const submitReview = reviewDrawer.getByRole("button", { name: "Record review", exact: true });
    await reviewDrawer.getByRole("radio", { name: "Continue", exact: true }).check();
    await expect(submitReview).toBeEnabled();
    await submitReview.click();
    await expect(reviewDrawer).toBeHidden();
    await expect(page.getByRole("heading", { level: 1, name: mediumVendor.name, exact: true })).toBeVisible();
    await expect(notifications(page)).toContainText(mediumVendor.name);
    expect(draftStore.stored).toBeNull();

    expect(recordedReviews).toHaveLength(1);
    expect(recordedReviews[0]).toMatchObject({
      expectedRevision: 3,
      decision: "continue",
      questionnaire: { documentId: questionnaireDocument.id, version: 1 },
      useQuestionnaireDraft: true,
      report: null,
      certificate: null,
    });
    const sentFindings = recordedReviews[0]!.findings as Array<{ title: string; description?: string | null }>;
    expect(sentFindings).toHaveLength(2);
    expect(sentFindings.map((item) => item.title)).toEqual([gov05Title, iam01Title]);
    expect(sentFindings[0]!.description).toContain("No");
    expect(sentFindings[0]!.description).toContain(gov05.findingTrigger);
    expect(sentFindings[1]!.description).toContain("Password only");
    expect(sentFindings[1]!.description).toContain(iam01.findingTrigger);

    // Recorded review shows the attached questionnaire and both findings; reviewer chooses to open remediation for finding 1 only.
    const reviewsList = page.getByRole("list", { name: "Reviews" });
    await expect(reviewsList.getByText(`${questionnaireDocument.title}, version 1`)).toBeVisible();
    const firstFindingGroup = reviewsList.getByRole("group", { name: gov05Title });
    const secondFindingGroup = reviewsList.getByRole("group", { name: iam01Title });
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

    // Reopening Review questionnaire without a page reload waits for a fresh draft read and never resurrects submitted answers.
    holdReopenDraft = true;
    await startReviewLink(page).click();
    await reopenDraftStarted.promise;
    await expect(questionGroup(main, "VRQ-GOV-05")).toHaveCount(0);
    releaseReopenDraft.resolve();
    await expect(questionGroup(main, "VRQ-GOV-05")).toBeVisible();
    await expect(questionGroup(main, "VRQ-GOV-05").getByRole("radio", { name: "No", exact: true })).not.toBeChecked();
    await expect(main.getByText("No document chosen", { exact: true })).toBeVisible();
    await expect(main.getByRole("region", { name: "Triggered finding rules", exact: true })).toHaveCount(0);
    await expect(main.getByRole("region", { name: "Questionnaire summary", exact: true }).getByText("Not started", { exact: true })).toBeVisible();

    // Saving a new draft, returning to VendorRecord, and recording a review directly from VendorRecord also clears the draft cache.
    await questionGroup(main, "VRQ-GOV-05").getByRole("radio", { name: "No", exact: true }).check();
    await expect(main.getByRole("region", { name: "Questionnaire summary", exact: true }).getByText("Saved", { exact: true })).toBeVisible();
    await main.getByRole("navigation", { name: "Vendor navigation" }).getByRole("link", { name: mediumVendor.name, exact: true }).click();
    await expect(page.getByRole("heading", { level: 1, name: mediumVendor.name, exact: true })).toBeVisible();

    await page.getByRole("button", { name: "Record review", exact: true }).first().click();
    await expect(reviewDrawer).toBeVisible();
    await pickDocument(page, reviewDrawer, "questionnaire", "Choose document");
    const recordPicker = page.getByRole("dialog", { name: "Choose questionnaire", exact: true });
    await recordPicker.getByRole("combobox", { name: "Document" }).click();
    await page.getByRole("option", { name: questionnaireDocument.title }).click();
    await recordPicker.getByRole("button", { name: "Use this version", exact: true }).click();
    await reviewDrawer.getByRole("radio", { name: "Continue", exact: true }).check();
    await reviewDrawer.getByRole("button", { name: "Record review", exact: true }).click();
    await expect(reviewDrawer).toBeHidden();

    await startReviewLink(page).click();
    await expect(questionGroup(main, "VRQ-GOV-05")).toBeVisible();
    await expect(questionGroup(main, "VRQ-GOV-05").getByRole("radio", { name: "No", exact: true })).not.toBeChecked();
    await expect(main.getByRole("region", { name: "Questionnaire summary", exact: true }).getByText("Not started", { exact: true })).toBeVisible();
  } finally {
    releaseReopenDraft.resolve();
  }
});

test("High-tier review requires a report or certificate, supports inline file upload without leaving the drawer, and flags expired dates", async ({ page }) => {
  const uploadedQueries: Array<Record<string, string>> = [];
  const recordedReviews: Array<Record<string, unknown>> = [];
  const uploadedReport: components["schemas"]["Document"] = {
    ...questionnaireDocument,
    id: "99",
    title: "Ledger SOC 2 Type II 2026",
    versionCount: 1,
    currentVersion: {
      ...questionnaireDocument.currentVersion,
      version: 1,
      contentType: "application/pdf",
      fileName: "ledger-soc2-2026.pdf",
    },
  };

  await routeBase(page, operator, highVendor, () => makeDetail(operator, highVendor));
  await routeDocuments(page, operator);
  await routeDraft(page, operator, highVendor);
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: memberPage(operator, [[operator.memberId, "Priya Shah"]]) }));
  await page.route(/\/api\/documents\?/, (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    const params = Object.fromEntries(new URL(route.request().url()).searchParams.entries());
    uploadedQueries.push(params);
    return route.fulfill({
      status: 201,
      json: { access: operator, document: uploadedReport, version: uploadedReport.currentVersion },
    });
  });
  await page.route(new RegExp(`/api/vendors/${highVendor.id}/review-questions(?:\\?|$)`), (route) => {
    const answersQuery = new URL(route.request().url()).searchParams.get("answers");
    return route.fulfill({ json: makeQuestionsResponse(operator, highVendor, answersQuery) });
  });
  await page.route("**/api/program/risks*", (route) => route.fulfill({
    json: { access: operator, items: [], nextBefore: null },
  }));
  await page.route(`**/api/vendors/${highVendor.id}/reviews`, (route) => {
    recordedReviews.push(route.request().postDataJSON() as Record<string, unknown>);
    return route.fulfill({
      status: 201,
      json: { access: operator, vendor: { ...highVendor, revision: 6, change: "reviewed" } },
    });
  });

  await page.goto(`/?view=vendors&vendor=${highVendor.id}`);
  await startReviewLink(page).click();
  const main = questionnaireMain(page);
  await expect(main.getByRole("heading", { level: 1, name: "Review questionnaire", exact: true })).toBeVisible();

  // Attach completed questionnaire.
  await pickDocument(page, main, "completed questionnaire", "Choose document");
  const picker = page.getByRole("dialog", { name: "Choose questionnaire", exact: true });
  await picker.getByRole("combobox", { name: "Document" }).click();
  await page.getByRole("option", { name: questionnaireDocument.title }).click();
  await picker.getByRole("button", { name: "Use this version", exact: true }).click();

  // Trigger High-tier multi_choice ("none") and expired date rules.
  await main.getByRole("checkbox", { name: "None currently held", exact: true }).check();
  await main.getByLabel(questionTextById("VRQ-GOV-04"), { exact: true }).fill("2020-01-15");

  const rulesSection = main.getByRole("region", { name: "Triggered finding rules", exact: true });
  await expect(rulesSection.getByRole("listitem")).toHaveCount(2);
  await expect(rulesSection.locator('[data-status-tone="warning"] .oc-status-badge')).toHaveCount(2);
  await expect(rulesSection).toContainText(findingTitleById("VRQ-GOV-02"));
  await expect(rulesSection).toContainText(findingTitleById("VRQ-GOV-04"));
  await expect(rulesSection).not.toContainText(/VRQ-/);

  // Continuing to ReviewDrawer keeps submit disabled for High tier without a report or certificate,
  // even when both in-app answers and a completed questionnaire document are present.
  await main.getByRole("button", { name: "Continue to review", exact: true }).click();
  const reviewDrawer = page.getByRole("dialog", { name: "Record review", exact: true });
  await expect(reviewDrawer.getByText(`${questionnaireDocument.title}, version 2`)).toBeVisible();
  await expect(reviewDrawer.getByRole("checkbox", { name: "Include in-app questionnaire answers (2 answers)", exact: true })).toBeChecked();
  await expect(reviewDrawer.getByRole("button", { name: "Record review", exact: true })).toBeDisabled();

  // Inline file upload inside Record review uploads a PDF report without navigating away from /vendors.
  await pickDocument(page, reviewDrawer, "report received", "Upload file");
  const uploadDrawer = page.getByRole("dialog", { name: "Upload report", exact: true });
  await expect(uploadDrawer).toBeVisible();
  await expect(page.getByRole("dialog")).toHaveCount(1);
  await uploadDrawer.locator('input[type="file"]').setInputFiles({
    name: "ledger-soc2-2026.pdf",
    mimeType: "application/pdf",
    buffer: Buffer.from("%PDF-1.4\n%test\n"),
  });
  await expect(uploadDrawer.getByRole("textbox", { name: /^Title/ })).toHaveValue("ledger-soc2-2026");
  await uploadDrawer.getByRole("textbox", { name: /^Title/ }).fill("Ledger SOC 2 Type II 2026");
  await uploadDrawer.getByRole("button", { name: "Upload and use", exact: true }).click();

  await expect(uploadDrawer).toHaveCount(0);
  await expect(reviewDrawer).toBeVisible();
  await expect(reviewDrawer.getByRole("group", { name: "Report received" })).toContainText("Ledger SOC 2 Type II 2026, version 1");
  expect(uploadedQueries).toHaveLength(1);
  expect(uploadedQueries[0]).toMatchObject({
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    fileName: "ledger-soc2-2026.pdf",
    title: "Ledger SOC 2 Type II 2026",
    classification: "internal",
    ownerMemberId: operator.memberId,
  });

  // High-tier review can now be recorded directly with both the uploaded report and attached questionnaire.
  const submitReview = reviewDrawer.getByRole("button", { name: "Record review", exact: true });
  await reviewDrawer.getByRole("radio", { name: "Continue", exact: true }).check();
  await expect(submitReview).toBeEnabled();
  await submitReview.click();
  await expect(reviewDrawer).toHaveCount(0);
  expect(recordedReviews).toHaveLength(1);
  expect(recordedReviews[0]).toMatchObject({
    decision: "continue",
    report: { documentId: "99", version: 1 },
    questionnaire: { documentId: questionnaireDocument.id, version: 2 },
  });

  // When private document storage is not set up (limits: null), inline upload shows NotSetUp with no upload form or submit button.
  await page.unroute(/\/api\/documents(?:\?|$)/);
  await page.route(/\/api\/documents(?:\?|$)/, (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    return route.fulfill({
      json: { access: operator, documents: [], total: 0, nextBefore: null, limits: null },
    });
  });
  await page.getByRole("button", { name: "Record review", exact: true }).first().click();
  await expect(reviewDrawer).toBeVisible();
  await pickDocument(page, reviewDrawer, "report received", "Upload file");
  await expect(uploadDrawer).toBeVisible();
  await expect(uploadDrawer.getByRole("group", { name: "Document storage" })).toBeVisible();
  await expect(uploadDrawer.locator('input[type="file"]')).toHaveCount(0);
  await expect(uploadDrawer.getByRole("button", { name: "Upload and use", exact: true })).toHaveCount(0);
  await uploadDrawer.getByRole("button", { name: "Close", exact: true }).last().click();
  await expect(reviewDrawer).toBeVisible();
});

test("Medium-tier review accepts in-app questionnaire draft answers without uploading a separate document", async ({ page }) => {
  let currentVendor: Vendor = { ...mediumVendor };
  let reviews: VendorReview[] = [];
  const recordedReviews: Array<Record<string, unknown>> = [];

  await routeBase(page, operator, mediumVendor, () => makeDetail(operator, currentVendor, reviews));
  await routeDocuments(page, operator);
  const draftStore = await routeDraft(page, operator, mediumVendor);
  await page.route(new RegExp(`/api/vendors/${mediumVendor.id}/review-questions(?:\\?|$)`), (route) => {
    const answersQuery = new URL(route.request().url()).searchParams.get("answers");
    return route.fulfill({ json: makeQuestionsResponse(operator, currentVendor, answersQuery) });
  });
  await page.route("**/api/program/risks*", (route) => route.fulfill({
    json: { access: operator, risks: [], nextBefore: null },
  }));
  await page.route(`**/api/vendors/${mediumVendor.id}/reviews`, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    recordedReviews.push(body);
    const answerCount = Object.keys(draftStore.stored?.answers ?? {}).length;
    draftStore.clear();
    const nextRevision = currentVendor.revision + 1;
    currentVendor = { ...currentVendor, revision: nextRevision, change: "reviewed" };
    const createdReview: VendorReview = {
      id: "92",
      vendorId: mediumVendor.id,
      vendorRevision: nextRevision,
      reviewedOn: String(body.reviewedOn),
      reviewerMemberId: operator.memberId,
      reviewer: priya,
      report: null,
      questionnaire: null,
      questionnaireAnswerCount: body.useQuestionnaireDraft ? answerCount : 0,
      certificate: null,
      documentsNotShared: 0,
      decision: body.decision as VendorReview["decision"],
      decisionNotes: (body.notes as string | null) ?? null,
      publicSignals: null,
      findings: [],
      recordedAt: "2026-12-10T10:00:00Z",
    };
    reviews = [createdReview];
    return route.fulfill({
      status: 201,
      json: { access: operator, vendor: currentVendor, review: createdReview },
    });
  });

  await page.goto(`/?view=vendors&vendor=${mediumVendor.id}&tab=questionnaire`);
  const main = questionnaireMain(page);
  await questionGroup(main, "VRQ-GOV-05").getByRole("radio", { name: "Yes", exact: true }).check();

  await main.getByRole("button", { name: "Continue to review", exact: true }).click();
  const reviewDrawer = page.getByRole("dialog", { name: "Record review", exact: true });
  const includeAnswers = reviewDrawer.getByRole("checkbox", { name: "Include in-app questionnaire answers (1 answer)", exact: true });
  await expect(includeAnswers).toBeChecked();
  const submitReview = reviewDrawer.getByRole("button", { name: "Record review", exact: true });
  await reviewDrawer.getByRole("radio", { name: "Continue", exact: true }).check();
  await expect(submitReview).toBeEnabled();

  // Unchecking the in-app answers checkbox re-disables submit because no other Medium-tier evidence is attached.
  await includeAnswers.uncheck();
  await expect(submitReview).toBeDisabled();
  await includeAnswers.check();
  await expect(submitReview).toBeEnabled();

  await submitReview.click();
  await expect(reviewDrawer).toHaveCount(0);
  expect(recordedReviews).toHaveLength(1);
  expect(recordedReviews[0]).toMatchObject({
    decision: "continue",
    report: null,
    questionnaire: null,
    certificate: null,
    useQuestionnaireDraft: true,
  });
  await expect(page.getByRole("list", { name: "Reviews" }).getByRole("term").filter({ hasText: "Questionnaire" }).locator("+ dd"))
    .toContainText("1 answer recorded in app");
});

test("enforces role permissions, hides entry for untiered vendors, and handles errors and retries", async ({ page }) => {
  // 1. Reviewer role cannot open /review-questions (even via direct URL) and never requests it, while seeing recorded docs.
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
    publicSignals: null,
    findings: [],
    recordedAt: "2026-11-20T10:00:00Z",
  };
  await routeBase(page, reviewer, mediumVendor, () => makeDetail(reviewer, mediumVendor, [reviewWithQuestionnaire]));
  await page.route(/\/review-questions/, (route) => {
    questionRequests += 1;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });
  await page.goto(`/?view=vendors&vendor=${mediumVendor.id}&tab=questionnaire`);
  await expect(page.getByRole("heading", { level: 1, name: mediumVendor.name })).toBeVisible();
  await expect(startReviewLink(page)).toHaveCount(0);
  await expect(page.getByText(`${questionnaireDocument.title}, version 2`)).toBeVisible();
  expect(questionRequests).toBe(0);

  // 2. Capability gate admits only program_management:workspace; operators without it never see or call /review-questions.
  const controlOwnerOnly: WorkspaceAccess = {
    workspaceId: "northwind",
    memberId: "omar",
    role: "operator",
    capabilities: [{ capability: "contribution", reach: "own_controls" }],
  };
  const adminOnly: WorkspaceAccess = {
    workspaceId: "northwind",
    memberId: "ada",
    role: "operator",
    capabilities: [{ capability: "workspace_administration", reach: "workspace" }],
  };
  const approvalOnly: WorkspaceAccess = {
    workspaceId: "northwind",
    memberId: "eli",
    role: "operator",
    capabilities: [{ capability: "approval", reach: "workspace" }],
  };
  const programManager: WorkspaceAccess = {
    workspaceId: "northwind",
    memberId: "mia",
    role: "operator",
    capabilities: [{ capability: "program_management", reach: "workspace" }],
  };
  expect(canReadReviewQuestions(reviewer)).toBe(false);
  expect(canReadReviewQuestions(contributorOnly)).toBe(false);
  expect(canReadReviewQuestions(controlOwnerOnly)).toBe(false);
  expect(canReadReviewQuestions(adminOnly)).toBe(false);
  expect(canReadReviewQuestions(approvalOnly)).toBe(false);
  expect(canReadReviewQuestions(operator)).toBe(true);
  expect(canReadReviewQuestions(programManager)).toBe(true);

  await page.unrouteAll();
  let contributorQuestionRequests = 0;
  await routeBase(page, contributorOnly, mediumVendor, () => makeDetail(contributorOnly, mediumVendor));
  await page.route(/\/review-questions/, (route) => {
    contributorQuestionRequests += 1;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });
  await page.goto(`/?view=vendors&vendor=${mediumVendor.id}&tab=questionnaire`);
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  await expect(startReviewLink(page)).toHaveCount(0);
  expect(contributorQuestionRequests).toBe(0);

  // 3. Untiered vendors (proposed or ended) do not offer Review questionnaire.
  const untiered: Vendor = { ...mediumVendor, id: "44", tier: null, tierAnswers: null, status: "proposed" };
  await page.unrouteAll();
  await routeBase(page, operator, untiered, () => makeDetail(operator, untiered));
  await page.goto(`/?view=vendors&vendor=${untiered.id}`);
  await expect(page.getByRole("heading", { level: 1, name: untiered.name })).toBeVisible();
  await expect(startReviewLink(page)).toHaveCount(0);

  const endedUntiered: Vendor = {
    ...untiered,
    id: "46",
    status: "ended",
    endedOn: "2026-11-01",
    dataDisposition: "deleted",
    dispositionConfirmation: "Purged.",
    change: "ended",
  };
  await page.unrouteAll();
  await routeBase(page, operator, endedUntiered, () => makeDetail(operator, endedUntiered));
  await page.goto(`/?view=vendors&vendor=${endedUntiered.id}`);
  await expect(page.getByRole("heading", { level: 1, name: endedUntiered.name })).toBeVisible();
  await expect(startReviewLink(page)).toHaveCount(0);

  // 4. 500 error shows alert Banner with a busy Retry that recovers cleanly.
  await page.unrouteAll();
  let attempts = 0;
  const retryStarted = deferred();
  const releaseRetry = deferred();
  await routeBase(page, operator, mediumVendor, () => makeDetail(operator, mediumVendor));
  await routeDraft(page, operator, mediumVendor);
  await page.route(new RegExp(`/api/vendors/${mediumVendor.id}/review-questions(?:\\?|$)`), async (route) => {
    attempts += 1;
    if (attempts === 1) {
      await route.fulfill({ status: 500, json: { error: "vendor_review_questions_unavailable" } }).catch(() => undefined);
      return;
    }
    if (attempts === 2) {
      retryStarted.resolve();
      await releaseRetry.promise;
    }
    await route.fulfill({ json: makeQuestionsResponse(operator, mediumVendor, null) }).catch(() => undefined);
  });
  await page.goto(`/?view=vendors&vendor=${mediumVendor.id}`);
  try {
    await startReviewLink(page).click();
    const main = questionnaireMain(page);
    await expect(errorAlert(main)).toBeVisible();
    const retryButton = main.getByRole("button", { name: "Retry", exact: true });
    await retryButton.click();
    await retryStarted.promise;
    await expect(retryButton).toHaveAttribute("aria-busy", "true");
    releaseRetry.resolve();
    await expect(questionGroup(main, "VRQ-GOV-05")).toBeVisible();
    await expect(main.getByRole("button", { name: "Retry", exact: true })).toHaveCount(0);
  } finally {
    releaseRetry.resolve();
  }

  // 4b. When GET /review-questions succeeds but initial GET /draft fails, inputs stay locked behind one failure banner until Retry succeeds.
  await page.unrouteAll();
  let failInitialDraft = true;
  await routeBase(page, operator, mediumVendor, () => makeDetail(operator, mediumVendor));
  await routeDraft(page, operator, mediumVendor, null, {
    failGet: () => failInitialDraft,
  });
  await page.route(new RegExp(`/api/vendors/${mediumVendor.id}/review-questions(?:\\?|$)`), (route) =>
    route.fulfill({ json: makeQuestionsResponse(operator, mediumVendor, null) }),
  );
  await page.goto(`/?view=vendors&vendor=${mediumVendor.id}&tab=questionnaire`);
  const draftFailMain = questionnaireMain(page);
  await expect(errorAlert(draftFailMain)).toHaveCount(1);
  await expect(questionGroup(draftFailMain, "VRQ-GOV-05")).toHaveCount(0);
  await expect(draftFailMain.getByRole("button", { name: "Continue to review", exact: true })).toHaveCount(0);
  failInitialDraft = false;
  await draftFailMain.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(errorAlert(draftFailMain)).toHaveCount(0);
  await expect(questionGroup(draftFailMain, "VRQ-GOV-05")).toBeVisible();

  // 5. 409 tier_required opens Tier drawer from its action, and 404 shows not-found without Retry.
  await page.unrouteAll();
  await routeBase(page, operator, mediumVendor, () => makeDetail(operator, mediumVendor));
  await routeDraft(page, operator, mediumVendor);
  await page.route(new RegExp(`/api/vendors/${mediumVendor.id}/review-questions(?:\\?|$)`), (route) =>
    route.fulfill({ status: 409, json: { error: "tier_required" } }),
  );
  await page.goto(`/?view=vendors&vendor=${mediumVendor.id}&tab=questionnaire`);
  const conflictMain = questionnaireMain(page);
  await conflictMain.getByRole("button", { name: "Answer tier questions", exact: true }).click();
  await expect(page.getByRole("alertdialog", { name: "Set tier to Medium?", exact: true })).toBeVisible();

  await page.unrouteAll();
  await routeBase(page, operator, mediumVendor, () => makeDetail(operator, mediumVendor));
  await routeDraft(page, operator, mediumVendor);
  await page.route(new RegExp(`/api/vendors/${mediumVendor.id}/review-questions(?:\\?|$)`), (route) =>
    route.fulfill({ status: 404, json: { error: "not_found" } }),
  );
  await page.goto(`/?view=vendors&vendor=${mediumVendor.id}&tab=questionnaire`);
  const missingMain = questionnaireMain(page);
  await expect(missingMain.getByRole("heading", { level: 2, name: "Vendor not found" })).toBeVisible();
  await expect(missingMain.getByRole("button", { name: "Retry" })).toHaveCount(0);

  // 6. 403 refusal hands off to session refusal with no retry.
  await page.unrouteAll();
  await routeBase(page, operator, mediumVendor, () => makeDetail(operator, mediumVendor));
  await routeDraft(page, operator, mediumVendor);
  await page.route(new RegExp(`/api/vendors/${mediumVendor.id}/review-questions(?:\\?|$)`), (route) =>
    route.fulfill({ status: 403, json: { error: "role_not_allowed" } }),
  );
  await page.goto(`/?view=vendors&vendor=${mediumVendor.id}&tab=questionnaire`);
  await expect(page.getByRole("alert").filter({ has: page.getByRole("heading", { level: 2, name: "View unavailable" }) })).toBeVisible();
});

test("blocks exports and review continuation while conditional questions are updating or failed, and recovers with a busy Retry", async ({ page }) => {
  let aiNoAttempts = 0;
  let failDraftPut = false;
  let holdNextDraftPut = false;
  let failDraftDelete = false;
  let holdNextDraftDelete = false;
  const aiYesRequested = deferred();
  const firstUpdateStarted = deferred();
  const releaseFirstUpdate = deferred();
  const retryStarted = deferred();
  const releaseRetry = deferred();
  const heldPutStarted = deferred();
  const releaseHeldPut = deferred();
  const heldDeleteStarted = deferred();
  const releaseHeldDelete = deferred();

  await routeBase(page, operator, mediumVendor, () => makeDetail(operator, mediumVendor));
  const draftStore = await routeDraft(page, operator, mediumVendor, null, {
    onPut: async () => {
      if (!holdNextDraftPut) return;
      holdNextDraftPut = false;
      heldPutStarted.resolve();
      await releaseHeldPut.promise;
    },
    failPut: () => failDraftPut,
    onDelete: async () => {
      if (!holdNextDraftDelete) return;
      holdNextDraftDelete = false;
      heldDeleteStarted.resolve();
      await releaseHeldDelete.promise;
    },
    failDelete: () => failDraftDelete,
  });
  await page.route("**/api/program/risks*", (route) => route.fulfill({
    json: { access: operator, items: [], nextBefore: null },
  }));
  await page.route(new RegExp(`/api/vendors/${mediumVendor.id}/review-questions(?:\\?|$)`), async (route) => {
    const answersQuery = new URL(route.request().url()).searchParams.get("answers");
    if (answersQuery === "VRQ-AI-01:yes") {
      aiYesRequested.resolve();
    }
    if (answersQuery === "VRQ-AI-01:no") {
      aiNoAttempts += 1;
      if (aiNoAttempts === 1) {
        firstUpdateStarted.resolve();
        await releaseFirstUpdate.promise;
        await route.fulfill({ status: 500, json: { error: "vendor_review_questions_unavailable" } }).catch(() => undefined);
        return;
      }
      if (aiNoAttempts === 2) {
        retryStarted.resolve();
        await releaseRetry.promise;
      }
    }
    await route.fulfill({ json: makeQuestionsResponse(operator, mediumVendor, answersQuery) }).catch(() => undefined);
  });

  try {
    await page.goto(`/?view=vendors&vendor=${mediumVendor.id}`);
    await startReviewLink(page).click();
    const main = questionnaireMain(page);
    await selectAllDomains(page, main);
    await expect(questionGroup(main, "VRQ-AI-01")).toBeVisible();
    await expect(questionGroup(main, "VRQ-AI-02")).toBeVisible();

    const exportButton = main.getByRole("button", { name: "Export", exact: true });
    const continueButton = main.getByRole("button", { name: "Continue to review", exact: true });
    const staleStatus = main.getByRole("status").filter({ hasText: /conditional questions/i });

    // Trigger VRQ-AI-02 while VRQ-AI-01 = Yes.
    await questionGroup(main, "VRQ-AI-01").getByRole("radio", { name: "Yes", exact: true }).check();
    await aiYesRequested.promise;
    await expect(exportButton).toBeEnabled();
    await questionGroup(main, "VRQ-AI-02").getByRole("radio", { name: "No", exact: true }).check();
    const rulesSection = main.getByRole("region", { name: "Triggered finding rules", exact: true });
    await expect(rulesSection).toBeVisible();
    await expect(rulesSection).toContainText(findingTitleById("VRQ-AI-02"));

    // Switching VRQ-AI-01 to No fails both conditional refresh and draft PUT concurrently:
    // the page must render strictly ONE failure banner and ONE Retry button.
    failDraftPut = true;
    await questionGroup(main, "VRQ-AI-01").getByRole("radio", { name: "No", exact: true }).check();
    await firstUpdateStarted.promise;
    await expect(exportButton).toBeDisabled();
    await expect(continueButton).toBeDisabled();
    await expect(staleStatus).toBeVisible();

    // HTTP 500 keeps exports + Continue to review disabled with a single collapsed alert Banner.
    releaseFirstUpdate.resolve();
    await expect(errorAlert(main)).toHaveCount(1);
    await expect(main.getByRole("button", { name: "Retry", exact: true })).toHaveCount(1);
    await expect(exportButton).toBeDisabled();
    await expect(continueButton).toBeDisabled();
    await expect(staleStatus).toBeVisible();

    // Clicking the single Retry button retries both conditional refresh and draft save, recovering cleanly.
    failDraftPut = false;
    const retryButton = main.getByRole("button", { name: "Retry", exact: true });
    await retryButton.click();
    await retryStarted.promise;
    await expect(retryButton).toHaveAttribute("aria-busy", "true");
    await expect(exportButton).toBeDisabled();
    await expect(continueButton).toBeDisabled();

    releaseRetry.resolve();
    await expect(errorAlert(main)).toHaveCount(0);
    await expect(questionGroup(main, "VRQ-AI-02")).toHaveCount(0);
    await expect(rulesSection).toHaveCount(0);
    await expect(exportButton).toBeEnabled();
    await expect(continueButton).toBeEnabled();
    await expect(staleStatus).toHaveCount(0);
    expect(aiNoAttempts).toBe(2);

    // Continue to review stops when a draft save fails in flight, keeping the save banner visible.
    failDraftPut = true;
    holdNextDraftPut = true;
    await questionGroup(main, "VRQ-GOV-05").getByRole("radio", { name: "No", exact: true }).check();
    await heldPutStarted.promise;
    await continueButton.click();
    releaseHeldPut.resolve();
    await expect(errorAlert(main)).toHaveCount(1);
    await expect(page.getByRole("dialog", { name: "Record review", exact: true })).toHaveCount(0);
    await expect(continueButton).toBeDisabled();

    // Retrying the failed draft save re-enables Continue to review so Record review opens cleanly.
    failDraftPut = false;
    await main.getByRole("button", { name: "Retry", exact: true }).click();
    await expect(errorAlert(main)).toHaveCount(0);
    await expect(continueButton).toBeEnabled();
    await continueButton.click();
    const reviewDrawer = page.getByRole("dialog", { name: "Record review", exact: true });
    await expect(reviewDrawer).toBeVisible();
    await reviewDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(reviewDrawer).toBeHidden();

    // When both a draft save and Clear draft fail, last intent wins: Retry retries DELETE only and never sends a PUT.
    const gov01Input = main.getByRole("textbox", { name: questionTextById("VRQ-GOV-01"), exact: true });
    failDraftPut = true;
    failDraftDelete = true;
    await gov01Input.fill("discard-me@atlas.example");
    await expect(errorAlert(main)).toHaveCount(1);
    await expect(continueButton).toBeDisabled();

    await main.getByRole("button", { name: `More actions for ${mediumVendor.name} review questionnaire`, exact: true }).click();
    await page.getByRole("menuitem", { name: "Clear draft", exact: true }).click();
    const confirmClear = page.getByRole("alertdialog", { name: "Clear questionnaire draft?", exact: true });
    await expect(confirmClear).toBeVisible();
    await confirmClear.getByRole("button", { name: "Clear draft", exact: true }).click();
    await expect(confirmClear).toBeHidden();
    expect(draftStore.deletes).toBe(1);
    await expect(errorAlert(main)).toHaveCount(1);
    await expect(continueButton).toBeDisabled();

    // Even when PUT would succeed again, clicking Retry while DELETE still fails must retry DELETE only and never persist the discarded answer.
    failDraftPut = false;
    holdNextDraftDelete = true;
    const putsBeforeClearRetry = draftStore.saves.length;
    const clearRetryButton = main.getByRole("button", { name: "Retry", exact: true });
    await clearRetryButton.click();
    await heldDeleteStarted.promise;
    expect(draftStore.saves.length).toBe(putsBeforeClearRetry);
    expect(draftStore.stored?.answers?.["VRQ-GOV-01"]).toBeUndefined();
    await expect(clearRetryButton).toHaveAttribute("aria-busy", "true");
    releaseHeldDelete.resolve();
    await expect(clearRetryButton).not.toHaveAttribute("aria-busy", "true");
    expect(draftStore.deletes).toBe(2);
    expect(draftStore.saves.length).toBe(putsBeforeClearRetry);
    expect(draftStore.stored?.answers?.["VRQ-GOV-01"]).toBeUndefined();
    await expect(errorAlert(main)).toHaveCount(1);
    await expect(continueButton).toBeDisabled();

    // Retrying once DELETE succeeds clears the draft without sending any PUT and re-enables Continue to review.
    failDraftDelete = false;
    await clearRetryButton.click();
    await expect(errorAlert(main)).toHaveCount(0);
    expect(draftStore.deletes).toBe(3);
    expect(draftStore.saves.length).toBe(putsBeforeClearRetry);
    expect(draftStore.stored).toBeNull();
    await expect(gov01Input).toHaveValue("");
    await expect(continueButton).toBeEnabled();
  } finally {
    releaseFirstUpdate.resolve();
    releaseRetry.resolve();
    releaseHeldPut.resolve();
    releaseHeldDelete.resolve();
  }
});

test("hides Review questionnaire on ended vendor records and locks direct questionnaire URLs read-only with exports enabled", async ({ page }) => {
  const endedTieredVendor: Vendor = {
    ...mediumVendor,
    id: "45",
    status: "ended",
    endedOn: "2026-11-01",
    dataDisposition: "deleted",
    dispositionConfirmation: "Purged.",
    change: "ended",
  };
  await routeBase(page, operator, endedTieredVendor, () => makeDetail(operator, endedTieredVendor));
  const draftStore = await routeDraft(page, operator, endedTieredVendor, {
    answers: { "VRQ-GOV-05": "no" },
    excludedRuleIds: [],
    questionnaire: null,
    updatedAt: "2026-10-20T10:00:00Z",
    updatedBy: priya,
  });
  await page.route(new RegExp(`/api/vendors/${endedTieredVendor.id}/review-questions(?:\\?|$)`), (route) => {
    const answersQuery = new URL(route.request().url()).searchParams.get("answers");
    return route.fulfill({ json: makeQuestionsResponse(operator, endedTieredVendor, answersQuery) });
  });

  // Ended vendor record hides Review questionnaire from the header and actions.
  await page.goto(`/?view=vendors&vendor=${endedTieredVendor.id}`);
  await expect(page.getByRole("heading", { level: 1, name: endedTieredVendor.name, exact: true })).toBeVisible();
  await expect(startReviewLink(page)).toHaveCount(0);

  // Direct URL opens a strictly read-only questionnaire with an info banner and saved answers hydrated.
  await page.goto(`/?view=vendors&vendor=${endedTieredVendor.id}&tab=questionnaire`);
  const main = questionnaireMain(page);
  await expect(main.getByRole("heading", { level: 1, name: "Review questionnaire", exact: true })).toBeVisible();
  await expect(main.getByText("This vendor has ended", { exact: true })).toBeVisible();
  await expect(questionGroup(main, "VRQ-GOV-05")).toBeVisible();
  expect(draftStore.reads).toHaveLength(1);
  expect(draftStore.saves).toHaveLength(0);

  // Saved answer renders checked and disabled with no Clear button, no review continuation, and no document attachment.
  const noRadio = questionGroup(main, "VRQ-GOV-05").getByRole("radio", { name: "No", exact: true });
  await expect(noRadio).toBeChecked();
  await expect(noRadio).toBeDisabled();
  await expect(main.getByRole("button", { name: /^Clear answer for/ })).toHaveCount(0);
  await expect(main.getByRole("button", { name: "Continue to review", exact: true })).toHaveCount(0);
  await expect(main.locator("#vendor-questionnaire-document")).toHaveCount(0);
  await expect(main.getByRole("button", { name: /document for completed questionnaire$/ })).toHaveCount(0);
  await expect(main.getByRole("button", { name: `More actions for ${endedTieredVendor.name} review questionnaire` })).toHaveCount(0);

  const rulesSection = main.getByRole("region", { name: "Triggered finding rules", exact: true });
  await expect(rulesSection).toBeVisible();
  await expect(rulesSection).toContainText(findingTitleById("VRQ-GOV-05"));
  await expect(rulesSection).not.toContainText(/VRQ-/);
  await expect(rulesSection.getByRole("checkbox")).toHaveCount(0);

  // Print, Export CSV, and Export JSON remain usable for ended tiered vendors.
  const [csvDownload] = await Promise.all([
    page.waitForEvent("download"),
    chooseExport(page, main, "Export CSV"),
  ]);
  const csvPath = await csvDownload.path();
  expect(csvPath).toBeTruthy();
  const csvText = await readFile(csvPath!, "utf8");
  expect(csvText).toContain("VRQ-GOV-05");
  expect(csvText).toContain(",No\r\n");

  const [jsonDownload] = await Promise.all([
    page.waitForEvent("download"),
    chooseExport(page, main, "Export JSON"),
  ]);
  const jsonPath = await jsonDownload.path();
  expect(jsonPath).toBeTruthy();
  const exportedJson = JSON.parse(await readFile(jsonPath!, "utf8")) as Record<string, unknown>;
  expect(exportedJson.vendorId).toBe(endedTieredVendor.id);

  const [popup] = await Promise.all([
    page.waitForEvent("popup"),
    chooseExport(page, main, "Print"),
  ]);
  await popup.waitForLoadState("domcontentloaded");
  await expect(popup.getByRole("heading", { level: 1 })).toContainText(endedTieredVendor.name);
  await popup.close();

  // If 409 tier_required occurs on an ended vendor, Answer tier questions is omitted.
  await page.unrouteAll();
  await routeBase(page, operator, endedTieredVendor, () => makeDetail(operator, endedTieredVendor));
  await routeDraft(page, operator, endedTieredVendor);
  await page.route(new RegExp(`/api/vendors/${endedTieredVendor.id}/review-questions(?:\\?|$)`), (route) =>
    route.fulfill({ status: 409, json: { error: "tier_required" } }),
  );
  await page.goto(`/?view=vendors&vendor=${endedTieredVendor.id}&tab=questionnaire`);
  await expect(main.getByRole("heading", { level: 2, name: "Tier required" })).toBeVisible();
  await expect(main.getByRole("button", { name: "Answer tier questions" })).toHaveCount(0);
});

test("scopes questionnaire caching to vendor revision so editing to a new revision never shows or exports stale questions", async ({ page }) => {
  const highOnlyQuestion: ReviewQuestion = {
    id: "VRQ-PRI-01",
    domain: "ai-and-data-handling",
    text: "Does the vendor enforce regional data residency for personal data?",
    findingTitle: "No regional data residency for personal data",
    answerType: "yes_no",
    requiredForTiers: ["high"],
    conditionalOn: {
      field: "vendor.data_shared",
      operator: "in",
      value: ["personal", "special_category"],
      note: "Asked when the vendor receives personal or special-category data.",
    },
    evidenceExpected: "Regional hosting commitment in the DPA.",
    findingTrigger: "Personal data processing location is undisclosed.",
    starterControls: ["supplier-security"],
    frameworkRequirements: { "eu-gdpr": ["ART-28"] },
    sources: sampleSource,
  };

  let currentVendor: Vendor = { ...mediumVendor };
  let rev4Attempts = 0;

  await routeBase(page, operator, mediumVendor, () => makeDetail(operator, currentVendor));
  await routeDraft(page, operator, mediumVendor);
  await page.route("**/api/workspace/members*", (route) => route.fulfill({
    json: { access: operator, memberIds: ["priya"], members: [{ memberId: "priya", displayName: "Priya Shah" }], nextAfter: null },
  }));
  await page.route(`**/api/vendors/${mediumVendor.id}/revisions`, (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    const body = route.request().postDataJSON() as Record<string, unknown>;
    currentVendor = {
      ...currentVendor,
      dataShared: body.dataShared as Vendor["dataShared"],
      dpaExemptionReason: (body.dpaExemptionReason as string | null) ?? null,
      tier: "high",
      change: "edited",
      revision: 4,
    };
    return route.fulfill({ status: 201, json: { access: operator, vendor: currentVendor } });
  });
  await page.route(new RegExp(`/api/vendors/${mediumVendor.id}/review-questions(?:\\?|$)`), (route) => {
    const answersQuery = new URL(route.request().url()).searchParams.get("answers");
    if (currentVendor.revision === 4) {
      rev4Attempts += 1;
      if (rev4Attempts === 1) {
        return route.fulfill({ status: 500, json: { error: "vendor_review_questions_unavailable" } });
      }
      const highResponse = makeQuestionsResponse(operator, currentVendor, answersQuery);
      return route.fulfill({
        json: { ...highResponse, questions: [...highResponse.questions, highOnlyQuestion] },
      });
    }
    return route.fulfill({ json: makeQuestionsResponse(operator, currentVendor, answersQuery) });
  });

  await page.goto(`/?view=vendors&vendor=${mediumVendor.id}`);
  const openButton = startReviewLink(page);
  await openButton.click();
  const main = questionnaireMain(page);
  await expect(questionGroup(main, "VRQ-GOV-05")).toBeVisible();
  await expect(questionGroup(main, "VRQ-PRI-01")).toHaveCount(0);

  await main.getByRole("navigation", { name: "Vendor navigation" }).getByRole("link", { name: mediumVendor.name, exact: true }).click();
  await expect(page.getByRole("heading", { level: 1, name: mediumVendor.name, exact: true })).toBeVisible();

  // Edit vendor from internal (Medium, rev 3) to personal (High, rev 4).
  await page.getByRole("button", { name: `More actions for ${mediumVendor.name}` }).click();
  await page.getByRole("menuitem", { name: "Edit details", exact: true }).click();
  const editDrawer = page.getByRole("dialog", { name: "Edit vendor", exact: true });
  await expect(editDrawer).toBeVisible();
  await editDrawer.getByRole("combobox", { name: /^Data shared/ }).click();
  await page.getByRole("option", { name: "Personal data", exact: true }).click();
  await editDrawer.getByRole("textbox", { name: /^Reason there is no data processing agreement/ }).fill("Covered by SCCs while DPA is countersigned.");
  const saveChanges = editDrawer.getByRole("button", { name: "Save changes", exact: true });
  await expect(saveChanges).toBeEnabled();
  await saveChanges.click();
  await expect(editDrawer).toBeHidden();
  await expect(page.getByRole("region", { name: "Vendor summary" }).getByText("High", { exact: true })).toBeVisible();

  // Reopen Review questionnaire at rev 4 while first rev-4 read returns 500: cached rev-3 questions must never appear.
  await openButton.click();
  await expect(errorAlert(main)).toBeVisible();
  await expect(main.getByRole("button", { name: "Retry", exact: true })).toBeVisible();
  await expect(questionGroup(main, "VRQ-GOV-05")).toHaveCount(0);
  await expect(main.getByRole("button", { name: "Export", exact: true })).toHaveCount(0);
  await expect(main.getByRole("button", { name: "Continue to review", exact: true })).toHaveCount(0);

  // Retrying loads rev-4 High-tier questions cleanly.
  await main.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(errorAlert(main)).toHaveCount(0);
  await selectAllDomains(page, main);
  await expect(questionGroup(main, "VRQ-PRI-01")).toBeVisible();
  await expect(main.getByRole("button", { name: "Export", exact: true })).toBeEnabled();
  expect(rev4Attempts).toBe(2);
});

test("restores focus after closing Record review and Answer tier questions drawers from the questionnaire page", async ({ page }) => {
  await routeBase(page, operator, mediumVendor, () => makeDetail(operator, mediumVendor));
  await routeDraft(page, operator, mediumVendor);
  await page.route(new RegExp(`/api/vendors/${mediumVendor.id}/review-questions(?:\\?|$)`), (route) => {
    const answersQuery = new URL(route.request().url()).searchParams.get("answers");
    return route.fulfill({ json: makeQuestionsResponse(operator, mediumVendor, answersQuery) });
  });
  await page.route("**/api/program/risks*", (route) => route.fulfill({
    json: { access: operator, items: [], nextBefore: null },
  }));

  await page.goto(`/?view=vendors&vendor=${mediumVendor.id}&tab=questionnaire`);
  const main = questionnaireMain(page);
  const continueButton = main.getByRole("button", { name: "Continue to review", exact: true });
  const reviewDrawer = page.getByRole("dialog", { name: "Record review", exact: true });

  // ReviewDrawer closed via Cancel restores focus to Continue to review.
  await expect(questionGroup(main, "VRQ-GOV-05")).toBeVisible();
  await continueButton.click();
  await expect(reviewDrawer).toBeVisible();
  await reviewDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(reviewDrawer).toBeHidden();
  await expect(continueButton).toBeFocused();

  // ReviewDrawer closed via Escape restores focus to Continue to review.
  await continueButton.click();
  await expect(reviewDrawer).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(reviewDrawer).toBeHidden();
  await expect(continueButton).toBeFocused();

  // TierDrawer from 409 tier_required restores focus on Cancel and recovers on Set tier.
  await page.unrouteAll();
  let currentVendor: Vendor = { ...mediumVendor, dataShared: "none", tierAnswers: null };
  let tiered = false;
  await routeBase(page, operator, mediumVendor, () => makeDetail(operator, currentVendor));
  await routeDraft(page, operator, mediumVendor);
  await page.route(new RegExp(`/api/vendors/${mediumVendor.id}/review-questions(?:\\?|$)`), (route) => {
    if (!tiered) return route.fulfill({ status: 409, json: { error: "tier_required" } });
    const answersQuery = new URL(route.request().url()).searchParams.get("answers");
    return route.fulfill({ json: makeQuestionsResponse(operator, currentVendor, answersQuery) });
  });
  await page.route(`**/api/vendors/${mediumVendor.id}/tier`, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    tiered = true;
    currentVendor = {
      ...currentVendor,
      tier: "low",
      tierAnswers: body.answers as Record<string, string>,
      tierAssessedOn: today,
      change: "tiered",
      revision: currentVendor.revision + 1,
    };
    return route.fulfill({ status: 201, json: { access: operator, vendor: currentVendor } });
  });

  await page.goto(`/?view=vendors&vendor=${mediumVendor.id}&tab=questionnaire`);
  const answerTierButton = main.getByRole("button", { name: "Answer tier questions", exact: true });
  await answerTierButton.click();
  const tierDrawer = page.getByRole("dialog", { name: "Answer tier questions", exact: true });
  await expect(tierDrawer).toBeVisible();
  await tierDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(tierDrawer).toBeHidden();
  await expect(answerTierButton).toBeFocused();

  await answerTierButton.click();
  await expect(tierDrawer).toBeVisible();
  await tierDrawer.getByRole("radio", { name: "No", exact: true }).check();
  await tierDrawer.getByRole("button", { name: "Set tier", exact: true }).click();
  await expect(tierDrawer).toBeHidden();
  await expect(notifications(page)).toContainText(mediumVendor.name);
  await expect(main.getByRole("textbox", { name: questionTextById("VRQ-GOV-01"), exact: true })).toBeVisible();
});

test("ended vendor direct questionnaire URL waits for draft hydration before exports and surfaces draft load failures with Retry", async ({ page }) => {
  const endedTieredVendor: Vendor = {
    ...mediumVendor,
    id: "46",
    status: "ended",
    endedOn: "2026-11-01",
    dataDisposition: "deleted",
    dispositionConfirmation: "Purged.",
    change: "ended",
  };
  const savedDraftPayload = {
    answers: { "VRQ-GOV-05": "no" },
    excludedRuleIds: [],
    questionnaire: null,
    updatedAt: "2026-10-20T10:00:00Z",
    updatedBy: priya,
  };

  // Part 1: Hold GET /review-questions/draft pending while questions return immediately.
  // The page must stay loading and never expose Export CSV or blank answers before hydration finishes.
  const draftRequested = deferred();
  const releaseDraft = deferred();
  let failDraft = false;
  let draftReads = 0;

  await routeBase(page, operator, endedTieredVendor, () => makeDetail(operator, endedTieredVendor));
  await page.route(new RegExp(`/api/vendors/${endedTieredVendor.id}/review-questions(?:\\?|$)`), (route) => {
    const answersQuery = new URL(route.request().url()).searchParams.get("answers");
    return route.fulfill({ json: makeQuestionsResponse(operator, endedTieredVendor, answersQuery) });
  });
  await page.route(new RegExp(`/api/vendors/${endedTieredVendor.id}/review-questions/draft$`), async (route) => {
    draftReads += 1;
    if (draftReads === 1) {
      draftRequested.resolve();
      await releaseDraft.promise;
    }
    if (failDraft) {
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    return route.fulfill({
      json: { access: operator, vendorId: endedTieredVendor.id, draft: savedDraftPayload },
    });
  });

  try {
    await page.goto(`/?view=vendors&vendor=${endedTieredVendor.id}&tab=questionnaire`);
    const main = questionnaireMain(page);
    await draftRequested.promise;
    await expect(main.getByRole("button", { name: "Export", exact: true })).toHaveCount(0);
    await expect(questionGroup(main, "VRQ-GOV-05")).toHaveCount(0);

    releaseDraft.resolve();
    const noRadio = questionGroup(main, "VRQ-GOV-05").getByRole("radio", { name: "No", exact: true });
    await expect(noRadio).toBeChecked();
    await expect(noRadio).toBeDisabled();
    await expect(main.getByRole("button", { name: "Export", exact: true })).toBeEnabled();

    // Part 2: Reload when GET /review-questions/draft fails with 500 -> shows failure alert + Retry, not blank 0 answers.
    failDraft = true;
    await page.reload();
    await expect(errorAlert(main)).toHaveCount(1);
    await expect(main.getByRole("button", { name: "Retry", exact: true })).toBeVisible();
    await expect(questionGroup(main, "VRQ-GOV-05")).toHaveCount(0);

    // Clicking Retry recovers and hydrates the saved answer read-only.
    failDraft = false;
    await main.getByRole("button", { name: "Retry", exact: true }).click();
    await expect(errorAlert(main)).toHaveCount(0);
    await expect(questionGroup(main, "VRQ-GOV-05").getByRole("radio", { name: "No", exact: true })).toBeChecked();
    await expect(questionGroup(main, "VRQ-GOV-05").getByRole("radio", { name: "No", exact: true })).toBeDisabled();
  } finally {
    releaseDraft.resolve();
  }
});

test("downgrading a vendor from High/personal to Medium/internal drops out-of-scope draft keys, saves edits cleanly, and records a review", async ({ page }) => {
  const privacyDomain: QuestionDomain = {
    id: "privacy-and-gdpr",
    title: "Privacy & GDPR",
    description: "Personal data handling and transfer safeguards.",
  };
  const personalOnlyQuestion: ReviewQuestion = {
    id: "VRQ-PRI-03",
    domain: "privacy-and-gdpr",
    text: "Does the vendor document legal transfer mechanisms for personal data?",
    findingTitle: "No documented personal data transfer mechanism",
    answerType: "yes_no_na",
    requiredForTiers: ["high"],
    conditionalOn: {
      field: "dataShared",
      operator: "in",
      value: ["personal", "special_category"],
      note: "Shown when the vendor receives personal or special-category data.",
    },
    evidenceExpected: "Signed SCCs or adequacy documentation.",
    findingTrigger: "Personal data transferred without documented legal mechanism.",
    starterControls: ["supplier-security"],
    frameworkRequirements: { "eu-gdpr": ["Art. 46"] },
    sources: sampleSource,
  };

  let currentVendor: Vendor = {
    ...highVendor,
    id: "48",
    name: "Signal Analytics",
    service: "Product telemetry",
    dataShared: "personal",
    processingRole: "processor",
    tier: "high",
    revision: 4,
  };
  let reviews: VendorReview[] = [];
  let storedDraft: VendorQuestionnaireDraft | null = {
    answers: { "VRQ-PRI-03": "yes" },
    excludedRuleIds: ["VRQ-PRI-03"],
    questionnaire: null,
    updatedAt: "2026-12-10T10:00:00Z",
    updatedBy: priya,
  };
  const putPayloads: Array<{ answers: Record<string, QuestionnaireDraftAnswer>; excludedRuleIds: string[] }> = [];
  const reviewPayloads: Array<Record<string, unknown>> = [];
  let draftReads = 0;
  let questionReads = 0;

  function questionsForCurrentVendor(answersQuery: string | null): VendorReviewQuestionsResponse {
    const base = makeQuestionsResponse(operator, currentVendor, answersQuery);
    if (
      currentVendor.tier === "high"
      && (currentVendor.dataShared === "personal" || currentVendor.dataShared === "special_category")
    ) {
      return {
        ...base,
        domains: [...base.domains, privacyDomain],
        questions: [...base.questions, personalOnlyQuestion],
      };
    }
    return base;
  }

  await routeBase(page, operator, currentVendor, () => makeDetail(operator, currentVendor, reviews));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: memberPage(operator, [[operator.memberId, "Priya Shah"]]) }));
  await page.route(/\/api\/program\/risks(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, risks: [], nextBefore: null } }));
  await page.route(new RegExp(`/api/vendors/${currentVendor.id}/revisions$`), (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    currentVendor = {
      ...currentVendor,
      dataShared: body.dataShared as Vendor["dataShared"],
      processingRole: body.processingRole as Vendor["processingRole"],
      tier: body.dataShared === "personal" || body.dataShared === "special_category" ? "high" : "medium",
      revision: currentVendor.revision + 1,
      change: "edited",
    };
    return route.fulfill({ status: 201, json: { access: operator, vendor: currentVendor } });
  });
  await page.route(new RegExp(`/api/vendors/${currentVendor.id}/review-questions(?:\\?|$)`), (route) => {
    questionReads += 1;
    const answersQuery = new URL(route.request().url()).searchParams.get("answers");
    return route.fulfill({ json: questionsForCurrentVendor(answersQuery) });
  });
  await page.route(new RegExp(`/api/vendors/${currentVendor.id}/review-questions/draft$`), (route) => {
    const method = route.request().method();
    if (method === "GET") {
      draftReads += 1;
      return route.fulfill({
        json: { access: operator, vendorId: currentVendor.id, draft: storedDraft } satisfies VendorQuestionnaireDraftResponse,
      });
    }
    if (method === "PUT") {
      const body = route.request().postDataJSON() as {
        answers?: Record<string, QuestionnaireDraftAnswer>;
        excludedRuleIds?: string[];
      };
      const answers = body.answers ?? {};
      const excludedRuleIds = body.excludedRuleIds ?? [];
      putPayloads.push({ answers, excludedRuleIds });
      const applicableIds = new Set(questionsForCurrentVendor(null).questions.map((question) => question.id));
      const hasOutOfScope = Object.keys(answers).some((id) => !applicableIds.has(id))
        || excludedRuleIds.some((id) => !applicableIds.has(id));
      if (hasOutOfScope) {
        return route.fulfill({ status: 400, json: { error: "invalid_request" } });
      }
      storedDraft = Object.keys(answers).length > 0 || excludedRuleIds.length > 0
        ? {
          answers,
          excludedRuleIds,
          questionnaire: null,
          updatedAt: "2026-12-10T10:05:00Z",
          updatedBy: priya,
        }
        : null;
      return route.fulfill({
        json: { access: operator, vendorId: currentVendor.id, draft: storedDraft } satisfies VendorQuestionnaireDraftResponse,
      });
    }
    return route.fallback();
  });
  await page.route(new RegExp(`/api/vendors/${currentVendor.id}/reviews$`), (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    reviewPayloads.push(body);
    const applicableIds = new Set(questionsForCurrentVendor(null).questions.map((question) => question.id));
    const draftAnswers = storedDraft?.answers ?? {};
    if (body.useQuestionnaireDraft && Object.keys(draftAnswers).some((id) => !applicableIds.has(id))) {
      return route.fulfill({ status: 400, json: { error: "invalid_request" } });
    }
    const answerCount = body.useQuestionnaireDraft ? Object.keys(draftAnswers).length : 0;
    const nextRevision = currentVendor.revision + 1;
    currentVendor = { ...currentVendor, revision: nextRevision, change: "reviewed" };
    const createdReview: VendorReview = {
      id: "91",
      vendorId: currentVendor.id,
      vendorRevision: nextRevision,
      reviewedOn: String(body.reviewedOn),
      reviewerMemberId: operator.memberId,
      reviewer: priya,
      report: null,
      questionnaire: null,
      questionnaireAnswerCount: answerCount,
      certificate: null,
      documentsNotShared: 0,
      decision: body.decision as VendorReview["decision"],
      decisionNotes: (body.notes as string | null) ?? null,
      publicSignals: null,
      findings: [],
      recordedAt: "2026-12-10T10:10:00Z",
    };
    reviews = [createdReview];
    storedDraft = null;
    return route.fulfill({
      status: 201,
      json: { access: operator, vendor: currentVendor, review: createdReview },
    });
  });

  // 1. Start on the High/personal vendor record and edit it down to Medium/internal.
  await page.goto(`/?view=vendors&vendor=${currentVendor.id}`);
  await expect(page.getByRole("heading", { name: currentVendor.name, level: 1 })).toBeVisible();
  await page.getByRole("button", { name: `More actions for ${currentVendor.name}`, exact: true }).click();
  await page.getByRole("menuitem", { name: "Edit details", exact: true }).click();
  const editDrawer = page.getByRole("dialog", { name: "Edit vendor", exact: true });
  await editDrawer.getByRole("combobox", { name: /^Data shared/ }).click();
  await page.getByRole("option", { name: "Internal data", exact: true }).click();
  await editDrawer.getByRole("combobox", { name: /^Processing role/ }).click();
  await page.getByRole("option", { name: "Not a processor", exact: true }).click();
  await editDrawer.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(editDrawer).toHaveCount(0);

  // 2. Opening Record review on the downgraded vendor must not count stale out-of-scope draft keys.
  await page.getByRole("button", { name: "Record review", exact: true }).first().click();
  const initialReviewDrawer = page.getByRole("dialog", { name: "Record review", exact: true });
  await expect(initialReviewDrawer).toBeVisible();
  await expect.poll(() => draftReads).toBeGreaterThanOrEqual(1);
  await expect.poll(() => questionReads).toBeGreaterThanOrEqual(1);
  await expect(initialReviewDrawer.getByRole("checkbox", { name: /Include in-app questionnaire answers/ })).toHaveCount(0);
  await expect(initialReviewDrawer.getByRole("button", { name: "Record review", exact: true })).toBeDisabled();
  await initialReviewDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(initialReviewDrawer).toHaveCount(0);

  // 3. Opening Review questionnaire and saving an in-scope answer strips stale keys from PUT /draft.
  await startReviewLink(page).click();
  const main = questionnaireMain(page);
  await expect(questionGroup(main, "VRQ-GOV-05")).toBeVisible();
  await questionGroup(main, "VRQ-GOV-05").getByRole("radio", { name: "No", exact: true }).check();

  await expect.poll(() => putPayloads.length).toBe(1);
  expect(putPayloads[0]).toEqual({
    answers: { "VRQ-GOV-05": "no" },
    excludedRuleIds: [],
  });
  await expect(errorAlert(main)).toHaveCount(0);

  // 4. Continuing to review records the Medium-tier review using the clean in-scope draft.
  await main.getByRole("button", { name: "Continue to review", exact: true }).click();
  const reviewDrawer = page.getByRole("dialog", { name: "Record review", exact: true });
  await expect(reviewDrawer.getByRole("checkbox", { name: "Include in-app questionnaire answers (1 answer)", exact: true })).toBeChecked();
  const submitReview = reviewDrawer.getByRole("button", { name: "Record review", exact: true });
  await reviewDrawer.getByRole("radio", { name: "Continue", exact: true }).check();
  await expect(submitReview).toBeEnabled();
  await submitReview.click();
  await expect(reviewDrawer).toHaveCount(0);

  expect(reviewPayloads).toHaveLength(1);
  expect(reviewPayloads[0]).toMatchObject({ decision: "continue", useQuestionnaireDraft: true });
  await expect(page.getByRole("list", { name: "Reviews" }).getByRole("term").filter({ hasText: "Questionnaire" }).locator("+ dd"))
    .toContainText("1 answer recorded in app");
});

test("the Set tier confirmation sends the tier, keeps a refused save on screen and gives focus back to the button that opened it", async ({ page }) => {
  await routeBase(page, operator, mediumVendor, () => makeDetail(operator, mediumVendor));
  await routeDraft(page, operator, mediumVendor);
  await page.route(new RegExp(`/api/vendors/${mediumVendor.id}/review-questions(?:\\?|$)`), (route) =>
    route.fulfill({ status: 409, json: { error: "tier_required" } }),
  );
  const posts: Record<string, unknown>[] = [];
  let refuse = true;
  await page.route(`**/api/vendors/${mediumVendor.id}/tier`, (route) => {
    posts.push(route.request().postDataJSON() as Record<string, unknown>);
    return refuse
      ? route.fulfill({ status: 409, json: { error: "revision_changed" } })
      : route.fulfill({ json: { vendor: { ...mediumVendor, tier: "medium", revision: mediumVendor.revision + 1 } } });
  });

  await page.goto(`/?view=vendors&vendor=${mediumVendor.id}&tab=questionnaire`);
  const opener = questionnaireMain(page).getByRole("button", { name: "Answer tier questions", exact: true });
  await opener.click();
  const confirm = page.getByRole("alertdialog", { name: "Set tier to Medium?", exact: true });
  await expect(confirm).toBeVisible();
  // The data shared alone sets the tier, and the confirmation says what the tier sets.
  await expect(confirm).toContainText("The tier sets how often it is reviewed");

  // A refused save keeps the confirmation open with the reason, and sends the vendor's revision with no answers.
  await confirm.getByRole("button", { name: "Set tier", exact: true }).click();
  await expect(confirm.getByText("The vendor changed since you opened it.", { exact: false })).toBeVisible();
  expect(posts).toHaveLength(1);
  expect(posts[0]).toMatchObject({
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    expectedRevision: mediumVendor.revision,
    answers: {},
  });
  expect(posts[0]?.requestId).toEqual(expect.any(String));

  // Cancel gives focus back to the button that opened it.
  await confirm.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(confirm).toBeHidden();
  await expect(opener).toBeFocused();

  // A save that goes through closes the confirmation.
  refuse = false;
  await opener.click();
  await confirm.getByRole("button", { name: "Set tier", exact: true }).click();
  await expect(confirm).toBeHidden();
  expect(posts).toHaveLength(2);
});
