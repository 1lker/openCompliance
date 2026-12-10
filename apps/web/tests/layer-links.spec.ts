import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import type { TrustCenterDocument, TrustCenterOverview } from "../src/trust-center/types";
import { person } from "./support/people";
import { mockTestCatalog } from "./support/testCatalog";
import { notifications } from "./support/toast";

type Pack = components["schemas"]["PackSummary"];
type EmailDomainsState = components["schemas"]["EmailDomains"];
type SetupCheck = components["schemas"]["SetupCheck"];

const operator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
  presets: ["administrator", "compliance_manager"],
  capabilities: [
    { capability: "workspace_administration", reach: "workspace" },
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
    { capability: "test_settings", reach: "workspace" },
    { capability: "privacy", reach: "workspace" },
  ],
};

const priya = person("priya-shah", "Priya Shah");

const control: Control = {
  id: "12",
  title: "Approve production releases",
  objective: "Every production deployment receives independent peer approval.",
  scope: "Production repositories",
  ownerMemberId: priya.id,
  ownerActive: true,
  owner: priya,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-03-01",
  reviewIntervalMonths: 12,
  reviewDueOn: "2027-03-01",
  reviewState: "overdue",
  freshness: { state: "current", date: "2026-12-01" },
  evidenceCadence: "continuous_automated",
  createdByMemberId: priya.id,
  createdAt: "2026-03-01T09:00:00Z",
  revision: 2,
  revisedByMemberId: priya.id,
  revisedBy: priya,
  revisedAt: "2026-06-01T09:00:00Z",
};

const publishedDoc: TrustCenterDocument = {
  id: "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
  documentId: "42",
  documentTitle: "SOC 2 Type II Report",
  documentVersion: 2,
  fileName: "soc2-type-ii-2026.pdf",
  contentType: "application/pdf",
  sizeBytes: 245760,
  digest: `sha256:${"ab".repeat(32)}`,
  publicTitle: "SOC 2 Type II Report (2026)",
  publicSummary: "Independent auditor report covering the 2026 observation period.",
  status: "published",
  publishedAt: "2026-12-05T10:00:00Z",
  publishedBy: priya,
  withdrawnAt: null,
  withdrawnBy: null,
};

async function setWindowMarker(page: Page, value: string) {
  await page.evaluate((marker) => {
    (window as Window & { __layerNavMarker?: string }).__layerNavMarker = marker;
  }, value);
}

function readWindowMarker(page: Page) {
  return page.evaluate(() => (window as Window & { __layerNavMarker?: string }).__layerNavMarker);
}

async function mockSession(page: Page) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/example/roster", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
}

async function mockControlWorkspace(page: Page) {
  await mockSession(page);
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        memberIds: [priya.id],
        members: [{ memberId: priya.id, displayName: priya.displayName }],
        nextAfter: null,
      },
    }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, controls: [control], nextBefore: null, hasMore: false, owners: [priya] } }));
  await page.route("**/api/controls/12/revisions*", (route) =>
    route.fulfill({ json: { access: operator, revisions: [control], nextBefore: null } }));
  await page.route("**/api/controls/12/policies*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/controls/12/scope-links*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/controls/12/evidence-items/library-changes*", (route) =>
    route.fulfill({ json: { access: operator, version: 1, changes: [] } }));
  await page.route("**/api/controls/12/evidence-items*", (route) =>
    route.fulfill({ json: { access: operator, items: [], nextAfter: null } }));
  await page.route("**/api/controls/12/evidence-links*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/controls/12/evidence-requests*", (route) =>
    route.fulfill({ json: { access: operator, requests: [], nextBefore: null } }));
  await page.route("**/api/controls/12/manual-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], nextBefore: null } }));
  await page.route("**/api/controls/12/document-pins*", (route) =>
    route.fulfill({ json: { access: operator, pins: [], nextBefore: null } }));
  await page.route("**/api/controls/12/prowler-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], configuredAccountId: null, nextBefore: null } }));
  await page.route("**/api/controls/12/prowler-findings*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        controlId: "12",
        catalogRuleIds: [],
        summary: {
          passingCount: 0,
          failingCount: 0,
          exceptedCount: 0,
          insufficientEvidenceCount: 0,
          notAssessedCount: 0,
          hasPassingEvidence: false,
        },
        scopeAssessments: [],
        findings: [],
        nextAfter: null,
      },
    }));
  await page.route("**/api/controls/12/reviews", (route) =>
    route.fulfill({
      json: {
        access: operator,
        reviews: [],
        nextBefore: null,
        schedule: { intervalMonths: 12, dueOn: "2027-03-01", state: null, revision: control.revision, intervalMonthsMax: 12 },
      },
    }));
  await page.route("**/api/remediations?*", (route) => route.fulfill({ json: { tasks: [] } }));
}

test("control peek Open full record navigates inside the app while modified clicks open a new tab", async ({ page, context }) => {
  await mockControlWorkspace(page);
  await page.goto("/controls");
  await page.getByRole("table", { name: "Control definitions", exact: true })
    .getByRole("link", { name: control.title, exact: true })
    .click();

  const peek = page.getByRole("dialog", { name: control.title });
  const openFull = peek.getByRole("link", { name: "Open full record", exact: true });
  await expect(openFull).toBeVisible();
  await expect(openFull).toHaveAttribute("href", "/controls/12");

  await setWindowMarker(page, "control-peek");

  // Modified click opens a new tab without navigating or reloading the current tab.
  const [newPage] = await Promise.all([
    context.waitForEvent("page"),
    openFull.click({ modifiers: ["ControlOrMeta"] }),
  ]);
  await expect(newPage).toHaveURL(/\/controls\/12(?:\?|$)/);
  await newPage.close();
  await expect(page).toHaveURL(/\/controls\?peek=control%3A12$|\/controls\?peek=control:12$/);
  await expect(peek).toBeVisible();
  expect(await readWindowMarker(page)).toBe("control-peek");

  // Every browser-modified or non-primary click is left alone (never prevented by the router).
  for (const init of [
    { metaKey: true },
    { ctrlKey: true },
    { shiftKey: true },
    { altKey: true },
    { button: 1 },
  ] as const) {
    const prevented = await openFull.evaluate((anchor, options) => {
      let preventedByApp = false;
      window.addEventListener("click", (event) => {
        preventedByApp = event.defaultPrevented;
        event.preventDefault();
      }, { once: true });
      anchor.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true, button: 0, ...options }));
      return preventedByApp;
    }, init);
    expect(prevented, JSON.stringify(init)).toBe(false);
    await expect(peek).toBeVisible();
  }

  // Plain click routes inside the app without reloading the document.
  await openFull.click();
  await expect(page).toHaveURL(/\/controls\/12(?:\?|$)/);
  await expect(page.getByRole("heading", { level: 1, name: control.title })).toBeVisible();
  expect(await readWindowMarker(page)).toBe("control-peek");
});

test("test peek Open full record navigates inside the app", async ({ page }) => {
  await mockSession(page);
  await mockTestCatalog(page);
  await page.goto("/tests");
  await page.getByRole("table", { name: "Tests", exact: true })
    .getByRole("link", { name: "Change approval", exact: true })
    .click();

  const peek = page.getByRole("dialog", { name: "Change approval" });
  const openFull = peek.getByRole("link", { name: "Open full record", exact: true });
  await expect(openFull).toBeVisible();

  await setWindowMarker(page, "test-peek");
  await openFull.click();

  await expect(page).toHaveURL(/\/tests\?rule=github\.change-approval/);
  await expect(page.getByRole("heading", { level: 1, name: "Change approval" })).toBeVisible();
  expect(await readWindowMarker(page)).toBe("test-peek");
});

test("drawer and peek links navigate inside the app while API download links keep browser default", async ({ page }) => {
  await mockSession(page);
  const overview: TrustCenterOverview = {
    access: operator,
    documentStorageAvailable: true,
    settings: {
      slug: operator.workspaceId,
      title: "Trust Center",
      summary: null,
      subprocessorsEnabled: false,
      updatedAt: null,
      updatedBy: null,
    },
    documents: [publishedDoc],
    publishedCount: 1,
    withdrawnCount: 0,
    subprocessors: [],
  };
  await page.route(/\/api\/trust-center(?:\?|$)/, (route) => route.fulfill({ json: overview }));
  await page.route(/\/api\/documents(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, documents: [], nextBefore: null } }));
  await page.route("**/api/documents/42", (route) =>
    route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route(/\/api\/checks(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, checks: [] } }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: { access: operator, memberIds: [priya.id], members: [{ memberId: priya.id, displayName: priya.displayName }], nextAfter: null } }));

  // 1. Link inside a FormDrawer routes in-app.
  await page.goto("/trust-center");
  await page.getByRole("button", { name: "Publish document", exact: true }).click();
  const formDrawer = page.getByRole("dialog", { name: "Publish document" });
  const openDocs = formDrawer.getByRole("link", { name: "Open Evidence documents", exact: true });
  await expect(openDocs).toBeVisible();

  await setWindowMarker(page, "form-drawer");
  await openDocs.click();
  await expect(page).toHaveURL(/\/evidence\?section=documents$/);
  expect(await readWindowMarker(page)).toBe("form-drawer");

  // 2. Peek keeps /api/ download link as browser default while routing its in-app link.
  await page.goto(`/trust-center?peek=${publishedDoc.id}`);
  const peek = page.getByRole("dialog", { name: publishedDoc.publicTitle });
  const downloadLink = peek.getByRole("link", { name: "Download public copy", exact: true });
  await expect(downloadLink).toBeVisible();
  const downloadPrevented = await downloadLink.evaluate((anchor) => {
    let preventedByApp = false;
    window.addEventListener("click", (event) => {
      preventedByApp = event.defaultPrevented;
      event.preventDefault();
    }, { once: true });
    anchor.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true, button: 0 }));
    return preventedByApp;
  });
  expect(downloadPrevented).toBe(false);

  await setWindowMarker(page, "published-peek");
  await peek.getByRole("link", { name: "Open in Evidence", exact: true }).click();
  await expect(page).toHaveURL(/\/evidence\?section=documents&document=42$/);
  expect(await readWindowMarker(page)).toBe("published-peek");
});

test("menu links and narrow mobile navigation heading link navigate inside the app", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page);
  const emailDomains: EmailDomainsState = {
    access: operator,
    resolver: "the system resolver",
    domains: [],
    schedule: null,
    running: false,
    lastRun: null,
  };
  const setupCheck: SetupCheck = {
    access: operator,
    checkedAt: "2026-12-03T09:30:00Z",
    ready: true,
    probes: [{ id: "active_operator", status: "ok", code: "operator_present" }],
    nextStep: "open_evidence",
  };
  await page.route(/\/api\/email-domains(?:\?|$)/, (route) => route.fulfill({ json: emailDomains }));
  await page.route(/\/api\/workspace\/setup-check(?:\?|$)/, (route) => route.fulfill({ json: setupCheck }));
  await page.route("**/api/handoff-signing-keys", (route) =>
    route.fulfill({ json: { access: operator, configured: true, keys: [], nextAfter: null } }));
  await page.route(/\/api\/overview(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        total: 0,
        passed: 0,
        failed: 0,
        insufficientEvidence: 0,
        repositoryCount: 0,
        latestCheckedAt: null,
        recentChecks: [],
      },
    }));

  await page.goto("/email-domains");
  await expect(page.getByRole("heading", { level: 1, name: "Email domains" })).toBeVisible();

  await setWindowMarker(page, "menu-link");
  await page.getByRole("button", { name: "Email domains actions", exact: true }).click();
  const setupCheckItem = page
    .getByRole("menuitem", { name: "Open Setup check", exact: true })
    .or(page.getByRole("link", { name: "Open Setup check", exact: true }));
  await expect(setupCheckItem).toBeVisible();
  await setupCheckItem.click();

  await expect(page).toHaveURL(/\/setup-check$/);
  await expect(page.getByRole("heading", { level: 1, name: "Setup check" })).toBeVisible();
  expect(await readWindowMarker(page)).toBe("menu-link");

  // Below 1024 px, the brand heading sits inside the portalled mobile nav drawer.
  if ((page.viewportSize()?.width ?? 1440) < 1024) {
    await page.getByRole("button", { name: "Open navigation", exact: true }).click();
    const navDrawer = page.getByRole("dialog", { name: "Navigation", exact: true });
    const brandLink = navDrawer.getByRole("link", { name: "Open Compliance" });
    await expect(brandLink).toBeVisible();
    await brandLink.click();
    await expect(page).toHaveURL(/\/$/);
    expect(await readWindowMarker(page)).toBe("menu-link");
  }
});

test("toast View link navigates inside the app without reloading", async ({ page }) => {
  await mockSession(page);
  const recordedAt = "2026-12-03T10:00:00Z";
  let active = false;
  const makePack = (): Pack => ({
    origin: "shipped",
    framework: "eu-gdpr",
    edition: "2016-679",
    name: "GDPR",
    sourceNote: "Identifiers only.",
    licenceNote: "Titles are paraphrased.",
    requirementCount: 43,
    mappedRequirementCount: 0,
    active,
    activation: active ? { active: true, recordedByMemberId: operator.memberId, recordedAt } : null,
    recorded: null,
  });

  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, packs: [makePack()], nextBefore: null } }));
  await page.route(/\/api\/framework-packs\/shipped\/[^/]+\/[^/]+\/activation$/, (route) => {
    active = true;
    return route.fulfill({ json: { access: operator, pack: makePack() } });
  });
  await page.route(/\/api\/framework-packs\/shipped\/[^/]+\/[^/]+\/requirements$/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        pack: makePack(),
        counts: { noControl: 43, mapped: 0 },
        requirements: [{ identifier: "ART-32", title: "Security of processing", parent: null, description: null, state: "no_control", controls: [], notAdopted: [] }],
        unmappedCitations: [],
      },
    }));

  await page.goto("/frameworks");
  await page.getByRole("button", { name: "Activate GDPR", exact: true }).click();
  const confirm = page.getByRole("alertdialog", { name: "Activate GDPR?" });
  await confirm.getByRole("button", { name: "Activate framework", exact: true }).click();

  const viewLink = notifications(page).getByRole("link", { name: "View", exact: true });
  await expect(viewLink).toBeVisible();

  await setWindowMarker(page, "toast-link");
  await viewLink.click();

  await expect(page).toHaveURL(/\/frameworks\?pack=shipped%2Feu-gdpr%2F2016-679/);
  expect(await readWindowMarker(page)).toBe("toast-link");
});
