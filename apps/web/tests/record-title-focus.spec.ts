import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { mockOperatorWorld, northwindWorld } from "./support/auditTeamMocks";
import { person } from "./support/people";

type Vendor = components["schemas"]["Vendor"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;

const courier: Vendor = {
  id: "12", name: "Courier Mail", service: "Transactional email for receipts", ownerMemberId: "priya-shah", owner: person("priya-shah", "Priya Shah"),
  status: "proposed", dataShared: "personal", processingRole: "subprocessor", country: "Ireland",
  contractReference: null, contractSignedOn: null, dpaReference: null, dpaSignedOn: null, dpaExemptionReason: null,
  tier: "high", tierAnswers: {}, tierAssessedOn: "2026-11-02", lastReviewedOn: null,
  nextReviewOn: null, reviewState: "not_scheduled", certificateState: "no_certificate", certificateName: null,
  certificateExpiresOn: null, approvedOn: null, approvedByMemberId: null, approvedBy: null, approvalConditions: null,
  endedOn: null, dataDisposition: null, dispositionConfirmation: null, change: "tiered", revision: 2,
  legalEntity: null, website: null, trustPageUrl: null, securityPageUrl: null, dpaUrl: null, subprocessorsUrl: null,
  catalogVendorId: null,
  createdAt: "2026-11-02T09:00:00Z", createdByMemberId: "priya-shah", revisedAt: "2026-11-02T09:05:00Z",
  revisedByMemberId: "priya-shah", revisedBy: person("priya-shah", "Priya Shah"),
};

const tiering: components["schemas"]["Tiering"] = {
  formatVersion: 1,
  note: "Proposed defaults awaiting product owner approval.",
  dataShared: { source: "GDPR Art. 28", tiers: { none: "low", internal: "medium", personal: "high", special_category: "high" } },
  questions: [],
  tiers: [],
};

const releases: Control = {
  id: "12",
  title: "Approve production releases",
  objective: "Record a review before production changes are released.",
  scope: "Production repositories",
  ownerMemberId: "priya-shah",
  owner: person("priya-shah", "Priya Shah"),
  ownerActive: true,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-02-12",
  createdByMemberId: "priya-shah",
  createdAt: "2026-12-02T12:00:00Z",
  revision: 1,
  revisedByMemberId: "priya-shah",
  revisedBy: person("priya-shah", "Priya Shah"),
  revisedAt: "2026-12-02T12:00:00Z",
};

async function mockWorkspace(page: Page) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

type RecordKind = {
  name: string;
  list: string;
  record: string;
  title: string;
  setup: (page: Page) => Promise<void>;
  opener: (page: Page) => Locator;
  /** The narrowest viewport width, in CSS px, at which opening the record no longer moves focus to its title. */
  keepsFocusFrom?: number;
};

const kinds: RecordKind[] = [
  {
    name: "vendor",
    list: "/?view=vendors",
    record: "/?view=vendors&vendor=12",
    title: courier.name,
    setup: async (page) => {
      await mockWorkspace(page);
      await page.route(/\/api\/vendors(?:\?|$)/, (route) =>
        route.fulfill({ json: { access: operator, tiering, vendors: [courier], total: 1, nextBefore: null } }));
      await page.route(/\/api\/vendors\/12(?:\?|$)/, (route) =>
        route.fulfill({ json: { access: operator, tiering, vendor: courier, reviews: [], revisions: [courier], revisionsNextBefore: null } }));
    },
    opener: (page) => page.getByRole("link", { name: courier.name }).first(),
  },
  {
    name: "control",
    list: "/controls?peek=control%3A12",
    record: "/?view=controls&control=12&revision=1",
    title: releases.title,
    setup: async (page) => {
      await mockWorkspace(page);
      await page.route(/\/api\/controls(?:\?|$)/, (route) =>
        route.fulfill({ json: { access: operator, controls: [releases], nextBefore: null } }));
      await page.route("**/api/controls/12/revisions*", (route) =>
        route.fulfill({ json: { access: operator, revisions: [releases], nextBefore: null } }));
      await page.route("**/api/controls/12/policies*", (route) =>
        route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
      await page.route("**/api/controls/12/reviews*", (route) => route.fulfill({ json: {
        access: operator, schedule: {
          intervalMonths: null, dueOn: releases.nextReviewOn, state: null, revision: 1, intervalMonthsMax: 95_676,
        },
        reviews: [], nextBefore: null,
      } }));
      await page.route("**/api/controls/12/evidence-items", (route) =>
        route.fulfill({ json: { access: operator, items: [], nextAfter: null } }));
      await page.route("**/api/controls/12/evidence-items/library-changes", (route) =>
        route.fulfill({ json: { access: operator, version: 1, changes: [] } }));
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
      await page.route("**/api/controls/12/prowler-findings*", (route) => {
        const controlId = /\/api\/controls\/([^/]+)\/prowler-findings/.exec(route.request().url())?.[1] ?? "12";
        return route.fulfill({
          json: {
            access: operator, controlId, catalogRuleIds: [],
            summary: { passingCount: 0, failingCount: 0, exceptedCount: 0, insufficientEvidenceCount: 0, notAssessedCount: 0, hasPassingEvidence: false },
            scopeAssessments: [], findings: [], nextAfter: null,
          },
        });
      });
    },
    opener: (page) => page.getByRole("link", { name: "Open full record", exact: true }),
  },
  {
    name: "engagement",
    list: "/?view=engagements",
    record: "/?view=engagements&engagement=eng-1",
    title: "FY2026 SOC 2 Type II",
    setup: (page) => mockOperatorWorld(page, northwindWorld()),
    opener: (page) => page.getByRole("table", { name: "Engagements" }).getByRole("link", { name: "FY2026 SOC 2 Type II", exact: true }),
    // From 640 px the row opens a peek over the list instead of navigating straight to the record page.
    keepsFocusFrom: 640,
  },
];

/** The title is where screen readers land, but it is not a control, so nobody sees a ring on it. */
async function expectTitleFocusedWithoutRing(title: Locator) {
  await expect(title).toBeFocused();
  await expect(title).toHaveCSS("outline-style", "none");
}

/** Focus continues from the title: the next Tab stop is a control, and that control shows its ring. */
async function expectNextTabStopShowsRing(page: Page, title: Locator) {
  await page.keyboard.press("Tab");
  await expect(title).not.toBeFocused();
  const next = page.locator(":focus");
  await expect(next).toBeVisible();
  await expect(next).not.toHaveCSS("outline-style", "none");
}

for (const kind of kinds) {
  test.describe(`a ${kind.name} record's title when it opens`, { tag: kind.keepsFocusFrom !== undefined ? "@narrow" : "@webkit" }, () => {
    test.beforeEach(({ page }) => {
      const width = page.viewportSize()!.width;
      test.skip(kind.keepsFocusFrom !== undefined && width >= kind.keepsFocusFrom, `the ${kind.name} detail keeps focus on its opener at ${width} px`);
    });

    test("takes focus without a ring when opened with the mouse", async ({ page }) => {
      await kind.setup(page);
      await page.goto(kind.list);
      await kind.opener(page).click();
      const title = page.getByRole("heading", { name: kind.title, exact: true });
      await expectTitleFocusedWithoutRing(title);
      await expectNextTabStopShowsRing(page, title);
    });

    test("takes focus without a ring when opened with the keyboard", async ({ page }) => {
      await kind.setup(page);
      await page.goto(kind.list);
      const opener = kind.opener(page);
      await opener.focus();
      await opener.press("Enter");
      const title = page.getByRole("heading", { name: kind.title, exact: true });
      await expectTitleFocusedWithoutRing(title);
      await expectNextTabStopShowsRing(page, title);
    });

    test("takes focus without a ring when the page loads on it from a link", async ({ page }) => {
      await kind.setup(page);
      await page.goto(kind.record);
      const title = page.getByRole("heading", { name: kind.title, exact: true });
      await expectTitleFocusedWithoutRing(title);
      await expectNextTabStopShowsRing(page, title);
    });
  });
}

test("a menu item, which holds tabindex -1 until an arrow key reaches it, keeps its ring", { tag: "@webkit" }, async ({ page }) => {
  const vendor = kinds[0]!;
  await vendor.setup(page);
  await page.goto(vendor.record);
  const more = page.getByRole("button", { name: `More actions for ${courier.name}` });
  await more.focus();
  await page.keyboard.press("Enter");
  const items = page.getByRole("menuitem");
  await expect(items.first()).toBeFocused();
  await expect(items.first()).toHaveAttribute("tabindex", "-1");
  await expect(items.first()).not.toHaveCSS("outline-style", "none");
  await page.keyboard.press("ArrowDown");
  await expect(items.nth(1)).toBeFocused();
  await expect(items.nth(1)).not.toHaveCSS("outline-style", "none");
});
