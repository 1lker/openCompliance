import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type { Risk } from "../src/risk-register/transport";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";

type PolicySummary = components["schemas"]["PolicySummary"];
type PolicyRevision = components["schemas"]["PolicyRevision"];
type StatementHeader = components["schemas"]["StatementHeader"];
type CustomCatalogEntry = components["schemas"]["CustomCatalogEntry"];

const operator = {
  workspaceId: "loading-breadcrumbs-fixture",
  memberId: "priya-shah",
  role: "operator",
} satisfies WorkspaceAccess;

const priya = person("priya-shah", "Priya Shah");
const timestamp = "2026-12-03T11:12:13.123456Z";

const policySummary: PolicySummary = {
  id: "49",
  title: "Deployment access policy",
  currentRevision: 1,
  currentState: "in_force",
  latestPublishedRevision: 1,
  lastPublishedAt: timestamp,
  createdAt: timestamp,
  createdByMemberId: priya.id,
  createdBy: priya,
  ownerMemberId: priya.id,
  owner: priya,
  reviewIntervalMonths: 12,
  inForceRevision: 1,
  effectiveFrom: "2026-11-02",
  nextReviewOn: "2027-11-02",
  reviewDue: false,
  retiredAt: null,
};

const policyRevision: PolicyRevision = {
  policyId: "49",
  revision: 1,
  title: policySummary.title,
  state: "in_force",
  change: null,
  content: "Purpose.\n\nAccess is reviewed yearly.",
  createdAt: timestamp,
  createdByMemberId: priya.id,
  createdBy: priya,
  submission: { submittedAt: timestamp, submittedByMemberId: priya.id, submittedBy: priya },
  review: {
    decision: "approved",
    reason: "Approved.",
    reviewedAt: timestamp,
    reviewedByMemberId: priya.id,
    reviewedBy: priya,
    singleOperator: false,
  },
  publication: {
    publishedAt: timestamp,
    publishedByMemberId: priya.id,
    publishedBy: priya,
    effectiveFrom: "2026-11-02",
    nextReviewOn: "2027-11-02",
    supersedesRevision: null,
    approvalRecorded: true,
  },
};

const statement48: StatementHeader = {
  id: "48",
  title: "SOC 2 applicability statement",
  entryCount: 0,
  createdAt: timestamp,
  createdByMemberId: priya.id,
  createdBy: priya,
};

const customRuleEntry: CustomCatalogEntry = {
  rule: {
    id: "backups.restore-tested",
    title: "Backups restore tested",
    description: "Verify periodic backup restore tests.",
    passesWhen: "A restore test passed within the cadence.",
    failsWhen: "A restore test failed.",
    cadenceHours: 168,
    createdAt: timestamp,
    createdBy: priya,
    version: 1,
    retirement: null,
  },
  state: "reported",
  results: { subjects: 1, passed: 1, failed: 0, insufficientEvidence: 0, notApplicable: 0 },
  latestReportedAt: timestamp,
};

const risk29: Risk = {
  id: "29",
  title: "Restore job can miss its window",
  riskStatement: "A stalled job can delay data recovery.",
  ownerMemberId: priya.id,
  ownerActive: true,
  owner: priya,
  scopeEntries: [],
  likelihood: "medium",
  impact: "high",
  treatment: { strategy: "mitigate", rationale: "Run monthly restore drills." },
  exceptions: [],
  acceptance: null,
  ownerAcceptance: null,
  createdAt: timestamp,
  createdByMemberId: priya.id,
  createdBy: priya,
  revision: 1,
  revisedAt: timestamp,
  revisedByMemberId: priya.id,
  revisedBy: priya,
};

const risk32: Risk = {
  ...risk29,
  id: "32",
  title: "Backup encryption key rotation delayed",
};

async function mockBase(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/installation/identity", (route) => route.fulfill({
    json: { access: operator, identity: { mode: "production", collectionPaused: false } },
  }));
  await page.route("**/api/example/roster", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/me/inbox/unread", (route) => route.fulfill({ json: { access: operator, unread: 0 } }));
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, packs: [] } }),
  );
  await page.route(/\/api\/data-subject-requests(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        canReadRequesterDetails: true,
        canManage: true,
        settings: { dueSoonDays: null, retentionDays: null, updatedAt: null },
        counts: { total: 0, open: 0, onTrack: 0, dueSoon: 0, overdue: 0, closedOnTime: 0, closedLate: 0, eligibleForRetention: 0 },
        requests: [],
        total: 0,
        nextBefore: null,
      },
    }),
  );
  await page.route(/\/api\/processing-activities(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        summary: {
          totalActive: 0,
          controllerCount: 0,
          processorCount: 0,
          withoutLegalBasis: 0,
          withoutRetention: 0,
          overdueReview: 0,
          dueSoonReview: 0,
          neverReviewed: 0,
          dpiaRequiredPending: 0,
          dpiaCompleted: 0,
          allActiveReviewedWithinInterval: false,
        },
        activities: [],
        nextBefore: null,
      },
    }),
  );
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: memberPage(operator, [[priya.id, priya.displayName]]) }),
  );
}

test("PolicyLibrary keeps navigation breadcrumbs mounted while a policy record loads so users can return to Policies", async ({ page }) => {
  const unexpectedApiUrls: string[] = [];
  await page.route("**/api/**", (route) => {
    unexpectedApiUrls.push(route.request().url());
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await mockBase(page);
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, policies: [policySummary], nextBefore: null } }),
  );
  await page.route(/\/api\/program\/policies\/required(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, required: [], notAdopted: [], nextAfter: null } }),
  );
  await page.route(/\/api\/program\/policies\/templates(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, licenceNote: "Licence.", sourceNote: "Sources.", templates: [] } }),
  );
  await page.route(/\/api\/starter-controls(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        version: 2,
        name: "Starter controls",
        note: "Starter note.",
        packs: [],
        entries: [],
        mappingUpdates: [],
      },
    }),
  );

  let releaseDetail!: () => void;
  const holdDetail = new Promise<void>((resolve) => { releaseDetail = resolve; });
  await page.route(/\/api\/program\/policies\/49(?:\?|$)/, async (route) => {
    await holdDetail;
    await route.fulfill({
      json: {
        access: operator,
        policy: policySummary,
        currentRevision: policyRevision,
        lastPublishedRevision: policyRevision,
        inForceRevision: policyRevision,
      },
    });
  });

  try {
    await page.goto("/policies");
    await page.getByRole("link", { name: policySummary.title }).click();
    await page.getByRole("dialog", { name: policySummary.title }).getByRole("link", { name: "Open full record", exact: true }).click();

    await expect(page.getByRole("status", { name: "Loading policy" })).toBeVisible();
    const crumbs = page.getByRole("navigation", { name: "Policy navigation" });
    await expect(crumbs).toBeVisible();
    const backLink = crumbs.getByRole("link", { name: "Policies" });
    await expect(backLink).toBeVisible();

    await backLink.click();
    await expect(page.getByRole("heading", { name: "Policies", level: 1, exact: true })).toBeVisible();
    await expect(page.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(0);
    expect(unexpectedApiUrls).toEqual([]);
  } finally {
    releaseDetail();
  }
});

test("StatementDetail keeps navigation breadcrumbs mounted while loading", async ({ page }) => {
  await mockBase(page);
  let releaseDetail!: () => void;
  const holdDetail = new Promise<void>((resolve) => { releaseDetail = resolve; });
  await page.route(/\/api\/program\/applicability-statements\/48(?:\?|$)/, async (route) => {
    await holdDetail;
    await route.fulfill({ json: { access: operator, statement: statement48, entries: [], nextBefore: null } });
  });

  try {
    await page.goto("/applicability-statements?statement=48", { waitUntil: "domcontentloaded" });
    await expect(page.getByRole("status", { name: "Loading applicability statement" })).toBeVisible();
    const crumbs = page.getByRole("navigation", { name: "Statement navigation" });
    await expect(crumbs).toBeVisible();
    await expect(crumbs.getByRole("link", { name: "Applicability statements" })).toHaveAttribute(
      "href",
      "/frameworks?tab=applicability",
    );
  } finally {
    releaseDetail();
  }
});

test("CustomRuleRecord keeps navigation breadcrumbs mounted without a duplicate Tests header while loading", async ({ page }) => {
  await mockBase(page);
  let releaseDetail!: () => void;
  const holdDetail = new Promise<void>((resolve) => { releaseDetail = resolve; });
  await page.route(/\/api\/custom-rules\/backups\.restore-tested(?:\?|$)/, async (route) => {
    await holdDetail;
    await route.fulfill({
      json: { access: operator, entry: customRuleEntry, results: [], nextAfter: null, controls: [] },
    });
  });

  try {
    await page.goto("/tests?custom=backups.restore-tested", { waitUntil: "domcontentloaded" });
    await expect(page.getByRole("status", { name: "Loading custom rule" })).toBeVisible();
    const crumbs = page.getByRole("navigation", { name: "Test navigation" });
    await expect(crumbs).toBeVisible();
    await expect(crumbs.getByRole("link", { name: "Tests" })).toBeVisible();
    await expect(page.getByRole("heading", { level: 1, name: "Tests" })).toHaveCount(0);
  } finally {
    releaseDetail();
  }
});

test("RiskRecordPage keeps breadcrumbs mounted while loading and keeps an open Reassess drawer mounted across refetch", async ({ page }) => {
  await mockBase(page);
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, entries: [], nextBefore: null } }),
  );
  await page.route("**/api/program/risks/29/treatment-controls*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }),
  );
  let releaseDetailFallback!: () => void;
  const holdDetailFallback = new Promise<void>((resolve) => { releaseDetailFallback = resolve; });
  await page.route(/\/api\/program\/risks\/29(?:\?|$)/, async (route) => {
    await holdDetailFallback;
    await route.fulfill({ json: { access: operator, risk: risk29 } });
  });

  let releaseInitialList!: () => void;
  const holdInitialList = new Promise<void>((resolve) => { releaseInitialList = resolve; });
  let listCalls = 0;
  await page.route(/\/api\/program\/risks(?:\?|$)/, async (route) => {
    listCalls += 1;
    if (listCalls === 1) {
      await holdInitialList;
      await route.fulfill({ json: { access: operator, risks: [risk29], nextBefore: null } });
      return;
    }
    await route.fulfill({ json: { access: operator, risks: [risk32], nextBefore: null } });
  });

  try {
    await page.goto("/risk-register?risk=29", { waitUntil: "domcontentloaded" });
    await expect(page.getByRole("status", { name: "Loading risk" })).toBeVisible();
    await expect(page.getByRole("navigation", { name: "Risk navigation" }).getByRole("link", { name: "Risks" })).toBeVisible();

    releaseInitialList();
    await expect(page.getByRole("heading", { level: 1, name: risk29.title })).toBeVisible();

    await page.getByRole("button", { name: "Reassess risk", exact: true }).click();
    const drawer = page.getByRole("dialog", { name: "Reassess risk", exact: true });
    await expect(drawer).toBeVisible();
    const titleField = drawer.getByRole("textbox", { name: /Title/ });
    await titleField.fill("Unsaved draft title");

    // Refetch drops risk 29 from page 1 while its detail read is still pending, making activeRisk undefined briefly.
    const detailRequested = page.waitForRequest(/\/api\/program\/risks\/29(?:\?|$)/);
    await page.evaluate(() => {
      window.dispatchEvent(new Event("visibilitychange"));
    });
    await detailRequested;

    await expect(page.getByRole("status", { name: "Loading risk" })).toBeVisible();
    await expect(drawer).toBeVisible();
    await expect(titleField).toHaveValue("Unsaved draft title");
  } finally {
    releaseInitialList();
    releaseDetailFallback();
  }
});
