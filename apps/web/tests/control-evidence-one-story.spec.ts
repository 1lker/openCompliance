import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { apiDocument, documentVersion } from "./support/documents";
import { person } from "./support/people";

type Control = components["schemas"]["Control"];
type EvidenceItem = components["schemas"]["EvidenceItem"];

const operator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
};

const baseControl: Control = {
  id: "12",
  title: "Independent approval of production changes",
  objective: "Every change merged to a production branch is approved by someone other than its author before release.",
  scope: "Production repositories",
  ownerMemberId: operator.memberId,
  ownerActive: true,
  owner: person(operator.memberId, "Priya Shah"),
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-03-01",
  reviewIntervalMonths: 12,
  reviewDueOn: "2027-03-01",
  reviewState: "upcoming",
  freshness: { state: "never_provided", date: null },
  createdByMemberId: operator.memberId,
  createdAt: "2026-12-01T09:00:00Z",
  revision: 1,
  revisedByMemberId: operator.memberId,
  revisedBy: person(operator.memberId, "Priya Shah"),
  revisedAt: "2026-12-01T09:00:00Z",
};

const itemBase = {
  revision: 1,
  status: "active" as const,
  notApplicableReason: null,
  interval: null,
  requiredWhen: null,
  rule: null,
  dueOn: null,
  latestDocument: null,
  documentCount: 0,
  latestCheck: null,
  checkCount: 0,
  revisedBy: person(operator.memberId, "Priya Shah"),
  revisedAt: "2026-12-01T09:00:00Z",
};

const digestA = `sha256:${"a".repeat(64)}`;
const digestB = `sha256:${"b".repeat(64)}`;

async function mockBaseControlRoutes(
  page: Page,
  options: {
    getControl?: () => Control;
    getItems?: () => EvidenceItem[];
    getRevisionsStatus?: () => number;
    getSessionStatus?: () => number;
    getPeriods?: () => components["schemas"]["EvidencePeriod"][];
  } = {},
) {
  const getControl = options.getControl ?? (() => baseControl);
  const getItems = options.getItems ?? (() => []);
  const getRevisionsStatus = options.getRevisionsStatus ?? (() => 200);
  const getSessionStatus = options.getSessionStatus ?? (() => 200);
  const getPeriods = options.getPeriods ?? (() => []);

  await page.route("**/api/session", (route) =>
    getSessionStatus() === 200
      ? route.fulfill({ json: operator })
      : route.fulfill({ status: getSessionStatus(), json: { error: "sign_in_required" } }),
  );
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: { access: operator, memberIds: [operator.memberId], nextAfter: null } }),
  );
  await page.route("**/api/controls/12/revisions*", (route) => {
    const status = getRevisionsStatus();
    if (status === 401) {
      return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    }
    if (status === 403) {
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    }
    return route.fulfill({ json: { access: operator, revisions: [getControl()], nextBefore: null } });
  });
  await page.route("**/api/controls/12/evidence-periods*", (route) =>
    route.fulfill({ json: { access: operator, revision: getControl().revision, periods: getPeriods(), nextBefore: null } }),
  );
  await page.route("**/api/controls/12/evidence-items/library-changes*", (route) =>
    route.fulfill({ json: { access: operator, version: 1, changes: [] } }),
  );
  await page.route("**/api/controls/12/evidence-items", (route) =>
    route.request().method() === "GET"
      ? route.fulfill({ json: { access: operator, items: getItems(), nextAfter: null } })
      : route.fallback(),
  );
  await page.route("**/api/controls/12/evidence-links*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/12/evidence-requests*", (route) =>
    route.fulfill({ json: { access: operator, requests: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/12/manual-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/12/document-pins*", (route) =>
    route.fulfill({ json: { access: operator, pins: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/12/prowler-evidence*", (route) =>
    route.fulfill({ json: { access: operator, configuredAccountId: null, evidence: [], nextBefore: null } }),
  );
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
    }),
  );
  await page.route("**/api/controls/12/reviews*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        schedule: {
          intervalMonths: 12,
          dueOn: "2027-03-01",
          state: null,
          revision: 1,
          intervalMonthsMax: 95_676,
        },
        reviews: [],
        nextBefore: null,
      },
    }),
  );
}

test("automated evidence items covered by linked checks are not missing and expose a direct Link check action", async ({ page }) => {
  let currentControl: Control = { ...baseControl, freshness: { state: "current", date: "2026-12-10" } };
  let items: EvidenceItem[] = [
    {
      ...itemBase,
      id: "31",
      libraryItemId: "change-approval/change-approval-check",
      name: "Automated approval check",
      description: "Rule output per merged change.",
      type: "automated",
      cadence: "continuous",
      providingRole: "Engineering",
      need: "required",
      rule: "github.change-approval@1",
      state: "current",
      latestCheck: {
        linkId: "501",
        checkId: "chk-101",
        checkTitle: "Approval check #101",
        result: "passed",
        checkedAt: "2026-12-10T10:00:00Z",
        evidenceRevisionDigest: digestA,
      },
      checkCount: 1,
    },
    {
      ...itemBase,
      id: "32",
      libraryItemId: "change-approval/branch-protection-settings",
      name: "Branch protection settings",
      description: "Branch protection rules on production branches.",
      type: "automated",
      cadence: "continuous",
      providingRole: "Engineering",
      need: "required",
      rule: null,
      state: "missing",
    },
  ];
  const checkLinksPosted: Record<string, unknown>[] = [];
  const checkSummaryResults: (string | null)[] = [];

  await mockBaseControlRoutes(page, {
    getControl: () => currentControl,
    getItems: () => items,
  });
  await page.route("**/api/check-summaries*", (route) => {
    checkSummaryResults.push(new URL(route.request().url()).searchParams.get("result"));
    return route.fulfill({
      json: {
        access: operator,
        checks: [
          {
            id: "chk-na",
            title: "Not applicable check #200",
            repository: "acme/app",
            checkedAt: "2026-12-10T11:00:00Z",
            status: "not_applicable",
          },
          {
            id: "chk-202",
            title: "Branch protection #202",
            repository: "acme/app",
            checkedAt: "2026-12-10T11:30:00Z",
            status: "passed",
          },
        ],
        nextCursor: null,
      },
    });
  });
  await page.route("**/api/checks/chk-202/review", (route) =>
    route.fulfill({
      json: {
        ...operator,
        checkId: "chk-202",
        evidenceRevisionDigest: digestB,
        disposition: "pending_review",
        currentDisposition: null,
        dispositionHistory: [],
        followUps: [],
        evidence: {
          id: "chk-202",
          title: "Branch protection #202",
          description: "Protected branch",
          repository: "acme/app",
          checkedAt: "2026-12-10T11:30:00Z",
          status: "passed",
          rule: "github.branch-protection@1",
          observations: [],
        },
      },
    }),
  );
  let linkAttempt = 0;
  await page.route("**/api/controls/12/evidence-items/32/checks", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    checkLinksPosted.push(body);
    linkAttempt += 1;
    if (linkAttempt === 1) {
      return route.fulfill({ status: 409, json: { error: "evidence_revision_changed" } });
    }
    const updated: EvidenceItem = {
      ...items[1]!,
      state: "current",
      checkCount: 1,
      latestCheck: {
        linkId: "502",
        checkId: "chk-202",
        checkTitle: "Branch protection #202",
        result: "passed",
        checkedAt: "2026-12-10T11:30:00Z",
        evidenceRevisionDigest: digestB,
      },
    };
    items = [items[0]!, updated];
    currentControl = { ...currentControl, freshness: { state: "current", date: "2026-12-10" } };
    return route.fulfill({ status: 201, json: { access: operator, item: updated } });
  });

  await page.goto("/controls/12");
  const region = page.getByRole("region", { name: "Evidence items", exact: true });
  const coveredRow = region.getByRole("listitem").filter({ hasText: "Automated approval check" });
  const uncoveredRow = region.getByRole("listitem").filter({ hasText: "Branch protection settings" });

  // Covered automated item renders its covering check and date, and is not missing.
  await expect(coveredRow.locator('time[datetime="2026-12-10"]')).toBeVisible();
  await expect(coveredRow.locator('time[datetime="2026-12-10T10:00:00Z"]')).toBeVisible();
  await expect(coveredRow.getByText("Missing", { exact: true })).toHaveCount(0);

  // Uncovered automated item exposes a direct visible Link check button without opening an overflow menu.
  const linkCheckBtn = uncoveredRow.getByRole("button", { name: "Link check", exact: true });
  await expect(linkCheckBtn).toBeVisible();
  await linkCheckBtn.click();

  const drawer = page.getByRole("dialog", { name: "Link check", exact: true });
  await expect(drawer).toBeVisible();
  // Not-applicable checks are excluded both by the API result query and by the client guard.
  expect(checkSummaryResults).toEqual(["passed,failed,insufficient_evidence"]);
  await expect(drawer.getByText("Not applicable check #200")).toHaveCount(0);
  await drawer.getByText("Branch protection #202").click();
  // A 409 error clears when going back to choose another check.
  await drawer.getByRole("button", { name: "Link check", exact: true }).click();
  await expect(drawer.getByRole("alert")).toBeVisible();
  await drawer.getByRole("button", { name: "Choose another check", exact: true }).click();
  await expect(drawer.getByRole("alert")).toHaveCount(0);

  await drawer.getByText("Branch protection #202").click();
  await drawer.getByRole("button", { name: "Link check", exact: true }).click();
  await expect(drawer).toHaveCount(0);

  expect(checkLinksPosted).toHaveLength(2);
  expect(checkLinksPosted[1]).toMatchObject({
    checkId: "chk-202",
    evidenceRevisionDigest: digestB,
  });
  await expect(uncoveredRow.locator('time[datetime="2026-12-10"]')).toBeVisible();
  await expect(uncoveredRow.getByText("Missing", { exact: true })).toHaveCount(0);
});

test("an evidence item covered by a pinned document is not missing, exposes a direct Link document button, and refreshes control freshness and periods", async ({ page }) => {
  let currentControl: Control = {
    ...baseControl,
    evidenceCadence: "periodic_manual",
    evidenceInterval: "monthly",
    freshness: { state: "never_provided", date: null },
  };
  let revisionsStatus = 200;
  let sessionStatus = 200;
  let periods: components["schemas"]["EvidencePeriod"][] = [
    {
      start: "2026-12-01",
      end: "2026-12-31",
      state: "open",
      revision: 1,
      evidenceCount: 0,
      otherRevisionEvidence: [],
      request: null,
    },
  ];
  let items: EvidenceItem[] = [
    {
      ...itemBase,
      id: "41",
      libraryItemId: "access-review/access-review-records",
      name: "Completed user access review",
      description: "Signed quarterly access review.",
      type: "recurring",
      cadence: "periodic",
      interval: "quarterly",
      providingRole: "IT",
      need: "required",
      state: "missing",
    },
  ];
  const docLinksPosted: Record<string, unknown>[] = [];

  await mockBaseControlRoutes(page, {
    getControl: () => currentControl,
    getItems: () => items,
    getRevisionsStatus: () => revisionsStatus,
    getSessionStatus: () => sessionStatus,
    getPeriods: () => periods,
  });
  const register = documentVersion({
    version: 1,
    fileName: "access-review.csv",
    contentType: "text/csv",
    sizeBytes: 512,
    digest: digestA,
    uploadedAt: "2026-12-10T09:00:00Z",
    uploadedByMemberId: operator.memberId,
  });
  await page.route(/\/api\/documents(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        documents: [apiDocument("9", "Access review register", register)],
        total: 1,
        nextBefore: null,
        limits: { maxBytes: 8388608, contentTypes: ["text/csv"] },
      },
    }),
  );
  await page.route("**/api/documents/9", (route) =>
    route.fulfill({
      json: {
        access: operator,
        document: apiDocument("9", "Access review register", register),
        nextBefore: null,
        limits: { maxBytes: 8388608, contentTypes: ["text/csv"] },
        versions: [register],
      },
    }),
  );
  await page.route("**/api/controls/12/evidence-items/41/documents", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    docLinksPosted.push(body);
    const updated: EvidenceItem = {
      ...items[0]!,
      state: "current",
      dueOn: "2027-03-10",
      documentCount: docLinksPosted.length,
      latestDocument: {
        documentId: "9",
        title: "Access review register",
        version: 1,
        evidenceOn: "2026-12-10",
      },
    };
    items = [updated];
    currentControl = { ...currentControl, freshness: { state: "current", date: "2026-12-10" } };
    periods = [
      {
        start: "2026-12-01",
        end: "2026-12-31",
        state: "covered",
        revision: 1,
        evidenceCount: 1,
        otherRevisionEvidence: [],
        request: null,
      },
    ];
    return route.fulfill({ status: 201, json: { access: operator, item: updated } });
  });

  await page.goto("/controls/12");
  const facts = page.getByLabel("Control facts");
  const region = page.getByRole("region", { name: "Evidence items", exact: true });
  const periodsRegion = page.getByRole("region", { name: "Evidence periods", exact: true });
  const row = region.getByRole("listitem").filter({ hasText: "Completed user access review" });

  await expect(facts.locator('time[datetime="2026-12-10"]')).toHaveCount(0);
  await expect(periodsRegion.getByText("Not covered yet")).toBeVisible();

  // Visible Link document button directly on the row without opening MoreMenu.
  const linkDocBtn = row.getByRole("button", { name: "Link document", exact: true });
  await expect(linkDocBtn).toBeVisible();
  await linkDocBtn.click();

  const drawer = page.getByRole("dialog", { name: "Link document", exact: true });
  await drawer.getByRole("combobox", { name: "Document" }).click();
  await page.getByRole("option", { name: "Access review register" }).click();
  await drawer.getByLabel("Evidence date").fill("2026-12-10");
  await drawer.getByRole("button", { name: "Link version" }).click();
  await expect(drawer).toHaveCount(0);

  expect(docLinksPosted).toHaveLength(1);
  await expect(row.locator('time[datetime="2026-12-10"]')).toBeVisible();
  await expect(row.getByText("Missing", { exact: true })).toHaveCount(0);
  // Header facts strip and Evidence periods both refresh without reloading.
  await expect(facts.locator('time[datetime="2026-12-10"]')).toBeVisible();
  await expect(periodsRegion.getByText("Covered")).toBeVisible();

  // A 401 on the quiet control refresh after an evidence write routes through session expiry.
  revisionsStatus = 401;
  sessionStatus = 401;
  await linkDocBtn.click();
  const secondDrawer = page.getByRole("dialog", { name: "Link document", exact: true });
  await secondDrawer.getByRole("combobox", { name: "Document" }).click();
  await page.getByRole("option", { name: "Access review register" }).click();
  await secondDrawer.getByLabel("Evidence date").fill("2026-12-10");
  await secondDrawer.getByRole("button", { name: "Link version" }).click();
  await expect(page.getByRole("heading", { name: "Sign in to view controls" })).toBeVisible();
});
