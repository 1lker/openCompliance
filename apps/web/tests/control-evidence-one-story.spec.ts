import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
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
    catalogRuleIds?: string[];
    requests?: components["schemas"]["EvidenceRequest"][];
  } = {},
) {
  const getControl = options.getControl ?? (() => baseControl);
  const getItems = options.getItems ?? (() => []);
  const catalogRuleIds = options.catalogRuleIds ?? [];
  const requests = options.requests ?? [];

  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: { access: operator, memberIds: [operator.memberId], nextAfter: null } }),
  );
  await page.route("**/api/controls/12/revisions*", (route) =>
    route.fulfill({ json: { access: operator, revisions: [getControl()], nextBefore: null } }),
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
    route.fulfill({ json: { access: operator, requests, nextBefore: null } }),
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
        catalogRuleIds,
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

  await mockBaseControlRoutes(page, {
    getControl: () => currentControl,
    getItems: () => items,
  });
  await page.route("**/api/check-summaries*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        checks: [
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
    }),
  );
  await page.route("**/api/checks/chk-202/review", (route) =>
    route.fulfill({
      json: {
        access: operator,
        evidenceRevisionDigest: digestB,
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
        disposition: null,
        followUps: [],
      },
    }),
  );
  await page.route("**/api/controls/12/evidence-items/32/checks", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    checkLinksPosted.push(body);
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
  await drawer.getByText("Branch protection #202").click();
  await drawer.getByRole("button", { name: "Link check", exact: true }).click();
  await expect(drawer).toHaveCount(0);

  expect(checkLinksPosted).toHaveLength(1);
  expect(checkLinksPosted[0]).toMatchObject({
    checkId: "chk-202",
    evidenceRevisionDigest: digestB,
  });
  await expect(uncoveredRow.locator('time[datetime="2026-12-10"]')).toBeVisible();
  await expect(uncoveredRow.getByText("Missing", { exact: true })).toHaveCount(0);
});

test("an evidence item covered by a pinned document is not missing, exposes a direct Link document button, and refreshes control freshness", async ({ page }) => {
  let currentControl: Control = { ...baseControl, freshness: { state: "never_provided", date: null } };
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
  });
  await page.route("**/api/documents?*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        documents: [
          {
            id: "9",
            title: "Access review register",
            classification: "confidential",
            ownerMemberId: operator.memberId,
            owner: person(operator.memberId, "Priya Shah"),
            latestVersion: 1,
            latestFileName: "access-review.csv",
            latestContentType: "text/csv",
            latestSizeBytes: 512,
            latestUploadedAt: "2026-12-10T09:00:00Z",
            latestDigest: digestA,
            createdAt: "2026-12-10T09:00:00Z",
            createdByMemberId: operator.memberId,
          },
        ],
        nextBefore: null,
      },
    }),
  );
  await page.route("**/api/documents/9", (route) =>
    route.fulfill({
      json: {
        access: operator,
        document: {
          id: "9",
          title: "Access review register",
          classification: "confidential",
          ownerMemberId: operator.memberId,
          owner: person(operator.memberId, "Priya Shah"),
          createdAt: "2026-12-10T09:00:00Z",
          createdByMemberId: operator.memberId,
        },
        versions: [
          {
            version: 1,
            fileName: "access-review.csv",
            contentType: "text/csv",
            sizeBytes: 512,
            digest: digestA,
            uploadedAt: "2026-12-10T09:00:00Z",
            uploadedByMemberId: operator.memberId,
            uploadedBy: person(operator.memberId, "Priya Shah"),
          },
        ],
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
      documentCount: 1,
      latestDocument: {
        documentId: "9",
        title: "Access review register",
        version: 1,
        evidenceOn: "2026-12-10",
      },
    };
    items = [updated];
    currentControl = { ...currentControl, freshness: { state: "current", date: "2026-12-10" } };
    return route.fulfill({ status: 201, json: { access: operator, item: updated } });
  });

  await page.goto("/controls/12");
  const facts = page.getByLabel("Control facts");
  const region = page.getByRole("region", { name: "Evidence items", exact: true });
  const row = region.getByRole("listitem").filter({ hasText: "Completed user access review" });

  await expect(facts.locator('time[datetime="2026-12-10"]')).toHaveCount(0);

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
  // Header facts strip refreshes to match the newly pinned document evidence date.
  await expect(facts.locator('time[datetime="2026-12-10"]')).toBeVisible();
});

test("Prowler scanner results are hidden without AWS scope and shown cleanly with AWS scope", async ({ page }) => {
  let catalogRuleIds: string[] = [];
  await mockBaseControlRoutes(page, {
    catalogRuleIds: [],
  });
  await page.unroute("**/api/controls/12/prowler-findings*");
  await page.route("**/api/controls/12/prowler-findings*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        controlId: "12",
        catalogRuleIds,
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

  // 1. Without AWS scope, the entire Prowler region is absent.
  await page.goto("/controls/12");
  await expect(page.getByRole("region", { name: "Pinned documents", exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "Prowler scanner results", exact: true })).toHaveCount(0);

  // 2. With AWS scope and no imported scan yet, Prowler shows with a single scans link and no zero-count summary or filter.
  catalogRuleIds = ["aws-root-mfa"];
  await page.reload();
  const prowler = page.getByRole("region", { name: "Prowler scanner results", exact: true });
  await expect(prowler).toBeVisible();
  await expect(prowler.locator('a[href="/prowler-scans"]')).toHaveCount(1);
  await expect(prowler.locator("dl")).toHaveCount(0);
  await expect(prowler.getByRole("combobox")).toHaveCount(0);
});

test("evidence request rows do not repeat the control title", async ({ page }) => {
  await mockBaseControlRoutes(page, {
    requests: [
      {
        id: "77",
        controlId: "12",
        controlRevision: 1,
        controlTitle: baseControl.title,
        prompt: "Export the approval history for merged production pull requests.",
        assigneeMemberId: operator.memberId,
        assigneeActive: true,
        assignee: person(operator.memberId, "Priya Shah"),
        dueOn: "2026-12-20",
        status: "open",
        overdue: false,
        requestedByMemberId: operator.memberId,
        requestedBy: person(operator.memberId, "Priya Shah"),
        requestedAt: "2026-12-10T09:00:00Z",
        attempt: 1,
        submission: null,
        review: null,
        followsUpOn: null,
        period: null,
      },
    ],
  });

  await page.goto("/controls/12");
  const requests = page.getByRole("region", { name: "Evidence requests", exact: true });
  await expect(requests.getByText("Export the approval history for merged production pull requests.")).toBeVisible();
  await expect(requests.getByText(baseControl.title, { exact: true })).toHaveCount(0);
});

test("Details omits repeated header fields and promotes Set review interval to a direct button", async ({ page }) => {
  await mockBaseControlRoutes(page);

  await page.goto("/controls/12?tab=details");

  const definition = page.getByRole("region", { name: "Definition", exact: true });
  await expect(definition).toBeVisible();
  await expect(definition.getByText(baseControl.scope)).toBeVisible();
  await expect(definition.getByText(baseControl.objective)).toHaveCount(0);
  await expect(definition.locator("time")).toHaveCount(0);

  const reviews = page.getByRole("region", { name: "Reviews", exact: true });
  await expect(reviews).toBeVisible();
  await expect(reviews.locator("dl dt")).toHaveCount(1);
  await expect(reviews.locator('dl time[datetime="2027-03-01"]')).toHaveCount(0);
  await expect(reviews.getByRole("button", { name: "More review actions" })).toHaveCount(0);

  const intervalButton = reviews.getByRole("button", { name: "Set review interval", exact: true });
  await expect(intervalButton).toBeVisible();
  await expect(reviews.getByRole("button", { name: "Record review", exact: true })).toBeVisible();
  await intervalButton.click();

  const dialog = page.getByRole("dialog", { name: "Set review interval" });
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await expect(intervalButton).toBeFocused();
});
