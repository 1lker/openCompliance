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

  // Covered automated item renders its evidence date and its check count, and is not missing;
  // the check itself is listed under Linked checks.
  await expect(coveredRow.locator('time[datetime="2026-12-10"]')).toBeVisible();
  await expect(coveredRow).toContainText("1 check");
  await expect(coveredRow.getByText("Missing", { exact: true })).toHaveCount(0);

  // Clicking the uncovered automated row opens Link check directly (and MoreMenu carries it too).
  const linkCheckTrigger = uncoveredRow.getByRole("button", { name: /^Branch protection settings/ });
  await expect(linkCheckTrigger).toBeVisible();
  await linkCheckTrigger.click();

  const drawer = page.getByRole("dialog", { name: "Link check", exact: true });
  await expect(drawer).toBeVisible();
  // Not-applicable checks are excluded both by the API result query and by the client guard.
  expect(checkSummaryResults).toEqual(["passed,failed,insufficient_evidence"]);
  await expect(drawer.getByText("Not applicable check #200")).toHaveCount(0);
  await drawer.getByText("Branch protection #202").click();
  // A 409 error clears when going back to choose another check.
  await drawer.getByRole("button", { name: "Link check", exact: true }).click();
  await expect(drawer.getByRole("alert")).toBeVisible();
  await drawer.getByRole("button", { name: "Back", exact: true }).click();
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

  // Clicking the row opens Link document directly without stacked per-row buttons.
  const linkDocTrigger = row.getByRole("button", { name: /^Completed user access review/ });
  await expect(linkDocTrigger).toBeVisible();
  await linkDocTrigger.click();

  const drawer = page.getByRole("dialog", { name: "Link document", exact: true });
  await drawer.getByRole("combobox", { name: "Document" }).click();
  await page.getByRole("option", { name: "Access review register" }).click();
  await drawer.getByLabel("Evidence date").fill("2026-12-10");
  await drawer.getByRole("button", { name: "Link document" }).click();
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
  await linkDocTrigger.click();
  const secondDrawer = page.getByRole("dialog", { name: "Link document", exact: true });
  await secondDrawer.getByRole("combobox", { name: "Document" }).click();
  await page.getByRole("option", { name: "Access review register" }).click();
  await secondDrawer.getByLabel("Evidence date").fill("2026-12-10");
  await secondDrawer.getByRole("button", { name: "Link document" }).click();
  await expect(page.getByRole("heading", { name: "Sign in to view controls" })).toBeVisible();
});

test("uploads a file in place from Evidence items, Pin document, and Evidence periods without leaving the control (IAN-732)", async ({ page }) => {
  const priya = person(operator.memberId, "Priya Shah");
  let currentControl: Control = {
    ...baseControl,
    evidenceCadence: "periodic_manual",
    evidenceInterval: "monthly",
    freshness: { state: "never_provided", date: null },
  };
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
    {
      start: "2026-11-01",
      end: "2026-11-30",
      state: "gap",
      revision: 1,
      evidenceCount: 0,
      otherRevisionEvidence: [],
      request: {
        id: "904",
        submitted: false,
        covered: false,
        overdue: true,
        assignee: priya,
        assigneeActive: true,
        reassignedFrom: null,
        dueOn: "2026-11-15",
      },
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
  let pins: components["schemas"]["DocumentPin"][] = [];
  const uploads: Array<{ title: string | null; classification: string | null; fileName: string | null }> = [];
  const itemLinks: Record<string, unknown>[] = [];
  const pinWrites: Record<string, unknown>[] = [];
  const requestSubmits: Record<string, unknown>[] = [];
  let nextDocId = 51;
  let nextPinId = 81;

  await mockBaseControlRoutes(page, {
    getControl: () => currentControl,
    getItems: () => items,
    getPeriods: () => periods,
  });

  await page.route(/\/api\/documents(?:\?|$)/, (route) => {
    if (route.request().method() === "POST") {
      const url = new URL(route.request().url());
      const title = url.searchParams.get("title") ?? "Uploaded file";
      const fileName = url.searchParams.get("fileName") ?? "evidence.pdf";
      const classification = url.searchParams.get("classification");
      uploads.push({ title, classification, fileName });
      const id = String(nextDocId++);
      const uploaded = documentVersion({
        version: 1,
        digest: digestA,
        sizeBytes: 128,
        contentType: "application/pdf",
        fileName,
        uploadedByMemberId: operator.memberId,
        uploadedAt: "2026-12-10T09:00:00Z",
      });
      const document: components["schemas"]["Document"] = {
        ...apiDocument(id, title, uploaded),
        classification:
          classification === "confidential" || classification === "restricted" ? classification : "internal",
      };
      return route.fulfill({
        status: 201,
        json: {
          access: operator,
          document,
          version: uploaded,
        } satisfies components["schemas"]["DocumentUpload"],
      });
    }
    return route.fulfill({
      json: {
        access: operator,
        documents: [],
        total: 0,
        nextBefore: null,
        limits: { maxBytes: 8388608, contentTypes: ["application/pdf", "text/csv"] },
      },
    });
  });

  await page.route("**/api/controls/12/evidence-items/41/documents", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    itemLinks.push(body);
    const updated: EvidenceItem = {
      ...items[0]!,
      state: "current",
      dueOn: "2027-03-10",
      documentCount: 1,
      latestDocument: {
        documentId: String(body.documentId),
        title: "q4-access-review",
        version: Number(body.version),
        evidenceOn: String(body.evidenceOn),
      },
    };
    items = [updated];
    currentControl = { ...currentControl, freshness: { state: "current", date: String(body.evidenceOn) } };
    return route.fulfill({ status: 201, json: { access: operator, item: updated } });
  });

  await page.route("**/api/controls/12/document-pins*", (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      pinWrites.push(body);
      if (pinWrites.length === 1) currentControl = { ...currentControl, revision: 2 };
      if (body.expectedRevision !== currentControl.revision) {
        return route.fulfill({ status: 409, json: { error: "revision_changed" } });
      }
      const matchingUpload = uploads[pinWrites.length] ?? uploads.at(-1);
      const saved: components["schemas"]["DocumentPin"] = {
        id: String(nextPinId++),
        controlId: "12",
        controlRevision: Number(body.expectedRevision),
        documentId: String(body.documentId),
        documentTitle: matchingUpload?.title ?? "Uploaded document",
        version: Number(body.version),
        latestVersion: Number(body.version),
        newerVersionExists: false,
        digest: digestA,
        fileName: matchingUpload?.fileName ?? "evidence.pdf",
        contentType: "application/pdf",
        sizeBytes: 128,
        uploadedAt: "2026-12-10T09:00:00Z",
        evidenceOn: String(body.evidenceOn),
        pinnedByMemberId: operator.memberId,
        pinnedByName: "Priya Shah",
        pinnedAt: "2026-12-10T09:05:00Z",
      };
      pins = [saved, ...pins];
      if (String(body.evidenceOn) >= "2026-12-01" && String(body.evidenceOn) <= "2026-12-31") {
        periods = [
          { ...periods[0]!, state: "covered", evidenceCount: 1 },
          periods[1]!,
        ];
      }
      return route.fulfill({ status: 201, json: { access: operator, pin: saved } });
    }
    return route.fulfill({ json: { access: operator, pins, nextBefore: null } });
  });

  const openPeriodRequest: components["schemas"]["EvidenceRequest"] = {
    id: "904",
    controlId: "12",
    controlRevision: 1,
    controlTitle: currentControl.title,
    prompt: "Provide November access review approval.",
    assigneeMemberId: operator.memberId,
    assigneeActive: true,
    assignee: priya,
    dueOn: "2026-11-15",
    requestedAt: "2026-11-01T09:00:00Z",
    requestedByMemberId: operator.memberId,
    requestedBy: priya,
    status: "open",
    overdue: true,
    submission: null,
    period: { start: "2026-11-01", end: "2026-11-30", reassignedFromMemberId: null, covered: false },
    history: [],
    reassignments: [],
    dueDateChanges: [],
  };
  await page.route("**/api/controls/12/evidence-requests/904", (route) =>
    route.fulfill({ json: { access: operator, request: openPeriodRequest } }),
  );
  await page.route("**/api/controls/12/evidence-requests/904/documents*", (route) =>
    route.fulfill({
      status: 201,
      json: { access: operator, document: { id: "99" }, version: { version: 1 } },
    }),
  );
  await page.route("**/api/controls/12/evidence-requests/904/submit", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    requestSubmits.push(body);
    periods = [
      periods[0]!,
      { ...periods[1]!, request: { ...periods[1]!.request!, submitted: true, overdue: false } },
    ];
    return route.fulfill({
      status: 201,
      json: {
        access: operator,
        request: {
          ...openPeriodRequest,
          status: "submitted",
          overdue: false,
          submission: {
            attempt: 1,
            submittedAt: "2026-12-10T09:10:00Z",
            submittedByMemberId: operator.memberId,
            submittedBy: priya,
            manualEvidenceId: null,
            evidence: {
              controlRevision: 1,
              title: "november-period",
              documentReference: "doc-99-v1",
              documentDigest: digestA,
              evidenceOn: "2026-11-12",
              coversFrom: "2026-11-01",
              coversTo: "2026-11-30",
              validUntil: null,
              recordedAt: "2026-12-10T09:10:00Z",
            },
            document: {
              documentId: "99",
              version: 1,
              digest: digestA,
              fileName: "november-period.pdf",
              contentType: "application/pdf",
              sizeBytes: 64,
            },
          },
        },
      },
    });
  });

  const pdfPayload = {
    name: "q4-access-review.pdf",
    mimeType: "application/pdf",
    buffer: Buffer.from("%PDF-1.7\n%%EOF\n"),
  };

  await page.goto("/controls/12");

  // 1. Evidence items -> Link document -> Upload a file in place.
  const itemsRegion = page.getByRole("region", { name: "Evidence items", exact: true });
  const itemRow = itemsRegion.getByRole("listitem").filter({ hasText: "Completed user access review" });
  await itemRow.getByRole("button", { name: /^Completed user access review/ }).click();
  const linkDrawer = page.getByRole("dialog", { name: "Link document", exact: true });
  await expect(linkDrawer).toBeVisible();
  const uploadRadio = linkDrawer.getByRole("radio", { name: "Upload a file" });
  await expect(uploadRadio).toBeVisible();
  await uploadRadio.check();
  await linkDrawer.locator('input[type="file"]').setInputFiles(pdfPayload);
  await expect(linkDrawer.getByLabel("Title")).toHaveValue("q4-access-review");
  await linkDrawer.getByLabel("Evidence date").fill("2026-12-10");
  await linkDrawer.getByRole("button", { name: "Upload and link", exact: true }).click();
  await expect(linkDrawer).toHaveCount(0);
  expect(itemLinks).toEqual([expect.objectContaining({ documentId: "51", version: 1, evidenceOn: "2026-12-10" })]);
  await expect(itemRow.getByText(/^Current/)).toBeVisible();

  // 2. Pin document -> Upload a file in place.
  await itemsRegion.getByRole("button", { name: "Add evidence", exact: true }).click();
  await page.getByRole("menuitem", { name: "Pin document", exact: true }).click();
  const pinDrawer = page.getByRole("dialog", { name: "Pin document", exact: true });
  await expect(pinDrawer).toBeVisible();
  await pinDrawer.getByRole("radio", { name: "Upload a file" }).check();
  await pinDrawer.locator('input[type="file"]').setInputFiles({ ...pdfPayload, name: "firewall-ruleset.pdf" });
  await pinDrawer.getByLabel("Evidence date").fill("2026-11-28");
  // The control changes before the pin lands: the upload is kept and a retry pins it to the current revision.
  await pinDrawer.getByRole("button", { name: "Upload and pin", exact: true }).click();
  await expect(pinDrawer.locator('[role="alert"]:not([data-astryx-modal-live-region])').filter({ hasText: /\S/ })).toBeVisible();
  await pinDrawer.getByRole("button", { name: "Upload and pin", exact: true }).click();
  await expect(pinDrawer).toHaveCount(0);
  expect(uploads).toHaveLength(2);
  expect(pinWrites[1]).toEqual(expect.objectContaining({ documentId: "52", version: 1, evidenceOn: "2026-11-28", expectedRevision: 2 }));
  await expect(page.getByLabel("Control facts")).toContainText("Revision 2");
  const pinnedRegion = page.getByRole("region", { name: "Pinned documents", exact: true });
  await expect(pinnedRegion).toContainText("firewall-ruleset");

  // 3a. Evidence periods -> uncovered period with no open request uploads and pins directly.
  const periodsRegion = page.getByRole("region", { name: "Evidence periods", exact: true });
  const decRow = periodsRegion.getByRole("row").filter({ hasText: "1 Dec 2026" });
  const uploadPeriodBtn = decRow.getByRole("button", { name: "Upload evidence", exact: true });
  await expect(uploadPeriodBtn).toBeVisible();
  await uploadPeriodBtn.click();
  const periodPinDrawer = page.getByRole("dialog", { name: "Upload evidence", exact: true });
  await expect(periodPinDrawer).toBeVisible();
  await periodPinDrawer.locator('input[type="file"]').setInputFiles({ ...pdfPayload, name: "december-period.pdf" });
  await periodPinDrawer.getByLabel("Evidence date").fill("2026-12-12");
  await periodPinDrawer.getByRole("button", { name: "Upload and pin", exact: true }).click();
  await expect(periodPinDrawer).toHaveCount(0);
  await expect(decRow.getByText("Covered")).toBeVisible();

  // 3b. Evidence periods -> uncovered period with an open request assigned to the user submits directly.
  const novRow = periodsRegion.getByRole("row").filter({ hasText: "1 Nov 2026" });
  const submitPeriodBtn = novRow.getByRole("button", { name: "Submit evidence", exact: true });
  await expect(submitPeriodBtn).toBeVisible();
  await submitPeriodBtn.click();
  const submitDrawer = page.getByRole("dialog", { name: "Submit evidence", exact: true });
  await expect(submitDrawer).toBeVisible();
  await submitDrawer.locator('input[type="file"]').setInputFiles({ ...pdfPayload, name: "november-period.pdf" });
  await submitDrawer.getByLabel("Evidence date").fill("2026-11-12");
  await submitDrawer.getByRole("button", { name: "Submit evidence", exact: true }).click();
  await expect(submitDrawer).toHaveCount(0);
  expect(requestSubmits).toHaveLength(1);
  await expect(novRow.getByText("Submitted")).toBeVisible();
  await expect(page).toHaveURL(/\/controls\/12$/);
});

test("a link refused after an upload keeps the uploaded file, and Retry links it under a new request ID without uploading again (IAN-779)", async ({ page }) => {
  const item: EvidenceItem = {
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
  };
  let items = [item];
  const uploads: string[] = [];
  const links: Record<string, unknown>[] = [];
  await mockBaseControlRoutes(page, { getItems: () => items });
  await page.route(/\/api\/documents(?:\?|$)/, (route) => {
    if (route.request().method() !== "POST") {
      return route.fulfill({
        json: { access: operator, documents: [], total: 0, nextBefore: null,
          limits: { maxBytes: 8388608, contentTypes: ["application/pdf"] } },
      });
    }
    const fileName = new URL(route.request().url()).searchParams.get("fileName") ?? "evidence.pdf";
    uploads.push(fileName);
    const uploaded = documentVersion({
      version: 1, digest: digestA, sizeBytes: 128, contentType: "application/pdf", fileName,
      uploadedByMemberId: operator.memberId, uploadedAt: "2026-12-10T09:00:00Z",
    });
    return route.fulfill({
      status: 201,
      json: { access: operator, document: apiDocument("51", "q4-access-review", uploaded), version: uploaded },
    });
  });
  await page.route("**/api/controls/12/evidence-items/41/documents", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    links.push(body);
    if (links.length === 1) return route.fulfill({ status: 409, json: { error: "request_id_reused" } });
    const linked: EvidenceItem = {
      ...item, state: "current", dueOn: "2027-03-10", documentCount: 1,
      latestDocument: { documentId: "51", title: "q4-access-review", version: 1, evidenceOn: String(body.evidenceOn) },
    };
    items = [linked];
    return route.fulfill({ status: 201, json: { access: operator, item: linked } });
  });

  await page.goto("/controls/12");
  const row = page.getByRole("region", { name: "Evidence items", exact: true })
    .getByRole("listitem").filter({ hasText: item.name });
  await row.getByRole("button", { name: new RegExp(`^${item.name}`) }).click();
  const drawer = page.getByRole("dialog", { name: "Link document", exact: true });
  await drawer.getByRole("radio", { name: "Upload a file" }).check();
  await drawer.locator('input[type="file"]').setInputFiles({
    name: "q4-access-review.pdf", mimeType: "application/pdf", buffer: Buffer.from("%PDF-1.7\n%%EOF\n"),
  });
  await drawer.getByLabel("Evidence date").fill("2026-12-10");
  await drawer.getByRole("button", { name: "Upload and link", exact: true }).click();
  // The refusal is shown where the file is: the drawer stays open, holding what it uploaded.
  await expect(drawer.locator('[role="alert"]:not([data-astryx-modal-live-region])').filter({ hasText: /\S/ })).toBeVisible();
  expect(uploads).toHaveLength(1);

  await drawer.getByRole("button", { name: "Upload and link", exact: true }).click();
  await expect(drawer).toHaveCount(0);
  await expect(row.getByText(/^Current/)).toBeVisible();
  expect(uploads).toHaveLength(1);
  expect(links).toEqual([
    expect.objectContaining({ documentId: "51", version: 1, evidenceOn: "2026-12-10" }),
    expect.objectContaining({ documentId: "51", version: 1, evidenceOn: "2026-12-10" }),
  ]);
  expect(links[1]!.requestId).not.toBe(links[0]!.requestId);
});

test("Pin document retries a failed version read in place, and a pin the server refuses goes to the session check with the drawer kept (IAN-781)", async ({ page }) => {
  await mockBaseControlRoutes(page, {
    getItems: () => [{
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
    }],
  });
  let sessionReads = 0;
  await page.route("**/api/session", (route) => {
    sessionReads += 1;
    return route.fulfill({ json: operator });
  });
  const register = documentVersion({
    version: 1, fileName: "access-review.csv", contentType: "text/csv", sizeBytes: 512, digest: digestA,
    uploadedAt: "2026-12-10T09:00:00Z", uploadedByMemberId: operator.memberId,
  });
  const limits = { maxBytes: 8388608, contentTypes: ["text/csv"] };
  await page.route(/\/api\/documents(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, documents: [apiDocument("9", "Access review register", register)], total: 1, nextBefore: null, limits },
  }));
  let versionReads = 0;
  await page.route("**/api/documents/9", (route) => {
    versionReads += 1;
    if (versionReads === 1) return route.fulfill({ status: 500, json: { error: "database_unavailable" } });
    return route.fulfill({
      json: { access: operator, document: apiDocument("9", "Access review register", register), nextBefore: null, limits, versions: [register] },
    });
  });
  const pinWrites: Record<string, unknown>[] = [];
  await page.route("**/api/controls/12/document-pins*", (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    pinWrites.push(route.request().postDataJSON() as Record<string, unknown>);
    return route.fulfill({ status: 403, json: { error: "session_binding_mismatch" } });
  });

  await page.goto("/controls/12");
  await page.getByRole("region", { name: "Evidence items", exact: true }).getByRole("button", { name: "Add evidence", exact: true }).click();
  await page.getByRole("menuitem", { name: "Pin document", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Pin document", exact: true });
  await drawer.getByRole("combobox", { name: "Document" }).click();
  await page.getByRole("option", { name: "Access review register" }).click();
  const versions = drawer.getByRole("combobox", { name: "Version" });
  await drawer.getByRole("button", { name: "Retry" }).click();
  await expect(versions).toContainText("Version 1");
  expect(versionReads).toBe(2);

  await drawer.getByLabel("Evidence date").fill("2026-12-10");
  const readsBeforePin = sessionReads;
  await drawer.getByRole("button", { name: "Pin document", exact: true }).click();
  // The refusal is the session's to explain: it reads the session again, as for every refused write, and the drawer
  // keeps the chosen version while it does.
  await expect.poll(() => sessionReads).toBeGreaterThan(readsBeforePin);
  await expect(drawer.locator('[role="alert"]:not([data-astryx-modal-live-region])').filter({ hasText: /\S/ })).toBeVisible();
  await expect(versions).toContainText("Version 1");
  expect(pinWrites).toEqual([expect.objectContaining({ documentId: "9", version: 1, evidenceOn: "2026-12-10" })]);
});

test("a document pinned for a period closes that period's open request in Evidence requests without a reload (IAN-782)", async ({ page }) => {
  const daniel = person("daniel-kim", "Daniel Kim");
  const control: Control = {
    ...baseControl,
    evidenceCadence: "periodic_manual",
    evidenceInterval: "monthly",
  };
  let covered = false;
  const request = (): components["schemas"]["EvidenceRequest"] => ({
    id: "904",
    controlId: "12",
    controlRevision: 1,
    controlTitle: control.title,
    prompt: "Provide November access review approval.",
    assigneeMemberId: daniel.id,
    assigneeActive: true,
    assignee: daniel,
    dueOn: "2026-11-15",
    requestedAt: "2026-11-01T09:00:00Z",
    requestedByMemberId: operator.memberId,
    requestedBy: person(operator.memberId, "Priya Shah"),
    status: "open",
    overdue: !covered,
    submission: null,
    period: { start: "2026-11-01", end: "2026-11-30", reassignedFromMemberId: null, covered },
    history: [],
    reassignments: [],
    dueDateChanges: [],
  });
  const periods = (): components["schemas"]["EvidencePeriod"][] => [{
    start: "2026-11-01",
    end: "2026-11-30",
    state: covered ? "covered" : "gap",
    revision: 1,
    evidenceCount: covered ? 1 : 0,
    otherRevisionEvidence: [],
    request: {
      id: "904", submitted: false, covered, overdue: !covered, assignee: daniel, assigneeActive: true,
      reassignedFrom: null, dueOn: "2026-11-15",
    },
  }];
  const pinWrites: Record<string, unknown>[] = [];
  await mockBaseControlRoutes(page, { getControl: () => control, getPeriods: periods });
  await page.route("**/api/controls/12/evidence-requests*", (route) =>
    route.fulfill({ json: { access: operator, requests: [request()], nextBefore: null } }));
  await page.route(/\/api\/documents(?:\?|$)/, (route) => {
    if (route.request().method() !== "POST") {
      return route.fulfill({
        json: { access: operator, documents: [], total: 0, nextBefore: null,
          limits: { maxBytes: 8388608, contentTypes: ["application/pdf"] } },
      });
    }
    const uploaded = documentVersion({
      version: 1, digest: digestA, sizeBytes: 128, contentType: "application/pdf", fileName: "november-access-review.pdf",
      uploadedByMemberId: operator.memberId, uploadedAt: "2026-12-10T09:00:00Z",
    });
    return route.fulfill({
      status: 201,
      json: { access: operator, document: apiDocument("51", "november-access-review", uploaded), version: uploaded },
    });
  });
  await page.route("**/api/controls/12/document-pins*", (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    const body = route.request().postDataJSON() as Record<string, unknown>;
    pinWrites.push(body);
    covered = true;
    const saved: components["schemas"]["DocumentPin"] = {
      id: "81",
      controlId: "12",
      controlRevision: 1,
      documentId: "51",
      documentTitle: "november-access-review",
      version: 1,
      latestVersion: 1,
      newerVersionExists: false,
      digest: digestA,
      fileName: "november-access-review.pdf",
      contentType: "application/pdf",
      sizeBytes: 128,
      uploadedAt: "2026-12-10T09:00:00Z",
      evidenceOn: String(body.evidenceOn),
      pinnedByMemberId: operator.memberId,
      pinnedByName: "Priya Shah",
      pinnedAt: "2026-12-10T09:05:00Z",
    };
    return route.fulfill({ status: 201, json: { access: operator, pin: saved } });
  });

  await page.goto("/controls/12");
  const requests = page.getByRole("region", { name: "Evidence requests", exact: true });
  const row = requests.getByRole("listitem").filter({ hasText: request().prompt });
  const rowActions = row.getByRole("button", { name: `More actions for ${request().prompt}`, exact: true });
  await expect(row).toContainText("Overdue");
  await expect(rowActions).toBeVisible();

  // Evidence another member adds for the period answers the request: its row stops asking, with no reload.
  const periodsRegion = page.getByRole("region", { name: "Evidence periods", exact: true });
  await periodsRegion.getByRole("row").filter({ hasText: "1 Nov 2026" }).getByRole("button", { name: "Upload evidence", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Upload evidence", exact: true });
  await drawer.locator('input[type="file"]').setInputFiles({
    name: "november-access-review.pdf", mimeType: "application/pdf", buffer: Buffer.from("%PDF-1.7\n%%EOF\n"),
  });
  await drawer.getByLabel("Evidence date").fill("2026-11-12");
  await drawer.getByRole("button", { name: "Upload and pin", exact: true }).click();
  await expect(drawer).toHaveCount(0);
  expect(pinWrites).toEqual([expect.objectContaining({ documentId: "51", version: 1, evidenceOn: "2026-11-12" })]);
  await expect(periodsRegion.getByRole("row").filter({ hasText: "1 Nov 2026" })).toContainText("Covered");
  await expect(row).toContainText("Covered by other evidence");
  await expect(row).not.toContainText("Overdue");
  await expect(rowActions).toHaveCount(0);
});
