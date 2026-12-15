import { expect, test, type Page, type Route } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { AuditRequest, AuditRequestAnswer, AuditRequestDetail } from "../src/audit-engagements/requestsTransport";
import { releasedTeam } from "./support/auditTeam";
import { routeContinuity } from "./support/engagementAssurance";
import { person } from "./support/people";

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "daniel-okafor", role: "reviewer" } satisfies WorkspaceAccess;
const priya = person("priya-shah", "Priya Shah");
const daniel = person("daniel-okafor", "Daniel Okafor");

const engagement = {
  id: "eng-1",
  workspaceId: operator.workspaceId,
  title: "FY2026 SOC 2 Type II",
  ...releasedTeam,
  assuranceType: "soc2_type2" as const,
  periodFrom: "2026-01-01",
  periodUntil: "2026-12-31",
  periodState: "in_progress" as const,
  auditorFirm: "Halden & Partners LLP",
  frameworkPack: { origin: "shipped" as const, framework: "aicpa-soc2-security", edition: "2017", name: "SOC 2 Security" },
  createdByMemberId: operator.memberId,
  createdBy: priya,
  createdAt: "2026-11-01T09:00:00Z",
  revokedAt: null,
  revokedByMemberId: null,
};

function request(overrides: Partial<AuditRequest> = {}): AuditRequest {
  return {
    id: "31",
    number: 1,
    title: "Access review evidence for Q3",
    detail: "The signed-off quarterly access review for production.",
    controlId: null,
    controlTitle: null,
    populationId: null,
    sampleOrdinal: null,
    sampleLabel: null,
    auditorDueOn: "2026-11-20",
    dueState: "overdue",
    owner: null,
    internalDueOn: null,
    internalDueState: "none",
    state: "open",
    importKey: null,
    requestedBy: daniel,
    requestedByRole: "reviewer",
    requestedAt: "2026-11-10T09:00:00Z",
    stateChangedAt: "2026-11-10T09:00:00Z",
    messageCount: 0,
    sentAnswers: 0,
    ...overrides,
  };
}

function answer(overrides: Partial<AuditRequestAnswer> = {}): AuditRequestAnswer {
  return {
    id: "51",
    note: "The Q3 review was signed off on 2 October.",
    sourceReference: "https://tickets.example.com/SEC-412",
    attachment: null,
    preparedBy: priya,
    preparedAt: "2026-11-12T09:00:00Z",
    discardedAt: null,
    sentBy: null,
    sentAt: null,
    singleOperator: false,
    decision: null,
    decisionReason: null,
    decidedBy: null,
    decidedAt: null,
    ...overrides,
  };
}

async function routeEngagement(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await routeContinuity(page, access);
  await page.route(/\/api\/audit-engagements(?:\?|$)/, (route) => route.fulfill({
    json: { access, engagements: [engagement], nextAfter: null },
  }));
  await page.route("**/api/audit-engagements/eng-1", (route) => route.fulfill({
    json: { access, engagement, reviewers: [], selections: [], reviewSummary: { accepted: 0, waitingForReview: 0, flagged: 0 } },
  }));
  await page.route("**/api/audit-engagements/eng-1/feedback*", (route) => route.fulfill({
    json: { access, entries: [], nextBefore: null },
  }));
  await page.route(/\/api\/evidence-documents(?:\?|$)/, (route) => route.fulfill({
    json: { access, documents: [], nextBefore: null },
  }));
}

test("the operator imports the auditor's list, prepares an answer and sends it as the only operator", async ({ page }) => {
  await routeEngagement(page, operator);
  let requests: AuditRequest[] = [];
  const first = () => requests[0] ?? request();
  let current: AuditRequestDetail | null = null;
  const imported: unknown[] = [];
  const sent: unknown[] = [];
  await page.route(/\/api\/audit-engagements\/eng-1\/requests(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, requests },
  }));
  await page.route("**/api/audit-engagements/eng-1/requests/import", async (route: Route) => {
    imported.push(route.request().postDataJSON());
    requests = [
      request({ importKey: "PBC-1", requestedBy: priya, requestedByRole: "operator" }),
      request({ id: "32", number: 2, title: "Change policy", dueState: "none", auditorDueOn: null, importKey: "PBC-2" }),
    ];
    await route.fulfill({ json: { access: operator, created: 2, skipped: 0 } });
  });
  await page.route(/\/api\/audit-engagements\/eng-1\/requests\/31(?:\?|$)/, (route) => route.fulfill({
    json: current ?? { access: operator, request: first(), answers: [], messages: [] },
  }));
  await page.route("**/api/audit-engagements/eng-1/requests/31/answers", async (route: Route) => {
    current = {
      access: operator,
      request: { ...first(), state: "in_review" },
      answers: [answer()],
      messages: [],
    };
    await route.fulfill({ json: current });
  });
  await page.route("**/api/audit-engagements/eng-1/requests/31/answers/51/send", async (route: Route) => {
    sent.push(route.request().postDataJSON());
    current = {
      access: operator,
      request: { ...first(), state: "submitted", sentAnswers: 1, dueState: "none" },
      answers: [answer({ sentBy: priya, sentAt: "2026-11-12T10:00:00Z", singleOperator: true })],
      messages: [],
    };
    await route.fulfill({ json: current });
  });

  await page.goto("/audit-engagements?engagement=eng-1&section=requests");
  const region = page.getByRole("region", { name: "Requests" });
  await expect(region.getByText("No requests yet")).toBeVisible();

  await region.getByRole("button", { name: "Import list" }).click();
  const importing = page.getByRole("dialog", { name: "Import request list" });
  await importing.locator("input[type=file]").setInputFiles({
    name: "pbc.csv",
    mimeType: "text/csv",
    buffer: Buffer.from("key,title,detail,due\nPBC-1,Access review evidence for Q3,\"Signed, dated\",2026-11-20\nPBC-2,Change policy,,\n"),
  });
  await expect(importing.getByText("2 requests to import")).toBeVisible();
  await importing.getByRole("button", { name: "Import 2 requests" }).click();
  expect(imported).toEqual([{
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    rows: [
      { key: "PBC-1", title: "Access review evidence for Q3", detail: "Signed, dated", auditorDueOn: "2026-11-20" },
      { key: "PBC-2", title: "Change policy" },
    ],
  }]);
  await expect(region.getByText("1 overdue request")).toBeVisible();

  await region.getByRole("button", { name: "Open R-1 Access review evidence for Q3" }).click();
  const panel = page.getByRole("dialog", { name: "R-1 Access review evidence for Q3" });
  await panel.getByRole("button", { name: "Prepare answer" }).click();
  const answering = page.getByRole("dialog", { name: "Prepare answer" });
  await answering.getByLabel("Answer").fill("The Q3 review was signed off on 2 October.");
  await answering.getByRole("button", { name: "Save answer" }).click();

  const send = panel.getByRole("button", { name: "Send to audit team" });
  await expect(send).toBeDisabled();
  await panel.getByRole("checkbox", { name: "I am the only operator" }).check();
  await send.click();
  await expect.poll(() => sent).toEqual([{ workspaceId: operator.workspaceId, memberId: operator.memberId, singleOperator: true }]);
  await expect(panel.getByText("Answered").first()).toBeVisible();
});

test("the audit team returns an answer with what is missing", async ({ page }) => {
  await routeEngagement(page, reviewer);
  const sentAnswer = answer({ sentBy: priya, sentAt: "2026-11-12T10:00:00Z" });
  const submitted = request({ state: "submitted", sentAnswers: 1, dueState: "none" });
  let current: AuditRequestDetail = { access: reviewer, request: submitted, answers: [sentAnswer], messages: [] };
  const decisions: unknown[] = [];
  await page.route(/\/api\/audit-engagements\/eng-1\/requests(?:\?|$)/, (route) => route.fulfill({
    json: { access: reviewer, requests: [current.request] },
  }));
  await page.route(/\/api\/audit-engagements\/eng-1\/requests\/31(?:\?|$)/, (route) => route.fulfill({ json: current }));
  await page.route("**/api/audit-engagements/eng-1/requests/31/answers/51/decision", async (route: Route) => {
    decisions.push(route.request().postDataJSON());
    current = {
      access: reviewer,
      request: { ...submitted, state: "returned" },
      answers: [{ ...sentAnswer, decision: "returned", decisionReason: "The sign-off page is missing.", decidedBy: daniel, decidedAt: "2026-11-13T09:00:00Z" }],
      messages: [],
    };
    await route.fulfill({ json: current });
  });

  await page.goto("/audit-engagements?engagement=eng-1&section=requests");
  const region = page.getByRole("region", { name: "Requests" });
  await region.getByRole("radio", { name: /^To review/ }).click();
  await region.getByRole("button", { name: "Open R-1 Access review evidence for Q3" }).click();
  const panel = page.getByRole("dialog", { name: "R-1 Access review evidence for Q3" });
  await expect(panel.getByText("The Q3 review was signed off on 2 October.")).toBeVisible();
  await expect(panel.getByRole("heading", { name: "Internal" })).toHaveCount(0);
  await panel.getByRole("button", { name: "Return" }).click();
  const returning = page.getByRole("dialog", { name: "Return answer" });
  await returning.getByLabel("What is missing").fill("The sign-off page is missing.");
  await returning.getByRole("button", { name: "Return answer" }).click();
  await expect.poll(() => decisions).toEqual([{
    workspaceId: reviewer.workspaceId,
    memberId: reviewer.memberId,
    decision: "returned",
    reason: "The sign-off page is missing.",
  }]);
  await expect(panel.getByText("Returned: The sign-off page is missing.")).toBeVisible();
});

test("the operator adds requests from a starter list, seeing how ready each is, and is not offered ones already added", async ({ page }) => {
  await routeEngagement(page, operator);
  let requests: AuditRequest[] = [request({ importKey: "soc2-security/org-chart", title: "Organisation chart", dueState: "none", auditorDueOn: null })];
  const imported: unknown[] = [];
  await page.route(/\/api\/audit-engagements\/eng-1\/requests(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, requests },
  }));
  await page.route("**/api/audit-engagements/eng-1/requests/import", async (route: Route) => {
    imported.push(route.request().postDataJSON());
    requests = [...requests, request({ id: "32", number: 2, title: "Access reviews", importKey: "soc2-security/access-reviews", dueState: "none", auditorDueOn: null })];
    await route.fulfill({ json: { access: operator, created: 1, skipped: 0 } });
  });
  const counts = { ready: 1, dueSoon: 0, stale: 0, missing: 1, notApplicable: 0, notSetUp: 1 };
  const summary = {
    id: "soc2-security", version: "2026.12", name: "SOC 2 security examination", note: "Requests an auditor commonly makes.",
    frameworks: ["aicpa-soc2-security"], frameworkActive: true, requestCount: 3, counts,
  };
  const item = (libraryItemId: string, name: string, state: string | null) => ({
    libraryItemId, name, state, dueOn: null,
    controlId: state ? "101" : null, controlTitle: state ? "Access review" : null, itemId: state ? "7" : null,
  });
  await page.route("**/api/audit-request-lists", (route) => route.fulfill({ json: { access: operator, lists: [summary] } }));
  await page.route("**/api/audit-request-lists/soc2-security", (route) => route.fulfill({
    json: {
      access: operator, ...summary,
      requests: [
        { id: "org-chart", key: "soc2-security/org-chart", title: "Organisation chart", detail: "", kind: "point_in_time",
          readiness: "ready", items: [item("leadership-oversight/organisation-chart", "Organisation chart", "current")] },
        { id: "access-reviews", key: "soc2-security/access-reviews", title: "Access reviews", detail: "Reviews held during the period.",
          kind: "sample", readiness: "missing",
          items: [item("access-review/access-review-records", "Access review records", "current"), item("access-review/review-removals", "Removals", "missing")] },
        { id: "fraud-risk", key: "soc2-security/fraud-risk", title: "Fraud risk considered", detail: "", kind: "point_in_time",
          readiness: "not_set_up", items: [item("risk-assessment/fraud-risk-assessment", "Fraud risk assessment", null)] },
      ],
    },
  }));

  await page.goto("/audit-engagements?engagement=eng-1&section=requests");
  const region = page.getByRole("region", { name: "Requests" });
  await region.getByRole("button", { name: "Add from starter list" }).click();
  const drawer = page.getByRole("dialog", { name: "Add from a starter list" });
  await expect(drawer.getByText("1 request from this list is already on the engagement")).toBeVisible();
  await expect(drawer.getByRole("checkbox", { name: /Organisation chart/ })).toHaveCount(0);
  const reviews = drawer.getByRole("checkbox", { name: /Access reviews/ });
  await expect(reviews).not.toBeChecked();
  await expect(drawer.getByText("1 missing evidence")).toBeVisible();
  await expect(drawer.getByText("Evidence missing")).toBeVisible();
  await expect(drawer.getByText("1 of 2 evidence items current")).toBeVisible();
  await expect(drawer.getByText("No control covers it")).toBeVisible();

  await reviews.check();
  await drawer.getByRole("button", { name: "Add 1 request" }).click();
  expect(imported).toEqual([{
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    rows: [{ key: "soc2-security/access-reviews", title: "Access reviews", detail: "Reviews held during the period." }],
  }]);
  await expect(drawer).toBeHidden();
  await expect(region.getByRole("button", { name: "Open R-2 Access reviews" })).toBeVisible();
});
