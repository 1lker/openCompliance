import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { EvidenceRequest } from "../src/controls/evidenceRequestTransport";
import type { ManualEvidence } from "../src/controls/manualEvidenceTransport";
import type { Control } from "../src/controls/transport";
import type { MyWork, WorkGroup } from "../src/my-work/transport";
import { scanAccessibility } from "./support/accessibility";
import { notifications } from "./support/toast";
import { memberPage } from "./support/personPicker";

const participant = { workspaceId: "northwind", memberId: "jonas-weber", role: "participant" } satisfies WorkspaceAccess;
const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const jonas = { id: participant.memberId, displayName: "Jonas Weber" };
const priya = { id: operator.memberId, displayName: "Priya Shah", active: true };
const daniel = { id: "daniel-okafor", displayName: "Daniel Okafor", active: true };
const digest = `sha256:${"d".repeat(64)}`;
const control: Control = {
  id: "17", title: "Quarterly access review", objective: "Review production access each quarter.",
  scope: "Production systems", ownerMemberId: operator.memberId, ownerActive: true, applicability: "applicable",
  applicabilityRationale: null, nextReviewOn: "2027-03-01", createdByMemberId: operator.memberId,
  createdAt: "2026-10-01T08:00:00Z", revision: 1, revisedByMemberId: operator.memberId, revisedAt: "2026-10-01T08:00:00Z",
};
const open: EvidenceRequest = {
  id: "21", controlId: control.id, controlRevision: 1, controlTitle: control.title,
  prompt: "Upload the signed March access review.", assigneeMemberId: participant.memberId, assigneeActive: true,
  assignee: jonas, dueOn: "2026-12-10", requestedAt: "2026-12-01T09:00:00Z", requestedByMemberId: operator.memberId,
  requestedBy: priya, status: "open", overdue: false, submission: null, history: [], reassignments: [],
};

function evidence(id: string, title: string, recordedAt: string, acceptance: ManualEvidence["acceptance"] = null): ManualEvidence {
  return {
    id, controlRevision: 1, title, documentReference: `document-${id}-version-1`, documentDigest: digest, evidenceOn: "2026-03-31",
    recordedAt, submittedByMemberId: participant.memberId, acceptance,
  } as ManualEvidence;
}

function submission(attempt: number, item: ManualEvidence, manualEvidenceId: string | null = null) {
  const { controlRevision, title, documentReference, documentDigest, evidenceOn, recordedAt } = item;
  return {
    attempt, submittedAt: recordedAt, submittedByMemberId: participant.memberId, submittedBy: jonas, manualEvidenceId,
    evidence: { controlRevision, title, documentReference, documentDigest, evidenceOn, coversFrom: null, coversTo: null,
      validUntil: null, recordedAt },
    document: { documentId: item.id, version: 1, digest, fileName: "access-review.pdf", contentType: "application/pdf", sizeBytes: 2048 },
  };
}

const first = evidence("81", "March access review", "2026-12-02T10:00:00Z");
const second = evidence("82", "Signed March access review", "2026-12-03T10:00:00Z");
const returnedReview = {
  decision: "returned" as const, reason: "The review is not signed.", manualEvidenceId: null, reviewedAt: "2026-12-02T15:00:00Z",
  reviewedByMemberId: daniel.id, reviewedBy: daniel, followUpRequestId: null, independent: true,
};
const resubmitted: EvidenceRequest = {
  ...open, status: "submitted", submission: submission(2, second), history: [{ submission: submission(1, first), review: returnedReview }],
};

function queue(groups: Partial<MyWork["groups"]>): MyWork {
  const empty: WorkGroup = { total: 0, items: [], nextCursor: null };
  return {
    access: participant, asOf: "2026-12-04T09:00:00Z", dueSoonDays: 7, asked: ["evidence_request", "policy_acknowledgement"],
    groups: { overdue: empty, dueSoon: empty, upcoming: empty, waiting: empty, noDate: empty, ...groups },
  };
}

const assigned = queue({ dueSoon: { total: 1, nextCursor: null, items: [{
  kind: "evidence_request", id: open.id, parentId: control.id, title: control.title, detail: open.prompt, primaryAction: "upload_evidence",
  revision: null, checkId: null, evidenceRevisionDigest: null, dueOn: open.dueOn, waitingSince: null, count: 1,
}] } });

async function routeParticipant(page: Page) {
  const reads = { queue: 0, control: 0 };
  let answered = false;
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: participant }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/policy-acknowledgements*", (route) => route.fulfill({ json: { access: participant, assignments: [], nextBefore: null } }));
  await page.route("**/api/my-work", (route) => {
    reads.queue += 1;
    return route.fulfill({ json: answered ? queue({}) : assigned });
  });
  await page.route(/\/api\/controls\/17(?:\?|$)/, (route) => { reads.control += 1; return route.fulfill({ status: 404, json: { error: "not_found" } }); });
  await page.route(/\/api\/controls\/17\/evidence-requests\/21$/, (route) => route.fulfill({ json: { access: participant, request: open } }));
  return { reads, answer: () => { answered = true; } };
}

async function openSubmitPanel(page: Page) {
  await page.goto("/?view=my-work");
  await page.getByRole("button", { name: "Upload evidence", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Submit evidence", exact: true });
  await expect(drawer).toContainText(open.prompt);
  return drawer;
}

test("a participant answers their own request from My work with a file and the queue refreshes", async ({ page }) => {
  const { reads, answer } = await routeParticipant(page);
  const uploads: URLSearchParams[] = [];
  await page.route(/\/api\/controls\/17\/evidence-requests\/21\/documents\?/, (route) => {
    uploads.push(new URL(route.request().url()).searchParams);
    return route.fulfill({ status: 201, json: { document: { id: "81" }, version: { version: 1 } } });
  });
  const submits: unknown[] = [];
  await page.route("**/api/controls/17/evidence-requests/21/submit", (route) => {
    submits.push(route.request().postDataJSON());
    if (submits.length === 1) return route.fulfill({ status: 422, json: { error: "evidence_date_after_upload" } });
    answer();
    return route.fulfill({ status: 201, json: { access: participant, request: {
      ...open, status: "submitted", submission: submission(1, { ...first, title: "March access review" }),
    } } });
  });
  const drawer = await openSubmitPanel(page);
  await expect(drawer.getByRole("radio", { name: "Use evidence already on this control" })).toHaveCount(0);
  await drawer.locator('input[type="file"]').setInputFiles({ name: "access-review.pdf", mimeType: "application/pdf", buffer: Buffer.from("%PDF-1.7 review") });
  await drawer.getByLabel("Evidence title").fill("March access review");
  await drawer.getByLabel("Evidence date").fill("2027-03-31");
  await drawer.getByRole("button", { name: "Submit evidence", exact: true }).click();
  await expect(drawer.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  await drawer.getByLabel("Evidence date").fill("2026-03-31");
  await drawer.getByRole("button", { name: "Submit evidence", exact: true }).click();
  await expect(drawer).toHaveCount(0);
  await expect(notifications(page).getByText("Evidence submitted.", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Upload evidence", exact: true })).toHaveCount(0);
  expect(uploads).toHaveLength(2);
  expect(uploads[1]?.get("requestId")).toBe(uploads[0]?.get("requestId"));
  expect(Object.fromEntries(uploads[1]!)).toMatchObject({ workspaceId: participant.workspaceId, memberId: participant.memberId,
    title: "March access review", classification: "internal", fileName: "access-review.pdf" });
  expect(submits[1]).toMatchObject({ workspaceId: participant.workspaceId, memberId: participant.memberId,
    submission: { kind: "document", title: "March access review", documentId: "81", version: 1, evidenceOn: "2026-03-31" } });
  expect(reads).toEqual({ queue: 2, control: 0 });
});

test("only a member who reads a control's evidence is offered evidence already on it", async ({ page }) => {
  const contributor: WorkspaceAccess = {
    ...operator, memberId: "cara", presets: ["contributor"], capabilities: [{ capability: "contribution", reach: "assigned_work" }],
  };
  const controlOwner: WorkspaceAccess = {
    ...operator, presets: ["control_owner"], capabilities: [{ capability: "contribution", reach: "own_controls" }],
  };
  for (const [access, offered] of [[contributor, 0], [controlOwner, 1]] as const) {
    await page.unrouteAll();
    await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
    await page.route("**/api/session", (route) => route.fulfill({ json: access }));
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    await page.route("**/api/my-work", (route) => route.fulfill({ json: { ...assigned, access, asked: ["evidence_request"] } }));
    const own = { ...open, assigneeMemberId: access.memberId, assignee: { id: access.memberId, displayName: "Assigned member" } };
    await page.route(/\/api\/controls\/17\/evidence-requests\/21$/, (route) => route.fulfill({ json: { access, request: own } }));
    const drawer = await openSubmitPanel(page);
    await expect(drawer.getByRole("radio", { name: "Upload a file" })).toBeVisible();
    await expect(drawer.getByRole("radio", { name: "Use evidence already on this control" }), access.memberId).toHaveCount(offered);
  }
});

test("the submit panel fills a narrow screen and stays readable", async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 800 });
  await routeParticipant(page);
  const drawer = await openSubmitPanel(page);
  const box = await drawer.boundingBox();
  expect(box?.width).toBeGreaterThanOrEqual(359);
  const scan = await scanAccessibility(page, (axe) => axe.include("dialog").withTags(["wcag2a", "wcag2aa", "wcag22aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
  const overflow = await drawer.evaluate((element) => element.scrollWidth - element.clientWidth);
  expect(overflow).toBeLessThanOrEqual(0);
});

async function routeOperator(page: Page, request: EvidenceRequest) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) => route.fulfill({ json: { access: operator, controls: [control], nextBefore: null, hasMore: false, owners: [] } }));
  await page.route(/\/api\/controls\/17\/revisions(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, revisions: [control], nextBefore: null } }));
  await page.route("**/api/controls/*/evidence-items*", (route) =>
    route.fulfill({ json: { access: operator, items: [], nextAfter: null } }));
  await page.route("**/api/controls/*/evidence-items/library-changes*", (route) =>
    route.fulfill({ json: { access: operator, version: 1, changes: [] } }));
  await page.route("**/api/controls/*/evidence-links*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/controls/*/manual-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], nextBefore: null } }));
  await page.route("**/api/controls/*/document-pins*", (route) =>
    route.fulfill({ json: { access: operator, pins: [], nextBefore: null } }));
  await page.route("**/api/controls/*/prowler-evidence*", (route) =>
    route.fulfill({ json: { access: operator, configuredAccountId: null, evidence: [], nextBefore: null } }));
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
  await page.route(/\/api\/controls\/17\/evidence-requests(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, requests: [request], nextBefore: null } }));
  await page.route(/\/api\/controls\/17\/evidence-requests\/21$/, (route) => route.fulfill({ json: { access: operator, request } }));
}

test("an operator reviews a resubmission beside its history and sees why a self-review is refused", async ({ page }) => {
  await routeOperator(page, resubmitted);
  const reviews: unknown[] = [];
  await page.route("**/api/controls/17/evidence-requests/21/review", (route) => {
    reviews.push(route.request().postDataJSON());
    if (reviews.length === 1) return route.fulfill({ status: 403, json: { error: "evidence_review_not_independent" } });
    return route.fulfill({ status: 201, json: { access: operator, request: { ...resubmitted,
      submission: submission(2, second, second.id),
      review: { decision: "accepted", reason: "Signed and dated.", manualEvidenceId: second.id, reviewedAt: "2026-12-04T09:30:00Z",
        reviewedByMemberId: operator.memberId, reviewedBy: priya, followUpRequestId: null, independent: false },
    } } });
  });
  await page.goto(`/controls/${control.id}`);
  const panel = page.getByRole("region", { name: "Evidence requests", exact: true });
  await expect(panel.getByRole("region", { name: "History" })).toContainText(returnedReview.reason);
  await panel.getByRole("button", { name: "Review submission", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Review evidence", exact: true });
  await expect(drawer).toContainText("access-review.pdf");
  await expect(drawer.getByRole("link", { name: "Download access-review.pdf, version 1" }).first())
    .toHaveAttribute("href", `/api/documents/${second.id}/versions/1/download`);
  const history = drawer.getByRole("region", { name: "History" });
  await expect(history).toContainText(first.title);
  await expect(history).toContainText(returnedReview.reason);
  await expect(history.locator('[data-status-form="progress"]')).toBeVisible();
  await drawer.getByLabel("Review reason").fill("Signed and dated.");
  await drawer.getByRole("button", { name: "Record review", exact: true }).click();
  await expect(drawer.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  await drawer.getByRole("button", { name: "Record review", exact: true }).click();
  await expect(drawer).toHaveCount(0);
  const row = panel.getByRole("listitem").filter({ hasText: open.prompt }).first();
  await expect(row.locator('[data-status-form="attention"]')).toHaveCount(1);
  expect(reviews).toHaveLength(2);
  expect(reviews[0]).toMatchObject({ attempt: 2, review: { kind: "accepted", reason: "Signed and dated." } });
});

test("an operator reads each due date change beside the reassignments, with its reason and who made it", async ({ page }) => {
  const moved: EvidenceRequest = {
    ...open, dueOn: "2026-12-24",
    reassignments: [{ from: jonas, to: daniel, reason: "Daniel owns the access review now.",
      reassignedAt: "2026-12-04T09:00:00Z", reassignedBy: priya }],
    dueDateChanges: [
      { fromDueOn: "2026-12-10", toDueOn: "2026-12-17", reason: "The audit moved.", changedAt: "2026-12-03T09:00:00Z", changedBy: priya },
      // A participant's answer names the person without saying whether they still belong to the workspace.
      { fromDueOn: "2026-12-17", toDueOn: "2026-12-24", reason: "Fieldwork starts later.", changedAt: "2026-12-05T09:00:00Z",
        changedBy: { id: daniel.id, displayName: daniel.displayName } },
    ],
  };
  await routeOperator(page, moved);
  await page.goto(`/controls/${control.id}`);
  const history = page.getByRole("region", { name: "Evidence requests", exact: true }).getByRole("region", { name: "History" });
  const entries = history.getByRole("listitem");
  await expect(entries).toHaveCount(3);
  // Oldest first, the reassignment between the two due date changes.
  await expect(entries.nth(0)).toContainText("The audit moved.");
  await expect(entries.nth(0).locator('time[datetime="2026-12-10"]')).toHaveCount(1);
  await expect(entries.nth(0).locator('time[datetime="2026-12-17"]')).toHaveCount(1);
  await expect(entries.nth(0).locator(".oc-person").filter({ hasText: priya.displayName })).toContainText("3 Dec 2026, 09:00 UTC");
  await expect(entries.nth(1)).toContainText("Daniel owns the access review now.");
  await expect(entries.nth(2)).toContainText("Fieldwork starts later.");
  await expect(entries.nth(2).locator('time[datetime="2026-12-17"]')).toHaveCount(1);
  await expect(entries.nth(2).locator('time[datetime="2026-12-24"]')).toHaveCount(1);
  await expect(entries.nth(2).locator(".oc-person").filter({ hasText: daniel.displayName })).toContainText("5 Dec 2026, 09:00 UTC");
});

test("an operator asks a participant for evidence", async ({ page }) => {
  await routeOperator(page, open);
  const roles: string[] = [];
  await page.route("**/api/workspace/members?*", (route) => {
    const role = new URL(route.request().url()).searchParams.get("role") ?? "";
    roles.push(role);
    return route.fulfill({ json: memberPage(operator, role === "participant" ? [[participant.memberId, jonas.displayName]] : [[operator.memberId, "Priya Shah"]]) });
  });
  const writes: unknown[] = [];
  await page.route(/\/api\/controls\/17\/evidence-requests$/, (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: { access: operator, requests: [], nextBefore: null } });
    writes.push(route.request().postDataJSON());
    return route.fulfill({ status: 201, json: { access: operator, request: { ...open, dueOn: "2026-12-10" } } });
  });
  await page.goto(`/controls/${control.id}`);
  const panel = page.getByRole("region", { name: "Evidence requests", exact: true });
  await panel.getByRole("button", { name: "Request evidence", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Request evidence", exact: true });
  await drawer.getByRole("radio", { name: "A participant" }).check();
  await drawer.getByRole("combobox", { name: /^Assignee\b/ }).click();
  await page.getByRole("option", { name: /^Jonas Weber/ }).click();
  await drawer.getByLabel("Evidence requested").fill(open.prompt);
  await drawer.getByLabel("Due date (UTC)").fill("2026-12-10");
  await drawer.getByRole("button", { name: "Send request", exact: true }).click();
  await expect(drawer).toHaveCount(0);
  expect(roles).toContain("participant");
  expect(writes[0]).toMatchObject({ assigneeMemberId: participant.memberId, prompt: open.prompt, dueOn: "2026-12-10" });
});
