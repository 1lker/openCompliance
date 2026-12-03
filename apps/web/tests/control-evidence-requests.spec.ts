import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { EvidenceRequest } from "../src/controls/evidenceRequestTransport";
import type { ManualEvidence } from "../src/controls/manualEvidenceTransport";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";

const requester = { workspaceId: "custody-fixture", memberId: "requesting-operator", role: "operator" } satisfies WorkspaceAccess;
const assignee = { ...requester, memberId: "assigned-operator" } satisfies WorkspaceAccess;
const control: Control = {
  id: "17", title: "Rotate deployment approval keys", objective: "Record deployment key ownership.",
  scope: "Production deployment repositories", ownerMemberId: requester.memberId, ownerActive: true, applicability: "applicable",
  applicabilityRationale: null, nextReviewOn: "2027-03-01", createdByMemberId: requester.memberId,
  createdAt: "2026-12-02T01:23:45Z", revision: 1, revisedByMemberId: requester.memberId, revisedAt: "2026-12-02T01:23:45Z",
};
const changed: Control = { ...control, title: "Review production deployment keys", revision: 2, revisedAt: "2026-12-02T11:05:02Z" };
const other: Control = { ...control, id: "15", title: "Review authentication keys" };
const open: EvidenceRequest = {
  id: "21", controlId: control.id, controlRevision: control.revision, controlTitle: control.title,
  prompt: "Record the approval receipt for the December key rotation.", assigneeMemberId: assignee.memberId, assigneeActive: true,
  dueOn: "2026-12-06", requestedAt: "2026-12-02T01:23:45Z", requestedByMemberId: requester.memberId,
  status: "open", overdue: false, submission: null,
};
const originalEvidence: ManualEvidence = {
  id: "37", controlRevision: control.revision, title: "Original custody receipt", documentReference: `custodian_${"a".repeat(150)}`,
  documentDigest: `sha256:${"b".repeat(64)}`, evidenceOn: "2026-12-02", recordedAt: "2026-12-03T13:14:15Z",
  submittedByMemberId: requester.memberId,
};
const currentEvidence = { ...originalEvidence, id: "38", controlRevision: changed.revision, title: "New revision custody record" };
const requests = /\/api\/controls\/17\/evidence-requests(?:\?|$)/;
const controls = /\/api\/controls(?:\?|$)/;
const submitPath = "**/api/controls/17/evidence-requests/21/submit";
const manualPath = /\/api\/controls\/17\/manual-evidence(?:\?|$)/;

function submitted(evidence: ManualEvidence, request: EvidenceRequest = open): EvidenceRequest {
  return { ...request, status: "submitted", overdue: false,
    submission: { submittedAt: "2026-12-07T12:45:56.123456Z", submittedByMemberId: assignee.memberId, evidence } };
}

async function mockWorkspace(page: Page, getAccess: () => WorkspaceAccess | undefined, items: Control[] = [control]) {
  await page.route("**/api/session", (route) => {
    const access = getAccess();
    return access ? route.fulfill({ json: access }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(controls, (route) => route.fulfill({ json: { access: getAccess(), controls: items, nextBefore: null } }));
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({ json: {
    access: getAccess(), memberIds: [assignee.memberId], nextAfter: null,
  } }));
}

async function openRequests(page: Page, selected: Control = control) {
  await page.goto("/?view=controls");
  await page.getByRole("button", { name: selected.title, exact: true }).click();
  await page.getByRole("button", { name: "View evidence requests", exact: true }).press("Enter");
  return page.getByRole("region", { name: "Evidence requests", exact: true });
}

async function fillRequest(page: Page, panel: Locator) {
  await panel.getByRole("button", { name: "Request evidence", exact: true }).press("Enter");
  const form = panel.getByRole("region", { name: "Request evidence", exact: true });
  await expect(form.getByRole("heading", { name: "Request evidence" })).toBeFocused();
  await form.getByRole("combobox", { name: /^Assignee\b/ }).click();
  const option = page.getByRole("option", { name: assignee.memberId, exact: true });
  await expect(option).toBeVisible();
  await page.getByLabel("Filter operator member IDs").press("ArrowDown");
  await expect(option).toBeFocused();
  await page.keyboard.press("Enter");
  await form.getByLabel("Evidence requested").fill(`  ${open.prompt}  `);
  await form.getByLabel("Due date (UTC)").fill(open.dueOn);
  return form;
}

async function chooseNewSubmission(panel: Locator) {
  await panel.getByRole("button", { name: "Submit evidence", exact: true }).press("Enter");
  const section = panel.getByRole("region", { name: "Submit evidence", exact: true });
  await expect(section.getByRole("heading", { name: "Submit evidence", exact: true })).toBeFocused();
  await section.getByRole("button", { name: "Record and submit evidence" }).click();
  const form = section.getByRole("region", { name: "Record evidence for this request" });
  await form.getByLabel("Evidence title").fill("Historical review memo");
  await form.getByLabel("Evidence date").fill("2026-12-04");
  await form.getByLabel("Custodian document reference").fill("review_memo_21");
  await form.getByLabel("SHA-256 checksum").fill("C".repeat(64));
  return form;
}

test("requests evidence with exact actor, revision and stable retry, after a recoverable empty list failure", async ({ page }) => {
  await mockWorkspace(page, () => requester);
  let reads = 0;
  const writes: components["schemas"]["CreateEvidenceRequest"][] = [];
  await page.route(requests, (route) => {
    if (route.request().method() === "GET") return ++reads === 1
      ? route.fulfill({ status: 503, json: { error: "access_unavailable" } })
      : route.fulfill({ json: { access: requester, requests: [], nextBefore: null } });
    writes.push(route.request().postDataJSON());
    if (writes.length === 1) return route.fulfill({ status: 400, json: { error: "invalid_due_date" } });
    if (writes.length === 2) return route.fulfill({ status: 503, json: { error: "access_unavailable" } });
    return route.fulfill({ status: 200, json: { access: requester, request: { ...open, dueOn: "2026-12-08" } } });
  });
  const panel = await openRequests(page);
  await expect(panel.getByRole("alert")).toContainText("Could not load evidence requests.");
  await panel.getByRole("button", { name: "Retry loading evidence requests" }).press("Enter");
  await expect(panel).toContainText("No evidence requests for this control.");
  const form = await fillRequest(page, panel);
  const send = form.getByRole("button", { name: "Send request", exact: true });
  await send.press("Enter");
  await expect(form.getByRole("alert").filter({ hasText: "Choose today or a later UTC date." })).toBeVisible();
  await form.getByLabel("Due date (UTC)").fill("2026-12-08");
  await send.press("Enter");
  await expect(form.getByRole("alert").filter({ hasText: "Could not send the evidence request. Try again." })).toBeVisible();
  await send.press("Enter");
  await expect(panel.getByText("Evidence request sent.", { exact: true })).toBeVisible();
  await expect(panel.getByRole("button", { name: "Request evidence", exact: true })).toBeFocused();
  await expect(panel.getByRole("button", { name: "Submit evidence", exact: true })).toHaveCount(0);
  expect(writes).toHaveLength(3);
  expect(writes[2]).toEqual({ workspaceId: requester.workspaceId, memberId: requester.memberId,
    requestId: writes[1]?.requestId, expectedRevision: control.revision, assigneeMemberId: assignee.memberId,
    prompt: open.prompt, dueOn: "2026-12-08" });
  expect(writes[2]).toEqual(writes[1]);
  expect(writes[0]?.requestId).not.toBe(writes[1]?.requestId);
});

test("submits a past request with an exact historical custody record and recognizes the original recorder", async ({ page }) => {
  await mockWorkspace(page, () => assignee, [changed]);
  const overdue = { ...open, overdue: true };
  await page.route(requests, (route) => route.fulfill({ json: { access: assignee, requests: [overdue], nextBefore: null } }));
  const pages: (string | null)[] = [];
  await page.route(manualPath, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    pages.push(before);
    return route.fulfill({ json: { access: assignee, evidence: before ? [originalEvidence] : [currentEvidence],
      nextBefore: before ? null : currentEvidence.id } });
  });
  const writes: components["schemas"]["SubmitEvidenceRequest"][] = [];
  await page.route(submitPath, (route) => {
    writes.push(route.request().postDataJSON());
    return writes.length === 1 ? route.fulfill({ status: 503, json: { error: "access_unavailable" } })
      : route.fulfill({ status: 200, json: { access: assignee, request: submitted(originalEvidence, overdue) } });
  });
  const panel = await openRequests(page, changed);
  await expect(panel).toContainText("Open · Overdue");
  await expect(panel).toContainText(`${control.title} · Revision 1`);
  expect(pages).toEqual([]);
  await panel.getByRole("button", { name: "Submit evidence", exact: true }).press("Enter");
  const section = panel.getByRole("region", { name: "Submit evidence", exact: true });
  await expect(section.getByRole("heading", { name: "Submit evidence", exact: true })).toBeFocused();
  await section.getByRole("button", { name: "Cancel", exact: true }).press("Enter");
  await expect(panel.getByRole("button", { name: "Submit evidence", exact: true })).toBeFocused();
  await panel.getByRole("button", { name: "Submit evidence", exact: true }).press("Enter");
  await section.getByRole("button", { name: "Use existing evidence", exact: true }).press("Enter");
  await expect(section).toContainText("No evidence for this revision in the loaded records.");
  await expect(section.getByRole("button", { name: `Choose evidence ${currentEvidence.id}`, exact: true })).toHaveCount(0);
  await section.getByRole("button", { name: "Load older existing evidence", exact: true }).click();
  await section.getByRole("button", { name: `Choose evidence ${originalEvidence.id}`, exact: true }).press("Enter");
  await expect(section.getByRole("heading", { name: "Confirm existing evidence" })).toBeFocused();
  await expect(section).toContainText(originalEvidence.documentDigest);
  await expect(section).toContainText(originalEvidence.documentReference);
  const confirm = section.getByRole("button", { name: "Confirm evidence submission", exact: true });
  await confirm.press("Enter");
  await expect(section.getByRole("alert")).toHaveText("Could not submit evidence. Try again.");
  await confirm.press("Enter");
  await expect(panel.getByText("Evidence submitted.", { exact: true })).toBeVisible();
  await expect(panel.getByRole("heading", { name: "Evidence requests", exact: true })).toBeFocused();
  const row = panel.getByRole("listitem").filter({ hasText: open.prompt });
  await expect(row).toContainText(`Submitted by ${assignee.memberId}`);
  await expect(row).toContainText(`Recorded by ${requester.memberId}`);
  await expect(row).toContainText(originalEvidence.documentDigest);
  await expect(row.getByRole("link")).toHaveCount(0);
  expect(pages).toEqual([null, currentEvidence.id]);
  expect(writes[1]).toEqual(writes[0]);
  expect(writes[1]).toEqual({ workspaceId: assignee.workspaceId, memberId: assignee.memberId, requestId: writes[0]?.requestId,
    submission: { kind: "existing", manualEvidenceId: originalEvidence.id } });
  const scan = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze();
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("records new custody against the request's historical revision through only the submission route", async ({ page }) => {
  await mockWorkspace(page, () => assignee, [changed]);
  await page.route(requests, (route) => route.fulfill({ json: { access: assignee, requests: [open], nextBefore: null } }));
  let standaloneCalls = 0;
  await page.route(manualPath, (route) => { standaloneCalls += 1; return route.abort(); });
  const exact = { kind: "record", title: "Historical review memo", documentReference: "review_memo_21",
    documentDigest: `sha256:${"c".repeat(64)}`, evidenceOn: "2026-12-04" } as const;
  const writes: components["schemas"]["SubmitEvidenceRequest"][] = [];
  await page.route(submitPath, (route) => {
    writes.push(route.request().postDataJSON());
    return route.fulfill({ status: 201, json: { access: assignee, request: submitted({ ...originalEvidence,
      id: "39", title: exact.title, documentReference: exact.documentReference, documentDigest: exact.documentDigest,
      evidenceOn: exact.evidenceOn, submittedByMemberId: assignee.memberId,
    }) } });
  });
  const panel = await openRequests(page, changed);
  const form = await chooseNewSubmission(panel);
  await form.getByRole("button", { name: "Submit new evidence", exact: true }).press("Enter");
  await expect(panel.getByText("Evidence submitted.", { exact: true })).toBeVisible();
  await expect(panel).toContainText(exact.documentDigest);
  await expect(panel).toContainText("Control revision 1");
  expect(writes).toHaveLength(1);
  expect(writes[0]).toEqual({ workspaceId: assignee.workspaceId, memberId: assignee.memberId, requestId: writes[0]?.requestId, submission: exact });
  expect(standaloneCalls).toBe(0);
});

test("a stale create requires a deliberate current revision reload and keeps earlier requests pinned", async ({ page }) => {
  await mockWorkspace(page, () => requester);
  let reloads = 0;
  await page.route("**/api/controls/17/revisions", (route) => {
    reloads += 1;
    return route.fulfill({ json: { access: requester, revisions: [changed, control], nextBefore: null } });
  });
  const writes: components["schemas"]["CreateEvidenceRequest"][] = [];
  await page.route(requests, (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: { access: requester, requests: [open], nextBefore: null } });
    writes.push(route.request().postDataJSON());
    return route.fulfill({ status: 409, json: { error: "revision_changed" } });
  });
  const panel = await openRequests(page);
  const form = await fillRequest(page, panel);
  await form.getByRole("button", { name: "Send request", exact: true }).click();
  const reload = panel.getByRole("button", { name: "Reload control revision", exact: true });
  await expect(reload).toBeFocused();
  await expect(panel.getByRole("button", { name: "Request evidence", exact: true })).toHaveCount(0);
  expect(reloads).toBe(0);
  await reload.press("Enter");
  await expect(page.getByRole("heading", { name: changed.title, exact: true })).toBeFocused();
  await expect(panel).toContainText(`${control.title} · Revision 1`);
  await panel.getByRole("button", { name: "Request evidence", exact: true }).click();
  await expect(panel.getByRole("region", { name: "Request evidence", exact: true })).toContainText(`${changed.title} · Revision 2`);
  expect(writes.map(({ expectedRevision }) => expectedRevision)).toEqual([1]);
  expect(reloads).toBe(1);
});

test("reviewers and testers cannot open Controls or read evidence request and custody lists", async ({ page }) => {
  let access: WorkspaceAccess | undefined;
  await mockWorkspace(page, () => access);
  let calls = 0;
  await page.route(requests, (route) => { calls += 1; return route.abort(); });
  await page.route(manualPath, (route) => { calls += 1; return route.abort(); });
  for (const role of ["reviewer", "tester"] as const) {
    access = { ...requester, role };
    await page.goto("/?view=controls");
    await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
    await expect(page.getByRole("button", { name: "View evidence requests", exact: true })).toHaveCount(0);
  }
  expect(calls).toBe(0);
});

test("a successful receipt for a different control revision is discarded before any confirmation", async ({ page }) => {
  let access: WorkspaceAccess | undefined = assignee;
  await mockWorkspace(page, () => access, [changed]);
  await page.route(requests, (route) => route.fulfill({ json: { access: assignee, requests: [open], nextBefore: null } }));
  const wrongTitle = "Unexpected evidence for another control revision";
  await page.route(submitPath, (route) => {
    access = undefined;
    return route.fulfill({ status: 201, json: { access: assignee, request: submitted({ ...originalEvidence,
      controlRevision: changed.revision, title: wrongTitle, submittedByMemberId: assignee.memberId,
    }, { ...open, controlRevision: changed.revision, controlTitle: changed.title }) } });
  });
  const panel = await openRequests(page, changed);
  const form = await chooseNewSubmission(panel);
  const recheck = page.waitForResponse((response) => response.url().endsWith("/api/session") && response.status() === 401);
  await form.getByRole("button", { name: "Submit new evidence", exact: true }).click();
  await recheck;
  await expect(panel).toHaveCount(0);
  await expect(page.getByText(wrongTitle, { exact: true })).toHaveCount(0);
  await expect(page.getByText("Evidence submitted.", { exact: true })).toHaveCount(0);
});

test("late submission success cannot reopen a previously selected control", async ({ page }) => {
  await mockWorkspace(page, () => assignee, [changed, other]);
  await page.route(requests, (route) => route.fulfill({ json: { access: assignee, requests: [open], nextBefore: null } }));
  let release!: () => void;
  let finish!: () => void;
  const held = new Promise<void>((resolve) => { release = resolve; });
  const settled = new Promise<void>((resolve) => { finish = resolve; });
  await page.route(submitPath, async (route) => {
    await held;
    try {
      await route.fulfill({ status: 201, json: { access: requester, request: submitted(originalEvidence) } });
    } catch {
      // A different control has canceled the request.
    } finally {
      finish();
    }
  });
  const panel = await openRequests(page, changed);
  const form = await chooseNewSubmission(panel);
  const write = page.waitForRequest(submitPath);
  await form.getByRole("button", { name: "Submit new evidence", exact: true }).click();
  await write;
  try {
    await page.getByRole("button", { name: other.title, exact: true }).click();
    await expect(page.getByRole("heading", { name: other.title, exact: true })).toBeFocused();
  } finally {
    release();
    await settled;
  }
  await expect(page.getByRole("heading", { name: other.title, exact: true })).toBeVisible();
  await expect(page.getByText("Evidence submitted.", { exact: true })).toHaveCount(0);
  await expect(panel).toHaveCount(0);
});
