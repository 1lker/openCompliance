import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { EvidenceRequest } from "../src/controls/evidenceRequestTransport";
import type { ManualEvidence } from "../src/controls/manualEvidenceTransport";
import type { Control } from "../src/controls/transport";
import { truncateMiddle } from "../src/ui/truncate";
import type { components } from "../src/generated/schema";
import { expectChangedAsksFirst, expectUntouchedClosesAtOnce } from "./support/discard";
import { notifications } from "./support/toast";
import { chosenPerson, memberPage } from "./support/personPicker";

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
const originalEvidence = {
  id: "37", controlRevision: control.revision, title: "Original custody receipt", documentReference: `custodian_${"a".repeat(150)}`,
  documentDigest: `sha256:${"b".repeat(64)}`, evidenceOn: "2026-12-02", recordedAt: "2026-12-03T13:14:15Z",
  submittedByMemberId: requester.memberId, acceptance: null, document: null,
} satisfies ManualEvidence;
const currentEvidence = { ...originalEvidence, id: "38", controlRevision: changed.revision, title: "New revision custody record" };
const requests = /\/api\/controls\/17\/evidence-requests(?:\?|$)/;
const controls = /\/api\/controls(?:\?|$)/;
const submitPath = "**/api/controls/17/evidence-requests/21/submit";
const manualPath = /\/api\/controls\/17\/manual-evidence(?:\?|$)/;

/** What a submission proposes as evidence, as the request carries it until a reviewer accepts it. */
function proposed(evidence: ManualEvidence) {
  const { controlRevision, title, documentReference, documentDigest, evidenceOn, recordedAt } = evidence;
  return { controlRevision, title, documentReference, documentDigest, evidenceOn, coversFrom: null, coversTo: null,
    validUntil: null, recordedAt };
}

function submitted(evidence: ManualEvidence, request: EvidenceRequest = open, manualEvidenceId: string | null = null): EvidenceRequest {
  return { ...request, status: "submitted", overdue: false, submission: { attempt: 1, submittedAt: "2026-12-07T12:45:56.123456Z",
    submittedByMemberId: assignee.memberId, manualEvidenceId, evidence: proposed(evidence) } };
}

async function mockWorkspace(page: Page, getAccess: () => WorkspaceAccess | undefined, items: Control[] = [control]) {
  await page.route("**/api/session", (route) => {
    const access = getAccess();
    return access ? route.fulfill({ json: access }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(controls, (route) => route.fulfill({ json: { access: getAccess(), controls: items, nextBefore: null, hasMore: false, owners: [] } }));
  await page.route(/\/api\/controls\/\d+\/revisions(?:\?|$)/, (route) => {
    const access = getAccess();
    if (!access) return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    const match = /\/api\/controls\/(\d+)\/revisions/.exec(route.request().url());
    const found = items.find((item) => item.id === match?.[1]) ?? items[0]!;
    return route.fulfill({ json: { access, revisions: [found], nextBefore: null } });
  });
  await page.route("**/api/controls/*/evidence-items*", (route) =>
    route.fulfill({ json: { access: getAccess(), items: [], nextAfter: null } }),
  );
  await page.route("**/api/controls/*/evidence-items/library-changes*", (route) =>
    route.fulfill({ json: { access: getAccess(), version: 1, changes: [] } }),
  );
  await page.route("**/api/controls/*/evidence-links*", (route) =>
    route.fulfill({ json: { access: getAccess(), links: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/*/manual-evidence*", (route) =>
    route.fulfill({ json: { access: getAccess(), evidence: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/*/document-pins*", (route) =>
    route.fulfill({ json: { access: getAccess(), pins: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/*/prowler-evidence*", (route) =>
    route.fulfill({ json: { access: getAccess(), configuredAccountId: null, evidence: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/*/prowler-findings*", (route) => {
    const controlId = /\/api\/controls\/([^/]+)\/prowler-findings/.exec(route.request().url())?.[1] ?? "12";
    return route.fulfill({
      json: {
        access: getAccess(), controlId, catalogRuleIds: [],
        summary: { passingCount: 0, failingCount: 0, exceptedCount: 0, insufficientEvidenceCount: 0, notAssessedCount: 0, hasPassingEvidence: false },
        scopeAssessments: [], findings: [], nextAfter: null,
      },
    });
  });
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({ json: {
    ...memberPage(getAccess(), [[assignee.memberId, "Asha Assigned"]]),
  } }));
}

async function openRequests(page: Page, selected: Control = control) {
  await page.goto(`/controls/${selected.id}`);
  const panel = page.getByRole("region", { name: "Evidence requests", exact: true });
  await expect(panel).toBeVisible();
  return panel;
}

async function fillRequest(page: Page, panel: Locator) {
  const request = panel.getByRole("button", { name: "Request evidence", exact: true });
  await expect(request).toBeEnabled();
  await request.press("Enter");
  const form = page.getByRole("dialog", { name: "Request evidence", exact: true });
  await expect(form).toBeVisible();
  const assigneeField = form.getByRole("combobox", { name: /^Assignee\b/ });
  await assigneeField.click();
  const option = page.getByRole("option", { name: /^Asha Assigned/ });
  await expect(option).toBeVisible();
  await assigneeField.press("ArrowDown");
  await page.keyboard.press("Enter");
  await expect(chosenPerson(form, "Assignee")).toHaveText("Asha Assigned");
  await form.getByLabel("Evidence requested").fill(`  ${open.prompt}  `);
  await form.getByLabel("Due date (UTC)").fill(open.dueOn);
  return form;
}

async function openRowAction(container: Locator, prompt: string, actionLabel: string) {
  await container.getByRole("button", { name: `More actions for ${prompt}`, exact: true }).click();
  await container.page().getByRole("menuitem", { name: actionLabel, exact: true }).click();
}

async function chooseNewSubmission(panel: Locator, prompt: string = open.prompt, viaMenu = true) {
  if (viaMenu) await openRowAction(panel, prompt, "Submit evidence");
  else await panel.getByRole("button", { name: "Submit evidence", exact: true }).press("Enter");
  const form = panel.page().getByRole("dialog", { name: "Submit evidence", exact: true });
  await expect(form).toBeVisible();
  await form.getByRole("radio", { name: "Reference a document kept elsewhere" }).check();
  await form.getByLabel("Evidence title").fill("Historical review memo");
  await form.getByLabel("Evidence date").fill("2026-12-04");
  await form.getByLabel("Document reference").fill("review_memo_21");
  await form.getByLabel("File checksum").fill("C".repeat(64));
  return form;
}

test("requests evidence with exact actor, revision and stable retry, after a recoverable empty list failure", async ({ page }) => {
  await mockWorkspace(page, () => requester);
  let reads = 0;
  const writes: components["schemas"]["CreateEvidenceRequest"][] = [];
  const sent: EvidenceRequest[] = [];
  await page.route(requests, (route) => {
    if (route.request().method() === "GET") return ++reads === 1
      ? route.fulfill({ status: 503, json: { error: "access_unavailable" } })
      : route.fulfill({ json: { access: requester, requests: sent, nextBefore: null } });
    writes.push(route.request().postDataJSON());
    if (writes.length === 1) return route.fulfill({ status: 400, json: { error: "invalid_due_date" } });
    if (writes.length === 2) return route.fulfill({ status: 503, json: { error: "access_unavailable" } });
    sent.push({ ...open, dueOn: "2026-12-08" });
    return route.fulfill({ status: 200, json: { access: requester, request: sent[0] } });
  });
  const panel = await openRequests(page);
  await expect(panel.getByRole("alert")).toContainText("Could not load evidence requests");
  await panel.getByRole("button", { name: "Retry" }).press("Enter");
  await expect(panel).toContainText("No evidence requests for this control.");
  const form = await fillRequest(page, panel);
  const send = form.getByRole("button", { name: "Send request", exact: true });
  await send.press("Enter");
  await expect(form.getByRole("alert").filter({ hasText: "Choose today or a later UTC date." })).toBeVisible();
  await form.getByLabel("Due date (UTC)").fill("2026-12-08");
  await send.press("Enter");
  await expect(form.getByRole("alert").filter({ hasText: "Could not send the evidence request. Try again." })).toBeVisible();
  await send.press("Enter");
  await expect(notifications(page).getByText("Evidence request sent.", { exact: true })).toBeVisible();
  await expect(panel.getByRole("button", { name: "Request evidence", exact: true })).toBeFocused();
  await expect(panel.getByRole("button", { name: "Submit evidence", exact: true })).toHaveCount(0);
  await panel.getByRole("button", { name: `More actions for ${open.prompt}`, exact: true }).click();
  await expect(page.getByRole("menuitem", { name: "Submit evidence", exact: true })).toHaveCount(0);
  await page.keyboard.press("Escape");
  expect(writes).toHaveLength(3);
  expect(writes[2]).toEqual({ workspaceId: requester.workspaceId, memberId: requester.memberId,
    requestId: writes[1]?.requestId, expectedRevision: control.revision, assigneeMemberId: assignee.memberId,
    prompt: open.prompt, dueOn: "2026-12-08" });
  expect(writes[2]).toEqual(writes[1]);
  expect(writes[0]?.requestId).not.toBe(writes[1]?.requestId);
});

test("evidence requests page by number, and a request sent from a later page shows on the first page without an extra row", async ({ page }) => {
  await mockWorkspace(page, () => requester);
  const listed: EvidenceRequest[] = [
    { ...open, id: "30", prompt: "Export the December access review." },
    { ...open, id: "29", prompt: "Attach the firewall change ticket." },
    { ...open, id: "20", prompt: "Record the backup restore drill." },
  ];
  await page.route(requests, (route) => {
    if (route.request().method() === "POST") {
      listed.unshift({ ...open, id: "40" });
      return route.fulfill({ status: 201, json: { access: requester, request: listed[0] } });
    }
    const before = new URL(route.request().url()).searchParams.get("before");
    const rest = listed.filter(({ id }) => before === null || BigInt(id) < BigInt(before));
    const shown = rest.slice(0, 2);
    return route.fulfill({ json: { access: requester, requests: shown, nextBefore: rest.length > 2 ? shown[1]!.id : null } });
  });
  const panel = await openRequests(page);
  const next = panel.getByRole("button", { name: "Go to next page" });
  const previous = panel.getByRole("button", { name: "Go to previous page" });
  await expect(panel).toContainText(listed[0]!.prompt);
  await next.click();
  await expect(panel).toContainText(listed[2]!.prompt);
  await expect(panel).not.toContainText(listed[0]!.prompt);
  await previous.click();
  await expect(panel).toContainText(listed[1]!.prompt);
  await expect(panel).not.toContainText(listed[2]!.prompt);
  await next.click();
  await expect(panel).toContainText(listed[2]!.prompt);

  // The list reads newest first, so the new request is on the first page, which is read again rather than given a row.
  const form = await fillRequest(page, panel);
  await form.getByRole("button", { name: "Send request", exact: true }).click();
  await expect(form).toHaveCount(0);
  await expect(panel).toContainText(open.prompt);
  await expect(panel).toContainText("Export the December access review.");
  await expect(panel).not.toContainText("Attach the firewall change ticket.");
  await expect(panel).not.toContainText("Record the backup restore drill.");
  await expect(previous).toBeDisabled();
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
      : route.fulfill({ status: 200, json: { access: assignee, request: submitted(originalEvidence, overdue, originalEvidence.id) } });
  });
  const panel = await openRequests(page, changed);
  await expect(panel.locator('[data-status-form="attention"]')).toContainText("Overdue");
  await expect(panel).toContainText(control.title);
  await expect(panel).toContainText("Revision 1");
  const initialReads = pages.length;
  const rowMenu = panel.getByRole("button", { name: `More actions for ${open.prompt}`, exact: true });
  await openRowAction(panel, open.prompt, "Submit evidence");
  const section = page.getByRole("dialog", { name: "Submit evidence", exact: true });
  await expect(section).toBeVisible();
  await section.getByRole("button", { name: "Cancel", exact: true }).press("Enter");
  await expect(rowMenu).toBeFocused();
  await openRowAction(panel, open.prompt, "Submit evidence");
  await section.getByRole("radio", { name: "Use evidence already on this control" }).check();
  await expect(section).toContainText("No evidence for this revision on this page. Load older records to check earlier entries.");
  await expect(section.getByRole("button", { name: "Submit evidence", exact: true })).toBeDisabled();
  await expect(section.getByRole("button", { name: `Choose evidence ${currentEvidence.id}`, exact: true })).toHaveCount(0);
  await section.getByRole("button", { name: "Load older existing evidence", exact: true }).click();
  await expect(section.getByRole("list", { name: "Existing evidence for this revision" })).toContainText("2 Dec 2026");
  await section.getByRole("button", { name: `Choose evidence ${originalEvidence.id}`, exact: true }).press("Enter");
  await expect(section).toContainText(originalEvidence.documentReference);
  const confirm = section.getByRole("button", { name: "Submit evidence", exact: true });
  await confirm.press("Enter");
  await expect(section.getByRole("alert")).toHaveText("Could not submit evidence. Try again.");
  await confirm.press("Enter");
  await expect(notifications(page).getByText("Evidence submitted.", { exact: true })).toBeVisible();
  await expect(rowMenu).toBeFocused();
  const row = panel.getByRole("listitem").filter({ hasText: open.prompt });
  // The response sent no person for the submitter: the row says so, never the member ID.
  await expect(row).toContainText("Submitted by Unknown member");
  await expect(row).not.toContainText(assignee.memberId);
  await expect(row).toContainText("Original custody receipt");
  await expect(row).not.toContainText("sha256:");
  await expect(section).toHaveCount(0);
  await expect(row.getByRole("link", { name: /Download/ })).toHaveCount(0);
  expect(pages.slice(initialReads)).toEqual([null, currentEvidence.id]);
  expect(writes[1]).toEqual(writes[0]);
  expect(writes[1]).toEqual({ workspaceId: assignee.workspaceId, memberId: assignee.memberId, requestId: writes[0]?.requestId,
    submission: { kind: "existing", manualEvidenceId: originalEvidence.id } });
});

test("records new custody against the request's historical revision through only the submission route", async ({ page }) => {
  await mockWorkspace(page, () => assignee, [changed]);
  await page.route(requests, (route) => route.fulfill({ json: { access: assignee, requests: [open], nextBefore: null } }));
  let standaloneWrites = 0;
  await page.route(manualPath, (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: { access: assignee, evidence: [], nextBefore: null } });
    }
    standaloneWrites += 1;
    return route.abort();
  });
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
  await form.getByRole("button", { name: "Submit evidence", exact: true }).press("Enter");
  await expect(notifications(page).getByText("Evidence submitted.", { exact: true })).toBeVisible();
  await expect(panel).toContainText("Historical review memo");
  await expect(panel).toContainText("Revision 1");
  await expect(panel).not.toContainText("Control revision 1");
  await expect(panel).not.toContainText("sha256:");
  expect(writes).toHaveLength(1);
  expect(writes[0]).toEqual({ workspaceId: assignee.workspaceId, memberId: assignee.memberId, requestId: writes[0]?.requestId, submission: exact });
  expect(standaloneWrites).toBe(0);
});

test("a stale create requires a deliberate current revision reload and keeps earlier requests pinned", async ({ page }) => {
  await mockWorkspace(page, () => requester);
  let reloads = 0;
  let stale = false;
  await page.route("**/api/controls/17/revisions*", (route) => {
    if (stale) reloads += 1;
    return route.fulfill({ json: { access: requester, revisions: stale ? [changed, control] : [control], nextBefore: null } });
  });
  const writes: components["schemas"]["CreateEvidenceRequest"][] = [];
  await page.route(requests, (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: { access: requester, requests: [open], nextBefore: null } });
    writes.push(route.request().postDataJSON());
    stale = true;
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
  await expect(panel).toContainText(control.title);
  await expect(panel).toContainText("Revision 1");
  await panel.getByRole("button", { name: "Request evidence", exact: true }).click();
  await expect(page.getByRole("dialog", { name: "Request evidence", exact: true })).toContainText(`${changed.title} (Revision 2)`);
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
    await page.goto("/controls/17");
    await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Request evidence", exact: true })).toHaveCount(0);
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
  await form.getByRole("button", { name: "Submit evidence", exact: true }).click();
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
  await form.getByRole("button", { name: "Submit evidence", exact: true }).click();
  await write;
  try {
    await page.goto(`/controls/${other.id}`);
    await expect(page.getByRole("heading", { name: other.title, exact: true })).toBeVisible();
  } finally {
    release();
    await settled;
  }
  await expect(page.getByRole("heading", { name: other.title, exact: true })).toBeVisible();
  await expect(page.getByText("Evidence submitted.", { exact: true })).toHaveCount(0);
});

const submittedRequest = submitted(originalEvidence);
const parentPath = "**/api/controls/17/evidence-requests/21";
const reviewPath = "**/api/controls/17/evidence-requests/21/review";
const child: EvidenceRequest = {
  ...open, id: "42", prompt: "Record the custodian return receipt.", dueOn: "2027-01-12", assigneeMemberId: requester.memberId,
  followsUpOn: { requestId: open.id, manualEvidenceId: originalEvidence.id },
};
const childPath = "**/api/controls/17/evidence-requests/42";
const acceptedReason = "The custodian reference and checksum match the submitted receipt.";
const followUpReason = "The original receipt covers rotation but omits the return confirmation.";
const accepted: EvidenceRequest = { ...submittedRequest,
  submission: { ...submittedRequest.submission!, manualEvidenceId: originalEvidence.id }, review: {
  decision: "accepted", reason: acceptedReason, manualEvidenceId: originalEvidence.id,
  reviewedAt: "2026-12-07T12:50:00.123456Z", reviewedByMemberId: requester.memberId, followUpRequestId: null,
} };
const followedUp: EvidenceRequest = { ...accepted, review: {
  ...accepted.review!, decision: "follow_up_requested", reason: followUpReason, followUpRequestId: child.id,
} };

async function acceptForm(panel: Locator) {
  await openRowAction(panel, open.prompt, "Review submission");
  const form = panel.page().getByRole("dialog", { name: "Review evidence", exact: true });
  const acceptOption = form.getByRole("radio", { name: "Accept evidence", exact: true });
  await expect(acceptOption).not.toBeChecked();
  await acceptOption.check();
  await form.getByLabel("Review reason").fill(`  ${acceptedReason}  `);
  return form;
}

async function fillFollowUp(page: Page, panel: Locator, dueOn: string, viaMenu = true) {
  if (viaMenu) await openRowAction(panel, open.prompt, "Review submission");
  else await panel.getByRole("button", { name: "Review submission", exact: true }).press("Enter");
  const review = page.getByRole("dialog", { name: "Review evidence", exact: true });
  await review.getByRole("radio", { name: "Accept and request follow-up", exact: true }).check();
  await review.getByLabel("Review reason").fill(followUpReason);
  const assigneeField = review.getByRole("combobox", { name: /^Assignee\b/ });
  await assigneeField.click();
  await expect(page.getByRole("option", { name: /^Reza Requesting/ })).toBeVisible();
  await assigneeField.press("ArrowDown");
  await page.keyboard.press("Enter");
  await expect(chosenPerson(review, "Assignee")).toHaveText("Reza Requesting");
  await review.getByLabel("Evidence requested").fill(child.prompt);
  await review.getByLabel("Due date (UTC)").fill(dueOn);
  return review;
}

test("loads the exact custody record before accepting and retries the same review receipt", async ({ page }) => {
  await mockWorkspace(page, () => requester, [changed]);
  await page.route(requests, (route) => route.fulfill({ json: { access: requester, requests: [submittedRequest], nextBefore: null } }));
  let details = 0;
  await page.route(parentPath, (route) => ++details === 1 ? route.fulfill({ status: 503, json: { error: "access_unavailable" } })
    : route.fulfill({ json: { access: requester, request: submittedRequest } }));
  const writes: components["schemas"]["ReviewEvidenceRequest"][] = [];
  await page.route(reviewPath, (route) => {
    writes.push(route.request().postDataJSON());
    return writes.length === 1 ? route.fulfill({ status: 503, json: { error: "access_unavailable" } })
      : route.fulfill({ status: 200, json: { access: requester, request: accepted } });
  });
  const panel = await openRequests(page, changed);
  await expect(panel).not.toContainText("sha256:");
  expect(details).toBe(0);
  await openRowAction(panel, open.prompt, "Review submission");
  await expect(panel.getByRole("alert")).toContainText("Could not load the submitted custody record");
  await expect(page.getByRole("dialog", { name: "Review evidence" })).toHaveCount(0);
  await panel.getByRole("button", { name: "Retry" }).press("Enter");
  const form = page.getByRole("dialog", { name: "Review evidence", exact: true });
  await expect(form).toContainText(originalEvidence.documentReference);
  await expect(form).toContainText(truncateMiddle(originalEvidence.documentDigest));
  await form.getByRole("radio", { name: "Accept evidence", exact: true }).check();
  await form.getByLabel("Review reason").fill(`  ${acceptedReason}  `);
  const accept = form.getByRole("button", { name: "Record review", exact: true });
  await accept.press("Enter");
  await expect(form.getByRole("alert")).toHaveText("Could not record the review. Try again.");
  await accept.press("Enter");
  const saved = panel.getByRole("region", { name: "Internal review", exact: true });
  await expect(saved).toContainText("Accepted");
  await expect(saved).toContainText("Reviewed by Unknown member");
  await expect(saved).not.toContainText(requester.memberId);
  await expect(notifications(page).getByText("Evidence acceptance recorded.", { exact: true })).toBeVisible();
  await expect(panel.getByRole("heading", { name: "Evidence requests", exact: true })).toBeFocused();
  expect(writes).toHaveLength(2);
  expect(writes[1]).toEqual(writes[0]);
  expect(writes[1]).toEqual({ workspaceId: requester.workspaceId, memberId: requester.memberId, requestId: writes[0]?.requestId,
    attempt: 1, review: { kind: "accepted", reason: acceptedReason } });
});

test("a submitted file a token uploaded names the token, and a member's file does not", async ({ page }) => {
  await mockWorkspace(page, () => requester, [changed]);
  const file = { documentId: "81", version: 1, digest: `sha256:${"e".repeat(64)}`, fileName: "key-receipt.pdf",
    contentType: "application/pdf", sizeBytes: 2048 };
  const withFile = (request: EvidenceRequest, stored: typeof file & { uploadedThrough?: string }): EvidenceRequest => ({
    ...request, submission: { ...request.submission!, document: stored },
  });
  const byScript = withFile(submittedRequest, { ...file, uploadedThrough: "Backup script" });
  const byMember = withFile({ ...submittedRequest, id: "22", prompt: "Record the member's receipt." }, file);
  await page.route(requests, (route) => route.fulfill({ json: { access: requester, requests: [byMember, byScript], nextBefore: null } }));
  const panel = await openRequests(page, changed);
  await expect(panel.getByRole("listitem").filter({ hasText: open.prompt })).toContainText("Backup script");
  const member = panel.getByRole("listitem").filter({ hasText: "Record the member's receipt." });
  await expect(member.getByText(file.fileName)).toBeVisible();
  await expect(member).not.toContainText(/API token/);
});

test("names the requester, submitter and reviewer instead of showing member IDs", async ({ page }) => {
  const priya = { id: requester.memberId, displayName: "Priya Shah", active: true };
  const daniel = { id: assignee.memberId, displayName: "Daniel Okafor", active: true };
  const named: EvidenceRequest = { ...accepted, assignee: daniel, requestedBy: priya,
    submission: { ...accepted.submission!, submittedBy: daniel }, review: { ...accepted.review!, reviewedBy: priya } };
  await mockWorkspace(page, () => requester);
  await page.route(requests, (route) => route.fulfill({ json: { access: requester, requests: [named], nextBefore: null } }));
  const panel = await openRequests(page);
  const row = panel.getByRole("listitem").filter({ hasText: open.prompt });
  await expect(row.getByText(daniel.displayName).filter({ hasText: /Assignee/ })).toHaveCount(1);
  await expect(row.getByText(priya.displayName).filter({ hasText: /Requested/ })).toHaveCount(1);
  await expect(row.getByText(daniel.displayName).filter({ hasText: /Submitted/ })).toHaveCount(1);
  await expect(row.getByText(priya.displayName).filter({ hasText: /Reviewed/ })).toHaveCount(1);
  await expect(row).not.toContainText("Revision 1");
  await expect(row).not.toContainText("Control revision 1");
  for (const member of [requester.memberId, assignee.memberId]) {
    await expect(row.locator("code").filter({ hasText: member })).toHaveCount(0);
  }
});

test("requests a historical follow-up and visits and submits its exact linked detail outside the list", async ({ page }) => {
  await mockWorkspace(page, () => requester, [changed]);
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({ json: {
    ...memberPage(requester, [[requester.memberId, "Reza Requesting"]]),
  } }));
  const detailIds: string[] = [];
  let childReads = 0;
  let parent = submittedRequest;
  await page.route(requests, (route) => route.fulfill({ json: { access: requester, requests: [parent], nextBefore: null } }));
  await page.route(parentPath, (route) => {
    detailIds.push(open.id);
    return route.fulfill({ json: { access: requester, request: parent } });
  });
  await page.route(childPath, (route) => {
    detailIds.push(child.id);
    if (++childReads === 1) return route.fulfill({ status: 503, json: { error: "access_unavailable" } });
    return route.fulfill({ json: { access: requester, request: child } });
  });
  const reviews: components["schemas"]["ReviewEvidenceRequest"][] = [];
  await page.route(reviewPath, (route) => {
    reviews.push(route.request().postDataJSON());
    if (reviews.length === 1) return route.fulfill({ status: 400, json: { error: "invalid_due_date" } });
    parent = followedUp;
    return route.fulfill({ status: reviews.length === 2 ? 201 : 200, json: { access: requester, request: parent } });
  });
  let childWrite: components["schemas"]["SubmitEvidenceRequest"] | undefined;
  await page.route(`${childPath}/submit`, (route) => {
    childWrite = route.request().postDataJSON();
    return route.fulfill({ status: 201, json: { access: requester, request: {
      ...child, status: "submitted", submission: { attempt: 1, submittedAt: "2026-12-08T02:00:00Z",
        submittedByMemberId: requester.memberId, manualEvidenceId: null,
        evidence: proposed({ ...originalEvidence, title: "Historical review memo", documentReference: "review_memo_21",
          documentDigest: `sha256:${"c".repeat(64)}`, evidenceOn: "2026-12-04" }) },
    } } });
  });
  const panel = await openRequests(page, changed);
  const review = await fillFollowUp(page, panel, "2026-12-01");
  const send = review.getByRole("button", { name: "Record review", exact: true });
  await send.press("Enter");
  await expect(review.getByRole("alert").filter({ hasText: "Choose today or a later UTC date." })).toBeVisible();
  await review.getByLabel("Due date (UTC)").fill(child.dueOn);
  await send.press("Enter");
  await expect(review.getByRole("alert").filter({ hasText: "Could not record the review. Try again." })).toBeVisible();
  await expect(panel.getByText("Follow-up request sent.", { exact: true })).toHaveCount(0);
  await send.press("Enter");
  await expect(review).toHaveCount(0);
  await expect(panel.getByRole("region", { name: "Internal review", exact: true })).toContainText("Follow-up requested");
  expect(detailIds).toEqual([open.id, child.id, child.id]);
  expect(reviews[2]).toEqual(reviews[1]);
  expect(reviews.at(-1)).toEqual({ workspaceId: requester.workspaceId, memberId: requester.memberId, requestId: reviews[1]?.requestId,
    attempt: 1, review: { kind: "follow_up_requested", reason: followUpReason,
      followUp: { assigneeMemberId: requester.memberId, prompt: child.prompt, dueOn: child.dueOn } } });
  const parentMenu = panel.getByRole("button", { name: `More actions for ${open.prompt}`, exact: true });
  await openRowAction(panel, open.prompt, "Open follow-up request");
  const linked = panel.getByRole("region", { name: "Linked evidence request", exact: true });
  await expect(linked.getByRole("heading", { name: "Linked evidence request", exact: true })).toBeFocused();
  await expect(linked).toContainText(child.prompt);
  await expect(linked).toContainText(control.title);
  await expect(linked).toContainText("Revision 1");
  const form = await chooseNewSubmission(linked, child.prompt);
  await form.getByRole("button", { name: "Submit evidence", exact: true }).press("Enter");
  await expect(form).toHaveCount(0);
  await expect(notifications(page).getByText("Evidence submitted.", { exact: true })).toBeVisible();
  await expect(linked).toContainText("Historical review memo");
  await expect(linked).toContainText("Revision 1");
  await expect(linked).not.toContainText("Control revision 1");
  expect(childWrite?.submission.kind).toBe("record");
  await openRowAction(linked, child.prompt, "Open parent request");
  await expect(linked).toContainText(open.prompt);
  await expect(linked).toContainText("Original custody receipt");
  await expect(linked.getByRole("region", { name: "Internal review", exact: true })).toContainText(followUpReason);
  await linked.getByRole("button", { name: "Back to evidence requests", exact: true }).press("Enter");
  await expect(parentMenu).toBeFocused();
  expect(detailIds).toEqual([open.id, child.id, child.id, child.id, open.id]);
});

test("a concurrent review retires the write form while the exact refresh retries", async ({ page }) => {
  await mockWorkspace(page, () => requester);
  await page.route(requests, (route) => route.fulfill({ json: { access: requester, requests: [submittedRequest], nextBefore: null } }));
  let reads = 0;
  await page.route(parentPath, (route) => {
    if (++reads === 2) return route.fulfill({ status: 503, json: { error: "access_unavailable" } });
    return route.fulfill({ json: { access: requester, request: reads === 1 ? submittedRequest : {
      ...accepted, review: { ...accepted.review!, reviewedByMemberId: assignee.memberId },
    } } });
  });
  let writes = 0;
  await page.route(reviewPath, (route) => {
    writes += 1;
    return route.fulfill({ status: 409, json: { error: "evidence_request_already_reviewed" } });
  });
  const panel = await openRequests(page);
  const form = await acceptForm(panel);
  await form.getByRole("button", { name: "Record review", exact: true }).press("Enter");
  const retry = panel.getByRole("button", { name: "Retry", exact: true });
  await expect(retry).toBeVisible();
  await expect(form).toHaveCount(0);
  await retry.press("Enter");
  const saved = panel.getByRole("region", { name: "Internal review", exact: true });
  await expect(saved).toContainText("Reviewed by Unknown member");
  await expect(saved).not.toContainText(assignee.memberId);
  await expect(notifications(page).getByText("A review is already recorded.", { exact: true })).toBeVisible();
  expect(writes).toBe(1);
  expect(reads).toBe(3);
});

test("rejects a shape-valid linked request with the wrong reciprocal custody ID or requester", async ({ page }) => {
  let access: WorkspaceAccess | undefined = requester;
  await mockWorkspace(page, () => access);
  await page.route(requests, (route) => route.fulfill({ json: { access: requester, requests: [followedUp], nextBefore: null } }));
  const wrong = "Another custody record’s follow-up";
  let changes: Partial<EvidenceRequest> = {};
  await page.route(childPath, (route) => {
    access = undefined;
    return route.fulfill({ json: { access: requester, request: { ...child, prompt: wrong, ...changes } } });
  });
  for (const mismatch of [{ followsUpOn: { requestId: open.id, manualEvidenceId: "99" } }, { requestedByMemberId: assignee.memberId }]) {
    changes = mismatch;
    access = requester;
    const panel = await openRequests(page);
    const linkedRead = page.waitForResponse(childPath);
    await openRowAction(panel, open.prompt, "Open follow-up request");
    expect((await linkedRead).status()).toBe(200);
    await expect(panel).toHaveCount(0);
    await expect(page.getByText(wrong, { exact: true })).toHaveCount(0);
  }
});

test("does not acknowledge a follow-up when the saved child has a different assignee", async ({ page }) => {
  let access: WorkspaceAccess | undefined = requester;
  await mockWorkspace(page, () => access);
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({ json: {
    ...memberPage(requester, [[requester.memberId, "Reza Requesting"]]),
  } }));
  await page.route(requests, (route) => route.fulfill({ json: { access: requester, requests: [submittedRequest], nextBefore: null } }));
  await page.route(parentPath, (route) => route.fulfill({ json: { access: requester, request: submittedRequest } }));
  await page.route(reviewPath, (route) => route.fulfill({ status: 201, json: { access: requester, request: followedUp } }));
  await page.route(childPath, (route) => {
    access = undefined;
    return route.fulfill({ json: { access: requester, request: { ...child, assigneeMemberId: assignee.memberId } } });
  });
  const panel = await openRequests(page);
  const form = await fillFollowUp(page, panel, child.dueOn);
  const recheck = page.waitForResponse((response) => response.url().endsWith("/api/session") && response.status() === 401);
  await form.getByRole("button", { name: "Record review", exact: true }).click();
  await recheck;
  await expect(panel).toHaveCount(0);
  await expect(page.getByText("Follow-up request sent.", { exact: true })).toHaveCount(0);
});

test("discards a late linked read after Back and preserves the current list and focus", async ({ page }) => {
  await mockWorkspace(page, () => requester);
  await page.route(requests, (route) => route.fulfill({ json: { access: requester, requests: [followedUp], nextBefore: null } }));
  let release!: () => void;
  let finish!: () => void;
  const held = new Promise<void>((resolve) => { release = resolve; });
  const settled = new Promise<void>((resolve) => { finish = resolve; });
  await page.route(childPath, async (route) => {
    await held;
    try {
      await route.fulfill({ status: 403, json: { error: "permission_denied" } });
    } catch {
      // Return to list cancels the linked read.
    } finally {
      finish();
    }
  });
  const panel = await openRequests(page);
  const trigger = panel.getByRole("button", { name: `More actions for ${open.prompt}`, exact: true });
  const read = page.waitForRequest(childPath);
  try {
    await openRowAction(panel, open.prompt, "Open follow-up request");
    await read;
    await panel.getByRole("button", { name: "Back to evidence requests", exact: true }).press("Enter");
    await expect(trigger).toBeFocused();
  } finally {
    release();
    await settled;
  }
  await expect(panel.getByRole("region", { name: "Internal review", exact: true })).toContainText("Follow-up requested");
  await expect(panel.getByRole("region", { name: "Linked evidence request", exact: true })).toHaveCount(0);
});

test("closing the review of a submission asks first once its decision was changed", async ({ page }) => {
  await mockWorkspace(page, () => requester, [changed]);
  await page.route(requests, (route) => route.fulfill({ json: { access: requester, requests: [submittedRequest], nextBefore: null } }));
  await page.route(parentPath, (route) => route.fulfill({ json: { access: requester, request: submittedRequest } }));
  const panel = await openRequests(page, changed);
  const openReview = async () => {
    await openRowAction(panel, open.prompt, "Review submission");
    const form = page.getByRole("dialog", { name: "Review evidence", exact: true });
    await expect(form).toBeVisible();
    return form;
  };
  await expectUntouchedClosesAtOnce(page, openReview);
  await expectChangedAsksFirst(page, openReview,
    (form) => form.getByRole("radio", { name: "Reject evidence", exact: true }).check(),
    (form) => expect(form.getByRole("radio", { name: "Reject evidence", exact: true })).toBeChecked());
});

test("closing the submission of evidence asks first once its classification was changed", async ({ page }) => {
  await mockWorkspace(page, () => assignee, [changed]);
  await page.route(requests, (route) => route.fulfill({ json: { access: assignee, requests: [open], nextBefore: null } }));
  const panel = await openRequests(page, changed);
  const openForm = async () => {
    await openRowAction(panel, open.prompt, "Submit evidence");
    const form = page.getByRole("dialog", { name: "Submit evidence", exact: true });
    await expect(form).toBeVisible();
    return form;
  };
  await expectUntouchedClosesAtOnce(page, openForm);
  await expectChangedAsksFirst(page, openForm,
    async (form) => {
      await form.getByRole("combobox", { name: /^Classification/ }).click();
      await page.getByRole("option", { name: "Confidential", exact: true }).click();
    },
    (form) => expect(form.getByRole("combobox", { name: /^Classification/ })).toContainText("Confidential"));
});

test("the focused evidence request page opens under a breadcrumb with header actions, a facts strip, inline people, Reassign in More menu, and History at level 2", async ({ page }) => {
  const priya = { id: requester.memberId, displayName: "Priya Shah", active: true };
  const daniel = { id: assignee.memberId, displayName: "Daniel Okafor", active: true };
  const initial: EvidenceRequest = {
    ...open,
    assignee: daniel,
    requestedBy: priya,
    reassignments: [{
      from: priya,
      to: daniel,
      reason: "Handed over for the quarter.",
      reassignedAt: "2026-12-03T09:00:00Z",
      reassignedBy: priya,
    }],
  };
  await mockWorkspace(page, () => assignee);
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({
    json: memberPage(assignee, [[requester.memberId, priya.displayName], [assignee.memberId, daniel.displayName]]),
  }));
  await page.route("**/api/controls/17/revisions", (route) =>
    route.fulfill({ json: { access: assignee, revisions: [control], nextBefore: null } }));
  await page.route(parentPath, (route) =>
    route.fulfill({ json: { access: assignee, request: initial } }));
  const writes: Array<Record<string, unknown>> = [];
  await page.route(`${parentPath}/reassign`, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    writes.push(body);
    return route.fulfill({
      status: 200,
      json: {
        access: assignee,
        request: {
          ...initial,
          assigneeMemberId: requester.memberId,
          assignee: priya,
          reassignments: [
            ...(initial.reassignments ?? []),
            {
              from: daniel,
              to: priya,
              reason: String(body.reason),
              reassignedAt: "2026-12-04T10:00:00Z",
              reassignedBy: daniel,
            },
          ],
        },
      },
    });
  });

  await page.goto(`/controls?control=${control.id}&request=${open.id}`);
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
  const title = page.getByRole("heading", { level: 1, name: open.prompt, exact: true });
  await expect(title).toBeFocused();

  const crumbs = page.getByRole("navigation", { name: "Evidence request navigation" });
  await expect(crumbs.getByRole("link", { name: "Controls", exact: true })).toHaveAttribute("href", "/controls");
  await expect(crumbs.getByRole("link", { name: control.title, exact: true })).toHaveAttribute("href", `/controls/${control.id}`);

  const header = page.locator("header").filter({ has: title });
  await expect(header.getByRole("button", { name: "Submit evidence", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Reassign", exact: true })).toHaveCount(0);

  const region = page.getByRole("region", { name: open.prompt, exact: true });
  await expect(region).toContainText(open.prompt);
  const facts = region.locator("dl").first();
  await expect(facts.getByRole("term")).toHaveText(["Status", "Control", "Assignee", "Requested"]);
  await expect(facts.getByText(priya.displayName)).toContainText("2 Dec 2026, 01:23 UTC");
  await expect(facts.getByText(daniel.displayName, { exact: true })).toBeVisible();

  const history = region.getByRole("region", { name: "History", exact: true });
  await expect(history.getByRole("heading", { level: 2, name: "History", exact: true })).toBeVisible();
  await expect(history.getByRole("listitem")).toHaveCount(1);

  await header.getByRole("button", { name: "More evidence request actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Reassign", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Reassign evidence request" });
  await expect(dialog).toBeVisible();
  await dialog.getByRole("combobox", { name: /^New assignee\b/ }).click();
  await page.getByRole("option", { name: /^Priya Shah/ }).click();
  await dialog.getByLabel("Reason").fill("Moving back to the requester.");
  await dialog.getByRole("button", { name: "Reassign request", exact: true }).click();

  await expect(dialog).toHaveCount(0);
  await expect(notifications(page).getByText("Evidence request reassigned.", { exact: true })).toBeVisible();
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({ assigneeMemberId: requester.memberId, reason: "Moving back to the requester." });
  await expect(header.getByRole("button", { name: "Submit evidence", exact: true })).toHaveCount(0);
  await expect(facts.getByText(priya.displayName, { exact: true })).toBeVisible();
  await expect(history.getByRole("listitem")).toHaveCount(2);
  await expect(title).toBeFocused();
});

test("the focused evidence request page retries a load failure and renders reviewed submission and follow-up links at level 2", async ({ page }) => {
  const priya = { id: requester.memberId, displayName: "Priya Shah", active: true };
  const daniel = { id: assignee.memberId, displayName: "Daniel Okafor", active: true };
  const reviewed: EvidenceRequest = {
    ...followedUp,
    assignee: daniel,
    requestedBy: priya,
    submission: { ...followedUp.submission!, attempt: 2, submittedBy: daniel },
    review: { ...followedUp.review!, reviewedBy: priya },
    history: [{
      submission: {
        attempt: 1,
        submittedAt: "2026-12-06T09:00:00Z",
        submittedByMemberId: assignee.memberId,
        submittedBy: daniel,
        manualEvidenceId: null,
        evidence: proposed({ ...originalEvidence, title: "Initial draft receipt" }),
      },
      review: {
        decision: "returned",
        reason: "Missing approval timestamp.",
        manualEvidenceId: null,
        reviewedAt: "2026-12-06T12:00:00Z",
        reviewedByMemberId: requester.memberId,
        reviewedBy: priya,
        followUpRequestId: null,
      },
    }],
  };
  await mockWorkspace(page, () => requester);
  await page.route("**/api/controls/17/revisions", (route) =>
    route.fulfill({ json: { access: requester, revisions: [control], nextBefore: null } }));
  let reads = 0;
  await page.route(parentPath, (route) => ++reads === 1
    ? route.fulfill({ status: 503, json: { error: "access_unavailable" } })
    : route.fulfill({ json: { access: requester, request: reviewed } }));

  await page.goto(`/controls?control=${control.id}&request=${open.id}`);
  const failure = page.getByRole("alert");
  await expect(failure.getByRole("heading", { level: 2 })).toBeVisible();
  await page.getByRole("button", { name: "Retry", exact: true }).click();

  const region = page.getByRole("region", { name: open.prompt, exact: true });
  await expect(region.getByRole("heading", { level: 1, name: open.prompt, exact: true })).toBeVisible();
  const submission = region.getByRole("region", { name: "Submission", exact: true });
  await expect(submission.getByRole("heading", { level: 2, name: "Submission", exact: true })).toBeVisible();
  await expect(submission.getByText(daniel.displayName)).toContainText(/Submitted/);
  await expect(region.locator("dl").first()).toContainText("Revision 1");
  await expect(submission).not.toContainText("Control revision 1");
  const history = region.getByRole("region", { name: "History", exact: true });
  await expect(history).toContainText("Initial draft receipt");
  await expect(history).not.toContainText("Control revision 1");
  const review = region.getByRole("region", { name: "Internal review", exact: true });
  await expect(review.getByRole("heading", { level: 2, name: "Internal review", exact: true })).toBeVisible();
  await expect(review.getByText(priya.displayName).filter({ hasText: /Reviewed/ })).toHaveCount(1);
  const related = region.getByRole("region", { name: "Related requests", exact: true });
  await expect(related.getByRole("link", { name: "Open follow-up request", exact: true }))
    .toHaveAttribute("href", `/controls?control=${control.id}&request=${child.id}`);
  expect(reads).toBe(2);
});

test("focused evidence request keeps the submission drawer and entered input when submit returns 400 validation errors", async ({ page }) => {
  const periodic: EvidenceRequest = {
    ...open,
    period: { start: "2026-12-01", end: "2026-12-31", reassignedFromMemberId: null, covered: false },
  };
  await mockWorkspace(page, () => assignee);
  await page.route("**/api/controls/17/revisions", (route) =>
    route.fulfill({ json: { access: assignee, revisions: [control], nextBefore: null } }));
  await page.route(parentPath, (route) =>
    route.fulfill({ json: { access: assignee, request: periodic } }));
  const writes: components["schemas"]["SubmitEvidenceRequest"][] = [];
  await page.route(submitPath, (route) => {
    writes.push(route.request().postDataJSON());
    if (writes.length === 1) return route.fulfill({ status: 400, json: { error: "evidence_date_outside_period" } });
    if (writes.length === 2) return route.fulfill({ status: 400, json: { error: "invalid_request" } });
    return route.fulfill({
      status: 201,
      json: {
        access: assignee,
        request: submitted({
          ...originalEvidence,
          id: "39",
          title: "Historical review memo",
          documentReference: "review_memo_21",
          documentDigest: `sha256:${"c".repeat(64)}`,
          evidenceOn: "2026-12-04",
          submittedByMemberId: assignee.memberId,
        }, periodic),
      },
    });
  });

  await page.goto(`/controls?control=${control.id}&request=${open.id}`);
  const region = page.getByRole("region", { name: open.prompt, exact: true });
  await expect(region.getByRole("heading", { level: 1, name: open.prompt, exact: true })).toBeVisible();

  const form = await chooseNewSubmission(region, open.prompt, false);
  await form.getByLabel("Evidence date").fill("2026-11-30");
  const submitButton = form.getByRole("button", { name: "Submit evidence", exact: true });
  await submitButton.click();

  await expect(form).toBeVisible();
  await expect(form.getByRole("alert").filter({ hasText: "The evidence date must fall within the period the evidence covers." })).toBeVisible();
  await expect(form.getByLabel("Evidence title")).toHaveValue("Historical review memo");
  await expect(form.getByLabel("Document reference")).toHaveValue("review_memo_21");
  await expect(form.getByLabel("File checksum")).toHaveValue("C".repeat(64));
  await expect(page.getByText("Evidence request unavailable")).toHaveCount(0);

  await form.getByLabel("Evidence date").fill("2026-12-04");
  await submitButton.click();
  await expect(form).toBeVisible();
  await expect(form.getByRole("alert").filter({ hasText: "Could not submit evidence. Try again." })).toBeVisible();
  await expect(form.getByLabel("Evidence title")).toHaveValue("Historical review memo");
  await expect(page.getByText("Evidence request unavailable")).toHaveCount(0);

  await submitButton.click();
  await expect(form).toHaveCount(0);
  await expect(notifications(page).getByText("Evidence submitted.", { exact: true })).toBeVisible();
  await expect(region.getByRole("region", { name: "Submission", exact: true })).toContainText("Historical review memo");
  expect(writes).toHaveLength(3);
  expect(writes[0]?.requestId).not.toBe(writes[1]?.requestId);
  expect(writes[2]).toEqual(writes[1]);
});

test("focused evidence request keeps the review drawer and entered follow-up input when review returns 400 invalid_due_date", async ({ page }) => {
  await mockWorkspace(page, () => requester);
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({
    json: memberPage(requester, [[requester.memberId, "Reza Requesting"]]),
  }));
  await page.route("**/api/controls/17/revisions", (route) =>
    route.fulfill({ json: { access: requester, revisions: [control], nextBefore: null } }));
  let current = submittedRequest;
  await page.route(parentPath, (route) =>
    route.fulfill({ json: { access: requester, request: current } }));
  await page.route(childPath, (route) =>
    route.fulfill({ json: { access: requester, request: child } }));
  const reviews: components["schemas"]["ReviewEvidenceRequest"][] = [];
  await page.route(reviewPath, (route) => {
    reviews.push(route.request().postDataJSON());
    if (reviews.length === 1) return route.fulfill({ status: 400, json: { error: "invalid_due_date" } });
    current = followedUp;
    return route.fulfill({ status: 201, json: { access: requester, request: current } });
  });

  await page.goto(`/controls?control=${control.id}&request=${open.id}`);
  const region = page.getByRole("region", { name: open.prompt, exact: true });
  await expect(region.getByRole("heading", { level: 1, name: open.prompt, exact: true })).toBeVisible();

  const review = await fillFollowUp(page, region, "2026-12-01", false);
  const recordButton = review.getByRole("button", { name: "Record review", exact: true });
  await recordButton.click();

  await expect(review).toBeVisible();
  await expect(review.getByRole("alert").filter({ hasText: "Choose today or a later UTC date." })).toBeVisible();
  await expect(review.getByLabel("Review reason")).toHaveValue(followUpReason);
  await expect(review.getByLabel("Evidence requested")).toHaveValue(child.prompt);
  await expect(page.getByText("Evidence request unavailable")).toHaveCount(0);

  await review.getByLabel("Due date (UTC)").fill(child.dueOn);
  await recordButton.click();

  await expect(review).toHaveCount(0);
  await expect(notifications(page).getByText("Follow-up request sent.", { exact: true })).toBeVisible();
  await expect(region.getByRole("region", { name: "Internal review", exact: true })).toContainText("Follow-up requested");
  expect(reviews).toHaveLength(2);
  expect(reviews[0]?.requestId).not.toBe(reviews[1]?.requestId);
});

test("focused evidence request keeps the reassign dialog on 404 when the request still reads, and withdraws once the request is gone", async ({ page }) => {
  const priya = { id: requester.memberId, displayName: "Priya Shah", active: true };
  const daniel = { id: assignee.memberId, displayName: "Daniel Okafor", active: true };
  const initial: EvidenceRequest = { ...open, assignee: daniel, requestedBy: priya };
  await mockWorkspace(page, () => assignee);
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({
    json: memberPage(assignee, [[requester.memberId, priya.displayName], [assignee.memberId, daniel.displayName]]),
  }));
  await page.route("**/api/controls/17/revisions", (route) =>
    route.fulfill({ json: { access: assignee, revisions: [control], nextBefore: null } }));
  let readable = true;
  let reads = 0;
  await page.route(parentPath, (route) => {
    reads += 1;
    return readable
      ? route.fulfill({ json: { access: assignee, request: initial } })
      : route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await page.route(`${parentPath}/reassign`, (route) =>
    route.fulfill({ status: 404, json: { error: "not_found" } }));

  await page.goto(`/controls?control=${control.id}&request=${open.id}`);
  const title = page.getByRole("heading", { level: 1, name: open.prompt, exact: true });
  await expect(title).toBeVisible();
  const readsOnOpen = reads;

  const header = page.locator("header").filter({ has: title });
  await header.getByRole("button", { name: "More evidence request actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Reassign", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Reassign evidence request" });
  await expect(dialog).toBeVisible();
  await dialog.getByRole("combobox", { name: /^New assignee\b/ }).click();
  await page.getByRole("option", { name: /^Priya Shah/ }).click();
  await dialog.getByLabel("Reason").fill("Handing over before leave.");
  const confirm = dialog.getByRole("button", { name: "Reassign request", exact: true });
  await confirm.click();

  await expect(dialog).toBeVisible();
  await expect(dialog.getByRole("alert").filter({ hasText: "The new assignee is unavailable." })).toBeVisible();
  await expect(dialog.getByLabel("Reason")).toHaveValue("Handing over before leave.");
  await expect(page.getByText("Evidence request unavailable")).toHaveCount(0);
  expect(reads).toBe(readsOnOpen + 1);

  readable = false;
  await confirm.click();
  await expect(dialog).toHaveCount(0);
  await expect(page.getByRole("alert").filter({ hasText: "Evidence request unavailable" })).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Evidence request navigation" }).getByRole("link", { name: "Controls" })).toBeVisible();
  expect(reads).toBe(readsOnOpen + 2);
});

test("focused evidence request keeps its way back to Controls while it loads and when it cannot load", async ({ page }) => {
  await mockWorkspace(page, () => requester);
  let answer: (() => Promise<void>) | undefined;
  let markAsked = () => {};
  const asked = new Promise<void>((resolve) => { markAsked = resolve; });
  await page.route(parentPath, (route) => {
    answer = () => route.fulfill({ status: 500, json: { error: "internal" } });
    markAsked();
  });

  await page.goto(`/controls?control=${control.id}&request=${open.id}`);
  await asked;
  const backToControls = page.getByRole("navigation", { name: "Evidence request navigation" }).getByRole("link", { name: "Controls" });
  await expect(backToControls).toHaveAttribute("href", "/controls");

  await answer!();
  await expect(page.getByRole("alert").filter({ hasText: "Could not load the evidence request" })).toBeVisible();
  await expect(backToControls).toHaveAttribute("href", "/controls");
});

test("control Evidence tab places Reassign and Change due date inside a row MoreMenu, and Change due date works from both the tab and focused request", async ({ page }) => {
  const priya = { id: requester.memberId, displayName: "Priya Shah", active: true };
  const daniel = { id: assignee.memberId, displayName: "Daniel Okafor", active: true };
  let current: EvidenceRequest = { ...open, assignee: daniel, requestedBy: priya, dueDateChanges: [] };
  await mockWorkspace(page, () => requester);
  await page.route(requests, (route) => route.fulfill({ json: { access: requester, requests: [current], nextBefore: null } }));
  await page.route(parentPath, (route) => route.fulfill({ json: { access: requester, request: current } }));
  const dueWrites: Array<components["schemas"]["BulkDueDate"]> = [];
  await page.route("**/api/workspace/evidence-requests/due-date", (route) => {
    const body = route.request().postDataJSON() as components["schemas"]["BulkDueDate"];
    dueWrites.push(body);
    current = {
      ...current,
      dueOn: body.dueOn,
      dueDateChanges: [
        ...(current.dueDateChanges ?? []),
        {
          fromDueOn: current.dueOn,
          toDueOn: body.dueOn,
          reason: body.reason,
          changedAt: "2026-12-05T10:00:00Z",
          changedBy: priya,
        },
      ],
    };
    return route.fulfill({ status: 201, json: { access: requester, updated: body.requests, skipped: [] } });
  });

  const panel = await openRequests(page);
  // Row actions live inside the row's MoreMenu and the row title links directly to the request (R5 / DESIGN-GATE check 3).
  await expect(panel.getByRole("link", { name: open.prompt, exact: true }))
    .toHaveAttribute("href", `/controls?control=${control.id}&request=${open.id}`);
  await expect(panel.getByRole("button", { name: "Reassign", exact: true })).toHaveCount(0);
  await expect(panel.getByRole("button", { name: "Change due date", exact: true })).toHaveCount(0);
  await expect(panel.getByRole("button", { name: "Submit evidence", exact: true })).toHaveCount(0);

  await panel.getByRole("button", { name: `More actions for ${open.prompt}`, exact: true }).click();
  await expect(page.getByRole("menuitem", { name: "Reassign", exact: true })).toBeVisible();
  await page.getByRole("menuitem", { name: "Change due date", exact: true }).click();
  const tabDialog = page.getByRole("dialog", { name: "Change due date", exact: true });
  await tabDialog.getByLabel("New due date (UTC)").fill("2027-01-15");
  await tabDialog.getByLabel("Reason").fill("Control tab rescheduling.");
  await tabDialog.getByRole("button", { name: "Change due date", exact: true }).click();
  await expect(tabDialog).toHaveCount(0);
  await expect(panel).toContainText("15 Jan 2027");
  await expect(panel).toContainText("Control tab rescheduling.");

  // Focused evidence request header MoreMenu Change due date.
  await page.goto(`/controls?control=${control.id}&request=${open.id}`);
  const title = page.getByRole("heading", { level: 1, name: open.prompt, exact: true });
  await expect(title).toBeVisible();
  const header = page.locator("header").filter({ has: title });
  await header.getByRole("button", { name: "More evidence request actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Change due date", exact: true }).click();
  const focusedDialog = page.getByRole("dialog", { name: "Change due date", exact: true });
  await focusedDialog.getByLabel("New due date (UTC)").fill("2027-02-20");
  await focusedDialog.getByLabel("Reason").fill("Focused page rescheduling.");
  await focusedDialog.getByRole("button", { name: "Change due date", exact: true }).click();
  await expect(focusedDialog).toHaveCount(0);
  await expect(page.getByRole("region", { name: open.prompt, exact: true })).toContainText("20 Feb 2027");
  await expect(page.getByRole("region", { name: open.prompt, exact: true })).toContainText("Focused page rescheduling.");
  expect(dueWrites.map((write) => ({ dueOn: write.dueOn, requests: write.requests }))).toEqual([
    { dueOn: "2027-01-15", requests: [{ controlId: control.id, id: open.id }] },
    { dueOn: "2027-02-20", requests: [{ controlId: control.id, id: open.id }] },
  ]);
});

test("submitting an external reference accepts an omitted checksum, rejects malformed checksums, and hides the checksum row when absent", async ({ page }) => {
  await mockWorkspace(page, () => assignee, [changed]);
  let current: EvidenceRequest = open;
  await page.route(requests, (route) => route.fulfill({ json: { access: assignee, requests: [current], nextBefore: null } }));
  const writes: components["schemas"]["SubmitEvidenceRequest"][] = [];
  await page.route(submitPath, (route) => {
    const body = route.request().postDataJSON() as components["schemas"]["SubmitEvidenceRequest"];
    writes.push(body);
    const sub = body.submission;
    const digest = sub.kind === "record" ? (sub.documentDigest ?? null) : null;
    current = submitted({
      ...originalEvidence,
      id: "40",
      title: sub.kind === "record" ? sub.title : "Submitted",
      documentReference: sub.kind === "record" ? sub.documentReference : "ref",
      documentDigest: digest,
      evidenceOn: sub.kind === "record" ? sub.evidenceOn : "2026-12-04",
      submittedByMemberId: assignee.memberId,
    });
    return route.fulfill({ status: 201, json: { access: assignee, request: current } });
  });

  const panel = await openRequests(page, changed);
  await openRowAction(panel, open.prompt, "Submit evidence");
  const form = page.getByRole("dialog", { name: "Submit evidence", exact: true });
  await form.getByRole("radio", { name: "Reference a document kept elsewhere" }).check();
  await form.getByLabel("Evidence title").fill("Cloud access review");
  await form.getByLabel("Document reference").fill("https://drive.example.com/Shared Drive/access review.pdf");
  await form.getByLabel("Evidence date").fill("2026-12-04");

  // Malformed checksum is rejected client-side before sending a request.
  await form.getByLabel(/File checksum/).fill("not-a-sha256");
  await form.getByRole("button", { name: "Submit evidence", exact: true }).click();
  await expect(form.getByLabel(/File checksum/)).toHaveAttribute("aria-invalid", "true");
  expect(writes).toHaveLength(0);

  // Clearing checksum submits cleanly with documentDigest: null and omits the SHA-256 row.
  await form.getByLabel(/File checksum/).fill("");
  await form.getByRole("button", { name: "Submit evidence", exact: true }).click();
  await expect(form).toHaveCount(0);
  await expect(notifications(page).getByText("Evidence submitted.", { exact: true })).toBeVisible();
  expect(writes).toHaveLength(1);
  expect(writes[0]?.submission).toEqual({
    kind: "record",
    title: "Cloud access review",
    documentReference: "https://drive.example.com/Shared Drive/access review.pdf",
    documentDigest: null,
    evidenceOn: "2026-12-04",
  });
  await expect(panel).toContainText("Cloud access review");
  await expect(panel).toContainText("Reference only, no stored file");
  await expect(panel.getByRole("button", { name: "Copy SHA-256 hash" })).toHaveCount(0);
  await expect(panel.getByText("SHA-256", { exact: true })).toHaveCount(0);
});

test("review follow-up assignee picker queries contribution:assigned_work operators and participants", async ({ page }) => {
  await mockWorkspace(page, () => requester);
  const memberQueries: Array<{ role: string | null; capability: string | null; reach: string | null }> = [];
  await page.route("**/api/workspace/members?*", (route) => {
    const params = new URL(route.request().url()).searchParams;
    const role = params.get("role");
    const capability = params.get("capability");
    const reach = params.get("reach");
    memberQueries.push({ role, capability, reach });
    if (role === "participant") {
      return route.fulfill({ json: memberPage(requester, [["jonas-weber", "Jonas Weber"]]) });
    }
    const people: Array<[string, string]> = capability === "contribution" && reach === "assigned_work"
      ? [[requester.memberId, "Reza Requesting"]]
      : [[requester.memberId, "Reza Requesting"], ["approver-only", "Avery ApproverOnly"]];
    return route.fulfill({ json: memberPage(requester, people) });
  });
  await page.route("**/api/controls/17/revisions", (route) =>
    route.fulfill({ json: { access: requester, revisions: [control], nextBefore: null } }));
  await page.route(parentPath, (route) =>
    route.fulfill({ json: { access: requester, request: submittedRequest } }));

  await page.goto(`/controls?control=${control.id}&request=${open.id}`);
  await page.getByRole("button", { name: "Review submission", exact: true }).click();
  const review = page.getByRole("dialog", { name: "Review evidence", exact: true });
  await review.getByRole("radio", { name: "Accept and request follow-up" }).check();
  await review.getByRole("combobox", { name: /^Assignee\b/ }).click();
  await expect(page.getByRole("option", { name: /^Reza Requesting/ })).toBeVisible();
  await expect(page.getByRole("option", { name: /^Jonas Weber/ })).toBeVisible();
  await expect(page.getByRole("option", { name: /^Avery ApproverOnly/ })).toHaveCount(0);
  expect(memberQueries).toContainEqual({ role: "operator", capability: "contribution", reach: "assigned_work" });
  expect(memberQueries).toContainEqual({ role: "participant", capability: null, reach: null });
});
