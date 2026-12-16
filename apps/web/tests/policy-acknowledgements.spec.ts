import { createHash } from "node:crypto";
import { expect, test, type Page } from "@playwright/test";
import { followRailLink } from "./support/workspaceNavigation";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type {
  PolicyDistributionOverview,
  PolicyDistributionRoundDetail,
} from "../src/policy-acknowledgements/transport";
import { routeChecks } from "./support/checkRoutes";
import { person } from "./support/people";
import { notifications } from "./support/toast";

type Assignment = components["schemas"]["PolicyAcknowledgementAssignment"];
type Revision = components["schemas"]["PolicyRevision"];
const participant = { workspaceId: "staff-fixture", memberId: "fixture-staff", role: "participant" } satisfies WorkspaceAccess;
const operator = { ...participant, memberId: "fixture-operator", role: "operator" } satisfies WorkspaceAccess;
const revokedMember = "previous-staff";
const first: Revision = {
  policyId: "9223372036854775807", revision: 1, title: "Production custody policy",
  content: `  Μυστικό · 封存\n\t<custody-text> & retain evidence\n${"c".repeat(330)}`,
  createdAt: "2026-12-02T15:00:00Z", createdByMemberId: operator.memberId, createdBy: person(operator.memberId, "Priya Shah"),
  state: "superseded", change: null, submission: null,
  review: { decision: "approved", reason: "Approved custody wording.", reviewedAt: "2026-12-02T15:10:00Z", reviewedByMemberId: operator.memberId,
    reviewedBy: person(operator.memberId, "Priya Shah"), singleOperator: false },
  publication: { publishedAt: "2026-12-02T18:00:00Z", publishedByMemberId: operator.memberId, publishedBy: person(operator.memberId, "Priya Shah"),
    effectiveFrom: "2026-12-02",
    nextReviewOn: null, supersedesRevision: null, approvalRecorded: true },
};
const latest: Revision = { ...first, revision: 2, state: "in_force", content: "The newest published wording belongs to this revision.",
  publication: { publishedAt: "2026-12-03T01:00:00Z", publishedByMemberId: operator.memberId, publishedBy: person(operator.memberId, "Priya Shah"),
    effectiveFrom: "2026-12-03",
    nextReviewOn: null, supersedesRevision: 1, approvalRecorded: true } };
const draft: Revision = { ...latest, revision: 3, content: "A draft that is not assigned to participants.", state: "draft", publication: null, review: null };
const digest = `sha256:${createHash("sha256").update("oc-policy-acknowledgement-v1\0").update(
  `[${JSON.stringify(participant.workspaceId)},${first.policyId},${first.revision},${JSON.stringify(first.title)},${JSON.stringify(first.content)}]`,
).digest("hex")}`;
const latestDigest = `sha256:${createHash("sha256").update("oc-policy-acknowledgement-v1\0").update(
  `[${JSON.stringify(participant.workspaceId)},${latest.policyId},${latest.revision},${JSON.stringify(latest.title)},${JSON.stringify(latest.content)}]`,
).digest("hex")}`;
const assignment: Assignment = {
  id: "37", policyId: first.policyId, revision: first.revision, title: first.title, publishedAt: first.publication!.publishedAt,
  recipientMemberId: participant.memberId, recipient: person(participant.memberId, "Marco Alvarez"),
  assignedAt: "2026-12-03T02:00:00Z", active: true, acknowledgedAt: null,
  dueOn: "2026-12-17", revisionDigest: digest, roundNumber: 1, state: "pending",
};
const text = { policyId: first.policyId, revision: first.revision, title: first.title, content: first.content,
  publishedAt: assignment.publishedAt, revisionDigest: digest, effectiveFrom: first.publication!.effectiveFrom,
  dueOn: assignment.dueOn, agreementStatement: "I have read and understood this policy." };
const acknowledged: Assignment = { ...assignment, acknowledgedAt: "2026-12-03T02:10:11.123456Z", state: "acknowledged" };
const listPath = /\/api\/policy-acknowledgements(?:\?|$)/;
const detailPath = "**/api/policy-acknowledgements/37";
const ackPath = `${detailPath}/acknowledge`;
const assignedView = "/assigned-policies";

function deferred() {
  let release!: () => void;
  const promise = new Promise<void>((resolve) => { release = resolve; });
  return { promise, release };
}

async function mockSession(page: Page, getAccess: () => WorkspaceAccess | undefined = () => participant) {
  await page.route("**/api/session", (route) => {
    const access = getAccess();
    return access ? route.fulfill({ json: access }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

async function openAssigned(page: Page) {
  const select = page.getByRole("button", { name: assignment.title, exact: true });
  await expect(select).toBeEnabled();
  await select.press("Enter");
  return page.getByRole("region", { name: "Assigned policy revision", exact: true });
}

test("identifies staff before any legacy route reads and acknowledges only verified assigned text", async ({ page }) => {
  const admission = deferred();
  const forbidden: string[] = [];
  page.on("request", (request) => {
    const path = new URL(request.url()).pathname;
    // The inbox's unread count is the member's own, read once they are identified.
    if (path === "/api/me/inbox/unread") return;
    if (path.startsWith("/api/") && path !== "/api/session" && !path.startsWith("/api/policy-acknowledgements")) forbidden.push(path);
  });
  await page.route("**/api/session", async (route) => {
    await admission.promise;
    await route.fulfill({ json: participant });
  });
  await page.route(listPath, (route) => route.fulfill({ json: { access: participant, assignments: [assignment], nextBefore: null } }));
  await page.route(detailPath, (route) => route.fulfill({ json: { access: participant, assignment, policy: text } }));
  const writes: components["schemas"]["AcknowledgePolicy"][] = [];
  await page.route(ackPath, (route) => {
    writes.push(route.request().postDataJSON());
    return writes.length === 1 ? route.fulfill({ status: 503, json: { error: "unavailable" } })
      : route.fulfill({ status: 201, json: { access: participant, assignment: acknowledged } });
  });

  const probing = page.waitForRequest("**/api/session");
  try {
    await page.goto("/?view=evidence&check=private", { waitUntil: "domcontentloaded" });
    await probing;
    await expect(page.getByRole("heading", { name: "Evidence", exact: true })).toHaveCount(0);
    expect(forbidden).toEqual([]);
  } finally {
    admission.release();
  }
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  await expect(page.getByRole("list", { name: "Checks", exact: true })).toHaveCount(0);
  expect(forbidden).toEqual([]);
  await page.goto(assignedView);
  await expect(page.getByRole("heading", { name: "Assigned policies", exact: true })).toBeVisible();
  await expect(page).toHaveURL(new RegExp(`${assignedView.replace("?", "\\?")}$`));
  await expect(page.getByRole("link", { name: /Overview|Evidence|Audit engagements|Policies/ })).toHaveCount(0);
  const detail = await openAssigned(page);
  await expect(detail.getByRole("heading", { name: "Assigned policy revision" })).toBeFocused();
  expect(await detail.locator("p").filter({ hasText: "<custody-text>" }).textContent()).toBe(first.content);
  await expect(page.locator("custody-text")).toHaveCount(0);
  await expect(detail.getByLabel("Assigned policy metadata")).toContainText("17 Dec 2026");
  await expect(detail).toContainText("I have read and understood this policy.");
  const submit = detail.getByRole("button", { name: "Acknowledge revision", exact: true });
  expect(writes).toEqual([]);
  await submit.press("Enter");
  await expect(detail.getByRole("alert").filter({ hasText: "Could not acknowledge the revision." })).toBeVisible();
  await submit.press("Enter");
  await expect(notifications(page).getByText("Policy revision acknowledged.", { exact: true })).toBeVisible();
  await expect(detail.locator(`time[datetime="${acknowledged.acknowledgedAt}"]`)).toContainText("02:10 UTC");
  await expect(detail).not.toContainText("02:10:11");
  expect(writes[1]).toEqual(writes[0]);
  expect(writes[1]).toEqual({ workspaceId: participant.workspaceId, memberId: participant.memberId,
    requestId: writes[0]?.requestId, revisionDigest: digest });
  expect(forbidden).toEqual([]);
});

test("an assigned policy downloads as the PDF of the assigned revision", { tag: "@webkit" }, async ({ page }) => {
  await mockSession(page);
  await page.route(listPath, (route) => route.fulfill({ json: { access: participant, assignments: [assignment], nextBefore: null } }));
  await page.route(detailPath, (route) => route.fulfill({ json: { access: participant, assignment, policy: text } }));
  await page.route(`${detailPath}/pdf`, (route) => route.fulfill({
    status: 200,
    headers: { "content-type": "application/pdf", "content-disposition": 'attachment; filename="production-custody-policy-revision-1.pdf"' },
    body: Buffer.from("%PDF-1.7\n%synthetic\n"),
  }));

  await page.goto(assignedView);
  const detail = await openAssigned(page);
  await expect(detail).toBeVisible();
  const download = detail.getByRole("button", { name: "Download PDF", exact: true });
  const saved = page.waitForEvent("download");
  await download.click();
  expect((await saved).suggestedFilename()).toBe("production-custody-policy-revision-1.pdf");
});

test("an assigned policy's PDF that the server fails to make leaves the assigned revision on screen and says so", async ({ page }) => {
  await mockSession(page);
  await page.route(listPath, (route) => route.fulfill({ json: { access: participant, assignments: [assignment], nextBefore: null } }));
  await page.route(detailPath, (route) => route.fulfill({ json: { access: participant, assignment, policy: text } }));
  await page.route(`${detailPath}/pdf`, (route) => route.fulfill({ status: 500, json: { error: "internal_error" } }));

  await page.goto(assignedView);
  const detail = await openAssigned(page);
  await detail.getByRole("button", { name: "Download PDF", exact: true }).click();
  await expect(notifications(page).getByRole("button", { name: "Retry", exact: true })).toBeVisible();
  await expect(detail).toBeVisible();
  await expect(page).toHaveURL(`${assignedView}?assignment=${assignment.id}`);
});

test("acknowledge all records every outstanding assignment with its listed digest and clears the list", async ({ page }) => {
  const second: Assignment = { ...assignment, id: "38", policyId: "48", title: "Clean desk policy", revisionDigest: `sha256:${"a".repeat(64)}` };
  // Lists come newest first.
  const done = [{ ...second, acknowledgedAt: "2026-12-03T02:10:12Z", state: "acknowledged" }, acknowledged] satisfies Assignment[];
  const writes: components["schemas"]["AcknowledgeAllPolicies"][] = [];
  await mockSession(page);
  await page.route(listPath, (route) => route.fulfill({
    json: { access: participant, assignments: writes.length > 0 ? done : [second, assignment], nextBefore: null },
  }));
  await page.route("**/api/policy-acknowledgements/acknowledge-all", (route) => {
    writes.push(route.request().postDataJSON());
    return route.fulfill({ json: { access: participant, acknowledged: done, skipped: [] } });
  });

  await page.goto(assignedView);
  await page.getByRole("button", { name: "Acknowledge all", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Acknowledge all?", exact: true });
  await expect(dialog.getByText(assignment.title, { exact: true })).toBeVisible();
  await expect(dialog.getByText(second.title, { exact: true })).toBeVisible();
  expect(writes).toEqual([]);
  await dialog.getByRole("button", { name: "Acknowledge 2 policies", exact: true }).click();

  await expect(notifications(page).getByText("Acknowledged 2 policies", { exact: true })).toBeVisible();
  await expect(dialog).toHaveCount(0);
  await expect(page.getByRole("button", { name: second.title, exact: true })).toBeVisible();
  expect(writes).toEqual([{
    workspaceId: participant.workspaceId, memberId: participant.memberId, requestId: writes[0]?.requestId,
    assignments: [{ id: second.id, revisionDigest: second.revisionDigest }, { id: assignment.id, revisionDigest: digest }],
  }]);
});

test("acknowledge all over more revisions than one request takes says how many stay outstanding", async ({ page }) => {
  // 503 outstanding assignments, newest first, 30 to a page; one request takes 500 of them.
  const all = Array.from({ length: 503 }, (_, index): Assignment => ({ ...assignment, id: String(1000 - index), title: `Policy ${index + 1}` }));
  const writes: components["schemas"]["AcknowledgeAllPolicies"][] = [];
  await mockSession(page);
  await page.route(listPath, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    const acknowledgedIds = new Set(writes.flatMap((write) => write.assignments.map(({ id }) => id)));
    const left = all.filter(({ id }) => !acknowledgedIds.has(id) && (before === null || Number(id) < Number(before)));
    const assignments = left.slice(0, 30);
    return route.fulfill({ json: { access: participant, assignments, nextBefore: left.length > 30 ? assignments.at(-1)!.id : null } });
  });
  await page.route("**/api/policy-acknowledgements/acknowledge-all", (route) => {
    const write = route.request().postDataJSON() as components["schemas"]["AcknowledgeAllPolicies"];
    writes.push(write);
    const done = write.assignments.map(({ id }) => ({ ...all.find((item) => item.id === id)!, acknowledgedAt: "2026-12-03T02:10:12Z", state: "acknowledged" as const }));
    return route.fulfill({ json: { access: participant, acknowledged: done, skipped: [] } });
  });

  await page.goto(assignedView);
  await page.getByRole("button", { name: "Acknowledge all", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Acknowledge all?", exact: true });
  await expect(dialog).toContainText("503");
  await dialog.getByRole("button", { name: "Acknowledge 500 policies", exact: true }).click();

  await expect(notifications(page).getByText(/\b3 policies\b/)).toBeVisible();
  expect(writes).toHaveLength(1);
  expect(writes[0]!.assignments).toHaveLength(500);
  await expect(page.getByRole("button", { name: all.at(-1)!.title, exact: true })).toBeVisible();
});

test("acknowledge all is offered while this page holds only acknowledged revisions, and a notice names what it skipped", async ({ page }) => {
  const newer: Assignment = { ...acknowledged, id: "40", policyId: "48", title: "Clean desk policy", revisionDigest: `sha256:${"a".repeat(64)}` };
  await mockSession(page);
  await page.route(listPath, (route) => route.fulfill({
    json: new URL(route.request().url()).searchParams.get("before") === null
      ? { access: participant, assignments: [newer], nextBefore: newer.id }
      : { access: participant, assignments: [assignment], nextBefore: null },
  }));
  await page.route("**/api/policy-acknowledgements/acknowledge-all", (route) => route.fulfill({
    json: { access: participant, acknowledged: [], skipped: [{ id: assignment.id, reason: "changed" }] },
  }));

  await page.goto(assignedView);
  await expect(page.getByRole("button", { name: newer.title, exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Acknowledge all", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Acknowledge all?", exact: true });
  await expect(dialog.getByText(assignment.title, { exact: true })).toBeVisible();
  await expect(dialog.getByText(newer.title, { exact: true })).toHaveCount(0);
  await dialog.getByRole("button", { name: "Acknowledge 1 policy", exact: true }).click();

  await expect(dialog).toHaveCount(0);
  await expect(page.getByRole("status").filter({ hasText: assignment.title })).toBeVisible();
  await expect(notifications(page).getByText(/^Acknowledged/)).toHaveCount(0);
});

test("discards a revoked same-identity grant and ignores an older retained response", async ({ page }) => {
  await mockSession(page);
  let holdDetail = false;
  let live = true;
  const held = deferred();
  const finished = deferred();
  await page.route(listPath, (route) => route.fulfill({ json: { access: participant, assignments: live ? [assignment] : [], nextBefore: null } }));
  await page.route(detailPath, async (route) => {
    const allowed = live;
    if (holdDetail) {
      holdDetail = false;
      await held.promise;
      try {
        await route.fulfill({ json: { access: participant, assignment, policy: text } });
      } catch {
        // The newer live grant check has canceled this response.
      } finally {
        finished.release();
      }
      return;
    }
    if (allowed) await route.fulfill({ json: { access: participant, assignment, policy: text } });
    else await route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await page.goto(assignedView);
  const detail = await openAssigned(page);
  await expect(detail).toContainText("<custody-text>");
  holdDetail = true;
  const older = page.waitForRequest(detailPath);
  try {
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await older;
    await expect(detail).toContainText("<custody-text>");
    live = false;
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await expect(page.getByRole("heading", { name: "No assigned policies" })).toBeVisible();
  } finally {
    held.release();
    await finished.promise;
  }
  await expect(notifications(page).getByText("This assignment is unavailable.", { exact: true })).toBeVisible();
  await expect(page.getByText("<custody-text>")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Acknowledge revision", exact: true })).toHaveCount(0);
});

test("deep-linked assignment preserves focus across routine grant checks and does not interrupt a pending acknowledgement", async ({ page }) => {
  const now = new Date(assignment.assignedAt);
  await page.clock.install({ time: now });
  await page.clock.pauseAt(now);
  await mockSession(page);
  await page.route(listPath, (route) => route.fulfill({ json: { access: participant, assignments: [assignment], nextBefore: null } }));
  let detailReads = 0;
  await page.route(detailPath, (route) => {
    detailReads += 1;
    return route.fulfill({ json: { access: participant, assignment, policy: text } });
  });
  const write = deferred();
  await page.route(ackPath, async (route) => {
    await write.promise;
    await route.fulfill({ status: 201, json: { access: participant, assignment: acknowledged } });
  });

  await page.goto(`${assignedView}?assignment=37`);
  const detail = page.getByRole("region", { name: "Assigned policy revision", exact: true });
  await expect(detail).toBeVisible();
  await expect(page).toHaveTitle(/^Production custody policy · /);
  await expect(detail.getByLabel("Assigned policy metadata")).toContainText("17 Dec 2026");
  await expect(detail).toContainText("I have read and understood this policy.");
  const submit = detail.getByRole("button", { name: "Acknowledge revision", exact: true });
  await submit.focus();
  await expect(submit).toBeFocused();
  expect(detailReads).toBe(1);
  const sessionCheck = page.waitForResponse("**/api/session");
  const background = page.waitForResponse(detailPath);
  await page.clock.runFor(15_000);
  expect((await sessionCheck).status()).toBe(200);
  expect((await background).status()).toBe(200);
  expect(detailReads).toBe(2);
  await expect(submit).toBeFocused();
  await expect(submit).toBeVisible();

  // Start the write just before the next interval, within its normal request deadline.
  await page.clock.runFor(14_000);
  expect(detailReads).toBe(2);
  const started = page.waitForRequest(ackPath);
  try {
    await submit.press("Enter");
    await started;
    const before = detailReads;
    const probe = page.waitForResponse("**/api/session");
    await page.clock.runFor(2_000);
    expect((await probe).status()).toBe(200);
    expect(detailReads).toBe(before);
    await expect(submit).toBeVisible();
  } finally {
    write.release();
  }
  await expect(notifications(page).getByText("Policy revision acknowledged.", { exact: true })).toBeVisible();
});

test("revalidates expanded assignments without losing older rows or keyboard focus", async ({ page }) => {
  const now = new Date(assignment.assignedAt);
  await page.clock.install({ time: now });
  await page.clock.pauseAt(now);
  await mockSession(page);
  const revokedDuringPaging = { ...assignment, id: "38", title: "Policy revoked during paging" };
  const revokedWhileFocused = { ...assignment, id: "39", title: "Older assignment being revoked" };
  let live = [
    ...Array.from({ length: 30 }, (_, index) => ({ ...assignment, id: String(70 - index), title: `Assigned policy ${70 - index}` })),
    revokedWhileFocused, revokedDuringPaging, assignment,
  ];
  const held = deferred();
  const settled = deferred();
  let holdOlder = true;
  let heldStarted = false;
  const pageTwoStatuses: number[] = [];
  page.on("response", (response) => {
    if (listPath.test(response.url()) && new URL(response.url()).searchParams.has("before")) {
      pageTwoStatuses.push(response.status());
    }
  });
  await page.route(listPath, async (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    const eligible = before ? live.filter(({ id }) => BigInt(id) < BigInt(before)) : live;
    const assignments = eligible.slice(0, 30);
    const json = { access: participant, assignments, nextBefore: eligible.length > 30 ? assignments.at(-1)?.id : null };
    if (before && holdOlder) {
      holdOlder = false;
      heldStarted = true;
      await held.promise;
      try {
        await route.fulfill({ json });
      } catch {
        // The focus-triggered scope check cancels the older paging request.
      } finally {
        settled.release();
      }
      return;
    }
    await route.fulfill({ json });
  });
  await page.route(detailPath, (route) => route.fulfill({ json: { access: participant, assignment, policy: text } }));

  await page.goto(assignedView);
  const older = page.getByRole("button", { name: assignment.title, exact: true });
  try {
    await page.getByRole("navigation", { name: "Assigned policy pages" }).getByRole("button", { name: /next/i }).press("Enter");
    await expect.poll(() => heldStarted).toBe(true);
    live = live.filter(({ id }) => id !== revokedDuringPaging.id);
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await expect(older).toBeVisible();
    await expect(page.getByRole("button", { name: revokedDuringPaging.title, exact: true })).toHaveCount(0);
  } finally {
    held.release();
    if (heldStarted) await settled.promise;
  }

  await older.focus();
  const checkedBeforeTick = pageTwoStatuses.length;
  await page.clock.runFor(15_000);
  await expect.poll(() => pageTwoStatuses.slice(checkedBeforeTick)).toEqual([200]);
  await expect(older).toBeFocused();
  await expect(page.getByRole("button", { name: revokedDuringPaging.title, exact: true })).toHaveCount(0);

  const detail = await openAssigned(page);
  await expect(detail).toContainText("<custody-text>");
  await page.getByRole("button", { name: "Back to assigned policies", exact: true }).press("Enter");
  await expect(older).toBeFocused();

  const revoked = page.getByRole("button", { name: revokedWhileFocused.title, exact: true });
  await revoked.focus();
  live = live.filter(({ id }) => id !== revokedWhileFocused.id);
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(revoked).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Assigned policy revisions", exact: true })).toBeFocused();
  await expect(older).toBeVisible();
});

test("assigned policies page by number: Next and Previous move one page, and a reload keeps the page", async ({ page }) => {
  // The clock stands still, so no routine revalidation reads the list while the reads of Previous and Next are counted.
  const now = new Date(assignment.assignedAt);
  await page.clock.install({ time: now });
  await page.clock.pauseAt(now);
  await mockSession(page);
  const live = Array.from({ length: 31 }, (_, index) => ({ ...assignment, id: String(80 - index), title: `Assigned policy ${80 - index}` }));
  const reads: Array<string | null> = [];
  await page.route(listPath, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    reads.push(before);
    const eligible = before ? live.filter(({ id }) => BigInt(id) < BigInt(before)) : live;
    const assignments = eligible.slice(0, 30);
    return route.fulfill({ json: { access: participant, assignments, nextBefore: eligible.length > 30 ? assignments.at(-1)!.id : null } });
  });

  await page.goto(assignedView);
  const pager = page.getByRole("navigation", { name: "Assigned policy pages" });
  const newest = page.getByRole("button", { name: "Assigned policy 80", exact: true });
  const oldest = page.getByRole("button", { name: "Assigned policy 50", exact: true });
  await expect(newest).toBeVisible();
  await expect(oldest).toHaveCount(0);

  // Next reads only the page after the one read last, and Previous and Next show pages read before without reading.
  reads.length = 0;
  await pager.getByRole("button", { name: /next/i }).click();
  await expect(oldest).toBeVisible();
  await expect(newest).toHaveCount(0);
  await expect(page).toHaveURL(/[?&]page=2(?:&|$)/);
  expect(reads).toEqual(["51"]);
  await pager.getByRole("button", { name: /previous/i }).click();
  await expect(newest).toBeVisible();
  await pager.getByRole("button", { name: /next/i }).click();
  await expect(oldest).toBeVisible();
  expect(reads).toEqual(["51"]);

  await page.reload();
  await expect(oldest).toBeVisible();
  await expect(newest).toHaveCount(0);

  await pager.getByRole("button", { name: /previous/i }).click();
  await expect(newest).toBeVisible();
  await expect(oldest).toHaveCount(0);
});

test("rejects an otherwise scoped assigned detail when its literal text does not match the digest", async ({ page }) => {
  let access: WorkspaceAccess | undefined = participant;
  await mockSession(page, () => access);
  await page.route(listPath, (route) => route.fulfill({ json: { access: participant, assignments: [assignment], nextBefore: null } }));
  const wrong = "Wrong document for the same revision";
  await page.route(detailPath, (route) => {
    access = undefined;
    return route.fulfill({ json: { access: participant, assignment, policy: { ...text, content: wrong } } });
  });
  await page.goto(assignedView);
  const detail = await openAssigned(page);
  await expect(page.getByRole("heading", { name: "Sign in to view assigned policies", exact: true })).toBeVisible();
  await expect(detail).toHaveCount(0);
  await expect(page.getByText(wrong, { exact: true })).toHaveCount(0);
});

test("operators assign the exact published revision and retain active and revoked assignment history", async ({ page }) => {
  await mockSession(page, () => operator);
  const policy = { id: first.policyId, title: draft.title, currentRevision: draft.revision, currentState: "draft",
    latestPublishedRevision: latest.revision, lastPublishedAt: latest.publication!.publishedAt, createdAt: first.createdAt,
    createdByMemberId: operator.memberId, ownerMemberId: operator.memberId, reviewIntervalMonths: null, inForceRevision: latest.revision,
    effectiveFrom: latest.publication!.effectiveFrom, nextReviewOn: null, reviewDue: false, retiredAt: null };
  const policyPath = `**/api/program/policies/${first.policyId}`;
  const directoryPerson: components["schemas"]["PolicyDirectoryPerson"] = {
    id: "501", memberId: participant.memberId, memberRole: "participant", externalRef: null,
    displayName: "Marco Alvarez", email: "marco@northwind.example", department: "Operations",
    active: true, joinedOn: "2026-01-10", leftOn: null, leftAt: null, groups: [], activeWorkspaceExclusion: null,
  };
  const legacyRevoked: Assignment = {
    ...acknowledged,
    id: "35",
    revision: latest.revision,
    publishedAt: latest.publication!.publishedAt,
    revisionDigest: latestDigest,
    recipientMemberId: revokedMember,
    recipient: person(revokedMember, "Lena Fischer", false),
    active: false,
  };
  const createdRound: components["schemas"]["PolicyDistributionRoundSummary"] = {
    id: "801", policyId: first.policyId, revision: latest.revision, roundNumber: 1, trigger: "initial",
    revisionDigest: latestDigest, dueDays: 14, dueOn: "2026-12-17", nextRenewalOn: null, renewalDue: false,
    issuedAt: "2026-12-03T02:00:00Z", issuedByMemberId: operator.memberId,
    issuedBy: person(operator.memberId, "Priya Shah"), closedAt: null,
    counts: { total: 1, requiredTotal: 1, acknowledged: 0, pending: 1, overdue: 0, excluded: 0, notRequired: 0 },
  };
  const createdRoundDetail: PolicyDistributionRoundDetail = {
    access: operator,
    policyId: first.policyId,
    policyTitle: draft.title,
    round: createdRound,
    counts: createdRound.counts,
    recipients: [{
      id: "901", personId: directoryPerson.id, memberId: participant.memberId, displayName: directoryPerson.displayName,
      email: directoryPerson.email, sourceKind: "direct", sourceGroupId: null, sourceGroupName: null,
      addedAt: "2026-12-03T02:00:00Z", addedReason: "initial_snapshot", dueOn: "2026-12-17",
      assignmentId: "38", state: "pending", acknowledgedAt: null, acknowledgedRevisionDigest: null,
      closedReason: null, closedAt: null, lastRemindedAt: null, reminderCount: 0,
    }],
    nextBefore: null,
    snapshotHistory: [{
      id: "951", roundId: createdRound.id, recipientId: null, kind: "round_issued",
      detail: "Issued round 1 for revision 2", actorMemberId: operator.memberId,
      actor: person(operator.memberId, "Priya Shah"), recordedAt: "2026-12-03T02:00:00Z",
    }],
    nextHistoryBefore: null,
    snapshotHistoryTotal: 1,
  };

  let issued = false;
  let legacyReads = 0;
  let distributionReads = 0;
  const writes: components["schemas"]["CreatePolicyDistributionRound"][] = [];

  await page.route("**/api/program/policies", (route) => route.fulfill({ json: { access: operator, policies: [policy], nextBefore: null } }));
  await page.route(policyPath, (route) => route.fulfill({
    json: { access: operator, policy, currentRevision: draft, lastPublishedRevision: latest, inForceRevision: latest } }));
  await page.route(new RegExp(`/api/program/policies/${first.policyId}/comparison\\?`), (route) => route.fulfill({ json: { access: operator, from: latest, to: draft,
    changes: [{ kind: "removed", text: latest.content }, { kind: "added", text: draft.content }] } }));
  await page.route(`${policyPath}/revisions`, (route) => route.fulfill({ json: { access: operator, revisions: [draft, latest, first], nextBefore: null } }));
  await page.route(`${policyPath}/distribution`, (route) => {
    distributionReads += 1;
    const overview: PolicyDistributionOverview = {
      access: operator,
      policyId: first.policyId,
      inForceRevision: latest.revision,
      settings: { dueDays: 14, renewalIntervalMonths: null, updatedAt: null, updatedByMemberId: null, updatedBy: null },
      audienceRules: { groups: [], people: [] },
      rounds: issued ? [createdRound] : [],
      nextBefore: null,
      latestOpenRoundId: issued ? createdRound.id : null,
      latestOpenCounts: issued ? createdRound.counts : null,
      renewalDueOn: null,
      legacyAssignmentsCount: 1,
      legacyAcknowledgedCount: 1,
    };
    return route.fulfill({ json: overview });
  });
  await page.route(`${policyPath}/distribution/rounds`, (route) => {
    writes.push(route.request().postDataJSON());
    if (writes.length === 1) return route.fulfill({ status: 503, json: { error: "unavailable" } });
    issued = true;
    return route.fulfill({ status: 201, json: createdRoundDetail });
  });
  await page.route(`${policyPath}/distribution/rounds/${createdRound.id}*`, (route) =>
    route.fulfill({ json: createdRoundDetail }));
  await page.route(`${policyPath}/revisions/2/acknowledgements`, (route) => {
    legacyReads += 1;
    expect(route.request().method()).toBe("GET");
    return route.fulfill({ json: { access: operator, assignments: [legacyRevoked], nextBefore: null } });
  });
  await page.route(/\/api\/program\/policy-audience\/groups(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, groups: [], nextBefore: null } }));
  await page.route("**/api/program/policy-audience/people*", (route) =>
    route.fulfill({ json: { access: operator, people: [directoryPerson], nextBefore: null } }));

  await page.goto("/?view=policies");
  await page.getByRole("table", { name: "Policies" }).getByRole("link", { name: first.title, exact: true }).click();
  await page.getByRole("dialog", { name: first.title }).getByRole("link", { name: "Open full record", exact: true }).click();
  const current = page.getByRole("region", { name: "Current revision", exact: true });
  await expect(current).toContainText("Revision 3");
  await expect(current.getByRole("button", { name: "View acknowledgements" })).toHaveCount(0);
  expect(legacyReads + distributionReads).toBe(0);

  await page.getByRole("tab", { name: "Acknowledgements", exact: true }).click();
  const ackSection = page.getByRole("region", { name: "Distribution", exact: true });
  await expect(ackSection.getByRole("button", { name: "View acknowledgements" })).toHaveCount(0);
  const legacyTable = ackSection.getByRole("table", { name: "Direct policy acknowledgement assignments" });
  await expect(legacyTable).toContainText("Lena Fischer");
  await expect(legacyTable).toContainText("Acknowledged");
  expect(legacyReads).toBe(1);

  await page.getByRole("tab", { name: "History", exact: true }).click();
  await page.getByRole("region", { name: "Revision history", exact: true }).getByRole("button", { name: /^Revision 1\b/ }).press("Enter");
  const historic = page.getByRole("region", { name: "Policy revision 1", exact: true });
  await expect(historic).toBeVisible();
  await expect(historic.getByRole("link")).toHaveCount(0);
  await expect(historic.getByRole("button", { name: "View point-in-time roster", exact: true })).toBeVisible();

  await page.getByRole("button", { name: "Assign policy", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Assign policy" });
  await expect(drawer).toBeVisible();
  await drawer.getByRole("button", { name: /^People/ }).click();
  await page.getByRole("option", { name: /Marco Alvarez/ }).click();
  await page.keyboard.press("Escape");
  const submit = drawer.getByRole("button", { name: "Assign policy", exact: true });
  await expect(submit).toBeEnabled();
  await submit.click();
  await expect(drawer.getByRole("alert").filter({ hasText: "Could not distribute this policy revision. Try again." })).toBeVisible();
  await submit.click();
  await expect(drawer).toHaveCount(0);
  await expect(notifications(page).getByText("Round 1 issued to 1 person.", { exact: true })).toBeVisible();

  const recipientsTable = page.getByRole("table", { name: "Policy acknowledgement recipients" });
  await expect(recipientsTable).toContainText("Marco Alvarez");
  await expect(recipientsTable).toContainText("Pending");
  expect(writes).toHaveLength(2);
  expect(writes[1]).toEqual(writes[0]);
  expect(writes[1]).toEqual({
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    requestId: writes[0]?.requestId,
    trigger: "initial",
    groupIds: [],
    personIds: [directoryPerson.id],
    dueDays: 14,
    dueOn: null,
    renewalIntervalMonths: null,
    saveAsPolicyDefaults: true,
  });
});

test("allows any authenticated workspace role on assigned policies and rejects demo or signed-out access", async ({ page }) => {
  let access: WorkspaceAccess | undefined;
  await mockSession(page, () => access);
  let reads = 0;
  await page.route(listPath, (route) => {
    reads += 1;
    return route.fulfill({ json: { access, assignments: [], nextBefore: null } });
  });
  await page.goto(assignedView);
  await expect(page.getByRole("heading", { name: "Sign in to view assigned policies", exact: true })).toBeVisible();
  expect(reads).toBe(0);

  access = { workspaceId: "demo", memberId: "demo-member", role: "operator" };
  await page.goto(assignedView);
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  expect(reads).toBe(0);

  for (const role of ["operator", "reviewer", "tester"] as const) {
    access = { ...operator, role };
    await page.goto(assignedView);
    await expect(page.getByRole("heading", { name: "No assigned policies", exact: true })).toBeVisible();
  }
  expect(reads).toBe(3);
});

test("an authoritative participant session retires a later in-flight legacy view", async ({ page }) => {
  const sessionGate = deferred();
  const evidenceGate = deferred();
  const evidenceFinished = deferred();
  let mode: "operator" | "hold-participant" | "participant" = "operator";
  let checksRequests = 0;
  await page.route("**/api/session", async (route) => {
    const current = mode;
    if (current === "hold-participant") {
      await sessionGate.promise;
      mode = "participant";
    }
    await route.fulfill({ json: current === "operator" ? operator : participant });
  });
  await page.route("**/api/overview", (route) => route.fulfill({ json: { access: operator, total: 0, passed: 0, failed: 0,
    insufficientEvidence: 0, repositoryCount: 0, latestCheckedAt: null, recentChecks: [] } }));
  await page.route("**/api/connectors/github/schedule*", (route) => route.fulfill({ status: 404 }));
  await page.route("**/api/remediations/github*", (route) => route.fulfill({ status: 404 }));
  await routeChecks(page, async (route) => {
    checksRequests += 1;
    await evidenceGate.promise;
    try {
      await route.fulfill({ json: { access: operator, checks: [] } });
    } catch {
      // Applying the participant session cancels the legacy graph read.
    } finally {
      evidenceFinished.release();
    }
  });
  await page.route(listPath, (route) => route.fulfill({ json: { access: participant, assignments: [], nextBefore: null } }));

  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Home", level: 1 })).toBeVisible();
  const navigation = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  mode = "hold-participant";
  const probe = page.waitForRequest("**/api/session");
  const checks = page.waitForRequest("**/api/check-summaries*");
  try {
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await probe;
    await followRailLink(navigation, "Evidence");
    await checks;
    sessionGate.release();
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    await expect(page.getByRole("list", { name: "Checks", exact: true })).toHaveCount(0);
  } finally {
    sessionGate.release();
    evidenceGate.release();
    if (checksRequests) await evidenceFinished.promise;
  }
  await expect(page.getByRole("link", { name: "Go to My work", exact: true })).toHaveAttribute("href", "/my-work");
  await expect(page.getByRole("list", { name: "Checks", exact: true })).toHaveCount(0);
  expect(checksRequests).toBe(1);
});
