import { createHash } from "node:crypto";
import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { routeChecks } from "./support/checkRoutes";
import { person } from "./support/people";
import { notifications } from "./support/toast";
import { memberPage } from "./support/personPicker";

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
const assignment: Assignment = {
  id: "37", policyId: first.policyId, revision: first.revision, title: first.title, publishedAt: first.publication!.publishedAt,
  recipientMemberId: participant.memberId, recipient: person(participant.memberId, "Marco Alvarez"),
  assignedAt: "2026-12-03T02:00:00Z", active: true, acknowledgedAt: null,
};
const digest = `sha256:${createHash("sha256").update("oc-policy-acknowledgement-v1\0").update(
  `[${JSON.stringify(participant.workspaceId)},${first.policyId},${first.revision},${JSON.stringify(first.title)},${JSON.stringify(first.content)}]`,
).digest("hex")}`;
const text = { policyId: first.policyId, revision: first.revision, title: first.title, content: first.content,
  publishedAt: assignment.publishedAt, revisionDigest: digest };
const acknowledged = { ...assignment, acknowledgedAt: "2026-12-03T02:10:11.123456Z" };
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

test("identifies staff before any legacy route reads and acknowledges only verified assigned text", { tag: "@matrix" }, async ({ page }) => {
  const admission = deferred();
  const forbidden: string[] = [];
  page.on("request", (request) => {
    const path = new URL(request.url()).pathname;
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
  await expect(page.getByRole("table", { name: "Checks", exact: true })).toHaveCount(0);
  expect(forbidden).toEqual([]);
  await page.goto(assignedView);
  await expect(page.getByRole("heading", { name: "Assigned policies", exact: true })).toBeVisible();
  await expect(page).toHaveURL(new RegExp(`${assignedView.replace("?", "\\?")}$`));
  await expect(page.getByRole("link", { name: /Overview|Evidence|Audit engagements|Policies/ })).toHaveCount(0);
  const detail = await openAssigned(page);
  await expect(detail.getByRole("heading", { name: "Assigned policy revision" })).toBeFocused();
  expect(await detail.locator("p").filter({ hasText: "<custody-text>" }).textContent()).toBe(first.content);
  await expect(page.locator("custody-text")).toHaveCount(0);
  const trigger = detail.getByRole("button", { name: "Acknowledge revision", exact: true });
  await trigger.press("Enter");
  const confirm = detail.getByRole("region", { name: "Confirm acknowledgement", exact: true });
  await expect(confirm.getByRole("heading", { name: "Confirm acknowledgement" })).toBeFocused();
  expect(writes).toEqual([]);
  const submit = confirm.getByRole("button", { name: "Confirm acknowledgement", exact: true });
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
  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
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

test("routine grant checks preserve confirmation focus and do not interrupt a pending acknowledgement", async ({ page }) => {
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

  await page.goto(assignedView);
  const detail = await openAssigned(page);
  await expect(page).toHaveTitle(/^Production custody policy · /);
  await detail.getByRole("button", { name: "Acknowledge revision", exact: true }).press("Enter");
  const confirmation = detail.getByRole("region", { name: "Confirm acknowledgement", exact: true });
  const heading = confirmation.getByRole("heading", { name: "Confirm acknowledgement", exact: true });
  await expect(heading).toBeFocused();
  expect(detailReads).toBe(1);
  const sessionCheck = page.waitForResponse("**/api/session");
  const background = page.waitForResponse(detailPath);
  await page.clock.runFor(15_000);
  expect((await sessionCheck).status()).toBe(200);
  expect((await background).status()).toBe(200);
  expect(detailReads).toBe(2);
  await expect(heading).toBeFocused();
  await expect(confirmation).toBeVisible();

  // Start the write just before the next interval, within its normal request deadline.
  await page.clock.runFor(14_000);
  expect(detailReads).toBe(2);
  const started = page.waitForRequest(ackPath);
  try {
    await confirmation.getByRole("button", { name: "Confirm acknowledgement", exact: true }).press("Enter");
    await started;
    const before = detailReads;
    const probe = page.waitForResponse("**/api/session");
    await page.clock.runFor(2_000);
    expect((await probe).status()).toBe(200);
    expect(detailReads).toBe(before);
    await expect(confirmation).toBeVisible();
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
  await page.route(listPath, async (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    const eligible = before ? live.filter(({ id }) => BigInt(id) < BigInt(before)) : live;
    const assignments = eligible.slice(0, 30);
    const json = { access: participant, assignments, nextBefore: eligible.length > 30 ? assignments.at(-1)?.id : null };
    if (before && holdOlder) {
      holdOlder = false;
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
  const pageTwo = page.waitForRequest((request) => listPath.test(request.url()) && new URL(request.url()).searchParams.has("before"));
  try {
    await page.getByRole("button", { name: "Load older assignments", exact: true }).press("Enter");
    await pageTwo;
    live = live.filter(({ id }) => id !== revokedDuringPaging.id);
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await expect(older).toBeVisible();
    await expect(page.getByRole("button", { name: revokedDuringPaging.title, exact: true })).toHaveCount(0);
  } finally {
    held.release();
    await settled.promise;
  }

  await older.focus();
  const checkedPageTwo = page.waitForResponse((response) => listPath.test(response.url()) && new URL(response.url()).searchParams.has("before"));
  await page.clock.runFor(15_000);
  expect((await checkedPageTwo).status()).toBe(200);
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
  await page.route("**/api/program/policies", (route) => route.fulfill({ json: { access: operator, policies: [policy], nextBefore: null } }));
  await page.route(policyPath, (route) => route.fulfill({
    json: { access: operator, policy, currentRevision: draft, lastPublishedRevision: latest, inForceRevision: latest } }));
  await page.route(new RegExp(`/api/program/policies/${first.policyId}/comparison\\?`), (route) => route.fulfill({ json: { access: operator, from: latest, to: draft,
    changes: [{ kind: "removed", text: latest.content }, { kind: "added", text: draft.content }] } }));
  await page.route(`${policyPath}/revisions`, (route) => route.fulfill({ json: { access: operator, revisions: [draft, latest, first], nextBefore: null } }));
  await page.route("**/api/workspace/members?*", (route) => {
    expect(new URL(route.request().url()).searchParams.get("role")).toBe("participant");
    return route.fulfill({ json: memberPage(operator, [[participant.memberId, "Marco Alvarez"]]) });
  });
  const revoked = { ...acknowledged, recipientMemberId: revokedMember, recipient: person(revokedMember, "Lena Fischer", false), active: false };
  const writes: components["schemas"]["AssignPolicyAcknowledgement"][] = [];
  let oldReads = 0;
  let latestReads = 0;
  await page.route(`${policyPath}/revisions/2/acknowledgements`, (route) => {
    latestReads += 1;
    expect(route.request().method()).toBe("GET");
    return route.fulfill({ json: { access: operator, assignments: [], nextBefore: null } });
  });
  await page.route(`${policyPath}/revisions/1/acknowledgements`, (route) => {
    if (route.request().method() === "GET") {
      oldReads += 1;
      return route.fulfill({ json: { access: operator, assignments: [revoked], nextBefore: null } });
    }
    writes.push(route.request().postDataJSON());
    return writes.length === 1 ? route.fulfill({ status: 503, json: { error: "unavailable" } })
      : route.fulfill({ status: 201, json: { access: operator, assignment: { ...assignment, id: "38" } } });
  });
  await page.goto("/?view=policies");
  await page.getByRole("table", { name: "Policies" }).getByRole("button", { name: first.title, exact: true }).click();
  const current = page.getByRole("region", { name: "Current revision", exact: true });
  await expect(current).toContainText("Revision 3");
  await expect(current.getByRole("button", { name: "View acknowledgements" })).toHaveCount(0);
  expect(oldReads + latestReads).toBe(0);
  await page.getByRole("button", { name: "Acknowledgements", exact: true }).click();
  const published = page.getByRole("region", { name: "Acknowledgements", exact: true });
  await published.getByRole("button", { name: "View acknowledgements" }).press("Enter");
  await expect(published).toContainText("No acknowledgements assigned for this revision.");
  await published.getByRole("button", { name: "Hide acknowledgements" }).press("Enter");
  await page.getByRole("button", { name: "History", exact: true }).click();
  await page.getByRole("region", { name: "Revision history", exact: true }).getByRole("button", { name: /^Revision 1\b/ }).press("Enter");
  const historic = page.getByRole("region", { name: "Policy revision 1", exact: true });
  await historic.getByRole("button", { name: "View acknowledgements" }).press("Enter");
  await expect(historic).toContainText("Revoked · Acknowledged");
  const start = historic.getByRole("button", { name: "Assign acknowledgement", exact: true });
  await expect(start).toBeEnabled();
  await start.press("Enter");
  await expect(historic.getByRole("heading", { name: "Assign acknowledgement" })).toBeFocused();
  await historic.getByRole("combobox", { name: /^Participant\b/ }).click();
  await page.getByRole("option", { name: /^Marco Alvarez/ }).click();
  const send = historic.getByRole("button", { name: "Send assignment" });
  await send.press("Enter");
  await expect(historic.getByRole("alert").filter({ hasText: "Could not assign the acknowledgement." })).toBeVisible();
  await send.press("Enter");
  await expect(notifications(page).getByText("Acknowledgement assigned.", { exact: true })).toBeVisible();
  await expect(historic).toContainText("Active · Pending");
  expect(writes[1]).toEqual(writes[0]);
  expect(writes[1]).toEqual({ workspaceId: operator.workspaceId, memberId: operator.memberId, recipientMemberId: participant.memberId,
    requestId: writes[0]?.requestId });
  expect({ oldReads, latestReads }).toEqual({ oldReads: 1, latestReads: 1 });
});

test("rejects the participant route for other authenticated roles without reading assignments", async ({ page }) => {
  let access: WorkspaceAccess | undefined;
  await mockSession(page, () => access);
  let reads = 0;
  await page.route(listPath, (route) => { reads += 1; return route.abort(); });
  await page.goto(assignedView);
  await expect(page.getByRole("heading", { name: "Sign in to view assigned policies", exact: true })).toBeVisible();
  for (const role of ["operator", "reviewer", "tester"] as const) {
    access = { ...operator, role };
    await page.goto(assignedView);
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  }
  expect(reads).toBe(0);
});

test("an authoritative participant session retires a later in-flight legacy view", { tag: "@matrix" }, async ({ page }) => {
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
  let navigation = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  if ((page.viewportSize()?.width ?? 1440) < 1024) {
    await page.getByRole("button", { name: "Open navigation", exact: true }).click();
    navigation = page.getByRole("dialog", { name: "Navigation", exact: true });
  }
  mode = "hold-participant";
  const probe = page.waitForRequest("**/api/session");
  const checks = page.waitForRequest("**/api/check-summaries*");
  try {
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await probe;
    await navigation.getByRole("link", { name: "Evidence", exact: true }).click();
    await checks;
    sessionGate.release();
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    await expect(page.getByRole("table", { name: "Checks", exact: true })).toHaveCount(0);
  } finally {
    sessionGate.release();
    evidenceGate.release();
    if (checksRequests) await evidenceFinished.promise;
  }
  await expect(page.getByRole("link", { name: "Go to My work", exact: true })).toHaveAttribute("href", "/my-work");
  await expect(page.getByRole("table", { name: "Checks", exact: true })).toHaveCount(0);
  expect(checksRequests).toBe(1);
});
