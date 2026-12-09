import { expect, test, type Page, type Request } from "@playwright/test";
import type { Check, WorkspaceAccess } from "../src/api";
import type { ReviewResponse } from "../src/auditor-review/types";
import { exceptionReasons, type CheckException, type VerifiedRetest } from "../src/check-exceptions/transport";
import type { RemediationTask } from "../src/remediation/types";
import type { PersonRecord } from "../src/ui/Person";
import { truncateMiddle } from "../src/ui/truncate";
import { scanAccessibility } from "./support/accessibility";
import { routeChecks } from "./support/checkRoutes";

const operator = { workspaceId: "retest-fixture", memberId: "operator-primary", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { ...operator, memberId: "auditor-external", role: "reviewer" } satisfies WorkspaceAccess;
const failed: Check = {
  id: "check-42", title: "Production approval", repository: "example/production", status: "failed",
  description: "Check production change approval.", rule: "Independent approval precedes merge.",
  checkedAt: "2026-11-25T10:11:12Z", observations: [],
};
const passed = { ...failed, status: "passed", checkedAt: "2026-12-02T10:00:00Z" } satisfies Check;
const failedDigest = `sha256:${"a".repeat(64)}`;
const currentDigest = `sha256:${"b".repeat(64)}`;
const proofDigest = `sha256:${"c".repeat(64)}`;
const person = (id: string, displayName: string): PersonRecord => ({ id, displayName });
const owner = person("exception-owner", "Lena Fischer");
const proposer = person(operator.memberId, "Priya Shah");
const decider = person(reviewer.memberId, "Marco Alvarez");
const verifier = person("verification-operator", "Daniel Okafor");
const fixture: CheckException = {
  id: "13", ownerMemberId: owner.id, owner, proposedByMemberId: operator.memberId, proposedBy: proposer,
  reasonCode: "INSURED_OR_CONTRACTUALLY_CAPPED",
  reason: "Documented temporary mitigation.",
  proposedAt: "2026-11-25T11:00:00Z", expiresAt: "2026-11-26T11:00:00Z", state: "expired",
  decision: {
    decision: "approved", reason: "Verified independent evidence review.", decidedByMemberId: reviewer.memberId, decidedBy: decider,
    decidedAt: "2026-11-25T13:00:00Z",
  },
  compensatingControl: { controlId: "11", controlRevision: 1, controlTitle: "Early review safeguard" },
};
const observedAt = "2026-11-27T10:11:12.123456Z";
const verifiedAt = "2026-11-27T18:12:13.123456Z";
const task: RemediationTask = {
  id: "12", failureCheckId: failed.id, failureRunId: "30", openedAt: "2026-11-25T12:00:00Z",
  assignedAt: "2026-11-25T12:00:00Z", observedAt: failed.checkedAt, ownerMemberId: fixture.ownerMemberId,
  owner, history: [], historyTruncated: false,
  proof: {
    runId: "32", checkId: "proof-check-later-run", observedAt, verifiedAt, verifiedBy: "verification-operator", verifiedByPerson: verifier,
  },
};
const link: VerifiedRetest = {
  remediationId: task.id, proofRunId: "32", proofCheckId: "proof-check-later-run", proofEvidenceRevisionDigest: proofDigest,
  observedAt, verifiedAt, verifiedByMemberId: verifier.id, verifiedBy: verifier, linkedAt: "2026-12-03T12:10:11Z",
  linkedByMemberId: operator.memberId, linkedBy: proposer,
};
const exceptionPath = /\/api\/checks\/check-42\/exceptions(?:\?|$)/;
const retestPath = "**/api/checks/check-42/exceptions/13/retest";
const tasksPath = /\/api\/remediations\/github(?:\?|$)/;
const evidenceUrl = "/evidence?check=check-42";

function envelope(access: WorkspaceAccess, exception: CheckException | null) {
  return { access, checkId: failed.id, evidenceRevisionDigest: failedDigest, eligible: false, exception };
}

async function mockReview(page: Page, access: WorkspaceAccess, archived = false) {
  const evidence = archived ? passed : failed;
  const digest = archived ? currentDigest : failedDigest;
  const earlier = archived ? {
    id: "9", revisionNumber: 1, disposition: "exception_noted" as const, rationale: "Saved prior reviewer disposition.",
    reviewerMemberId: reviewer.memberId, reviewer: decider, recordedAt: failed.checkedAt, evidenceRevisionDigest: failedDigest,
  } : null;
  const response: ReviewResponse = {
    ...access, checkId: failed.id, evidenceRevisionDigest: digest, evidence,
    disposition: "pending_review", currentDisposition: earlier, dispositionHistory: earlier ? [earlier] : [], followUps: [],
  };
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await routeChecks(page, (route) => route.fulfill({ json: { access, checks: [evidence] } }));
  await page.route("**/api/checks/check-42/review", (route) => route.fulfill({ json: response }));
  await page.route("**/api/checks/check-42/review/revisions/*", (route) =>
    route.fulfill({ json: { evidenceRevisionDigest: failedDigest, evidence: failed } }));
  await page.route("**/api/connectors/github/schedule*", (route) => route.fulfill({ status: 404 }));
}

async function openHistoricalException(page: Page) {
  await page.getByRole("button", { name: "Inspect prior snapshot" }).click();
  return page.getByRole("region", { name: "Historical exception governance", exact: true });
}

function retestDrawer(page: Page) {
  return page.getByRole("dialog", { name: "Choose verified retest", exact: true });
}

test("links the same verified scheduled retest to the expired historical exception with an exact retry", { tag: "@narrow" }, async ({ page }) => {
  await mockReview(page, operator, true);
  const cursors: Array<string | null> = [];
  await page.route(tasksPath, (route) => {
    const cursor = new URL(route.request().url()).searchParams.get("before");
    cursors.push(cursor);
    const found = cursor === "95";
    return route.fulfill({ json: {
      workspaceId: operator.workspaceId, memberId: operator.memberId,
      tasks: found ? [task] : [{ ...task, id: cursor ?? "100", failureCheckId: "unrelated-check" }],
      nextBefore: found ? null : String(Number(cursor ?? 100) - 1),
    } });
  });
  await page.route(exceptionPath, (route) => {
    expect(new URL(route.request().url()).searchParams.get("evidenceRevisionDigest")).toBe(failedDigest);
    return route.fulfill({ json: envelope(operator, fixture) });
  });
  const writes: unknown[] = [];
  await page.route(retestPath, (route) => {
    expect(route.request().method()).toBe("POST");
    writes.push(route.request().postDataJSON());
    return writes.length === 1 ? route.fulfill({ status: 503, json: { error: "unavailable" } })
      : route.fulfill({ status: 200, json: envelope(operator, { ...fixture, verifiedRetest: link }) });
  });

  await page.goto(evidenceUrl);
  const governance = await openHistoricalException(page);
  await expect(governance).toContainText("Expired");
  expect(cursors).toEqual([]);
  await expect(governance.getByRole("button", { name: "Propose exception" })).toHaveCount(0);
  await expect(governance.getByRole("button", { name: "Record exception decision" })).toHaveCount(0);
  await governance.getByRole("button", { name: "Choose verified retest" }).press("Enter");
  const picker = retestDrawer(page);
  await expect(picker).toBeVisible();
  await expect(picker).toContainText("Remediation lookup incomplete");
  // The banner holds the picker's only way forward, so it cannot be dismissed.
  await expect(picker.getByRole("button", { name: /^Dismiss/ })).toHaveCount(0);
  expect(cursors).toEqual([null, "99", "98", "97", "96"]);
  const submit = picker.getByRole("button", { name: "Link verified retest" });
  await expect(submit).toBeDisabled();
  await picker.getByRole("button", { name: "Search older remediations" }).click();
  await expect(picker).toContainText(link.proofCheckId);
  // The verifier is named, never shown by member ID.
  await expect(picker.getByText(verifier.displayName, { exact: true })).toBeVisible();
  await expect(picker).not.toContainText(verifier.id);
  expect(writes).toHaveLength(0);
  expect(cursors.at(-1)).toBe("95");
  await submit.click();
  await expect(picker.getByRole("alert").filter({ hasText: "Could not link the verified retest." })).toBeVisible();
  await submit.press("Enter");
  const saved = governance.getByRole("region", { name: "Verified retest", exact: true });
  await expect(saved).toContainText(truncateMiddle(link.proofEvidenceRevisionDigest));
  await expect(saved).toContainText(truncateMiddle(link.proofCheckId));
  await expect(saved.getByText("Daniel Okafor", { exact: true })).toBeVisible();
  await expect(saved.getByText("Priya Shah", { exact: true })).toBeVisible();
  for (const memberId of [link.verifiedByMemberId, link.linkedByMemberId]) {
    await expect(saved).not.toContainText(memberId);
    await expect(saved).not.toContainText(truncateMiddle(memberId));
  }
  await expect(saved.getByRole("button", { name: /member id/i })).toHaveCount(0);
  await expect(saved.getByRole("link")).toHaveCount(0);
  await expect(governance).toContainText("Expired");
  for (const name of ["Lena Fischer", "Priya Shah", "Marco Alvarez"]) await expect(governance).toContainText(name);
  for (const memberId of [fixture.ownerMemberId, fixture.proposedByMemberId, fixture.decision!.decidedByMemberId]) {
    await expect(governance).not.toContainText(memberId);
  }
  await expect(governance).toContainText(exceptionReasons.INSURED_OR_CONTRACTUALLY_CAPPED.label);
  await expect(governance).toContainText(fixture.decision!.reason);
  await expect(governance).toContainText(fixture.compensatingControl!.controlTitle);
  await expect(page.getByRole("region", { name: "Historical evidence snapshot" }).getByText("Failed", { exact: true })).toBeVisible();
  expect(writes).toHaveLength(2);
  expect(writes[1]).toEqual(writes[0]);
  expect(writes[0]).toEqual({
    workspaceId: operator.workspaceId, memberId: operator.memberId, requestId: expect.stringMatching(/^[a-z0-9_-]+$/),
    evidenceRevisionDigest: failedDigest, remediationId: task.id,
  });
  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("the action of an incomplete retest lookup shows its whole label on a narrow screen", { tag: "@narrow" }, async ({ page }) => {
  await mockReview(page, operator, true);
  await page.route(tasksPath, (route) => route.fulfill({ json: {
    workspaceId: operator.workspaceId, memberId: operator.memberId,
    tasks: [{ ...task, id: "100", failureCheckId: "unrelated-check" }], nextBefore: "99",
  } }));
  await page.route(exceptionPath, (route) => route.fulfill({ json: envelope(operator, fixture) }));
  await page.goto(evidenceUrl);
  const governance = await openHistoricalException(page);
  await governance.getByRole("button", { name: "Choose verified retest" }).press("Enter");
  const picker = retestDrawer(page);
  const action = picker.getByRole("button", { name: "Search older remediations" });
  await expect(action).toBeVisible();
  // Neither the action nor anything inside it holds more than it shows.
  const clipped = await action.evaluate((button) => [button, ...button.querySelectorAll("*")]
    .filter((node) => node.scrollWidth > node.clientWidth).length);
  expect(clipped).toBe(0);
  // The drawer slides in, so the action settles inside the window once the slide ends.
  await expect.poll(async () => {
    const box = (await action.boundingBox())!;
    return box.x >= 0 && box.x + box.width <= page.viewportSize()!.width;
  }).toBe(true);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("a reviewer sees the saved retest without catalogues or access to the proof check", async ({ page }) => {
  await mockReview(page, reviewer);
  let taskReads = 0;
  let proofReads = 0;
  await page.route(tasksPath, (route) => { taskReads += 1; return route.fulfill({ status: 404 }); });
  await page.route("**/api/checks/proof-check-later-run*", (route) => { proofReads += 1; return route.fulfill({ status: 404 }); });
  await page.route(exceptionPath, (route) =>
    route.fulfill({ json: envelope(reviewer, { ...fixture, verifiedRetest: link }) }));
  await page.goto(evidenceUrl);
  const governance = page.getByRole("region", { name: "Exception governance", exact: true });
  const saved = governance.getByRole("region", { name: "Verified retest", exact: true });
  await expect(saved).toContainText(truncateMiddle(link.proofCheckId));
  await expect(saved).toContainText(truncateMiddle(link.proofEvidenceRevisionDigest));
  await expect(saved).toContainText("Daniel Okafor");
  await expect(saved).not.toContainText(link.verifiedByMemberId);
  await expect(saved.getByRole("link")).toHaveCount(0);
  await expect(governance.getByRole("button", { name: "Choose verified retest" })).toHaveCount(0);
  await expect(page.getByRole("article", { name: failed.title }).locator(":scope > header").getByText("Failed", { exact: true })).toBeVisible();
  expect(taskReads).toBe(0);
  expect(proofReads).toBe(0);
});

test("a member with no display name reads Name not set and one the response names no person for reads Unknown member", async ({ page }) => {
  await mockReview(page, reviewer);
  const unnamed = { ...fixture, owner: person(fixture.ownerMemberId, ""), proposedBy: undefined };
  const { verifiedBy: _verifiedBy, ...withoutVerifier } = link;
  await page.route(exceptionPath, (route) =>
    route.fulfill({ json: envelope(reviewer, { ...unnamed, verifiedRetest: withoutVerifier }) }));
  await page.goto(evidenceUrl);
  const governance = page.getByRole("region", { name: "Exception governance", exact: true });
  await expect(governance.getByText("Name not set", { exact: true })).toBeVisible();
  await expect(governance.getByText("Unknown member", { exact: true })).toHaveCount(2);
  await expect(governance.getByText(fixture.proposedByMemberId)).toHaveCount(0);
  await expect(governance.getByText(link.verifiedByMemberId)).toHaveCount(0);
  // A nameless member is told apart by the ID, in plain secondary text and never as a copyable chip.
  await expect(governance.getByText(fixture.ownerMemberId, { exact: true })).toBeVisible();
  await expect(governance.getByRole("button", { name: /member id/i })).toHaveCount(0);
});

test("rejects a changed retest echo and preserves the recorded failure", async ({ page }) => {
  await mockReview(page, operator);
  await page.route(tasksPath, (route) =>
    route.fulfill({ json: { workspaceId: operator.workspaceId, memberId: operator.memberId, tasks: [task], nextBefore: null } }));
  await page.route(exceptionPath, (route) => route.fulfill({ json: envelope(operator, fixture) }));
  await page.route(retestPath, (route) =>
    route.fulfill({ status: 201, json: envelope(operator, { ...fixture, verifiedRetest: { ...link, proofRunId: "199" } }) }));
  await page.goto(evidenceUrl);
  const governance = page.getByRole("region", { name: "Exception governance", exact: true });
  await governance.getByRole("button", { name: "Choose verified retest" }).click();
  await retestDrawer(page).getByRole("button", { name: "Link verified retest" }).click();
  await expect(governance.getByRole("alert").filter({ hasText: "Exception access unavailable" })).toBeVisible();
  await expect(governance.getByRole("region", { name: "Verified retest", exact: true })).toHaveCount(0);
  await expect(governance.getByText("Verified retest linked.", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("article", { name: failed.title }).locator(":scope > header").getByText("Failed", { exact: true })).toBeVisible();
});

test("rejects a retest echo that drops the decision's single-operator mark", async ({ page }) => {
  const marked: CheckException = { ...fixture, decision: {
    ...fixture.decision!, decidedByMemberId: operator.memberId, decidedBy: proposer, decidedAs: "operator", singleOperator: true,
  } };
  await mockReview(page, operator);
  await page.route(tasksPath, (route) =>
    route.fulfill({ json: { workspaceId: operator.workspaceId, memberId: operator.memberId, tasks: [task], nextBefore: null } }));
  await page.route(exceptionPath, (route) => route.fulfill({ json: envelope(operator, marked) }));
  await page.route(retestPath, (route) => route.fulfill({ status: 201, json: envelope(operator, {
    ...marked, decision: { ...marked.decision!, singleOperator: false }, verifiedRetest: link,
  }) }));
  await page.goto(evidenceUrl);
  const governance = page.getByRole("region", { name: "Exception governance", exact: true });
  await expect(governance.getByText(/^No independent approver/)).toBeVisible();
  await governance.getByRole("button", { name: "Choose verified retest" }).click();
  await retestDrawer(page).getByRole("button", { name: "Link verified retest" }).click();
  await expect(governance.getByRole("alert").filter({ hasText: "Exception access unavailable" })).toBeVisible();
  await expect(governance.getByRole("region", { name: "Verified retest", exact: true })).toHaveCount(0);
});

test("discards an old retest lookup when its historical snapshot closes", async ({ page }) => {
  await mockReview(page, operator, true);
  await page.route(exceptionPath, (route) => route.fulfill({ json: envelope(operator, fixture) }));
  let release!: () => void;
  const held = new Promise<void>((resolve) => { release = resolve; });
  let finish!: () => void;
  const settled = new Promise<void>((resolve) => { finish = resolve; });
  let calls = 0;
  await page.route(tasksPath, async (route) => {
    calls += 1;
    try {
      await held;
      await route.fulfill({ status: 403, json: { error: "operator_role_required" } });
    } catch {
      // Closing the old snapshot cancels its lookup.
    } finally {
      finish();
    }
  });
  await page.goto(evidenceUrl);
  const governance = await openHistoricalException(page);
  const started = page.waitForRequest(tasksPath);
  await governance.getByRole("button", { name: "Choose verified retest" }).click();
  const history = page.getByRole("region", { name: "Historical evidence snapshot" });
  try {
    await started;
    await retestDrawer(page).getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(retestDrawer(page)).toHaveCount(0);
    await history.getByRole("button", { name: "Close snapshot" }).click();
    await expect(governance).toHaveCount(0);
  } finally {
    release();
    await settled;
  }
  await expect(page.getByRole("region", { name: "Independent review" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Sign in to view evidence" })).toHaveCount(0);
  expect(calls).toBe(1);
});

test("rechecks the historical receipt once when its exception is unavailable", async ({ page }) => {
  await mockReview(page, operator, true);
  let receiptReads = 0;
  let exceptionReads = 0;
  await page.route("**/api/checks/check-42/review/revisions/*", (route) => {
    receiptReads += 1;
    return route.fulfill({ json: { evidenceRevisionDigest: failedDigest, evidence: failed } });
  });
  await page.route(exceptionPath, (route) => {
    exceptionReads += 1;
    return exceptionReads === 1 ? route.fulfill({ status: 404, json: { error: "not_found" } })
      : route.fulfill({ json: envelope(operator, fixture) });
  });
  await page.goto(evidenceUrl);
  await page.getByRole("button", { name: "Inspect prior snapshot" }).click();
  const history = page.getByRole("region", { name: "Historical evidence snapshot" });
  const review = page.getByRole("region", { name: "Independent review", exact: true });
  await expect(review.getByText("Historical exception unavailable", { exact: true })).toBeVisible();
  await expect(review.getByRole("button", { name: /^Dismiss/ })).toHaveCount(0);
  await expect(history.getByText("Failed", { exact: true })).toBeVisible();
  expect(receiptReads).toBe(2);
  expect(exceptionReads).toBe(1);
  await review.getByRole("button", { name: "Retry" }).click();
  await expect(review.getByRole("button", { name: "Choose verified retest" })).toBeVisible();
  expect(exceptionReads).toBe(2);
});

test("closing a historical snapshot cancels its held permission probe", async ({ page }) => {
  await mockReview(page, operator, true);
  let receiptReads = 0;
  let holdSession = false;
  let probe: Request | undefined;
  let probeAborted = false;
  let release!: () => void;
  const held = new Promise<void>((resolve) => { release = resolve; });
  let start!: () => void;
  const started = new Promise<void>((resolve) => { start = resolve; });
  let finish!: () => void;
  const settled = new Promise<void>((resolve) => { finish = resolve; });
  page.on("requestfailed", (request) => { if (request === probe) probeAborted = true; });
  await page.route("**/api/session", async (route) => {
    if (!holdSession) return route.fulfill({ json: operator });
    holdSession = false;
    probe = route.request();
    start();
    try {
      await held;
      await route.fulfill({ json: operator });
    } catch {
      // The historical receipt no longer owns this session lookup.
    } finally {
      finish();
    }
  });
  await page.route("**/api/checks/check-42/review/revisions/*", (route) => {
    receiptReads += 1;
    if (receiptReads > 1) {
      holdSession = true;
      return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    }
    return route.fulfill({ json: { evidenceRevisionDigest: failedDigest, evidence: failed } });
  });
  await page.route(exceptionPath, (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.goto(evidenceUrl);
  const history = page.getByRole("region", { name: "Historical evidence snapshot" });
  try {
    await page.getByRole("button", { name: "Inspect prior snapshot" }).click();
    await started;
    await history.getByRole("button", { name: "Close snapshot" }).click();
    await expect(history).toHaveCount(0);
  } finally {
    release();
    await settled;
  }
  await expect.poll(() => probeAborted).toBe(true);
  await expect(page.getByRole("region", { name: "Independent review" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Sign in to view evidence" })).toHaveCount(0);
  expect(receiptReads).toBe(2);
});

test("opens verified retest picker in a FormDrawer and closes cleanly on Cancel", async ({ page }) => {
  await mockReview(page, operator);
  await page.route(tasksPath, (route) =>
    route.fulfill({ json: { workspaceId: operator.workspaceId, memberId: operator.memberId, tasks: [task], nextBefore: null } }));
  await page.route(exceptionPath, (route) => route.fulfill({ json: envelope(operator, fixture) }));
  await page.goto(evidenceUrl);

  const governance = page.getByRole("region", { name: "Exception governance", exact: true });
  await governance.getByRole("button", { name: "Choose verified retest", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Choose verified retest", exact: true });
  await expect(drawer).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Link verified retest", exact: true })).toBeEnabled();
  await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(drawer).toHaveCount(0);
});
