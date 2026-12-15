import { expect, test, type Locator, type Page, type Route } from "@playwright/test";
import type { Check, WorkspaceAccess } from "../src/api";
import type { ReviewResponse } from "../src/auditor-review/types";
import { exceptionReasons, type CheckException } from "../src/check-exceptions/transport";
import type { Control } from "../src/controls/transport";
import { check as pinnedCheck, digest as pinnedDigest, mockReviewerWorld, priya, reviewerEngagements } from "./support/auditTeamMocks";
import { routeChecks } from "./support/checkRoutes";
import { fieldError } from "./support/fields";
import { person } from "./support/people";
import { dismissToasts, notifications } from "./support/toast";

const operator = { workspaceId: "exceptions-fixture", memberId: "operator-primary", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { ...operator, memberId: "external-auditor", role: "reviewer" } satisfies WorkspaceAccess;
const approver = { ...operator, memberId: "internal-approver" } satisfies WorkspaceAccess;
const check: Check = {
  id: "check-42", title: "Production change approval", repository: "fixture/production", status: "failed",
  description: "Recorded approval verification for a pull request.", rule: "Independent approval must precede the merge.",
  checkedAt: "2026-12-03T13:11:12Z", observations: [],
};
const digest = `sha256:${"a".repeat(64)}`;
const nextDigest = `sha256:${"b".repeat(64)}`;
const ownerName = "Mara Quinn";
const proposal: CheckException = {
  id: "12", ownerMemberId: "exception-owner", owner: { id: "exception-owner", displayName: ownerName, active: true },
  reasonCode: "RESIDUAL_RISK_WITHIN_APPETITE",
  reason: "Keep the tested mitigation in place.",
  proposedByMemberId: operator.memberId, proposedBy: { id: operator.memberId, displayName: "Priya Shah", active: true },
  proposedAt: "2026-12-03T13:12:13Z",
  expiresAt: "2037-12-04T13:15:00Z", state: "pending", decision: null,
};
const approval = { decision: "approved", reason: "Temporary mitigation reviewed.",
  decidedByMemberId: approver.memberId, decidedBy: { id: approver.memberId, displayName: "Daniel Okafor" }, decidedAt: "2026-12-03T13:15:00Z" } as const;
const route = "/evidence?check=check-42";
const readPath = /\/api\/checks\/check-42\/exceptions(?:\?|$)/;
const decisionPath = "**/api/checks/check-42/exceptions/12/decision";
const controlsPath = /\/api\/controls(?:\?|$)/;
const olderControlPath = "**/api/controls/12/revisions?before=3";
const compensating: Control = {
  id: "12", revision: 3, title: "Review production releases", objective: "Check all primary releases.",
  scope: "Production deploys", ownerMemberId: operator.memberId, ownerActive: true, applicability: "applicable",
  applicabilityRationale: null, nextReviewOn: "2038-01-01", createdByMemberId: operator.memberId, createdAt: check.checkedAt,
  revisedByMemberId: operator.memberId, revisedAt: proposal.proposedAt,
};
const sameName = { ...compensating, id: "19", scope: "Staging deploys", objective: "Check staging releases." };
const historical = { ...compensating, revision: 1, title: "Original release review",
  scope: `Legacy production scope.\n${"a".repeat(320)}`, revisedAt: check.checkedAt };
const pinnedControl = { controlId: historical.id, controlRevision: historical.revision, controlTitle: historical.title };

const acceptedRisk = {
  id: "29", title: "Restore job can miss its window", riskStatement: "A stalled job can delay data recovery.",
  ownerMemberId: "risk-owner", ownerActive: true, scopeEntries: [], likelihood: null, impact: null, treatment: null,
  createdAt: "2026-12-01T10:11:12Z", createdByMemberId: operator.memberId,
  revision: 1, revisedAt: "2026-12-01T10:11:12Z", revisedByMemberId: operator.memberId, exceptions: [],
};

function envelope(access: WorkspaceAccess, exception: CheckException | null, revision = digest, eligible = true,
  earlier: CheckException[] = []) {
  return { access, checkId: check.id, evidenceRevisionDigest: revision, eligible, exception, earlier };
}

async function mockWorkspace(page: Page, active: () => WorkspaceAccess, revision = () => digest, legacy = false) {
  await page.route("**/api/session", (request) => request.fulfill({ json: active() }));
  await routeChecks(page, (request) => request.fulfill({ json: { access: active(), checks: [check] } }));
  await page.route("**/api/checks/check-42/review", (request) => {
    const access = active();
    const currentDisposition = legacy ? {
      id: "7", revisionNumber: 1, disposition: "exception_noted" as const, evidenceRevisionDigest: revision(),
      rationale: "Legacy observation recorded independently.", recordedAt: check.checkedAt, reviewerMemberId: reviewer.memberId,
      reviewer: person(reviewer.memberId, "Marco Alvarez"),
    } : null;
    const response: ReviewResponse = {
      ...access, checkId: check.id, evidenceRevisionDigest: revision(), evidence: check,
      disposition: legacy ? "exception_noted" : "pending_review", currentDisposition,
      dispositionHistory: currentDisposition ? [currentDisposition] : [], followUps: [],
    };
    return request.fulfill({ json: response });
  });
  await page.route("**/api/remediations/github*", (request) => request.fulfill({ status: 404 }));
  await page.route("**/api/connectors/github/schedule*", (request) => request.fulfill({ status: 404 }));
  await page.route("**/api/workspace/members?*", (request) => {
    const params = new URL(request.request().url()).searchParams;
    expect(params.get("role")).toBe("operator");
    expect(params.get("workspaceId")).toBe(active().workspaceId);
    expect(params.get("memberId")).toBe(active().memberId);
    return request.fulfill({ json: { access: active(), memberIds: [proposal.ownerMemberId],
      members: [{ memberId: proposal.ownerMemberId, displayName: ownerName }], nextAfter: null } });
  });
  await page.route(/\/api\/program\/risks(?:\?|$)/, (request) =>
    request.fulfill({ json: { access: active(), risks: [acceptedRisk], nextBefore: null } }));
}

function governance(page: Page) {
  return page.getByRole("region", { name: "Exception governance", exact: true });
}

/**
 * Focuses the window, as a return from another tab does, until the page reads the session again. A focus that comes
 * while an earlier session check is still out reads nothing more, so focus returns until a read is served after the
 * switch, with the new actor. `expect.poll` gives up after 5 s, well before the monitor's own 15 s check.
 */
async function readSessionOnFocus(page: Page) {
  let reads = 0;
  const count = (route: Route) => {
    reads += 1;
    return route.fallback();
  };
  await page.route("**/api/session", count);
  try {
    await expect.poll(async () => {
      if (reads === 0) await page.evaluate(() => window.dispatchEvent(new Event("focus")));
      return reads;
    }).toBeGreaterThan(0);
  } finally {
    await page.unroute("**/api/session", count);
  }
}

function currentResult(page: Page) {
  return page.getByRole("article", { name: check.title, exact: true }).locator(":scope > header").getByText("Failed", { exact: true });
}

function proposalDrawer(page: Page, title = "Propose exception") {
  return page.getByRole("dialog", { name: title, exact: true });
}

async function enterProposal(page: Page) {
  await governance(page).getByRole("button", { name: "Propose exception", exact: true }).press("Enter");
  const form = proposalDrawer(page);
  await expect(form).toBeVisible();
  await form.getByRole("combobox", { name: /^Exception owner/ }).click();
  await page.getByRole("option", { name: new RegExp(`^${ownerName}`) }).click();
  await form.getByRole("radio", { name: exceptionReasons[proposal.reasonCode!].shortLabel }).check();
  await form.getByRole("textbox", { name: /^Proposal rationale/ }).fill(` ${proposal.reason} `);
  await form.getByLabel("Expiry date (UTC)").fill("2037-12-04");
  await form.getByLabel("Expiry time (UTC)").fill("13:15");
  return form;
}

function decisionDrawer(page: Page) {
  return page.getByRole("dialog", { name: "Record exception decision", exact: true });
}

/** The drawer's error banner, not the live region a modal keeps for its announcements. */
function drawerBanner(form: Locator) {
  return form.locator("[role='alert']:not([data-astryx-modal-live-region])");
}

async function openExceptionAction(page: Page, label: string) {
  const section = governance(page);
  const direct = section.getByRole("button", { name: label, exact: true });
  const moreMenu = section.getByRole("button", { name: "More exception actions", exact: true });
  await expect(direct.or(moreMenu).first()).toBeVisible();
  if (await direct.isVisible()) {
    await direct.click();
    return;
  }
  await moreMenu.click();
  await page.getByRole("menuitem", { name: label, exact: true }).click();
}

async function enterDecision(page: Page) {
  await openExceptionAction(page, "Record exception decision");
  const form = decisionDrawer(page);
  await form.getByRole("radio", { name: "Approve", exact: true }).check();
  await form.getByRole("textbox", { name: /^Decision rationale/ }).fill(approval.reason);
  return form;
}

test("an operator records an owned UTC proposal with a stable canonical retry", async ({ page }) => {
  await mockWorkspace(page, () => operator);
  const writes: unknown[] = [];
  await page.route(readPath, (request) => {
    if (request.request().method() === "GET") {
      expect(new URL(request.request().url()).searchParams.get("evidenceRevisionDigest")).toBe(digest);
      return request.fulfill({ json: envelope(operator, null) });
    }
    writes.push(request.request().postDataJSON());
    return writes.length === 1 ? request.fulfill({ status: 503, json: { error: "unavailable" } })
      : request.fulfill({ status: 200, json: envelope(operator, proposal) });
  });

  await page.goto(route);
  const form = await enterProposal(page);
  const submit = form.getByRole("button", { name: "Propose exception" });
  await submit.click();
  await expect(form.getByRole("alert").filter({ hasText: "Could not save the exception update." })).toBeVisible();
  await form.getByRole("textbox", { name: /^Proposal rationale/ }).fill(proposal.reason);
  await submit.click();
  const section = governance(page);
  await expect(notifications(page).getByText("Exception proposal recorded")).toBeVisible();
  await expect(section.locator(`time[datetime="${proposal.proposedAt}"]`).first()).toBeVisible();
  await expect(section).toContainText(ownerName);
  await expect(section).toContainText("Priya Shah");
  await expect(section).toContainText(exceptionReasons[proposal.reasonCode!].label);
  await expect(section).not.toContainText(proposal.ownerMemberId);
  await expect(section).not.toContainText(proposal.proposedByMemberId);
  await expect(section.locator(`time[datetime="${proposal.expiresAt}"]`)).toBeVisible();
  await expect(currentResult(page)).toBeVisible();
  expect(writes).toHaveLength(2);
  expect(writes[1]).toEqual(writes[0]);
  expect(writes[0]).toEqual({
    workspaceId: operator.workspaceId, memberId: operator.memberId, evidenceRevisionDigest: digest,
    requestId: expect.stringMatching(/^[a-z0-9_-]+$/), ownerMemberId: proposal.ownerMemberId,
    reasonCode: proposal.reasonCode, reason: proposal.reason, expiresAt: "2037-12-04T13:15:00.000Z",
  });
});

test("lets the server check proposal expiry when the operator clock is ahead", async ({ page }) => {
  const serverNow = new Date("2037-12-03T13:15:00Z");
  await page.clock.setFixedTime(new Date("2037-12-07T13:15:00Z"));
  await mockWorkspace(page, () => operator);
  const writes: string[] = [];
  const headers = { date: serverNow.toUTCString() };
  await page.route(readPath, (request) => {
    if (request.request().method() === "GET") {
      return request.fulfill({ headers, json: envelope(operator, null) });
    }
    const { expiresAt } = request.request().postDataJSON() as { expiresAt: string };
    writes.push(expiresAt);
    if (Date.parse(expiresAt) <= serverNow.getTime()) {
      return request.fulfill({ status: 400, json: { error: "invalid_expiry" } });
    }
    return request.fulfill({ status: 201, headers, json: envelope(operator, { ...proposal, proposedAt: serverNow.toISOString() }) });
  });

  await page.goto(route);
  const form = await enterProposal(page);
  const expiryDate = form.getByLabel("Expiry date (UTC)");
  const expiryTime = form.getByLabel("Expiry time (UTC)");
  const submit = form.getByRole("button", { name: "Propose exception" });
  await expiryDate.fill("");
  await expiryTime.fill("");
  await submit.click();
  await expect(expiryDate).toHaveAttribute("aria-invalid", "true");
  expect(writes).toHaveLength(0);
  await expiryDate.fill("2037-12-02");
  await expiryTime.fill("13:15");
  await submit.click();
  await expect.poll(() => writes).toEqual(["2037-12-02T13:15:00.000Z"]);
  // The server's refusal of the expiry belongs to the expiry field: it shows there and the field takes focus.
  await expect(expiryDate).toHaveAttribute("aria-invalid", "true");
  await expect(expiryDate).toBeFocused();
  await expiryDate.fill("2037-12-04");
  await expect(expiryDate).not.toHaveAttribute("aria-invalid", "true");
  await submit.click();
  await expect(governance(page).getByText(/^Waiting since /)).toBeVisible();
  await expect(notifications(page).getByText("Exception proposal recorded")).toBeVisible();
  expect(writes).toEqual(["2037-12-02T13:15:00.000Z", "2037-12-04T13:15:00.000Z"]);
});

test("one submit of an empty proposal flags every missing field", async ({ page }) => {
  await mockWorkspace(page, () => operator);
  const writes: unknown[] = [];
  await page.route(readPath, (request) => {
    if (request.request().method() === "GET") return request.fulfill({ json: envelope(operator, null) });
    writes.push(request.request().postDataJSON());
    return request.fulfill({ status: 201, json: envelope(operator, proposal) });
  });

  await page.goto(route);
  await governance(page).getByRole("button", { name: "Propose exception", exact: true }).press("Enter");
  const form = proposalDrawer(page);
  await expect(form).toBeVisible();
  await form.getByRole("button", { name: "Propose exception" }).click();
  await expect(fieldError(form, "Choose an active operator as the exception owner.")).toBeVisible();
  await expect(fieldError(form, "Choose why the exception is proposed.")).toBeVisible();
  await expect(fieldError(form, "Enter a rationale of up to 2,000 characters.")).toBeVisible();
  await expect(form.getByLabel("Expiry date (UTC)")).toHaveAttribute("aria-invalid", "true");
  await expect(form.getByRole("region", { name: /need attention/i })).toBeFocused();
  expect(writes).toHaveLength(0);

  await form.getByRole("radio", { name: exceptionReasons[proposal.reasonCode!].shortLabel }).check();
  await expect(fieldError(form, "Choose why the exception is proposed.")).toHaveCount(0);
  await expect(fieldError(form, "Enter a rationale of up to 2,000 characters.")).toBeVisible();
});

test("an internal approver decides while Failed and the legacy disposition remain visible", async ({ page }) => {
  await mockWorkspace(page, () => approver, () => digest, true);
  const compensated = { ...proposal, compensatingControl: pinnedControl };
  let controlReads = 0;
  await page.route(controlsPath, (request) => { controlReads += 1; return request.fulfill({ status: 404 }); });
  await page.route(readPath, (request) => request.fulfill({ json: envelope(approver, compensated) }));
  await page.route("**/api/checks/check-42/review/revisions/*", (request) =>
    request.fulfill({ json: { evidenceRevisionDigest: digest, evidence: check } }));
  const writes: unknown[] = [];
  await page.route(decisionPath, async (request) => {
    writes.push(request.request().postDataJSON());
    return request.fulfill({ status: 200, json: envelope(approver, { ...compensated, state: "approved", decision: approval }) });
  });
  await page.goto(route);
  const form = await enterDecision(page);
  await expect(form.getByRole("checkbox", { name: /^Approve without an independent approver/ })).toHaveCount(0);
  await expect(governance(page).getByRole("button", { name: "Propose exception" })).toHaveCount(0);
  await form.getByRole("button", { name: "Save exception decision" }).click();
  const section = governance(page);
  await expect(notifications(page).getByText("Exception decision recorded")).toBeVisible();
  await expect(form).toHaveCount(0);
  await dismissToasts(page);
  await page.getByRole("button", { name: "Disposition history (1 revision)" }).click();
  await page.getByRole("button", { name: "Inspect snapshot", exact: true }).click();
  await expect(page.getByRole("button", { name: "Hide snapshot", exact: true })).toBeVisible();
  await expect(section).toContainText(approval.reason);
  await expect(section).toContainText("Daniel Okafor");
  await expect(section).not.toContainText(approver.memberId);
  await expect(section).toContainText(ownerName);
  await expect(section).toContainText(historical.title);
  await expect(section).toContainText("Control revision 1");
  await expect(section.getByRole("button", { name: "Choose compensating control" })).toHaveCount(0);
  await expect(section.getByText(historical.scope, { exact: true })).toHaveCount(0);
  expect(controlReads).toBe(0);
  await expect(section.getByRole("button", { name: "Record exception decision" })).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Independent review" })).toContainText("Exception noted");
  await expect(currentResult(page)).toBeVisible();
  expect(writes).toEqual([{
    workspaceId: approver.workspaceId, memberId: approver.memberId, requestId: expect.stringMatching(/^[a-z0-9_-]+$/),
    evidenceRevisionDigest: digest, decision: "approved", reason: approval.reason,
  }]);
});

test("the proposer approves their own exception only as a marked approval without an independent approver", async ({ page }) => {
  await mockWorkspace(page, () => operator);
  let current: CheckException = proposal;
  await page.route(readPath, (request) => request.fulfill({ json: envelope(operator, current) }));
  const writes: Record<string, unknown>[] = [];
  await page.route(decisionPath, (request) => {
    writes.push(request.request().postDataJSON());
    current = { ...proposal, state: "approved", decision: { ...approval, decidedByMemberId: operator.memberId,
      decidedBy: { id: operator.memberId, displayName: "Priya Shah" }, decidedAs: "operator", singleOperator: true } };
    return request.fulfill({ status: 200, json: envelope(operator, current) });
  });
  await page.goto(route);
  const form = await enterDecision(page);
  const alone = form.getByRole("checkbox", { name: /^Approve without an independent approver/ });
  const submit = form.getByRole("button", { name: "Save exception decision" });
  await form.getByRole("radio", { name: "Reject", exact: true }).check();
  await expect(alone).toHaveCount(0);
  await submit.click();
  await expect(form.getByRole("radio", { name: "Reject", exact: true })).toHaveAttribute("aria-invalid", "true");
  // A new choice answers the error about the old one.
  await form.getByRole("radio", { name: "Approve", exact: true }).check();
  await expect(form.getByRole("radio", { name: "Reject", exact: true })).not.toHaveAttribute("aria-invalid", "true");
  await submit.click();
  await expect(alone).toHaveAttribute("aria-invalid", "true");
  expect(writes).toHaveLength(0);
  await alone.check();
  await expect(alone).not.toHaveAttribute("aria-invalid", "true");
  await submit.click();
  const section = governance(page);
  await expect(notifications(page).getByText("Exception decision recorded")).toBeVisible();
  await expect(section.getByText(/^No independent approver: the proposer /)).toBeVisible();
  expect(writes).toEqual([expect.objectContaining({ decision: "approved", reason: approval.reason, singleOperator: true })]);
});

test("an approver the server refuses as a control owner is told why and may then approve alone", async ({ page }) => {
  await mockWorkspace(page, () => approver);
  await page.route(readPath, (request) => request.fulfill({ json: envelope(approver, proposal) }));
  const writes: Record<string, unknown>[] = [];
  await page.route(decisionPath, (request) => {
    const body = request.request().postDataJSON() as Record<string, unknown>;
    writes.push(body);
    if (!body.singleOperator) return request.fulfill({ status: 403, json: { error: "approver_owns_control" } });
    return request.fulfill({ status: 200, json: envelope(approver, { ...proposal, state: "approved",
      decision: { ...approval, decidedAs: "operator", singleOperator: true } }) });
  });
  await page.goto(route);
  const form = await enterDecision(page);
  const alone = form.getByRole("checkbox", { name: /^Approve without an independent approver/ });
  await expect(alone).toHaveCount(0);
  await form.getByRole("button", { name: "Save exception decision" }).click();
  // The refusal is the mark's own error, not a banner, and the exception stays readable.
  await expect(alone).toHaveAttribute("aria-invalid", "true");
  await expect(drawerBanner(form)).toHaveCount(0);
  await expect(governance(page).getByRole("alert").filter({ hasText: "Exception access unavailable" })).toHaveCount(0);
  await expect(governance(page).getByRole("button", { name: "Retry", exact: true })).toHaveCount(0);
  await alone.check();
  await expect(alone).not.toHaveAttribute("aria-invalid", "true");
  await form.getByRole("button", { name: "Save exception decision" }).click();
  await expect(notifications(page).getByText("Exception decision recorded")).toBeVisible();
  await expect(governance(page).getByText(/^No independent approver: a control owner /)).toBeVisible();
  expect(writes.map((write) => write.singleOperator)).toEqual([undefined, true]);
  expect(writes[1]?.requestId).not.toBe(writes[0]?.requestId);
});

test("an approver refused as a control owner of an exception with a compensating control is told which control", async ({ page }) => {
  await mockWorkspace(page, () => approver);
  const relying = { ...proposal, compensatingControl: { controlId: compensating.id, controlRevision: compensating.revision,
    controlTitle: compensating.title } };
  await page.route(readPath, (request) => request.fulfill({ json: envelope(approver, relying) }));
  await page.route(decisionPath, (request) => request.fulfill({ status: 403, json: { error: "approver_owns_control" } }));
  await page.goto(route);
  const form = await enterDecision(page);
  await form.getByRole("button", { name: "Save exception decision" }).click();
  const alone = form.getByRole("checkbox", { name: /^Approve without an independent approver/ });
  await expect(alone).toHaveAttribute("aria-invalid", "true");
  await expect(form.locator("form").getByText(compensating.title, { exact: false })).toBeVisible();
});

test("an approver the server refused as a control owner decides again once the refusal no longer holds", async ({ page }) => {
  await mockWorkspace(page, () => approver);
  await page.route(readPath, (request) => request.fulfill({ json: envelope(approver, proposal) }));
  const writes: Record<string, unknown>[] = [];
  await page.route(decisionPath, (request) => {
    const body = request.request().postDataJSON() as Record<string, unknown>;
    writes.push(body);
    // The control moved to another owner after the first refusal: the approver is independent again.
    if (writes.length === 1) return request.fulfill({ status: 403, json: { error: "approver_owns_control" } });
    if (body.singleOperator) return request.fulfill({ status: 400, json: { error: "invalid_request" } });
    return request.fulfill({ status: 200, json: envelope(approver, { ...proposal, state: "approved",
      decision: { ...approval, decidedAs: "operator" } }) });
  });
  await page.goto(route);
  const form = await enterDecision(page);
  const alone = form.getByRole("checkbox", { name: /^Approve without an independent approver/ });
  const submit = form.getByRole("button", { name: "Save exception decision" });
  await submit.click();
  await expect(alone).toBeVisible();
  await alone.check();
  await submit.click();
  // The server found the approver independent: the mark is no longer asked for and a plain approval is saved.
  await expect(drawerBanner(form)).toBeVisible();
  await expect(alone).toHaveCount(0);
  await submit.click();
  await expect(notifications(page).getByText("Exception decision recorded")).toBeVisible();
  expect(writes.map((write) => write.singleOperator)).toEqual([undefined, true, undefined]);
  await expect(governance(page).getByText(/^No independent approver/)).toHaveCount(0);
});

test("closing the decision form forgets a control owner refusal, so a reopened form can approve independently", async ({ page }) => {
  await mockWorkspace(page, () => approver);
  await page.route(readPath, (request) => request.fulfill({ json: envelope(approver, proposal) }));
  const writes: Record<string, unknown>[] = [];
  await page.route(decisionPath, (request) => {
    writes.push(request.request().postDataJSON() as Record<string, unknown>);
    if (writes.length === 1) return request.fulfill({ status: 403, json: { error: "approver_owns_control" } });
    return request.fulfill({ status: 200, json: envelope(approver, { ...proposal, state: "approved",
      decision: { ...approval, decidedAs: "operator" } }) });
  });
  await page.goto(route);
  const form = await enterDecision(page);
  const alone = form.getByRole("checkbox", { name: /^Approve without an independent approver/ });
  await form.getByRole("button", { name: "Save exception decision" }).click();
  await expect(alone).toBeVisible();
  await form.getByRole("button", { name: "Cancel", exact: true }).click();
  await page.getByRole("alertdialog", { name: "Discard changes?" }).getByRole("button", { name: "Discard changes" }).click();
  await expect(form).toHaveCount(0);
  const reopened = await enterDecision(page);
  await expect(reopened.getByRole("checkbox", { name: /^Approve without an independent approver/ })).toHaveCount(0);
  await reopened.getByRole("button", { name: "Save exception decision" }).click();
  await expect(notifications(page).getByText("Exception decision recorded")).toBeVisible();
  expect(writes.map((write) => write.singleOperator)).toEqual([undefined, undefined]);
});

test("only a member whose capabilities include approval is offered the exception decision", async ({ page }) => {
  const controlOwner = {
    ...approver, memberId: "control-owner", presets: ["control_owner"], capabilities: [{ capability: "contribution", reach: "own_controls" }],
  } satisfies WorkspaceAccess;
  const complianceManager = {
    ...approver, presets: ["compliance_manager"], capabilities: [
      { capability: "program_management", reach: "workspace" }, { capability: "contribution", reach: "workspace" },
      { capability: "approval", reach: "workspace" },
    ],
  } satisfies WorkspaceAccess;
  for (const [access, offered] of [[controlOwner, 0], [complianceManager, 1]] as const) {
    await page.unrouteAll();
    await mockWorkspace(page, () => access);
    await page.route(readPath, (request) => request.fulfill({ json: envelope(access, proposal) }));
    await page.goto(route);
    const section = governance(page);
    await expect(section.locator(`time[datetime="${proposal.proposedAt}"]`).first(), access.memberId).toBeVisible();
    if (offered === 0) {
      await expect(section.getByRole("button", { name: "Record exception decision", exact: true }), access.memberId).toHaveCount(0);
      await expect(section.getByRole("button", { name: "More exception actions", exact: true }), access.memberId).toHaveCount(0);
    } else {
      await section.getByRole("button", { name: "More exception actions", exact: true }).click();
      await expect(page.getByRole("menuitem", { name: "Record exception decision", exact: true }), access.memberId).toBeVisible();
      await page.keyboard.press("Escape");
    }
  }
});

test("an exception owner who did not propose it approves only as a marked approval", async ({ page }) => {
  const owner = { ...operator, memberId: proposal.ownerMemberId } satisfies WorkspaceAccess;
  await mockWorkspace(page, () => owner);
  await page.route(readPath, (request) => request.fulfill({ json: envelope(owner, proposal) }));
  const writes: Record<string, unknown>[] = [];
  await page.route(decisionPath, (request) => {
    writes.push(request.request().postDataJSON() as Record<string, unknown>);
    return request.fulfill({ status: 200, json: envelope(owner, { ...proposal, state: "approved", decision: {
      ...approval, decidedByMemberId: owner.memberId, decidedBy: { id: owner.memberId, displayName: ownerName },
      decidedAs: "operator", singleOperator: true,
    } }) });
  });
  await page.goto(route);
  const form = await enterDecision(page);
  const alone = form.getByRole("checkbox", { name: /^Approve without an independent approver/ });
  await form.getByRole("button", { name: "Save exception decision" }).click();
  await expect(alone).toHaveAttribute("aria-invalid", "true");
  expect(writes).toHaveLength(0);
  await alone.check();
  await form.getByRole("button", { name: "Save exception decision" }).click();
  await expect(notifications(page).getByText("Exception decision recorded")).toBeVisible();
  expect(writes).toEqual([expect.objectContaining({ decision: "approved", singleOperator: true })]);
  await expect(governance(page).getByText(/^No independent approver: the owner /)).toBeVisible();
});

test("Decide on an exception waiting in My Work opens the live check, where the approver records the decision", async ({ page }) => {
  await page.route("**/api/**", (request) => request.fulfill({ status: 404, json: { error: "not_found" } }));
  await mockWorkspace(page, () => approver);
  await page.route(`**/api/checks/${check.id}`, (request) => request.fulfill({ json: { access: approver, check } }));
  await page.route("**/api/authentication", (request) => request.fulfill({ json: { oidc: false } }));
  await page.route("**/api/overview", (request) => request.fulfill({ json: {
    access: approver, total: 1, passed: 0, failed: 1, insufficientEvidence: 0, tenantCount: 0, repositoryCount: 1,
    latestCheckedAt: check.checkedAt, recentChecks: [],
  } }));
  await page.route("**/api/my-work", (request) => request.fulfill({ json: {
    access: approver, asOf: "2026-12-03T13:20:00Z", dueSoonDays: 7, asked: ["exception_decision"],
    groups: {
      overdue: { total: 0, items: [], nextCursor: null }, dueSoon: { total: 0, items: [], nextCursor: null },
      upcoming: { total: 0, items: [], nextCursor: null }, noDate: { total: 0, items: [], nextCursor: null },
      waiting: { total: 1, nextCursor: null, items: [{
        kind: "exception_decision", id: proposal.id, title: "Production change approval exception", primaryAction: "decide_exception",
        parentId: null, revision: null, checkId: check.id, evidenceRevisionDigest: digest, detail: null, dueOn: null,
        waitingSince: "2026-12-03", count: 1,
      }] },
    },
  } }));
  await page.route(readPath, (request) => request.fulfill({ json: envelope(approver, proposal) }));
  const writes: unknown[] = [];
  await page.route(decisionPath, (request) => {
    writes.push(request.request().postDataJSON());
    return request.fulfill({ status: 200, json: envelope(approver, { ...proposal, state: "approved",
      decision: { ...approval, decidedAs: "operator" } }) });
  });
  await page.goto("/?view=my-work");
  const waiting = page.getByRole("region", { name: "Waiting for you" });
  await waiting.getByRole("link", { name: "Production change approval exception", exact: true }).click();
  await page.getByRole("dialog", { name: check.title })
    .getByRole("link", { name: "Open full record", exact: true })
    .click();
  const form = await enterDecision(page);
  await form.getByRole("button", { name: "Save exception decision" }).click();
  await expect(notifications(page).getByText("Exception decision recorded")).toBeVisible();
  expect(writes).toEqual([expect.objectContaining({ decision: "approved", reason: approval.reason })]);
  await expect(governance(page)).toContainText("Daniel Okafor");
});

test("an engagement auditor reads the pinned check's exception with its mark, decides nothing and notes the exception", async ({ page }) => {
  await mockReviewerWorld(page, reviewerEngagements(1));
  const unrated = ({ id, displayName }: { id: string; displayName: string }) => ({ id, displayName });
  const reason = "Hardware keys arrive next month.\nThe weekly access review covers the gap until then.";
  const decided = {
    ...proposal, reason, checkId: pinnedCheck.id, owner: unrated(proposal.owner!), proposedBy: unrated(proposal.proposedBy!),
    state: "approved", decision: {
      ...approval, decidedByMemberId: proposal.proposedByMemberId, decidedBy: unrated(proposal.proposedBy!),
      decidedAs: "operator", singleOperator: true,
    },
  } satisfies CheckException;
  await page.route("**/api/audit-engagements/*/checks/*/revisions/*", (request) => request.fulfill({ json: {
    access: priya, evidenceRevisionDigest: pinnedDigest, captureDigest: null, evidence: { ...pinnedCheck, status: "failed" },
    exception: decided, coveredBy: null,
  } }));
  let exceptionReads = 0;
  await page.route(/\/api\/checks\/[^/]+\/exceptions/, (request) => {
    exceptionReads += 1;
    return request.fulfill({ status: 404, json: { error: "not_found" } });
  });
  const posts: Record<string, unknown>[] = [];
  await page.route("**/api/audit-engagements/*/feedback*", (request) => {
    if (request.request().method() !== "POST") return request.fulfill({ json: { access: priya, entries: [], nextBefore: null } });
    const body = request.request().postDataJSON() as Record<string, unknown>;
    posts.push(body);
    return request.fulfill({ status: 201, json: {
      id: "21", kind: "disposition", selection: body.selection, followUpId: null, disposition: body.disposition,
      message: body.rationale, authorMemberId: priya.memberId, authorRole: "reviewer", recordedAt: "2026-12-03T13:30:00Z",
    } });
  });
  await page.goto("/?view=engagements");
  await page.getByRole("region", { name: "Your engagements" }).getByRole("link").first().click();
  await page.getByRole("navigation", { name: "Audit engagement sections", exact: true }).getByRole("link", { name: /^Selected evidence/ }).click();
  const exception = page.getByRole("region", { name: "Exception", exact: true });
  await expect(exception).toContainText("Priya Shah");
  await expect(exception).toContainText(ownerName);
  // The rationale reads with the line break its author wrote, here as on the check page.
  await expect(exception.getByText(/^Hardware keys arrive next month\./)).toHaveText(/month\.\nThe weekly/, { useInnerText: true });
  await expect(exception).toContainText(approval.reason);
  await expect(exception).toContainText("Internal approver");
  await expect(exception.locator(`time[datetime="${proposal.expiresAt}"]`)).toBeVisible();
  await expect(exception.getByText(/^No independent approver: the proposer /)).toBeVisible();
  await expect(page.getByRole("button", { name: /exception/i })).toHaveCount(0);
  await page.getByRole("button", { name: "Record disposition", exact: true }).click();
  const dispDrawer = page.getByRole("dialog", { name: "Record disposition" });
  await dispDrawer.getByRole("radio", { name: "Exception noted", exact: true }).check();
  await dispDrawer.getByLabel("Disposition rationale").fill("The approved exception covers this failure.");
  await dispDrawer.getByRole("button", { name: "Record disposition", exact: true }).click();
  await expect.poll(() => posts).toEqual([expect.objectContaining({ action: "disposition", disposition: "exception_noted" })]);
  expect(exceptionReads).toBe(0);
});

test("the external reviewer reads a pending and a decided exception and cannot decide either", async ({ page }) => {
  await mockWorkspace(page, () => reviewer);
  let current: CheckException = proposal;
  await page.route(readPath, (request) => request.fulfill({ json: envelope(reviewer, current) }));
  await page.goto(route);
  const section = governance(page);
  await expect(section.locator(`time[datetime="${proposal.proposedAt}"]`).first()).toBeVisible();
  await expect(section).toContainText(exceptionReasons[proposal.reasonCode!].label);
  await expect(section.getByRole("button", { name: "Record exception decision" })).toHaveCount(0);
  await expect(section.getByRole("button", { name: "Propose exception" })).toHaveCount(0);
  current = { ...proposal, state: "approved", decision: { ...approval, decidedAs: "operator", singleOperator: true } };
  await page.reload();
  await expect(section).toContainText("Daniel Okafor");
  await expect(section).toContainText("Priya Shah");
  await expect(section).toContainText(exceptionReasons[proposal.reasonCode!].label);
  await expect(section).toContainText(approval.reason);
  await expect(section.getByText("Approved", { exact: true })).toHaveCount(1);
  await expect(section.getByRole("term").filter({ hasText: "Recorded decision" })).toHaveCount(0);
  await expect(section.locator(`time[datetime="${proposal.expiresAt}"]`)).toBeVisible();
  await expect(section.getByText(/^No independent approver: a control owner /)).toBeVisible();
  await expect(section.getByRole("button", { name: "Record exception decision" })).toHaveCount(0);
});

test("a decision an external reviewer recorded before internal approval keeps its decider", async ({ page }) => {
  await mockWorkspace(page, () => operator);
  const legacy = { ...approval, decidedByMemberId: reviewer.memberId, decidedBy: { id: reviewer.memberId, displayName: "Marco Alvarez" },
    decidedAs: "reviewer" } as const;
  await page.route(readPath, (request) =>
    request.fulfill({ json: envelope(operator, { ...proposal, state: "approved", decision: legacy }) }));
  await page.goto(route);
  const decidedBy = governance(page).getByRole("definition").filter({ hasText: "Marco Alvarez" });
  await expect(decidedBy).toBeVisible();
  await expect(decidedBy).toContainText("External reviewer");
  await expect(governance(page).getByText(/^No independent approver/)).toHaveCount(0);
});

test("an earlier exception approved without an independent approver carries the mark in the renewal chain", async ({ page }) => {
  await mockWorkspace(page, () => operator);
  const marked: CheckException = { ...proposal, id: "11", state: "expired", expiresAt: "2026-12-03T13:14:00Z", decision: {
    ...approval, decidedByMemberId: operator.memberId, decidedBy: { id: operator.memberId, displayName: "Priya Shah" },
    decidedAs: "operator", singleOperator: true,
  } };
  const independent: CheckException = { ...proposal, id: "10", state: "expired", expiresAt: "2026-12-02T13:14:00Z",
    decision: { ...approval, decidedAs: "operator" } };
  await page.route(readPath, (request) => request.fulfill({ json: envelope(operator, null, digest, true, [marked, independent]) }));
  await page.goto(route);
  const chain = governance(page).getByRole("list", { name: "Earlier exceptions" }).getByRole("listitem");
  await expect(chain).toHaveCount(2);
  await expect(chain.filter({ hasText: "No independent approver" })).toHaveCount(1);
  await expect(chain.first()).toContainText("No independent approver");
});

test("refuses a read that marks an external reviewer's decision as approved without an independent approver", async ({ page }) => {
  await mockWorkspace(page, () => operator);
  await page.route(readPath, (request) => request.fulfill({ json: envelope(operator, { ...proposal, state: "approved", decision: {
    ...approval, decidedByMemberId: reviewer.memberId, decidedBy: { id: reviewer.memberId, displayName: "Marco Alvarez" },
    decidedAs: "reviewer", singleOperator: true,
  } }) }));
  await page.goto(route);
  await expect(governance(page).getByRole("alert").filter({ hasText: "Exception access unavailable" })).toBeVisible();
  await expect(governance(page).getByText(approval.reason)).toHaveCount(0);
  await expect(governance(page).getByText(/No independent approver/)).toHaveCount(0);
  await expect(currentResult(page)).toBeVisible();
});

test("pins the exact older compensating control explicitly, removes it and retries the same proposal", async ({ page }) => {
  await mockWorkspace(page, () => operator);
  let catalogReads = 0;
  let historyReads = 0;
  const writes: unknown[] = [];
  await page.route(controlsPath, (request) => {
    catalogReads += 1;
    const q = new URL(request.request().url()).searchParams.get("q");
    const controls = [sameName, compensating].filter((control) => q === null || control.scope.includes(q));
    return request.fulfill({ json: { access: operator, controls, nextBefore: null } });
  });
  await page.route(olderControlPath, (request) => {
    historyReads += 1;
    return request.fulfill({ json: { access: operator, revisions: [historical], nextBefore: null } });
  });
  await page.route(readPath, (request) => {
    if (request.request().method() === "GET") return request.fulfill({ json: envelope(operator, null) });
    writes.push(request.request().postDataJSON());
    return writes.length === 1 ? request.fulfill({ status: 503, json: { error: "unavailable" } })
      : request.fulfill({ status: 200, json: envelope(operator, { ...proposal, compensatingControl: pinnedControl }) });
  });

  await page.goto(route);
  const form = await enterProposal(page);
  expect(catalogReads).toBe(0);
  expect(historyReads).toBe(0);
  const picker = form.getByRole("region", { name: "Compensating control" });
  const choose = picker.getByRole("button", { name: "Choose compensating control" });
  const pin = picker.getByRole("button", { name: "Pin compensating control" });
  const remove = picker.getByRole("button", { name: "Remove compensating control" });
  const preview = picker.getByRole("region", { name: "Control preview" });
  const select = async (control: Control) => {
    await picker.getByRole("combobox", { name: /^Control/ }).first().fill(control.scope);
    const option = page.getByRole("option", { name: /^Review production releases/ });
    await expect(option).toHaveCount(1);
    await option.click();
  };
  for (const step of [1, 2]) {
    await choose.press("Enter");
    await expect(pin).toBeDisabled();
    await select(sameName);
    await expect(preview).toContainText(sameName.scope);
    await select(compensating);
    await expect(preview).toContainText(compensating.scope);
    await picker.getByRole("combobox", { name: /^Revision\b/ }).click();
    await page.getByRole("option", { name: "Revision 1", exact: true }).click();
    await expect(preview).toContainText(historical.title);
    await expect(preview.getByText(historical.scope, { exact: true })).toHaveJSProperty("textContent", historical.scope);
    await pin.press("Enter");
    await expect(remove).toBeFocused();
    await expect(picker).toContainText("Control revision 1");
    await expect(picker.getByText(historical.scope, { exact: true })).toHaveJSProperty("textContent", historical.scope);
    if (step === 1) {
      await remove.press("Enter");
      await expect(choose).toBeFocused();
      await expect(picker.getByText(historical.title, { exact: true })).toHaveCount(0);
    }
  }
  expect(writes).toHaveLength(0);
  const submit = form.getByRole("button", { name: "Propose exception" });
  await submit.click();
  await expect(form.getByRole("alert").filter({ hasText: "Could not save the exception update." })).toBeVisible();
  await submit.click();
  await expect(notifications(page).getByText("Exception proposal recorded")).toBeVisible();
  await expect(governance(page)).toContainText(historical.title);
  await expect(governance(page)).toContainText("Control revision 1");
  await expect(governance(page).getByRole("button", { name: "Remove compensating control" })).toHaveCount(0);
  expect(writes).toHaveLength(2);
  expect(writes[0]).toMatchObject({ compensatingControl: { controlId: historical.id, controlRevision: 1 } });
  expect((writes[0] as { compensatingControl: object }).compensatingControl).toEqual({ controlId: historical.id, controlRevision: 1 });
  expect(writes[1]).toEqual(writes[0]);
  expect(historyReads).toBe(2);
  await expect(currentResult(page)).toBeVisible();
});

test("refuses a proposal receipt echoing a different compensating revision", async ({ page }) => {
  await mockWorkspace(page, () => operator);
  await page.route(controlsPath, (request) =>
    request.fulfill({ json: { access: operator, controls: [compensating], nextBefore: null } }));
  await page.route(readPath, (request) => request.request().method() === "GET"
    ? request.fulfill({ json: envelope(operator, null) })
    : request.fulfill({ status: 201, json: envelope(operator, { ...proposal, compensatingControl: pinnedControl }) }));
  await page.goto(route);
  const form = await enterProposal(page);
  const picker = form.getByRole("region", { name: "Compensating control" });
  await picker.getByRole("button", { name: "Choose compensating control" }).click();
  await picker.getByRole("combobox", { name: /^Control/ }).click();
  await page.getByRole("option", { name: /^Review production releases/ }).click();
  await picker.getByRole("button", { name: "Pin compensating control" }).click();
  await form.getByRole("button", { name: "Propose exception" }).click();
  await expect(governance(page).getByRole("alert").filter({ hasText: "Exception access unavailable" })).toBeVisible();
  await expect(governance(page).getByText(historical.title, { exact: true })).toHaveCount(0);
  await expect(governance(page).getByText("Exception proposal recorded", { exact: true })).toHaveCount(0);
  await expect(currentResult(page)).toBeVisible();
});

test("drops a held compensating control catalogue when the operator becomes a reviewer", async ({ page }) => {
  let active: WorkspaceAccess = operator;
  await mockWorkspace(page, () => active);
  let catalogReads = 0;
  let release!: () => void;
  const held = new Promise<void>((resolve) => { release = resolve; });
  let finish!: () => void;
  const settled = new Promise<void>((resolve) => { finish = resolve; });
  await page.route(readPath, (request) =>
    request.fulfill({ json: envelope(active, active.role === "reviewer" ? { ...proposal, compensatingControl: pinnedControl } : null) }));
  await page.route(controlsPath, async (request) => {
    catalogReads += 1;
    try {
      await held;
      await request.fulfill({ status: 403, json: { error: "permission_denied" } });
    } catch {
      // The former actor's catalogue was cancelled.
    } finally {
      finish();
    }
  });
  await page.goto(route);
  const form = await enterProposal(page);
  const started = page.waitForRequest(controlsPath);
  await form.getByRole("button", { name: "Choose compensating control" }).click();
  await form.getByRole("combobox", { name: /^Control/ }).click();
  await started;
  try {
    active = reviewer;
    await readSessionOnFocus(page);
    await expect(governance(page)).toContainText(historical.title);
    await expect(governance(page).getByRole("button", { name: "Record exception decision" })).toHaveCount(0);
  } finally {
    release();
    await settled;
  }
  await expect(form).toHaveCount(0);
  await expect(governance(page).getByRole("button", { name: "Choose compensating control" })).toHaveCount(0);
  await expect(governance(page)).toContainText(historical.title);
  expect(catalogReads).toBe(1);
});

test("a rejected catalogue cancels a held proposal without losing its exact retry key", async ({ page }) => {
  await mockWorkspace(page, () => operator);
  const writes: unknown[] = [];
  let holdProbe = false;
  let releaseCatalogue!: () => void;
  let releaseSave!: () => void;
  let releaseProbe!: () => void;
  const heldCatalogue = new Promise<void>((resolve) => { releaseCatalogue = resolve; });
  const heldSave = new Promise<void>((resolve) => { releaseSave = resolve; });
  const heldProbe = new Promise<void>((resolve) => { releaseProbe = resolve; });
  let finishSave!: () => void;
  const saveStopped = new Promise<void>((resolve) => { finishSave = resolve; });

  await page.route("**/api/session", async (request) => {
    if (holdProbe) await heldProbe;
    return request.fulfill({ json: operator });
  });
  await page.route(controlsPath, async (request) => {
    await heldCatalogue;
    return request.fulfill({ json: { access: { ...operator, memberId: "different-operator" }, controls: [compensating], nextBefore: null } });
  });
  await page.route(readPath, async (request) => {
    if (request.request().method() === "GET") return request.fulfill({ json: envelope(operator, null) });
    writes.push(request.request().postDataJSON());
    if (writes.length > 1) return request.fulfill({ status: 200, json: envelope(operator, proposal) });
    try {
      await heldSave;
      await request.fulfill({ status: 201, json: envelope(operator, proposal) });
    } catch {
      // The scope recheck can cancel this possibly committed request.
    } finally {
      finishSave();
    }
  });

  await page.goto(route);
  const form = await enterProposal(page);
  const catalogueStarted = page.waitForRequest(controlsPath);
  await form.getByRole("button", { name: "Choose compensating control" }).click();
  await form.getByRole("combobox", { name: /^Control/ }).click();
  await catalogueStarted;
  const saveStarted = page.waitForRequest((request) => request.method() === "POST" && readPath.test(request.url()));
  await form.getByRole("button", { name: "Propose exception" }).click();
  await saveStarted;
  try {
    holdProbe = true;
    const probeStarted = page.waitForRequest("**/api/session");
    releaseCatalogue();
    await probeStarted;
    const section = governance(page);
    await expect(section.getByRole("alert").filter({ hasText: "Exception access unavailable" })).toBeVisible();
    releaseSave();
    await saveStopped;
    await expect(section.getByRole("button", { name: "Retry" })).toBeDisabled();
    await expect(section.getByText("Exception proposal recorded", { exact: true })).toHaveCount(0);
    await expect(section.getByText(proposal.ownerMemberId, { exact: true })).toHaveCount(0);
    await expect(currentResult(page)).toBeVisible();
  } finally {
    releaseCatalogue();
    releaseSave();
    holdProbe = false;
    releaseProbe();
  }
  await governance(page).getByRole("button", { name: "Retry" }).click();
  const retried = await enterProposal(page);
  await retried.getByRole("button", { name: "Propose exception" }).click();
  await expect(notifications(page).getByText("Exception proposal recorded", { exact: true })).toBeVisible();
  expect(writes).toHaveLength(2);
  expect(writes[1]).toEqual(writes[0]);
});

test("reads the server state at UTC expiry and still allows explicit retry", async ({ page }) => {
  await page.clock.install({ time: new Date("2026-12-03T13:16:00Z") });
  await mockWorkspace(page, () => reviewer);
  let reads = 0;
  const expiring = { ...proposal, expiresAt: "2026-12-03T13:17:00Z", state: "approved", decision: approval } as const;
  await page.route(readPath, (request) => {
    reads += 1;
    if (reads === 2) return request.fulfill({ status: 503, json: { error: "unavailable" } });
    const headers: Record<string, string> = reads === 1 ? { date: "Thu, 03 Dec 2026 13:16:00 GMT" } : {};
    return request.fulfill({ headers, json: envelope(reviewer, reads === 1 ? expiring : { ...expiring, state: "expired" }) });
  });
  await page.goto(route);
  const section = governance(page);
  await expect(section.getByText("Approved", { exact: true })).toHaveCount(1);
  await expect(section.getByRole("term").filter({ hasText: "Recorded decision" })).toHaveCount(0);
  await page.clock.fastForward(61_000);
  await expect(section.getByRole("alert").filter({ hasText: "Could not load exception governance" })).toBeVisible();
  expect(reads).toBe(2);
  // The governance banner's Retry comes first; the record below it has its own.
  await section.getByRole("button", { name: "Retry", exact: true }).first().click();
  await expect(section.getByText(/^Expired /)).toBeVisible();
  await expect(section).toContainText(approval.reason);
  await expect(section.getByText("Approved", { exact: true })).toBeVisible();
  await expect(currentResult(page)).toBeVisible();
  expect(reads).toBe(3);
});

test("keeps the backend decision available after an early read of a proposal that lapsed, and checks again", async ({ page }) => {
  await page.clock.install({ time: new Date("2026-12-03T13:16:00Z") });
  await mockWorkspace(page, () => approver);
  let reads = 0;
  const expiring = { ...proposal, expiresAt: "2026-12-03T13:17:00Z" };
  await page.route(readPath, (request) => {
    reads += 1;
    const headers = { date: reads === 1 ? "Thu, 03 Dec 2026 13:16:00 GMT" : "unknown" };
    // A proposal nobody decided before its date reads lapsed: it was never in force.
    return request.fulfill({ headers, json: envelope(approver, reads <= 2 ? expiring : { ...expiring, state: "lapsed" }) });
  });
  await page.goto(route);
  const section = governance(page);
  await section.getByRole("button", { name: "More exception actions", exact: true }).click();
  await expect(page.getByRole("menuitem", { name: "Record exception decision", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await page.clock.fastForward(61_000);
  await expect.poll(() => reads).toBe(2);
  await section.getByRole("button", { name: "More exception actions", exact: true }).click();
  await expect(page.getByRole("menuitem", { name: "Record exception decision", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await page.clock.fastForward(5_000);
  // It never was in force: its state is the plain one beside the heading, not the attention state of an exception that ran out.
  await expect(section.locator('[data-status-form="plain"]')).toHaveCount(1);
  await expect(section.locator('[data-status-form="attention"]')).toHaveCount(0);
  await expect(section.getByText(/^Expired /)).toHaveCount(0);
  // Its date is the one that was asked for, never an expiry of something that was in force.
  await expect(section.getByText("Requested until", { exact: true })).toBeVisible();
  await expect(section.getByText("Expires", { exact: true })).toHaveCount(0);
  await expect(section.getByRole("button", { name: "Record exception decision" })).toHaveCount(0);
  await section.getByRole("button", { name: "More exception actions", exact: true }).click();
  await expect(page.getByRole("menuitem", { name: "Record exception decision" })).toHaveCount(0);
  await page.keyboard.press("Escape");
  expect(reads).toBe(3);
});

test("refuses a read that calls a proposal nobody decided expired", async ({ page }) => {
  await mockWorkspace(page, () => reviewer);
  const undecided = { ...proposal, expiresAt: "2026-12-03T13:14:00Z", state: "expired", decision: null } as const;
  await page.route(readPath, (request) => request.fulfill({ json: envelope(reviewer, undecided) }));
  await page.goto(route);
  const section = governance(page);
  await expect(section.getByRole("alert")).toBeVisible();
  await expect(section.getByText(/^Expired /)).toHaveCount(0);
  await expect(section.getByText(proposal.reason)).toHaveCount(0);
});

test("requires a deliberate live evidence reload after a stale proposal", async ({ page }) => {
  let currentDigest = digest;
  await mockWorkspace(page, () => operator, () => currentDigest);
  const readRevisions: Array<string | null> = [];
  let writes = 0;
  await page.route(readPath, (request) => {
    if (request.request().method() === "POST") {
      writes += 1;
      currentDigest = nextDigest;
      return request.fulfill({ status: 409, json: { error: "revision_changed" } });
    }
    readRevisions.push(new URL(request.request().url()).searchParams.get("evidenceRevisionDigest"));
    return request.fulfill({ json: envelope(operator, null, currentDigest) });
  });
  await page.goto(route);
  const form = await enterProposal(page);
  await form.getByRole("button", { name: "Propose exception" }).click();
  const section = governance(page);
  await expect(section.getByRole("alert").filter({ hasText: "The evidence revision changed" })).toBeVisible();
  await expect(section.getByRole("button", { name: "Propose exception" })).toHaveCount(0);
  expect(readRevisions.every((value) => value === digest)).toBe(true);
  await section.getByRole("button", { name: "Reload latest revision" }).click();
  await section.getByRole("button", { name: "Propose exception" }).click();
  await expect(form.getByRole("textbox", { name: /^Proposal rationale/ })).toHaveValue("");
  await expect(form.getByLabel("Expiry date (UTC)")).toHaveValue("");
  await expect(form.getByLabel("Expiry time (UTC)")).toHaveValue("");
  expect(readRevisions.at(-1)).toBe(nextDigest);
  expect(writes).toBe(1);
  await expect(currentResult(page)).toBeVisible();
});

test("ignores a held session probe from an old exception digest after loading the new review", async ({ page }) => {
  let revision = digest;
  await mockWorkspace(page, () => reviewer, () => revision);
  let holdProbe = false;
  let release!: () => void;
  const held = new Promise<void>((resolve) => { release = resolve; });
  let confirmStarted!: () => void;
  const started = new Promise<void>((resolve) => { confirmStarted = resolve; });
  let finish!: () => void;
  const settled = new Promise<void>((resolve) => { finish = resolve; });
  await page.route("**/api/session", async (request) => {
    if (!holdProbe) return request.fulfill({ json: reviewer });
    holdProbe = false;
    confirmStarted();
    try {
      await held;
      await request.fulfill({ json: reviewer });
    } catch {
      // The old exception section no longer owns the probe.
    } finally {
      finish();
    }
  });
  await page.route(readPath, (request) => {
    if (new URL(request.request().url()).searchParams.get("evidenceRevisionDigest") === digest) {
      holdProbe = true;
      return request.fulfill({ status: 401, json: { error: "sign_in_required" } });
    }
    return request.fulfill({ json: envelope(reviewer, null, nextDigest) });
  });
  await page.route("**/api/checks/check-42/review/disposition", (request) => {
    revision = nextDigest;
    return request.fulfill({ status: 409, json: { error: "revision_changed", currentRevisionDigest: nextDigest } });
  });

  await page.goto(route);
  const section = governance(page);
  try {
    await started;
    await expect(section.getByRole("alert").filter({ hasText: "Exception access unavailable" })).toBeVisible();
    const review = page.getByRole("region", { name: "Independent review" });
    await review.getByRole("button", { name: "Record disposition" }).click();
    await review.getByRole("radio", { name: "Accepted" }).check();
    await review.getByRole("textbox", { name: /^Disposition rationale/ }).fill("Review the current approval evidence.");
    await review.getByRole("button", { name: "Save disposition" }).click();
    await review.getByRole("button", { name: "Reload latest revision" }).click();
    await expect(section.getByText("No exception proposal recorded.", { exact: true })).toBeVisible();
  } finally {
    release();
    await settled;
  }
  await expect(section.getByText("No exception proposal recorded.", { exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Sign in to view evidence" })).toHaveCount(0);
  await expect(currentResult(page)).toBeVisible();
});

test("ignores a held decision after the active actor switches and clears a refused scope", async ({ page }) => {
  let active: WorkspaceAccess = approver;
  await mockWorkspace(page, () => active);
  let deny = false;
  let release!: () => void;
  const held = new Promise<void>((resolve) => { release = resolve; });
  let finish!: () => void;
  const settled = new Promise<void>((resolve) => { finish = resolve; });
  await page.route(readPath, (request) => {
    if (deny) return request.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    return request.fulfill({ json: envelope(active, active === approver ? proposal : null) });
  });
  await page.route(decisionPath, async (request) => {
    try {
      await held;
      await request.fulfill({ status: 200, json: envelope(approver, { ...proposal, state: "approved", decision: approval }) });
    } catch {
      // The former actor's request was cancelled.
    } finally {
      finish();
    }
  });
  await page.goto(route);
  const form = await enterDecision(page);
  const started = page.waitForRequest(decisionPath);
  await form.getByRole("button", { name: "Save exception decision" }).click();
  await started;
  const section = governance(page);
  try {
    active = { ...operator, workspaceId: "replacement-workspace" };
    deny = true;
    await readSessionOnFocus(page);
    await expect(section.getByRole("alert").filter({ hasText: "Exception access unavailable" })).toBeVisible();
  } finally {
    release();
    await settled;
  }
  await expect(section).not.toContainText(approval.reason);
  await expect(section.getByText("Exception decision recorded", { exact: true })).toHaveCount(0);
  deny = false;
  await section.getByRole("button", { name: "Retry" }).click();
  await expect(section.getByRole("button", { name: "Propose exception" })).toBeVisible();
  await expect(currentResult(page)).toBeVisible();
});

test("rechecks the workspace when the check is gone before a decision", async ({ page }) => {
  await mockWorkspace(page, () => approver);
  let revoked = false;
  await routeChecks(page, (request) =>
    request.fulfill({ json: { access: approver, checks: revoked ? [] : [check] } }));
  await page.route(readPath, (request) => request.fulfill({ json: envelope(approver, proposal) }));
  await page.route(decisionPath, (request) => {
    revoked = true;
    return request.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await page.goto(route);
  const form = await enterDecision(page);
  await form.getByRole("button", { name: "Save exception decision" }).click();
  await expect(page.getByRole("heading", { name: "Check unavailable" })).toBeVisible();
  await expect(governance(page)).toHaveCount(0);
  await expect(page.getByText(proposal.reason, { exact: true })).toHaveCount(0);
});

test("shows check exception activity alongside the original recorded review events", async ({ page }) => {
  await mockWorkspace(page, () => operator);
  const fields = {
    memberId: operator.memberId, recordedAt: proposal.proposedAt,
    checkId: check.id, checkTitle: check.title, externalFindingId: null, auditEngagementId: null, auditItemId: null,
  };
  const decided = { proposedBy: { id: operator.memberId, displayName: "Priya Shah" }, decidedAs: "operator", singleOperator: false };
  await page.route("**/api/workspace/activity", (request) => request.fulfill({ json: { access: operator, nextBefore: null, events: [
    { ...fields, id: "16", kind: "check_exception_approved", memberId: approver.memberId, auditItemId: proposal.id, exceptionDecision: decided },
    { ...fields, id: "15", kind: "check_exception_approved", memberId: operator.memberId, auditItemId: proposal.id,
      exceptionDecision: { ...decided, singleOperator: true } },
    { ...fields, id: "14", kind: "check_exception_retest_linked" },
    { ...fields, id: "13", kind: "check_exception_approved", memberId: reviewer.memberId },
    { ...fields, id: "12", kind: "check_exception_proposed" },
    { ...fields, id: "11", kind: "review_disposition_recorded", memberId: reviewer.memberId },
  ] } }));
  await page.goto("/?view=activity");
  const table = page.getByRole("table", { name: "Activity events" });
  const rows = table.getByRole("row").filter({ has: page.getByRole("cell") });
  const approved = rows.filter({ hasText: "Check exception approved" }).filter({ hasNotText: "Priya Shah" });
  await expect(approved).toContainText(`Check: ${check.title}`);
  await expect(approved).not.toContainText(check.id);
  await expect(approved).toContainText("Unknown member");
  await expect(approved).not.toContainText(reviewer.memberId);
  await expect(table).toContainText("Check exception proposed");
  await expect(table).toContainText("Review disposition recorded");
  await expect(rows.filter({ hasText: "Verified exception retest linked" })).toContainText(`Check: ${check.title}`);
  // Decisions recorded since internal approval name the proposer and the rule that allowed them; the exception ID is not shown.
  const proposedByPriya = rows.filter({ hasText: "Priya Shah" });
  await expect(proposedByPriya).toHaveCount(2);
  await expect(proposedByPriya.filter({ hasText: /No independent approver/ })).toHaveCount(1);
  await expect(proposedByPriya.filter({ hasText: /Independent approver/ })).toHaveCount(1);
  await expect(approved).toHaveCount(1);
  await expect(table).not.toContainText(`Audit item`);
});

test("an operator renews an expired exception from the Needs attention link, naming the accepted risk", async ({ page }) => {
  await mockWorkspace(page, () => operator);
  const expired: CheckException = { ...proposal, state: "expired", decision: approval, expiresAt: "2026-12-03T13:14:00Z" };
  const renewal: CheckException = {
    ...proposal, id: "13", proposedAt: "2026-12-03T13:20:00Z", reasonCode: "SHARED_CLOUD_PLATFORM_LIMITATION",
    riskTitle: acceptedRisk.title,
  };
  const writes: Record<string, unknown>[] = [];
  await page.route(readPath, (request) => {
    if (request.request().method() === "GET") return request.fulfill({ json: envelope(operator, expired) });
    writes.push(request.request().postDataJSON());
    return request.fulfill({ status: 201, json: envelope(operator, renewal, digest, true, [expired]) });
  });

  await page.goto(`${route}&renew=${expired.id}`);
  const section = governance(page);
  const form = proposalDrawer(page, "Renew exception");
  await expect(form).toBeVisible();
  await form.getByRole("combobox", { name: /^Exception owner/ }).click();
  await page.getByRole("option", { name: new RegExp(`^${ownerName}`) }).click();
  await form.getByRole("radio", { name: exceptionReasons.SHARED_CLOUD_PLATFORM_LIMITATION.shortLabel }).check();
  await form.getByRole("textbox", { name: /^Proposal rationale/ }).fill(proposal.reason);
  await form.getByLabel("Expiry date (UTC)").fill("2037-12-04");
  await form.getByLabel("Expiry time (UTC)").fill("13:15");
  await form.getByRole("combobox", { name: /^Accepted risk/ }).click();
  await page.getByRole("option", { name: acceptedRisk.title, exact: true }).click();
  await form.getByRole("button", { name: "Renew exception" }).click();

  await expect(form).toHaveCount(0);
  expect(writes).toEqual([expect.objectContaining({
    ownerMemberId: proposal.ownerMemberId, reasonCode: "SHARED_CLOUD_PLATFORM_LIMITATION",
    renewsExceptionId: expired.id, riskId: acceptedRisk.id, expiresAt: "2037-12-04T13:15:00.000Z",
  })]);
  await expect(section).toContainText(acceptedRisk.title);
  await expect(section).toContainText(exceptionReasons.SHARED_CLOUD_PLATFORM_LIMITATION.label);
  const chain = section.getByRole("region", { name: "Earlier exceptions" });
  await expect(chain.getByRole("listitem")).toHaveCount(1);
  await expect(chain).toContainText(exceptionReasons[expired.reasonCode!].label);
  await expect(chain.locator(`time[datetime="${expired.expiresAt}"]`)).toBeVisible();
});

test("a decided exception offers renewal; a pending one does not", async ({ page }) => {
  await mockWorkspace(page, () => operator);
  let current: CheckException = proposal;
  await page.route(readPath, (request) => request.fulfill({ json: envelope(operator, current) }));
  await page.goto(route);
  const section = governance(page);
  await expect(section.locator(`time[datetime="${proposal.proposedAt}"]`).first()).toBeVisible();
  await expect(section.getByRole("button", { name: "Renew exception" })).toHaveCount(0);
  current = { ...proposal, state: "rejected", decision: { ...approval, decision: "rejected" } };
  await page.reload();
  await section.getByRole("button", { name: "More exception actions", exact: true }).click();
  await expect(page.getByRole("menuitem", { name: "Renew exception", exact: true })).toBeVisible();
  await expect(page.getByRole("menuitem", { name: "Propose exception" })).toHaveCount(0);
  await page.keyboard.press("Escape");
});

test("requires a structured reason code alongside the rationale, submits both and renders the reason label", async ({ page }) => {
  await mockWorkspace(page, () => operator);
  const writes: Record<string, unknown>[] = [];
  const chosen = "PROPORTIONALITY_COST_VS_IMPACT" as const;
  const note = "Manual change ticket review covers this low-impact repository.";
  await page.route(readPath, (request) => {
    if (request.request().method() === "GET") return request.fulfill({ json: envelope(operator, null) });
    const body = request.request().postDataJSON() as Record<string, unknown>;
    writes.push(body);
    return request.fulfill({ status: 201, json: envelope(operator, {
      ...proposal, reasonCode: body.reasonCode as CheckException["reasonCode"], reason: String(body.reason),
    }) });
  });

  await page.goto(route);
  await governance(page).getByRole("button", { name: "Propose exception", exact: true }).click();
  const form = proposalDrawer(page);
  await form.getByRole("combobox", { name: /^Exception owner/ }).click();
  await page.getByRole("option", { name: new RegExp(`^${ownerName}`) }).click();
  await form.getByRole("textbox", { name: /^Proposal rationale/ }).fill(note);
  await form.getByLabel("Expiry date (UTC)").fill("2037-12-04");
  await form.getByLabel("Expiry time (UTC)").fill("13:15");
  const reasonGroup = form.getByRole("radiogroup", { name: /^Reason/ });
  const submit = form.getByRole("button", { name: "Propose exception", exact: true });

  await submit.click();
  await expect(reasonGroup).toHaveAttribute("aria-invalid", "true");
  await expect(reasonGroup.getByRole("radio").first()).toBeFocused();
  expect(writes).toHaveLength(0);

  await form.getByRole("radio", { name: exceptionReasons[chosen].shortLabel }).check();
  await expect(reasonGroup).not.toHaveAttribute("aria-invalid", "true");
  await submit.click();

  const section = governance(page);
  await expect(form).toHaveCount(0);
  expect(writes).toEqual([expect.objectContaining({ reasonCode: chosen, reason: note })]);
  await expect(section).toContainText(exceptionReasons[chosen].label);
  await expect(section).toContainText(note);
});

test("refuses an exception read or proposal receipt with an unknown or mismatched reason code", async ({ page }) => {
  await mockWorkspace(page, () => operator);
  await page.route(readPath, (request) =>
    request.fulfill({ json: envelope(operator, { ...proposal, reasonCode: "NOT_A_REASON" as unknown as CheckException["reasonCode"] }) }));
  await page.goto(route);
  const section = governance(page);
  await expect(section.getByRole("alert")).toBeVisible();
  await expect(section.getByText(proposal.reason)).toHaveCount(0);

  await page.unroute(readPath);
  await page.route(readPath, (request) => request.request().method() === "GET"
    ? request.fulfill({ json: envelope(operator, null) })
    : request.fulfill({ status: 201, json: envelope(operator, { ...proposal, reasonCode: "INSURED_OR_CONTRACTUALLY_CAPPED" }) }));
  await page.reload();
  const form = await enterProposal(page);
  await form.getByRole("button", { name: "Propose exception", exact: true }).click();
  await expect(section.getByRole("alert")).toBeVisible();
  await expect(section.getByText(proposal.reason)).toHaveCount(0);
});

test("renders a pre-migration exception with null reasonCode cleanly", async ({ page }) => {
  await mockWorkspace(page, () => operator);
  await page.route(readPath, (request) =>
    request.fulfill({ json: envelope(operator, { ...proposal, reasonCode: null }) }));
  await page.goto(route);
  const section = governance(page);
  await expect(section).toContainText(ownerName);
  await expect(section).toContainText(proposal.reason);
  await expect(section.getByRole("alert")).toHaveCount(0);
});

test("opens exception proposal in a FormDrawer with dirty-close confirmation", async ({ page }) => {
  await mockWorkspace(page, () => operator);
  await page.route(readPath, (request) => request.fulfill({ json: envelope(operator, null) }));
  await page.goto(route);

  const section = governance(page);
  await section.getByRole("button", { name: "Propose exception", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Propose exception", exact: true });
  await expect(drawer).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Propose exception", exact: true })).toBeVisible();

  // Closing an untouched proposal drawer does not prompt.
  await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(page.getByRole("alertdialog", { name: "Discard changes?" })).toHaveCount(0);
  await expect(drawer).toHaveCount(0);

  // Closing after entering input prompts before discarding.
  await section.getByRole("button", { name: "Propose exception", exact: true }).click();
  await expect(drawer).toBeVisible();
  await drawer.getByRole("textbox", { name: /^Proposal rationale/ }).fill("Temporary deployment mitigation.");
  await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  const discard = page.getByRole("alertdialog", { name: "Discard changes?" });
  await expect(discard).toBeVisible();
  await discard.getByRole("button", { name: "Keep editing", exact: true }).click();
  await expect(discard).toHaveCount(0);
  await expect(drawer.getByRole("textbox", { name: /^Proposal rationale/ })).toHaveValue("Temporary deployment mitigation.");

  await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(discard).toBeVisible();
  await discard.getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(drawer).toHaveCount(0);
});

test("pending exception with two actions groups both inside MoreMenu so there is never a one-item menu", async ({ page }) => {
  await mockWorkspace(page, () => approver);
  await page.route(readPath, (request) => request.fulfill({ json: envelope(approver, proposal) }));
  await page.goto(route);

  const section = governance(page);
  await expect(section.getByRole("button", { name: "Record exception decision", exact: true })).toHaveCount(0);
  await expect(section.getByRole("button", { name: "Choose verified retest", exact: true })).toHaveCount(0);

  await section.getByRole("button", { name: "More exception actions", exact: true }).click();
  await expect(page.getByRole("menuitem")).toHaveCount(2);
  await expect(page.getByRole("menuitem", { name: "Record exception decision", exact: true })).toBeVisible();
  await page.getByRole("menuitem", { name: "Choose verified retest", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Choose verified retest", exact: true });
  await expect(drawer).toBeVisible();
  await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(drawer).toHaveCount(0);
});
