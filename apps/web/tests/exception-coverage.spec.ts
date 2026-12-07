import { expect, test, type Page } from "@playwright/test";
import type { Check, WorkspaceAccess } from "../src/api";
import type { ReviewResponse } from "../src/auditor-review/types";
import { exceptionReasons, type CheckException, type CoveredRun, type CoveringException } from "../src/check-exceptions/transport";
import { scanAccessibility } from "./support/accessibility";
import { routeChecks } from "./support/checkRoutes";
import { fieldError } from "./support/fields";

const operator = { workspaceId: "northwind", memberId: "operator-primary", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "reviewer-primary", role: "reviewer" } satisfies WorkspaceAccess;
const run = (suffix: string, checkedAt: string): Check => ({
  id: `google-directory-2sv-${suffix.repeat(8)}`, title: "Super admin 2-Step Verification",
  repository: "Google Workspace C03n7wnd", status: "failed", checkedAt,
  description: "Every super admin enforces 2-Step Verification.", rule: "Super admins must enforce 2-Step Verification.",
  observations: [],
  source: { provider: "google_workspace", targetName: "Google Workspace C03n7wnd", coverage: "complete",
    coverageReasons: [], health: "verified" },
});
const excepted = run("4f9a1c07", "2026-11-20T09:00:00Z");
const later = run("1a2b3c4d", "2026-12-02T09:00:00Z");
const digest = `sha256:${"c".repeat(64)}`;
const owner = { id: "operator-owner", displayName: "Priya Shah", active: true };
const exception: CheckException = {
  id: "12", checkId: excepted.id, ownerMemberId: owner.id, proposedByMemberId: operator.memberId, proposedAt: "2026-11-20T10:00:00Z",
  reasonCode: "SHARED_CLOUD_PLATFORM_LIMITATION",
  reason: "Hardware keys for the last two admins ship next month.", expiresAt: "2027-01-15T00:00:00Z",
  state: "approved", riskId: null, riskTitle: null, renewsExceptionId: null,
  decision: { decision: "approved", reason: "Compensating review is in place.", decidedByMemberId: "external-auditor",
    decidedAt: "2026-11-20T12:00:00Z" },
};
const covering: CoveringException = {
  exceptionId: exception.id, checkId: excepted.id, owner, reasonCode: exception.reasonCode, reason: exception.reason,
  expiresAt: exception.expiresAt,
  state: "approved", recordedAt: later.checkedAt, decidedAs: "reviewer", singleOperator: false,
};
const coveredRuns: CoveredRun[] = [
  { checkId: later.id, checkedAt: later.checkedAt, ruleVersion: "2026-10", evidenceRevisionDigest: `sha256:${"d".repeat(64)}`,
    recordedAt: later.checkedAt },
  { checkId: run("77aa0011", "x").id, checkedAt: "2026-11-27T09:00:00Z", ruleVersion: "2026-10",
    evidenceRevisionDigest: `sha256:${"e".repeat(64)}`, recordedAt: "2026-11-27T09:00:00Z" },
];
const olderRun: CoveredRun = { checkId: run("55bb2233", "x").id, checkedAt: "2026-11-24T09:00:00Z", ruleVersion: "2026-10",
  evidenceRevisionDigest: `sha256:${"f".repeat(64)}`, recordedAt: "2026-11-24T09:00:00Z" };
const latestExpiresAt = "2027-12-04T09:30:00.123456Z";
const maximumMonths = 12;

type Envelope = {
  exception: CheckException | null; earlier?: CheckException[]; earlierNextBefore?: string; coveredBy?: CoveringException | null;
  latestExpiresAt?: string; maximumMonths?: number; proposalWaitsFor?: string;
};

async function workspace(page: Page, check: Check, envelope: Envelope, access: WorkspaceAccess = operator) {
  await page.route("**/api/session", (request) => request.fulfill({ json: access }));
  await routeChecks(page, (request) => request.fulfill({ json: { access, checks: [check] } }));
  await page.route(`**/api/checks/${check.id}/review`, (request) => {
    const response: ReviewResponse = {
      ...access, checkId: check.id, evidenceRevisionDigest: digest, evidence: check, disposition: "pending_review",
      currentDisposition: null, dispositionHistory: [], followUps: [],
    };
    return request.fulfill({ json: response });
  });
  await page.route(new RegExp(`/api/checks/${check.id}/exceptions(?:\\?|$)`), (request) => {
    if (request.request().method() !== "GET") return request.fallback();
    return request.fulfill({ json: {
      access, checkId: check.id, evidenceRevisionDigest: digest, eligible: true, earlier: [], coveredBy: null,
      latestExpiresAt, maximumMonths, ...envelope,
    } });
  });
  await page.route(/\/api\/remediations(?:\?|$)/, (request) => request.fulfill({ json: {
    workspaceId: access.workspaceId, memberId: access.memberId, tasks: [], nextBefore: null,
  } }));
  await page.route("**/api/remediations/github*", (request) => request.fulfill({ status: 404 }));
  await page.route("**/api/connectors/github/schedule*", (request) => request.fulfill({ status: 404 }));
  await page.route("**/api/workspace/readiness/evidence-requests*", (request) => request.fulfill({ status: 404 }));
  await page.route("**/api/workspace/members?*", (request) => request.fulfill({ json: {
    access, memberIds: [owner.id], members: [{ memberId: owner.id, displayName: owner.displayName }], nextAfter: null,
  } }));
  await page.route(/\/api\/program\/risks(?:\?|$)/, (request) =>
    request.fulfill({ json: { access, risks: [], nextBefore: null } }));
  await page.route(/\/api\/controls(?:\?|$)/, (request) =>
    request.fulfill({ json: { access, controls: [], nextBefore: null } }));
}

function governance(page: Page) {
  return page.getByRole("region", { name: "Exception governance", exact: true });
}

async function accessible(page: Page) {
  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
}

async function contained(page: Page) {
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
}

test("a later failed run covered by an exception names it, its owner, expiry and rationale", { tag: "@matrix" }, async ({ page }) => {
  await workspace(page, later, { exception: null, earlier: [exception], coveredBy: covering });
  await page.goto(`/?view=evidence&check=${later.id}`);
  const covered = governance(page).getByRole("region", { name: "Covered by an exception", exact: true });
  await expect(covered.getByText(/^Failed, covered by an exception until/)).toBeVisible();
  await expect(covered.locator(`time[datetime='${exception.expiresAt}']`).first()).toBeVisible();
  await expect(covered.getByText(owner.displayName, { exact: true })).toBeVisible();
  await expect(covered.getByText(owner.id)).toHaveCount(0);
  await expect(covered.getByText(exceptionReasons[covering.reasonCode!].label)).toBeVisible();
  await expect(covered.getByText(exception.reason)).toBeVisible();
  await expect(covered.getByRole("link", { name: "Open the exception" }))
    .toHaveAttribute("href", `/evidence?check=${excepted.id}`);
  await expect(covered.getByText("No independent approver")).toHaveCount(0);
  await expect(governance(page).getByText("No exception proposal recorded.")).toHaveCount(0);
  // The covering exception is listed once, and nothing is proposed while it is in force.
  await expect(governance(page).getByRole("region", { name: "Earlier exceptions" })).toHaveCount(0);
  await expect(governance(page).getByRole("button", { name: /Renew exception|Propose exception/ })).toHaveCount(0);
  await accessible(page);
  await contained(page);
});

test("a run covered by an exception approved without an independent approver carries the mark", async ({ page }) => {
  await workspace(page, later, {
    exception: null, earlier: [exception], coveredBy: { ...covering, decidedAs: "operator", singleOperator: true },
  });
  await page.goto(`/?view=evidence&check=${later.id}`);
  const covered = governance(page).getByRole("region", { name: "Covered by an exception", exact: true });
  await expect(covered.getByText(owner.displayName, { exact: true })).toBeVisible();
  await expect(covered.getByText("No independent approver", { exact: true })).toBeVisible();
});

test("a covered run offers to renew the exception once it has expired", { tag: "@matrix" }, async ({ page }) => {
  const expired = { ...exception, state: "expired" as const, expiresAt: "2026-12-01T00:00:00Z" };
  await workspace(page, later, {
    exception: null, earlier: [expired], coveredBy: { ...covering, state: "expired", expiresAt: expired.expiresAt },
  });
  await page.goto(`/?view=evidence&check=${later.id}`);
  const covered = governance(page).getByRole("region", { name: "Covered by an exception", exact: true });
  await expect(covered.getByText("That exception is no longer in force.", { exact: false })).toBeVisible();
  await expect(governance(page).getByRole("region", { name: "Earlier exceptions" })).toHaveCount(0);
  await expect(governance(page).getByRole("button", { name: "Renew exception", exact: true })).toBeVisible();
  await expect(governance(page).getByRole("button", { name: "Propose exception", exact: true })).toHaveCount(0);
  await accessible(page);
  await contained(page);
});

test("a run whose rule and target has an exception waiting for a decision shows it instead of a new proposal", { tag: "@matrix" },
  async ({ page }) => {
    const pending: CheckException = { ...exception, state: "pending", decision: null };
    const rejected: CheckException = {
      ...exception, id: "9", proposedAt: "2026-11-10T10:00:00Z", expiresAt: "2026-12-10T00:00:00Z", state: "rejected",
      decision: { ...exception.decision!, decision: "rejected", decidedAt: "2026-11-11T10:00:00Z" },
    };
    await workspace(page, later, { exception: null, earlier: [pending, rejected], proposalWaitsFor: pending.id });
    await page.goto(`/?view=evidence&check=${later.id}`);
    const waiting = governance(page).getByRole("region", { name: "Exception waiting for a decision", exact: true });
    await expect(waiting.getByText(/propose or renew one after it is decided/)).toBeVisible();
    await expect(waiting.locator(`[data-status-form="plain"] time[datetime='${pending.proposedAt}']`)).toBeVisible();
    await expect(waiting.getByRole("link", { name: "Open the exception" }))
      .toHaveAttribute("href", `/evidence?check=${excepted.id}`);
    await expect(governance(page).getByRole("button", { name: /Renew exception|Propose exception/ })).toHaveCount(0);
    await expect(governance(page).getByText("No exception proposal recorded.")).toHaveCount(0);
    // The pending exception is listed once; the earlier, rejected one stays in the chain.
    const chain = governance(page).getByRole("region", { name: "Earlier exceptions" });
    await expect(chain.getByRole("listitem")).toHaveCount(1);
    await expect(chain.locator('[data-status-form="plain"]', { hasText: "Rejected" })).toBeVisible();
    await expect(governance(page).locator(".astryx-badge")).toHaveCount(0);
    await accessible(page);
    await contained(page);
  });

test("a reviewer sees the exception waiting for a decision without being told to propose", { tag: "@matrix" }, async ({ page }) => {
  const pending: CheckException = { ...exception, state: "pending", decision: null };
  await workspace(page, later, { exception: null, earlier: [pending], proposalWaitsFor: pending.id }, reviewer);
  await page.goto(`/?view=evidence&check=${later.id}`);
  const waiting = governance(page).getByRole("region", { name: "Exception waiting for a decision", exact: true });
  await expect(waiting.locator(`time[datetime='${pending.proposedAt}']`)).toBeVisible();
  await expect(waiting.getByText(/propose or renew/)).toHaveCount(0);
  await expect(governance(page).getByRole("button", { name: /Renew exception|Propose exception/ })).toHaveCount(0);
  await accessible(page);
  await contained(page);
});

const undecidable: CheckException = { ...exception, state: "undecidable", decision: null };
const rejectedAt = (id: string, proposedAt: string): CheckException => ({
  ...exception, id, proposedAt, expiresAt: "2026-11-30T00:00:00Z", state: "rejected",
  decision: { ...exception.decision!, decision: "rejected", decidedAt: proposedAt },
});

test("a rejected exception lists no expiry, and the rows of Earlier exceptions draw their date lines alike", { tag: "@matrix" }, async ({ page }) => {
  const rejected = rejectedAt("9", "2026-09-22T10:00:00Z");
  const waiting: CheckException = { ...exception, id: "15", state: "pending", decision: null,
    proposedAt: "2026-12-01T10:00:00Z", expiresAt: "2027-03-01T00:00:00Z" };
  await workspace(page, later, { exception: null, earlier: [waiting, exception, rejected] });
  await page.goto(`/?view=evidence&check=${later.id}`);
  const chain = governance(page).getByRole("region", { name: "Earlier exceptions" });
  await expect(chain.getByRole("listitem")).toHaveCount(3);
  // A proposal still waiting for a decision shows the date it asks for.
  await expect(chain.getByRole("listitem").filter({ has: page.locator(`time[datetime="${waiting.proposedAt}"]`) })
    .locator(`time[datetime="${waiting.expiresAt}"]`)).toHaveCount(1);
  const rejectedRow = chain.getByRole("listitem").filter({ has: page.locator(`time[datetime="${rejected.proposedAt}"]`) });
  await expect(rejectedRow.locator(`time[datetime="${rejected.proposedAt}"]`)).toHaveCount(1);
  await expect(rejectedRow.locator(`time[datetime="${rejected.expiresAt}"]`)).toHaveCount(0);
  const approvedRow = chain.getByRole("listitem").filter({ has: page.locator(`time[datetime="${exception.proposedAt}"]`) });
  const line = (name: string) => approvedRow.locator(`time[datetime="${name}"]`).locator("..");
  await expect(approvedRow.locator(`time[datetime="${exception.expiresAt}"]`)).toHaveCount(1);
  const look = (name: string) => line(name).evaluate((element) => {
    const { color, fontSize, fontWeight, lineHeight } = getComputedStyle(element);
    return { color, fontSize, fontWeight, lineHeight };
  });
  expect(await look(exception.expiresAt)).toEqual(await look(exception.proposedAt));
  await accessible(page);
  await contained(page);
});

test("the record of a rejected exception names when it was proposed and decided, not an expiry", { tag: "@matrix" }, async ({ page }) => {
  const rejected = rejectedAt("9", "2026-09-22T10:00:00Z");
  const decided = { ...rejected, decision: { ...rejected.decision!, decidedAt: "2026-09-23T10:00:00Z" } };
  await workspace(page, excepted, { exception: decided });
  await page.goto(`/?view=evidence&check=${excepted.id}`);
  await expect(governance(page).locator(`time[datetime="${decided.proposedAt}"]`)).toHaveCount(1);
  await expect(governance(page).locator(`time[datetime="${decided.decision.decidedAt}"]`)).toHaveCount(1);
  await expect(governance(page).locator(`time[datetime="${decided.expiresAt}"]`)).toHaveCount(0);
  await accessible(page);
  await contained(page);
});

test("a proposal whose evidence changed reads as no longer decidable and a new proposal replaces it", { tag: "@matrix" }, async ({ page }) => {
  await workspace(page, later, { exception: null, earlier: [undecidable] });
  const writes: Record<string, unknown>[] = [];
  await page.route(new RegExp(`/api/checks/${later.id}/exceptions$`), (request) => {
    if (request.request().method() !== "POST") return request.fallback();
    writes.push(request.request().postDataJSON());
    return request.fulfill({ status: 400, json: { error: "invalid_expiry" } });
  });
  await page.goto(`/?view=evidence&check=${later.id}`);
  await expect(governance(page).getByRole("region", { name: "Exception waiting for a decision" })).toHaveCount(0);
  const chain = governance(page).getByRole("region", { name: "Earlier exceptions" });
  await expect(chain.getByRole("listitem")).toHaveCount(1);
  await expect(chain.locator('[data-status-form="plain"]', { hasText: "Can no longer be decided" })).toBeVisible();
  await expect(chain.getByText(/^Waiting since/)).toHaveCount(0);
  await expect(governance(page).locator(".astryx-badge")).toHaveCount(0);
  await expect(governance(page).getByRole("button", { name: /Renew exception|Record exception decision/ })).toHaveCount(0);
  // It has no expiry, and the check offers one way to propose.
  await expect(chain.locator(`time[datetime="${undecidable.expiresAt}"]`)).toHaveCount(0);
  await expect(chain.locator(`time[datetime="${undecidable.proposedAt}"]`)).toHaveCount(1);
  await expect(governance(page).getByRole("button", { name: /propose/i })).toHaveCount(1);
  await accessible(page);
  await contained(page);
  // The proposal names nothing to renew.
  await governance(page).getByRole("button", { name: "Propose exception", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Propose exception", exact: true });
  await form.getByRole("combobox", { name: /^Exception owner/ }).click();
  await page.getByRole("option", { name: new RegExp(`^${owner.displayName}`) }).click();
  await form.getByRole("radio", { name: exceptionReasons.RESIDUAL_RISK_WITHIN_APPETITE.label }).check();
  await form.getByRole("textbox", { name: /^Proposal rationale/ }).fill("The evidence moved; the gap is the same.");
  await form.getByLabel("Expires at (UTC)").fill("2027-01-05T09:00");
  await form.getByRole("button", { name: "Submit exception proposal", exact: true }).click();
  await expect.poll(() => writes.length).toBe(1);
  expect(writes[0]).toMatchObject({ reasonCode: "RESIDUAL_RISK_WITHIN_APPETITE" });
  expect(writes[0]).not.toHaveProperty("renewsExceptionId");
});

test("a reviewer sees a proposal that can no longer be decided without being asked to decide or propose", { tag: "@matrix" },
  async ({ page }) => {
    await workspace(page, later, { exception: null, earlier: [undecidable] }, reviewer);
    await page.goto(`/?view=evidence&check=${later.id}`);
    const chain = governance(page).getByRole("region", { name: "Earlier exceptions" });
    await expect(chain.locator('[data-status-form="plain"]', { hasText: "Can no longer be decided" })).toBeVisible();
    await expect(governance(page).getByRole("button", { name: /propose|decision/i })).toHaveCount(0);
    await accessible(page);
    await contained(page);
  });

const lapsed: CheckException = { ...exception, state: "lapsed", decision: null, expiresAt: "2026-11-30T00:00:00Z" };

test("a proposal nobody decided in time is listed with the date it asked for, as neither expired nor undecidable", { tag: "@matrix" },
  async ({ page }) => {
    await workspace(page, later, { exception: null, earlier: [lapsed] });
    await page.goto(`/?view=evidence&check=${later.id}`);
    const entry = governance(page).getByRole("region", { name: "Earlier exceptions" }).getByRole("listitem");
    await expect(entry).toHaveCount(1);
    // It never was in force: its state is the plain one, not the attention state of an exception that ran out.
    await expect(entry.locator('[data-status-form="plain"]')).toHaveCount(1);
    await expect(entry.locator('[data-status-form="attention"]')).toHaveCount(0);
    // Its date is the one that was asked for, never an expiry; a proposal that can no longer be decided has none.
    await expect(entry.getByText("Requested until")).toBeVisible();
    await expect(entry.getByText(/Expire/)).toHaveCount(0);
    await expect(entry.locator(`time[datetime="${lapsed.expiresAt}"]`)).toHaveCount(1);
    await accessible(page);
    await contained(page);
  });

test("earlier exceptions page by a cursor: the newest page comes with the check, older ones on request", { tag: "@matrix" },
  async ({ page }) => {
    const newest = [rejectedAt("30", "2026-11-18T10:00:00Z"), rejectedAt("29", "2026-11-17T10:00:00Z")];
    await workspace(page, later, { exception: null, earlier: newest, earlierNextBefore: "29" });
    const asked: (string | null)[] = [];
    await page.route(`**/api/checks/${later.id}/exceptions/earlier*`, (request) => {
      asked.push(new URL(request.request().url()).searchParams.get("before"));
      return request.fulfill({ json: {
        access: operator, earlier: [rejectedAt("28", "2026-11-16T10:00:00Z")], nextBefore: null,
      } });
    });
    await page.goto(`/?view=evidence&check=${later.id}`);
    const chain = governance(page).getByRole("region", { name: "Earlier exceptions" });
    await expect(chain.getByRole("listitem")).toHaveCount(2);
    await chain.getByRole("button", { name: "Show earlier exceptions", exact: true }).click();
    await expect(chain.getByRole("listitem")).toHaveCount(3);
    await expect(chain.getByRole("button", { name: "Show earlier exceptions" })).toHaveCount(0);
    expect(asked).toEqual(["29"]);
    await accessible(page);
    await contained(page);
  });

test("earlier exceptions that fail to load keep the page and can be retried", { tag: "@matrix" }, async ({ page }) => {
  const newest = [rejectedAt("30", "2026-11-18T10:00:00Z")];
  await workspace(page, later, { exception: null, earlier: newest, earlierNextBefore: "30" });
  let attempts = 0;
  await page.route(`**/api/checks/${later.id}/exceptions/earlier*`, (request) => {
    attempts += 1;
    return attempts === 1
      ? request.fulfill({ status: 500, json: { error: "unavailable" } })
      : request.fulfill({ json: { access: operator, earlier: [rejectedAt("29", "2026-11-17T10:00:00Z")], nextBefore: null } });
  });
  await page.goto(`/?view=evidence&check=${later.id}`);
  const chain = governance(page).getByRole("region", { name: "Earlier exceptions" });
  await chain.getByRole("button", { name: "Show earlier exceptions", exact: true }).click();
  const failure = governance(page).getByRole("alert").filter({ hasText: "Could not load earlier exceptions." });
  await expect(failure).toBeVisible();
  await expect(chain.getByRole("listitem")).toHaveCount(1);
  await accessible(page);
  await governance(page).getByRole("button", { name: "Retry", exact: true }).click();
  await expect(chain.getByRole("listitem")).toHaveCount(2);
  await expect(failure).toHaveCount(0);
  expect(attempts).toBe(2);
});

test("an approved exception lists the later runs it covered, newest first, with older pages", { tag: "@matrix" }, async ({ page }) => {
  await workspace(page, excepted, { exception });
  const pages: (string | null)[] = [];
  await page.route(`**/api/checks/${excepted.id}/exceptions/${exception.id}/covered-runs*`, (request) => {
    const before = new URL(request.request().url()).searchParams.get("before");
    pages.push(before);
    return request.fulfill({ json: before
      ? { exceptionId: exception.id, runs: [olderRun], nextBefore: null }
      : { exceptionId: exception.id, runs: coveredRuns, nextBefore: coveredRuns[1]!.checkId } });
  });
  await page.goto(`/?view=evidence&check=${excepted.id}`);
  const section = governance(page).getByRole("region", { name: "Later runs it covered", exact: true });
  const items = section.getByRole("listitem");
  await expect(items).toHaveCount(2);
  await expect(items.first().getByRole("link")).toHaveAttribute("href", `/evidence?check=${later.id}`);
  await expect(items.first().getByText("Rule version 2026-10")).toBeVisible();
  await expect(section.getByText(coveredRuns[0]!.evidenceRevisionDigest)).toHaveCount(0);
  await section.getByRole("button", { name: "Show older runs", exact: true }).click();
  await expect(items).toHaveCount(3);
  await expect(section.getByRole("button", { name: "Show older runs", exact: true })).toHaveCount(0);
  expect(pages).toEqual([null, coveredRuns[1]!.checkId]);
  await accessible(page);
  await contained(page);
});

test("the expiry picker stops at the server's limit and a renewal from a later run names the earlier exception", { tag: "@matrix" },
  async ({ page }) => {
    const expired = { ...exception, state: "expired" as const, expiresAt: "2026-11-30T00:00:00Z" };
    // The limit and its wording come from the server's read.
    await workspace(page, later, {
      exception: null, earlier: [expired], latestExpiresAt: "2027-09-04T09:30:00.123456Z", maximumMonths: 9,
    });
    const writes: Record<string, unknown>[] = [];
    await page.route(new RegExp(`/api/checks/${later.id}/exceptions$`), (request) => {
      if (request.request().method() !== "POST") return request.fallback();
      writes.push(request.request().postDataJSON());
      return request.fulfill({ status: 400, json: { error: "expiry_beyond_maximum" } });
    });
    await page.goto(`/?view=evidence&check=${later.id}`);
    await governance(page).getByRole("button", { name: "Renew exception", exact: true }).click();
    const form = page.getByRole("dialog", { name: "Renew exception", exact: true });
    const expiry = form.getByLabel("Expires at (UTC)");
    await expect(expiry).toHaveAttribute("max", "2027-09-04T09:30");
    await expect(form.getByText("At most 9 months, until 4 Sep 2027, 09:30 UTC.", { exact: false })).toBeVisible();
    await form.getByRole("combobox", { name: /^Exception owner/ }).click();
    await page.getByRole("option", { name: new RegExp(`^${owner.displayName}`) }).click();
    await form.getByRole("radio", { name: exceptionReasons.PROPORTIONALITY_COST_VS_IMPACT.label }).check();
    await form.getByRole("textbox", { name: /^Proposal rationale/ }).fill("The rule changed; the gap is the same.");
    await expiry.fill("2027-09-05T09:00");
    await form.getByRole("button", { name: "Submit renewal proposal", exact: true }).click();
    await expect(fieldError(form, "Choose an expiry within 9 months. Renew with a new decision after that.")).toBeVisible();
    expect(writes).toEqual([]);
    await expiry.fill("2027-09-04T09:00");
    await form.getByRole("button", { name: "Submit renewal proposal", exact: true }).click();
    await expect.poll(() => writes.length).toBe(1);
    expect(writes[0]).toMatchObject({
      reasonCode: "PROPORTIONALITY_COST_VS_IMPACT", renewsExceptionId: exception.id, expiresAt: "2027-09-04T09:00:00.000Z",
    });
    await expect(form.locator("[role='alert']:not([data-astryx-modal-live-region])")).toHaveText("Choose an expiry within 9 months. Renew with a new decision after that.");
    await accessible(page);
    await contained(page);
  });
