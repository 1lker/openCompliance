import { expect, test, type Page } from "@playwright/test";
import type { components } from "../src/generated/schema";
import { riskAcceptanceReasons } from "../src/risk-register/acceptance";
import { releasedTeam } from "./support/auditTeam";
import { routeContinuity } from "./support/engagementAssurance";

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } as const;
const reviewer = { workspaceId: "northwind", memberId: "marco-ruiz", role: "reviewer" } as const;
const day = 86_400_000;
const at = (days: number) => new Date(Date.now() + days * day).toISOString().replace(/\.\d{3}Z$/, "Z");
const reviewOn = at(90).slice(0, 10);
const engagement = {
  id: "audit-1", workspaceId: operator.workspaceId, title: "Q3 risk audit", ...releasedTeam,
  createdByMemberId: operator.memberId, periodFrom: "2026-07-01", periodUntil: "2026-10-01", periodState: "ended",
  createdAt: "2026-10-04T12:00:00Z",
  createdBy: { id: operator.memberId, displayName: "Priya Shah", active: true },
} satisfies components["schemas"]["AuditEngagement"];

/** What the register lists for the add-evidence drawer: the shape of a risk with no acceptance yet. */
function listedRisk(id: string, title: string) {
  const createdAt = at(-60);
  return {
    id, title, riskStatement: "A stalled job can delay data recovery.", ownerMemberId: operator.memberId, ownerActive: true,
    scopeEntries: [], likelihood: "medium", impact: "high", treatment: null, createdAt, createdByMemberId: operator.memberId,
    revision: 1, revisedAt: createdAt, revisedByMemberId: operator.memberId, exceptions: [], acceptance: null,
  };
}

type Approval = { approver: string; proposedAt: string; decidedAt: string; singleOperator: boolean };

/** A selected risk with an approved acceptance, as the reviewer reads it: people by name, with no `active`. */
function selectedRisk(id: string, title: string, { approver, proposedAt, decidedAt, singleOperator }: Approval) {
  return {
    id, title, riskStatement: "Edge routers run firmware that is two releases behind.", revision: 2,
    ownerMemberId: operator.memberId, owner: { id: operator.memberId, displayName: "Priya Shah" },
    likelihood: "medium", impact: "high", treatment: { strategy: "accept", rationale: "The routers are replaced next year." },
    acceptance: {
      id: `5${id}`, riskRevision: 2, reasonCode: "RESIDUAL_RISK_WITHIN_APPETITE",
      reason: `Exposure on ${title} stays within appetite.\nThe platform lead reviewed it.`, reviewOn,
      proposedAt, proposedByMemberId: operator.memberId, proposedBy: { id: operator.memberId, displayName: "Priya Shah" },
      state: "approved",
      decision: {
        decision: "approved", reason: `Agreed on ${title}, reviewed again at the date.`, decidedAt,
        decidedByMemberId: approver, decidedBy: { id: approver, displayName: approver === operator.memberId ? "Priya Shah" : "Lena Fischer" },
        singleOperator,
      },
    },
  };
}

const proposedAt = at(-20);
const independent = selectedRisk("21", "Unpatched edge routers", {
  approver: "lena-fischer", proposedAt, decidedAt: at(-19), singleOperator: false,
});
const alone = selectedRisk("22", "Restore job can miss its window", {
  approver: operator.memberId, proposedAt, decidedAt: at(-18), singleOperator: true,
});
const unaccepted = {
  ...independent, id: "23", title: "Vendor concentration", acceptance: null,
  treatment: { strategy: "mitigate", rationale: "A second provider is onboarded." },
};

async function mockSession(page: Page, access: typeof operator | typeof reviewer) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route((url) => url.pathname === "/api/checks" || url.pathname === "/api/check-summaries",
    (route) => route.fulfill({ json: { access, checks: [], nextCursor: null } }));
  await page.route("**/api/external-findings", (route) => route.fulfill({ json: { findings: [], nextAfter: null } }));
  await page.route("**/api/audit-engagements", (route) =>
    route.fulfill({ json: { access, engagements: [engagement], nextAfter: null } }));
  await page.route("**/api/audit-engagements/audit-1/feedback*", (route) =>
    route.fulfill({ json: { access, entries: [], nextBefore: null } }));
  await routeContinuity(page, access);
}

const engagementUrl = "/?view=engagements&engagement=audit-1";
const risksRegion = (page: Page) => page.getByRole("region", { name: /^Risks \(/ });
/** The risks of the section: each one's own list item, not the proposal and decision inside it. */
const riskItems = (page: Page) => risksRegion(page).getByRole("listitem").filter({ has: page.getByRole("heading") });

test("adding risks to an engagement sends their IDs, offers every page of the register and not a risk it holds", async ({ page }) => {
  await mockSession(page, operator);
  const registerReads: string[] = [];
  await page.route(/\/api\/program\/risks(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    registerReads.push(before ?? "");
    return route.fulfill({ json: before === null
      ? { access: operator, risks: [listedRisk("24", "Held risk"), listedRisk("22", "Unpatched edge routers")], nextBefore: "22" }
      : { access: operator, risks: [listedRisk("20", "Backups are not restored")], nextBefore: null } });
  });
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, policies: [], nextBefore: null } }));
  let added = false;
  const held = { ...unaccepted, id: "24", title: "Held risk" };
  const picked = selectedRisk("22", "Unpatched edge routers", { approver: "lena-fischer", proposedAt, decidedAt: at(-19), singleOperator: false });
  await page.route("**/api/audit-engagements/audit-1", (route) => route.fulfill({
    json: { access: operator, engagement, selections: [], risks: added ? [held, picked] : [held] },
  }));
  const writes: Record<string, unknown>[] = [];
  await page.route("**/api/audit-engagements/audit-1/evidence", (route) => {
    writes.push(route.request().postDataJSON());
    added = true;
    return route.fulfill({ status: 201, json: engagement });
  });

  await page.goto(engagementUrl);
  await expect(riskItems(page)).toHaveCount(1);
  await page.getByRole("region", { name: /^Selected evidence/ }).getByRole("button", { name: "Add evidence", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Add evidence" });
  const submit = drawer.getByRole("button", { name: "Add evidence", exact: true });
  await expect(submit).toHaveAttribute("aria-disabled", "true");
  const risks = drawer.getByRole("combobox", { name: /^Risks/ });
  await expect(risks).not.toHaveAttribute("aria-busy", "true");
  await risks.click();
  // The register's older page is read too, and the risk the engagement already holds is not offered again.
  await expect(page.getByRole("option", { name: "Backups are not restored" })).toBeVisible();
  await expect(page.getByRole("option", { name: "Held risk" })).toHaveCount(0);
  await page.getByRole("option", { name: "Unpatched edge routers" }).click();
  await page.getByRole("option", { name: "Backups are not restored" }).click();
  await page.keyboard.press("Escape");
  await expect(submit).not.toHaveAttribute("aria-disabled", "true");
  await submit.click();

  await expect(drawer).toHaveCount(0);
  expect(registerReads).toEqual(["", "22"]);
  expect(writes).toEqual([{
    workspaceId: operator.workspaceId, memberId: operator.memberId, policyIds: [],
    riskIds: expect.arrayContaining(["20", "22"]), documentVersionSelections: [],
  }]);
  expect(writes[0]!.riskIds).toHaveLength(2);
  await expect(riskItems(page)).toHaveCount(2);
  await expect(risksRegion(page).getByRole("heading", { name: picked.title })).toBeVisible();
});

test("the engagement's reviewer reads a selected risk's acceptance, its proposer, approver, reason and review date, and cannot change it", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page, reviewer);
  await page.route("**/api/audit-engagements/audit-1", (route) => route.fulfill({
    json: { access: reviewer, engagement, selections: [], risks: [independent] },
  }));

  await page.goto(engagementUrl);
  const section = risksRegion(page);
  const risk = riskItems(page).filter({ has: page.getByRole("heading", { name: independent.title }) });
  await expect(risk).toHaveCount(1);
  await expect(risk).toContainText("Priya Shah");
  await expect(risk).toContainText("Lena Fischer");
  await expect(risk).toContainText(riskAcceptanceReasons.RESIDUAL_RISK_WITHIN_APPETITE.label);
  await expect(risk).toContainText(independent.acceptance.reason.split("\n")[0]!);
  await expect(risk).toContainText(independent.acceptance.decision.reason);
  await expect(risk.locator(`time[datetime="${reviewOn}"]`)).toHaveCount(1);
  await expect(risk.locator(`time[datetime="${independent.acceptance.proposedAt}"]`)).toHaveCount(1);
  await expect(risk.locator(`time[datetime="${independent.acceptance.decision.decidedAt}"]`)).toHaveCount(1);
  await expect(risk).toContainText(/Independent approver/);
  await expect(risk).not.toContainText(/No independent approver/);
  await expect(risk).not.toContainText(operator.memberId);
  await expect(risk).not.toContainText("lena-fischer");

  // The acceptance is read-only: no control in the section, and the engagement offers the reviewer no way to add risks.
  await expect(section.getByRole("button")).toHaveCount(0);
  await expect(section.getByRole("link")).toHaveCount(0);
  await expect(section.getByRole("textbox")).toHaveCount(0);
  await expect(section.getByRole("combobox")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Add evidence" })).toHaveCount(0);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("the single-operator mark shows on a risk approved without an independent approver, and a risk with no acceptance still lists", async ({ page }) => {
  await mockSession(page, operator);
  await page.route("**/api/audit-engagements/audit-1", (route) => route.fulfill({
    json: { access: operator, engagement, selections: [], risks: [independent, alone, unaccepted] },
  }));

  await page.goto(engagementUrl);
  await expect(riskItems(page)).toHaveCount(3);
  const item = (title: string) => riskItems(page).filter({ has: page.getByRole("heading", { name: title }) });
  await expect(item(alone.title)).toContainText(/No independent approver/);
  await expect(item(independent.title)).not.toContainText(/No independent approver/);
  await expect(item(independent.title)).toContainText(/Independent approver/);
  // Chosen though it need not be accepted: it lists its owner and treatment and has no proposal or decision.
  await expect(item(unaccepted.title)).toContainText("Priya Shah");
  await expect(item(unaccepted.title).getByText("Proposal", { exact: true })).toHaveCount(0);
  await expect(item(unaccepted.title).getByText(/^Decision/)).toHaveCount(0);
});

test("a superseded pinned risk shows whether its earlier decision approved or rejected it and omits the review date", async ({ page }) => {
  await mockSession(page, reviewer);
  const supersededRejected = {
    ...independent,
    id: "25",
    title: "Reassessed edge routers",
    revision: 3,
    acceptance: {
      ...independent.acceptance,
      riskRevision: 2,
      state: "superseded",
      decision: { ...independent.acceptance.decision, decision: "rejected", reason: "Control gap remained open." },
    },
  };
  await page.route("**/api/audit-engagements/audit-1", (route) => route.fulfill({
    json: { access: reviewer, engagement, selections: [], risks: [supersededRejected] },
  }));

  await page.goto(engagementUrl);
  const item = riskItems(page).filter({ has: page.getByRole("heading", { name: supersededRejected.title }) });
  await expect(item).toHaveCount(1);
  await expect(item).toContainText("Earlier revision");
  await expect(item).toContainText("Decision: Rejected");
  await expect(item.locator(`time[datetime="${reviewOn}"]`)).toHaveCount(0);
});

test("Add evidence counts held risks toward the 50-record limit across policies and risks", async ({ page }) => {
  await mockSession(page, operator);
  const heldRisks = Array.from({ length: 48 }, (_, index) => ({
    ...unaccepted, id: String(100 + index), title: `Held risk ${index + 1}`,
  }));
  await page.route(/\/api\/program\/risks(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, risks: [
      listedRisk("203", "Candidate risk A"), listedRisk("202", "Candidate risk B"), listedRisk("201", "Candidate risk C"),
    ], nextBefore: null },
  }));
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, policies: [{
      id: "302", title: "Access control policy", currentRevision: 1, currentState: "in_force",
      latestPublishedRevision: 1, lastPublishedAt: at(-60), createdAt: at(-60), createdByMemberId: operator.memberId,
      ownerMemberId: operator.memberId, reviewIntervalMonths: 12, inForceRevision: 1, effectiveFrom: "2026-01-01",
      nextReviewOn: "2027-01-01", reviewDue: false, retiredAt: null,
    }, {
      id: "301", title: "Change management policy", currentRevision: 1, currentState: "in_force",
      latestPublishedRevision: 1, lastPublishedAt: at(-60), createdAt: at(-60), createdByMemberId: operator.memberId,
      ownerMemberId: operator.memberId, reviewIntervalMonths: 12, inForceRevision: 1, effectiveFrom: "2026-01-01",
      nextReviewOn: "2027-01-01", reviewDue: false, retiredAt: null,
    }], nextBefore: null },
  }));
  await page.route("**/api/audit-engagements/audit-1", (route) => route.fulfill({
    json: { access: operator, engagement, selections: [], risks: heldRisks },
  }));
  const writes: Record<string, unknown>[] = [];
  await page.route("**/api/audit-engagements/audit-1/evidence", (route) => {
    writes.push(route.request().postDataJSON());
    return route.fulfill({ status: 201, json: engagement });
  });

  await page.goto(engagementUrl);
  await page.getByRole("region", { name: /^Selected evidence/ }).getByRole("button", { name: "Add evidence", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Add evidence" });
  const policies = drawer.getByRole("combobox", { name: /^Policies/ });
  const risks = drawer.getByRole("combobox", { name: /^Risks/ });
  await expect(policies).not.toHaveAttribute("aria-busy", "true");
  await expect(risks).not.toHaveAttribute("aria-busy", "true");

  // With 48 held risks, only 2 more items fit across policies and risks combined.
  await risks.click();
  await page.getByRole("option", { name: "Candidate risk A" }).click();
  await page.getByRole("option", { name: "Candidate risk B" }).click();
  await page.getByRole("option", { name: "Candidate risk C" }).click();
  await page.keyboard.press("Escape");

  // Policies selector also respects the 2 already-selected risks and rejects a 51st record.
  await policies.click();
  await page.getByRole("option", { name: "Access control policy" }).click();
  await page.keyboard.press("Escape");

  await drawer.getByRole("button", { name: "Add evidence", exact: true }).click();
  await expect(drawer).toHaveCount(0);
  expect(writes).toEqual([{
    workspaceId: operator.workspaceId, memberId: operator.memberId, policyIds: [],
    riskIds: expect.arrayContaining(["202", "203"]), documentVersionSelections: [],
  }]);
  expect(writes[0]!.riskIds).toHaveLength(2);
});

test("an engagement whose risk contradicts its acceptance is not shown", async ({ page }) => {
  await mockSession(page, operator);
  const contradicting = { ...independent, acceptance: { ...independent.acceptance, decision: null } };
  await page.route("**/api/audit-engagements/audit-1", (route) => route.fulfill({
    json: { access: operator, engagement, selections: [], risks: [contradicting] },
  }));

  await page.goto(engagementUrl);
  await expect(page.getByRole("alert").first()).toBeVisible();
  await expect(page.getByRole("heading", { name: independent.title })).toHaveCount(0);
  await expect(page.getByText(independent.acceptance.reason.split("\n")[0]!)).toHaveCount(0);
});
