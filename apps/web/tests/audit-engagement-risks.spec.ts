import { expect, test, type Page } from "@playwright/test";
import type { components } from "../src/generated/schema";
import { riskAcceptanceReasons } from "../src/risk-register/acceptance";
import { releasedTeam } from "./support/auditTeam";
import { routeContinuity } from "./support/engagementAssurance";
import { policyCandidate, riskCandidate, routeEvidenceCandidates, trayCount } from "./support/engagementPicker";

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

type OwnerSignOff = { acceptedByMemberId: string; displayName: string; acceptedAt: string; riskRevision?: number };
type Approval = {
  approver: string;
  proposedAt: string;
  decidedAt: string;
  singleOperator: boolean;
  ownerAcceptance?: OwnerSignOff | null;
};

/** A selected risk with an approved acceptance, as the reviewer reads it: people by name, with no `active`. */
function selectedRisk(
  id: string,
  title: string,
  { approver, proposedAt, decidedAt, singleOperator, ownerAcceptance = null }: Approval,
) {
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
    ownerAcceptance: ownerAcceptance ? {
      riskRevision: ownerAcceptance.riskRevision ?? 2,
      acceptedAt: ownerAcceptance.acceptedAt,
      acceptedByMemberId: ownerAcceptance.acceptedByMemberId,
      acceptedBy: { id: ownerAcceptance.acceptedByMemberId, displayName: ownerAcceptance.displayName },
    } : null,
  };
}

const proposedAt = at(-20);
const ownerAcceptedAt = at(-21);
const independent = selectedRisk("21", "Unpatched edge routers", {
  approver: "lena-fischer",
  proposedAt,
  decidedAt: at(-19),
  singleOperator: false,
  ownerAcceptance: { acceptedByMemberId: "samira-patel", displayName: "Samira Patel", acceptedAt: ownerAcceptedAt },
});
const alone = selectedRisk("22", "Restore job can miss its window", {
  approver: operator.memberId, proposedAt, decidedAt: at(-18), singleOperator: true,
});
const ownerOnly = {
  ...independent,
  id: "26",
  title: "Legacy TLS cipher on internal relay",
  acceptance: null,
};
const unaccepted = {
  ...independent, id: "23", title: "Vendor concentration", acceptance: null, ownerAcceptance: null,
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

const engagementUrl = "/?view=engagements&engagement=audit-1&section=governance";
const risksRegion = (page: Page) => page.getByRole("region", { name: /^Risks \(/ });
/** The risks of the section: each one's own list item, not the proposal and decision inside it. */
const riskItems = (page: Page) => risksRegion(page).getByRole("listitem").filter({ has: page.getByRole("heading") });

test("adding risks to an engagement sends their IDs, offers every page of the register and not a risk it holds", async ({ page }) => {
  await mockSession(page, operator);
  const registerReads: Array<string | null> = [];
  const heldCandidate = riskCandidate({ id: "24", title: "Held risk", revisedAt: at(-58) });
  const routerCandidate = riskCandidate({ id: "22", title: "Unpatched edge routers", revisedAt: at(-59) });
  const backupCandidate = riskCandidate({ id: "20", title: "Backups are not restored", revisedAt: at(-60) });
  await page.route("**/api/audit-engagements/evidence-candidates*", (route) => {
    const afterKey = new URL(route.request().url()).searchParams.get("afterKey");
    registerReads.push(afterKey);
    return route.fulfill({
      json: afterKey === null
        ? {
          access: operator,
          items: [heldCandidate, routerCandidate],
          nextCursor: { sortAt: routerCandidate.sortAt, kind: routerCandidate.detail.kind, key: routerCandidate.key },
        }
        : { access: operator, items: [backupCandidate], nextCursor: null },
    });
  });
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
  const engagementNav = page.getByRole("navigation", { name: "Audit engagement sections", exact: true });
  await engagementNav.getByRole("link", { name: /^Selected evidence/ }).click();
  await page.getByRole("region", { name: /^Selected evidence/ }).getByRole("button", { name: "Add evidence", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Add evidence" });
  const submit = drawer.getByRole("button", { name: "Add evidence", exact: true });
  await expect(submit).toHaveAttribute("aria-disabled", "true");
  const pickerTable = drawer.getByRole("table", { name: "Evidence records", exact: true });
  // The risk the engagement already holds is disabled and cannot be chosen again.
  await expect(pickerTable.getByRole("checkbox", { name: "Held risk", exact: true })).toBeDisabled();
  await drawer.getByRole("button", { name: "Load more evidence records", exact: true }).click();
  await expect(pickerTable.getByRole("checkbox", { name: "Backups are not restored", exact: true })).toBeVisible();
  await pickerTable.getByRole("checkbox", { name: "Unpatched edge routers", exact: true }).check();
  await pickerTable.getByRole("checkbox", { name: "Backups are not restored", exact: true }).check();
  await expect(submit).not.toHaveAttribute("aria-disabled", "true");
  await submit.click();

  await expect(drawer).toHaveCount(0);
  expect(registerReads).toEqual([null, "22"]);
  expect(writes).toEqual([{
    workspaceId: operator.workspaceId, memberId: operator.memberId, policyIds: [],
    riskIds: expect.arrayContaining(["20", "22"]), documentVersionSelections: [],
  }]);
  expect(writes[0]!.riskIds).toHaveLength(2);
  await engagementNav.getByRole("link", { name: "Policies & scope", exact: true }).click();
  await expect(riskItems(page)).toHaveCount(2);
  await expect(risksRegion(page).getByRole("heading", { name: picked.title })).toBeVisible();
});

test("the engagement's reviewer reads a selected risk's acceptance, its proposer, approver, reason and review date, and cannot change it", async ({ page }) => {
  await mockSession(page, reviewer);
  await page.route("**/api/audit-engagements/audit-1", (route) => route.fulfill({
    json: { access: reviewer, engagement, selections: [], risks: [independent] },
  }));

  await page.goto(engagementUrl);
  const section = risksRegion(page);
  const risk = riskItems(page).filter({ has: page.getByRole("heading", { name: independent.title }) });
  await expect(risk).toHaveCount(1);
  await expect(risk).toContainText("Priya Shah");
  await expect(risk).toContainText("Samira Patel");
  await expect(risk).toContainText("Lena Fischer");
  await expect(risk).toContainText("Residual risk acceptance");
  await expect(risk).toContainText("Risk owner");
  await expect(risk).toContainText(riskAcceptanceReasons.RESIDUAL_RISK_WITHIN_APPETITE.label);
  await expect(risk).toContainText(independent.acceptance.reason.split("\n")[0]!);
  await expect(risk).toContainText(independent.acceptance.decision.reason);
  await expect(risk.locator(`time[datetime="${reviewOn}"]`)).toHaveCount(1);
  await expect(risk.locator(`time[datetime="${ownerAcceptedAt}"]`)).toHaveCount(1);
  await expect(risk.locator(`time[datetime="${independent.acceptance.proposedAt}"]`)).toHaveCount(1);
  await expect(risk.locator(`time[datetime="${independent.acceptance.decision.decidedAt}"]`)).toHaveCount(1);
  await expect(risk).toContainText(/Independent approver/);
  await expect(risk).not.toContainText(/No independent approver/);
  await expect(risk).not.toContainText(operator.memberId);
  await expect(risk).not.toContainText("samira-patel");
  await expect(risk).not.toContainText("lena-fischer");

  // The acceptance is read-only: only the reviewer feedback menu appears, with no risk-acceptance mutation or add controls.
  const reviewMenu = section.getByRole("button", { name: `Review actions for ${independent.title}` });
  await expect(section.getByRole("button")).toHaveCount(1);
  await expect(reviewMenu).toBeVisible();
  await reviewMenu.click();
  await expect(page.getByRole("menuitem", { name: "Record disposition" })).toBeVisible();
  await expect(page.getByRole("menuitem", { name: "Open follow-up" })).toBeVisible();
  await expect(page.getByRole("menuitem")).toHaveCount(2);
  await page.keyboard.press("Escape");
  await expect(section.getByRole("link")).toHaveCount(0);
  await expect(section.getByRole("textbox")).toHaveCount(0);
  await expect(section.getByRole("combobox")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Add evidence" })).toHaveCount(0);
});

test("the single-operator mark shows on a risk approved without an independent approver, owner-only sign-off renders without independent approval, and a risk with no acceptance still lists", async ({ page }) => {
  await mockSession(page, operator);
  await page.route("**/api/audit-engagements/audit-1", (route) => route.fulfill({
    json: { access: operator, engagement, selections: [], risks: [independent, alone, ownerOnly, unaccepted] },
  }));

  await page.goto(engagementUrl);
  await expect(riskItems(page)).toHaveCount(4);
  const item = (title: string) => riskItems(page).filter({ has: page.getByRole("heading", { name: title }) });
  await expect(item(alone.title)).toContainText(/No independent approver/);
  await expect(item(alone.title).getByText("Residual risk acceptance", { exact: true })).toHaveCount(0);
  await expect(item(independent.title)).not.toContainText(/No independent approver/);
  await expect(item(independent.title)).toContainText(/Independent approver/);
  await expect(item(independent.title)).toContainText("Residual risk acceptance");
  await expect(item(independent.title)).toContainText("Samira Patel");
  // Owner-only sign-off (without independent approval) shows who accepted as owner and when, not "No acceptance recorded".
  await expect(item(ownerOnly.title)).toContainText("owner sign-off");
  await expect(item(ownerOnly.title)).toContainText("Residual risk acceptance");
  await expect(item(ownerOnly.title)).toContainText("Samira Patel");
  await expect(item(ownerOnly.title).locator(`time[datetime="${ownerAcceptedAt}"]`)).toHaveCount(1);
  await expect(item(ownerOnly.title)).not.toContainText("No acceptance recorded");
  await expect(item(ownerOnly.title).getByText("Proposal", { exact: true })).toHaveCount(0);
  await expect(item(ownerOnly.title).getByText(/^Decision/)).toHaveCount(0);
  // Chosen though it need not be accepted: it lists its owner and treatment and has no proposal, decision, or owner sign-off.
  await expect(item(unaccepted.title)).toContainText("Priya Shah");
  await expect(item(unaccepted.title)).toContainText("No acceptance recorded");
  await expect(item(unaccepted.title).getByText("Residual risk acceptance", { exact: true })).toHaveCount(0);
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
    ownerAcceptance: null,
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
  await routeEvidenceCandidates(page, operator, [
    riskCandidate({ id: "203", title: "Candidate risk A", revisedAt: at(-50) }),
    riskCandidate({ id: "202", title: "Candidate risk B", revisedAt: at(-51) }),
    riskCandidate({ id: "201", title: "Candidate risk C", revisedAt: at(-52) }),
    policyCandidate({ id: "302", title: "Access control policy", lastPublishedAt: at(-53), effectiveFrom: "2026-01-01" }),
    policyCandidate({ id: "301", title: "Change management policy", lastPublishedAt: at(-54), effectiveFrom: "2026-01-01" }),
  ]);
  await page.route("**/api/audit-engagements/audit-1", (route) => route.fulfill({
    json: { access: operator, engagement, selections: [], risks: heldRisks },
  }));
  const writes: Record<string, unknown>[] = [];
  await page.route("**/api/audit-engagements/audit-1/evidence", (route) => {
    writes.push(route.request().postDataJSON());
    return route.fulfill({ status: 201, json: engagement });
  });

  await page.goto("/?view=engagements&engagement=audit-1&section=evidence");
  await page.getByRole("region", { name: /^Selected evidence/ }).getByRole("button", { name: "Add evidence", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Add evidence" });
  const pickerTable = drawer.getByRole("table", { name: "Evidence records", exact: true });
  const selectedItems = drawer.getByLabel("Selected items", { exact: true });
  await expect(trayCount(drawer)).toHaveText("0 of 2 selected");
  await expect(selectedItems).toContainText("48 already in this engagement");

  // With 48 held risks, only 2 more items fit across policies and risks combined.
  await pickerTable.getByRole("checkbox", { name: "Candidate risk A", exact: true }).check();
  await pickerTable.getByRole("checkbox", { name: "Candidate risk B", exact: true }).check();
  await expect(trayCount(drawer)).toHaveText("2 of 2 selected");
  await expect(selectedItems).toContainText("48 already in this engagement");
  await expect(pickerTable.getByRole("checkbox", { name: "Candidate risk C", exact: true })).toBeDisabled();
  await expect(pickerTable.getByRole("checkbox", { name: "Access control policy", exact: true })).toBeDisabled();

  await drawer.getByRole("button", { name: "Add evidence", exact: true }).click();
  await expect(drawer).toHaveCount(0);
  expect(writes).toEqual([{
    workspaceId: operator.workspaceId, memberId: operator.memberId, policyIds: [],
    riskIds: expect.arrayContaining(["202", "203"]), documentVersionSelections: [],
  }]);
  expect(writes[0]!.riskIds).toHaveLength(2);
});

// Folded both fail-closed contradicting-acceptance decoder checks (decision null + ownerAcceptance riskRevision mismatch).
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

  // Folded: an engagement whose risk contradicts its owner acceptance revision is not shown.
  await page.unrouteAll({ behavior: "wait" });
  await mockSession(page, operator);
  const contradictingOwner = {
    ...independent,
    ownerAcceptance: { ...independent.ownerAcceptance!, riskRevision: independent.revision - 1 },
  };
  await page.route("**/api/audit-engagements/audit-1", (route) => route.fulfill({
    json: { access: operator, engagement, selections: [], risks: [contradictingOwner] },
  }));

  await page.goto(engagementUrl);
  await expect(page.getByRole("alert").first()).toBeVisible();
  await expect(page.getByRole("heading", { name: independent.title })).toHaveCount(0);
  await expect(page.getByText("Samira Patel")).toHaveCount(0);
});
