import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { RiskAcceptance } from "../src/risk-register/acceptance";
import { riskAcceptanceReasons } from "../src/risk-register/acceptance";
import type { Risk } from "../src/risk-register/transport";
import { person } from "./support/people";
import { notifications } from "./support/toast";

const workspaceId = "risk-fixture";
const programManagement = { capability: "program_management", reach: "workspace" } as const;
const approval = { capability: "approval", reach: "workspace" } as const;
/** Writes risks and proposes acceptances; the session names no capabilities, so nothing is hidden by them. */
const operator = { workspaceId, memberId: "fixture-operator", role: "operator" } satisfies WorkspaceAccess;
/** A compliance manager who neither proposed the acceptance nor owns the risk. */
const approver = {
  workspaceId, memberId: "risk-approver", role: "operator", presets: ["compliance_manager"],
  capabilities: [programManagement, approval],
} satisfies WorkspaceAccess;
/** The proposer, who also holds approval. */
const proposer = { ...approver, memberId: "fixture-operator" } satisfies WorkspaceAccess;
const riskListPath = /\/api\/program\/risks(?:\?|$)/;
const revisionsPath = /\/api\/program\/risks\/29\/revisions(?:\?|$)/;
const proposalPath = "**/api/program/risks/29/acceptances";
const decisionPath = "**/api/program/risks/29/acceptances/5/decision";
const timestamp = "2026-12-01T10:11:12.123456Z";

function utcDay(days: number) {
  return new Date(Date.now() + days * 86_400_000).toISOString().slice(0, 10);
}

const risk: Risk = {
  id: "29", title: "Legacy settlement batch cannot be signed", riskStatement: "Unsigned batches can be altered in transit.",
  ownerMemberId: "risk-owner", ownerActive: true, owner: person("risk-owner", "Lena Fischer"), scopeEntries: [],
  likelihood: "low", impact: "low", treatment: { strategy: "accept", rationale: "The batch retires next quarter." },
  createdAt: timestamp, createdByMemberId: "fixture-operator", createdBy: person("fixture-operator", "Priya Shah"),
  revision: 2, revisedAt: "2026-12-02T08:00:00Z", revisedByMemberId: "fixture-operator",
  revisedBy: person("fixture-operator", "Priya Shah"), exceptions: [], acceptance: null,
};
const pending: RiskAcceptance = {
  id: "5", riskRevision: 2, reasonCode: "PROPORTIONALITY_COST_VS_IMPACT",
  reason: "Signing the legacy batch costs more than the impact of an altered batch.", reviewOn: utcDay(90),
  proposedAt: "2026-12-02T09:00:00Z", proposedByMemberId: "fixture-operator", proposedBy: person("fixture-operator", "Priya Shah"),
  state: "pending", decision: null,
};
const proposed: Risk = { ...risk, acceptance: pending };

function decided(access: WorkspaceAccess, body: Record<string, unknown>, name: string): Risk {
  const decision = body.decision === "approved" ? "approved" : "rejected";
  return { ...risk, acceptance: { ...pending, state: decision, decision: {
    decision, reason: String(body.reason), decidedAt: "2026-12-03T10:00:00Z", decidedByMemberId: access.memberId,
    decidedBy: person(access.memberId, name), singleOperator: body.singleOperator === true,
  } } };
}

async function openRegister(page: Page, access: WorkspaceAccess, listed: () => Risk) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(riskListPath, (route) => route.fulfill({ json: { access, risks: [listed()], nextBefore: null } }));
  await page.goto("/?view=risk-register");
  const card = page.getByRole("list", { name: "Recorded risks" }).getByRole("listitem").filter({ hasText: risk.title });
  const section = card.getByRole("region", { name: "Acceptance", exact: true });
  await expect(section).toBeVisible();
  return section;
}

async function openDecision(page: Page, section: ReturnType<Page["getByRole"]>) {
  await section.getByRole("button", { name: "Decide acceptance", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Decide acceptance" });
  await expect(drawer).toBeVisible();
  return drawer;
}

test("a program manager proposes accepting the risk's current revision with a reason, a rationale and a later review date", async ({ page }) => {
  const writes: Record<string, unknown>[] = [];
  await page.route(proposalPath, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    writes.push(body);
    return route.fulfill({ status: 201, json: { access: operator, risk: { ...risk, acceptance: {
      ...pending, reasonCode: body.reasonCode, reason: body.reason, reviewOn: body.reviewOn, proposedAt: "2026-12-03T09:00:00Z",
    } } } });
  });
  const section = await openRegister(page, operator, () => risk);
  await expect(section.getByRole("button", { name: "Decide acceptance" })).toHaveCount(0);
  await section.getByRole("button", { name: "Propose acceptance", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Propose acceptance" });
  const submit = drawer.getByRole("button", { name: "Propose acceptance", exact: true });
  const reviewOn = drawer.getByLabel("Review on (UTC)");
  await submit.click();
  await expect(drawer.getByRole("radiogroup", { name: /^Reason/ })).toHaveAttribute("aria-invalid", "true");
  expect(writes).toHaveLength(0);
  await drawer.getByRole("radio", { name: riskAcceptanceReasons.SHARED_CLOUD_PLATFORM_LIMITATION.label }).check();
  await drawer.getByRole("textbox", { name: /^Proposal rationale/ }).fill("  The provider's shared responsibility boundary covers it.  ");
  await reviewOn.fill(utcDay(0));
  await submit.click();
  await expect(reviewOn).toHaveAttribute("aria-invalid", "true");
  expect(writes).toHaveLength(0);
  const review = utcDay(120);
  await reviewOn.fill(review);
  await submit.click();
  await expect(notifications(page).getByText(/Acceptance proposed/)).toBeVisible();
  await expect(drawer).toHaveCount(0);
  expect(writes).toEqual([{
    workspaceId, memberId: operator.memberId, requestId: expect.stringMatching(/^[a-f0-9]{32}$/), expectedRevision: risk.revision,
    reasonCode: "SHARED_CLOUD_PLATFORM_LIMITATION", reason: "The provider's shared responsibility boundary covers it.", reviewOn: review,
  }]);
  await expect(section.getByText("Awaiting approval", { exact: true })).toBeVisible();
  await expect(section.locator(`time[datetime="${review}"]`)).toBeVisible();
  await expect(section.getByRole("button", { name: "Propose acceptance" })).toHaveCount(0);
});

test("a proposal the server finds dated too early shows at the review date and keeps the input", async ({ page }) => {
  await page.route(proposalPath, (route) => route.fulfill({ status: 400, json: { error: "invalid_review_date" } }));
  const section = await openRegister(page, operator, () => risk);
  await section.getByRole("button", { name: "Propose acceptance", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Propose acceptance" });
  await drawer.getByRole("radio", { name: riskAcceptanceReasons.RESIDUAL_RISK_WITHIN_APPETITE.label }).check();
  await drawer.getByRole("textbox", { name: /^Proposal rationale/ }).fill("Within the approved appetite.");
  await drawer.getByLabel("Review on (UTC)").fill(utcDay(1));
  await drawer.getByRole("button", { name: "Propose acceptance", exact: true }).click();
  await expect(drawer.getByLabel("Review on (UTC)")).toHaveAttribute("aria-invalid", "true");
  await expect(drawer.getByRole("textbox", { name: /^Proposal rationale/ })).toHaveValue("Within the approved appetite.");
});

test("an independent approver approves a pending acceptance and the record names them", async ({ page }) => {
  const writes: Record<string, unknown>[] = [];
  await page.route(decisionPath, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    writes.push(body);
    return route.fulfill({ json: { access: approver, risk: decided(approver, body, "Daniel Okafor") } });
  });
  const section = await openRegister(page, approver, () => proposed);
  await expect(section.getByText("Awaiting approval", { exact: true })).toBeVisible();
  await expect(section.getByRole("button", { name: "Propose acceptance" })).toHaveCount(0);
  const drawer = await openDecision(page, section);
  await drawer.getByRole("radio", { name: "Approve", exact: true }).check();
  await expect(drawer.getByRole("checkbox", { name: /^Approve without an independent approver/ })).toHaveCount(0);
  await drawer.getByRole("textbox", { name: /^Decision rationale/ }).fill("Proportionate for a batch that retires next quarter.");
  await drawer.getByRole("button", { name: "Save acceptance decision", exact: true }).click();
  await expect(notifications(page).getByText(/Acceptance approved/)).toBeVisible();
  expect(writes).toEqual([{
    workspaceId, memberId: approver.memberId, requestId: expect.stringMatching(/^[a-f0-9]{32}$/), decision: "approved",
    reason: "Proportionate for a batch that retires next quarter.",
  }]);
  await expect(section.getByText("Accepted", { exact: true })).toBeVisible();
  await expect(section).toContainText("Daniel Okafor");
  await expect(section).toContainText("Independent approver");
  await expect(section.getByText(/^No independent approver/)).toHaveCount(0);
  await expect(section).not.toContainText(approver.memberId);
  await expect(section.getByRole("button", { name: /acceptance$/ })).toHaveCount(0);
});

test("an approver rejects a pending acceptance, after which a new one may be proposed", async ({ page }) => {
  const writes: Record<string, unknown>[] = [];
  await page.route(decisionPath, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    writes.push(body);
    return route.fulfill({ json: { access: approver, risk: decided(approver, body, "Daniel Okafor") } });
  });
  const section = await openRegister(page, approver, () => proposed);
  const drawer = await openDecision(page, section);
  await drawer.getByRole("radio", { name: "Reject", exact: true }).check();
  await drawer.getByRole("textbox", { name: /^Decision rationale/ }).fill("Signing can be added within a sprint.");
  await drawer.getByRole("button", { name: "Save acceptance decision", exact: true }).click();
  await expect(notifications(page).getByText(/Acceptance rejected/)).toBeVisible();
  expect(writes).toEqual([expect.objectContaining({ decision: "rejected", reason: "Signing can be added within a sprint." })]);
  expect(writes[0]).not.toHaveProperty("singleOperator");
  await expect(section.getByText("Not accepted", { exact: true })).toBeVisible();
  await expect(section).toContainText("Signing can be added within a sprint.");
  await expect(section.getByRole("button", { name: "Propose acceptance", exact: true })).toBeVisible();
});

test("the proposer is told before submitting and approves only with the single-operator mark", async ({ page }) => {
  const writes: Record<string, unknown>[] = [];
  await page.route(decisionPath, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    writes.push(body);
    return route.fulfill({ json: { access: proposer, risk: decided(proposer, body, "Priya Shah") } });
  });
  const section = await openRegister(page, proposer, () => proposed);
  const drawer = await openDecision(page, section);
  const decision = drawer.getByRole("radiogroup", { name: /^Decision/ });
  const alone = drawer.getByRole("checkbox", { name: /^Approve without an independent approver/ });
  const submit = drawer.getByRole("button", { name: "Save acceptance decision", exact: true });
  await expect(decision).toHaveAccessibleDescription(/You proposed this acceptance/);
  await drawer.getByRole("textbox", { name: /^Decision rationale/ }).fill("A team of one decides alone.");
  await drawer.getByRole("radio", { name: "Reject", exact: true }).check();
  await expect(alone).toHaveCount(0);
  await submit.click();
  await expect(decision).toHaveAttribute("aria-invalid", "true");
  await drawer.getByRole("radio", { name: "Approve", exact: true }).check();
  await submit.click();
  await expect(alone).toHaveAttribute("aria-invalid", "true");
  expect(writes).toHaveLength(0);
  await alone.check();
  await submit.click();
  await expect(notifications(page).getByText(/Acceptance approved/)).toBeVisible();
  expect(writes).toEqual([expect.objectContaining({ decision: "approved", reason: "A team of one decides alone.", singleOperator: true })]);
  await expect(section.getByText(/^No independent approver: the proposer /)).toBeVisible();
});

test("a risk owner the server refuses as approver is told why at the choice and keeps the input", async ({ page }) => {
  const writes: Record<string, unknown>[] = [];
  await page.route(decisionPath, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    writes.push(body);
    if (body.singleOperator !== true) return route.fulfill({ status: 403, json: { error: "approver_is_risk_owner" } });
    return route.fulfill({ json: { access: approver, risk: decided(approver, body, "Daniel Okafor") } });
  });
  // The register still names the earlier owner; the server knows the approver owns the risk now.
  const section = await openRegister(page, approver, () => proposed);
  const drawer = await openDecision(page, section);
  const alone = drawer.getByRole("checkbox", { name: /^Approve without an independent approver/ });
  const rationale = drawer.getByRole("textbox", { name: /^Decision rationale/ });
  await drawer.getByRole("radio", { name: "Approve", exact: true }).check();
  await rationale.fill("Accepted for the remaining quarter.");
  await expect(alone).toHaveCount(0);
  await drawer.getByRole("button", { name: "Save acceptance decision", exact: true }).click();
  await expect(alone).toHaveAttribute("aria-invalid", "true");
  await expect(drawer.getByRole("radiogroup", { name: /^Decision/ })).toHaveAccessibleDescription(/You own this risk/);
  await expect(rationale).toHaveValue("Accepted for the remaining quarter.");
  // The refusal is the choice's own error, not a banner of the drawer.
  await expect(drawer.locator("[role='alert']:not([data-astryx-modal-live-region])")).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Risk register unavailable" })).toHaveCount(0);
  await alone.check();
  await drawer.getByRole("button", { name: "Save acceptance decision", exact: true }).click();
  await expect(notifications(page).getByText(/Acceptance approved/)).toBeVisible();
  expect(writes.map((write) => write.singleOperator)).toEqual([undefined, true]);
  expect(writes[1]?.requestId).not.toBe(writes[0]?.requestId);
  await expect(section.getByText(/^No independent approver: the risk owner /)).toBeVisible();
});

test("a decision on a risk reassessed since the proposal says so, keeps the input and reloads the risk", async ({ page }) => {
  const reassessed: Risk = {
    ...risk, revision: 3, revisedAt: "2026-12-03T08:00:00Z", acceptance: { ...pending, state: "superseded" },
  };
  let revisionReads = 0;
  await page.route(revisionsPath, (route) => {
    revisionReads += 1;
    return route.fulfill({ json: { access: approver, revisions: [reassessed], nextBefore: null } });
  });
  await page.route(decisionPath, (route) => route.fulfill({ status: 409, json: { error: "revision_changed" } }));
  const section = await openRegister(page, approver, () => proposed);
  const drawer = await openDecision(page, section);
  const rationale = drawer.getByRole("textbox", { name: /^Decision rationale/ });
  await drawer.getByRole("radio", { name: "Approve", exact: true }).check();
  await rationale.fill("Proportionate for now.");
  await drawer.getByRole("button", { name: "Save acceptance decision", exact: true }).click();
  const reload = drawer.getByRole("button", { name: "Reload risk", exact: true });
  await expect(drawer.locator("[role='alert']:not([data-astryx-modal-live-region])")).toBeVisible();
  await expect(reload).toBeVisible();
  await expect(rationale).toHaveValue("Proportionate for now.");
  expect(revisionReads).toBe(0);
  await reload.click();
  await expect(drawer).toHaveCount(0);
  expect(revisionReads).toBe(1);
  await expect(section.getByText("Earlier revision", { exact: true })).toBeVisible();
  await expect(section.getByRole("button", { name: "Decide acceptance" })).toHaveCount(0);
  await expect(page.getByRole("list", { name: "Recorded risks" })).toContainText("Revision 3");
});

test("only a member whose capabilities include approval is offered the acceptance decision", async ({ page }) => {
  const programManager = {
    ...approver, memberId: "program-manager", presets: [], capabilities: [programManagement],
  } satisfies WorkspaceAccess;
  for (const [access, offered] of [[programManager, 0], [approver, 1]] as const) {
    await page.unrouteAll();
    const section = await openRegister(page, access, () => proposed);
    await expect(section.getByText("Awaiting approval", { exact: true }), access.memberId).toBeVisible();
    await expect(section.getByRole("button", { name: "Decide acceptance", exact: true }), access.memberId).toHaveCount(offered);
    await expect(section.getByRole("button", { name: "Propose acceptance", exact: true }), access.memberId).toHaveCount(0);
  }
});
