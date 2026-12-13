import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { RiskAcceptance } from "../src/risk-register/acceptance";
import { riskAcceptanceReasons } from "../src/risk-register/acceptance";
import type { Risk } from "../src/risk-register/transport";
import { person } from "./support/people";
import { scanAccessibility } from "./support/accessibility";
import { notifications } from "./support/toast";

const workspaceId = "risk-fixture";
const programManagement = { capability: "program_management", reach: "workspace" } as const;
const approval = { capability: "approval", reach: "workspace" } as const;
const ownControls = { capability: "contribution", reach: "own_controls" } as const;
/** Writes risks and proposes acceptances; the session names no capabilities, so nothing is hidden by them. */
const operator = { workspaceId, memberId: "fixture-operator", role: "operator" } satisfies WorkspaceAccess;
/** A compliance manager who neither proposed the acceptance nor owns the risk. */
const approver = {
  workspaceId, memberId: "risk-approver", role: "operator", presets: ["compliance_manager"],
  capabilities: [programManagement, approval],
} satisfies WorkspaceAccess;
/** The proposer, who also holds approval. */
const proposer = { ...approver, memberId: "fixture-operator" } satisfies WorkspaceAccess;
/** The risk owner, distinct from the proposer, who also holds approval. */
const ownerApprover = { ...approver, memberId: "risk-owner" } satisfies WorkspaceAccess;
/** A control owner who owns the risk and holds no program management or approval capability. */
const controlOwner = {
  workspaceId, memberId: "risk-owner", role: "operator", presets: ["control_owner"],
  capabilities: [ownControls],
} satisfies WorkspaceAccess;
const riskListPath = /\/api\/program\/risks(?:\?|$)/;
const riskDetailPath = /\/api\/program\/risks\/29(?:\?|$)/;
const revisionsPath = /\/api\/program\/risks\/29\/revisions(?:\?|$)/;
const proposalPath = "**/api/program/risks/29/acceptances";
const decisionPath = "**/api/program/risks/29/acceptances/5/decision";
const withdrawPath = "**/api/program/risks/29/acceptances/5/withdraw";
const ownerAcceptancePath = "**/api/program/risks/29/owner-acceptance";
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
  revisedBy: person("fixture-operator", "Priya Shah"), exceptions: [], acceptance: null, ownerAcceptance: null,
};
const pending: RiskAcceptance = {
  id: "5", riskRevision: 2, reasonCode: "PROPORTIONALITY_COST_VS_IMPACT",
  reason: "Signing the legacy batch costs more than the impact of an altered batch.", reviewOn: utcDay(90),
  proposedAt: "2026-12-02T09:00:00Z", proposedByMemberId: "fixture-operator", proposedBy: person("fixture-operator", "Priya Shah"),
  state: "pending", decision: null,
};
const proposed: Risk = { ...risk, acceptance: pending };

function decided(access: WorkspaceAccess, body: Record<string, unknown>, name: string, base: Risk = risk): Risk {
  const decision = body.decision === "approved" ? "approved" : "rejected";
  return { ...base, acceptance: { ...pending, state: decision, decision: {
    decision, reason: String(body.reason), decidedAt: "2026-12-03T10:00:00Z", decidedByMemberId: access.memberId,
    decidedBy: person(access.memberId, name), singleOperator: body.singleOperator === true,
  } } };
}

async function openRegister(page: Page, access: WorkspaceAccess, listed: () => Risk) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(riskListPath, (route) => route.fulfill({ json: { access, risks: [listed()], nextBefore: null } }));
  await page.goto("/risk-register?risk=29&tab=acceptance");
  const section = page.getByRole("region", { name: "Acceptance", exact: true });
  await expect(section).toBeVisible();
  return section;
}

async function openDecision(page: Page, section: ReturnType<Page["getByRole"]>) {
  await section.getByRole("button", { name: "Decide acceptance", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Decide acceptance" });
  await expect(drawer).toBeVisible();
  return drawer;
}

test("the risk owner records owner sign-off and proposes acceptance in one drawer, and both the register and history show who and when", async ({ page }) => {
  const ownerWrites: Record<string, unknown>[] = [];
  const proposalWrites: Record<string, unknown>[] = [];
  const acceptedAt = "2026-12-04T14:20:00Z";
  const proposedAt = "2026-12-04T14:20:02Z";
  const earlyReview = utcDay(1);
  const review = utcDay(120);
  let currentRisk: Risk = risk;
  await page.route(ownerAcceptancePath, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    ownerWrites.push(body);
    return route.fulfill({ status: 500, json: { error: "unexpected_separate_owner_call" } });
  });
  await page.route(proposalPath, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    proposalWrites.push(body);
    if (body.reviewOn === earlyReview) {
      return route.fulfill({ status: 400, json: { error: "invalid_review_date" } });
    }
    currentRisk = {
      ...currentRisk,
      ownerAcceptance: body.includeOwnerSignOff === true
        ? {
          riskRevision: risk.revision,
          acceptedAt,
          acceptedByMemberId: ownerApprover.memberId,
          acceptedBy: person(ownerApprover.memberId, "Lena Fischer"),
        }
        : currentRisk.ownerAcceptance,
      acceptance: {
        ...pending,
        reasonCode: body.reasonCode as RiskAcceptance["reasonCode"],
        reason: String(body.reason),
        reviewOn: String(body.reviewOn),
        proposedAt,
        proposedByMemberId: ownerApprover.memberId,
        proposedBy: person(ownerApprover.memberId, "Lena Fischer"),
      },
    };
    return route.fulfill({ status: 201, json: { access: ownerApprover, risk: currentRisk } });
  });
  await page.route(revisionsPath, (route) => route.fulfill({
    json: { access: ownerApprover, revisions: [currentRisk], nextBefore: null },
  }));

  const governance = await openRegister(page, ownerApprover, () => currentRisk);
  const residual = page.getByRole("region", { name: "Residual risk acceptance", exact: true });
  await expect(residual).toBeVisible();
  // Owner who can also propose uses one drawer instead of a separate Accept residual risk confirm.
  await expect(residual.getByRole("button", { name: "Accept residual risk" })).toHaveCount(0);

  await governance.getByRole("button", { name: "Propose acceptance", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Propose acceptance" });
  await expect(drawer).toBeVisible();
  const ownerCheck = drawer.getByRole("checkbox", { name: /^Record my owner sign-off/ });
  await expect(ownerCheck).toBeChecked();
  await drawer.getByRole("radio", { name: riskAcceptanceReasons.RESIDUAL_RISK_WITHIN_APPETITE.shortLabel }).check();
  await drawer.getByRole("textbox", { name: /^Proposal rationale/ }).fill("Within approved risk appetite.");

  // If the single atomic request fails validation, owner sign-off stays uncommitted and checked for retry.
  const reviewOnInput = drawer.getByLabel("Review on (UTC)");
  await reviewOnInput.fill(earlyReview);
  await drawer.getByRole("button", { name: "Sign off and propose", exact: true }).click();
  await expect(reviewOnInput).toHaveAttribute("aria-invalid", "true");
  await expect(ownerCheck).toBeVisible();
  await expect(ownerCheck).toBeChecked();
  expect(currentRisk.ownerAcceptance).toBeNull();

  await reviewOnInput.fill(review);
  await drawer.getByRole("button", { name: "Sign off and propose", exact: true }).click();

  await expect(drawer).toHaveCount(0);
  await expect(notifications(page).getByText(/Owner sign-off recorded and acceptance proposed/)).toBeVisible();
  expect(ownerWrites).toEqual([]);
  expect(proposalWrites).toEqual([
    {
      workspaceId,
      memberId: ownerApprover.memberId,
      requestId: expect.stringMatching(/^[a-f0-9]{32}$/),
      expectedRevision: risk.revision,
      reasonCode: "RESIDUAL_RISK_WITHIN_APPETITE",
      reason: "Within approved risk appetite.",
      reviewOn: earlyReview,
      includeOwnerSignOff: true,
    },
    {
      workspaceId,
      memberId: ownerApprover.memberId,
      requestId: expect.stringMatching(/^[a-f0-9]{32}$/),
      expectedRevision: risk.revision,
      reasonCode: "RESIDUAL_RISK_WITHIN_APPETITE",
      reason: "Within approved risk appetite.",
      reviewOn: review,
      includeOwnerSignOff: true,
    },
  ]);

  // Both separate audit facts (owner sign-off and proposal) show who and when.
  await expect(residual).toContainText("Lena Fischer");
  await expect(residual.locator(`time[datetime="${acceptedAt}"]`)).toBeVisible();
  await expect(governance).toContainText("Lena Fischer");
  await expect(governance.locator(`time[datetime="${proposedAt}"]`)).toBeVisible();

  // Risk history shows the owner acceptance (who and when).
  await page.getByRole("button", { name: /^History/ }).click();
  const history = page.getByRole("list", { name: "Risk revisions" });
  await expect(history).toContainText("Lena Fischer");
  await expect(history.locator(`time[datetime="${acceptedAt}"]`)).toBeVisible();

  // Risk register table distinguishes owner sign-off concisely alongside governance awaiting approval.
  await page.getByRole("navigation", { name: "Risk navigation" }).getByRole("link", { name: "Risks", exact: true }).click();
  const table = page.getByRole("table", { name: "Recorded risks" });
  const row = table.getByRole("row").filter({ hasText: risk.title });
  await expect(row).toContainText("Awaiting approval");
  await expect(row).toContainText(/owner signed off/i);
});

const mixedOwnerAcceptedAt = "2026-12-04T14:20:00Z";
const mixedDecidedAt = "2026-12-03T10:00:00Z";
const mixedOwnerAcceptance = {
  riskRevision: risk.revision,
  acceptedAt: mixedOwnerAcceptedAt,
  acceptedByMemberId: ownerApprover.memberId,
  acceptedBy: person(ownerApprover.memberId, "Lena Fischer"),
};
const mixedRejectedDecision = {
  decision: "rejected" as const,
  reason: "Signing can be added within a sprint.",
  decidedAt: mixedDecidedAt,
  decidedByMemberId: approver.memberId,
  decidedBy: person(approver.memberId, "Daniel Okafor"),
  singleOperator: false,
};
const mixedApprovedDecision = {
  decision: "approved" as const,
  reason: "Proportionate until retirement.",
  decidedAt: mixedDecidedAt,
  decidedByMemberId: approver.memberId,
  decidedBy: person(approver.memberId, "Daniel Okafor"),
  singleOperator: false,
};

const mixedStateScenarios: readonly {
  name: string;
  record: Risk;
  statusLabel: string;
  expectOwnerDetailInStatus: boolean;
  historyGovernanceLabel: string | null;
  historyGovernancePerson: string | null;
  forbidDecisionLabel?: string;
}[] = [
  {
    name: "pending",
    record: { ...risk, ownerAcceptance: mixedOwnerAcceptance, acceptance: pending },
    statusLabel: "Awaiting approval",
    expectOwnerDetailInStatus: true,
    historyGovernanceLabel: null,
    historyGovernancePerson: null,
  },
  {
    name: "rejected",
    record: { ...risk, ownerAcceptance: mixedOwnerAcceptance, acceptance: { ...pending, state: "rejected", decision: mixedRejectedDecision } },
    statusLabel: "Not accepted",
    expectOwnerDetailInStatus: true,
    historyGovernanceLabel: "Rejected by",
    historyGovernancePerson: "Daniel Okafor",
  },
  {
    name: "approved",
    record: { ...risk, ownerAcceptance: mixedOwnerAcceptance, acceptance: { ...pending, state: "approved", decision: mixedApprovedDecision } },
    statusLabel: "Accepted",
    expectOwnerDetailInStatus: false,
    historyGovernanceLabel: "Approved by",
    historyGovernancePerson: "Daniel Okafor",
  },
  {
    name: "lapsed",
    record: { ...risk, ownerAcceptance: mixedOwnerAcceptance, acceptance: { ...pending, reviewOn: "2026-11-30", state: "lapsed", decision: null } },
    statusLabel: "Not decided in time",
    expectOwnerDetailInStatus: true,
    historyGovernanceLabel: null,
    historyGovernancePerson: null,
  },
  {
    name: "review_due",
    record: { ...risk, ownerAcceptance: mixedOwnerAcceptance, acceptance: { ...pending, reviewOn: "2026-11-30", state: "review_due", decision: mixedApprovedDecision } },
    statusLabel: "Review due",
    expectOwnerDetailInStatus: false,
    historyGovernanceLabel: "Approved by",
    historyGovernancePerson: "Daniel Okafor",
  },
  {
    name: "superseded",
    record: { ...risk, ownerAcceptance: mixedOwnerAcceptance, acceptance: { ...pending, riskRevision: 1, state: "superseded", decision: mixedApprovedDecision } },
    statusLabel: "Earlier revision",
    expectOwnerDetailInStatus: true,
    historyGovernanceLabel: null,
    historyGovernancePerson: null,
    forbidDecisionLabel: "Approved by",
  },
];

for (const scenario of mixedStateScenarios) {
  test(`distinguishes owner residual-risk sign-off from governance ${scenario.name} acceptance`, async ({ page }) => {
    await page.route("**/api/session", (route) => route.fulfill({ json: approver }));
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    await page.route(riskListPath, (route) => route.fulfill({
      json: { access: approver, risks: [scenario.record], nextBefore: null },
    }));
    await page.route(revisionsPath, (route) => route.fulfill({
      json: { access: approver, revisions: [scenario.record], nextBefore: null },
    }));

    // Register table status cell keeps governance state concise (full dates stay on Acceptance and History).
    await page.goto("/risk-register");
    const row = page.getByRole("table", { name: "Recorded risks" }).getByRole("row").filter({ hasText: risk.title });
    await expect(row).toContainText(scenario.statusLabel);
    if (scenario.expectOwnerDetailInStatus) {
      await expect(row).toContainText(/owner signed off/i);
    }

    // Risk peek status uses the shared risk acceptance lifecycle label.
    await row.getByRole("link", { name: risk.title, exact: true }).click();
    const peek = page.getByRole("dialog", { name: risk.title, exact: true });
    await expect(peek).toBeVisible();
    await expect(peek.locator(".oc-status-badge")).toContainText(scenario.statusLabel);

    // Record page header strip (Details tab isolates status to the header strip) stays concise across tabs.
    await page.goto("/risk-register?risk=29&tab=details");
    await expect(page.getByRole("heading", { name: risk.title, level: 1 })).toBeVisible();
    const main = page.getByRole("main");
    await expect(main).toContainText(scenario.statusLabel);
    if (scenario.expectOwnerDetailInStatus) {
      await expect(main).toContainText(/owner signed off/i);
    }

    // History tab shows both owner sign-off and governance decision accurately in structured facts.
    await page.getByRole("button", { name: /^History/ }).click();
    const historyItem = page.getByRole("list", { name: "Risk revisions" }).getByRole("listitem").first();
    await expect(historyItem).toContainText(scenario.statusLabel);
    await expect(historyItem).toContainText("Owner sign-off");
    await expect(historyItem).toContainText("Lena Fischer");
    await expect(historyItem.locator(`time[datetime="${mixedOwnerAcceptedAt}"]`)).toBeVisible();
    await expect(historyItem).not.toContainText("Accepted by Lena Fischer");
    if (scenario.historyGovernanceLabel && scenario.historyGovernancePerson) {
      await expect(historyItem).toContainText(scenario.historyGovernanceLabel);
      await expect(historyItem).toContainText(scenario.historyGovernancePerson);
      await expect(historyItem.locator(`time[datetime="${mixedDecidedAt}"]`)).toBeVisible();
    }
    if (scenario.forbidDecisionLabel) {
      await expect(historyItem).not.toContainText(scenario.forbidDecisionLabel);
    }
  });
}

test("a member who does not own the risk is not offered Accept residual risk, and a server not_risk_owner refusal reloads cleanly", async ({ page }) => {
  await openRegister(page, approver, () => risk);
  const residual = page.getByRole("region", { name: "Residual risk acceptance", exact: true });
  await expect(residual).toBeVisible();
  await expect(residual.getByRole("button", { name: "Accept residual risk" })).toHaveCount(0);
  await expect(residual).toContainText("Lena Fischer");

  // If ownership changes concurrently before submit, 403 not_risk_owner keeps the session and offers Reload risk.
  await page.unrouteAll();
  let currentRisk: Risk = proposed;
  await page.route(ownerAcceptancePath, (route) => route.fulfill({ status: 403, json: { error: "not_risk_owner" } }));
  await page.route(riskDetailPath, (route) => {
    currentRisk = {
      ...proposed,
      ownerMemberId: "fixture-operator",
      owner: person("fixture-operator", "Priya Shah"),
    };
    return route.fulfill({ json: { access: ownerApprover, risk: currentRisk } });
  });
  await openRegister(page, ownerApprover, () => currentRisk);
  const ownerResidual = page.getByRole("region", { name: "Residual risk acceptance", exact: true });
  await ownerResidual.getByRole("button", { name: "Accept residual risk", exact: true }).click();
  const dialog = page.getByRole("alertdialog", { name: "Accept residual risk?" });
  await dialog.getByRole("button", { name: "Accept residual risk", exact: true }).click();
  await expect(dialog.getByRole("button", { name: "Reload risk", exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Risk register unavailable" })).toHaveCount(0);
  await dialog.getByRole("button", { name: "Reload risk", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await expect(ownerResidual.getByRole("button", { name: "Accept residual risk" })).toHaveCount(0);
  await expect(ownerResidual).toContainText("Priya Shah");
});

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
  const reasonGroup = drawer.getByRole("radiogroup", { name: /^Reason/ });
  const rationale = drawer.getByRole("textbox", { name: /^Proposal rationale/ });
  const reviewOn = drawer.getByLabel("Review on (UTC)");
  await submit.click();
  await expect(reasonGroup).toHaveAttribute("aria-invalid", "true");
  await expect(rationale).toHaveAttribute("aria-invalid", "true");
  await expect(reviewOn).toHaveAttribute("aria-invalid", "true");
  const summary = drawer.getByRole("region", { name: /need attention/i });
  await expect(summary).toBeFocused();
  await summary.getByRole("link", { name: /^Reason\b/ }).click();
  await expect(reasonGroup.getByRole("radio").first()).toBeFocused();
  expect(writes).toHaveLength(0);
  await drawer.getByRole("radio", { name: riskAcceptanceReasons.SHARED_CLOUD_PLATFORM_LIMITATION.shortLabel }).check();
  await expect(reasonGroup).not.toHaveAttribute("aria-invalid", "true");
  await rationale.fill("   ");
  await rationale.blur();
  await expect(rationale).toHaveAttribute("aria-invalid", "true");
  await rationale.fill("  The provider's shared responsibility boundary covers it.  ");
  await expect(rationale).not.toHaveAttribute("aria-invalid", "true");
  await reviewOn.fill(utcDay(0));
  await submit.click();
  await expect(reviewOn).toHaveAttribute("aria-invalid", "true");
  await expect(reviewOn).toBeFocused();
  expect(writes).toHaveLength(0);
  const review = utcDay(120);
  await reviewOn.fill(review);
  await expect(reviewOn).not.toHaveAttribute("aria-invalid", "true");
  await submit.click();
  await expect(notifications(page).getByText(/Acceptance proposed/)).toBeVisible();
  await expect(drawer).toHaveCount(0);
  expect(writes).toEqual([{
    workspaceId, memberId: operator.memberId, requestId: expect.stringMatching(/^[a-f0-9]{32}$/), expectedRevision: risk.revision,
    reasonCode: "SHARED_CLOUD_PLATFORM_LIMITATION", reason: "The provider's shared responsibility boundary covers it.", reviewOn: review,
  }]);
  await expect(page.getByRole("main").getByText("Awaiting approval", { exact: true })).toHaveCount(1);
  await expect(section.locator(`time[datetime="${review}"]`)).toBeVisible();
  await expect(section.getByRole("button", { name: "Propose acceptance" })).toHaveCount(0);
});

test("unparseable review date text blocks submitting a stale valid date and marks the drawer dirty", async ({ page }) => {
  let writes = 0;
  await page.route(proposalPath, (route) => {
    writes += 1;
    return route.fulfill({ status: 201, json: { access: operator, risk: proposed } });
  });
  const section = await openRegister(page, operator, () => risk);
  await section.getByRole("button", { name: "Propose acceptance", exact: true }).click();
  let drawer = page.getByRole("dialog", { name: "Propose acceptance" });
  let reviewOn = drawer.getByLabel("Review on (UTC)");

  await reviewOn.fill("next quarter");
  await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  const discard = page.getByRole("alertdialog", { name: "Discard changes?" });
  await expect(discard).toBeVisible();
  await discard.getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(drawer).toHaveCount(0);

  await section.getByRole("button", { name: "Propose acceptance", exact: true }).click();
  drawer = page.getByRole("dialog", { name: "Propose acceptance" });
  reviewOn = drawer.getByLabel("Review on (UTC)");
  await drawer.getByRole("radio", { name: riskAcceptanceReasons.RESIDUAL_RISK_WITHIN_APPETITE.shortLabel }).check();
  await drawer.getByRole("textbox", { name: /^Proposal rationale/ }).fill("Within appetite.");
  await reviewOn.fill(utcDay(90));
  await reviewOn.fill("2027-02-30");
  await drawer.getByRole("button", { name: "Propose acceptance", exact: true }).click();
  await expect(reviewOn).toHaveAttribute("aria-invalid", "true");
  await expect(reviewOn).toBeFocused();
  expect(writes).toBe(0);
});

test("a proposal the server finds dated too early shows at the review date, focuses it and keeps the input", async ({ page }) => {
  let writes = 0;
  await page.route(proposalPath, (route) => {
    writes += 1;
    return route.fulfill({ status: 400, json: { error: "invalid_review_date" } });
  });
  const section = await openRegister(page, operator, () => risk);
  await section.getByRole("button", { name: "Propose acceptance", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Propose acceptance" });
  const reviewOn = drawer.getByLabel("Review on (UTC)");
  await drawer.getByRole("radio", { name: riskAcceptanceReasons.RESIDUAL_RISK_WITHIN_APPETITE.shortLabel }).check();
  await drawer.getByRole("textbox", { name: /^Proposal rationale/ }).fill("Within the approved appetite.");
  await reviewOn.fill(utcDay(2));
  await drawer.getByRole("button", { name: "Propose acceptance", exact: true }).click();
  await expect(reviewOn).toHaveAttribute("aria-invalid", "true");
  await expect(reviewOn).toBeFocused();
  expect(writes).toBe(1);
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
  await expect(page.getByRole("main").getByText("Awaiting approval", { exact: true })).toHaveCount(1);
  await expect(section.getByRole("button", { name: "Propose acceptance" })).toHaveCount(0);
  const drawer = await openDecision(page, section);
  const decisionGroup = drawer.getByRole("radiogroup", { name: /^Decision/ });
  const rationale = drawer.getByRole("textbox", { name: /^Decision rationale/ });
  const submit = drawer.getByRole("button", { name: "Save acceptance decision", exact: true });

  await submit.click();
  await expect(decisionGroup).toHaveAttribute("aria-invalid", "true");
  await expect(rationale).toHaveAttribute("aria-invalid", "true");
  const summary = drawer.getByRole("region", { name: /need attention/i });
  await expect(summary).toBeFocused();
  await summary.getByRole("link", { name: /^Decision:/ }).click();
  await expect(decisionGroup.getByRole("radio").first()).toBeFocused();
  expect(writes).toHaveLength(0);
  await drawer.getByRole("radio", { name: "Approve", exact: true }).check();
  await expect(decisionGroup).not.toHaveAttribute("aria-invalid", "true");
  await expect(drawer.getByRole("checkbox", { name: /^Approve without an independent approver/ })).toHaveCount(0);
  await submit.click();
  await expect(rationale).toHaveAttribute("aria-invalid", "true");
  await expect(rationale).toBeFocused();
  await rationale.fill("Proportionate for a batch that retires next quarter.");
  await expect(rationale).not.toHaveAttribute("aria-invalid", "true");
  await submit.click();
  await expect(notifications(page).getByText(/Acceptance approved/)).toBeVisible();
  expect(writes).toEqual([{
    workspaceId, memberId: approver.memberId, requestId: expect.stringMatching(/^[a-f0-9]{32}$/), decision: "approved",
    reason: "Proportionate for a batch that retires next quarter.",
  }]);
  await expect(page.getByRole("main").getByText("Accepted", { exact: true })).toHaveCount(1);
  await expect(section).toContainText("Approved by");
  await expect(section).toContainText("Daniel Okafor");
  await expect(section).toContainText("Independent approver");
  await expect(section.getByText(/^No independent approver/)).toHaveCount(0);
  await expect(section).not.toContainText(approver.memberId);
  await expect(section.getByRole("button", { name: /acceptance$/ })).toHaveCount(0);
});

test("an approver rejects a pending acceptance, after which a new one may be proposed without showing a review date", async ({ page }) => {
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
  await expect(page.getByRole("main").getByText("Not accepted", { exact: true })).toHaveCount(1);
  await expect(section).toContainText("Rejected by");
  await expect(section.locator(`time[datetime="${pending.reviewOn}"]`)).toHaveCount(0);
  await expect(section).toContainText("Signing can be added within a sprint.");
  await expect(section.getByRole("button", { name: "Propose acceptance", exact: true })).toBeVisible();
});

test("a server invalid_reason refusal on decision shows under rationale, focuses it and keeps the input", async ({ page }) => {
  let writes = 0;
  await page.route(decisionPath, (route) => {
    writes += 1;
    return route.fulfill({ status: 400, json: { error: "invalid_reason" } });
  });
  const section = await openRegister(page, approver, () => proposed);
  const drawer = await openDecision(page, section);
  const rationale = drawer.getByRole("textbox", { name: /^Decision rationale/ });
  await drawer.getByRole("radio", { name: "Approve", exact: true }).check();
  await rationale.fill("Accepted pending migration.");
  await drawer.getByRole("button", { name: "Save acceptance decision", exact: true }).click();
  await expect(rationale).toHaveAttribute("aria-invalid", "true");
  await expect(rationale).toBeFocused();
  await expect(rationale).toHaveValue("Accepted pending migration.");
  expect(writes).toBe(1);
});

test("the proposer cannot choose Reject on their own proposal, can approve only with the single-operator mark, and can withdraw it", async ({ page }) => {
  const decisionWrites: Record<string, unknown>[] = [];
  const withdrawWrites: Record<string, unknown>[] = [];
  const withdrawnAt = "2026-12-03T11:30:00Z";
  let currentRisk: Risk = proposed;
  await page.route(decisionPath, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    decisionWrites.push(body);
    currentRisk = decided(proposer, body, "Priya Shah");
    return route.fulfill({ json: { access: proposer, risk: currentRisk } });
  });
  await page.route(withdrawPath, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    withdrawWrites.push(body);
    currentRisk = {
      ...proposed,
      acceptance: {
        ...pending,
        state: "withdrawn",
        decision: null,
        withdrawal: {
          withdrawnAt,
          withdrawnByMemberId: proposer.memberId,
          withdrawnBy: person(proposer.memberId, "Priya Shah"),
        },
      },
    };
    return route.fulfill({ json: { access: proposer, risk: currentRisk } });
  });

  // 1. In Decide acceptance, Reject is disabled for the proposer before typing anything.
  const section = await openRegister(page, proposer, () => currentRisk);
  const drawer = await openDecision(page, section);
  const decision = drawer.getByRole("radiogroup", { name: /^Decision/ });
  const reject = drawer.getByRole("radio", { name: "Reject" });
  await expect(decision).toHaveAccessibleDescription(/You proposed this acceptance/);
  await expect(reject).toBeDisabled();
  await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(drawer).toHaveCount(0);

  // 2. The proposer withdraws their pending proposal; it records who/when and re-enables Propose acceptance.
  await section.getByRole("button", { name: "Withdraw proposal", exact: true }).click();
  const confirm = page.getByRole("alertdialog", { name: "Withdraw acceptance proposal?" });
  await expect(confirm).toBeVisible();
  await confirm.getByRole("button", { name: "Withdraw proposal", exact: true }).click();
  await expect(confirm).toHaveCount(0);
  await expect(notifications(page).getByText(/Acceptance proposal withdrawn/)).toBeVisible();
  expect(withdrawWrites).toEqual([{
    workspaceId,
    memberId: proposer.memberId,
    requestId: expect.stringMatching(/^[a-f0-9]{32}$/),
  }]);
  await expect(page.getByRole("main").getByText("Withdrawn", { exact: true })).toHaveCount(1);
  await expect(section).toContainText("Withdrawn by");
  await expect(section.locator(`time[datetime="${withdrawnAt}"]`)).toBeVisible();
  await expect(section.getByRole("button", { name: "Withdraw proposal" })).toHaveCount(0);
  await expect(section.getByRole("button", { name: "Decide acceptance" })).toHaveCount(0);
  await expect(section.getByRole("button", { name: "Propose acceptance", exact: true })).toBeVisible();

  // 3. On a pending proposal, the proposer can still self-approve on a team of one with the mark shown once.
  currentRisk = proposed;
  await page.goto("/risk-register?risk=29&tab=acceptance");
  const retryDrawer = await openDecision(page, section);
  const retryAlone = retryDrawer.getByRole("checkbox", { name: /^Approve without an independent approver/ });
  const retrySubmit = retryDrawer.getByRole("button", { name: "Save acceptance decision", exact: true });
  await retryDrawer.getByRole("textbox", { name: /^Decision rationale/ }).fill("A team of one decides alone.");
  await retryDrawer.getByRole("radio", { name: "Approve", exact: true }).check();
  await retrySubmit.click();
  await expect(retryAlone).toHaveAttribute("aria-invalid", "true");
  await expect(retryAlone).toBeFocused();
  expect(decisionWrites).toHaveLength(0);
  await retryAlone.check();
  await retrySubmit.click();
  await expect(notifications(page).getByText(/Acceptance approved/)).toBeVisible();
  expect(decisionWrites).toEqual([expect.objectContaining({ decision: "approved", reason: "A team of one decides alone.", singleOperator: true })]);
  await expect(section.getByText("No independent approver", { exact: true })).toHaveCount(1);
  await expect(page.getByRole("main").getByText("No independent approver", { exact: true })).toHaveCount(2);
});

test("the risk owner cannot choose Reject and approves only with the single-operator mark", async ({ page }) => {
  const writes: Record<string, unknown>[] = [];
  await page.route(decisionPath, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    writes.push(body);
    return route.fulfill({ json: { access: ownerApprover, risk: decided(ownerApprover, body, "Lena Fischer") } });
  });
  const section = await openRegister(page, ownerApprover, () => proposed);
  await expect(section.getByRole("button", { name: "Withdraw proposal" })).toHaveCount(0);
  const drawer = await openDecision(page, section);
  const decision = drawer.getByRole("radiogroup", { name: /^Decision/ });
  const alone = drawer.getByRole("checkbox", { name: /^Approve without an independent approver/ });
  const submit = drawer.getByRole("button", { name: "Save acceptance decision", exact: true });
  await expect(decision).toHaveAccessibleDescription(/You own this risk/);
  await expect(drawer.getByRole("radio", { name: "Reject" })).toBeDisabled();
  await drawer.getByRole("textbox", { name: /^Decision rationale/ }).fill("Owner on a team of one.");
  await drawer.getByRole("radio", { name: "Approve", exact: true }).check();
  await submit.click();
  await expect(alone).toHaveAttribute("aria-invalid", "true");
  expect(writes).toHaveLength(0);
  await alone.check();
  await submit.click();
  await expect(notifications(page).getByText(/Acceptance approved/)).toBeVisible();
  expect(writes).toEqual([expect.objectContaining({ decision: "approved", reason: "Owner on a team of one.", singleOperator: true })]);
  await expect(section.getByText("No independent approver", { exact: true })).toHaveCount(1);
  await expect(page.getByRole("main").getByText("No independent approver", { exact: true })).toHaveCount(2);
});

test("a server approver refusal shows at the choice without repeating the refusal sentence and keeps the input", async ({ page }) => {
  const writes: Record<string, unknown>[] = [];
  const ownedByApprover: Risk = {
    ...risk, ownerMemberId: approver.memberId, owner: person(approver.memberId, "Daniel Okafor"),
  };
  await page.route(decisionPath, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    writes.push(body);
    if (body.singleOperator !== true) return route.fulfill({ status: 403, json: { error: "approver_is_risk_owner" } });
    return route.fulfill({ json: { access: approver, risk: decided(approver, body, "Daniel Okafor", ownedByApprover) } });
  });
  const section = await openRegister(page, approver, () => proposed);
  const drawer = await openDecision(page, section);
  const alone = drawer.getByRole("checkbox", { name: /^Approve without an independent approver/ });
  const rationale = drawer.getByRole("textbox", { name: /^Decision rationale/ });
  await drawer.getByRole("radio", { name: "Approve", exact: true }).check();
  await rationale.fill("Accepted for the remaining quarter.");
  await expect(alone).toHaveCount(0);
  await drawer.getByRole("button", { name: "Save acceptance decision", exact: true }).click();
  await expect(alone).toHaveAttribute("aria-invalid", "true");
  await expect(alone).toBeFocused();
  await expect(drawer.getByRole("radiogroup", { name: /^Decision/ })).toHaveAccessibleDescription(/You own this risk/);
  await expect(drawer.getByText(/You own this risk/)).toHaveCount(1);
  await expect(rationale).toHaveValue("Accepted for the remaining quarter.");
  await expect(drawer.locator("[role='alert']:not([data-astryx-modal-live-region])")).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Risk register unavailable" })).toHaveCount(0);
  await alone.check();
  await drawer.getByRole("button", { name: "Save acceptance decision", exact: true }).click();
  await expect(notifications(page).getByText(/Acceptance approved/)).toBeVisible();
  expect(writes.map((write) => write.singleOperator)).toEqual([undefined, true]);
  expect(writes[1]?.requestId).not.toBe(writes[0]?.requestId);
  await expect(section.getByText("No independent approver", { exact: true })).toHaveCount(1);
  await expect(page.getByRole("main").getByText("No independent approver", { exact: true })).toHaveCount(2);
});

test("a 409 conflict keeps input, surfaces a reload failure error and recovers on retry", async ({ page }) => {
  const reassessed: Risk = {
    ...risk, revision: 3, revisedAt: "2026-12-03T08:00:00Z", acceptance: { ...pending, state: "superseded" },
  };
  let detailReads = 0;
  await page.route(riskDetailPath, (route) => {
    detailReads += 1;
    if (detailReads === 1) return route.fulfill({ status: 500, json: { error: "access_unavailable" } });
    return route.fulfill({ json: { access: approver, risk: reassessed } });
  });
  await page.route(decisionPath, (route) => route.fulfill({ status: 409, json: { error: "revision_changed" } }));
  const section = await openRegister(page, approver, () => proposed);
  const drawer = await openDecision(page, section);
  const rationale = drawer.getByRole("textbox", { name: /^Decision rationale/ });
  await drawer.getByRole("radio", { name: "Approve", exact: true }).check();
  await rationale.fill("Proportionate for now.");
  await drawer.getByRole("button", { name: "Save acceptance decision", exact: true }).click();
  const banner = drawer.locator("[role='alert']:not([data-astryx-modal-live-region])");
  const reload = drawer.getByRole("button", { name: "Reload risk", exact: true });
  await expect(banner).toBeVisible();
  await expect(reload).toBeVisible();
  await expect(rationale).toHaveValue("Proportionate for now.");
  expect(detailReads).toBe(0);

  await reload.click();
  expect(detailReads).toBe(1);
  await expect(banner).toContainText(/Could not load/);
  await expect(rationale).toHaveValue("Proportionate for now.");
  await expect(reload).toBeVisible();

  await reload.click();
  await expect(drawer).toHaveCount(0);
  expect(detailReads).toBe(2);
  await expect(page.getByRole("main").getByText("Earlier revision", { exact: true })).toHaveCount(1);
  await expect(section.getByRole("button", { name: "Decide acceptance" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /^History/ })).toContainText("3");
});

test("superseded, review_due and lapsed acceptances show their verdict, review-date status and re-proposal action", async ({ page }) => {
  const supersededRejected: Risk = {
    ...risk, revision: 3, revisedAt: "2026-12-03T08:00:00Z",
    acceptance: {
      ...pending, state: "superseded",
      decision: {
        decision: "rejected", reason: "Earlier controls were insufficient.", decidedAt: "2026-12-03T07:00:00Z",
        decidedByMemberId: approver.memberId, decidedBy: person(approver.memberId, "Daniel Okafor"), singleOperator: false,
      },
    },
  };
  let section = await openRegister(page, approver, () => supersededRejected);
  await expect(page.getByRole("main").getByText("Earlier revision", { exact: true })).toHaveCount(1);
  await expect(section).toContainText("Rejected by");
  await expect(section.locator(`time[datetime="${pending.reviewOn}"]`)).toHaveCount(0);
  await expect(section.getByRole("button", { name: "Propose acceptance", exact: true })).toBeVisible();

  const reviewDue: Risk = {
    ...risk,
    acceptance: {
      ...pending, reviewOn: "2026-11-30", state: "review_due",
      decision: {
        decision: "approved", reason: "Approved for Q4.", decidedAt: "2026-11-01T10:00:00Z",
        decidedByMemberId: approver.memberId, decidedBy: person(approver.memberId, "Daniel Okafor"), singleOperator: false,
      },
    },
  };
  await page.unrouteAll();
  section = await openRegister(page, approver, () => reviewDue);
  await expect(page.getByRole("main").getByText("Review due", { exact: true })).toHaveCount(1);
  await expect(section).toContainText("Review was due");
  await expect(section).toContainText("Approved by");
  await expect(section.locator('time[datetime="2026-11-30"]')).toHaveCount(1);
  await expect(section.getByRole("button", { name: "Propose acceptance", exact: true })).toBeVisible();
  await expect(section.getByRole("button", { name: "Decide acceptance" })).toHaveCount(0);

  const lapsed: Risk = { ...risk, acceptance: { ...pending, reviewOn: "2026-11-30", state: "lapsed", decision: null } };
  await page.unrouteAll();
  section = await openRegister(page, approver, () => lapsed);
  await expect(page.getByRole("main").getByText("Not decided in time", { exact: true })).toHaveCount(1);
  await expect(section).toContainText("Requested review on");
  await expect(section.getByRole("button", { name: "Propose acceptance", exact: true })).toBeVisible();
  await expect(section.getByRole("button", { name: "Decide acceptance" })).toHaveCount(0);
});

test("capabilities gate both proposing on an open risk and deciding a pending acceptance", async ({ page }) => {
  const programManager = {
    ...approver, memberId: "program-manager", presets: [], capabilities: [programManagement],
  } satisfies WorkspaceAccess;
  const approverOnly = {
    ...approver, memberId: "approver-only", presets: ["approver"], capabilities: [approval],
  } satisfies WorkspaceAccess;

  for (const [access, offered] of [[programManager, 0], [approver, 1]] as const) {
    await page.unrouteAll();
    const section = await openRegister(page, access, () => proposed);
    await expect(page.getByRole("main").getByText("Awaiting approval", { exact: true }), access.memberId).toHaveCount(1);
    await expect(section.getByRole("button", { name: "Decide acceptance", exact: true }), access.memberId).toHaveCount(offered);
    await expect(section.getByRole("button", { name: "Propose acceptance", exact: true }), access.memberId).toHaveCount(0);
  }
  // An Approver-only member opens a risk with a pending acceptance read-only and decides it
  // without program management actions or /revisions reads.
  let revisionReads = 0;
  await page.unrouteAll();
  await page.route("**/api/session", (route) => route.fulfill({ json: approverOnly }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(riskListPath, (route) => route.fulfill({ json: { access: approverOnly, risks: [proposed], nextBefore: null } }));
  await page.route(riskDetailPath, (route) => route.fulfill({ json: { access: approverOnly, risk: proposed } }));
  await page.route("**/api/program/risks/29/treatment-controls*", (route) =>
    route.fulfill({ json: { access: approverOnly, links: [], nextBefore: null } }));
  await page.route("**/api/program/risks/29/treatment-items*", (route) =>
    route.fulfill({ json: { access: approverOnly, items: [], nextAfter: null } }));
  await page.route(revisionsPath, (route) => {
    revisionReads += 1;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });
  await page.goto("/risk-register?risk=29&tab=acceptance");
  await expect(page.getByRole("heading", { name: risk.title, level: 1 })).toBeVisible();
  await expect(page.getByRole("button", { name: "Decide acceptance", exact: true })).toHaveCount(1);
  await expect(page.getByRole("button", { name: "Propose acceptance" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Reassess" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Acceptance", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: /^History/ })).toHaveCount(0);

  await page.getByRole("button", { name: "Details", exact: true }).click();
  await expect(page.getByText(risk.riskStatement)).toBeVisible();
  await expect(page.getByText("Inherent rating", { exact: true })).toBeVisible();
  await expect(page.getByText("Low likelihood × Low impact", { exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "Treatment plan", exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "Record details", exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "ISO 27001 Annex A references", exact: true })).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Scope entries", exact: true })).toHaveCount(0);
  expect(revisionReads).toBe(0);

  // Without program_management, an internal member who neither owns risk 29 nor has an acceptance
  // proposal on it receives 404 on direct read, with no actions shown and zero /revisions reads.
  await page.unrouteAll();
  await page.route("**/api/session", (route) => route.fulfill({ json: approverOnly }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(riskListPath, (route) => route.fulfill({ json: { access: approverOnly, risks: [], nextBefore: null } }));
  await page.route(riskDetailPath, (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route(revisionsPath, (route) => {
    revisionReads += 1;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });
  await page.goto("/risk-register?risk=29&tab=acceptance");
  await expect(page.getByRole("heading", { name: "Risk not found", level: 2 })).toBeVisible();
  await expect(page.getByRole("button", { name: "Propose acceptance" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Decide acceptance" })).toHaveCount(0);
  expect(revisionReads).toBe(0);

  // With program_management (and no approval), proposing is offered on an open accept risk
  // and empty optional Details regions stay visible for reassessment.
  await page.unrouteAll();
  const section = await openRegister(page, programManager, () => risk);
  await expect(section.getByRole("button", { name: "Propose acceptance", exact: true })).toHaveCount(1);
  await expect(section.getByRole("button", { name: "Decide acceptance", exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "Details", exact: true }).click();
  await expect(page.getByRole("region", { name: "ISO 27001 Annex A references", exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "Scope entries", exact: true })).toBeVisible();
});

test("a risk payload with an impossible calendar reviewOn date is rejected cleanly as a scope error", async ({ page }) => {
  const invalidDate = { ...risk, acceptance: { ...pending, reviewOn: "2026-13-01" } };
  await page.route("**/api/session", (route) => route.fulfill({ json: approver }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(riskListPath, (route) => route.fulfill({ json: { access: approver, risks: [invalidDate], nextBefore: null } }));
  await page.goto("/?view=risk-register");
  await expect(page.getByRole("heading", { name: "Risk register unavailable" })).toBeVisible();
});

test("a control owner who owns a risk opens it from My work, reads what they are asked to accept, accepts it, and cannot read unowned risks", { tag: "@narrow" }, async ({ page }) => {
  const acceptedAt = "2026-12-04T14:20:00Z";
  const ownedRisk: Risk = {
    ...risk,
    annexACodes: ["A.8.24"],
  };
  const minimalOwnedRisk: Risk = {
    ...risk,
    id: "30",
    title: "Unscoped legacy archive without treatment",
    treatment: null,
    annexACodes: [],
    scopeEntries: [],
  };
  let currentRisk: Risk | null = ownedRisk;
  let revisionReads = 0;
  const writes: Record<string, unknown>[] = [];
  const emptyGroup = { total: 0, items: [], nextCursor: null };

  await page.route("**/api/session", (route) => route.fulfill({ json: controlOwner }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => {
    const waiting = currentRisk && !currentRisk.ownerAcceptance
      ? {
        total: 1,
        items: [{
          kind: "risk_owner_acceptance",
          primaryAction: "accept_residual_risk",
          id: currentRisk.id,
          parentId: null,
          revision: currentRisk.revision,
          checkId: null,
          evidenceRevisionDigest: null,
          title: currentRisk.title,
          detail: null,
          dueOn: null,
          waitingSince: "2026-12-02",
          count: 1,
        }],
        nextCursor: null,
      }
      : emptyGroup;
    return route.fulfill({
      json: {
        access: controlOwner,
        asOf: "2026-12-03T09:15:00Z",
        dueSoonDays: 7,
        asked: ["control_review", "evidence_request", "remediation_task", "risk_owner_acceptance", "corrective_action", "setup_evidence"],
        groups: { overdue: emptyGroup, dueSoon: emptyGroup, upcoming: emptyGroup, waiting, noDate: emptyGroup },
      },
    });
  });
  await page.route(riskListPath, (route) =>
    route.fulfill({ json: { access: controlOwner, risks: currentRisk ? [currentRisk] : [], nextBefore: null } }));
  await page.route(riskDetailPath, (route) =>
    currentRisk
      ? route.fulfill({ json: { access: controlOwner, risk: currentRisk } })
      : route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route(/\/api\/program\/risks\/30(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: controlOwner, risk: minimalOwnedRisk } }));
  await page.route(/\/api\/program\/risks\/99(?:\?|$)/, (route) =>
    route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/program/risks/29/treatment-controls*", (route) =>
    route.fulfill({ json: { access: controlOwner, links: [], nextBefore: null } }));
  await page.route("**/api/program/risks/29/treatment-items*", (route) =>
    route.fulfill({ json: { access: controlOwner, items: [], nextAfter: null } }));
  await page.route(/\/api\/program\/risks\/\d+\/revisions(?:\?|$)/, (route) => {
    revisionReads += 1;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });
  await page.route(ownerAcceptancePath, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    writes.push(body);
    currentRisk = {
      ...ownedRisk,
      ownerAcceptance: {
        riskRevision: ownedRisk.revision,
        acceptedAt,
        acceptedByMemberId: controlOwner.memberId,
        acceptedBy: person(controlOwner.memberId, "Lena Fischer"),
      },
    };
    return route.fulfill({ status: 201, json: { access: controlOwner, risk: currentRisk } });
  });

  // 1. Control owner sees the risk waiting for acceptance in My work and opens the row directly.
  await page.goto("/my-work");
  const waitingRegion = page.getByRole("region", { name: "Waiting for you" });
  const row = waitingRegion.getByRole("listitem").filter({ hasText: ownedRisk.title });
  await expect(row.getByText("Residual risk acceptance", { exact: true })).toBeVisible();
  const acceptLink = row.getByRole("link", { name: ownedRisk.title, exact: true });
  await expect(acceptLink).toHaveAttribute("href", "/risk-register?risk=29&tab=acceptance");
  await acceptLink.click();

  // 2. Opens the risk read-only, shows what they are asked to accept (statement + treatment rationale),
  //    hides management controls and History, and records owner acceptance.
  await expect(page).toHaveURL(/\/risk-register\?risk=29&tab=acceptance$/);
  await expect(page.getByRole("heading", { level: 1, name: ownedRisk.title })).toBeVisible();
  await expect(page.getByText(ownedRisk.riskStatement)).toBeVisible();
  await expect(page.getByRole("button", { name: "Reassess risk" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /^History/ })).toHaveCount(0);

  const residual = page.getByRole("region", { name: "Residual risk acceptance", exact: true });
  await expect(residual).toContainText(ownedRisk.treatment!.rationale);
  await expect(page.getByRole("region", { name: "Acceptance", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Propose acceptance" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Decide acceptance" })).toHaveCount(0);

  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);

  await residual.getByRole("button", { name: "Accept residual risk", exact: true }).click();
  const dialog = page.getByRole("alertdialog", { name: "Accept residual risk?" });
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: "Accept residual risk", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await expect(notifications(page).getByText(/Residual risk accepted/)).toBeVisible();
  await expect(residual).toContainText("Lena Fischer");
  await expect(residual.locator(`time[datetime="${acceptedAt}"]`)).toBeVisible();
  await expect(residual.getByRole("button", { name: "Accept residual risk" })).toHaveCount(0);
  expect(writes).toEqual([{
    workspaceId,
    memberId: controlOwner.memberId,
    requestId: expect.stringMatching(/^[a-f0-9]{32}$/),
    expectedRevision: ownedRisk.revision,
  }]);

  // 3. Other tabs stay read-only without dead cross-view links or empty unactionable Details regions,
  //    and ?tab=history clamps without calling /revisions.
  await page.getByRole("button", { name: "Treatment controls", exact: true }).click();
  await expect(page.getByRole("button", { name: "Add treatment control" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Add treatment item" })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Open Statement of Applicability" })).toHaveCount(0);

  await page.getByRole("button", { name: "Details", exact: true }).click();
  await expect(page.getByText("Inherent rating", { exact: true })).toBeVisible();
  await expect(page.getByText("Low likelihood × Low impact", { exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "ISO 27001 Annex A references", exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "Treatment plan", exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "Record details", exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "Scope entries", exact: true })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Open Statement of Applicability" })).toHaveCount(0);

  await page.goto("/risk-register?risk=30&tab=details");
  await expect(page.getByRole("heading", { level: 1, name: minimalOwnedRisk.title })).toBeVisible();
  await expect(page.getByText("Inherent rating", { exact: true })).toBeVisible();
  await expect(page.getByText("Low likelihood × Low impact", { exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "Record details", exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "ISO 27001 Annex A references", exact: true })).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Treatment plan", exact: true })).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Scope entries", exact: true })).toHaveCount(0);

  await page.goto("/risk-register?risk=29&tab=history");
  await expect(page.getByRole("heading", { level: 1, name: ownedRisk.title })).toBeVisible();
  await expect(page.getByRole("list", { name: "Risk revisions" })).toHaveCount(0);
  expect(revisionReads).toBe(0);

  // 4. Risk register lists only their owned risk without Add risk or Reassess risk; My work is now clear.
  await page.goto("/my-work");
  await expect(page.getByRole("heading", { name: "My work", level: 1 })).toBeVisible();
  await expect(page.getByText(ownedRisk.title)).toHaveCount(0);

  await page.goto("/risk-register");
  await expect(page.getByRole("button", { name: "Add risk" })).toHaveCount(0);
  const table = page.getByRole("table", { name: "Recorded risks" });
  const riskRow = table.getByRole("row").filter({ hasText: ownedRisk.title });
  await expect(riskRow).toContainText("Accepted");
  await expect(riskRow).toContainText(/owner sign-off/i);
  if ((page.viewportSize()?.width ?? 1440) >= 640) {
    await riskRow.getByRole("link", { name: ownedRisk.title }).click();
    const peek = page.getByRole("dialog", { name: ownedRisk.title, exact: true });
    await expect(peek.getByRole("link", { name: "Open full record", exact: true })).toBeVisible();
    await expect(peek.getByRole("button", { name: "Reassess risk" })).toHaveCount(0);
    await expect(peek.getByRole("link", { name: "History" })).toHaveCount(0);
  }

  // 5. Unowned risk returns 404 -> Risk not found without breaking the session.
  await page.goto("/risk-register?risk=99&tab=acceptance");
  await expect(page.getByRole("heading", { level: 2, name: "Risk not found" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Back to risks", exact: true })).toHaveAttribute("href", "/risk-register");
  await expect(page.getByRole("heading", { name: "Risk register unavailable" })).toHaveCount(0);

  // 6. If ownership moves away while viewing a risk from page 1, Reload risk after not_risk_owner drops stale list cache and shows Risk not found.
  currentRisk = ownedRisk;
  await page.unroute(ownerAcceptancePath);
  await page.route(ownerAcceptancePath, (route) => {
    currentRisk = null;
    return route.fulfill({ status: 403, json: { error: "not_risk_owner" } });
  });
  await page.goto("/risk-register?risk=29&tab=acceptance");
  await page.getByRole("region", { name: "Residual risk acceptance", exact: true })
    .getByRole("button", { name: "Accept residual risk", exact: true }).click();
  const movedDialog = page.getByRole("alertdialog", { name: "Accept residual risk?" });
  await movedDialog.getByRole("button", { name: "Accept residual risk", exact: true }).click();
  await expect(movedDialog.getByRole("button", { name: "Reload risk", exact: true })).toBeVisible();
  await movedDialog.getByRole("button", { name: "Reload risk", exact: true }).click();
  await expect(movedDialog).toHaveCount(0);
  await expect(page.getByRole("heading", { level: 2, name: "Risk not found" })).toBeVisible();
  expect(revisionReads).toBe(0);
});
