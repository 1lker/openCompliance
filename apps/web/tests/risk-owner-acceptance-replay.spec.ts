import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Risk } from "../src/risk-register/transport";
import { person } from "./support/people";
import { notifications } from "./support/toast";

const workspaceId = "risk-replay-fixture";
const programManagement = { capability: "program_management", reach: "workspace" } as const;
const approval = { capability: "approval", reach: "workspace" } as const;
const ownerAccess = {
  workspaceId,
  memberId: "risk-owner",
  role: "operator",
  presets: ["compliance_manager"],
  capabilities: [programManagement, approval],
} satisfies WorkspaceAccess;

const riskListPath = /\/api\/program\/risks(?:\?|$)/;
const revisionsPath = /\/api\/program\/risks\/29\/revisions(?:\?|$)/;
const ownerAcceptancePath = "**/api/program/risks/29/owner-acceptance";
const createdAt = "2026-12-01T10:11:12.123456Z";
const acceptedAt = "2026-12-04T14:20:00Z";

const rev1: Risk = {
  id: "29",
  title: "Legacy settlement batch cannot be signed",
  riskStatement: "Rev 1 unsigned batches can be altered in transit.",
  ownerMemberId: ownerAccess.memberId,
  ownerActive: true,
  owner: person(ownerAccess.memberId, "Lena Fischer"),
  scopeEntries: [{ id: "10", kind: "system", name: "Payments API" }],
  likelihood: "low",
  impact: "medium",
  treatment: { strategy: "accept", rationale: "Rev 1 batch retires next quarter." },
  createdAt,
  createdByMemberId: "fixture-operator",
  createdBy: person("fixture-operator", "Priya Shah"),
  revision: 1,
  revisedAt: createdAt,
  revisedByMemberId: "fixture-operator",
  revisedBy: person("fixture-operator", "Priya Shah"),
  exceptions: [],
  // Pending proposal already exists, so the standalone owner sign-off flow applies.
  acceptance: {
    id: "5",
    riskRevision: 1,
    reasonCode: "RESIDUAL_RISK_WITHIN_APPETITE",
    reason: "Batch retires next quarter.",
    reviewOn: "2027-06-01",
    proposedAt: createdAt,
    proposedByMemberId: "fixture-operator",
    proposedBy: person("fixture-operator", "Priya Shah"),
    state: "pending",
    decision: null,
  },
  ownerAcceptance: null,
};

const rev1Accepted: Risk = {
  ...rev1,
  ownerAcceptance: {
    riskRevision: 1,
    acceptedAt,
    acceptedByMemberId: ownerAccess.memberId,
    acceptedBy: person(ownerAccess.memberId, "Lena Fischer"),
  },
};

async function openOwnerAcceptanceTab(page: Page, initialRisk: () => Risk) {
  await page.route("**/api/session", (route) => route.fulfill({ json: ownerAccess }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(riskListPath, (route) => route.fulfill({
    json: { access: ownerAccess, risks: [initialRisk()], nextBefore: null },
  }));
  await page.goto("/risk-register?risk=29&tab=acceptance");
  const residual = page.getByRole("region", { name: "Residual risk acceptance", exact: true });
  await expect(residual).toBeVisible();
  return residual;
}

test("owner acceptance retries with the same requestId after reassessment keeping the same owner and handles the rev 1 replay cleanly", async ({ page }) => {
  const writes: Record<string, unknown>[] = [];
  const rev2SameOwner: Risk = {
    ...rev1,
    revision: 2,
    revisedAt: "2026-12-04T15:00:00Z",
    riskStatement: "Rev 2 updated statement while Lena remains owner.",
    likelihood: "high",
    scopeEntries: [{ id: "11", kind: "system", name: "Settlement Core" }],
    acceptance: null,
    ownerAcceptance: null,
  };
  let serverRevisions: Risk[] = [rev1];

  await page.route(ownerAcceptancePath, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    writes.push(body);
    if (writes.length === 1) {
      // Server records rev 1 acceptance and a concurrent reassessment creates rev 2 before the first reply reaches the browser.
      serverRevisions = [rev2SameOwner, rev1Accepted];
      return route.fulfill({ status: 503, json: { error: "unavailable" } });
    }
    // Replay returns 200 OK with rev 1's accepted snapshot, never rev 2.
    return route.fulfill({ status: 200, json: { access: ownerAccess, risk: rev1Accepted } });
  });
  await page.route(revisionsPath, (route) => route.fulfill({
    json: { access: ownerAccess, revisions: serverRevisions, nextBefore: null },
  }));

  const residual = await openOwnerAcceptanceTab(page, () => rev1);
  await residual.getByRole("button", { name: "Accept residual risk", exact: true }).click();
  const dialog = page.getByRole("alertdialog", { name: "Accept residual risk?" });
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: "Accept residual risk", exact: true }).click();

  // First response dropped: dialog stays open and offers Retry without wiping the risk register.
  await expect(dialog.getByRole("button", { name: "Retry", exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Risk register unavailable" })).toHaveCount(0);

  await dialog.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await expect(notifications(page).getByText(/Residual risk accepted/)).toBeVisible();
  await expect(page.getByRole("heading", { name: "Risk register unavailable" })).toHaveCount(0);

  expect(writes).toHaveLength(2);
  expect(writes[0]).toEqual({
    workspaceId,
    memberId: ownerAccess.memberId,
    requestId: expect.stringMatching(/^[a-f0-9]{32}$/),
    expectedRevision: 1,
  });
  expect(writes[1]).toEqual(writes[0]);

  await expect(residual).toContainText("Lena Fischer");
  await expect(residual).toContainText("Revision 1");
  await expect(residual.locator(`time[datetime="${acceptedAt}"]`)).toBeVisible();
  await expect(residual.getByRole("button", { name: "Accept residual risk" })).toHaveCount(0);

  // History shows the concurrent revision 2 alongside revision 1's recorded owner acceptance.
  await page.getByRole("button", { name: /^History/ }).click();
  const history = page.getByRole("list", { name: "Risk revisions" });
  await expect(history).toContainText("Revision 2");
  await expect(history).toContainText("Revision 1");
  await expect(history).toContainText("Lena Fischer");
  await expect(history.locator(`time[datetime="${acceptedAt}"]`)).toBeVisible();
});

test("owner acceptance retries cleanly after concurrent reassessment reassigns ownership to another member", async ({ page }) => {
  const writes: Record<string, unknown>[] = [];
  const rev2NewOwner: Risk = {
    ...rev1,
    revision: 2,
    revisedAt: "2026-12-04T15:10:00Z",
    title: "Reassigned settlement risk",
    riskStatement: "Rev 2 statement owned by Priya Shah.",
    ownerMemberId: "fixture-operator",
    owner: person("fixture-operator", "Priya Shah"),
    scopeEntries: [{ id: "12", kind: "system", name: "Internal Treasury" }],
    treatment: { strategy: "mitigate", rationale: "Rev 2 mitigation plan." },
    acceptance: null,
    ownerAcceptance: null,
  };
  let serverRevisions: Risk[] = [rev1];

  await page.route(ownerAcceptancePath, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    writes.push(body);
    if (writes.length === 1) {
      serverRevisions = [rev2NewOwner, rev1Accepted];
      return route.fulfill({ status: 503, json: { error: "unavailable" } });
    }
    return route.fulfill({ status: 200, json: { access: ownerAccess, risk: rev1Accepted } });
  });
  await page.route(revisionsPath, (route) => route.fulfill({
    json: { access: ownerAccess, revisions: serverRevisions, nextBefore: null },
  }));

  const residual = await openOwnerAcceptanceTab(page, () => rev1);
  await residual.getByRole("button", { name: "Accept residual risk", exact: true }).click();
  const dialog = page.getByRole("alertdialog", { name: "Accept residual risk?" });
  await dialog.getByRole("button", { name: "Accept residual risk", exact: true }).click();
  await expect(dialog.getByRole("button", { name: "Retry", exact: true })).toBeVisible();

  await dialog.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await expect(notifications(page).getByText(/Residual risk accepted/)).toBeVisible();
  await expect(page.getByRole("heading", { name: "Risk register unavailable" })).toHaveCount(0);

  expect(writes).toHaveLength(2);
  expect(writes[1]).toEqual(writes[0]);

  // The acceptance receipt stays scoped to rev 1 (Lena Fischer), without leaking rev 2's details.
  await expect(residual).toContainText("Lena Fischer");
  await expect(residual).toContainText("Revision 1");
  await expect(residual.locator(`time[datetime="${acceptedAt}"]`)).toBeVisible();
  await expect(page.getByRole("heading", { level: 1 })).toContainText(rev1.title);
  await expect(page.getByText(rev2NewOwner.riskStatement)).toHaveCount(0);

  await page.getByRole("button", { name: /^History/ }).click();
  const history = page.getByRole("list", { name: "Risk revisions" });
  await expect(history).toContainText("Revision 2");
  await expect(history).toContainText("Priya Shah");
  await expect(history).toContainText("Revision 1");
  await expect(history).toContainText("Lena Fischer");
});

test("owner acceptance transport rejects a leaked replay snapshot with a newer revision or a different owner", async ({ page }) => {
  // 1. A 200 replay returning rev 2 (ownerAcceptance: null) is refused as a scope error.
  const leakedRev2: Risk = {
    ...rev1,
    revision: 2,
    revisedAt: "2026-12-04T15:10:00Z",
    ownerMemberId: "fixture-operator",
    owner: person("fixture-operator", "Priya Shah"),
    acceptance: null,
    ownerAcceptance: null,
  };
  await page.route(ownerAcceptancePath, (route) => route.fulfill({
    status: 200,
    json: { access: ownerAccess, risk: leakedRev2 },
  }));
  let residual = await openOwnerAcceptanceTab(page, () => rev1);
  await residual.getByRole("button", { name: "Accept residual risk", exact: true }).click();
  let dialog = page.getByRole("alertdialog", { name: "Accept residual risk?" });
  await dialog.getByRole("button", { name: "Accept residual risk", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Risk register unavailable" })).toBeVisible();
  await expect(notifications(page).getByText(/Residual risk accepted/)).toHaveCount(0);

  // 2. A 200 replay whose snapshot belongs to a different owner is also refused as a scope error.
  await page.unrouteAll();
  const wrongOwnerSnapshot: Risk = {
    ...rev1Accepted,
    ownerMemberId: "fixture-operator",
    owner: person("fixture-operator", "Priya Shah"),
  };
  await page.route(ownerAcceptancePath, (route) => route.fulfill({
    status: 200,
    json: { access: ownerAccess, risk: wrongOwnerSnapshot },
  }));
  residual = await openOwnerAcceptanceTab(page, () => rev1);
  await residual.getByRole("button", { name: "Accept residual risk", exact: true }).click();
  dialog = page.getByRole("alertdialog", { name: "Accept residual risk?" });
  await dialog.getByRole("button", { name: "Accept residual risk", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Risk register unavailable" })).toBeVisible();
  await expect(notifications(page).getByText(/Residual risk accepted/)).toHaveCount(0);
});
