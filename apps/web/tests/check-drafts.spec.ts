import { expect, test, type Page } from "@playwright/test";
import type { Check, WorkspaceAccess } from "../src/api";
import type { ReviewResponse } from "../src/auditor-review/types";
import type { CheckDraft, CheckDraftState } from "../src/check-drafts/transport";
import { scanAccessibility } from "./support/accessibility";
import { routeChecks } from "./support/checkRoutes";
import { expectNotSetUp } from "./support/notSetUp";

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { ...operator, memberId: "daniel-okafor", role: "reviewer" } satisfies WorkspaceAccess;
const check: Check = {
  id: "deploy-approval",
  title: "Production deploy approval",
  description: "Every production deploy has a recorded approval.",
  repository: "northwind/payments-api",
  checkedAt: "2026-12-01T09:00:00Z",
  status: "insufficient_evidence",
  rule: "A named approver signs off before each production deploy.",
  observations: [
    { id: "deploy-run-812", label: "Deploy run 812", detail: "Run 812 deployed to production without a linked approval.",
      recordedAt: "2026-12-01T08:59:00Z", source: "GitHub Actions" },
    { id: "branch-rule", label: "Branch rule", detail: "Main requires one review before merge.",
      recordedAt: "2026-12-01T08:58:00Z", source: "GitHub" },
  ],
};
const digest = `sha256:${"c".repeat(64)}`;
const path = `/?view=evidence&check=${check.id}`;
const draftsPath = `**/api/checks/${check.id}/drafts`;
const decisionsPath = `**/api/checks/${check.id}/drafts/41/decisions`;
const drafted = "Please share the approval record for production deploy run 812 on 1 Dec 2026, including who approved it.";
const priya = { id: operator.memberId, displayName: "Priya Shah", active: true };

function draft(overrides: Partial<CheckDraft> = {}): CheckDraft {
  return {
    id: "41", status: "pending", version: 1, text: drafted, model: "llama3.1:8b", promptVersion: "follow-up-request-v1",
    evidenceRevisionDigest: digest, citationState: "cited", unverifiedCitations: 0, createdAt: "2026-12-03T09:00:00Z",
    sources: [
      { ...check.observations[0]!, cited: true },
      { ...check.observations[1]!, cited: false },
    ],
    history: [{ version: 1, action: "generated", actor: priya, recordedAt: "2026-12-03T09:00:00Z", text: drafted }],
    ...overrides,
  };
}

async function workspace(page: Page, access: WorkspaceAccess, initial: Omit<CheckDraftState, "earlier"> & Partial<CheckDraftState>) {
  const calls: string[] = [];
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await routeChecks(page, (route) => route.fulfill({ json: { access, checks: [check] } }));
  await page.route(`**/api/checks/${check.id}/review`, (route) => {
    const response: ReviewResponse = {
      ...access, checkId: check.id, evidenceRevisionDigest: digest, evidence: check,
      disposition: "pending_review", currentDisposition: null, dispositionHistory: [], followUps: [],
    };
    return route.fulfill({ json: response });
  });
  await page.route(/\/api\/checks\/deploy-approval\/exceptions(?:\?|$)/, (route) => route.fulfill({
    json: { access, checkId: check.id, evidenceRevisionDigest: digest, eligible: false, exception: null } }));
  await page.route("**/api/remediations/github*", (route) => route.fulfill({ status: 404 }));
  await page.route("**/api/connectors/github/schedule*", (route) => route.fulfill({ status: 404 }));
  await page.route(draftsPath, (route) => {
    calls.push(route.request().method());
    return route.fulfill({ json: { earlier: [], ...initial } });
  });
  return calls;
}

function section(page: Page) {
  return page.getByRole("region", { name: "Follow-up request", exact: true });
}

async function noViolations(page: Page) {
  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
}

test("drafts a cited follow-up request, edits and approves it while the check result stays", { tag: "@narrow" }, async ({ page }) => {
  await workspace(page, operator, { drafting: "available", draft: null });
  const created = draft();
  await page.route(draftsPath, async (route) => {
    if (route.request().method() !== "POST") return route.fulfill({ json: { drafting: "available", draft: null, earlier: [] } });
    const body = route.request().postDataJSON() as Record<string, unknown>;
    expect(body).toMatchObject({ workspaceId: operator.workspaceId, memberId: operator.memberId, evidenceRevisionDigest: digest });
    return route.fulfill({ status: 201, json: { drafting: "available", draft: created, earlier: [] } });
  });
  const edited = `${drafted} Attach the ticket link.`;
  await page.route(decisionsPath, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    expect(body).toMatchObject({ decision: "approve", version: 1, text: edited });
    return route.fulfill({ json: { drafting: "available", earlier: [], draft: draft({
      status: "approved", version: 2, text: edited,
      history: [{ version: 2, action: "approved", actor: priya, recordedAt: "2026-12-03T09:05:00Z", text: edited }, ...created.history],
    }) } });
  });
  await page.goto(path);
  const followUp = section(page);
  await followUp.getByRole("button", { name: "Draft a follow-up request", exact: true }).click();
  await expect(followUp.getByRole("paragraph").filter({ hasText: drafted })).toBeVisible();
  await expect(followUp.getByText("Deploy run 812", { exact: true }).first()).toBeVisible();
  await expect(followUp.getByText("Branch rule", { exact: true })).toHaveCount(0);
  await expect(followUp.getByText("Priya Shah", { exact: true })).toBeVisible();
  await noViolations(page);

  await followUp.getByRole("button", { name: "Review draft", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Review follow-up request" });
  await drawer.getByLabel("Request").fill(edited);
  await drawer.getByRole("button", { name: "Approve", exact: true }).click();
  await expect(drawer).toBeHidden();
  await expect(followUp.getByText("Approved", { exact: true })).toBeVisible();
  await expect(followUp.getByRole("paragraph").filter({ hasText: edited })).toBeVisible();
  await expect(followUp.getByRole("list", { name: "Draft activity" }).getByText(drafted, { exact: true })).toBeVisible();
  await expect(followUp.getByRole("button", { name: "Review draft", exact: true })).toHaveCount(0);
  await expect(page.locator("#check-detail > header").getByText("Insufficient evidence", { exact: true })).toBeVisible();
});

test("a draft whose citations do not match the check's sources cannot be approved", async ({ page }) => {
  const unverified = draft({ citationState: "unverified", unverifiedCitations: 1,
    sources: check.observations.map((observation) => ({ ...observation, cited: false })) });
  await workspace(page, operator, { drafting: "available", draft: unverified });
  let decision: unknown;
  await page.route(decisionsPath, (route) => {
    decision = (route.request().postDataJSON() as Record<string, unknown>).decision;
    return route.fulfill({ json: { drafting: "available", earlier: [], draft: { ...unverified, status: "dismissed", version: 2,
      history: [{ version: 2, action: "dismissed", actor: priya, recordedAt: "2026-12-03T09:05:00Z", text: drafted }, ...unverified.history] } } });
  });
  await page.goto(path);
  const followUp = section(page);
  await expect(followUp.getByRole("note")).toBeVisible();
  await followUp.getByRole("button", { name: "Review draft", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Review follow-up request" });
  await expect(drawer.getByRole("button", { name: "Approve", exact: true })).toBeDisabled();
  await noViolations(page);
  await drawer.getByRole("button", { name: "Dismiss", exact: true }).click();
  await expect(drawer).toBeHidden();
  expect(decision).toBe("dismiss");
  await expect(followUp.getByText("Dismissed", { exact: true })).toBeVisible();
  await expect(followUp.getByRole("button", { name: "Draft a follow-up request", exact: true })).toBeVisible();
});

test("offers nothing to click when drafting is not set up", async ({ page }) => {
  const calls = await workspace(page, operator, { drafting: "not_configured", draft: null });
  await page.goto(path);
  const followUp = section(page);
  await expect(followUp).toHaveAttribute("aria-busy", "false");
  await expect(followUp.getByRole("button")).toHaveCount(0);
  const group = followUp.getByRole("group", { name: "Follow-up drafting" });
  await expectNotSetUp(group, { isOperator: true, hasSetupCheck: false });
  await expect(group.getByRole("link")).toHaveCount(0);
  await expect(group).not.toContainText(/Setup check/i);
  await expect(group).toContainText(/server configuration/i);
  await expect(followUp.getByRole("heading", { level: 4 })).toHaveCount(0);
  await expect(followUp.getByRole("heading", { level: 5 })).toHaveCount(0);
  expect(calls).toEqual(["GET"]);
  await expect(page.locator("#check-detail > header").getByText("Insufficient evidence", { exact: true })).toBeVisible();
});

test("a failed draft keeps the check result and offers a retry", async ({ page }) => {
  await workspace(page, operator, { drafting: "available", draft: null });
  await page.route(draftsPath, (route) => route.request().method() === "POST"
    ? route.fulfill({ status: 502, json: { error: "drafting_failed" } })
    : route.fulfill({ json: { drafting: "available", draft: null, earlier: [] } }));
  await page.goto(path);
  const followUp = section(page);
  await followUp.getByRole("button", { name: "Draft a follow-up request", exact: true }).click();
  await expect(followUp.getByRole("alert")).toBeVisible();
  await expect(followUp.getByRole("button", { name: "Retry", exact: true })).toBeVisible();
  await expect(page.locator("#check-detail > header").getByText("Insufficient evidence", { exact: true })).toBeVisible();
  await expect(page.getByText(check.observations[0]!.detail)).toBeVisible();
});

test("binds the draft to the evidence revision shown on screen", async ({ page }) => {
  await workspace(page, operator, { drafting: "available", draft: null });
  const newer = `sha256:${"d".repeat(64)}`;
  let clicked = false;
  await page.route(`**/api/checks/${check.id}/review`, (route) => {
    const response: ReviewResponse = {
      ...operator, checkId: check.id, evidenceRevisionDigest: clicked ? newer : digest, evidence: check,
      disposition: "pending_review", currentDisposition: null, dispositionHistory: [], followUps: [],
    };
    return route.fulfill({ json: response });
  });
  let posted: unknown;
  await page.route(draftsPath, (route) => {
    if (route.request().method() !== "POST") return route.fulfill({ json: { drafting: "available", draft: null, earlier: [] } });
    posted = (route.request().postDataJSON() as Record<string, unknown>).evidenceRevisionDigest;
    return route.fulfill({ status: 409, json: { error: "revision_changed" } });
  });
  await page.goto(path);
  const followUp = section(page);
  await expect(page.getByRole("heading", { name: "Independent review" })).toBeVisible();
  await expect(followUp).toHaveAttribute("aria-busy", "false");
  clicked = true;
  await followUp.getByRole("button", { name: "Draft a follow-up request", exact: true }).click();
  await expect(followUp.getByRole("alert")).toBeVisible();
  expect(posted).toBe(digest);
});

test("shows what earlier versions and earlier drafts said", async ({ page }) => {
  const edited = `${drafted} Attach the ticket link.`;
  const approvedEarlier = "Please attach the change ticket for deploy run 790.";
  await workspace(page, operator, {
    drafting: "available",
    draft: draft({ version: 2, text: edited, history: [
      { version: 2, action: "edited", actor: priya, recordedAt: "2026-12-03T09:05:00Z", text: edited },
      { version: 1, action: "generated", actor: priya, recordedAt: "2026-12-03T09:00:00Z", text: drafted },
    ] }),
    earlier: [draft({ id: "40", status: "approved", version: 2, text: approvedEarlier, history: [
      { version: 2, action: "approved", actor: priya, recordedAt: "2026-12-02T10:05:00Z", text: approvedEarlier },
      { version: 1, action: "generated", actor: priya, recordedAt: "2026-12-02T10:00:00Z", text: approvedEarlier },
    ] })],
  });
  await page.goto(path);
  const followUp = section(page);
  await expect(followUp.getByRole("paragraph").filter({ hasText: edited })).toBeVisible();
  await expect(followUp.getByRole("list", { name: "Draft activity" }).first().getByText(drafted, { exact: true })).toBeVisible();
  const earlier = followUp.getByRole("list", { name: "Earlier drafts" });
  await expect(earlier.getByText(approvedEarlier, { exact: true })).toHaveCount(1);
  await expect(earlier.getByText("Approved", { exact: true })).toBeVisible();
  await expect(followUp.getByRole("heading", { level: 4 })).toHaveCount(0);
  await expect(followUp.getByRole("heading", { level: 5 })).toHaveCount(0);
  await noViolations(page);
});

test("reviewers do not see or load follow-up drafts", async ({ page }) => {
  const calls = await workspace(page, reviewer, { drafting: "available", draft: null });
  await page.goto(path);
  await expect(page.getByRole("heading", { name: check.title, level: 2 })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Independent review" })).toBeVisible();
  await expect(section(page)).toHaveCount(0);
  expect(calls).toEqual([]);
});
