import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import type { Check, WorkspaceAccess } from "../src/api";
import type { ReviewResponse } from "../src/auditor-review/types";
import type { RemediationTask } from "../src/connector-remediation/transport";

const operator = { workspaceId: "connector-remediation-fixture", memberId: "operator-primary", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { ...operator, memberId: "external-auditor", role: "reviewer" } satisfies WorkspaceAccess;
const check: Check = {
  id: `google-directory-2sv-${"4f9a1c07".repeat(8)}`, title: "Super admin 2-Step Verification",
  repository: "Google Workspace C03n7wnd", status: "failed", checkedAt: "2026-12-02T09:00:00Z",
  description: "Every super admin enforces 2-Step Verification.", rule: "Super admins must enforce 2-Step Verification.",
  observations: [],
  source: { provider: "google_workspace", targetName: "Google Workspace C03n7wnd", coverage: "complete",
    coverageReasons: [], health: "verified" },
};
const digest = `sha256:${"c".repeat(64)}`;
const owner = { id: "operator-owner", displayName: "Priya Shah", active: true };
const task: RemediationTask = {
  id: "41", provider: "google_workspace", checkId: check.id, checkTitle: check.title, targetName: check.repository,
  failedAt: check.checkedAt, owner, unowned: false, dueOn: "2037-01-15", overdue: false, status: "open",
  proofCandidate: null,
};
const route = `/?view=evidence&check=${check.id}`;
const tasksPath = /\/api\/remediations(?:\?|$)/;

async function workspace(page: Page, access: WorkspaceAccess, read: () => RemediationTask | null) {
  await page.route("**/api/session", (request) => request.fulfill({ json: access }));
  await page.route("**/api/checks", (request) => request.fulfill({ json: { access, checks: [check] } }));
  await page.route(`**/api/checks/${check.id}/review`, (request) => {
    const response: ReviewResponse = {
      ...access, checkId: check.id, evidenceRevisionDigest: digest, evidence: check, disposition: "pending_review",
      currentDisposition: null, dispositionHistory: [], followUps: [],
    };
    return request.fulfill({ json: response });
  });
  await page.route(new RegExp(`/api/checks/${check.id}/exceptions(?:\\?|$)`), (request) => request.fulfill({ json: {
    access, checkId: check.id, evidenceRevisionDigest: digest, eligible: true, exception: null,
  } }));
  await page.route("**/api/remediations/github*", (request) => request.fulfill({ status: 404 }));
  await page.route("**/api/connectors/github/schedule*", (request) => request.fulfill({ status: 404 }));
  await page.route("**/api/workspace/members?*", (request) => {
    expect(new URL(request.request().url()).searchParams.get("role")).toBe("operator");
    return request.fulfill({ json: { access, memberIds: [owner.id], nextAfter: null } });
  });
  await page.route(tasksPath, (request) => {
    if (request.request().method() !== "GET") return request.fallback();
    expect(new URL(request.request().url()).searchParams.get("checkId")).toBe(check.id);
    const current = read();
    return request.fulfill({ json: { workspaceId: access.workspaceId, memberId: access.memberId,
      tasks: current ? [current] : [], nextBefore: null } });
  });
}

function section(page: Page) {
  return page.getByRole("region", { name: "Remediation", exact: true });
}

async function expectAccessibleAndContained(page: Page) {
  const scan = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"]).analyze();
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
}

test("an operator assigns an owner and a due date to a failed connector check", async ({ page }) => {
  let current: RemediationTask | null = null;
  await workspace(page, operator, () => current);
  const writes: unknown[] = [];
  await page.route("**/api/remediations", (request) => {
    if (request.request().method() !== "POST") return request.fallback();
    writes.push(request.request().postDataJSON());
    current = task;
    return request.fulfill({ json: task });
  });
  await page.goto(route);
  const remediation = section(page);
  await expect(remediation.getByText("No one owns the fix yet. Assign an owner and a due date.")).toBeVisible();
  await remediation.getByRole("button", { name: "Assign owner", exact: true }).press("Enter");

  const drawer = page.getByRole("dialog", { name: "Assign owner" });
  await expect(drawer.getByText("Choose an owner.", { exact: true })).toBeVisible();
  await drawer.getByRole("combobox", { name: /^Owner/ }).click();
  await page.getByRole("option", { name: owner.id, exact: true }).click();
  await expect(drawer.getByText("Choose a due date.", { exact: true })).toBeVisible();
  const due = drawer.getByRole("combobox", { name: /^Due date/ });
  await due.fill("2037-01-15");
  await due.press("Tab");
  await expect(due).toHaveValue("15 Jan 2037");
  await expectAccessibleAndContained(page);
  await drawer.getByRole("button", { name: "Assign owner", exact: true }).click();

  await expect(drawer).toHaveCount(0);
  await expect(remediation.getByRole("button", { name: "Assign owner", exact: true })).toHaveCount(0);
  await expect(remediation.getByRole("button", { name: "Change owner", exact: true })).toBeFocused();
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({ workspaceId: operator.workspaceId, memberId: operator.memberId, checkId: check.id,
    ownerMemberId: owner.id, dueOn: "2037-01-15" });
  await expect(remediation.getByText("Open", { exact: true })).toBeVisible();
  await expect(remediation.getByText(owner.displayName, { exact: true })).toBeVisible();
  await expect(remediation.locator(".connector-remediation-facts time[datetime='2037-01-15']")).toHaveText("15 Jan 2037");
  await expect(remediation.getByText("No later complete passing run yet")).toBeVisible();
  await expect(remediation.getByRole("button", { name: "Record passing run", exact: true })).toBeDisabled();
});

test("the due date stays fixed when the owner changes", async ({ page }) => {
  await workspace(page, operator, () => task);
  await page.goto(route);
  await section(page).getByRole("button", { name: "Change owner", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Change owner" });
  await expect(drawer.getByText("fixed when the task was recorded")).toBeVisible();
  await expect(drawer.getByRole("combobox", { name: /^Due date/ })).toHaveCount(0);
  await expectAccessibleAndContained(page);
});

test("an operator closes the task with the later complete passing run the server found", async ({ page }) => {
  const candidate = { checkId: `google-directory-2sv-${"9b1d3e55".repeat(8)}`, checkedAt: "2026-12-03T08:00:00Z" };
  let current: RemediationTask = { ...task, proofCandidate: candidate };
  await workspace(page, operator, () => current);
  const proofs: unknown[] = [];
  await page.route(`**/api/remediations/${task.id}/proof`, (request) => {
    proofs.push(request.request().postDataJSON());
    current = { ...task, status: "verified", proofCheckId: candidate.checkId, proofCheckedAt: candidate.checkedAt,
      verifiedAt: "2026-12-03T08:05:00Z", verifiedBy: { id: operator.memberId, displayName: "Ada Operator", active: true } };
    return request.fulfill({ json: current });
  });
  await page.goto(route);
  const remediation = section(page);
  await expect(remediation.getByText("A later complete run passed")).toBeVisible();
  await remediation.getByRole("button", { name: "Record passing run", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Record passing run" });
  await expect(drawer.locator(`time[datetime='${candidate.checkedAt}']`)).toBeVisible();
  await expectAccessibleAndContained(page);
  await drawer.getByRole("button", { name: "Record run", exact: true }).click();

  await expect(drawer).toHaveCount(0);
  expect(proofs).toEqual([{ workspaceId: operator.workspaceId, memberId: operator.memberId, proofCheckId: candidate.checkId }]);
  await expect(remediation.getByText("Closed by a passing run", { exact: true })).toBeVisible();
  await expect(remediation.getByRole("button")).toHaveCount(0);
});

test("a task whose owner left has no owner and an overdue task says so", async ({ page }) => {
  await workspace(page, operator, () => ({ ...task, owner: null, unowned: true, dueOn: "2026-11-20", overdue: true }));
  await page.goto(route);
  const remediation = section(page);
  await expect(remediation.getByText("No owner", { exact: true })).toBeVisible();
  await expect(remediation.getByText(/Overdue/)).toBeVisible();
  await expect(remediation.getByRole("button", { name: "Change owner", exact: true })).toBeVisible();
  await expectAccessibleAndContained(page);
});

test("a task whose owner is no longer an operator needs a new owner", async ({ page }) => {
  await workspace(page, operator, () => ({ ...task, owner: { ...owner, active: false }, unowned: true }));
  await page.goto(route);
  const remediation = section(page);
  await expect(remediation.getByText(owner.displayName, { exact: true })).toBeVisible();
  await expect(remediation.getByText("Needs a new owner", { exact: true })).toBeVisible();
  await expectAccessibleAndContained(page);
});

test("a reviewer sees no connector remediation actions", async ({ page }) => {
  const reads: string[] = [];
  await workspace(page, reviewer, () => task);
  page.on("request", (request) => {
    if (new URL(request.url()).pathname === "/api/remediations") reads.push(request.method());
  });
  await page.goto(route);
  await expect(page.getByRole("article", { name: check.title, exact: true })).toBeVisible();
  await expect(section(page)).toHaveCount(0);
  await expect(page.getByRole("button", { name: /Assign owner|Change owner|Record passing run/ })).toHaveCount(0);
  expect(reads).toEqual([]);
});
