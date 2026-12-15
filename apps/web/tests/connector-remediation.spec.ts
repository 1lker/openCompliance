import { expect, test, type Page } from "@playwright/test";
import type { Check, WorkspaceAccess } from "../src/api";
import type { ReviewResponse } from "../src/auditor-review/types";
import type { DueDateDefaults, RemediationTask } from "../src/connector-remediation/transport";
import { TEXT_MAX } from "../src/shared/limits";
import { routeChecks } from "./support/checkRoutes";
import { chosenPerson } from "./support/personPicker";
import { notifications } from "./support/toast";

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
const assigner = { id: operator.memberId, displayName: "Ada Operator", active: true };
const task: RemediationTask = {
  id: "41", sourceKind: "connector_check", sourceId: check.id, checkId: check.id, title: check.title,
  targetName: check.repository, provider: "google_workspace", failedAt: check.checkedAt, owner, unowned: false,
  severity: "high", defaultDueOn: "2027-01-01", dueOn: "2037-01-15", dueReason: "The supplier ships the fix next year.",
  overdue: false, status: "open", closedBy: null, proofCheckId: null, proofCheckedAt: null,
  fixDocument: null, fixedAt: null, fixedBy: null, selfVerified: false, fixerMayVerify: false, closureNote: null, vendor: null,
  verifiedAt: null, verifiedBy: null,
  history: [{ kind: "assigned", actor: assigner, owner, recordedAt: "2026-12-02T09:30:00Z", severity: "high",
    defaultDueOn: "2027-01-01", dueOn: "2037-01-15", dueReason: "The supplier ships the fix next year." }],
};
// The server's defaults for this check: counted from the failed run on 2 Dec 2026.
const dueDates: DueDateDefaults = {
  discoveredOn: "2026-12-02", today: "2026-12-04",
  defaults: [
    { severity: "critical", dueOn: "2027-01-01" }, { severity: "high", dueOn: "2027-01-01" },
    { severity: "medium", dueOn: "2027-03-02" }, { severity: "low", dueOn: "2027-05-31" },
  ],
};
const route = `/?view=evidence&check=${check.id}`;
const tasksPath = /\/api\/remediations(?:\?|$)/;

async function workspace(
  page: Page, access: WorkspaceAccess, read: () => RemediationTask | null, defaults: DueDateDefaults = dueDates,
) {
  await page.route("**/api/remediations/due-dates?*", (request) => {
    const query = new URL(request.request().url()).searchParams;
    expect([query.get("sourceKind"), query.get("sourceId")]).toEqual(["connector_check", check.id]);
    return request.fulfill({ json: defaults });
  });
  await page.route("**/api/session", (request) => request.fulfill({ json: access }));
  await routeChecks(page, (request) => request.fulfill({ json: { access, checks: [check] } }));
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
  await page.route("**/api/workspace/readiness/evidence-requests*", (request) => request.fulfill({ status: 404 }));
  await page.route("**/api/workspace/members?*", (request) => {
    expect(new URL(request.request().url()).searchParams.get("role")).toBe("operator");
    return request.fulfill({
      json: {
        access,
        memberIds: [owner.id, assigner.id],
        members: [
          { memberId: owner.id, displayName: owner.displayName },
          { memberId: assigner.id, displayName: assigner.displayName },
        ],
        nextAfter: null,
      },
    });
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

test("an operator assigns an owner, a severity and a different due date with a reason", async ({ page }) => {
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
  await remediation.getByRole("button", { name: "Assign owner", exact: true }).press("Enter");

  const drawer = page.getByRole("dialog", { name: "Assign owner" });
  await drawer.getByRole("combobox", { name: /^Owner/ }).click();
  await expect(page.getByRole("option", { name: owner.id })).toHaveCount(0);
  await page.getByRole("option", { name: new RegExp(`^${owner.displayName}`) }).click();
  await expect(chosenPerson(drawer, "Owner")).toHaveText(owner.displayName);
  await drawer.getByRole("radio", { name: /^High/ }).check();
  await expect(drawer.locator("time[datetime='2027-01-01']").first()).toBeVisible();
  await expect(drawer.getByRole("textbox", { name: /^Reason for a different date/ })).toHaveCount(0);
  const due = drawer.getByRole("combobox", { name: /^Due date/ });
  await due.fill("2037-01-15");
  await due.press("Tab");
  await expect(drawer.getByRole("button", { name: "Assign owner", exact: true })).toBeDisabled();
  await drawer.getByRole("textbox", { name: /^Reason for a different date/ }).fill(task.dueReason!);
  await drawer.getByRole("button", { name: "Assign owner", exact: true }).click();

  await expect(drawer).toHaveCount(0);
  await expect(remediation.getByRole("heading", { name: "Remediation" })).toBeFocused();
  expect(writes).toEqual([{ workspaceId: operator.workspaceId, memberId: operator.memberId, requestId: expect.any(String),
    sourceKind: "connector_check", sourceId: check.id, ownerMemberId: owner.id, severity: "high", dueOn: "2037-01-15",
    dueReason: task.dueReason }]);
  await expect(remediation.locator("time[datetime='2037-01-15']").first()).toBeVisible();
  await expect(remediation.getByText("High", { exact: true })).toBeVisible();
  await expect(remediation.getByText(task.dueReason!, { exact: false })).toBeVisible();
  await expect(remediation.getByRole("link")).toHaveCount(0);
  await expect(remediation.getByRole("button", { name: /passing run/i })).toHaveCount(0);
});

test("a reason longer than the text limit is refused on its field before anything is sent", async ({ page }) => {
  let current: RemediationTask | null = null;
  await workspace(page, operator, () => current);
  const writes: Record<string, unknown>[] = [];
  await page.route("**/api/remediations", (request) => {
    if (request.request().method() !== "POST") return request.fallback();
    writes.push(request.request().postDataJSON());
    current = task;
    return request.fulfill({ json: task });
  });
  await page.goto(route);
  await section(page).getByRole("button", { name: "Assign owner", exact: true }).press("Enter");
  const drawer = page.getByRole("dialog", { name: "Assign owner" });
  await drawer.getByRole("combobox", { name: /^Owner/ }).click();
  await page.getByRole("option", { name: new RegExp(`^${owner.displayName}`) }).click();
  await drawer.getByRole("radio", { name: /^High/ }).check();
  const due = drawer.getByRole("combobox", { name: /^Due date/ });
  await due.fill("2037-01-15");
  await due.press("Tab");
  const reason = drawer.getByRole("textbox", { name: /^Reason for a different date/ });
  const assign = drawer.getByRole("button", { name: "Assign owner", exact: true });

  // The text area's counter does not stop typing, so the save is where the limit holds.
  await reason.fill("r".repeat(TEXT_MAX + 1));
  await expect(assign).toBeEnabled();
  await assign.click();
  await expect(reason).toHaveAttribute("aria-invalid", "true");
  await expect(reason).toBeFocused();
  expect(writes).toEqual([]);

  await reason.fill("r".repeat(TEXT_MAX));
  await expect(reason).not.toHaveAttribute("aria-invalid", "true");
  await assign.click();
  await expect.poll(() => writes.length).toBe(1);
  expect(writes[0]).toMatchObject({ ownerMemberId: owner.id, dueOn: "2037-01-15", dueReason: "r".repeat(TEXT_MAX) });
  await expect(drawer).toHaveCount(0);
});

test("the severity's default due date is pre-filled and saved without a reason", async ({ page }) => {
  let current: RemediationTask | null = null;
  const medium: RemediationTask = { ...task, severity: "medium", defaultDueOn: "2027-03-02", dueOn: "2027-03-02", dueReason: null };
  await workspace(page, operator, () => current);
  const writes: unknown[] = [];
  await page.route("**/api/remediations", (request) => {
    if (request.request().method() !== "POST") return request.fallback();
    writes.push(request.request().postDataJSON());
    current = medium;
    return request.fulfill({ json: medium });
  });
  await page.goto(route);
  await section(page).getByRole("button", { name: "Assign owner", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Assign owner" });
  await drawer.getByRole("combobox", { name: /^Owner/ }).click();
  await page.getByRole("option", { name: new RegExp(`^${owner.displayName}`) }).click();
  await drawer.getByRole("radio", { name: /^Medium/ }).check();
  await expect(drawer.getByRole("textbox", { name: /^Reason for a different date/ })).toHaveCount(0);
  await drawer.getByRole("button", { name: "Assign owner", exact: true }).click();
  await expect(drawer).toHaveCount(0);
  expect(writes).toEqual([expect.objectContaining({ severity: "medium", dueOn: "2027-03-02" })]);
  expect(writes[0]).not.toHaveProperty("dueReason");
});

test("a default due date that has passed is shown, not pre-filled", async ({ page }) => {
  await workspace(page, operator, () => null, { ...dueDates, today: "2027-02-01" });
  await page.goto(route);
  await section(page).getByRole("button", { name: "Assign owner", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Assign owner" });
  await drawer.getByRole("combobox", { name: /^Owner/ }).click();
  await page.getByRole("option", { name: new RegExp(`^${owner.displayName}`) }).click();
  await drawer.getByRole("radio", { name: /^Critical/ }).check();
  await expect(drawer.getByText(/has passed/)).toBeVisible();
  await expect(drawer.getByText("Choose a due date.")).toBeVisible();
});

test("a later failing run of the same subject shows the open task, and changing the owner keeps its due date", async ({ page }) => {
  const earlierRun = `google-directory-2sv-${"1a2b3c4d".repeat(8)}`;
  const subjectTask = { ...task, checkId: earlierRun, sourceId: earlierRun, failedAt: "2026-11-30T09:00:00Z" };
  await workspace(page, operator, () => subjectTask);
  const writes: unknown[] = [];
  await page.route("**/api/remediations", (request) => {
    if (request.request().method() !== "POST") return request.fallback();
    writes.push(request.request().postDataJSON());
    return request.fulfill({ json: subjectTask });
  });
  await page.goto(route);
  const remediation = section(page);
  await expect(remediation.getByRole("button", { name: "Assign owner", exact: true })).toHaveCount(0);
  await expect(remediation.locator(`time[datetime='${subjectTask.failedAt}']`)).toBeVisible();
  await expect(remediation.getByRole("listitem")).toHaveCount(subjectTask.history.length);

  await expect(remediation.getByRole("button", { name: "Change owner", exact: true })).toHaveCount(0);
  await remediation.getByRole("combobox", { name: `Owner: ${owner.displayName}` }).click();
  await page.getByRole("option", { name: new RegExp(`^${assigner.displayName}`) }).click();
  await expect.poll(() => writes.length).toBe(1);
  expect(writes).toEqual([{ workspaceId: operator.workspaceId, memberId: operator.memberId, requestId: expect.any(String),
    sourceKind: "connector_check", sourceId: check.id, ownerMemberId: assigner.id, severity: "high" }]);
});

test("an owner change a member handover wrote reads as handed over from the former owner, with the reason given", async ({ page }) => {
  const successor = { id: "operator-successor", displayName: "Lena Fischer", active: true };
  const handedOver: RemediationTask = {
    ...task, owner: successor,
    history: [...task.history, { kind: "assigned", actor: assigner, owner: successor, recordedAt: "2026-12-10T09:00:00Z",
      handover: { reason: "Priya Shah is leaving; Lena Fischer takes over her open work.", from: owner } }],
  };
  await workspace(page, operator, () => handedOver);
  await page.goto(route);
  const history = section(page).getByRole("list", { name: "Task history" });
  const items = history.getByRole("listitem");
  await expect(items).toHaveCount(2);
  await expect(items.nth(0)).toContainText("Owner changed");
  await expect(items.nth(0)).toContainText("Handed over from Priya Shah to Lena Fischer");
  await expect(items.nth(0)).toContainText("Priya Shah is leaving; Lena Fischer takes over her open work.");
  await expect(items.nth(1)).toContainText("Assigned to Priya Shah");
  await expect(items.nth(1)).not.toContainText("Handed over");
});

test("a task fixed by a later complete passing run reads as verified, linked to that run, with no action", async ({ page }) => {
  const proofCheckId = `google-directory-2sv-${"9b1d3e55".repeat(8)}`;
  const verified: RemediationTask = { ...task, checkId: `google-directory-2sv-${"1a2b3c4d".repeat(8)}`, status: "verified",
    closedBy: "run", proofCheckId, proofCheckedAt: "2026-12-03T08:00:00Z", verifiedAt: "2026-12-03T08:00:00Z",
    history: [...task.history, { kind: "verified", actor: null, owner: null, recordedAt: "2026-12-03T08:00:00Z" }] };
  await workspace(page, operator, () => verified);
  const writes: string[] = [];
  page.on("request", (request) => {
    if (request.method() === "POST" && new URL(request.url()).pathname.startsWith("/api/remediations")) writes.push(request.url());
  });
  await page.goto(route);
  const remediation = section(page);
  await expect(remediation.getByRole("link")).toHaveAttribute("href", `/evidence?check=${proofCheckId}`);
  await expect(remediation.locator(`time[datetime='${verified.proofCheckedAt}']`).first()).toBeVisible();
  await expect(remediation.getByRole("button")).toHaveCount(0);
  await expect(remediation.getByText(/Overdue/)).toHaveCount(0);
  await expect(remediation.getByRole("listitem")).toHaveCount(2);
  expect(writes).toEqual([]);
});

test("a task whose owner left has no owner and an overdue task says so", async ({ page }) => {
  await workspace(page, operator, () => ({ ...task, owner: null, unowned: true, dueOn: "2026-11-20", overdue: true }));
  await page.goto(route);
  const remediation = section(page);
  const ownerSlot = remediation.getByRole("term").filter({ hasText: /^Owner$/ }).locator("+ dd");
  await expect(ownerSlot.getByText("No owner", { exact: true })).toBeVisible();
  await expect(ownerSlot).not.toContainText(owner.displayName);
  await expect(remediation.getByRole("list", { name: "Task history" })).toContainText(owner.displayName);
  await expect(remediation.locator("time[datetime='2026-11-20']").first()).toBeVisible();
  await expect(remediation.getByRole("combobox", { name: "Owner: No owner" })).toBeVisible();
});

test("an open connector task with no owner reads No owner in the owner slot and keeps the former owner in history", async ({ page }) => {
  let current: RemediationTask = { ...task, owner: { ...owner, active: true }, unowned: true };
  await workspace(page, operator, () => current);
  await page.goto(route);
  const remediation = section(page);
  const ownerSlot = remediation.getByRole("term").filter({ hasText: /^Owner$/ }).locator("+ dd");
  const historyList = remediation.getByRole("list", { name: "Task history" });

  // Former owner lost the operator role: owner slot reads No owner; former owner stays only in history.
  await expect(ownerSlot.getByText("No owner", { exact: true })).toBeVisible();
  await expect(ownerSlot).not.toContainText(owner.displayName);
  await expect(remediation.getByText(/Needs a new owner|No longer an operator|Left the workspace/)).toHaveCount(0);
  await expect(remediation.locator('[data-status-tone="error"]')).toHaveCount(0);
  await expect(historyList).toContainText(owner.displayName);

  // Former owner left the workspace: same No owner display in the owner slot, former owner only in history.
  current = { ...task, owner: { ...owner, active: false }, unowned: true };
  await page.reload();
  await expect(ownerSlot.getByText("No owner", { exact: true })).toBeVisible();
  await expect(ownerSlot).not.toContainText(owner.displayName);
  await expect(remediation.getByText(/Needs a new owner|No longer an operator|Left the workspace/)).toHaveCount(0);
  await expect(historyList).toContainText(owner.displayName);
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
  await expect(page.getByRole("button", { name: /Assign owner|Change owner/ })).toHaveCount(0);
  expect(reads).toEqual([]);
});

const complianceManager: WorkspaceAccess = {
  ...operator, presets: ["compliance_manager"],
  capabilities: [{ capability: "program_management", reach: "workspace" }, { capability: "contribution", reach: "workspace" }],
};
const controlOwner: WorkspaceAccess = {
  ...operator, memberId: "operator-control-owner", presets: ["control_owner"],
  capabilities: [{ capability: "contribution", reach: "own_controls" }],
};
const contributor: WorkspaceAccess = {
  ...operator, memberId: "operator-contributor", presets: ["contributor"],
  capabilities: [{ capability: "contribution", reach: "assigned_work" }],
};
const verifier = { id: complianceManager.memberId, displayName: "Mia Chen", active: true };

/** A review disposition's task on the check whose assignee recorded the fix document, waiting for verification. */
function fixedTask(): RemediationTask {
  const fixedAt = new Date(Date.now() - 3 * 60 * 60 * 1000).toISOString();
  return {
    ...task, id: "51", sourceKind: "review_disposition", status: "fixed", fixedAt, fixedBy: owner,
    fixDocument: { id: "81", version: 1, title: "Super admin enforcement settings" },
    history: [...task.history, { kind: "fixed", actor: owner, owner: null, recordedAt: fixedAt }],
  };
}

test("program management verifies a fixed task's fix on the check, which closes it naming the verifier", async ({ page }) => {
  let current = fixedTask();
  await workspace(page, complianceManager, () => current);
  const verifications: unknown[] = [];
  await page.route("**/api/remediations/51/verify", (request) => {
    verifications.push(request.request().postDataJSON());
    current = { ...current, status: "verified", closedBy: "evidence", verifiedAt: new Date().toISOString(), verifiedBy: verifier,
      history: [...current.history, { kind: "verified", actor: verifier, owner: null, recordedAt: new Date().toISOString() }] };
    return request.fulfill({ json: current });
  });
  await page.goto(route);
  const remediation = section(page);
  await expect(remediation.locator(`time[datetime="${current.fixedAt}"]`).first()).toBeVisible();
  await expect(remediation.getByRole("button", { name: "Change owner", exact: true })).toHaveCount(0);
  await remediation.getByRole("button", { name: "Verify fix", exact: true }).click();

  await expect(remediation.getByRole("button", { name: "Verify fix", exact: true })).toHaveCount(0);
  await expect(remediation.getByText(verifier.displayName, { exact: true }).first()).toBeVisible();
  expect(verifications).toEqual([{ workspaceId: complianceManager.workspaceId, memberId: complianceManager.memberId }]);
});

test("only program management is offered to verify a fixed task's fix on the check", async ({ page }) => {
  for (const [access, offered] of [[contributor, 0], [controlOwner, 0], [complianceManager, 1]] as const) {
    await page.unrouteAll();
    await workspace(page, access, fixedTask);
    await page.goto(route);
    const remediation = section(page);
    await expect(remediation.getByText(owner.displayName, { exact: true }).first(), access.memberId).toBeVisible();
    await expect(remediation.getByRole("button", { name: "Verify fix", exact: true }), access.memberId).toHaveCount(offered);
  }
});

test("a fixed task names its fix and fixer, and a fixer whose owner role ended needs no new owner", async ({ page }) => {
  await workspace(page, complianceManager, () => ({ ...fixedTask(), owner: { ...owner, active: true }, unowned: true }));
  await page.goto(route);
  const remediation = section(page);
  await expect(remediation.getByRole("button", { name: "Verify fix", exact: true })).toBeVisible();
  await expect(remediation.getByRole("link", { name: "Super admin enforcement settings", exact: true }))
    .toHaveAttribute("href", /document=81/);
  await expect(remediation.getByText(owner.displayName, { exact: true }).first()).toBeVisible();
  await expect(remediation.locator('[data-status-form="attention"]', { hasText: "Needs a new owner" })).toHaveCount(0);
  await expect(remediation.getByRole("button", { name: "Change owner", exact: true })).toHaveCount(0);
});

test("a fixer verifies their own fix only when no other member manages the program, and the task says so", async ({ page }) => {
  const own = (fixerMayVerify: boolean): RemediationTask => ({
    ...fixedTask(), fixedBy: verifier, fixerMayVerify,
    history: [...task.history, { kind: "fixed", actor: verifier, owner: null, recordedAt: fixedTask().fixedAt! }],
  });
  await workspace(page, complianceManager, () => own(false));
  await page.goto(route);
  await expect(section(page).getByText(verifier.displayName, { exact: true }).first()).toBeVisible();
  await expect(section(page).getByRole("button", { name: "Verify fix", exact: true })).toHaveCount(0);

  let current = own(true);
  await page.unrouteAll();
  await workspace(page, complianceManager, () => current);
  await page.route("**/api/remediations/51/verify", (request) => {
    current = { ...current, status: "verified", closedBy: "evidence", verifiedAt: new Date().toISOString(), verifiedBy: verifier,
      selfVerified: true };
    return request.fulfill({ json: current });
  });
  await page.goto(route);
  await section(page).getByRole("button", { name: "Verify fix", exact: true }).click();
  await expect(section(page).getByText("Self-verified", { exact: false }).first()).toBeVisible();
  await expect(section(page).getByRole("button", { name: "Verify fix", exact: true })).toHaveCount(0);
});

test("a verification that fails, finds the task changed, or is refused on the check recovers", async ({ page }) => {
  let current = fixedTask();
  let reads = 0;
  let sessions = 0;
  await workspace(page, complianceManager, () => { reads += 1; return current; });
  await page.route("**/api/session", (request) => { sessions += 1; return request.fulfill({ json: complianceManager }); });
  const answers = [500, 409, 403];
  await page.route("**/api/remediations/51/verify", (request) => {
    const status = answers.shift() ?? 200;
    if (status === 409) current = { ...current, status: "verified", closedBy: "evidence", verifiedAt: new Date().toISOString(),
      verifiedBy: { id: "operator-other", displayName: "Omar Reyes", active: true } };
    if (status !== 200) return request.fulfill({ status, json: { error: status === 409 ? "remediation_not_fixed" : "failed" } });
    return request.fulfill({ json: current });
  });
  await page.goto(route);
  const remediation = section(page);
  const verify = remediation.getByRole("button", { name: "Verify fix", exact: true });

  // A failure leaves the fix to verify again.
  await verify.click();
  await expect(notifications(page).getByRole("button", { name: "Dismiss notification" })).toHaveCount(1);
  await expect(verify).toBeEnabled();
  // Someone else verified it meanwhile: the task is read again and offers nothing.
  const before = reads;
  await verify.click();
  await expect.poll(() => reads).toBeGreaterThan(before);
  await expect(remediation.getByText("Omar Reyes", { exact: true }).first()).toBeVisible();
  await expect(verify).toHaveCount(0);

  // A refusal reads the session again.
  current = fixedTask();
  await page.reload();
  const seen = sessions;
  await section(page).getByRole("button", { name: "Verify fix", exact: true }).click();
  await expect.poll(() => sessions).toBeGreaterThan(seen);
});

test("a remediation closed with a token-uploaded fix document names the token, and malformed uploadedThrough fails the read", async ({ page }) => {
  const closedByToken: RemediationTask = {
    ...fixedTask(),
    status: "verified",
    closedBy: "evidence",
    fixDocument: { id: "88", version: 1, title: "MFA rollout proof", uploadedThrough: "Remediation uploader" },
    verifiedAt: "2026-12-03T10:00:00Z",
    verifiedBy: assigner,
  };
  await workspace(page, operator, () => closedByToken);
  await page.goto(route);
  const remediation = section(page);
  await expect(remediation).toContainText("MFA rollout proof");
  await expect(remediation).toContainText("Remediation uploader");

  const closedByMember: RemediationTask = {
    ...closedByToken,
    fixDocument: { id: "89", version: 1, title: "Manual MFA proof" },
  };
  await workspace(page, operator, () => closedByMember);
  await page.reload();
  const memberSection = section(page);
  await expect(memberSection).toContainText("Manual MFA proof");
  await expect(memberSection).not.toContainText(/API token/);

  const malformed = {
    ...closedByToken,
    fixDocument: { id: "90", version: 1, title: "Broken proof", uploadedThrough: "   " },
  } as unknown as RemediationTask;
  await workspace(page, operator, () => malformed);
  await page.reload();
  await expect(section(page).getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
});

test("a check disposition remediation task with a returned history entry renders its returned fix and reason on Evidence", async ({ page }) => {
  const reason = "The screenshot cuts off the super admin policy toggle.";
  const returnedDoc = { id: "81", version: 1, title: "Initial 2SV enforcement screenshot" };
  const replacementDoc = { id: "82", version: 1, title: "Full 2SV policy export" };
  const openAfterReturn = {
    ...task,
    id: "51",
    sourceKind: "review_disposition",
    status: "open",
    fixDocument: null,
    fixedAt: null,
    fixedBy: null,
    history: [
      { kind: "assigned", actor: verifier, owner, recordedAt: "2026-12-02T09:30:00Z", severity: "high" },
      { kind: "fixed", actor: owner, owner: null, recordedAt: "2026-12-03T10:00:00Z", fixDocument: returnedDoc },
      { kind: "returned", actor: verifier, owner: null, recordedAt: "2026-12-03T11:15:00Z", fixDocument: returnedDoc, note: reason },
    ],
  } as unknown as RemediationTask;

  await workspace(page, complianceManager, () => openAfterReturn);
  await page.goto(route);

  const remediation = section(page);
  const historyList = remediation.getByRole("list", { name: "Task history" });
  await expect(historyList).toBeVisible();
  await expect(remediation.getByRole("alert")).toHaveCount(0);
  await expect(historyList).toContainText("Fix sent back");
  await expect(historyList).toContainText(verifier.displayName);
  await expect(historyList).toContainText(reason);
  await expect(historyList.getByRole("link", { name: returnedDoc.title, exact: true }).first())
    .toHaveAttribute("href", /document=81/);

  // A later replacement fix still preserves the earlier returned entry in task history.
  const refixed = {
    ...openAfterReturn,
    status: "fixed",
    fixDocument: replacementDoc,
    fixedAt: "2026-12-04T09:00:00Z",
    fixedBy: owner,
    history: [
      ...(openAfterReturn.history as unknown[]),
      { kind: "fixed", actor: owner, owner: null, recordedAt: "2026-12-04T09:00:00Z", fixDocument: replacementDoc },
    ],
  } as unknown as RemediationTask;
  await page.unrouteAll();
  await workspace(page, complianceManager, () => refixed);
  await page.reload();

  const updatedSection = section(page);
  await expect(updatedSection.getByRole("alert")).toHaveCount(0);
  const updatedHistory = updatedSection.getByRole("list", { name: "Task history" });
  await expect(updatedHistory).toContainText("Fix sent back");
  await expect(updatedHistory).toContainText(reason);
  await expect(updatedHistory.getByRole("link", { name: replacementDoc.title, exact: true }))
    .toHaveAttribute("href", /document=82/);
});

test("program management can send back a check disposition fix from Evidence and preserve the returned entry", async ({ page }) => {
  const initialDoc = { id: "81", version: 1, title: "Super admin enforcement settings" };
  let current = {
    ...fixedTask(),
    history: [
      { kind: "assigned", actor: verifier, owner, recordedAt: "2026-12-02T09:30:00Z", severity: "high" },
      { kind: "fixed", actor: owner, owner: null, recordedAt: "2026-12-03T10:00:00Z", fixDocument: initialDoc },
    ],
  } as unknown as RemediationTask;
  const sentBack: unknown[] = [];

  await workspace(page, complianceManager, () => current);
  await page.route("**/api/remediations/51/send-back", (request) => {
    const body = request.request().postDataJSON() as { workspaceId: string; memberId: string; reason: string };
    sentBack.push(body);
    current = {
      ...current,
      status: "open",
      fixDocument: null,
      fixedAt: null,
      fixedBy: null,
      history: [
        ...(current.history as unknown[]),
        { kind: "returned", actor: verifier, owner: null, recordedAt: "2026-12-04T10:30:00Z", fixDocument: initialDoc, note: body.reason },
      ],
    } as unknown as RemediationTask;
    return request.fulfill({ json: current });
  });

  await page.goto(route);
  const remediation = section(page);
  await remediation.getByRole("button", { name: "Send back", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Send fix back" });
  await expect(dialog).toBeVisible();

  const reasonField = dialog.getByLabel("Reason");
  await reasonField.focus();
  await reasonField.blur();
  await expect(reasonField).toHaveAttribute("aria-invalid", "true");

  const reason = "Attach the tenant-wide 2SV enforcement export rather than one account.";
  await reasonField.fill(reason);
  await dialog.getByRole("button", { name: "Send back", exact: true }).click();

  await expect(dialog).toHaveCount(0);
  expect(sentBack).toEqual([{
    workspaceId: complianceManager.workspaceId,
    memberId: complianceManager.memberId,
    reason,
  }]);
  const historyList = remediation.getByRole("list", { name: "Task history" });
  await expect(historyList).toContainText("Fix sent back");
  await expect(historyList).toContainText(reason);
  await expect(historyList.getByRole("link", { name: initialDoc.title, exact: true }).first())
    .toHaveAttribute("href", /document=81/);
  await expect(remediation.getByRole("button", { name: "Send back", exact: true })).toHaveCount(0);
});

test("a connector task closed without proof decodes cleanly, reads as Closed without Due, and is not picked ahead of a newer verified task", async ({ page }) => {
  const disconnectedAt = "2026-12-03T10:00:00Z";
  const closedAt = "2026-12-03T11:00:00Z";
  const closureNote = "Google Workspace disconnected; settled without proof.";
  const closedTask: RemediationTask = {
    ...task,
    id: "61",
    connectorDisconnected: true,
    connectorDisconnectedAt: disconnectedAt,
    closedConnectorDisconnectedAt: disconnectedAt,
    status: "closed_without_proof",
    closedBy: "without_proof",
    closureNote,
    verifiedAt: closedAt,
    verifiedBy: assigner,
    history: [
      ...task.history,
      { kind: "closed_without_proof", actor: assigner, owner: null, recordedAt: closedAt, note: closureNote },
    ],
  };

  await workspace(page, operator, () => closedTask);
  await page.goto(route);

  const remediation = section(page);
  await expect(remediation.getByRole("alert")).toHaveCount(0);
  await expect(remediation.getByText("Closed", { exact: true })).toBeVisible();
  await expect(remediation.getByText("Due", { exact: true })).toHaveCount(0);
  await expect(remediation.getByRole("button", { name: "Assign owner", exact: true })).toHaveCount(0);
  await expect(remediation.getByRole("button", { name: "Change owner", exact: true })).toHaveCount(0);
  const historyList = remediation.getByRole("list", { name: "Task history" });
  await expect(historyList).toContainText("Closed without proof");
  await expect(historyList).toContainText(closureNote);

  // When a newer verified task exists alongside an older closed_without_proof task,
  // the newer verified task is shown rather than treating closed_without_proof as open.
  const proofCheckId = `google-directory-2sv-${"7a9c1e22".repeat(8)}`;
  const newerVerified: RemediationTask = {
    ...task,
    id: "62",
    status: "verified",
    closedBy: "run",
    proofCheckId,
    proofCheckedAt: "2026-12-06T09:00:00Z",
    verifiedAt: "2026-12-06T09:00:00Z",
    verifiedBy: null,
  };
  await page.unrouteAll();
  await workspace(page, operator, () => newerVerified);
  await page.route(tasksPath, (request) => {
    if (request.request().method() !== "GET") return request.fallback();
    return request.fulfill({
      json: {
        workspaceId: operator.workspaceId,
        memberId: operator.memberId,
        tasks: [newerVerified, closedTask],
        nextBefore: null,
      },
    });
  });
  await page.reload();

  const updated = section(page);
  await expect(updated.getByRole("alert")).toHaveCount(0);
  await expect(updated.getByText("Verified", { exact: true })).toBeVisible();
  await expect(updated.getByRole("link", { name: "Later complete run passed", exact: true })).toBeVisible();
});

test("a task opened for a failing test's owner says so, and names no person as the one who opened it", async ({ page }) => {
  const automatic: RemediationTask = {
    ...task, severity: "medium", dueOn: "2027-03-02", defaultDueOn: "2027-03-02", dueReason: null, openedAutomatically: true,
    history: [{ kind: "assigned", actor: owner, owner, recordedAt: "2026-12-02T09:30:00Z", severity: "medium",
      defaultDueOn: "2027-03-02", dueOn: "2027-03-02" }],
  };
  await workspace(page, operator, () => automatic);
  await page.goto(route);
  const history = section(page).getByRole("list", { name: "Task history" });
  const items = history.getByRole("listitem");
  await expect(items).toHaveCount(1);
  await expect(items.nth(0)).toContainText("Opened when the test failed");
  await expect(items.nth(0)).toContainText("Assigned to the test's owner, Priya Shah");
  await expect(items.nth(0)).not.toContainText("Task assigned");
});
