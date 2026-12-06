import { expect, test, type Page } from "@playwright/test";
import type { Check, WorkspaceAccess } from "../src/api";
import type { ReviewResponse } from "../src/auditor-review/types";
import { routeChecks } from "./support/checkRoutes";
import { person } from "./support/people";
import { notifications } from "./support/toast";

const contributor: WorkspaceAccess = {
  workspaceId: "northwind", memberId: "cara", role: "operator", presets: ["contributor"],
  capabilities: [{ capability: "contribution", reach: "assigned_work" }],
};
const complianceManager: WorkspaceAccess = {
  workspaceId: "northwind", memberId: "mia", role: "operator", presets: ["compliance_manager"],
  capabilities: [
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
  ],
};
const cara = person("cara", "Cara Diaz");
const mia = person("mia", "Mia Chen");
const emptyGroup = { total: 0, items: [], nextCursor: null };
const refusal = { status: 403, json: { error: "role_not_allowed" } };

const check: Check = {
  id: `google-directory-2sv-${"4f9a1c07".repeat(8)}`, title: "Super admin 2-Step Verification",
  repository: "Google Workspace C03n7wnd", status: "failed", checkedAt: "2026-12-02T09:00:00Z",
  description: "Every super admin enforces 2-Step Verification.", rule: "Super admins must enforce 2-Step Verification.",
  observations: [],
  source: { provider: "google_workspace", targetName: "Google Workspace C03n7wnd", coverage: "complete",
    coverageReasons: [], health: "verified" },
};
const digest = `sha256:${"d".repeat(64)}`;

/** A review disposition's task on the check, assigned to Cara, as the API reads it in each state. */
function task(status: "open" | "fixed" | "verified") {
  const fixedAt = new Date(Date.now() - 2 * 60 * 60 * 1000).toISOString();
  const verifiedAt = new Date(Date.now() - 60 * 1000).toISOString();
  return {
    id: "61", sourceKind: "review_disposition", sourceId: check.id, checkId: check.id,
    title: "Enforce 2-Step Verification for every super admin", targetName: null, provider: null, failedAt: check.checkedAt,
    owner: cara, unowned: false, severity: "high", defaultDueOn: null, dueOn: null, dueReason: null, overdue: false, status,
    closedBy: status === "verified" ? "evidence" : null, proofCheckId: null, proofCheckedAt: null,
    fixDocument: status === "open" ? null : { id: "81", version: 1, title: "Super admin enforcement settings" },
    fixedAt: status === "open" ? null : fixedAt, fixedBy: status === "open" ? null : cara,
    closureNote: null, vendor: null,
    verifiedAt: status === "verified" ? verifiedAt : null, verifiedBy: status === "verified" ? mia : null,
    checkDetail: { result: "failed", description: check.description, observations: [] },
    history: [],
  };
}

function workQueue(access: WorkspaceAccess, items: object[]) {
  return {
    access, asOf: new Date().toISOString(), dueSoonDays: 7, asked: ["remediation_task"],
    groups: { overdue: emptyGroup, dueSoon: emptyGroup, upcoming: emptyGroup, waiting: emptyGroup,
      noDate: items.length ? { total: items.length, items, nextCursor: null } : emptyGroup },
  };
}

function queueItem(primaryAction: "open_check" | "verify_fix") {
  return {
    kind: "remediation_task", primaryAction, id: "61", parentId: null, revision: null, checkId: check.id,
    evidenceRevisionDigest: null, title: task("open").title, detail: null, dueOn: null, waitingSince: null, count: 1,
  };
}

async function signedInAs(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
}

test("program management verifies a recorded fix from My work, and the task leaves the queue", async ({ page }) => {
  let state: "fixed" | "verified" = "fixed";
  await signedInAs(page, complianceManager);
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => route.fulfill({
    json: workQueue(complianceManager, state === "fixed" ? [queueItem("verify_fix")] : []),
  }));
  await page.route(/\/api\/remediations\/61(?:\?|$)/, (route) => route.fulfill({ json: task(state) }));
  const verifications: unknown[] = [];
  await page.route("**/api/remediations/61/verify", (route) => {
    verifications.push(route.request().postDataJSON());
    state = "verified";
    return route.fulfill({ json: task("verified") });
  });

  await page.goto("/my-work");
  const row = page.getByRole("row").filter({ hasText: task("open").title });
  await row.getByRole("button", { name: "Verify fix", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: task("open").title });
  await expect(drawer.getByText(cara.displayName, { exact: true })).toBeVisible();
  await expect(drawer.getByText("Super admin enforcement settings", { exact: true })).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Record fix", exact: true })).toHaveCount(0);
  await drawer.getByRole("button", { name: "Verify fix", exact: true }).click();

  await expect(drawer).toHaveCount(0);
  await expect(notifications(page)).toContainText("Fix verified");
  await expect(page.getByRole("row").filter({ hasText: task("open").title })).toHaveCount(0);
  expect(verifications).toEqual([{ workspaceId: "northwind", memberId: "mia" }]);
});

test("a verification that finds no recorded fix reads the task again instead of staying busy", async ({ page }) => {
  let state: "open" | "fixed" = "fixed";
  let reads = 0;
  await signedInAs(page, complianceManager);
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => route.fulfill({
    json: workQueue(complianceManager, [queueItem("verify_fix")]),
  }));
  await page.route(/\/api\/remediations\/61(?:\?|$)/, (route) => {
    reads += 1;
    return route.fulfill({ json: task(state) });
  });
  let verifications = 0;
  await page.route("**/api/remediations/61/verify", (route) => {
    verifications += 1;
    state = "open";
    return route.fulfill({ status: 409, json: { error: "remediation_not_fixed" } });
  });

  await page.goto("/my-work");
  await page.getByRole("row").filter({ hasText: task("open").title }).getByRole("button", { name: "Verify fix", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: task("open").title });
  await drawer.getByRole("button", { name: "Verify fix", exact: true }).click();

  await expect.poll(() => reads).toBe(2);
  await expect(drawer.getByRole("button", { name: "Verify fix", exact: true })).toHaveCount(0);
  // Not the assignee: the open task takes no fix from them either.
  await expect(drawer.getByRole("button", { name: "Record fix", exact: true })).toHaveCount(0);
  const close = drawer.getByRole("button", { name: "Close", exact: true }).last();
  await expect(close).toBeEnabled();
  expect(verifications).toBe(1);
  await close.click();
  await expect(drawer).toHaveCount(0);
});

test("an assignee opens the full check from their task, and the check view reads nothing refused to them", async ({ page }) => {
  await signedInAs(page, contributor);
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => route.fulfill({ json: workQueue(contributor, [queueItem("open_check")]) }));
  await page.route(/\/api\/remediations\/61(?:\?|$)/, (route) => route.fulfill({ json: task("open") }));
  await routeChecks(page, (route) => route.fulfill({ json: { access: contributor, checks: [check] } }));
  await page.route(`**/api/checks/${check.id}/review`, (route) => {
    const response: ReviewResponse = {
      ...contributor, checkId: check.id, evidenceRevisionDigest: digest, evidence: check, disposition: "pending_review",
      currentDisposition: null, dispositionHistory: [], followUps: [],
    };
    return route.fulfill({ json: response });
  });
  await page.route(new RegExp(`/api/checks/${check.id}/exceptions(?:\\?|$)`), (route) => route.fulfill({ json: {
    access: contributor, checkId: check.id, evidenceRevisionDigest: digest, eligible: false, exception: null,
  } }));
  await page.route(/\/api\/remediations(?:\?|$)/, (route) => route.fulfill({ json: {
    workspaceId: contributor.workspaceId, memberId: contributor.memberId, tasks: [task("open")], nextBefore: null,
  } }));
  const refused: string[] = [];
  for (const pattern of [
    /\/api\/documents(?:[/?]|$)/, /\/api\/checks\/[^/]+\/(?:export|bundle|connector-record|drafts)(?:\?|$)/, /\/control-links(?:\?|$)/,
    /\/api\/remediations\/(?:due-dates|github)(?:\?|$)/, /\/api\/connectors\//, /\/api\/overview(?:\?|$)/,
    /\/api\/workspace\//, /\/api\/program\//,
  ]) {
    await page.route(pattern, (route) => {
      refused.push(`${route.request().method()} ${new URL(route.request().url()).pathname}`);
      return route.fulfill(refusal);
    });
  }
  const reads: string[] = [];
  page.on("request", (request) => {
    const url = new URL(request.url());
    if (url.pathname.startsWith("/api/")) reads.push(`${request.method()} ${url.pathname}`);
  });

  await page.goto("/my-work");
  await page.getByRole("button", { name: "Open task", exact: true }).click();
  await page.getByRole("dialog", { name: task("open").title }).getByRole("link", { name: "Open check", exact: true }).click();

  await expect(page).toHaveURL(new RegExp(`/evidence\\?check=${check.id}$`));
  await expect(page.getByRole("heading", { name: check.title, level: 2 })).toBeVisible();
  const remediation = page.getByRole("region", { name: "Remediation", exact: true });
  await expect(remediation.getByText(cara.displayName, { exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: /access unavailable/ })).toHaveCount(0);
  for (const action of ["Download evidence", "Assign owner", "Change owner", "Verify fix", "Propose exception"]) {
    await expect(page.getByRole("button", { name: action, exact: true }), action).toHaveCount(0);
  }
  await expect(page.getByRole("tab", { name: "Documents", exact: true })).toHaveCount(0);
  expect(reads).toEqual(expect.arrayContaining([`GET /api/checks/${check.id}`, "GET /api/check-summaries"]));

  // Documents are not theirs to read: the documents address shows them no upload and reads nothing.
  await page.goto("/evidence?section=documents");
  await expect(page.getByRole("heading", { name: /access unavailable/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Upload document", exact: true })).toHaveCount(0);
  expect(refused).toEqual([]);
});
