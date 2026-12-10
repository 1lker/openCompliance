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
  await expect(drawer.getByRole("link", { name: "Super admin enforcement settings", exact: true }))
    .toHaveAttribute("href", /document=81/);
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
  // The task as read again, not the drawer still loading it.
  await expect(drawer.getByRole("link", { name: "Open check", exact: true })).toBeVisible();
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
    access: contributor, checkId: check.id, evidenceRevisionDigest: digest, eligible: true, exception: null,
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
  const review = page.waitForResponse((response) => response.url().endsWith(`/api/checks/${check.id}/review`));
  const exceptions = page.waitForResponse((response) => new URL(response.url()).pathname === `/api/checks/${check.id}/exceptions`);
  await page.getByRole("dialog", { name: task("open").title }).getByRole("link", { name: "Open check", exact: true }).click();
  await Promise.all([review, exceptions]);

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

  // Documents are not theirs to read: the documents address is refused to their role and reads nothing.
  await page.goto("/evidence?section=documents");
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Upload document", exact: true })).toHaveCount(0);
  expect(refused).toEqual([]);
});

test("a link out of the assignee's drawer asks before it discards a chosen fix document", async ({ page }) => {
  await signedInAs(page, contributor);
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => route.fulfill({ json: workQueue(contributor, [queueItem("open_check")]) }));
  await page.route(/\/api\/remediations\/61(?:\?|$)/, (route) => route.fulfill({ json: task("open") }));
  await routeChecks(page, (route) => route.fulfill({ json: { access: contributor, checks: [check] } }));

  await page.goto("/my-work");
  await page.getByRole("button", { name: "Open task", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: task("open").title });
  await drawer.getByLabel("Document title").fill("Super admin settings");
  await drawer.getByRole("link", { name: "Open check", exact: true }).click();
  const discard = page.getByRole("alertdialog", { name: "Discard changes?" });
  await expect(discard).toBeVisible();
  await expect(page).toHaveURL(/\/my-work$/);
  await discard.getByRole("button", { name: "Keep editing", exact: true }).click();
  await expect(drawer.getByLabel("Document title")).toHaveValue("Super admin settings");

  await drawer.getByRole("link", { name: "Open check", exact: true }).click();
  await page.getByRole("alertdialog", { name: "Discard changes?" }).getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(page).toHaveURL(new RegExp(`/evidence\\?check=${check.id}$`));
  await expect(drawer).toHaveCount(0);
});

test("a verification that fails, is gone or is refused in the drawer recovers", async ({ page }) => {
  let sessions = 0;
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => { sessions += 1; return route.fulfill({ json: complianceManager }); });
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => route.fulfill({ json: workQueue(complianceManager, [queueItem("verify_fix")]) }));
  await page.route(/\/api\/remediations\/61(?:\?|$)/, (route) => route.fulfill({ json: task("fixed") }));
  const answers = [500, 200];
  await page.route("**/api/remediations/61/verify", (route) => {
    const status = answers.shift() ?? 200;
    return status === 200 ? route.fulfill({ json: task("verified") }) : route.fulfill({ status, json: { error: "failed" } });
  });

  await page.goto("/my-work");
  const row = page.getByRole("row").filter({ hasText: task("open").title });
  await row.getByRole("button", { name: "Verify fix", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: task("open").title });
  const verify = drawer.getByRole("button", { name: "Verify fix", exact: true });
  await verify.click();
  // A failure stays in the drawer and the fix can be verified again.
  await expect(drawer.getByRole("alert")).toBeVisible();
  await expect(verify).toBeEnabled();
  await verify.click();
  await expect(drawer).toHaveCount(0);
  await expect(notifications(page)).toContainText("Fix verified");

  // A task that is gone reads as unavailable; a refusal reads the session again.
  for (const status of [404, 403]) {
    await page.unroute("**/api/remediations/61/verify");
    await page.route("**/api/remediations/61/verify", (route) => route.fulfill({ status, json: { error: "refused" } }));
    await page.goto("/my-work");
    const seen = sessions;
    await page.getByRole("row").filter({ hasText: task("open").title }).getByRole("button", { name: "Verify fix", exact: true }).click();
    await page.getByRole("dialog", { name: task("open").title }).getByRole("button", { name: "Verify fix", exact: true }).click();
    if (status === 404) {
      await expect(page.getByRole("dialog").getByRole("alert")).toBeVisible();
      await expect(page.getByRole("dialog").getByRole("button", { name: "Verify fix", exact: true })).toHaveCount(0);
    } else {
      await expect.poll(() => sessions).toBeGreaterThan(seen);
    }
  }
});

test("a fixer verifies their own fix only when no other member manages the program, and it reads self-verified", async ({ page }) => {
  const own = (status: "fixed" | "verified", fixerMayVerify: boolean) => ({
    ...task(status), fixedBy: mia, fixerMayVerify, verifiedBy: status === "verified" ? mia : null, selfVerified: status === "verified",
  });
  let current = own("fixed", false);
  await signedInAs(page, complianceManager);
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => route.fulfill({ json: workQueue(complianceManager, [queueItem("verify_fix")]) }));
  await page.route(/\/api\/remediations\/61(?:\?|$)/, (route) => route.fulfill({ json: current }));
  await page.route("**/api/remediations/61/verify", (route) => {
    current = own("verified", true);
    return route.fulfill({ json: current });
  });

  await page.goto("/my-work");
  const row = page.getByRole("row").filter({ hasText: task("open").title });
  await row.getByRole("button", { name: "Verify fix", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: task("open").title });
  await expect(drawer.getByRole("link", { name: "Open check", exact: true })).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Verify fix", exact: true })).toHaveCount(0);
  await drawer.getByRole("button", { name: "Close", exact: true }).last().click();

  current = own("fixed", true);
  await row.getByRole("button", { name: "Verify fix", exact: true }).click();
  await drawer.getByRole("button", { name: "Verify fix", exact: true }).click();
  await expect(drawer).toHaveCount(0);
  await row.getByRole("button", { name: "Verify fix", exact: true }).click();
  await expect(drawer.getByText("Self-verified", { exact: false })).toBeVisible();
});

test("check, external-finding, and vendor-finding fix tasks open in place; control-review and assign-owner tasks open their views", async ({ page }) => {
  const external = { ...queueItem("verify_fix"), id: "62", checkId: null, title: "Rotate the leaked deploy key" };
  const unowned = { ...queueItem("open_check"), primaryAction: "assign_owner", id: "63", title: "Restore audit logging" };
  const own = { ...queueItem("open_check"), id: "64", title: "Enable branch protection" };
  const vendor = { ...queueItem("open_check"), id: "65", checkId: null, parentId: "7", revision: null, title: "Confirm subprocessor SOC 2 report" };
  const controlReview = {
    ...queueItem("open_check"), id: "66", checkId: null, parentId: "12", revision: 1, title: "Update quarterly review notes",
  };
  await signedInAs(page, complianceManager);
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => route.fulfill({
    json: workQueue(complianceManager, [own, unowned, external, vendor, controlReview]),
  }));
  await page.route(/\/api\/remediations\/64(?:\?|$)/, (route) => route.fulfill({ json: { ...task("open"), id: "64", owner: mia,
    title: own.title } }));
  await page.route(/\/api\/remediations\/62(?:\?|$)/, (route) => route.fulfill({ json: {
    ...task("fixed"), id: "62", sourceKind: "external_finding", sourceId: "finding-deploy-key", checkId: null,
    title: external.title, checkDetail: null,
  } }));
  await page.route(/\/api\/remediations\/65(?:\?|$)/, (route) => route.fulfill({ json: {
    ...task("open"),
    id: "65",
    sourceKind: "vendor_finding",
    sourceId: "vf-7",
    checkId: null,
    owner: mia,
    title: vendor.title,
    checkDetail: null,
    vendor: {
      vendorId: "7",
      vendorName: "Acme Payments",
      reviewId: "rev-1",
      reviewedOn: "2026-12-01",
      findingId: "vf-7",
      findingTitle: "Missing SOC 2 report",
    },
  } }));
  await routeChecks(page, (route) => route.fulfill({ json: { access: complianceManager, checks: [check] } }));
  await page.route(/\/api\/remediations\/6[36](?:\?|$)/, (route) => route.fulfill(refusal));

  await page.goto("/my-work");
  await page.getByRole("row").filter({ hasText: own.title }).getByRole("button", { name: "Open task", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: own.title });
  await expect(drawer.getByRole("button", { name: "Record fix", exact: true })).toBeVisible();
  await drawer.getByRole("button", { name: "Cancel", exact: true }).last().click();
  await expect(drawer).toHaveCount(0);

  await page.getByRole("row").filter({ hasText: external.title }).getByRole("button", { name: "Verify fix", exact: true }).click();
  const externalDrawer = page.getByRole("dialog", { name: external.title });
  await expect(externalDrawer.getByRole("button", { name: "Verify fix", exact: true })).toBeVisible();
  await expect(externalDrawer.getByRole("link", { name: "Open finding", exact: true }))
    .toHaveAttribute("href", "/audits/findings?finding=finding-deploy-key&tab=remediation");
  await externalDrawer.getByRole("button", { name: "Cancel", exact: true }).last().click();
  await expect(externalDrawer).toHaveCount(0);

  await page.getByRole("row").filter({ hasText: vendor.title }).getByRole("button", { name: "Open task", exact: true }).click();
  const vendorDrawer = page.getByRole("dialog", { name: vendor.title });
  await expect(vendorDrawer.getByRole("button", { name: "Record fix", exact: true })).toBeVisible();
  await expect(vendorDrawer.getByRole("link", { name: "Open vendor", exact: true }))
    .toHaveAttribute("href", "/vendors?vendor=7&item=65");
  await vendorDrawer.getByRole("button", { name: "Cancel", exact: true }).last().click();
  await expect(vendorDrawer).toHaveCount(0);

  await expect(page.getByRole("row").filter({ hasText: controlReview.title }).getByRole("link", { name: "Open item", exact: true }))
    .toHaveAttribute("href", "/controls?control=12&revision=1");

  await page.getByRole("row").filter({ hasText: unowned.title }).getByRole("link", { name: "Assign owner", exact: true }).click();
  const unownedPeek = page.getByRole("dialog", { name: unowned.title });
  await expect(unownedPeek).toBeVisible();
  await unownedPeek.getByRole("link", { name: "Open", exact: true }).click();
  await expect(page).toHaveURL(new RegExp(`/evidence\\?check=${check.id}$`));
  await expect(page.getByRole("dialog")).toHaveCount(0);
});
