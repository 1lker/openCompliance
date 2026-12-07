import { expect, test, type Locator, type Page } from "@playwright/test";
import type { Check, Overview, WorkspaceAccess } from "../src/api";
import type { MyWork, WorkGroup, WorkItem } from "../src/my-work/transport";
import { routeChecks } from "./support/checkRoutes";
import { person } from "./support/people";
import { notifications } from "./support/toast";

const controlOwner: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "cara",
  role: "operator",
  presets: ["control_owner"],
  capabilities: [{ capability: "contribution", reach: "own_controls" }],
};

const complianceManager: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "mia",
  role: "operator",
  presets: ["compliance_manager"],
  capabilities: [
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
  ],
};

const cara = person("cara", "Cara Diaz");
const mia = person("mia", "Mia Chen");

const sampleCheck: Check = {
  id: "chk-tls-104",
  title: "Branch protection on main",
  description: "Required status checks before merge.",
  repository: "example/payments",
  checkedAt: "2026-12-03T09:10:00Z",
  status: "passed",
  rule: "Status checks are required before merge.",
  observations: [],
};

const FINDING_ID = "finding-signing-cert";
const TASK_ID = "75";
const TASK_TITLE = "Rotate production signing certificate";

type FixDoc = { id: string; version: number; title: string };
type HistoryItem = {
  kind: "assigned" | "fixed" | "returned" | "verified";
  actor: typeof cara | null;
  owner: typeof cara | null;
  recordedAt: string;
  note?: string;
  fixDocument?: FixDoc;
};

type TaskPayload = {
  id: string;
  sourceKind: "external_finding" | "review_disposition";
  sourceId: string;
  checkId: string | null;
  title: string;
  targetName: null;
  provider: null;
  failedAt: string;
  owner: typeof cara | null;
  unowned: boolean;
  severity: "high";
  defaultDueOn: string | null;
  dueOn: string | null;
  dueReason: null;
  overdue: boolean;
  status: "open" | "fixed" | "verified";
  closedBy: "evidence" | null;
  proofCheckId: null;
  proofCheckedAt: null;
  fixDocument: FixDoc | null;
  fixedAt: string | null;
  fixedBy: typeof cara | null;
  selfVerified: boolean;
  fixerMayVerify: boolean;
  closureNote: null;
  vendor: null;
  verifiedAt: string | null;
  verifiedBy: typeof cara | null;
  checkDetail: null;
  history: HistoryItem[];
};

function group(items: WorkItem[]): WorkGroup {
  return { total: items.length, items, nextCursor: null };
}

const emptyGroup = group([]);

function queueItem(primaryAction: "open_check" | "verify_fix", overrides: Partial<WorkItem> = {}): WorkItem {
  return {
    kind: "remediation_task",
    primaryAction,
    id: TASK_ID,
    parentId: null,
    revision: null,
    checkId: null,
    evidenceRevisionDigest: null,
    title: TASK_TITLE,
    detail: null,
    dueOn: primaryAction === "verify_fix" ? null : "2026-12-20",
    waitingSince: primaryAction === "verify_fix" ? "2026-12-06" : null,
    count: 1,
    ...overrides,
  };
}

function workQueue(access: WorkspaceAccess, items: WorkItem[]): MyWork {
  const waiting = items.filter((entry) => entry.primaryAction === "verify_fix");
  const upcoming = items.filter((entry) => entry.primaryAction !== "verify_fix");
  return {
    access,
    asOf: "2026-12-06T12:00:00Z",
    dueSoonDays: 7,
    asked: ["remediation_task"],
    groups: {
      overdue: emptyGroup,
      dueSoon: emptyGroup,
      upcoming: group(upcoming),
      waiting: group(waiting),
      noDate: emptyGroup,
    },
  };
}

function overviewFor(access: WorkspaceAccess): Overview {
  return {
    access,
    total: 1,
    passed: 1,
    failed: 0,
    insufficientEvidence: 0,
    tenantCount: 0,
    repositoryCount: 1,
    latestCheckedAt: sampleCheck.checkedAt,
    recentChecks: [{
      id: sampleCheck.id,
      title: sampleCheck.title,
      repository: sampleCheck.repository,
      checkedAt: sampleCheck.checkedAt,
      status: sampleCheck.status,
    }],
  };
}

function externalFindingTask(overrides: Partial<TaskPayload> = {}): TaskPayload {
  return {
    id: TASK_ID,
    sourceKind: "external_finding",
    sourceId: FINDING_ID,
    checkId: null,
    title: TASK_TITLE,
    targetName: null,
    provider: null,
    failedAt: "2026-12-01T09:00:00Z",
    owner: cara,
    unowned: false,
    severity: "high",
    defaultDueOn: "2026-12-20",
    dueOn: "2026-12-20",
    dueReason: null,
    overdue: false,
    status: "fixed",
    closedBy: null,
    proofCheckId: null,
    proofCheckedAt: null,
    fixDocument: { id: "92", version: 1, title: "Updated HSM rotation log" },
    fixedAt: "2026-12-06T11:30:00Z",
    fixedBy: cara,
    selfVerified: false,
    fixerMayVerify: false,
    closureNote: null,
    vendor: null,
    verifiedAt: null,
    verifiedBy: null,
    checkDetail: null,
    history: [
      { kind: "assigned", actor: mia, owner: cara, recordedAt: "2026-12-01T09:05:00Z" },
      { kind: "fixed", actor: cara, owner: null, recordedAt: "2026-12-05T10:00:00Z", fixDocument: { id: "91", version: 1, title: "Draft rotation notes" } },
      {
        kind: "returned",
        actor: mia,
        owner: null,
        recordedAt: "2026-12-05T14:00:00Z",
        fixDocument: { id: "91", version: 1, title: "Draft rotation notes" },
        note: "Include the HSM key version in the log.",
      },
      { kind: "fixed", actor: cara, owner: null, recordedAt: "2026-12-06T11:30:00Z", fixDocument: { id: "92", version: 1, title: "Updated HSM rotation log" } },
    ],
    ...overrides,
  };
}

async function routeHome(page: Page, access: WorkspaceAccess, readItems: () => WorkItem[]) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/overview", (route) => route.fulfill({ json: overviewFor(access) }));
  await routeChecks(page, (route) => route.fulfill({ json: { access, checks: [sampleCheck] } }));
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => route.fulfill({ json: workQueue(access, readItems()) }));
  await page.route("**/api/framework-packs", (route) => route.fulfill({ json: { access, packs: [] } }));
  await page.route("**/api/workspace/readiness/evidence-requests*", (route) => route.fulfill({
    json: { access, scope: "mine", asOf: "2026-12-06", totalOverdue: 0, requests: [], nextAfter: null },
  }));
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) => route.fulfill({ json: { access, entries: [], nextBefore: null } }));
  await page.route("**/api/connectors/github/coverage", (route) => route.fulfill({
    json: {
      workspaceId: access.workspaceId,
      memberId: access.memberId,
      configured: false,
      repository: null,
      scopeStatus: "not_configured",
      lastVerifiedAt: null,
      asOf: "2026-12-06T09:00:00Z",
      coverage: null,
      cadence: null,
      freshness: "unknown",
    },
  }));
  await page.route("**/api/connectors/github/schedule*", (route) => route.fulfill({
    json: {
      workspaceId: access.workspaceId,
      memberId: access.memberId,
      configured: false,
      requiresScopeRefresh: false,
      schedule: null,
      runs: [],
      nextBefore: null,
    },
  }));
  await page.route("**/api/remediations/github*", (route) => route.fulfill({
    json: { workspaceId: access.workspaceId, memberId: access.memberId, tasks: [], nextBefore: null },
  }));
}

function queue(page: Page): Locator {
  return page.getByRole("region", { name: "Needs attention", exact: true });
}

test("Home opens an external-finding remediation row in the unified drawer with Open finding, Task history, and Send back", async ({ page }) => {
  let current = externalFindingTask();
  const sentBack: unknown[] = [];

  await routeHome(page, complianceManager, () => (current.status === "fixed" ? [queueItem("verify_fix")] : []));
  await page.route(new RegExp(`/api/remediations/${TASK_ID}(?:\\?|$)`), (route) => route.fulfill({ json: current }));
  await page.route(`**/api/remediations/${TASK_ID}/send-back`, (route) => {
    const body = route.request().postDataJSON() as { workspaceId: string; memberId: string; reason: string };
    sentBack.push(body);
    current = {
      ...current,
      status: "open",
      fixDocument: null,
      fixedAt: null,
      fixedBy: null,
      history: [
        ...current.history,
        {
          kind: "returned",
          actor: mia,
          owner: null,
          recordedAt: "2026-12-06T12:15:00Z",
          fixDocument: { id: "92", version: 1, title: "Updated HSM rotation log" },
          note: body.reason,
        },
      ],
    };
    return route.fulfill({ json: current });
  });

  await page.goto("/");
  const row = queue(page).getByRole("row").filter({ hasText: TASK_TITLE });
  await row.getByRole("button", { name: "Verify fix", exact: true }).click();

  const drawer = page.getByRole("dialog", { name: TASK_TITLE });
  await expect(drawer.getByRole("link", { name: "Open finding", exact: true }))
    .toHaveAttribute("href", `/external-findings?finding=${FINDING_ID}&tab=remediation`);
  const historyList = drawer.getByRole("list", { name: "Task history" });
  await expect(historyList).toContainText("Fix sent back");
  await expect(historyList).toContainText("Include the HSM key version in the log.");
  await expect(historyList.getByRole("link", { name: "Draft rotation notes", exact: true }).first())
    .toHaveAttribute("href", /document=91/);
  await expect(historyList.getByRole("link", { name: "Updated HSM rotation log", exact: true }))
    .toHaveAttribute("href", /document=92/);

  await drawer.getByRole("button", { name: "Send back", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Send fix back" });
  await expect(dialog).toBeVisible();
  const reason = "Confirm the old signing certificate was revoked.";
  await dialog.getByLabel("Reason").fill(reason);
  await dialog.getByRole("button", { name: "Send back", exact: true }).click();

  await expect(dialog).toHaveCount(0);
  await expect(drawer).toHaveCount(0);
  await expect(notifications(page)).toContainText("Fix sent back");
  await expect(queue(page).getByRole("row").filter({ hasText: TASK_TITLE })).toHaveCount(0);
  expect(sentBack).toEqual([{ workspaceId: "northwind", memberId: "mia", reason }]);
});

test("Home opens a sent-back and recorded external-finding remediation row for its assignee with Task history and Replace fix", async ({ page }) => {
  let current = externalFindingTask({
    status: "fixed",
    owner: cara,
    fixedBy: cara,
  });
  const postedFixes: unknown[] = [];

  await routeHome(page, controlOwner, () => [queueItem("open_check")]);
  await page.route(new RegExp(`/api/remediations/${TASK_ID}(?:\\?|$)`), (route) => route.fulfill({ json: current }));
  await page.route(new RegExp(`/api/remediations/${TASK_ID}/documents\\?`), (route) =>
    route.fulfill({ status: 201, json: { document: { id: "93" }, version: { version: 1 } } }));
  await page.route(`**/api/remediations/${TASK_ID}/fix`, (route) => {
    postedFixes.push(route.request().postDataJSON());
    current = {
      ...current,
      fixDocument: { id: "93", version: 1, title: "Signed HSM revocation receipt" },
      fixedAt: "2026-12-06T13:00:00Z",
    };
    return route.fulfill({ json: current });
  });

  await page.goto("/");
  await queue(page).getByRole("row").filter({ hasText: TASK_TITLE }).getByRole("button", { name: "Open task", exact: true }).click();

  const drawer = page.getByRole("dialog", { name: TASK_TITLE });
  const historyList = drawer.getByRole("list", { name: "Task history" });
  await expect(historyList).toContainText("Fix sent back");
  await expect(historyList).toContainText("Include the HSM key version in the log.");
  await expect(historyList).toContainText("Draft rotation notes");

  await drawer.getByRole("button", { name: "Replace fix", exact: true }).click();
  await drawer.locator('input[type="file"]').setInputFiles({
    name: "hsm-receipt.pdf",
    mimeType: "application/pdf",
    buffer: Buffer.from("%PDF-1.7 revocation receipt"),
  });
  await drawer.getByLabel("Document title").fill("Signed HSM revocation receipt");
  await drawer.getByRole("button", { name: "Replace fix", exact: true }).click();

  await expect(drawer).toHaveCount(0);
  expect(postedFixes).toEqual([{ workspaceId: "northwind", memberId: "cara", documentId: "93", documentVersion: 1 }]);
});

test("Home opens a closed_without_proof remediation task in the drawer without throwing 500", async ({ page }) => {
  const disconnectedAt = "2026-12-05T10:00:00Z";
  const closedAt = "2026-12-05T11:00:00Z";
  const reason = "Connector disconnected while retiring the repository.";
  const closedTask = {
    ...externalFindingTask(),
    sourceKind: "connector_check",
    sourceId: "chk-closed-1",
    checkId: "chk-closed-1",
    provider: "github",
    connectorDisconnected: true,
    connectorDisconnectedAt: disconnectedAt,
    closedConnectorDisconnectedAt: disconnectedAt,
    status: "closed_without_proof",
    closedBy: "without_proof",
    fixDocument: null,
    fixedAt: null,
    fixedBy: null,
    closureNote: reason,
    verifiedAt: closedAt,
    verifiedBy: mia,
    history: [
      { kind: "assigned", actor: mia, owner: cara, recordedAt: "2026-12-01T09:05:00Z" },
      { kind: "closed_without_proof", actor: mia, owner: null, recordedAt: closedAt, note: reason },
    ],
  };

  await routeHome(page, complianceManager, () => [queueItem("open_check")]);
  await page.route(new RegExp(`/api/remediations/${TASK_ID}(?:\\?|$)`), (route) => route.fulfill({ json: closedTask }));

  await page.goto("/");
  await queue(page).getByRole("row").filter({ hasText: TASK_TITLE }).getByRole("button", { name: "Open task", exact: true }).click();

  const drawer = page.getByRole("dialog", { name: TASK_TITLE });
  await expect(drawer.getByRole("alert")).toHaveCount(0);
  await expect(drawer.getByText("Closed", { exact: true })).toBeVisible();
  await expect(drawer.getByText("Due", { exact: true })).toHaveCount(0);
  const historyList = drawer.getByRole("list", { name: "Task history" });
  await expect(historyList).toContainText("Closed without proof");
  await expect(historyList).toContainText(reason);
});
