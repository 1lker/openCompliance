import { expect, test, type Locator, type Page } from "@playwright/test";
import type { Check, Overview, SelfReportedSource, WorkspaceAccess } from "../src/api";
import type { MyWork, WorkGroup, WorkItem } from "../src/my-work/transport";
import { scanAccessibility } from "./support/accessibility";
import { routeChecks } from "./support/checkRoutes";
import { manifestForm, markOf, setAppearance } from "./support/marks";
import { person } from "./support/people";
import { notifications } from "./support/toast";

const contributor: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "cara",
  role: "operator",
  presets: ["contributor"],
  capabilities: [{ capability: "contribution", reach: "assigned_work" }],
};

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
  sourceKind: "external_finding" | "review_disposition" | "vendor_finding" | "connector_check" | "data_subject_request";
  sourceId: string;
  checkId: string | null;
  title: string;
  targetName: string | null;
  provider: string | null;
  failedAt: string;
  owner: typeof cara | null;
  unowned: boolean;
  severity: "high" | null;
  defaultDueOn: string | null;
  dueOn: string | null;
  dueReason: null;
  overdue: boolean;
  status: "open" | "fixed" | "verified";
  closedBy: "evidence" | "decision" | null;
  proofCheckId: null;
  proofCheckedAt: null;
  fixDocument: FixDoc | null;
  fixedAt: string | null;
  fixedBy: typeof cara | null;
  selfVerified: boolean;
  fixerMayVerify: boolean;
  closureNote: string | null;
  vendor: {
    vendorId: string;
    vendorName: string;
    reviewId: string;
    reviewedOn: string;
    findingId: string;
    findingTitle: string;
  } | null;
  dataSubjectRequest?: {
    dsrId: string;
    requesterRef: string;
    requestTypes: string[];
    scopeEntryId: string;
    systemName: string;
    systemKind: string;
  } | null;
  verifiedAt: string | null;
  verifiedBy: typeof cara | null;
  checkDetail: {
    result: "passed" | "failed" | "insufficient_evidence" | "not_applicable";
    description: string;
    observations: { label: string; detail: string; recordedAt: string }[];
    selfReported?: SelfReportedSource;
  } | null;
  history: HistoryItem[];
};

function group(items: WorkItem[]): WorkGroup {
  return { total: items.length, items, nextCursor: null };
}

const emptyGroup = group([]);

function queueItem(primaryAction: "open_check" | "verify_fix" | "assign_owner", overrides: Partial<WorkItem> = {}): WorkItem {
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

const VENDOR_ID = "44";
const VENDOR_TASK_ID = "88";
const VENDOR_TASK_TITLE = "Remediate subprocessor SOC 2 bridge gap";

function vendorFindingTask(overrides: Partial<TaskPayload> = {}): TaskPayload {
  return {
    ...externalFindingTask(),
    id: VENDOR_TASK_ID,
    sourceKind: "vendor_finding",
    sourceId: "vf-12",
    checkId: null,
    title: VENDOR_TASK_TITLE,
    vendor: {
      vendorId: VENDOR_ID,
      vendorName: "Acme Payments",
      reviewId: "rev-9",
      reviewedOn: "2026-11-28",
      findingId: "vf-12",
      findingTitle: "Missing SOC 2 bridge letter",
    },
    fixDocument: { id: "95", version: 1, title: "SOC 2 bridge letter 2026" },
    history: [
      { kind: "assigned", actor: mia, owner: cara, recordedAt: "2026-12-01T09:05:00Z" },
      {
        kind: "fixed",
        actor: cara,
        owner: null,
        recordedAt: "2026-12-06T11:30:00Z",
        fixDocument: { id: "95", version: 1, title: "SOC 2 bridge letter 2026" },
      },
    ],
    ...overrides,
  };
}

function vendorQueueItem(primaryAction: "open_check" | "verify_fix"): WorkItem {
  return queueItem(primaryAction, {
    id: VENDOR_TASK_ID,
    parentId: VENDOR_ID,
    revision: null,
    checkId: null,
    title: VENDOR_TASK_TITLE,
    detail: "Acme Payments",
  });
}

test("vendor finding remediation opens in place from Home and My work, shows Open vendor when permitted, and supports verify, send-back, and replace fix", async ({ page }) => {
  let current = vendorFindingTask();
  const sentBack: unknown[] = [];
  const verified: unknown[] = [];

  await routeHome(page, complianceManager, () => (current.status === "fixed" ? [vendorQueueItem("verify_fix")] : []));
  await page.route(new RegExp(`/api/remediations/${VENDOR_TASK_ID}(?:\\?|$)`), (route) => route.fulfill({ json: current }));
  await page.route(`**/api/remediations/${VENDOR_TASK_ID}/send-back`, (route) => {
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
          fixDocument: { id: "95", version: 1, title: "SOC 2 bridge letter 2026" },
          note: body.reason,
        },
      ],
    };
    return route.fulfill({ json: current });
  });
  await page.route(`**/api/remediations/${VENDOR_TASK_ID}/verify`, (route) => {
    verified.push(route.request().postDataJSON());
    current = {
      ...current,
      status: "verified",
      closedBy: "evidence",
      closureNote: null,
      verifiedAt: "2026-12-06T12:45:00Z",
      verifiedBy: mia,
    };
    return route.fulfill({ json: current });
  });

  // Home: clicking Verify fix opens the drawer in place without navigating to /vendors, and sends the fix back.
  await page.goto("/");
  await queue(page).getByRole("row").filter({ hasText: VENDOR_TASK_TITLE }).getByRole("button", { name: "Verify fix", exact: true }).click();
  await expect(page).toHaveURL("/");
  const homeDrawer = page.getByRole("dialog", { name: VENDOR_TASK_TITLE });
  await expect(homeDrawer.getByText("Vendor finding remediation", { exact: true })).toBeVisible();
  await expect(homeDrawer.getByText("Acme Payments", { exact: true })).toBeVisible();
  await expect(homeDrawer.getByText("Missing SOC 2 bridge letter", { exact: true })).toBeVisible();
  await expect(homeDrawer.getByRole("link", { name: "Open vendor", exact: true }))
    .toHaveAttribute("href", `/vendors?vendor=${VENDOR_ID}&item=${VENDOR_TASK_ID}`);

  await homeDrawer.getByRole("button", { name: "Send back", exact: true }).click();
  const sendBackDialog = page.getByRole("dialog", { name: "Send fix back" });
  await sendBackDialog.getByLabel("Reason").fill("Bridge letter must cover Q4 dates.");
  await sendBackDialog.getByRole("button", { name: "Send back", exact: true }).click();
  await expect(homeDrawer).toHaveCount(0);
  await expect(queue(page).getByRole("row").filter({ hasText: VENDOR_TASK_TITLE })).toHaveCount(0);
  expect(sentBack).toEqual([{
    workspaceId: "northwind",
    memberId: "mia",
    reason: "Bridge letter must cover Q4 dates.",
  }]);

  // My work: verify a re-recorded fix directly from the drawer without navigating away.
  current = vendorFindingTask({ fixDocument: { id: "96", version: 1, title: "Updated Q4 SOC 2 bridge letter" } });
  await page.goto("/my-work");
  const waiting = page.getByRole("region", { name: "Waiting for you" });
  await waiting.getByRole("row").filter({ hasText: VENDOR_TASK_TITLE }).getByRole("button", { name: "Verify fix", exact: true }).click();
  await expect(page).toHaveURL("/my-work");
  const myWorkDrawer = page.getByRole("dialog", { name: VENDOR_TASK_TITLE });
  await expect(myWorkDrawer.getByText("Updated Q4 SOC 2 bridge letter", { exact: true })).toBeVisible();
  await myWorkDrawer.getByRole("button", { name: "Verify fix", exact: true }).click();
  await expect(myWorkDrawer).toHaveCount(0);
  await expect(notifications(page).getByText("Fix verified. The task is closed.")).toBeVisible();
  await expect(page.getByRole("row").filter({ hasText: VENDOR_TASK_TITLE })).toHaveCount(0);
  expect(verified).toEqual([{ workspaceId: "northwind", memberId: "mia" }]);

  // Control owner lacking vendors capability opens the same drawer in place without Open vendor and replaces a fix.
  await page.unrouteAll({ behavior: "ignoreErrors" });
  let ownerTask = vendorFindingTask({ status: "fixed" });
  const uploadedQueries: string[] = [];
  const postedFixes: unknown[] = [];
  await routeHome(page, controlOwner, () => [vendorQueueItem("open_check")]);
  await page.route(new RegExp(`/api/remediations/${VENDOR_TASK_ID}(?:\\?|$)`), (route) => route.fulfill({ json: ownerTask }));
  await page.route(`**/api/remediations/${VENDOR_TASK_ID}/documents?*`, (route) => {
    uploadedQueries.push(route.request().url());
    return route.fulfill({ status: 201, json: { document: { id: "97" }, version: { version: 1 } } });
  });
  await page.route(`**/api/remediations/${VENDOR_TASK_ID}/fix`, (route) => {
    const body = route.request().postDataJSON();
    postedFixes.push(body);
    ownerTask = vendorFindingTask({ fixDocument: { id: "97", version: 1, title: "Signed Q4 bridge letter" } });
    return route.fulfill({ json: ownerTask });
  });

  await page.goto("/my-work");
  await page.getByRole("row").filter({ hasText: VENDOR_TASK_TITLE }).getByRole("button", { name: "Open task", exact: true }).click();
  await expect(page).toHaveURL("/my-work");
  const ownerDrawer = page.getByRole("dialog", { name: VENDOR_TASK_TITLE });
  await expect(ownerDrawer.getByText("Acme Payments", { exact: true })).toBeVisible();
  await expect(ownerDrawer.getByText("Missing SOC 2 bridge letter", { exact: true })).toBeVisible();
  await expect(ownerDrawer.getByRole("link", { name: "Open vendor", exact: true })).toHaveCount(0);

  await ownerDrawer.getByRole("button", { name: "Replace fix", exact: true }).click();
  await ownerDrawer.locator('input[type="file"]').setInputFiles({
    name: "q4-bridge-letter.pdf",
    mimeType: "application/pdf",
    buffer: Buffer.from("%PDF-1.7 signed bridge letter"),
  });
  await ownerDrawer.getByLabel("Document title").fill("Signed Q4 bridge letter");
  await ownerDrawer.getByRole("button", { name: "Replace fix", exact: true }).click();
  await expect(ownerDrawer).toHaveCount(0);
  expect(uploadedQueries).toHaveLength(1);
  expect(postedFixes).toEqual([{ workspaceId: "northwind", memberId: "cara", documentId: "97", documentVersion: 1 }]);
});

test("vendor finding drawer reloads task state on 409 self-verification conflict", async ({ page }) => {
  let reads = 0;
  let current = vendorFindingTask({
    owner: mia,
    fixedBy: mia,
    fixerMayVerify: true,
  });

  await routeHome(page, complianceManager, () => [vendorQueueItem("verify_fix")]);
  await page.route(new RegExp(`/api/remediations/${VENDOR_TASK_ID}(?:\\?|$)`), (route) => {
    reads += 1;
    return route.fulfill({ json: current });
  });
  await page.route(`**/api/remediations/${VENDOR_TASK_ID}/verify`, (route) => {
    current = { ...current, fixerMayVerify: false };
    return route.fulfill({ status: 409, json: { error: "self_verification_not_allowed" } });
  });

  await page.goto("/my-work");
  await page.getByRole("row").filter({ hasText: VENDOR_TASK_TITLE }).getByRole("button", { name: "Verify fix", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: VENDOR_TASK_TITLE });
  const verifyButton = drawer.getByRole("button", { name: "Verify fix", exact: true });
  await expect(verifyButton).toBeEnabled();
  const readsBeforeConflict = reads;

  await verifyButton.click();
  await expect(drawer).toBeVisible();
  await expect(verifyButton).toHaveCount(0);
  await expect(drawer.getByRole("status").filter({ hasText: /another member with program management/ })).toBeVisible();
  expect(reads).toBeGreaterThan(readsBeforeConflict);
});

test("vendor finding remediation drawer is accessible without horizontal overflow", { tag: "@matrix" }, async ({ page }) => {
  const current = vendorFindingTask();
  await routeHome(page, complianceManager, () => [vendorQueueItem("verify_fix")]);
  await page.route(new RegExp(`/api/remediations/${VENDOR_TASK_ID}(?:\\?|$)`), (route) => route.fulfill({ json: current }));

  await page.goto("/my-work");
  await page.getByRole("row").filter({ hasText: VENDOR_TASK_TITLE }).getByRole("button", { name: "Verify fix", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: VENDOR_TASK_TITLE });
  await expect(drawer.getByText("Acme Payments", { exact: true })).toBeVisible();
  await expect(drawer.getByRole("link", { name: "Open vendor", exact: true }))
    .toHaveAttribute("href", `/vendors?vendor=${VENDOR_ID}&item=${VENDOR_TASK_ID}`);

  const { scrollWidth, clientWidth } = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    clientWidth: document.documentElement.clientWidth,
  }));
  expect(scrollWidth).toBeLessThanOrEqual(clientWidth);
  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
});

function checkTask(overrides: Partial<TaskPayload> = {}): TaskPayload {
  return {
    ...externalFindingTask(),
    sourceKind: "review_disposition",
    sourceId: "chk-1",
    checkId: "chk-1",
    status: "open",
    fixDocument: null,
    fixedAt: null,
    fixedBy: null,
    history: [],
    ...overrides,
  };
}

async function expectDrawerAccessibleAndContained(page: Page) {
  const { scrollWidth, clientWidth } = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    clientWidth: document.documentElement.clientWidth,
  }));
  expect(scrollWidth).toBeLessThanOrEqual(clientWidth);
  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
}

for (const mode of ["light", "dark"] as const) {
  test(
    `remediation task drawer distinguishes connector, self-reported, and no-provider tasks (${mode})`,
    mode === "light" ? { tag: "@narrow" } : {},
    async ({ page }) => {
      const connectorTask = checkTask({
        id: "101",
        sourceId: "aws-backup-vault-lock-1",
        checkId: "aws-backup-vault-lock-1",
        title: "Enforce Vault Lock on backup vault",
        provider: "aws",
        checkDetail: {
          result: "not_applicable",
          description: "Every backup vault in scope enforces Vault Lock.",
          observations: [{
            label: "Backup vaults",
            detail: "No backup vaults found in eu-west-1.",
            recordedAt: "2026-12-07T08:55:00Z",
          }],
        },
      });
      const selfReportedTask = checkTask({
        id: "102",
        sourceId: "custom-restore-1",
        checkId: "custom-restore-1",
        title: "Verify backup restore drill",
        provider: null,
        checkDetail: {
          result: "failed",
          description: "Restores the latest backup into a scratch instance.",
          observations: [],
          selfReported: {
            ruleId: "backups.restore-tested",
            ruleTitle: "Backup restore tested",
            tokenName: "Backup script",
            coverage: "incomplete",
            coverageReason: "Two archive tables were skipped",
          },
        },
      });
      const noProviderTask = checkTask({
        id: "103",
        sourceId: "legacy-check-1",
        checkId: "legacy-check-1",
        title: "Review legacy check exception",
        provider: null,
        checkDetail: {
          result: "failed",
          description: "Check recorded without a connector provider.",
          observations: [],
        },
      });

      const tasksById = new Map<string, TaskPayload>([
        [connectorTask.id, connectorTask],
        [selfReportedTask.id, selfReportedTask],
        [noProviderTask.id, noProviderTask],
      ]);

      await setAppearance(page, mode, mode);
      await routeHome(page, complianceManager, () => [
        queueItem("open_check", { id: connectorTask.id, checkId: connectorTask.checkId, title: connectorTask.title }),
        queueItem("open_check", {
          id: selfReportedTask.id,
          checkId: selfReportedTask.checkId,
          title: selfReportedTask.title,
          detail: "billing-db",
          selfReported: true,
        }),
        queueItem("open_check", { id: noProviderTask.id, checkId: noProviderTask.checkId, title: noProviderTask.title }),
      ]);
      await page.route(/\/api\/remediations\/(\d+)(?:\?|$)/, (route) => {
        const match = /\/api\/remediations\/(\d+)/.exec(route.request().url());
        const task = match ? tasksById.get(match[1]!) : undefined;
        return task ? route.fulfill({ json: task }) : route.fulfill({ status: 404, json: { error: "not_found" } });
      });

      await page.goto("/my-work");
      await expect(page.locator("html")).toHaveAttribute("data-theme", mode);

      // 1. Connector task: recorded provider name and mark, no self-reported facts.
      await page.getByRole("row").filter({ hasText: connectorTask.title })
        .getByRole("button", { name: "Open task", exact: true }).click();
      const connectorDrawer = page.getByRole("dialog", { name: connectorTask.title });
      const providerName = connectorDrawer.getByText("AWS", { exact: true });
      await expect(providerName).toBeVisible();
      const mark = markOf(providerName);
      await expect(mark).toHaveAttribute("data-mark", manifestForm("connector", "aws"));
      const markImage = mark.locator("img:visible");
      await expect(markImage).toHaveCount(1);
      await expect(markImage).toHaveAttribute("alt", "");
      await expect(markImage).toHaveAttribute("data-appearance", mode);
      await expect.poll(() =>
        markImage.evaluate((element) => (element as HTMLImageElement).decode().then(() => true, () => false)),
      ).toBe(true);
      await expect(connectorDrawer.getByText(/Self-reported/i)).toHaveCount(0);
      await expect(connectorDrawer.getByText("Coverage", { exact: true })).toHaveCount(0);
      await expectDrawerAccessibleAndContained(page);
      await connectorDrawer.getByRole("button", { name: "Close", exact: true }).last().click();
      await expect(connectorDrawer).toHaveCount(0);

      // 2. Self-reported task: Self-reported + API token, custom rule link/id, and coverage + reason; no connector mark.
      await page.getByRole("row").filter({ hasText: selfReportedTask.title })
        .getByRole("button", { name: "Open task", exact: true }).click();
      const selfReportedDrawer = page.getByRole("dialog", { name: selfReportedTask.title });
      const selfReportedSource = selfReportedDrawer.getByText(/Self-reported/);
      await expect(selfReportedSource).toBeVisible();
      await expect(selfReportedSource).toContainText("Backup script");
      await expect(selfReportedDrawer.getByRole("link", { name: "Backup restore tested", exact: true }))
        .toHaveAttribute("href", "/tests?custom=backups.restore-tested");
      await expect(selfReportedDrawer.getByText("backups.restore-tested", { exact: true })).toBeVisible();
      await expect(selfReportedDrawer.getByText("Coverage", { exact: true })).toBeVisible();
      await expect(selfReportedDrawer.getByText(/Partly covered/)).toBeVisible();
      await expect(selfReportedDrawer.getByText(/Two archive tables were skipped/)).toBeVisible();
      await expect(selfReportedDrawer.locator("[data-mark]")).toHaveCount(0);
      await expect(selfReportedDrawer.getByText("GitHub", { exact: true })).toHaveCount(0);
      await expect(selfReportedDrawer.getByText("AWS", { exact: true })).toHaveCount(0);
      await expectDrawerAccessibleAndContained(page);
      await selfReportedDrawer.getByRole("button", { name: "Close", exact: true }).last().click();
      await expect(selfReportedDrawer).toHaveCount(0);

      // 3. Task with no provider: check details show without any connector or self-reported label.
      await page.getByRole("row").filter({ hasText: noProviderTask.title })
        .getByRole("button", { name: "Open task", exact: true }).click();
      const noProviderDrawer = page.getByRole("dialog", { name: noProviderTask.title });
      await expect(noProviderDrawer.getByText("Failed", { exact: true })).toBeVisible();
      await expect(noProviderDrawer.getByText("Check recorded without a connector provider.")).toBeVisible();
      await expect(noProviderDrawer.locator("[data-mark]")).toHaveCount(0);
      await expect(noProviderDrawer.getByText("Source", { exact: true })).toHaveCount(0);
      await expect(noProviderDrawer.getByText("GitHub", { exact: true })).toHaveCount(0);
      await expect(noProviderDrawer.getByText("AWS", { exact: true })).toHaveCount(0);
      await expect(noProviderDrawer.getByText(/Self-reported/i)).toHaveCount(0);
      await expect(noProviderDrawer.getByText("Rule", { exact: true })).toHaveCount(0);
      await expect(noProviderDrawer.getByText("Coverage", { exact: true })).toHaveCount(0);
      await expectDrawerAccessibleAndContained(page);
      await noProviderDrawer.getByRole("button", { name: "Close", exact: true }).last().click();
      await expect(noProviderDrawer).toHaveCount(0);
    },
  );
}

test("remediation task drawer handles self-reported coverage states, rule link capability gating, and tile/fallback provider marks", async ({ page }) => {
  const completeSelfReported = checkTask({
    id: "111",
    sourceId: "custom-complete-1",
    checkId: "custom-complete-1",
    title: "Confirm full backup restore",
    provider: null,
    owner: cara,
    checkDetail: {
      result: "not_applicable",
      description: "Restores the latest backup into a scratch instance.",
      observations: [],
      selfReported: {
        ruleId: "backups.restore-tested",
        ruleTitle: "Backup restore tested",
        tokenName: "Nightly backup runner",
        coverage: "complete",
        coverageReason: null,
      },
    },
  });
  const notStatedSelfReported = checkTask({
    id: "112",
    sourceId: "custom-unassessed-1",
    checkId: "custom-unassessed-1",
    title: "Review unassessed custom check",
    provider: null,
    owner: cara,
    checkDetail: {
      result: "insufficient_evidence",
      description: "Verifies quarterly restore checklist.",
      observations: [],
      selfReported: {
        ruleId: "dr.quarterly-drill",
        ruleTitle: "Quarterly DR drill",
        tokenName: "DR reporter",
        coverage: "not_stated",
        coverageReason: null,
      },
    },
  });
  const emailDomainTask = checkTask({
    id: "113",
    sourceId: "email-domain-1",
    checkId: "email-domain-1",
    title: "Enforce DMARC reject policy",
    provider: "email_domain",
    owner: cara,
    checkDetail: {
      result: "failed",
      description: "Mail domains publish a DMARC reject policy.",
      observations: [],
    },
  });
  const unknownProviderTask = checkTask({
    id: "114",
    sourceId: "future-provider-1",
    checkId: "future-provider-1",
    title: "Investigate future provider check",
    provider: "future_connector",
    owner: cara,
    checkDetail: {
      result: "failed",
      description: "Check collected by an unrecognized connector ID.",
      observations: [],
    },
  });

  const tasksById = new Map<string, TaskPayload>([
    [completeSelfReported.id, completeSelfReported],
    [notStatedSelfReported.id, notStatedSelfReported],
    [emailDomainTask.id, emailDomainTask],
    [unknownProviderTask.id, unknownProviderTask],
  ]);

  await routeHome(page, contributor, () => [
    queueItem("open_check", { id: completeSelfReported.id, checkId: completeSelfReported.checkId, title: completeSelfReported.title }),
    queueItem("open_check", { id: notStatedSelfReported.id, checkId: notStatedSelfReported.checkId, title: notStatedSelfReported.title }),
    queueItem("open_check", { id: emailDomainTask.id, checkId: emailDomainTask.checkId, title: emailDomainTask.title }),
    queueItem("open_check", { id: unknownProviderTask.id, checkId: unknownProviderTask.checkId, title: unknownProviderTask.title }),
  ]);
  await page.route(/\/api\/remediations\/(\d+)(?:\?|$)/, (route) => {
    const match = /\/api\/remediations\/(\d+)/.exec(route.request().url());
    const task = match ? tasksById.get(match[1]!) : undefined;
    return task ? route.fulfill({ json: task }) : route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  await page.goto("/my-work");

  // Contributor lacks `tests` view capability: rule renders as text without a dead-end link, and complete coverage reads Covered.
  await page.getByRole("row").filter({ hasText: completeSelfReported.title })
    .getByRole("button", { name: "Open task", exact: true }).click();
  const completeDrawer = page.getByRole("dialog", { name: completeSelfReported.title });
  await expect(completeDrawer.getByText(/Self-reported/)).toContainText("Nightly backup runner");
  await expect(completeDrawer.getByText("Backup restore tested", { exact: true })).toBeVisible();
  await expect(completeDrawer.getByRole("link", { name: "Backup restore tested", exact: true })).toHaveCount(0);
  await expect(completeDrawer.getByText("backups.restore-tested", { exact: true })).toBeVisible();
  await expect(completeDrawer.getByText("Covered", { exact: true })).toBeVisible();
  await completeDrawer.getByRole("button", { name: "Cancel", exact: true }).last().click();
  await expect(completeDrawer).toHaveCount(0);

  // not_stated coverage reads Not assessed.
  await page.getByRole("row").filter({ hasText: notStatedSelfReported.title })
    .getByRole("button", { name: "Open task", exact: true }).click();
  const notStatedDrawer = page.getByRole("dialog", { name: notStatedSelfReported.title });
  await expect(notStatedDrawer.getByText(/Self-reported/)).toContainText("DR reporter");
  await expect(notStatedDrawer.getByText("Not assessed", { exact: true })).toBeVisible();
  await notStatedDrawer.getByRole("button", { name: "Cancel", exact: true }).last().click();
  await expect(notStatedDrawer).toHaveCount(0);

  // Tile connector renders its display label and glyph tile with no broken image.
  await page.getByRole("row").filter({ hasText: emailDomainTask.title })
    .getByRole("button", { name: "Open task", exact: true }).click();
  const emailDrawer = page.getByRole("dialog", { name: emailDomainTask.title });
  const emailLabel = emailDrawer.getByText("Email domains", { exact: true });
  await expect(emailLabel).toBeVisible();
  await expect(markOf(emailLabel)).toHaveAttribute("data-mark", manifestForm("connector", "email_domain"));
  await expect(markOf(emailLabel).locator("img")).toHaveCount(0);
  await emailDrawer.getByRole("button", { name: "Cancel", exact: true }).last().click();
  await expect(emailDrawer).toHaveCount(0);

  // Unknown provider ID falls back to the neutral tile mark and raw identifier without crashing.
  await page.getByRole("row").filter({ hasText: unknownProviderTask.title })
    .getByRole("button", { name: "Open task", exact: true }).click();
  const unknownDrawer = page.getByRole("dialog", { name: unknownProviderTask.title });
  const unknownLabel = unknownDrawer.getByText("future_connector", { exact: true });
  await expect(unknownLabel).toBeVisible();
  await expect(markOf(unknownLabel)).toHaveAttribute("data-mark", "fallback");
  await expect(markOf(unknownLabel).locator("img")).toHaveCount(0);
  await unknownDrawer.getByRole("button", { name: "Cancel", exact: true }).last().click();
  await expect(unknownDrawer).toHaveCount(0);
});

test("data subject request remediation task opens in the drawer with pseudonymised system details and capability-gated request link", async ({ page }) => {
  const ada = person("ada", "Ada Lin");
  const dsrTask: TaskPayload = {
    ...externalFindingTask(),
    id: "121",
    sourceKind: "data_subject_request",
    sourceId: "201:scope-crm",
    checkId: null,
    title: "DSR-2026-0102 · Customer CRM",
    targetName: "Customer CRM",
    provider: null,
    owner: cara,
    severity: null,
    defaultDueOn: null,
    dueOn: "2026-12-28",
    status: "open",
    fixDocument: null,
    fixedAt: null,
    fixedBy: null,
    dataSubjectRequest: {
      dsrId: "201",
      requesterRef: "DSR-2026-0102",
      requestTypes: ["erasure", "restriction"],
      scopeEntryId: "scope-crm",
      systemName: "Customer CRM",
      systemKind: "system",
    },
    history: [],
  };
  const dsrQueueItem = queueItem("open_check", {
    id: dsrTask.id,
    parentId: "dsr:201",
    revision: null,
    checkId: null,
    title: dsrTask.title,
    detail: "Data subject request",
    dueOn: dsrTask.dueOn,
  });
  const unownedDsrQueueItem = queueItem("assign_owner", {
    id: "122",
    parentId: "dsr:201",
    revision: null,
    checkId: null,
    title: "DSR-2026-0102 · Billing ledger",
    detail: "Data subject request",
    dueOn: dsrTask.dueOn,
  });

  // Program manager sees /my-work DSR routing links, Open request link, non-duplicated rights fact, and no connector label.
  let currentTask: TaskPayload = dsrTask;
  await routeHome(page, complianceManager, () => [dsrQueueItem, unownedDsrQueueItem]);
  await page.route(/\/api\/remediations\/121(?:\?|$)/, (route) => route.fulfill({ json: currentTask }));
  await page.goto("/my-work");
  const dsrRow = page.getByRole("row").filter({ hasText: dsrTask.title });
  await expect(dsrRow.getByRole("link", { name: dsrTask.title, exact: true }))
    .toHaveAttribute("href", "/data-subject-requests?request=201");
  await expect(dsrRow.getByText("Data subject request", { exact: true })).toBeVisible();

  // Unowned assign_owner DSR row routes to /data-subject-requests?request=201 instead of opening a drawer.
  const unownedRow = page.getByRole("row").filter({ hasText: unownedDsrQueueItem.title });
  await expect(unownedRow.getByText("No owner", { exact: true })).toBeVisible();
  await expect(unownedRow.getByRole("link", { name: unownedDsrQueueItem.title, exact: true }))
    .toHaveAttribute("href", "/data-subject-requests?request=201");
  await expect(unownedRow.getByRole("link", { name: "Open item", exact: true }))
    .toHaveAttribute("href", "/data-subject-requests?request=201");
  await expect(unownedRow.getByRole("button", { name: "Open task", exact: true })).toHaveCount(0);

  await dsrRow.getByRole("button", { name: "Open task", exact: true }).click();
  const managerDrawer = page.getByRole("dialog", { name: dsrTask.title });
  await expect(managerDrawer.getByText("Data subject request remediation", { exact: true })).toBeVisible();
  await expect(managerDrawer.getByText("Erasure, Restriction", { exact: true })).toBeVisible();
  await expect(managerDrawer.getByText("Cara Diaz", { exact: true })).toBeVisible();
  await expect(managerDrawer.getByRole("link", { name: "Open request", exact: true }))
    .toHaveAttribute("href", "/data-subject-requests?request=201");
  await expect(managerDrawer.locator("[data-mark]")).toHaveCount(0);
  await expect(managerDrawer.getByText("Source", { exact: true })).toHaveCount(0);
  await managerDrawer.getByRole("button", { name: "Close", exact: true }).last().click();
  await expect(managerDrawer).toHaveCount(0);

  // Open unowned task displays No owner instead of the ineligible former owner.
  currentTask = { ...dsrTask, owner: ada, unowned: true, status: "open" };
  await dsrRow.getByRole("button", { name: "Open task", exact: true }).click();
  const unownedDrawer = page.getByRole("dialog", { name: dsrTask.title });
  await expect(unownedDrawer.getByText("No owner", { exact: true })).toBeVisible();
  await expect(unownedDrawer).not.toContainText("Ada Lin");
  await expect(unownedDrawer.getByText("No longer an operator")).toHaveCount(0);
  await unownedDrawer.getByRole("button", { name: "Close", exact: true }).last().click();
  await expect(unownedDrawer).toHaveCount(0);

  // Closed task retains its historical assignee without flagging them "No longer an operator".
  currentTask = {
    ...dsrTask,
    owner: ada,
    unowned: true,
    status: "verified",
    closedBy: "decision",
    verifiedAt: "2026-12-06T12:00:00Z",
    verifiedBy: mia,
  };
  await dsrRow.getByRole("button", { name: "Open task", exact: true }).click();
  const closedDrawer = page.getByRole("dialog", { name: dsrTask.title });
  await expect(closedDrawer.getByText("Ada Lin", { exact: true })).toBeVisible();
  await expect(closedDrawer.getByText("No owner", { exact: true })).toHaveCount(0);
  await expect(closedDrawer.getByText("No longer an operator")).toHaveCount(0);
  await closedDrawer.getByRole("button", { name: "Close", exact: true }).last().click();
  await expect(closedDrawer).toHaveCount(0);

  // Member with data-subject-requests access but without vendors access still routes assign_owner DSR rows through taskRecordView to /data-subject-requests?request=201.
  await page.unrouteAll({ behavior: "ignoreErrors" });
  await routeHome(page, controlOwner, () => [unownedDsrQueueItem]);
  await page.goto("/my-work");
  const controlOwnerUnownedRow = page.getByRole("row").filter({ hasText: unownedDsrQueueItem.title });
  await expect(controlOwnerUnownedRow.getByRole("link", { name: "Open item", exact: true }))
    .toHaveAttribute("href", "/data-subject-requests?request=201");
  await expect(controlOwnerUnownedRow.getByRole("button", { name: "Open task", exact: true })).toHaveCount(0);

  // Contributor assignee lacking data-subject-requests capability sees rights and fix form without Open request.
  await page.unrouteAll({ behavior: "ignoreErrors" });
  await routeHome(page, contributor, () => [dsrQueueItem]);
  await page.route(/\/api\/remediations\/121(?:\?|$)/, (route) => route.fulfill({ json: dsrTask }));
  await page.goto("/my-work");
  await page.getByRole("row").filter({ hasText: dsrTask.title })
    .getByRole("button", { name: "Open task", exact: true }).click();
  const contributorDrawer = page.getByRole("dialog", { name: dsrTask.title });
  await expect(contributorDrawer.getByText("Erasure, Restriction", { exact: true })).toBeVisible();
  await expect(contributorDrawer.getByRole("link", { name: "Open request", exact: true })).toHaveCount(0);
  await expect(contributorDrawer.getByRole("button", { name: "Record fix", exact: true })).toBeVisible();
  await contributorDrawer.getByRole("button", { name: "Cancel", exact: true }).last().click();
  await expect(contributorDrawer).toHaveCount(0);
});
