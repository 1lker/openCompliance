import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import { person } from "./support/people";
import { notifications } from "./support/toast";

const contributor: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "cara",
  role: "operator",
  presets: ["contributor"],
  capabilities: [{ capability: "contribution", reach: "assigned_work" }],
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
const emptyGroup = { total: 0, items: [], nextCursor: null };
const FINDING_ID = "finding-tls-ingress";
const TASK_ID = "71";
const TASK_TITLE = "Disable TLS 1.1 on legacy payment ingress";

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
    defaultDueOn: "2026-12-31",
    dueOn: "2026-12-31",
    dueReason: null,
    overdue: false,
    status: "open",
    closedBy: null,
    proofCheckId: null,
    proofCheckedAt: null,
    fixDocument: null,
    fixedAt: null,
    fixedBy: null,
    selfVerified: false,
    fixerMayVerify: false,
    closureNote: null,
    vendor: null,
    verifiedAt: null,
    verifiedBy: null,
    checkDetail: null,
    history: [
      { kind: "assigned", actor: mia, owner: cara, recordedAt: "2026-12-01T09:05:00Z" },
    ],
    ...overrides,
  };
}

function externalFindingRow(primaryAction: "open_check" | "verify_fix" | "assign_owner", id = TASK_ID, title = TASK_TITLE) {
  return {
    kind: "remediation_task",
    primaryAction,
    id,
    parentId: null,
    revision: null,
    checkId: null,
    evidenceRevisionDigest: null,
    title,
    detail: null,
    dueOn: null,
    waitingSince: null,
    count: 1,
  };
}

function workQueue(access: WorkspaceAccess, items: object[]) {
  return {
    access,
    asOf: "2026-12-06T12:00:00Z",
    dueSoonDays: 7,
    asked: ["remediation_task"],
    groups: {
      overdue: emptyGroup,
      dueSoon: emptyGroup,
      upcoming: emptyGroup,
      waiting: emptyGroup,
      noDate: items.length ? { total: items.length, items, nextCursor: null } : emptyGroup,
    },
  };
}

async function signedInAs(page: Page, access: WorkspaceAccess) {
  await page.unroute("**/api/authentication");
  await page.unroute("**/api/session");
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
}

async function uploadAndSubmitFix(drawer: Locator, fileName: string, docTitle: string, submitLabel: "Record fix" | "Replace fix") {
  await drawer.locator('input[type="file"]').setInputFiles({
    name: fileName,
    mimeType: "application/pdf",
    buffer: Buffer.from(`%PDF-1.7 ${docTitle}`),
  });
  await drawer.getByLabel("Document title").fill(docTitle);
  await drawer.getByRole("button", { name: submitLabel, exact: true }).click();
}

test("external finding fix lifecycle: record fix, send back with reason, preserve history, replace fix, and verify from My work", async ({ page }) => {
  let activeAccess: WorkspaceAccess = contributor;
  let current: TaskPayload = externalFindingTask();
  let nextDocId = 90;
  const fixRequests: unknown[] = [];
  const sendBackRequests: unknown[] = [];
  const verifyRequests: unknown[] = [];

  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: activeAccess }));
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => {
    const items = activeAccess.memberId === cara.id
      ? (current.status === "open" ? [externalFindingRow("open_check")] : [])
      : (current.status === "fixed" ? [externalFindingRow("verify_fix")] : []);
    return route.fulfill({ json: workQueue(activeAccess, items) });
  });
  await page.route(new RegExp(`/api/remediations/${TASK_ID}(?:\\?|$)`), (route) => route.fulfill({ json: current }));
  await page.route(new RegExp(`/api/remediations/${TASK_ID}/documents\\?`), (route) => {
    const params = new URL(route.request().url()).searchParams;
    nextDocId += 1;
    const id = String(nextDocId);
    const title = params.get("title") ?? "Uploaded fix";
    return route.fulfill({ status: 201, json: { document: { id, title }, version: { version: 1 } } });
  });
  await page.route(`**/api/remediations/${TASK_ID}/fix`, (route) => {
    const body = route.request().postDataJSON() as { documentId: string; documentVersion: number };
    fixRequests.push(body);
    const title = body.documentId === "91" ? "Initial ingress config" : "Updated ingress config with intermediate CA";
    const doc: FixDoc = { id: body.documentId, version: body.documentVersion, title };
    const fixedAt = body.documentId === "91" ? "2026-12-06T10:00:00Z" : "2026-12-06T11:30:00Z";
    current = {
      ...current,
      status: "fixed",
      fixDocument: doc,
      fixedAt,
      fixedBy: cara,
      history: [...current.history, { kind: "fixed", actor: cara, owner: null, recordedAt: fixedAt, fixDocument: doc }],
    };
    return route.fulfill({ json: current });
  });
  await page.route(`**/api/remediations/${TASK_ID}/send-back`, (route) => {
    const body = route.request().postDataJSON() as { workspaceId: string; memberId: string; reason: string };
    sendBackRequests.push(body);
    const returnedDoc = current.fixDocument ?? undefined;
    const returnedAt = "2026-12-06T10:45:00Z";
    current = {
      ...current,
      status: "open",
      fixDocument: null,
      fixedAt: null,
      fixedBy: null,
      history: [
        ...current.history,
        { kind: "returned", actor: mia, owner: null, recordedAt: returnedAt, note: body.reason, fixDocument: returnedDoc },
      ],
    };
    return route.fulfill({ json: current });
  });
  await page.route(`**/api/remediations/${TASK_ID}/verify`, (route) => {
    verifyRequests.push(route.request().postDataJSON());
    const verifiedDoc = current.fixDocument ?? undefined;
    const verifiedAt = "2026-12-06T12:00:00Z";
    current = {
      ...current,
      status: "verified",
      closedBy: "evidence",
      verifiedAt,
      verifiedBy: mia,
      history: [...current.history, { kind: "verified", actor: mia, owner: null, recordedAt: verifiedAt, fixDocument: verifiedDoc }],
    };
    return route.fulfill({ json: current });
  });

  // 1. Assignee records the initial fix from My work.
  await page.goto("/my-work");
  const assigneeRow = page.getByRole("row").filter({ hasText: TASK_TITLE });
  await assigneeRow.getByRole("button", { name: "Open task", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: TASK_TITLE });
  await expect(drawer.getByRole("button", { name: "Verify fix", exact: true })).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Send back", exact: true })).toHaveCount(0);
  await uploadAndSubmitFix(drawer, "ingress-v1.pdf", "Initial ingress config", "Record fix");
  await expect(drawer).toHaveCount(0);
  await expect(page.getByRole("row").filter({ hasText: TASK_TITLE })).toHaveCount(0);

  // 2. Program management opens the external finding's fix from My work and sends it back with a reason.
  activeAccess = complianceManager;
  await page.goto("/my-work");
  const managerRow = page.getByRole("row").filter({ hasText: TASK_TITLE });
  await managerRow.getByRole("button", { name: "Verify fix", exact: true }).click();
  await expect(drawer.getByRole("link", { name: "Open finding", exact: true }))
    .toHaveAttribute("href", `/external-findings?finding=${FINDING_ID}&tab=remediation`);
  await expect(drawer.locator("dl").getByRole("link", { name: "Initial ingress config", exact: true }))
    .toHaveAttribute("href", /document=91/);
  await expect(drawer.getByRole("list", { name: "Task history" }).getByRole("link", { name: "Initial ingress config", exact: true }))
    .toHaveAttribute("href", /document=91/);

  await drawer.getByRole("button", { name: "Send back", exact: true }).click();
  const sendBackDialog = page.getByRole("dialog", { name: "Send fix back" });
  await expect(sendBackDialog).toBeVisible();
  // Empty reason is refused client-side before sending a request.
  await sendBackDialog.getByRole("button", { name: "Send back", exact: true }).click();
  expect(sendBackRequests).toEqual([]);
  await expect(sendBackDialog.getByLabel("Reason")).toHaveAttribute("aria-invalid", "true");

  const reason = "TLS 1.1 is still enabled on the EU failover listener.";
  await sendBackDialog.getByLabel("Reason").fill(reason);
  await sendBackDialog.getByRole("button", { name: "Send back", exact: true }).click();
  await expect(sendBackDialog).toHaveCount(0);
  await expect(drawer).toHaveCount(0);
  await expect(page.getByRole("row").filter({ hasText: TASK_TITLE })).toHaveCount(0);
  expect(sendBackRequests).toEqual([{ workspaceId: "northwind", memberId: "mia", reason }]);

  // 3. The returned task reappears as open in the assignee's My work with history preserved; assignee records a new fix.
  activeAccess = contributor;
  await page.goto("/my-work");
  await page.getByRole("row").filter({ hasText: TASK_TITLE }).getByRole("button", { name: "Open task", exact: true }).click();
  const historyList = drawer.getByRole("list", { name: "Task history" });
  await expect(historyList).toContainText("Fix sent back");
  await expect(historyList).toContainText("Initial ingress config");
  await expect(historyList).toContainText(reason);
  await expect(historyList).toContainText(mia.displayName);

  await uploadAndSubmitFix(drawer, "ingress-v2.pdf", "Updated ingress config with intermediate CA", "Record fix");
  await expect(drawer).toHaveCount(0);
  await expect(page.getByRole("row").filter({ hasText: TASK_TITLE })).toHaveCount(0);
  expect(fixRequests).toEqual([
    { workspaceId: "northwind", memberId: "cara", documentId: "91", documentVersion: 1 },
    { workspaceId: "northwind", memberId: "cara", documentId: "92", documentVersion: 1 },
  ]);

  // 4. Program management verifies the replacement fix directly from the external finding's My work row.
  activeAccess = complianceManager;
  await page.goto("/my-work");
  await page.getByRole("row").filter({ hasText: TASK_TITLE }).getByRole("button", { name: "Verify fix", exact: true }).click();
  await expect(drawer.locator("dl").getByRole("link", { name: "Updated ingress config with intermediate CA", exact: true }))
    .toHaveAttribute("href", /document=92/);
  const managerHistory = drawer.getByRole("list", { name: "Task history" });
  await expect(managerHistory).toContainText(reason);
  await expect(managerHistory.getByRole("link", { name: "Updated ingress config with intermediate CA", exact: true }))
    .toHaveAttribute("href", /document=92/);
  await drawer.getByRole("button", { name: "Verify fix", exact: true }).click();

  await expect(drawer).toHaveCount(0);
  await expect(notifications(page)).toContainText("Fix verified");
  await expect(page.getByRole("row").filter({ hasText: TASK_TITLE })).toHaveCount(0);
  expect(verifyRequests).toEqual([{ workspaceId: "northwind", memberId: "mia" }]);
});

test("separation of duties on external finding tasks: fixer cannot self-verify while another program manager exists, and contributor cannot verify or send back", async ({ page }) => {
  const fixedDoc: FixDoc = { id: "95", version: 1, title: "Key rotation log" };
  let current = externalFindingTask({
    status: "fixed",
    owner: cara,
    fixDocument: fixedDoc,
    fixedAt: "2026-12-06T10:00:00Z",
    fixedBy: mia,
    fixerMayVerify: false,
  });

  await signedInAs(page, complianceManager);
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => route.fulfill({
    json: workQueue(complianceManager, [externalFindingRow("verify_fix")]),
  }));
  await page.route(new RegExp(`/api/remediations/${TASK_ID}(?:\\?|$)`), (route) => route.fulfill({ json: current }));
  await page.route(`**/api/remediations/${TASK_ID}/verify`, (route) => {
    current = {
      ...current,
      status: "verified",
      closedBy: "evidence",
      verifiedAt: "2026-12-06T11:00:00Z",
      verifiedBy: mia,
      selfVerified: true,
    };
    return route.fulfill({ json: current });
  });

  await page.goto("/my-work");
  const row = page.getByRole("row").filter({ hasText: TASK_TITLE });
  await row.getByRole("button", { name: "Verify fix", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: TASK_TITLE });
  await expect(drawer.getByRole("link", { name: "Open finding", exact: true }))
    .toHaveAttribute("href", `/external-findings?finding=${FINDING_ID}&tab=remediation`);
  await expect(drawer.getByRole("button", { name: "Verify fix", exact: true })).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Send back", exact: true })).toBeVisible();
  await drawer.getByRole("button", { name: "Close", exact: true }).last().click();
  await expect(drawer).toHaveCount(0);

  // When no other program manager exists, self-verification is permitted and recorded as Self-verified.
  current = { ...current, fixerMayVerify: true };
  await row.getByRole("button", { name: "Verify fix", exact: true }).click();
  await drawer.getByRole("button", { name: "Verify fix", exact: true }).click();
  await expect(drawer).toHaveCount(0);
  await row.getByRole("button", { name: "Verify fix", exact: true }).click();
  await expect(drawer.getByText("Self-verified", { exact: false })).toBeVisible();
  await drawer.getByRole("button", { name: "Close", exact: true }).last().click();

  // Someone without program management never sees Verify fix or Send back.
  await signedInAs(page, contributor);
  await page.unroute(/\/api\/my-work(?:\?|$)/);
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => route.fulfill({
    json: workQueue(contributor, [externalFindingRow("open_check")]),
  }));
  current = externalFindingTask({
    status: "fixed",
    owner: cara,
    fixDocument: fixedDoc,
    fixedAt: "2026-12-06T10:00:00Z",
    fixedBy: cara,
  });
  await page.goto("/my-work");
  await page.getByRole("row").filter({ hasText: TASK_TITLE }).getByRole("button", { name: "Open task", exact: true }).click();
  await expect(drawer.getByRole("button", { name: "Verify fix", exact: true })).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Send back", exact: true })).toHaveCount(0);
});

test("assignee can replace an unverified recorded fix directly from the drawer", async ({ page }) => {
  const fixedDoc: FixDoc = { id: "96", version: 1, title: "Draft screenshot" };
  let current = externalFindingTask({
    status: "fixed",
    owner: cara,
    fixDocument: fixedDoc,
    fixedAt: "2026-12-06T10:00:00Z",
    fixedBy: cara,
  });
  const postedFixes: unknown[] = [];

  await signedInAs(page, contributor);
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => route.fulfill({
    json: workQueue(contributor, [externalFindingRow("open_check")]),
  }));
  await page.route(new RegExp(`/api/remediations/${TASK_ID}(?:\\?|$)`), (route) => route.fulfill({ json: current }));
  await page.route(new RegExp(`/api/remediations/${TASK_ID}/documents\\?`), (route) =>
    route.fulfill({ status: 201, json: { document: { id: "97" }, version: { version: 1 } } }));
  await page.route(`**/api/remediations/${TASK_ID}/fix`, (route) => {
    postedFixes.push(route.request().postDataJSON());
    current = {
      ...current,
      fixDocument: { id: "97", version: 1, title: "Verified TLS scan output" },
      fixedAt: "2026-12-06T11:00:00Z",
    };
    return route.fulfill({ json: current });
  });

  await page.goto("/my-work");
  await page.getByRole("row").filter({ hasText: TASK_TITLE }).getByRole("button", { name: "Open task", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: TASK_TITLE });
  await expect(drawer.locator('input[type="file"]')).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Record fix", exact: true })).toHaveCount(0);
  await drawer.getByRole("button", { name: "Replace fix", exact: true }).click();
  await expect(drawer.locator('input[type="file"]')).toHaveCount(1);

  // Backing out restores the recorded fix summary without closing the drawer.
  await drawer.getByRole("button", { name: "Keep recorded fix", exact: true }).click();
  await expect(drawer.locator('input[type="file"]')).toHaveCount(0);

  await drawer.getByRole("button", { name: "Replace fix", exact: true }).click();
  await uploadAndSubmitFix(drawer, "tls-scan.pdf", "Verified TLS scan output", "Replace fix");
  await expect(drawer).toHaveCount(0);
  expect(postedFixes).toEqual([{ workspaceId: "northwind", memberId: "cara", documentId: "97", documentVersion: 1 }]);
});

test("send-back recovers from server failure, reloads on conflict, and revalidates session on refusal", async ({ page }) => {
  let sessions = 0;
  let current = externalFindingTask({
    sourceKind: "review_disposition",
    sourceId: "chk-tls-1",
    checkId: "chk-tls-1",
    status: "fixed",
    fixDocument: { id: "98", version: 1, title: "Policy screenshot" },
    fixedAt: "2026-12-06T10:00:00Z",
    fixedBy: cara,
  });
  const queueItem = { ...externalFindingRow("verify_fix"), checkId: "chk-tls-1" };

  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => {
    sessions += 1;
    return route.fulfill({ json: complianceManager });
  });
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => route.fulfill({ json: workQueue(complianceManager, [queueItem]) }));
  await page.route(new RegExp(`/api/remediations/${TASK_ID}(?:\\?|$)`), (route) => route.fulfill({ json: current }));

  const statuses = [500, 200];
  await page.route(`**/api/remediations/${TASK_ID}/send-back`, (route) => {
    const status = statuses.shift() ?? 200;
    if (status !== 200) return route.fulfill({ status, json: { error: "failed" } });
    return route.fulfill({ json: { ...current, status: "open", fixDocument: null, fixedAt: null, fixedBy: null } });
  });

  await page.goto("/my-work");
  await page.getByRole("row").filter({ hasText: TASK_TITLE }).getByRole("button", { name: "Verify fix", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: TASK_TITLE });
  await drawer.getByRole("button", { name: "Send back", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Send fix back" });
  const note = "Missing timestamp on the screenshot.";
  await dialog.getByLabel("Reason").fill(note);
  await dialog.getByRole("button", { name: "Send back", exact: true }).click();

  // Failure stays in the dialog and keeps the typed reason so retrying succeeds.
  await expect(dialog.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  await expect(dialog.getByLabel("Reason")).toHaveValue(note);
  await dialog.getByRole("button", { name: "Send back", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await expect(drawer).toHaveCount(0);

  // 409 conflict closes the dialog and re-reads the task in the drawer.
  await page.unroute(`**/api/remediations/${TASK_ID}/send-back`);
  await page.route(`**/api/remediations/${TASK_ID}/send-back`, (route) => {
    current = { ...current, status: "verified", closedBy: "evidence", verifiedAt: "2026-12-06T11:15:00Z", verifiedBy: mia };
    return route.fulfill({ status: 409, json: { error: "remediation_conflict" } });
  });
  await page.getByRole("row").filter({ hasText: TASK_TITLE }).getByRole("button", { name: "Verify fix", exact: true }).click();
  await drawer.getByRole("button", { name: "Send back", exact: true }).click();
  await dialog.getByLabel("Reason").fill("Already handled elsewhere.");
  await dialog.getByRole("button", { name: "Send back", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await expect(drawer.getByText("Verified", { exact: true })).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Send back", exact: true })).toHaveCount(0);
  await drawer.getByRole("button", { name: "Close", exact: true }).last().click();

  // 403 refusal triggers session revalidation.
  current = externalFindingTask({
    sourceKind: "review_disposition",
    sourceId: "chk-tls-1",
    checkId: "chk-tls-1",
    status: "fixed",
    fixDocument: { id: "98", version: 1, title: "Policy screenshot" },
    fixedAt: "2026-12-06T10:00:00Z",
    fixedBy: cara,
  });
  await page.unroute(`**/api/remediations/${TASK_ID}/send-back`);
  await page.route(`**/api/remediations/${TASK_ID}/send-back`, (route) =>
    route.fulfill({ status: 403, json: { error: "role_not_allowed" } }));
  const seenSessions = sessions;
  await page.getByRole("row").filter({ hasText: TASK_TITLE }).getByRole("button", { name: "Verify fix", exact: true }).click();
  await drawer.getByRole("button", { name: "Send back", exact: true }).click();
  await dialog.getByLabel("Reason").fill("Unauthorized retry.");
  await dialog.getByRole("button", { name: "Send back", exact: true }).click();
  await expect.poll(() => sessions).toBeGreaterThan(seenSessions);
});

test("an unowned external finding remediation row links to External findings without opening a drawer", async ({ page }) => {
  await signedInAs(page, complianceManager);
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => route.fulfill({
    json: workQueue(complianceManager, [externalFindingRow("assign_owner")]),
  }));

  await page.goto("/my-work");
  const row = page.getByRole("row").filter({ hasText: TASK_TITLE });
  await expect(row.getByRole("link", { name: "Assign owner", exact: true })).toHaveAttribute("href", "/external-findings");
  await expect(page.getByRole("dialog")).toHaveCount(0);
});
