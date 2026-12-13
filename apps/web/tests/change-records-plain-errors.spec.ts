import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import { emptyChecklist } from "../src/change-records/constants";
import { ChangeApiError, changeErrorMessage } from "../src/change-records/transport";
import type { ChangeRecord } from "../src/change-records/types";
import { person } from "./support/people";

const workspaceId = "northwind-changes";
const operatorPriya: WorkspaceAccess = {
  workspaceId,
  memberId: "priya-shah",
  role: "operator",
  presets: ["compliance_manager"],
  capabilities: [
    { capability: "program_management", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
  ],
};

const leakedSqlText = "sqlx::Error: constraint changes_category_check violated";
const csvBody = "title,category,change_type\nImported change,cloud-console-and-iam,normal";

function makeChange(overrides: Partial<ChangeRecord> = {}): ChangeRecord {
  return {
    id: "101",
    title: "Tighten production ingress firewall",
    description: "Restrict port 5432 ingress to private NAT gateway CIDRs.",
    systemScopeEntryId: null,
    systemName: null,
    systemKind: null,
    category: "cloud-console-and-iam",
    changeType: "normal",
    state: "draft",
    implementedWithoutApproval: false,
    requesterMemberId: "priya-shah",
    requester: person("priya-shah", "Priya Shah"),
    plannedAt: null,
    actualAt: null,
    riskImpactNote: null,
    testingNote: null,
    rollbackPlan: null,
    linkedTicketRef: null,
    checklist: emptyChecklist(),
    source: "manual",
    sourceName: null,
    importedAt: null,
    externalRef: null,
    submittedAt: null,
    submittedBy: null,
    approvedAt: null,
    approvedBy: null,
    approvalNote: null,
    rejectedAt: null,
    rejectedBy: null,
    rejectionReason: null,
    implementedAt: null,
    implementedBy: null,
    outcome: null,
    implementationNotes: null,
    closedAt: null,
    closedBy: null,
    closureNote: null,
    emergencyApprovalWindowHours: null,
    emergencyApprovalDueAt: null,
    emergencyApprovalStatus: "not_applicable",
    evidenceDocumentCount: 0,
    createdAt: "2026-12-05T09:00:00Z",
    updatedAt: "2026-12-05T09:00:00Z",
    ...overrides,
  };
}

function previewSuccessBody() {
  return {
    access: operatorPriya,
    sourceName: "Jira",
    summary: { totalRows: 1, newCount: 1, duplicateCount: 0, invalidCount: 0 },
    rows: [
      {
        rowNumber: 2,
        status: "new",
        title: "Imported change",
        category: "cloud-console-and-iam",
        changeType: "normal",
        externalRef: "CHG-1",
        systemName: null,
        existingChangeId: null,
        error: null,
      },
    ],
  };
}

async function expectPlainErrorAlert(container: Locator, forbiddenFragments: readonly string[]): Promise<string> {
  const alert = container.getByRole("alert").filter({ hasText: /\S/ }).first();
  await expect(alert).toBeVisible();
  const text = (await alert.innerText()).trim();
  expect(text.length).toBeGreaterThan(0);
  expect(text).not.toMatch(/\bHTTP\b/i);
  expect(text).not.toMatch(/\b(?:400|404|409|422|500|502|503|504)\b/);
  for (const fragment of forbiddenFragments) {
    expect(text).not.toContain(fragment);
  }
  return text;
}

interface MockRouteState {
  recordsById: Map<string, ChangeRecord>;
  createResponse: () => { status: number; json?: unknown; body?: string };
  csvPreviewResponse: () => { status: number; json?: unknown; body?: string };
  csvCommitResponse: () => { status: number; json?: unknown; body?: string };
  settingsResponse: () => { status: number; json?: unknown; body?: string };
}

async function installChangeErrorRoutes(page: Page, state: MockRouteState) {
  const hits = {
    systems: 0,
    create: 0,
    edit: 0,
    approve: 0,
    implement: 0,
    csvPreview: 0,
    csvCommit: 0,
    settings: 0,
    unexpectedChangePaths: [] as string[],
  };

  // Catch-all registered first so Playwright's LIFO matching evaluates it last.
  await page.route("**/api/**", (route) => {
    const pathname = new URL(route.request().url()).pathname;
    if (pathname.startsWith("/api/changes")) {
      hits.unexpectedChangePaths.push(`${route.request().method()} ${pathname}`);
    }
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operatorPriya }));
  await page.route(/\/api\/documents(?:\?|$)/, (route) => route.fulfill({
    json: {
      access: operatorPriya,
      limits: { maxBytes: 8 * 1024 * 1024, contentTypes: ["application/pdf"] },
      documents: [],
      total: 0,
      nextBefore: null,
    },
  }));

  // Single-record routes match numeric IDs only and are registered before static /changes/* routes.
  await page.route(/\/api\/changes\/(\d+)\/approve(?:\?|$)/, (route) => {
    hits.approve += 1;
    return route.fulfill({
      status: 500,
      json: { error: "internal_error", message: leakedSqlText },
    });
  });
  await page.route(/\/api\/changes\/(\d+)\/implement(?:\?|$)/, (route) => {
    hits.implement += 1;
    return route.fulfill({
      status: 500,
      json: { error: "internal_error", message: leakedSqlText },
    });
  });
  await page.route(/\/api\/changes\/(\d+)(?:\?|$)/, (route) => {
    const match = route.request().url().match(/\/api\/changes\/(\d+)/);
    const id = match?.[1] ?? "";
    if (route.request().method() === "PUT") {
      hits.edit += 1;
      return route.fulfill({
        status: 500,
        json: { error: "internal_error", message: leakedSqlText },
      });
    }
    const record = state.recordsById.get(id);
    if (!record) return route.fulfill({ status: 404, json: { error: "not_found" } });
    return route.fulfill({
      json: {
        access: operatorPriya,
        change: record,
        evidenceDocuments: [],
        history: [],
        nextHistoryBefore: null,
      },
    });
  });

  // Static /changes/* routes registered after the single-record route so they are matched first.
  await page.route(/\/api\/changes\/systems(?:\?|$)/, (route) => {
    hits.systems += 1;
    return route.fulfill({
      json: { access: operatorPriya, systems: [], nextAfter: null },
    });
  });
  await page.route(/\/api\/changes\/settings(?:\?|$)/, (route) => {
    if (route.request().method() === "PUT") {
      hits.settings += 1;
      return route.fulfill(state.settingsResponse());
    }
    return route.fulfill({
      json: {
        access: operatorPriya,
        settings: { emergencyApprovalWindowHours: 24, updatedAt: null, updatedBy: null },
      },
    });
  });
  await page.route(/\/api\/changes\/imports\/preview(?:\?|$)/, (route) => {
    hits.csvPreview += 1;
    return route.fulfill(state.csvPreviewResponse());
  });
  await page.route(/\/api\/changes\/imports(?:\?|$)/, (route) => {
    hits.csvCommit += 1;
    return route.fulfill(state.csvCommitResponse());
  });
  await page.route(/\/api\/changes(?:\?|$)/, (route) => {
    if (route.request().method() === "POST") {
      hits.create += 1;
      return route.fulfill(state.createResponse());
    }
    return route.fulfill({
      json: {
        access: operatorPriya,
        changes: [...state.recordsById.values()],
        total: state.recordsById.size,
        nextAfter: null,
        settings: { emergencyApprovalWindowHours: 24, updatedAt: null, updatedBy: null },
      },
    });
  });

  return hits;
}

test("changeErrorMessage honors overrides.not_found on bare 404 and coded not_found", () => {
  const customOverride = "Custom non-record 404 override.";
  const recordMissing = changeErrorMessage(new ChangeApiError(404), "Fallback.");
  expect(recordMissing).not.toBe("Fallback.");
  expect(changeErrorMessage(new ChangeApiError(404), "Fallback.", { not_found: customOverride })).toBe(customOverride);
  expect(changeErrorMessage(new ChangeApiError(404, "not_found"), "Fallback.", { not_found: customOverride }))
    .toBe(customOverride);
});

test("change record mutations show plain errors instead of HTTP codes or server text and keep typed input", async ({ page }) => {
  const draftRecord = makeChange({ id: "201", title: "Draft firewall update", state: "draft" });
  const awaitingRecord = makeChange({
    id: "202",
    title: "Awaiting firewall update",
    state: "awaiting_approval",
    requesterMemberId: "alex-kim",
    requester: person("alex-kim", "Alex Kim"),
    submittedAt: "2026-12-06T09:00:00Z",
    submittedBy: person("alex-kim", "Alex Kim"),
  });
  const approvedRecord = makeChange({
    id: "203",
    title: "Approved firewall update",
    state: "approved",
    approvedAt: "2026-12-06T10:00:00Z",
    approvedBy: person("alex-kim", "Alex Kim"),
  });
  const recordsById = new Map<string, ChangeRecord>([
    [draftRecord.id, draftRecord],
    [awaitingRecord.id, awaitingRecord],
    [approvedRecord.id, approvedRecord],
  ]);

  let createFailMode: "bare500" | "serverText422" = "bare500";
  const hits = await installChangeErrorRoutes(page, {
    recordsById,
    createResponse: () => (
      createFailMode === "bare500"
        ? { status: 500, json: { error: "internal_error" } }
        : { status: 422, json: { error: "invalid_change", message: leakedSqlText } }
    ),
    csvPreviewResponse: () => ({ status: 200, json: previewSuccessBody() }),
    csvCommitResponse: () => ({ status: 500, json: { error: "internal_error", message: leakedSqlText } }),
    settingsResponse: () => ({ status: 500, json: { error: "internal_error", message: leakedSqlText } }),
  });

  // 1. Create: bare HTTP 500 and HTTP 422 with raw SQL message keep typed input and show plain text.
  await page.goto("/changes");
  await page.getByRole("button", { name: "New change", exact: true }).first().click();
  const createDrawer = page.getByRole("dialog", { name: "New change record" });
  const titleInput = createDrawer.getByRole("textbox", { name: /^Title/ });
  const descInput = createDrawer.getByRole("textbox", { name: /^Description/ });
  await titleInput.fill("Firewall ingress rule update");
  await descInput.fill("Restrict ingress to bastion CIDR.");
  await createDrawer.getByRole("combobox", { name: /^Category/ }).click();
  await page.getByRole("option", { name: /Cloud console, IAM/ }).click();
  await createDrawer.getByRole("button", { name: "Save change", exact: true }).click();

  await expectPlainErrorAlert(createDrawer, ["Change request failed", "sqlx::Error", leakedSqlText]);
  await expect(titleInput).toHaveValue("Firewall ingress rule update");
  await expect(descInput).toHaveValue("Restrict ingress to bastion CIDR.");
  expect(hits.systems).toBeGreaterThan(0);

  createFailMode = "serverText422";
  await createDrawer.getByRole("button", { name: "Save change", exact: true }).click();
  await expectPlainErrorAlert(createDrawer, ["Change request failed", "sqlx::Error", leakedSqlText]);
  await expect(titleInput).toHaveValue("Firewall ingress rule update");
  expect(hits.create).toBe(2);

  // 2. Edit: HTTP 500 with server text keeps edited input and shows plain text.
  await page.goto("/changes/201");
  await page.getByRole("button", { name: "Edit details", exact: true }).click();
  const editDrawer = page.getByRole("dialog", { name: "Edit change record" });
  const editTitle = editDrawer.getByRole("textbox", { name: /^Title/ });
  await editTitle.fill("Edited firewall update");
  await editDrawer.getByRole("button", { name: "Save change", exact: true }).click();
  await expectPlainErrorAlert(editDrawer, ["Change request failed", "sqlx::Error", leakedSqlText]);
  await expect(editTitle).toHaveValue("Edited firewall update");
  expect(hits.edit).toBe(1);

  // 3. Approve: HTTP 500 with server text keeps note and shows plain text.
  await page.goto("/changes/202");
  await page.getByRole("button", { name: "Approve change", exact: true }).click();
  const approveDialog = page.getByRole("dialog", { name: "Approve change" });
  const approveNote = approveDialog.getByRole("textbox", { name: /^Approval note/ });
  await approveNote.fill("Verified firewall diff.");
  await approveDialog.getByRole("button", { name: "Approve change", exact: true }).click();
  await expectPlainErrorAlert(approveDialog, ["Change request failed", "sqlx::Error", leakedSqlText]);
  await expect(approveNote).toHaveValue("Verified firewall diff.");
  expect(hits.approve).toBe(1);

  // 4. Implement: HTTP 500 with server text keeps notes and shows plain text.
  await page.goto("/changes/203");
  await page.getByRole("button", { name: "Record implementation", exact: true }).click();
  const implementDrawer = page.getByRole("dialog", { name: "Record implementation" });
  const implNotes = implementDrawer.getByRole("textbox", { name: /^Implementation notes/ });
  await implNotes.fill("Verified ingress blocked on port 5432.");
  await implementDrawer.getByRole("radio", { name: /^Successful/ }).check();
  await implementDrawer.getByRole("button", { name: "Record implementation", exact: true }).click();
  await expectPlainErrorAlert(implementDrawer, ["Change request failed", "sqlx::Error", leakedSqlText]);
  await expect(implNotes).toHaveValue("Verified ingress blocked on port 5432.");
  expect(hits.implement).toBe(1);
  expect(hits.unexpectedChangePaths).toEqual([]);
});

test("CSV import commit and preview HTTP 500 with server text hit their mocks, show plain text, and keep preview and input", async ({ page }) => {
  const recordsById = new Map<string, ChangeRecord>();
  let csvPreviewFails = false;
  const hits = await installChangeErrorRoutes(page, {
    recordsById,
    createResponse: () => ({ status: 500, json: { error: "internal_error" } }),
    csvPreviewResponse: () => (
      csvPreviewFails
        ? { status: 500, json: { error: "internal_error", message: leakedSqlText } }
        : { status: 200, json: previewSuccessBody() }
    ),
    csvCommitResponse: () => ({
      status: 500,
      json: { error: "internal_error", message: leakedSqlText },
    }),
    settingsResponse: () => ({ status: 500, json: { error: "internal_error", message: leakedSqlText } }),
  });

  await page.goto("/changes");
  await page.getByRole("button", { name: "Import CSV", exact: true }).click();
  const csvDrawer = page.getByRole("dialog", { name: "Import changes from CSV" });
  const sourceInput = csvDrawer.getByRole("textbox", { name: /^Source name/ });
  await sourceInput.fill("Jira");
  await csvDrawer.getByRole("radio", { name: "Paste CSV text" }).click();
  const csvContentInput = csvDrawer.getByRole("textbox", { name: /^CSV content/ });
  await csvContentInput.fill(csvBody);

  // Preview succeeds, then CSV commit hits the 500 + raw server text handler directly.
  await csvDrawer.getByRole("button", { name: "Preview import", exact: true }).click();
  await expect(csvDrawer.getByRole("button", { name: "Import changes", exact: true })).toBeVisible();
  await csvDrawer.getByRole("button", { name: "Import changes", exact: true }).click();

  await expectPlainErrorAlert(csvDrawer, ["Change request failed", "sqlx::Error", leakedSqlText]);
  expect(hits.csvCommit).toBe(1);
  await expect(csvDrawer.getByRole("button", { name: "Import changes", exact: true })).toBeVisible();
  await expect(csvDrawer.getByText("Imported change")).toBeVisible();

  // Returning to Step 1 preserves typed source name and CSV text, and preview 500 also stays plain.
  await csvDrawer.getByRole("button", { name: "Back", exact: true }).click();
  await expect(sourceInput).toHaveValue("Jira");
  await expect(csvContentInput).toHaveValue(csvBody);

  csvPreviewFails = true;
  await csvDrawer.getByRole("button", { name: "Preview import", exact: true }).click();
  await expectPlainErrorAlert(csvDrawer, ["Change request failed", "sqlx::Error", leakedSqlText]);
  expect(hits.csvPreview).toBe(2);
  await expect(sourceInput).toHaveValue("Jira");
  await expect(csvContentInput).toHaveValue(csvBody);
  expect(hits.unexpectedChangePaths).toEqual([]);
});

test("non-record change mutations show plain non-record errors on bare HTTP 404 and keep typed input", async ({ page }) => {
  const recordMissingMessage = changeErrorMessage(new ChangeApiError(404), "");
  const recordsById = new Map<string, ChangeRecord>();
  let csvPreviewBare404 = true;

  const hits = await installChangeErrorRoutes(page, {
    recordsById,
    createResponse: () => ({ status: 404, body: "" }),
    csvPreviewResponse: () => (
      csvPreviewBare404
        ? { status: 404, body: "" }
        : { status: 200, json: previewSuccessBody() }
    ),
    csvCommitResponse: () => ({ status: 404, body: "" }),
    settingsResponse: () => ({ status: 404, body: "" }),
  });

  // 1. Create on bare 404.
  await page.goto("/changes");
  await page.getByRole("button", { name: "New change", exact: true }).first().click();
  const createDrawer = page.getByRole("dialog", { name: "New change record" });
  const titleInput = createDrawer.getByRole("textbox", { name: /^Title/ });
  const descInput = createDrawer.getByRole("textbox", { name: /^Description/ });
  await titleInput.fill("Firewall ingress rule update");
  await descInput.fill("Restrict ingress to bastion CIDR.");
  await createDrawer.getByRole("combobox", { name: /^Category/ }).click();
  await page.getByRole("option", { name: /Cloud console, IAM/ }).click();
  await createDrawer.getByRole("button", { name: "Save change", exact: true }).click();

  await expectPlainErrorAlert(createDrawer, ["Change request failed", recordMissingMessage]);
  expect(hits.create).toBe(1);
  expect(hits.systems).toBeGreaterThan(0);
  await expect(titleInput).toHaveValue("Firewall ingress rule update");

  // 2. CSV preview and CSV commit on bare 404.
  await page.goto("/changes");
  await page.getByRole("button", { name: "Import CSV", exact: true }).click();
  const csvDrawer = page.getByRole("dialog", { name: "Import changes from CSV" });
  const sourceInput = csvDrawer.getByRole("textbox", { name: /^Source name/ });
  await sourceInput.fill("Jira");
  await csvDrawer.getByRole("radio", { name: "Paste CSV text" }).click();
  const csvContentInput = csvDrawer.getByRole("textbox", { name: /^CSV content/ });
  await csvContentInput.fill(csvBody);
  await csvDrawer.getByRole("button", { name: "Preview import", exact: true }).click();

  await expectPlainErrorAlert(csvDrawer, ["Change request failed", recordMissingMessage]);
  expect(hits.csvPreview).toBe(1);
  await expect(sourceInput).toHaveValue("Jira");
  await expect(csvContentInput).toHaveValue(csvBody);

  csvPreviewBare404 = false;
  await csvDrawer.getByRole("button", { name: "Preview import", exact: true }).click();
  await expect(csvDrawer.getByRole("button", { name: "Import changes", exact: true })).toBeVisible();
  await csvDrawer.getByRole("button", { name: "Import changes", exact: true }).click();

  await expectPlainErrorAlert(csvDrawer, ["Change request failed", recordMissingMessage]);
  expect(hits.csvCommit).toBe(1);
  await expect(csvDrawer.getByText("Imported change")).toBeVisible();

  // 3. Emergency approval window settings on bare 404.
  await page.goto("/changes");
  await page.getByRole("button", { name: "More change register actions" }).click();
  await page.getByRole("menuitem", { name: "Emergency approval window" }).click();
  const settingDialog = page.getByRole("dialog", { name: "Emergency approval window" });
  const hoursInput = settingDialog.getByRole("textbox", { name: /^Approval window \(hours\)/ });
  await hoursInput.fill("48");
  await settingDialog.getByRole("button", { name: "Save window", exact: true }).click();

  await expectPlainErrorAlert(settingDialog, ["Change request failed", recordMissingMessage]);
  expect(hits.settings).toBe(1);
  await expect(hoursInput).toHaveValue("48");
  expect(hits.unexpectedChangePaths).toEqual([]);
});
