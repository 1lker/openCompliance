import { expect, test, type Locator } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import { emptyChecklist } from "../src/change-records/constants";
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

async function expectPlainErrorAlert(container: Locator, forbiddenFragments: readonly string[]) {
  const alert = container.getByRole("alert").filter({ hasText: /\S/ }).first();
  await expect(alert).toBeVisible();
  const text = (await alert.innerText()).trim();
  expect(text.length).toBeGreaterThan(0);
  expect(text).not.toMatch(/\bHTTP\b/i);
  expect(text).not.toMatch(/\b(?:400|404|409|422|500|502|503|504)\b/);
  for (const fragment of forbiddenFragments) {
    expect(text).not.toContain(fragment);
  }
}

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
  let csvPreviewFails = true;
  const leakedSqlText = "sqlx::Error: constraint changes_category_check violated";

  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operatorPriya }));
  await page.route(/\/api\/changes\/systems(?:\?|$)/, (route) => route.fulfill({
    json: { access: operatorPriya, systems: [], nextAfter: null },
  }));
  await page.route(/\/api\/documents(?:\?|$)/, (route) => route.fulfill({
    json: {
      access: operatorPriya,
      limits: { maxBytes: 8 * 1024 * 1024, contentTypes: ["application/pdf"] },
      documents: [],
      total: 0,
      nextBefore: null,
    },
  }));
  await page.route("**/api/changes/imports/preview", (route) => {
    if (csvPreviewFails) {
      return route.fulfill({
        status: 500,
        json: { error: "internal_error", message: leakedSqlText },
      });
    }
    return route.fulfill({
      json: {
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
      },
    });
  });
  await page.route("**/api/changes/imports", (route) => route.fulfill({
    status: 500,
    json: { error: "internal_error", message: leakedSqlText },
  }));
  await page.route(/\/api\/changes\/([^/?]+)\/approve$/, (route) => route.fulfill({
    status: 500,
    json: { error: "internal_error", message: leakedSqlText },
  }));
  await page.route(/\/api\/changes\/([^/?]+)\/implement$/, (route) => route.fulfill({
    status: 500,
    json: { error: "internal_error", message: leakedSqlText },
  }));
  await page.route(/\/api\/changes\/([^/?]+)(?:\?|$)/, (route) => {
    const match = route.request().url().match(/\/api\/changes\/([^/?]+)/);
    const id = match?.[1] ?? "";
    if (route.request().method() === "PUT") {
      return route.fulfill({
        status: 500,
        json: { error: "internal_error", message: leakedSqlText },
      });
    }
    const record = recordsById.get(id);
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
  await page.route(/\/api\/changes(?:\?|$)/, (route) => {
    if (route.request().method() === "POST") {
      if (createFailMode === "bare500") {
        return route.fulfill({ status: 500, json: { error: "internal_error" } });
      }
      return route.fulfill({
        status: 422,
        json: { error: "invalid_change", message: leakedSqlText },
      });
    }
    return route.fulfill({
      json: {
        access: operatorPriya,
        changes: [...recordsById.values()],
        total: recordsById.size,
        nextAfter: null,
        settings: { emergencyApprovalWindowHours: 24, updatedAt: null, updatedBy: null },
      },
    });
  });

  // 1. Create: bare HTTP 500 and HTTP 422 with raw SQL message keep typed input and show plain text.
  await page.goto("/changes");
  await page.getByRole("button", { name: "New change", exact: true }).click();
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

  createFailMode = "serverText422";
  await createDrawer.getByRole("button", { name: "Save change", exact: true }).click();
  await expectPlainErrorAlert(createDrawer, ["Change request failed", "sqlx::Error", leakedSqlText]);
  await expect(titleInput).toHaveValue("Firewall ingress rule update");

  // 2. CSV import preview & commit: HTTP 500 with server text keeps input and shows plain text.
  await page.goto("/changes");
  await page.getByRole("button", { name: "Import CSV", exact: true }).click();
  const csvDrawer = page.getByRole("dialog", { name: "Import changes from CSV" });
  const sourceInput = csvDrawer.getByRole("textbox", { name: /^Source name/ });
  await sourceInput.fill("Jira");
  await csvDrawer.getByRole("radio", { name: "Paste CSV text" }).click();
  const csvContentInput = csvDrawer.getByRole("textbox", { name: /^CSV content/ });
  const csvBody = "title,category,change_type\nImported change,cloud-console-and-iam,normal";
  await csvContentInput.fill(csvBody);
  await csvDrawer.getByRole("button", { name: "Preview import", exact: true }).click();

  await expectPlainErrorAlert(csvDrawer, ["Change request failed", "sqlx::Error", leakedSqlText]);
  await expect(sourceInput).toHaveValue("Jira");
  await expect(csvContentInput).toHaveValue(csvBody);

  csvPreviewFails = false;
  await csvDrawer.getByRole("button", { name: "Preview import", exact: true }).click();
  await expect(csvDrawer.getByRole("button", { name: "Import changes", exact: true })).toBeVisible();
  await csvDrawer.getByRole("button", { name: "Import changes", exact: true }).click();
  await expectPlainErrorAlert(csvDrawer, ["Change request failed", "sqlx::Error", leakedSqlText]);

  // 3. Edit: HTTP 500 with server text keeps edited input and shows plain text.
  await page.goto("/changes/201");
  await page.getByRole("button", { name: "Edit details", exact: true }).click();
  const editDrawer = page.getByRole("dialog", { name: "Edit change record" });
  const editTitle = editDrawer.getByRole("textbox", { name: /^Title/ });
  await editTitle.fill("Edited firewall update");
  await editDrawer.getByRole("button", { name: "Save change", exact: true }).click();
  await expectPlainErrorAlert(editDrawer, ["Change request failed", "sqlx::Error", leakedSqlText]);
  await expect(editTitle).toHaveValue("Edited firewall update");

  // 4. Approve: HTTP 500 with server text keeps note and shows plain text.
  await page.goto("/changes/202");
  await page.getByRole("button", { name: "Approve change", exact: true }).click();
  const approveDialog = page.getByRole("dialog", { name: "Approve change" });
  const approveNote = approveDialog.getByRole("textbox", { name: /^Approval note/ });
  await approveNote.fill("Verified firewall diff.");
  await approveDialog.getByRole("button", { name: "Approve change", exact: true }).click();
  await expectPlainErrorAlert(approveDialog, ["Change request failed", "sqlx::Error", leakedSqlText]);
  await expect(approveNote).toHaveValue("Verified firewall diff.");

  // 5. Implement: HTTP 500 with server text keeps notes and shows plain text.
  await page.goto("/changes/203");
  await page.getByRole("button", { name: "Record implementation", exact: true }).click();
  const implementDrawer = page.getByRole("dialog", { name: "Record implementation" });
  const implNotes = implementDrawer.getByRole("textbox", { name: /^Implementation notes/ });
  await implNotes.fill("Verified ingress blocked on port 5432.");
  await implementDrawer.getByRole("button", { name: "Record implementation", exact: true }).click();
  await expectPlainErrorAlert(implementDrawer, ["Change request failed", "sqlx::Error", leakedSqlText]);
  await expect(implNotes).toHaveValue("Verified ingress blocked on port 5432.");
});
