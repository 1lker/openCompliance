import { expect, test } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { DocumentDetail, DocumentPage, EvidenceDocument } from "../src/evidence-documents/transport";
import type { components } from "../src/generated/schema";
import { person } from "./support/people";

type RetentionOverviewResponse = components["schemas"]["RetentionOverviewResponse"];
type LegalHold = components["schemas"]["LegalHold"];
type LegalHoldPage = components["schemas"]["LegalHoldPage"];
type LegalHoldResponse = components["schemas"]["LegalHoldResponse"];

const WORKSPACE_ID = "northwind";
const priya = person("priya-shah", "Priya Shah");

const fullOperator: WorkspaceAccess = {
  workspaceId: WORKSPACE_ID,
  memberId: priya.id,
  role: "operator",
  presets: ["administrator", "compliance_manager"],
  capabilities: [
    { capability: "workspace_administration", reach: "workspace" },
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
    { capability: "test_settings", reach: "workspace" },
    { capability: "privacy", reach: "workspace" },
    { capability: "legal_hold", reach: "workspace" },
  ],
};

test("operator places a record-level legal hold via the searchable picker and sees it listed (IAN-844)", async ({ page }) => {
  await page.route("**/api/session", (route) => route.fulfill({ json: fullOperator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/example-roles", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/framework-packs*", (route) =>
    route.fulfill({ json: { access: fullOperator, packs: [] } }),
  );
  await page.route("**/api/installation/identity", (route) =>
    route.fulfill({ json: { access: fullOperator, identity: { mode: "production", collectionPaused: false } } }),
  );

  const overview: RetentionOverviewResponse = {
    access: fullOperator,
    canConfigureRetention: true,
    canManageLegalHolds: true,
    rules: [
      { evidenceClass: "connector_receipts", retentionDays: null, recordCount: 0, nextDueAt: null, updatedBy: null, updatedAt: null },
      { evidenceClass: "uploaded_documents", retentionDays: 365, recordCount: 2, nextDueAt: null, updatedBy: priya, updatedAt: "2026-12-01T09:00:00Z" },
      { evidenceClass: "people_records", retentionDays: null, recordCount: 0, nextDueAt: null, updatedBy: null, updatedAt: null },
      { evidenceClass: "activity_log", retentionDays: null, recordCount: 0, nextDueAt: null, updatedBy: null, updatedAt: null },
    ],
    activeHoldCount: 0,
    tombstoneCount: 0,
    lastRun: null,
  };

  const docA: EvidenceDocument = {
    id: "41",
    title: "SOC 2 Bridge Letter",
    classification: "confidential",
    ownerMemberId: priya.id,
    owner: priya,
    createdByMemberId: priya.id,
    createdBy: priya,
    createdAt: "2026-11-15T10:00:00Z",
    versionCount: 2,
    currentVersion: {
      version: 2,
      digest: `sha256:${"aa".repeat(32)}`,
      sizeBytes: 42_000,
      contentType: "application/pdf",
      fileName: "soc2-bridge-v2.pdf",
      uploadedByMemberId: priya.id,
      uploadedBy: priya,
      uploadedAt: "2026-12-01T10:00:00Z",
      retentionDueAt: null,
      tombstonedAt: null,
    },
  };
  const docB: EvidenceDocument = {
    id: "42",
    title: "Quarterly Access Review",
    classification: "internal",
    ownerMemberId: priya.id,
    owner: priya,
    createdByMemberId: priya.id,
    createdBy: priya,
    createdAt: "2026-11-20T10:00:00Z",
    versionCount: 1,
    currentVersion: {
      version: 1,
      digest: `sha256:${"bb".repeat(32)}`,
      sizeBytes: 18_000,
      contentType: "text/csv",
      fileName: "access-review-q4.csv",
      uploadedByMemberId: priya.id,
      uploadedBy: priya,
      uploadedAt: "2026-12-02T10:00:00Z",
      retentionDueAt: null,
      tombstonedAt: null,
    },
  };
  const docLimits = { maxBytes: 8 * 1024 * 1024, contentTypes: ["application/pdf", "text/csv"] };

  const holds: LegalHold[] = [];
  const placedPayloads: Array<Record<string, unknown>> = [];

  await page.route("**/api/retention/overview*", (route) =>
    route.fulfill({ json: { ...overview, activeHoldCount: holds.length } }),
  );
  await page.route(/\/api\/retention\/legal-holds(?:\?|$)/, (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      placedPayloads.push(body);
      const created: LegalHold = {
        id: "hold-101",
        evidenceClass: body.evidenceClass as LegalHold["evidenceClass"],
        recordId: (body.recordId as string | null) ?? null,
        title: String(body.title),
        reason: String(body.reason),
        placedBy: priya,
        placedAt: "2026-12-10T12:00:00Z",
        releasedBy: null,
        releasedAt: null,
        releaseReason: null,
      };
      holds.unshift(created);
      return route.fulfill({ status: 201, json: { access: fullOperator, hold: created } satisfies LegalHoldResponse });
    }
    return route.fulfill({
      json: { access: fullOperator, canManageLegalHolds: true, holds: [...holds], nextBefore: null } satisfies LegalHoldPage,
    });
  });
  await page.route(/\/api\/documents(?:\?|$)/, (route) => {
    const search = (new URL(route.request().url()).searchParams.get("search") ?? "").toLowerCase();
    const docs = [docA, docB].filter((doc) => !search || doc.title.toLowerCase().includes(search));
    return route.fulfill({
      json: {
        access: fullOperator,
        limits: docLimits,
        total: docs.length,
        documents: docs,
        nextBefore: null,
      } satisfies DocumentPage,
    });
  });
  await page.route(/\/api\/documents\/41(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
        limits: docLimits,
        document: docA,
        versions: [
          docA.currentVersion,
          { ...docA.currentVersion, version: 1, fileName: "soc2-bridge-v1.pdf", uploadedAt: "2026-11-15T10:00:00Z" },
        ],
        nextBefore: null,
      } satisfies DocumentDetail,
    }),
  );

  await page.goto("/settings/evidence-retention?tab=holds");
  await page.getByRole("button", { name: "Place legal hold", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Place legal hold", exact: true });
  await expect(drawer).toBeVisible();

  await drawer.getByRole("radio", { name: "Specific record", exact: true }).click();
  await expect(drawer.getByLabel("Record ID")).toHaveCount(0);

  const searchBox = drawer.getByRole("searchbox", { name: "Search uploaded documents" });
  await expect(searchBox).toBeVisible();
  await searchBox.fill("Bridge");
  await searchBox.press("Enter");
  await expect(drawer.getByRole("checkbox", { name: /Quarterly Access Review/ })).toHaveCount(0);
  await drawer.getByRole("checkbox", { name: /SOC 2 Bridge Letter/ }).check();

  // Wait for versions to load and auto-select Version 2.
  await expect(drawer.getByRole("combobox", { name: /Version/i })).toContainText(/Version 2/);

  await drawer.getByLabel("Title").fill("Audit 2026 Preservation");
  await drawer.getByLabel("Reason").fill("Preserve bridge letter for external auditor sign-off");
  await drawer.getByRole("button", { name: "Place legal hold", exact: true }).click();

  await expect(drawer).toHaveCount(0);
  expect(placedPayloads).toHaveLength(1);
  expect(placedPayloads[0]).toMatchObject({
    evidenceClass: "uploaded_documents",
    recordId: "41:v2",
    title: "Audit 2026 Preservation",
  });

  const holdsTable = page.getByRole("table", { name: "Legal holds" });
  const row = holdsTable.getByRole("row").filter({ hasText: "Audit 2026 Preservation" });
  await expect(row).toBeVisible();
  await expect(row).toContainText("41:v2");
});

test("New import moves keyboard focus to the first invalid field on failed submit (IAN-844)", async ({ page }) => {
  await page.route("**/api/session", (route) => route.fulfill({ json: fullOperator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/example-roles", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/framework-packs*", (route) =>
    route.fulfill({ json: { access: fullOperator, packs: [] } }),
  );
  await page.route("**/api/installation/identity", (route) =>
    route.fulfill({ json: { access: fullOperator, identity: { mode: "production", collectionPaused: false } } }),
  );
  await page.route(/\/api\/migrations(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
        documentStorageAvailable: true,
        maxArchiveBytes: 100 * 1024 * 1024,
        maxChunkBytes: 8 * 1024 * 1024,
        maxStagedArchiveBytes: 500 * 1024 * 1024,
        maxEvidenceFileBytes: 8 * 1024 * 1024,
        allowedEvidenceTypes: ["application/pdf"],
        imports: [],
        nextBefore: null,
      },
    }),
  );

  await page.goto("/settings/import?new=1");
  await expect(page.getByRole("heading", { level: 1, name: "New import", exact: true })).toBeVisible();

  // 1. Submitting without a file moves focus from Preview import directly to the invalid FileInput trigger.
  const previewButton = page.getByRole("button", { name: "Preview import", exact: true });
  await previewButton.click();
  const invalidFileControl = page.getByRole("button", { name: "Backup archive", exact: true });
  await expect(invalidFileControl).toHaveAttribute("aria-invalid", "true");
  await expect(invalidFileControl).toBeFocused();
  await expect(previewButton).not.toBeFocused();
  await expect(page.getByRole("main").getByText(/Choose a CISO Assistant/)).toBeVisible();

  // 2. With a file attached and reversed Date range (UTC), submitting moves focus directly to Period end (UTC).
  await page.locator('input[type="file"]').setInputFiles({
    name: "backup.tar.gz",
    mimeType: "application/gzip",
    buffer: Buffer.from("synthetic-archive-bytes"),
  });
  await page.getByRole("radio", { name: "Date range (UTC)", exact: true }).click();
  await page.getByLabel(/Period start \(UTC\)/).fill("2026-12-10");
  await page.getByLabel(/Period end \(UTC\)/).fill("2026-12-01");
  await previewButton.click();

  const periodEndInput = page.getByLabel(/Period end \(UTC\)/);
  await expect(periodEndInput).toHaveAttribute("aria-invalid", "true");
  await expect(periodEndInput).toBeFocused();
});
