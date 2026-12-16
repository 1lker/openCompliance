import { expect, test } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { DocumentDetail, DocumentPage, EvidenceDocument } from "../src/evidence-documents/transport";
import {
  composeExternalPeopleRecord,
  EXTERNAL_PEOPLE_RECORD_SOURCES,
  MEMBER_PEOPLE_RECORD_SOURCE,
  parseExternalPeopleRecord,
} from "../src/evidence-retention/peopleRecordSources";
import type { components } from "../src/generated/schema";
import type { ScopeRegisterEntry } from "../src/program-scope/transport";
import { person } from "./support/people";
import { chosenPerson, memberPage } from "./support/personPicker";
import { mockEmptyScopeEvidence } from "./support/scopeEvidence";

type RetentionOverviewResponse = components["schemas"]["RetentionOverviewResponse"];
type LegalHold = components["schemas"]["LegalHold"];
type LegalHoldPage = components["schemas"]["LegalHoldPage"];
type LegalHoldResponse = components["schemas"]["LegalHoldResponse"];
type RestoreDrill = components["schemas"]["RestoreDrill"];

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

  await page.route(/\/api\/members(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
        signInMethod: "accessCode",
        members: [
          {
            memberId: priya.id,
            displayName: priya.displayName,
            contactEmail: "priya@northwind.example",
            role: "operator",
            presets: ["administrator", "compliance_manager"],
            identityLinked: false,
            lastSignedInAt: "2026-12-10T09:00:00Z",
            codeExpiresAt: null,
            deactivatedAt: null,
            retentionDueAt: null,
            tombstonedAt: null,
            exampleRoster: false,
            standing: "active",
          },
        ],
        totals: { needsAction: 0, active: 1, deactivated: 0 },
        nextAfter: null,
      },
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

  // Toggling Hold scope away from Specific record and back clears the hidden selection so
  // clicking Place legal hold never submits an unselected record.
  await drawer.getByRole("radio", { name: "Entire evidence class", exact: true }).click();
  await drawer.getByRole("radio", { name: "Specific record", exact: true }).click();
  const bridgeCheckbox = drawer.getByRole("checkbox", { name: /SOC 2 Bridge Letter/ });
  await expect(bridgeCheckbox).toBeVisible();
  await expect(bridgeCheckbox).not.toBeChecked();

  await drawer.getByLabel("Title").fill("Audit 2026 Preservation");
  await drawer.getByLabel("Reason").fill("Preserve bridge letter for external auditor sign-off");
  await drawer.getByRole("button", { name: "Place legal hold", exact: true }).click();
  expect(placedPayloads).toHaveLength(0);
  await expect(drawer).toBeVisible();

  // Re-selecting the document submits the visible choice cleanly.
  await bridgeCheckbox.check();
  await expect(drawer.getByRole("combobox", { name: /Version/i })).toContainText(/Version 2/);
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

  // Switching People record target mode never submits a hidden member and retains the chosen
  // workspace member when switching back.
  await page.getByRole("button", { name: "Place legal hold", exact: true }).click();
  await expect(drawer).toBeVisible();
  await drawer.getByRole("combobox", { name: /^Evidence class/ }).click();
  await page.getByRole("option", { name: "People records", exact: true }).click();
  await drawer.getByRole("radio", { name: "Specific record", exact: true }).click();

  const memberCombo = drawer.getByRole("combobox", { name: /^Workspace member/ });
  await memberCombo.click();
  await page.getByRole("option", { name: /^Priya Shah/ }).click();
  await expect(chosenPerson(drawer, "Workspace member")).toContainText("Priya Shah");

  await drawer.getByLabel("Title").fill("Priya Preservation");
  await drawer.getByLabel("Reason").fill("Retain workspace member record during inquiry");

  await drawer.getByRole("radio", { name: "Other people record", exact: true }).click();
  await drawer.getByRole("button", { name: "Place legal hold", exact: true }).click();
  expect(placedPayloads).toHaveLength(1);
  await expect(drawer).toBeVisible();

  await drawer.getByRole("radio", { name: "Workspace member", exact: true }).click();
  await expect(chosenPerson(drawer, "Workspace member")).toContainText("Priya Shah");
  await drawer.getByRole("button", { name: "Place legal hold", exact: true }).click();

  await expect(drawer).toHaveCount(0);
  expect(placedPayloads).toHaveLength(2);
  expect(placedPayloads[1]).toMatchObject({
    evidenceClass: "people_records",
    recordId: `member:${priya.id}`,
    title: "Priya Preservation",
  });
});

test("people record picker covers all server prefixes, GitLab numeric project IDs, member fallback, and overlong 2-part keys (IAN-844)", async ({ page }) => {
  // Pure contract check: every server-accepted people_records prefix is offered and parses/composes cleanly.
  const allSpecs = [MEMBER_PEOPLE_RECORD_SOURCE, ...EXTERNAL_PEOPLE_RECORD_SOURCES];
  expect(allSpecs.map((spec) => spec.prefix).sort()).toEqual([
    "account_asset",
    "azure_devops_identity",
    "azure_devops_pr_author",
    "bitbucket_identity",
    "gitlab_identity",
    "gitlab_mr_author",
    "gitlab_retrospective_approval",
    "google_admin",
    "hr_roster",
    "member",
    "people_joins_screening_import",
    "people_joins_training_import",
    "training_snapshot",
    "vendor_contact",
  ]);

  const compactHex = "a".repeat(64);
  const parsedGitLab = parseExternalPeopleRecord(`gitlab_identity:42:sha256:${compactHex}`, allSpecs);
  expect(parsedGitLab).toEqual({ prefix: "gitlab_identity", first: "42", second: `sha256:${compactHex}` });
  const gitLabSpec = allSpecs.find((spec) => spec.prefix === "gitlab_identity")!;
  expect(composeExternalPeopleRecord(gitLabSpec, parsedGitLab.first, parsedGitLab.second))
    .toBe(`gitlab_identity:42:sha256:${compactHex}`);

  const parsedAdoPr = parseExternalPeopleRecord(`azure_devops_pr_author:sha256:${compactHex}:42`, allSpecs);
  expect(parsedAdoPr).toEqual({ prefix: "azure_devops_pr_author", first: `sha256:${compactHex}`, second: "42" });
  const adoPrSpec = allSpecs.find((spec) => spec.prefix === "azure_devops_pr_author")!;
  expect(composeExternalPeopleRecord(adoPrSpec, parsedAdoPr.first, parsedAdoPr.second))
    .toBe(`azure_devops_pr_author:sha256:${compactHex}:42`);

  // Non-admin legal-hold operator with contribution:own_controls (cannot read /api/members).
  const nonAdminHoldOperator: WorkspaceAccess = {
    workspaceId: WORKSPACE_ID,
    memberId: priya.id,
    role: "operator",
    presets: ["control_owner"],
    capabilities: [
      { capability: "contribution", reach: "own_controls" },
      { capability: "legal_hold", reach: "workspace" },
    ],
  };

  let activeAccess: WorkspaceAccess = nonAdminHoldOperator;
  const placedPayloads: Array<Record<string, unknown>> = [];
  const holds: LegalHold[] = [];

  await page.route("**/api/session", (route) => route.fulfill({ json: activeAccess }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/example-roles", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/framework-packs*", (route) =>
    route.fulfill({ json: { access: activeAccess, packs: [] } }),
  );
  await page.route("**/api/installation/identity", (route) =>
    route.fulfill({ json: { access: activeAccess, identity: { mode: "production", collectionPaused: false } } }),
  );
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: memberPage(activeAccess, [[priya.id, priya.displayName]]) }),
  );
  await page.route(/\/api\/members(?:\?|$)/, (route) =>
    route.fulfill({ status: 500, json: { error: "server_error" } }),
  );
  await page.route("**/api/retention/overview*", (route) =>
    route.fulfill({
      json: {
        access: activeAccess,
        canConfigureRetention: false,
        canManageLegalHolds: true,
        rules: [
          { evidenceClass: "connector_receipts", retentionDays: null, recordCount: 0, nextDueAt: null, updatedBy: null, updatedAt: null },
          { evidenceClass: "uploaded_documents", retentionDays: null, recordCount: 0, nextDueAt: null, updatedBy: null, updatedAt: null },
          { evidenceClass: "people_records", retentionDays: null, recordCount: 1, nextDueAt: null, updatedBy: null, updatedAt: null },
          { evidenceClass: "activity_log", retentionDays: null, recordCount: 0, nextDueAt: null, updatedBy: null, updatedAt: null },
        ],
        activeHoldCount: holds.length,
        tombstoneCount: 0,
        lastRun: null,
      } satisfies RetentionOverviewResponse,
    }),
  );
  await page.route(/\/api\/retention\/legal-holds(?:\?|$)/, (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      placedPayloads.push(body);
      const created: LegalHold = {
        id: `hold-${placedPayloads.length}`,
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
      return route.fulfill({ status: 201, json: { access: activeAccess, hold: created } satisfies LegalHoldResponse });
    }
    return route.fulfill({
      json: { access: activeAccess, canManageLegalHolds: true, holds: [...holds], nextBefore: null } satisfies LegalHoldPage,
    });
  });

  await page.goto("/settings/evidence-retention?tab=holds");

  async function placeExternalPeopleHold(
    sourceLabel: string,
    fields: Array<{ label: string; value: string }>,
    title: string,
    waitForMemberFallback = false,
  ) {
    await page.getByRole("button", { name: "Place legal hold", exact: true }).click();
    const drawer = page.getByRole("dialog", { name: "Place legal hold", exact: true });
    await expect(drawer).toBeVisible();
    await drawer.getByRole("combobox", { name: /^Evidence class/ }).click();
    await page.getByRole("option", { name: "People records", exact: true }).click();
    await drawer.getByRole("radio", { name: "Specific record", exact: true }).click();
    if (waitForMemberFallback) {
      await expect(drawer.getByRole("combobox", { name: /^Workspace member/ })).toBeVisible();
    }
    await drawer.getByRole("radio", { name: "Other people record", exact: true }).click();
    await drawer.getByRole("combobox", { name: /^Identity source/ }).click();
    await page.getByRole("option", { name: sourceLabel, exact: true }).click();
    for (const field of fields) {
      await drawer.getByLabel(field.label, { exact: true }).fill(field.value);
    }
    await drawer.getByLabel("Title").fill(title);
    await drawer.getByLabel("Reason").fill("Preserve record for review");
    await drawer.getByRole("button", { name: "Place legal hold", exact: true }).click();
    await expect(drawer).toHaveCount(0);
  }

  // Non-admin operator can fall back to manual Workspace member entry for deactivated members,
  // and can reach all newly added prefixes plus GitLab numeric project IDs.
  await placeExternalPeopleHold("Workspace member", [{ label: "Member ID", value: "deactivated-42" }], "Deactivated member hold");
  await placeExternalPeopleHold("Vendor contact", [{ label: "Contact ID", value: "42" }], "Vendor contact hold");
  await placeExternalPeopleHold("Training snapshot", [{ label: "Provider", value: "knowbe4" }], "Training snapshot hold");
  await placeExternalPeopleHold("Pre-employment screening import", [{ label: "Import ID", value: "12" }], "Screening import hold");
  await placeExternalPeopleHold("Training completion import", [{ label: "Import ID", value: "15" }], "Training import hold");
  await placeExternalPeopleHold(
    "GitLab user",
    [{ label: "Project ID", value: "42" }, { label: "User", value: `sha256:${compactHex}` }],
    "GitLab user hold",
  );

  expect(placedPayloads.map((item) => item.recordId)).toEqual([
    "member:deactivated-42",
    "vendor_contact:42",
    "training_snapshot:knowbe4",
    "people_joins_screening_import:12",
    "people_joins_training_import:15",
    `gitlab_identity:42:sha256:${compactHex}`,
  ]);

  // Overlong 2-part key (> 256 chars) blocks submission and marks the overflowing input invalid and focused.
  await page.getByRole("button", { name: "Place legal hold", exact: true }).click();
  const overflowDrawer = page.getByRole("dialog", { name: "Place legal hold", exact: true });
  await overflowDrawer.getByRole("combobox", { name: /^Evidence class/ }).click();
  await page.getByRole("option", { name: "People records", exact: true }).click();
  await overflowDrawer.getByRole("radio", { name: "Specific record", exact: true }).click();
  await overflowDrawer.getByRole("radio", { name: "Other people record", exact: true }).click();
  await overflowDrawer.getByRole("combobox", { name: /^Identity source/ }).click();
  await page.getByRole("option", { name: "GitLab user", exact: true }).click();
  await overflowDrawer.getByLabel("Project ID", { exact: true }).fill("42");
  const userInput = overflowDrawer.getByLabel("User", { exact: true });
  await userInput.fill("x".repeat(250));
  await overflowDrawer.getByLabel("Title").fill("Too long");
  await overflowDrawer.getByLabel("Reason").fill("Check max length validation");
  await overflowDrawer.getByRole("button", { name: "Place legal hold", exact: true }).click();
  expect(placedPayloads).toHaveLength(6);
  await expect(userInput).toHaveAttribute("aria-invalid", "true");
  await expect(userInput).toBeFocused();
  await overflowDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await page.getByRole("alertdialog").getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(overflowDrawer).toHaveCount(0);

  // Admin whose /api/members directory read fails also gets the manual Workspace member fallback.
  activeAccess = fullOperator;
  await page.goto("/settings/evidence-retention?tab=holds");
  await placeExternalPeopleHold("Workspace member", [{ label: "Member ID", value: "deactivated-99" }], "Error fallback hold", true);
  expect(placedPayloads[6]?.recordId).toBe("member:deactivated-99");
});

test("RecordRestoreDrillDrawer preserves draft on 401/403, retries idempotently, and revalidates scope mismatch (IAN-844)", async ({ page }) => {
  let sessionReads = 0;
  let postAttempts = 0;
  const submittedPayloads: Array<Record<string, unknown>> = [];
  const drills: RestoreDrill[] = [];
  const digest = `sha256:${"ab".repeat(32)}`;
  const mismatchedAccess: WorkspaceAccess = { ...fullOperator, workspaceId: "other-workspace" };

  await page.route("**/api/session", (route) => {
    sessionReads += 1;
    return route.fulfill({ json: fullOperator });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/example-roles", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/framework-packs*", (route) =>
    route.fulfill({ json: { access: fullOperator, packs: [] } }),
  );
  await page.route("**/api/installation/identity", (route) =>
    route.fulfill({ json: { access: fullOperator, identity: { mode: "production", collectionPaused: false } } }),
  );
  await page.route(/\/api\/workspace\/setup-check(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
        checkedAt: "2026-12-10T10:00:00Z",
        ready: true,
        probes: [{ id: "active_operator", status: "ok", code: "operator_present" }],
        nextStep: "open_evidence",
      },
    }),
  );
  await page.route(/\/api\/handoff-signing-keys(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: fullOperator, configured: true, keys: [], nextAfter: null } }),
  );
  await page.route(/\/api\/recovery\/drills(?:\?|$)/, (route) => {
    if (route.request().method() === "POST") {
      postAttempts += 1;
      const body = route.request().postDataJSON() as Record<string, unknown>;
      submittedPayloads.push(body);
      if (postAttempts === 1) {
        return route.fulfill({ status: 401, json: { error: "session_required" } });
      }
      if (postAttempts === 2) {
        return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
      }
      const created: RestoreDrill = {
        id: `drill-${postAttempts}`,
        performedAt: String(body.performedAt),
        performedByMemberId: priya.id,
        performedBy: priya,
        sourceBackupDigest: String(body.sourceBackupDigest),
        verifyRecoveryPassed: true,
        verifyRecoveryReport: {
          database: "current",
          transientSignIn: "absent",
          privateEvidence: "verified",
          encryptionSecret: "verified",
        },
        durationSeconds: Number(body.durationSeconds),
        notes: typeof body.notes === "string" ? body.notes : undefined,
        recordedAt: "2026-12-10T12:00:00Z",
      };
      if (postAttempts === 3) {
        drills.unshift(created);
        return route.fulfill({ status: 201, json: { access: fullOperator, drill: created } });
      }
      if (postAttempts === 4) {
        // 4th attempt returns mismatched workspace access -> RecoveryScopeError.
        return route.fulfill({ status: 201, json: { access: mismatchedAccess, drill: created } });
      }
      // 5th attempt returns 404 workspace mismatch -> isRecoveryScopeFailure.
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    }
    return route.fulfill({ json: { access: fullOperator, drills: [...drills], nextBefore: null } });
  });
  await page.route(/\/api\/recovery\/drills\/[^?]+/, (route) => {
    const id = route.request().url().split("/").pop();
    const found = drills.find((item) => item.id === id) ?? drills[0];
    if (!found) return route.fulfill({ status: 404, json: { error: "not_found" } });
    return route.fulfill({ json: { access: fullOperator, drill: found } });
  });

  await page.goto("/settings/workspace?section=server-health");
  const drillsRegion = page.getByRole("region", { name: "Restore drills" });
  await expect(drillsRegion).toBeVisible();
  await drillsRegion.getByRole("button", { name: "Record restore drill", exact: true }).click();

  const drawer = page.getByRole("dialog", { name: "Record restore drill", exact: true });
  await expect(drawer).toBeVisible();
  const digestInput = drawer.getByLabel("Source backup digest");
  const durationInput = drawer.getByLabel("Time taken (seconds)");
  const notesInput = drawer.getByLabel("Notes");
  const saveButton = drawer.getByRole("button", { name: "Record restore drill", exact: true });
  const drawerAlert = drawer.locator("form").locator('[role="alert"]:not([data-astryx-modal-live-region])').filter({ hasText: /\S/ });

  await digestInput.fill(digest);
  await durationInput.fill("240");
  await notesInput.fill("Quarterly restore verification on staging host");

  // 401 keeps the drawer mounted, preserves all typed inputs, and surfaces the refusal in the drawer.
  await saveButton.click();
  await expect(drawer).toBeVisible();
  await expect(drawerAlert).toBeVisible();
  await expect(digestInput).toHaveValue(digest);
  await expect(durationInput).toHaveValue("240");
  await expect(notesInput).toHaveValue("Quarterly restore verification on staging host");

  // 403 also keeps the drawer mounted and preserves all typed inputs.
  await saveButton.click();
  await expect(drawer).toBeVisible();
  await expect(drawerAlert).toBeVisible();
  await expect(digestInput).toHaveValue(digest);
  await expect(durationInput).toHaveValue("240");
  await expect(notesInput).toHaveValue("Quarterly restore verification on staging host");

  // Retrying after recovery reuses the same requestId, closes the drawer, and lists the recorded drill.
  await saveButton.click();
  await expect(drawer).toHaveCount(0);
  expect(submittedPayloads).toHaveLength(3);
  expect(submittedPayloads[0]?.requestId).toBe(submittedPayloads[1]?.requestId);
  expect(submittedPayloads[1]?.requestId).toBe(submittedPayloads[2]?.requestId);
  await expect(page.getByRole("dialog", { name: "Restore drill", exact: true })).toBeVisible();
  await page.getByRole("dialog", { name: "Restore drill", exact: true }).getByRole("button", { name: "Back to Server health", exact: true }).click();
  await expect(drillsRegion.getByRole("table", { name: "Restore drills" }).getByRole("row")).toHaveCount(2);

  // Scope mismatch (RecoveryScopeError) triggers workspace session revalidation.
  const readsBeforeMismatch = sessionReads;
  await drillsRegion.getByRole("button", { name: "Record restore drill", exact: true }).click();
  await expect(drawer).toBeVisible();
  await digestInput.fill(digest);
  await durationInput.fill("180");
  await saveButton.click();
  await expect.poll(() => sessionReads).toBeGreaterThan(readsBeforeMismatch);
  await expect(drillsRegion).toBeVisible();

  // 404 workspace mismatch also triggers workspace session revalidation.
  const readsBeforeNotFound = sessionReads;
  await drillsRegion.getByRole("button", { name: "Record restore drill", exact: true }).click();
  await expect(drawer).toBeVisible();
  await digestInput.fill(digest);
  await durationInput.fill("190");
  await saveButton.click();
  await expect.poll(() => sessionReads).toBeGreaterThan(readsBeforeNotFound);
});

test("creating a scope entry from page 2 resets to page 1 instead of merging into page 2 (IAN-844)", async ({ page }) => {
  const page1Entry: ScopeRegisterEntry = {
    id: "20",
    kind: "environment",
    name: "Production cluster",
    description: "Primary production hosting environment.",
    status: "active",
    inScopeFrom: "2026-01-01",
    retiredOn: null,
    latestPeriodId: "1",
    revision: 1,
    linkedControls: 0,
    linkedRisks: 0,
    createdAt: "2026-01-01T09:00:00Z",
    createdByMemberId: priya.id,
    createdBy: priya,
    revisedAt: "2026-01-01T09:00:00Z",
    revisedByMemberId: priya.id,
    revisedBy: priya,
  };
  const page2Entry: ScopeRegisterEntry = {
    ...page1Entry,
    id: "10",
    kind: "system",
    name: "Legacy billing archive",
    description: "Older billing datastore.",
  };

  let createdEntry: ScopeRegisterEntry | null = null;
  const pageReads: Array<string | null> = [];

  await page.route("**/api/session", (route) => route.fulfill({ json: fullOperator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/example-roles", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/framework-packs*", (route) =>
    route.fulfill({ json: { access: fullOperator, packs: [] } }),
  );
  await page.route("**/api/installation/identity", (route) =>
    route.fulfill({ json: { access: fullOperator, identity: { mode: "production", collectionPaused: false } } }),
  );
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as { kind: ScopeRegisterEntry["kind"]; name: string; description: string; inScopeFrom?: string };
      createdEntry = {
        ...page1Entry,
        id: "30",
        kind: body.kind,
        name: body.name,
        description: body.description,
        inScopeFrom: body.inScopeFrom ?? page1Entry.inScopeFrom,
      };
      return route.fulfill({ status: 201, json: { access: fullOperator, entry: createdEntry } });
    }
    const before = new URL(route.request().url()).searchParams.get("before");
    pageReads.push(before);
    if (before === page1Entry.id) {
      return route.fulfill({ json: { access: fullOperator, entries: [page2Entry], nextBefore: null } });
    }
    return route.fulfill({
      json: {
        access: fullOperator,
        entries: createdEntry ? [createdEntry, page1Entry] : [page1Entry],
        nextBefore: page1Entry.id,
      },
    });
  });
  await mockEmptyScopeEvidence(page, fullOperator);
  await page.route("**/api/program/scope/30", (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
        entry: createdEntry ?? page1Entry,
        periods: [{
          id: "9",
          inScopeFrom: (createdEntry ?? page1Entry).inScopeFrom,
          enteredAt: page1Entry.createdAt,
          enteredByMemberId: priya.id,
          enteredBy: priya,
          entryReason: null,
          retiredOn: null,
          retiredAt: null,
          retiredByMemberId: null,
          retiredBy: null,
          retirementReason: null,
        }],
      },
    }),
  );
  await page.route("**/api/program/scope/30/revisions", (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
        revisions: [{
          revision: 1,
          name: (createdEntry ?? page1Entry).name,
          description: (createdEntry ?? page1Entry).description,
          revisedAt: page1Entry.createdAt,
          revisedByMemberId: priya.id,
          revisedBy: priya,
        }],
        nextBefore: null,
      },
    }),
  );

  await page.goto("/settings/program-scope");
  const table = page.getByRole("table", { name: "Scope entries", exact: true });
  await expect(table.getByRole("row").filter({ hasText: page1Entry.name })).toBeVisible();

  const pagination = page.getByRole("navigation", { name: "Scope entry pages" });
  await pagination.getByRole("button", { name: "Next page" }).click();
  await expect(table.getByRole("row").filter({ hasText: page2Entry.name })).toBeVisible();
  await expect(pagination.getByRole("button", { name: "Previous page" })).toBeEnabled();

  const readsBeforeCreate = pageReads.length;
  await page.getByRole("button", { name: "Add scope entry", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Add scope entry", exact: true });
  await drawer.getByRole("combobox", { name: /^Scope type/ }).click();
  await page.getByRole("option", { name: "System", exact: true }).click();
  await drawer.getByRole("textbox", { name: /^Name/ }).fill("Payments API");
  await drawer.getByRole("textbox", { name: /^Description/ }).fill("Handles customer billing transactions.");
  await drawer.getByRole("button", { name: "Save scope entry", exact: true }).click();

  await expect(drawer).toBeHidden();
  const peek = page.getByRole("dialog", { name: "Payments API", exact: true });
  await expect(peek).toBeVisible();
  await peek.getByRole("button", { name: "Back to Program scope", exact: true }).click();
  await expect(peek).toBeHidden();

  // Creating from page 2 reloads page 1 (before=null), resets Pagination to page 1,
  // shows the new entry on page 1, and does not mix it with page 2's older entry.
  expect(pageReads.slice(readsBeforeCreate)).toContain(null);
  await expect(pagination.getByRole("button", { name: "Previous page" })).toBeDisabled();
  await expect(table.getByRole("row").filter({ hasText: "Payments API" })).toBeVisible();
  await expect(table.getByRole("row").filter({ hasText: page1Entry.name })).toBeVisible();
  await expect(table.getByRole("row").filter({ hasText: page2Entry.name })).toHaveCount(0);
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
