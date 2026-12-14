import { createHash } from "node:crypto";
import { expect, test, type Locator, type Page } from "@playwright/test";
import type { Check, WorkspaceAccess } from "../src/api";
import type { ReviewResponse } from "../src/auditor-review/types";
import type {
  DataSubjectRequestDetail,
  DataSubjectRequestSummary,
  DsrEventKind,
  DsrSettings,
} from "../src/data-subject-requests/types";
import type { DocumentVersion, EvidenceDocument, RedactionRecord } from "../src/evidence-documents/transport";
import type { components } from "../src/generated/schema";
import { EVIDENCE_CLASS_DESCRIPTIONS } from "../src/evidence-retention/types";
import { truncateMiddle } from "../src/ui/truncate";
import { mockPeriodPreview } from "./periodPreviewMock";
import { revealFilterButton, revealFilterCombobox } from "./support/filterBar";
import { releasedTeam } from "./support/auditTeam";
import { chooseAuditType, routeAssuranceChoices, routeContinuity } from "./support/engagementAssurance";
import { checkCandidate, continueToEvidence, routeEvidenceCandidates } from "./support/engagementPicker";
import { makeHandoffPreview, routeHandoffPreview } from "./support/handoffPreview";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";
import { overlaysOverSettings } from "./support/settingsDialog";

type EvidenceRetentionClass = components["schemas"]["EvidenceRetentionClass"];
type RetentionOverviewResponse = components["schemas"]["RetentionOverviewResponse"];
type RetentionRuleSummary = components["schemas"]["RetentionRuleSummary"];
type RetentionRuleResponse = components["schemas"]["RetentionRuleResponse"];
type RetentionPreviewResponse = components["schemas"]["RetentionPreviewResponse"];
type RetentionRunResponse = components["schemas"]["RetentionRunResponse"];
type RetentionTombstone = components["schemas"]["RetentionTombstone"];
type RetentionTombstonePage = components["schemas"]["RetentionTombstonePage"];
type LegalHold = components["schemas"]["LegalHold"];
type LegalHoldPage = components["schemas"]["LegalHoldPage"];
type LegalHoldResponse = components["schemas"]["LegalHoldResponse"];
type RecordRetentionStatusResponse = components["schemas"]["RecordRetentionStatusResponse"];
type DocumentRedactionListResponse = components["schemas"]["DocumentRedactionListResponse"];
type CheckRedactionListResponse = components["schemas"]["CheckRedactionListResponse"];
type RedactionResponse = components["schemas"]["RedactionResponse"];
type AuditEngagement = components["schemas"]["AuditEngagement"];
type PinnedSelection = components["schemas"]["PinnedSelection"];
type SelectedDocumentVersion = components["schemas"]["SelectedDocumentVersion"];
type EngagementExportRestrictionsResponse = components["schemas"]["EngagementExportRestrictionsResponse"];
type WithdrawnCheckResponse = components["schemas"]["WithdrawnCheckResponse"];
type WithdrawnReportResponse = components["schemas"]["WithdrawnReportResponse"];
type HandoffExport = components["schemas"]["HandoffExport"];
type DsrErasureResultResponse = components["schemas"]["DsrErasureResultResponse"];
type DsrErasureRetainedItem = components["schemas"]["DsrErasureRetainedItem"];
type ActivityEvent = components["schemas"]["ActivityEvent"];
type WireActivityEvent = Omit<ActivityEvent, "lifecycleEvent"> & {
  lifecycleEvent?: {
    evidenceClass?: string | null;
    targetKind?: string | null;
    targetRef?: string | null;
    reason?: string | null;
    metadata: Record<string, unknown>;
  } | null;
};

const WORKSPACE_ID = "northwind";
const priya = person("priya-shah", "Priya Shah");
const ada = person("ada-lin", "Ada Lin");
const marco = person("marco-ruiz", "Marco Ruiz");

const complianceManager: WorkspaceAccess = {
  workspaceId: WORKSPACE_ID,
  memberId: priya.id,
  role: "operator",
  presets: ["compliance_manager"],
  capabilities: [
    { capability: "privacy", reach: "workspace" },
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
  ],
};

const legalHoldAdmin: WorkspaceAccess = {
  workspaceId: WORKSPACE_ID,
  memberId: ada.id,
  role: "operator",
  presets: ["administrator"],
  capabilities: [
    { capability: "workspace_administration", reach: "workspace" },
    { capability: "legal_hold", reach: "workspace" },
  ],
};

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

const reviewerAccess: WorkspaceAccess = {
  workspaceId: WORKSPACE_ID,
  memberId: marco.id,
  role: "reviewer",
};

const participantAccess: WorkspaceAccess = {
  workspaceId: WORKSPACE_ID,
  memberId: "sam-patel",
  role: "participant",
};

const DIGEST_CHECK_ORIG = `sha256:${"11".repeat(32)}`;
const DIGEST_CHECK_REDACTED = `sha256:${"22".repeat(32)}`;
const DIGEST_CHECK_MISSING = `sha256:${"33".repeat(32)}`;
const DIGEST_CHECK_WITHDRAWN = `sha256:${"44".repeat(32)}`;
const DIGEST_DOC_V1 = `sha256:${"55".repeat(32)}`;
const DIGEST_DOC_V2 = `sha256:${"66".repeat(32)}`;
const DIGEST_DOC_REDACTED_1 = `sha256:${"77".repeat(32)}`;
const DIGEST_DOC_REDACTED_2 = `sha256:${"88".repeat(32)}`;
const DIGEST_OLD_CHECK = `sha256:${"bb".repeat(32)}`;
const DIGEST_EXPORT_MANIFEST = `sha256:${"dd".repeat(32)}`;
const UNKNOWN_LONG_CHECK_ID = "github-approval-69587087fbd79522110dc4d50bec35be440099d6dc1eb88fb975215fc4bcdd53";

const DOCUMENT_LIMITS = {
  maxBytes: 8 * 1024 * 1024,
  contentTypes: ["application/pdf", "image/png", "image/jpeg", "text/plain", "text/csv"],
};

const RETENTION_CLASSES: readonly EvidenceRetentionClass[] = [
  "connector_receipts",
  "uploaded_documents",
  "people_records",
  "activity_log",
];

function unsetRules(): RetentionRuleSummary[] {
  return RETENTION_CLASSES.map((evidenceClass, index) => ({
    evidenceClass,
    retentionDays: null,
    recordCount: (index + 1) * 4,
    nextDueAt: null,
    updatedBy: null,
    updatedAt: null,
  }));
}

/** A retention tab by its label; a count after the label is part of the tab's name. */
function retentionTab(page: Page, label: string) {
  return page.getByRole("tab", { name: new RegExp(`^${label}(?:\\s*[\\d,]+)?$`) });
}

/** Every fact lies inside the row's right edge, so nothing is cut off at a narrow width. */
async function expectFactsWithinRow(row: Locator, facts: Locator[]) {
  for (const fact of facts) await expect(fact).toBeVisible();
  const rowBox = await row.boundingBox();
  expect(rowBox).not.toBeNull();
  for (const fact of facts) {
    const box = await fact.boundingBox();
    expect(box).not.toBeNull();
    expect(box!.x + box!.width).toBeLessThanOrEqual(rowBox!.x + rowBox!.width + 1);
  }
}

async function routeBaseSession(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({
      json: memberPage(access, [
        [priya.id, priya.displayName],
        [ada.id, ada.displayName],
        [marco.id, marco.displayName],
      ]),
    }),
  );
}

const sampleCheck: Check = {
  id: "check-1",
  title: "Production change approval",
  description: "Verify independent approval before production merge.",
  repository: "northwind/payments",
  checkedAt: "2026-10-10T10:15:00Z",
  status: "passed",
  rule: "Every production merge requires an independent approval.",
  bundleAvailable: true,
  observations: [
    {
      id: "obs-1",
      label: "Independent review",
      detail: "Approved by alice@northwind.test before merge.",
      recordedAt: "2026-10-10T10:10:00Z",
      source: "GitHub PR #412 (alice@northwind.test)",
      identifiers: [{ label: "Pull request", value: "412" }],
    },
  ],
};

const redactedSampleCheck: Check = {
  ...sampleCheck,
  observations: [
    {
      ...sampleCheck.observations[0]!,
      detail: "[REDACTED]",
      source: "[REDACTED]",
    },
  ],
};

test("evidence retention page starts unset, saves rules, previews held vs eligible records, runs retention, and shows tombstones", async ({ page }) => {
  await routeBaseSession(page, complianceManager);

  const rules = unsetRules();
  const ruleWrites: Array<{ path: string; body: Record<string, unknown> }> = [];
  const runWrites: Array<Record<string, unknown>> = [];
  const tombstoneQueries: string[] = [];
  let tombstones: RetentionTombstone[] = [];
  let eligible: RetentionPreviewResponse["eligible"] = [
    {
      evidenceClass: "connector_receipts",
      recordId: "check-old-1",
      label: "Legacy branch protection check",
      originalDigest: DIGEST_OLD_CHECK,
      recordedAt: "2026-08-01T09:00:00Z",
      retentionDueAt: "2026-08-31T09:00:00Z",
    },
  ];
  const held: RetentionPreviewResponse["held"] = [
    {
      evidenceClass: "uploaded_documents",
      recordId: "7:v1",
      label: "Access review register",
      recordedAt: "2026-07-01T08:00:00Z",
      retentionDueAt: "2026-07-31T08:00:00Z",
      blockers: [
        {
          id: "hold-10",
          kind: "legal_hold",
          label: "Litigation hold 2026-Q4",
          reason: "Counsel preservation order",
        },
        {
          id: "12",
          kind: "control_pin",
          label: "Quarterly access review",
          reason: "Pinned to control current evidence",
        },
      ],
    },
  ];
  let lastRun: RetentionOverviewResponse["lastRun"] = null;

  await page.route("**/api/retention/overview", (route) =>
    route.fulfill({
      json: {
        access: complianceManager,
        canConfigureRetention: true,
        canManageLegalHolds: false,
        rules,
        activeHoldCount: 1,
        tombstoneCount: tombstones.length,
        lastRun,
      } satisfies RetentionOverviewResponse,
    }),
  );

  await page.route(/\/api\/retention\/rules\/([^/?]+)$/, (route) => {
    const evidenceClass = decodeURIComponent(/\/api\/retention\/rules\/([^/?]+)$/.exec(route.request().url())![1]!) as EvidenceRetentionClass;
    const body = route.request().postDataJSON() as Record<string, unknown>;
    ruleWrites.push({ path: new URL(route.request().url()).pathname, body });
    const index = rules.findIndex((item) => item.evidenceClass === evidenceClass);
    const updatedRule: RetentionRuleSummary = {
      ...rules[index]!,
      retentionDays: (body.retentionDays as number | null) ?? null,
      nextDueAt: body.retentionDays ? "2026-12-30T09:00:00Z" : null,
      updatedBy: priya,
      updatedAt: "2026-12-08T10:00:00Z",
    };
    rules[index] = updatedRule;
    return route.fulfill({
      json: {
        access: complianceManager,
        rule: updatedRule,
        updatedRecordCount: updatedRule.recordCount,
      } satisfies RetentionRuleResponse,
    });
  });

  await page.route(/\/api\/retention\/preview(?:\?|$)/, (route) => {
    const evidenceClass = new URL(route.request().url()).searchParams.get("evidenceClass");
    const filteredEligible = evidenceClass ? eligible.filter((item) => item.evidenceClass === evidenceClass) : eligible;
    const filteredHeld = evidenceClass ? held.filter((item) => item.evidenceClass === evidenceClass) : held;
    return route.fulfill({
      json: {
        access: complianceManager,
        evaluatedAt: "2026-12-08T10:05:00Z",
        eligibleCount: filteredEligible.length,
        heldCount: filteredHeld.length,
        eligible: filteredEligible,
        held: filteredHeld,
      } satisfies RetentionPreviewResponse,
    });
  });

  await page.route("**/api/retention/run", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    runWrites.push(body);
    const createdTombstone: RetentionTombstone = {
      id: "tomb-1",
      evidenceClass: "connector_receipts",
      recordId: "check-old-1",
      originalDigest: DIGEST_OLD_CHECK,
      recordedAt: "2026-08-01T09:00:00Z",
      retentionDueAt: "2026-08-31T09:00:00Z",
      deletedAt: "2026-12-08T10:10:00Z",
      deletedBy: priya,
      deletionTrigger: "manual",
      deletionReason: String(body.reason ?? "Manual retention run"),
      dsrRequestId: null,
    };
    tombstones = [createdTombstone];
    eligible = [];
    lastRun = {
      id: "run-1",
      trigger: "manual",
      actor: priya,
      reason: (body.reason as string | undefined) ?? null,
      startedAt: "2026-12-08T10:09:58Z",
      completedAt: "2026-12-08T10:10:00Z",
      deletedCount: 1,
      heldCount: 1,
      summary: { connector_receipts: 1 },
    };
    return route.fulfill({
      json: {
        access: complianceManager,
        run: lastRun,
        deletedCount: 1,
        heldCount: 1,
        tombstones,
      } satisfies RetentionRunResponse,
    });
  });

  await page.route(/\/api\/retention\/tombstones(?:\?|$)/, (route) => {
    tombstoneQueries.push(route.request().url());
    const evidenceClass = new URL(route.request().url()).searchParams.get("evidenceClass");
    const matching = evidenceClass ? tombstones.filter((row) => row.evidenceClass === evidenceClass) : tombstones;
    return route.fulfill({
      json: {
        access: complianceManager,
        tombstones: matching,
        nextBefore: null,
      } satisfies RetentionTombstonePage,
    });
  });

  await page.route(/\/api\/retention\/legal-holds(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: complianceManager,
        canManageLegalHolds: false,
        holds: [],
        nextBefore: null,
      } satisfies LegalHoldPage,
    }),
  );

  await page.goto("/evidence-retention");

  const rulesList = page.getByRole("list", { name: "Retention rules by evidence class" });
  await expect(rulesList).toBeVisible();
  for (const label of ["Connector receipts", "Uploaded documents", "People records", "Activity log"]) {
    const row = rulesList.getByRole("listitem").filter({ hasText: label });
    await expect(row).toContainText("Kept indefinitely");
  }

  await page.getByRole("button", { name: "Configure Connector receipts" }).click();
  const configDrawer = page.getByRole("dialog", { name: "Configure connector receipts" });
  await expect(configDrawer).toBeVisible();
  await configDrawer.getByRole("radio", { name: "Delete after a set number of days" }).click();
  await configDrawer.getByLabel("Retention period (days)").fill("30");
  await configDrawer.getByLabel("Reason").fill("GDPR storage limitation for connector receipts");
  await configDrawer.getByRole("button", { name: "Save retention rule" }).click();

  await expect(configDrawer).toHaveCount(0);
  expect(ruleWrites).toEqual([
    {
      path: "/api/retention/rules/connector_receipts",
      body: {
        workspaceId: WORKSPACE_ID,
        memberId: priya.id,
        retentionDays: 30,
        reason: "GDPR storage limitation for connector receipts",
      },
    },
  ]);
  await expect(rulesList.getByRole("listitem").filter({ hasText: "Connector receipts" })).toContainText("30 days");
  await expect(rulesList.getByRole("listitem").filter({ hasText: "Kept indefinitely" })).toHaveCount(3);

  await retentionTab(page, "Deletion preview").click();
  await expect(page).toHaveURL(/\/settings\/evidence-retention\?tab=preview/);

  const eligibleTable = page.getByRole("table", { name: "Records eligible for deletion" });
  await expect(eligibleTable).toContainText("Legacy branch protection check");
  await expect(eligibleTable).toContainText("check-old-1");
  await expect(eligibleTable).toContainText(truncateMiddle(DIGEST_OLD_CHECK));

  const heldTable = page.getByRole("table", { name: "Held records" });
  await expect(heldTable).toContainText("Access review register");
  await expect(heldTable).toContainText("Litigation hold 2026-Q4");
  await expect(heldTable).toContainText("Counsel preservation order");
  await expect(heldTable).toContainText("+1 more holder");
  await expect(heldTable).not.toContainText("Quarterly access review");

  // Compliance manager without workspace administration cannot run across all classes; filtering to
  // a readable class reveals Run retention now for that class only.
  await expect(page.getByRole("button", { name: "Run retention now" })).toHaveCount(0);
  await page.getByRole("combobox", { name: "Evidence class" }).click();
  await page.getByRole("option", { name: "Connector receipts", exact: true }).click();
  await expect(page).toHaveURL(/evidenceClass=connector_receipts/);

  await page.getByRole("button", { name: "Run retention now" }).click();
  const runDialog = page.getByRole("dialog", { name: "Run retention now?" });
  await expect(runDialog).toBeVisible();
  await runDialog.getByLabel("Reason").fill("Quarterly retention cleanup");
  await runDialog.getByRole("button", { name: "Run retention now" }).click();

  await expect(runDialog).toHaveCount(0);
  expect(runWrites).toEqual([
    {
      workspaceId: WORKSPACE_ID,
      memberId: priya.id,
      requestId: expect.stringMatching(/^ret-run-/),
      evidenceClass: "connector_receipts",
      reason: "Quarterly retention cleanup",
    },
  ]);
  await expect(page.getByRole("heading", { name: "No records eligible for deletion" })).toBeVisible();

  await retentionTab(page, "Deletion log").click();
  await expect(page).toHaveURL(/\/settings\/evidence-retention\?tab=tombstones/);
  const tombstonesTable = page.getByRole("table", { name: "Deletion log" });
  const tombstoneRow = tombstonesTable.getByRole("row").filter({ hasText: "check-old-1" });
  await expect(tombstoneRow).toContainText("Connector receipts");
  await expect(tombstoneRow).toContainText(truncateMiddle(DIGEST_OLD_CHECK));
  await expect(tombstoneRow).not.toContainText(DIGEST_OLD_CHECK);
  await expect(tombstoneRow.getByRole("button", { name: /Copy/ })).toHaveCount(0);
  await expect(tombstoneRow).toContainText("Manual run");
  await expect(tombstoneRow).toContainText("Priya Shah");
  await expect(tombstoneRow).toContainText("Quarterly retention cleanup");

  // Opening a tombstone row opens TombstonePeek with copyable Identifiers in Details, and Escape restores row focus.
  const tombstoneLink = tombstoneRow.getByRole("link", { name: "Connector receipts" });
  await tombstoneLink.click();
  await expect(page).toHaveURL(/peek=tombstone%3Atomb-1/);
  const tombstonePeek = page.getByRole("dialog", { name: "Connector receipts" });
  await expect(tombstonePeek).toBeVisible();
  const tombstoneDetails = tombstonePeek.getByRole("region", { name: "Details" });
  await expect(tombstoneDetails.getByRole("button", { name: "Copy record ID" })).toBeVisible();
  await expect(tombstoneDetails.getByRole("button", { name: "Copy original digest" })).toBeVisible();
  await expect(tombstoneDetails).toContainText("Quarterly retention cleanup");
  await page.keyboard.press("Escape");
  await expect(tombstonePeek).toHaveCount(0);
  await expect(tombstoneLink).toBeFocused();

  await page.goto("/evidence-retention?tab=tombstones&evidenceClass=connector_receipts");
  await expect(tombstonesTable).toContainText("check-old-1");
  expect(tombstoneQueries.some((url) => new URL(url).searchParams.get("evidenceClass") === "connector_receipts")).toBe(true);

  await page.goto("/evidence-retention?tab=holds");
  await expect(retentionTab(page, "Legal holds")).toHaveAttribute("aria-selected", "true");
});

test(
  "a retention rule row opens its drawer from a click anywhere on the row or from the keyboard, returns focus to the row on close, and gives a viewer who cannot configure nothing to open",
  { tag: ["@narrow", "@webkit"] },
  async ({ page }) => {
    await routeBaseSession(page, fullOperator);
    let canConfigureRetention = true;
    await page.route("**/api/retention/overview", (route) =>
      route.fulfill({
        json: {
          access: fullOperator,
          canConfigureRetention,
          canManageLegalHolds: false,
          rules: unsetRules(),
          activeHoldCount: 0,
          tombstoneCount: 0,
          lastRun: null,
        } satisfies RetentionOverviewResponse,
      }),
    );

    await page.goto("/evidence-retention");
    const rules = page.getByRole("list", { name: "Retention rules by evidence class" });
    await expect(rules.getByRole("listitem")).toHaveCount(4);
    await expect(rules.getByText("Configure", { exact: true })).toHaveCount(0);

    // A click on the row's title opens that class's drawer, and Escape returns focus to the row's trigger.
    const receiptsTrigger = rules.getByRole("button", { name: "Configure Connector receipts" });
    await receiptsTrigger.click();
    const receiptsDrawer = page.getByRole("dialog", { name: "Configure connector receipts" });
    await expect(receiptsDrawer).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(receiptsDrawer).toHaveCount(0);
    await expect(receiptsTrigger).toBeFocused();

    // A click on the row's facts, away from the title, opens that class's drawer and returns focus the same way.
    await rules.getByRole("listitem").filter({ hasText: "People records" }).getByText("Kept indefinitely").click();
    const peopleDrawer = page.getByRole("dialog", { name: "Configure people records" });
    await expect(peopleDrawer).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(peopleDrawer).toHaveCount(0);
    await expect(rules.getByRole("button", { name: "Configure People records" })).toBeFocused();

    // The row is reachable and opens the drawer from the keyboard.
    const activityRow = rules.getByRole("button", { name: "Configure Activity log" });
    await activityRow.focus();
    await page.keyboard.press("Enter");
    await expect(page.getByRole("dialog", { name: "Configure activity log" })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog", { name: "Configure activity log" })).toHaveCount(0);

    // A viewer who cannot configure still sees every rule and what it covers, with nothing to activate.
    canConfigureRetention = false;
    await page.reload();
    await expect(rules.getByRole("listitem")).toHaveCount(4);
    await expect(rules.getByRole("button")).toHaveCount(0);
    for (const description of Object.values(EVIDENCE_CLASS_DESCRIPTIONS)) {
      await expect(rules.getByText(description)).toBeVisible();
    }
    await rules.getByRole("listitem").filter({ hasText: "People records" }).getByText("Kept indefinitely").click();
    await expect(overlaysOverSettings(page)).toHaveCount(0);
  },
);

test(
  "a retention rule the member cannot configure is as tall and as padded as the rule next to it that they can",
  { tag: ["@narrow", "@webkit"] },
  async ({ page }) => {
    await routeBaseSession(page, complianceManager);
    await page.route("**/api/retention/overview", (route) =>
      route.fulfill({
        json: {
          access: complianceManager,
          canConfigureRetention: true,
          canManageLegalHolds: false,
          rules: unsetRules(),
          activeHoldCount: 0,
          tombstoneCount: 0,
          lastRun: null,
        } satisfies RetentionOverviewResponse,
      }),
    );

    await page.goto("/evidence-retention");
    const rows = page.getByRole("list", { name: "Retention rules by evidence class" }).getByRole("listitem");
    await expect(rows).toHaveCount(4);

    // A compliance manager who is not an administrator configures uploaded documents; the people records next to it are read-only.
    const configurable = rows.nth(1);
    const readOnly = rows.nth(2);
    await expect(configurable.getByRole("button", { name: "Configure Uploaded documents" })).toBeVisible();
    await expect(readOnly).toContainText("People records");
    await expect(readOnly.getByRole("button")).toHaveCount(0);

    // A description can take more lines on a narrow screen, so compare what the rest of each row takes around its text.
    const measure = async (row: Locator, description: string) => {
      const box = (await row.boundingBox())!;
      const text = (await row.getByText(description).boundingBox())!;
      const facts = (await row.getByText(/^\d+ records$/).boundingBox())!;
      return {
        aroundText: box.height - text.height,
        aboveText: text.y - box.y,
        belowFacts: box.y + box.height - (facts.y + facts.height),
      };
    };
    const withAction = await measure(configurable, EVIDENCE_CLASS_DESCRIPTIONS.uploaded_documents);
    const withoutAction = await measure(readOnly, EVIDENCE_CLASS_DESCRIPTIONS.people_records);
    expect(withoutAction.aroundText, "the read-only row is as tall as the one with an action").toBeCloseTo(withAction.aroundText, 0);
    expect(withoutAction.aboveText, "the read-only row has the same space above its text").toBeCloseTo(withAction.aboveText, 0);
    expect(withoutAction.belowFacts, "the read-only row has the same space below its facts").toBeCloseTo(withAction.belowFacts, 0);
  },
);

test("the Legal holds and Deletion log tabs count what the server totals say, not the rows that loaded, and the rules list says how many classes have a rule", async ({ page }) => {
  await routeBaseSession(page, fullOperator);
  const rules = unsetRules().map((rule, index) => (index < 3 ? { ...rule, retentionDays: 365 } : rule));
  await page.route("**/api/retention/overview", (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
        canConfigureRetention: true,
        canManageLegalHolds: true,
        rules,
        activeHoldCount: 31,
        tombstoneCount: 47,
        lastRun: null,
      } satisfies RetentionOverviewResponse,
    }),
  );
  await page.route(/\/api\/retention\/legal-holds(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
        canManageLegalHolds: true,
        holds: Array.from({ length: 25 }, (_, index): LegalHold => ({
          id: `hold-${index + 1}`,
          evidenceClass: "connector_receipts",
          recordId: null,
          title: `Inquiry ${index + 1}`,
          reason: "Preserve receipts while the inquiry is open",
          placedBy: ada,
          placedAt: "2026-11-01T12:00:00Z",
          releasedBy: null,
          releasedAt: null,
          releaseReason: null,
        })),
        nextBefore: "hold-1",
      } satisfies LegalHoldPage,
    }),
  );
  await page.route(/\/api\/retention\/tombstones(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
        tombstones: Array.from({ length: 25 }, (_, index): RetentionTombstone => ({
          id: `tomb-${index + 1}`,
          evidenceClass: "connector_receipts",
          recordId: `check-old-${index + 1}`,
          originalDigest: DIGEST_OLD_CHECK,
          recordedAt: "2026-08-01T09:00:00Z",
          retentionDueAt: "2026-08-31T09:00:00Z",
          deletedAt: "2026-12-08T10:10:00Z",
          deletedBy: priya,
          deletionTrigger: "manual",
          deletionReason: "Manual retention run",
          dsrRequestId: null,
        })),
        nextBefore: "tomb-1",
      } satisfies RetentionTombstonePage,
    }),
  );

  // Three of the four classes have a period; the other 28 holds and 22 deletions are on pages not loaded yet.
  await page.goto("/evidence-retention");
  await expect(page.getByText("4 classes · 3 with a rule")).toBeVisible();
  await expect(page.getByRole("tab", { name: "Rules", exact: true })).toBeVisible();
  await expect(page.getByRole("tab", { name: /^Legal holds\s*31$/ })).toBeVisible();
  await expect(page.getByRole("tab", { name: /^Deletion log\s*47$/ })).toBeVisible();

  // The filter bar reports the page that loaded; the tab keeps the total.
  await retentionTab(page, "Legal holds").click();
  await expect(page.getByText("Showing 25 holds").first()).toBeVisible();
  await expect(page.getByRole("tab", { name: /^Legal holds\s*31$/ })).toBeVisible();
  await retentionTab(page, "Deletion log").click();
  await expect(page.getByText("Showing 25 deletions").first()).toBeVisible();
  await expect(page.getByRole("tab", { name: /^Deletion log\s*47$/ })).toBeVisible();
});

test("a rule row at a phone width keeps its next due date, last update and what the class covers in view", async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 800 });
  await routeBaseSession(page, complianceManager);
  const rules = unsetRules().map((rule) => (
    rule.evidenceClass === "uploaded_documents"
      ? { ...rule, retentionDays: 365, nextDueAt: "2027-03-01T00:00:00Z", updatedBy: ada, updatedAt: "2026-12-08T10:00:00Z" }
      : rule
  ));
  await page.route("**/api/retention/overview", (route) =>
    route.fulfill({
      json: {
        access: complianceManager,
        canConfigureRetention: false,
        canManageLegalHolds: false,
        rules,
        activeHoldCount: 0,
        tombstoneCount: 0,
        lastRun: null,
      } satisfies RetentionOverviewResponse,
    }),
  );

  await page.goto("/evidence-retention");
  const row = page
    .getByRole("list", { name: "Retention rules by evidence class" })
    .getByRole("listitem")
    .filter({ hasText: "Uploaded documents" });
  await expect(row.getByText(EVIDENCE_CLASS_DESCRIPTIONS.uploaded_documents)).toBeVisible();
  await expectFactsWithinRow(row, [
    row.getByText(/^Next due /),
    row.getByText(/^Updated /),
    row.getByText("Ada Lin"),
  ]);
});

test("legal hold capability separates ComplianceManager retention operators from Administrator legal hold managers", async ({ page }) => {
  const existingHold: LegalHold = {
    id: "hold-1",
    evidenceClass: "connector_receipts",
    recordId: null,
    title: "Baseline compliance inquiry",
    reason: "Preserve all connector receipts while inquiry is open",
    placedBy: ada,
    placedAt: "2026-11-01T12:00:00Z",
    releasedBy: null,
    releasedAt: null,
    releaseReason: null,
  };

  await routeBaseSession(page, complianceManager);
  await page.route("**/api/retention/overview", (route) =>
    route.fulfill({
      json: {
        access: complianceManager,
        canConfigureRetention: true,
        canManageLegalHolds: false,
        rules: unsetRules(),
        activeHoldCount: 1,
        tombstoneCount: 0,
        lastRun: null,
      } satisfies RetentionOverviewResponse,
    }),
  );
  await page.route(/\/api\/retention\/preview(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: complianceManager,
        evaluatedAt: "2026-12-08T10:00:00Z",
        eligibleCount: 1,
        heldCount: 0,
        eligible: [
          {
            evidenceClass: "connector_receipts",
            recordId: "check-old-1",
            label: "Old check",
            originalDigest: DIGEST_OLD_CHECK,
            recordedAt: "2026-08-01T00:00:00Z",
            retentionDueAt: "2026-09-01T00:00:00Z",
          },
        ],
        held: [],
      } satisfies RetentionPreviewResponse,
    }),
  );
  await page.route(/\/api\/retention\/legal-holds(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: complianceManager,
        canManageLegalHolds: false,
        holds: [existingHold],
        nextBefore: null,
      } satisfies LegalHoldPage,
    }),
  );

  // ComplianceManager-only operator sees Configure only for readable classes and Run retention now
  // only when filtered to a readable class, with NO legal hold actions.
  await page.goto("/evidence-retention");
  await expect(page.getByRole("button", { name: "Configure Connector receipts" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Configure Uploaded documents" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Configure People records" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Configure Activity log" })).toHaveCount(0);
  await retentionTab(page, "Deletion preview").click();
  await expect(page.getByRole("button", { name: "Run retention now" })).toHaveCount(0);
  await page.getByRole("combobox", { name: "Evidence class" }).click();
  await page.getByRole("option", { name: "Connector receipts", exact: true }).click();
  await expect(page.getByRole("button", { name: "Run retention now" })).toBeVisible();

  await retentionTab(page, "Legal holds").click();
  const holdsTable = page.getByRole("table", { name: "Legal holds" });
  await expect(holdsTable).toContainText("Baseline compliance inquiry");
  await expect(page.getByRole("button", { name: "Place legal hold" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /Release|More actions for/ })).toHaveCount(0);

  // Switch to Administrator with legal_hold:workspace — places and releases a legal hold with required reasons.
  const holds: LegalHold[] = [existingHold];
  const placedPayloads: Array<Record<string, unknown>> = [];
  const releasedPayloads: Array<{ path: string; body: Record<string, unknown> }> = [];

  await page.route("**/api/session", (route) => route.fulfill({ json: legalHoldAdmin }));
  await page.route("**/api/retention/overview", (route) =>
    route.fulfill({
      json: {
        access: legalHoldAdmin,
        canConfigureRetention: false,
        canManageLegalHolds: true,
        rules: unsetRules(),
        activeHoldCount: holds.filter((hold) => hold.releasedAt === null).length,
        tombstoneCount: 0,
        lastRun: null,
      } satisfies RetentionOverviewResponse,
    }),
  );
  await page.route(/\/api\/retention\/legal-holds(?:\?|$)/, (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      placedPayloads.push(body);
      if (placedPayloads.length === 1) {
        return route.fulfill({ status: 409, json: { error: "request_id_reused" } });
      }
      const created: LegalHold = {
        id: "hold-2",
        evidenceClass: body.evidenceClass as EvidenceRetentionClass,
        recordId: (body.recordId as string | undefined) ?? null,
        title: String(body.title),
        reason: String(body.reason),
        placedBy: ada,
        placedAt: "2026-12-08T11:00:00Z",
        releasedBy: null,
        releasedAt: null,
        releaseReason: null,
      };
      holds.unshift(created);
      return route.fulfill({
        status: 201,
        json: { access: legalHoldAdmin, hold: created } satisfies LegalHoldResponse,
      });
    }
    const status = new URL(route.request().url()).searchParams.get("status") ?? "active";
    const filtered = holds.filter((hold) => {
      if (status === "active") return hold.releasedAt === null;
      if (status === "released") return hold.releasedAt !== null;
      return true;
    });
    return route.fulfill({
      json: {
        access: legalHoldAdmin,
        canManageLegalHolds: true,
        holds: filtered,
        nextBefore: null,
      } satisfies LegalHoldPage,
    });
  });
  await page.route(/\/api\/retention\/legal-holds\/([^/]+)\/release$/, (route) => {
    const id = decodeURIComponent(/\/api\/retention\/legal-holds\/([^/]+)\/release$/.exec(route.request().url())![1]!);
    const body = route.request().postDataJSON() as Record<string, unknown>;
    releasedPayloads.push({ path: new URL(route.request().url()).pathname, body });
    const index = holds.findIndex((hold) => hold.id === id);
    const updated: LegalHold = {
      ...holds[index]!,
      releasedBy: ada,
      releasedAt: "2026-12-08T11:30:00Z",
      releaseReason: String(body.reason),
    };
    holds[index] = updated;
    return route.fulfill({
      json: { access: legalHoldAdmin, hold: updated } satisfies LegalHoldResponse,
    });
  });

  await page.goto("/evidence-retention?tab=holds");
  await page.getByRole("button", { name: "Place legal hold" }).click();
  const holdDrawer = page.getByRole("dialog", { name: "Place legal hold" });
  await expect(holdDrawer).toBeVisible();
  await holdDrawer.getByRole("radio", { name: "Specific record" }).click();
  await holdDrawer.getByLabel("Record ID").fill("7:v1");
  await holdDrawer.getByLabel("Title").fill("Matter 2026-09");
  await holdDrawer.getByLabel("Reason").fill("Pending regulatory inquiry");
  // First attempt receives 409 request_id_reused, rotates requestId, and retry succeeds cleanly.
  await holdDrawer.getByRole("button", { name: "Place legal hold" }).click();
  await expect(holdDrawer.getByRole("alert")).toContainText(/conflicted/i);
  await holdDrawer.getByRole("button", { name: "Place legal hold" }).click();

  await expect(holdDrawer).toHaveCount(0);
  expect(placedPayloads).toHaveLength(2);
  expect(placedPayloads[0]!.requestId).not.toBe(placedPayloads[1]!.requestId);
  expect(placedPayloads[1]).toEqual({
    workspaceId: WORKSPACE_ID,
    memberId: ada.id,
    requestId: expect.stringMatching(/^hold-/),
    evidenceClass: "uploaded_documents",
    recordId: "7:v1",
    title: "Matter 2026-09",
    reason: "Pending regulatory inquiry",
  });

  const placedRow = holdsTable.getByRole("row").filter({ hasText: "Matter 2026-09" });
  await expect(placedRow).toContainText("Active hold");
  await expect(placedRow).toContainText("7:v1");

  await page.getByRole("button", { name: "More actions for Matter 2026-09" }).click();
  await page.getByRole("menuitem", { name: "Release hold" }).click();
  const releaseDialog = page.getByRole("dialog", { name: 'Release legal hold "Matter 2026-09"?' });
  await expect(releaseDialog).toBeVisible();

  // Submitting without a reason is refused client-side with zero API calls.
  await releaseDialog.getByRole("button", { name: "Release hold" }).click();
  expect(releasedPayloads).toHaveLength(0);
  await expect(releaseDialog).toBeVisible();

  await releaseDialog.getByLabel("Release reason").fill("Inquiry closed by counsel");
  await releaseDialog.getByRole("button", { name: "Release hold" }).click();

  await expect(releaseDialog).toHaveCount(0);
  expect(releasedPayloads).toEqual([
    {
      path: "/api/retention/legal-holds/hold-2/release",
      body: {
        workspaceId: WORKSPACE_ID,
        memberId: ada.id,
        requestId: expect.stringMatching(/^hold-rel-/),
        reason: "Inquiry closed by counsel",
      },
    },
  ]);

  await page.getByRole("combobox", { name: "Hold status" }).click();
  await page.getByRole("option", { name: "Released holds" }).click();
  await expect(page).toHaveURL(/status=released/);
  const releasedRow = holdsTable.getByRole("row").filter({ hasText: "Matter 2026-09" });
  await expect(releasedRow).toContainText("Released");
  await expect(releasedRow).toContainText("Inquiry closed by counsel");
});

test("evidence retention refuses reviewer and participant with zero retention API calls and handles 500, 409, and 403 errors", async ({ page }) => {
  const retentionCalls: string[] = [];

  // Role boundary: Reviewer is refused with zero /api/retention/* calls.
  await routeBaseSession(page, reviewerAccess);
  await page.route("**/api/retention/**", (route) => {
    retentionCalls.push(route.request().url());
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });
  await page.goto("/evidence-retention");
  await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
  expect(retentionCalls).toEqual([]);

  // Role boundary: Participant is refused with zero /api/retention/* calls.
  await page.route("**/api/session", (route) => route.fulfill({ json: participantAccess }));
  await page.goto("/evidence-retention");
  await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
  expect(retentionCalls).toEqual([]);

  // Operator error handling: 500 retry banner, 409 conflicts, 403 refusal, and RetentionScopeError revalidation.
  let overviewAttempts = 0;
  let overviewMode: "500" | "200" | "403" | "scope_mismatch" = "500";
  let sessionExpired = false;
  let sessionReads = 0;
  await page.route("**/api/session", (route) => {
    sessionReads += 1;
    if (sessionExpired) {
      return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    }
    return route.fulfill({ json: fullOperator });
  });
  await page.route("**/api/retention/overview", (route) => {
    overviewAttempts += 1;
    if (overviewMode === "500" && overviewAttempts === 1) {
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    if (overviewMode === "403") {
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    }
    if (overviewMode === "scope_mismatch") {
      sessionExpired = true;
      return route.fulfill({
        json: {
          access: { ...fullOperator, workspaceId: "other-workspace" },
          canConfigureRetention: true,
          canManageLegalHolds: true,
          rules: unsetRules(),
          activeHoldCount: 99,
          tombstoneCount: 99,
          lastRun: null,
        } satisfies RetentionOverviewResponse,
      });
    }
    return route.fulfill({
      json: {
        access: fullOperator,
        canConfigureRetention: true,
        canManageLegalHolds: true,
        rules: unsetRules(),
        activeHoldCount: 1,
        tombstoneCount: 0,
        lastRun: null,
      } satisfies RetentionOverviewResponse,
    });
  });
  await page.route(/\/api\/retention\/preview(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
        evaluatedAt: "2026-12-08T10:00:00Z",
        eligibleCount: 1,
        heldCount: 0,
        eligible: [
          {
            evidenceClass: "connector_receipts",
            recordId: "check-old-1",
            label: "Old check",
            originalDigest: DIGEST_OLD_CHECK,
            recordedAt: "2026-08-01T00:00:00Z",
            retentionDueAt: "2026-09-01T00:00:00Z",
          },
        ],
        held: [],
      } satisfies RetentionPreviewResponse,
    }),
  );
  await page.route("**/api/retention/run", (route) =>
    route.fulfill({ status: 409, json: { error: "retention_run_in_progress" } }),
  );
  let failHoldsLoad = true;
  let failTombstonesLoad = true;
  await page.route(/\/api\/retention\/legal-holds(?:\?|$)/, (route) => {
    if (failHoldsLoad) {
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    return route.fulfill({
      json: {
        access: fullOperator,
        canManageLegalHolds: true,
        holds: [
          {
            id: "hold-9",
            evidenceClass: "uploaded_documents",
            recordId: "7:v1",
            title: "Concurrent release hold",
            reason: "Already released by another admin",
            placedBy: ada,
            placedAt: "2026-11-10T09:00:00Z",
            releasedBy: null,
            releasedAt: null,
            releaseReason: null,
          },
        ],
        nextBefore: null,
      } satisfies LegalHoldPage,
    });
  });
  await page.route(/\/api\/retention\/tombstones(?:\?|$)/, (route) => {
    if (failTombstonesLoad) {
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    return route.fulfill({
      json: {
        access: fullOperator,
        tombstones: [],
        nextBefore: null,
      } satisfies RetentionTombstonePage,
    });
  });
  await page.route("**/api/retention/legal-holds/hold-9/release", (route) =>
    route.fulfill({ status: 409, json: { error: "legal_hold_already_released" } }),
  );

  // 500 -> Retry -> 200 recovery
  await page.goto("/evidence-retention");
  await expect(page.getByRole("alert").filter({ hasText: "Could not load evidence retention" })).toBeVisible();
  overviewMode = "200";
  await page.getByRole("button", { name: "Retry" }).click();
  await expect(page.getByRole("list", { name: "Retention rules by evidence class" })).toBeVisible();

  // 409 retention_run_in_progress inside Run retention dialog
  await retentionTab(page, "Deletion preview").click();
  await page.getByRole("button", { name: "Run retention now" }).click();
  const runDialog = page.getByRole("dialog", { name: "Run retention now?" });
  await runDialog.getByRole("button", { name: "Run retention now" }).click();
  await expect(runDialog.getByRole("alert")).toContainText(/already in progress/i);
  await runDialog.getByRole("button", { name: "Cancel" }).click();

  // Initial 500 on Legal holds suppresses false "No legal holds" empty state; Retry recovers cleanly.
  await retentionTab(page, "Legal holds").click();
  await expect(page.getByRole("alert").filter({ hasText: "Could not load legal holds" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "No legal holds" })).toHaveCount(0);
  failHoldsLoad = false;
  await page.getByRole("button", { name: "Retry" }).click();
  await expect(page.getByRole("table", { name: "Legal holds" })).toContainText("Concurrent release hold");

  // 409 legal_hold_already_released inside Release hold dialog
  await page.getByRole("button", { name: "More actions for Concurrent release hold" }).click();
  await page.getByRole("menuitem", { name: "Release hold" }).click();
  const releaseDialog = page.getByRole("dialog", { name: 'Release legal hold "Concurrent release hold"?' });
  await releaseDialog.getByLabel("Release reason").fill("Closing duplicate hold");
  await releaseDialog.getByRole("button", { name: "Release hold" }).click();
  await expect(releaseDialog.getByRole("alert")).toContainText(/already been released/i);
  await releaseDialog.getByRole("button", { name: "Cancel" }).click();
  await page.getByRole("alertdialog", { name: "Discard changes?" }).getByRole("button", { name: "Discard changes", exact: true }).click();

  // Initial 500 on Deletion log suppresses false "No deletions recorded yet" empty state.
  await retentionTab(page, "Deletion log").click();
  await expect(page.getByRole("alert").filter({ hasText: "Could not load deletion log" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "No deletions recorded yet" })).toHaveCount(0);
  failTombstonesLoad = false;

  // 403 on overview routes through the workspace refusal path
  overviewMode = "403";
  await page.goto("/evidence-retention");
  await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();

  // Mismatched workspace access triggers RetentionScopeError, withdraws data, and revalidates session
  overviewMode = "scope_mismatch";
  const readsBeforeMismatch = sessionReads;
  await page.goto("/evidence-retention");
  await expect(page.getByRole("heading", { name: "Sign in to manage evidence retention" })).toBeVisible();
  await expect(page.getByRole("list", { name: "Retention rules by evidence class" })).toHaveCount(0);
  expect(sessionReads).toBeGreaterThanOrEqual(readsBeforeMismatch + 2);

  // useRecordRetentionStatus triggers session revalidation on RetentionScopeError in CheckDetail even without contribution:own_controls.
  const legalHoldCheckReader: WorkspaceAccess = {
    workspaceId: WORKSPACE_ID,
    memberId: ada.id,
    role: "operator",
    presets: ["administrator"],
    capabilities: [
      { capability: "legal_hold", reach: "workspace" },
      { capability: "contribution", reach: "assigned_work" },
    ],
  };
  let activeSessionAccess: WorkspaceAccess = legalHoldCheckReader;
  let checkStatusDrifted = false;
  let docStatusDrifted = false;
  sessionExpired = false;
  await page.route("**/api/session", (route) => {
    sessionReads += 1;
    if (sessionExpired) {
      return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    }
    return route.fulfill({ json: activeSessionAccess });
  });
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({
      json: memberPage(activeSessionAccess, [
        [priya.id, priya.displayName],
        [ada.id, ada.displayName],
        [marco.id, marco.displayName],
      ]),
    }),
  );
  await page.route("**/api/check-summaries*", (route) =>
    route.fulfill({
      json: {
        access: legalHoldCheckReader,
        checks: [
          {
            id: sampleCheck.id,
            title: sampleCheck.title,
            repository: sampleCheck.repository,
            checkedAt: sampleCheck.checkedAt,
            status: sampleCheck.status,
          },
        ],
        nextCursor: null,
      },
    }),
  );
  await page.route(/\/api\/checks\/check-1(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: legalHoldCheckReader, check: sampleCheck } }),
  );
  await page.route("**/api/checks/check-1/review", (route) =>
    route.fulfill({
      json: {
        workspaceId: legalHoldCheckReader.workspaceId,
        memberId: legalHoldCheckReader.memberId,
        role: legalHoldCheckReader.role,
        checkId: sampleCheck.id,
        evidenceRevisionDigest: DIGEST_CHECK_ORIG,
        disposition: "pending_review",
        currentDisposition: null,
        dispositionHistory: [],
        followUps: [],
        evidence: sampleCheck,
      } satisfies ReviewResponse,
    }),
  );
  await page.route("**/api/retention/records/connector_receipts/check-1/status", (route) => {
    checkStatusDrifted = true;
    sessionExpired = true;
    return route.fulfill({
      json: {
        access: { ...legalHoldCheckReader, workspaceId: "other-workspace" },
        evidenceClass: "connector_receipts",
        recordId: "check-1",
        retentionDueAt: null,
        tombstonedAt: null,
        blockers: [],
      } satisfies RecordRetentionStatusResponse,
    });
  });

  const readsBeforeCheckDrift = sessionReads;
  await page.goto("/evidence?check=check-1");
  await expect(page.getByRole("heading", { name: "Sign in to view evidence" })).toBeVisible();
  expect(checkStatusDrifted).toBe(true);
  expect(sessionReads).toBeGreaterThanOrEqual(readsBeforeCheckDrift + 2);

  // useRecordRetentionStatus triggers session revalidation on RetentionScopeError in DocumentPeek when only record status drifts.
  const docRetentionOperator: WorkspaceAccess = {
    workspaceId: WORKSPACE_ID,
    memberId: ada.id,
    role: "operator",
    presets: ["administrator"],
    capabilities: [
      { capability: "legal_hold", reach: "workspace" },
      { capability: "contribution", reach: "own_controls" },
    ],
  };
  activeSessionAccess = docRetentionOperator;
  sessionExpired = false;
  const driftDocV1: DocumentVersion = {
    version: 1,
    digest: DIGEST_DOC_V1,
    sizeBytes: 1024,
    contentType: "text/csv",
    fileName: "roster.csv",
    uploadedByMemberId: priya.id,
    uploadedBy: priya,
    uploadedAt: "2026-11-01T09:00:00Z",
    retentionDueAt: null,
    tombstonedAt: null,
  };
  const driftDoc: EvidenceDocument = {
    id: "7",
    title: "Access review roster",
    classification: "confidential",
    ownerMemberId: priya.id,
    owner: priya,
    createdByMemberId: priya.id,
    createdBy: priya,
    createdAt: driftDocV1.uploadedAt,
    versionCount: 1,
    currentVersion: driftDocV1,
  };
  await page.route(/\/api\/documents(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: docRetentionOperator,
        limits: DOCUMENT_LIMITS,
        documents: [driftDoc],
        total: 1,
        nextBefore: null,
      },
    }),
  );
  await page.route(/\/api\/documents\/7(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: docRetentionOperator,
        limits: DOCUMENT_LIMITS,
        document: driftDoc,
        versions: [driftDocV1],
        nextBefore: null,
      },
    }),
  );
  await page.route("**/api/documents/7/versions/1/redactions*", (route) =>
    route.fulfill({
      json: {
        access: docRetentionOperator,
        originalDigest: DIGEST_DOC_V1,
        redactions: [],
        nextBefore: null,
      } satisfies DocumentRedactionListResponse,
    }),
  );
  await page.route("**/api/retention/records/uploaded_documents/7%3Av1/status", (route) => {
    docStatusDrifted = true;
    sessionExpired = true;
    return route.fulfill({
      json: {
        access: { ...docRetentionOperator, workspaceId: "other-workspace" },
        evidenceClass: "uploaded_documents",
        recordId: "7:v1",
        retentionDueAt: null,
        tombstonedAt: null,
        blockers: [],
      } satisfies RecordRetentionStatusResponse,
    });
  });

  const readsBeforeDocDrift = sessionReads;
  await page.goto("/evidence?section=documents&document=7");
  await expect(page.getByRole("heading", { name: "Sign in to view evidence" })).toBeVisible();
  expect(docStatusDrifted).toBe(true);
  expect(sessionReads).toBeGreaterThanOrEqual(readsBeforeDocDrift + 2);
});

test("DocumentPeek shows retention due date, active holders, tombstoned state, existing redactions, and creates a text-term redacted derivative", async ({ page }) => {
  await routeBaseSession(page, fullOperator);

  const v2: DocumentVersion = {
    version: 2,
    digest: DIGEST_DOC_V2,
    sizeBytes: 2048,
    contentType: "text/csv",
    fileName: "joiners-q4.csv",
    uploadedByMemberId: priya.id,
    uploadedBy: priya,
    uploadedAt: "2026-11-01T09:00:00Z",
    retentionDueAt: "2027-03-01T00:00:00Z",
    tombstonedAt: null,
  };
  const v1Tombstoned: DocumentVersion = {
    version: 1,
    digest: DIGEST_DOC_V1,
    sizeBytes: 1536,
    contentType: "text/csv",
    fileName: "[deleted]",
    uploadedByMemberId: priya.id,
    uploadedBy: priya,
    uploadedAt: "2026-01-01T09:00:00Z",
    retentionDueAt: "2026-11-01T00:00:00Z",
    tombstonedAt: "2026-11-15T12:00:00Z",
  };
  const doc: EvidenceDocument = {
    id: "7",
    title: "Joiner and leaver roster",
    classification: "confidential",
    ownerMemberId: priya.id,
    owner: priya,
    createdByMemberId: priya.id,
    createdBy: priya,
    createdAt: v1Tombstoned.uploadedAt,
    versionCount: 2,
    currentVersion: v2,
  };

  const v2Redactions: RedactionRecord[] = [
    {
      id: "red-doc-1",
      targetKind: "document_version",
      documentId: "7",
      documentVersion: 2,
      originalDigest: DIGEST_DOC_V2,
      redactedDigest: DIGEST_DOC_REDACTED_1,
      redactedFileName: "joiners-q4-redacted.csv",
      redactedContentType: "text/csv",
      redactedSizeBytes: 1800,
      redactedFields: ["email"],
      reason: "Initial PII redaction for Q4 review",
      createdBy: priya,
      createdAt: "2026-11-10T10:00:00Z",
    },
  ];
  const textRedactionWrites: Array<Record<string, unknown>> = [];

  await page.route(/\/api\/documents(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
        limits: DOCUMENT_LIMITS,
        documents: [doc],
        total: 1,
        nextBefore: null,
      },
    }),
  );
  await page.route(/\/api\/documents\/7(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
        limits: DOCUMENT_LIMITS,
        document: doc,
        versions: [v2, v1Tombstoned],
        nextBefore: null,
      },
    }),
  );
  await page.route("**/api/retention/records/uploaded_documents/7%3Av2/status", (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
        evidenceClass: "uploaded_documents",
        recordId: "7:v2",
        retentionDueAt: v2.retentionDueAt ?? null,
        tombstonedAt: null,
        blockers: [
          { id: "hold-2", kind: "legal_hold", label: "Matter 2026-09", reason: "Counsel hold" },
          { id: "12", kind: "control_pin", label: "Quarterly access review", reason: "Pinned to control" },
        ],
      } satisfies RecordRetentionStatusResponse,
    }),
  );
  await page.route("**/api/retention/records/uploaded_documents/7%3Av1/status", (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
        evidenceClass: "uploaded_documents",
        recordId: "7:v1",
        retentionDueAt: v1Tombstoned.retentionDueAt ?? null,
        tombstonedAt: v1Tombstoned.tombstonedAt ?? null,
        blockers: [],
      } satisfies RecordRetentionStatusResponse,
    }),
  );
  await page.route("**/api/documents/7/versions/2/redactions*", (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
        originalDigest: DIGEST_DOC_V2,
        redactions: v2Redactions,
        nextBefore: null,
      } satisfies DocumentRedactionListResponse,
    }),
  );
  await page.route("**/api/documents/7/versions/1/redactions*", (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
        originalDigest: DIGEST_DOC_V1,
        redactions: [],
        nextBefore: null,
      } satisfies DocumentRedactionListResponse,
    }),
  );
  await page.route("**/api/documents/7/versions/2/redactions/text", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    textRedactionWrites.push(body);
    const created: RedactionRecord = {
      id: "red-doc-2",
      targetKind: "document_version",
      documentId: "7",
      documentVersion: 2,
      originalDigest: DIGEST_DOC_V2,
      redactedDigest: DIGEST_DOC_REDACTED_2,
      redactedFileName: "joiners-q4-redacted-v2.csv",
      redactedContentType: "text/csv",
      redactedSizeBytes: 1750,
      redactedFields: body.redactedFields as string[],
      reason: String(body.reason),
      createdBy: priya,
      createdAt: "2026-12-08T12:00:00Z",
    };
    v2Redactions.unshift(created);
    return route.fulfill({
      status: 201,
      json: { access: fullOperator, redaction: created } satisfies RedactionResponse,
    });
  });

  await page.goto("/evidence?section=documents&document=7");
  const peek = page.getByRole("dialog", { name: "Joiner and leaver roster" });
  await expect(peek).toBeVisible();

  const versionsList = peek.getByRole("list", { name: "Versions" });
  const v2Item = versionsList.getByRole("listitem").filter({ hasText: "Version 2" });
  await expect(v2Item.locator('time[datetime="2027-03-01T00:00:00Z"]')).toBeVisible();
  await expect(v2Item).toContainText("Active hold");
  await expect(v2Item).toContainText("Held by Matter 2026-09 — Counsel hold, Quarterly access review — Pinned to control");
  await expect(v2Item.getByRole("link", { name: "Download version 2" })).toBeVisible();

  const v1Item = versionsList.getByRole("listitem").filter({ hasText: "Version 1" });
  await expect(v1Item).toContainText("Tombstoned");
  await expect(v1Item).toContainText("Deleted under retention");
  await expect(v1Item).not.toContainText("[deleted]");
  await expect(v1Item.getByRole("link", { name: "Download version 1" })).toHaveCount(0);

  // At a phone width the upload time, the redacted copy's time and the holders stay in view.
  const wideViewport = page.viewportSize()!;
  await page.setViewportSize({ width: 360, height: 800 });
  await expectFactsWithinRow(v2Item, [
    v2Item.getByText("Uploaded by"),
    v2Item.locator('time[datetime="2026-11-01T09:00:00Z"]'),
    v2Item.getByText("Held by"),
  ]);
  await expectFactsWithinRow(v1Item, [
    v1Item.getByText("Deleted under retention"),
    v1Item.locator('time[datetime="2026-01-01T09:00:00Z"]'),
  ]);
  const redactionRow = peek.getByRole("list", { name: "Redacted copies of version 2" }).getByRole("listitem");
  await expectFactsWithinRow(redactionRow, [
    redactionRow.getByText("Redacted fields: email"),
    redactionRow.locator('time[datetime="2026-11-10T10:00:00Z"]'),
  ]);
  await page.setViewportSize(wideViewport);

  const peekDetails = peek.getByRole("region", { name: "Details" });
  await expect(peekDetails).not.toContainText("Counsel hold");
  await expect(peekDetails.getByRole("button", { name: "Copy version 1 fingerprint" })).toBeVisible();

  const redactionsList = peek.getByRole("list", { name: "Redacted copies of version 2" });
  await expect(redactionsList).toContainText(truncateMiddle(DIGEST_DOC_REDACTED_1));
  await expect(redactionsList).not.toContainText(DIGEST_DOC_REDACTED_1);
  await expect(redactionsList).not.toContainText(DIGEST_DOC_V2);
  await expect(redactionsList.getByRole("button", { name: /Copy/ })).toHaveCount(0);
  await expect(redactionsList).toContainText("Redacted fields: email");

  await peek.getByRole("button", { name: "Create redacted copy" }).click();
  const redactDrawer = page.getByRole("dialog", { name: "Create redacted copy" });
  await expect(redactDrawer).toBeVisible();
  await redactDrawer.getByLabel("Values to redact").fill("alice@northwind.test\nbob@northwind.test");
  await redactDrawer.getByLabel("Redacted fields").fill("email, employee_id");
  await redactDrawer.getByLabel("Reason").fill("Remove personal emails before auditor sharing");
  await redactDrawer.getByRole("button", { name: "Create redacted copy" }).click();

  await expect(redactDrawer).toHaveCount(0);
  expect(textRedactionWrites).toEqual([
    {
      workspaceId: WORKSPACE_ID,
      memberId: priya.id,
      requestId: expect.stringMatching(/^doc-redact-/),
      redactedFields: ["email", "employee_id"],
      redactTerms: ["alice@northwind.test", "bob@northwind.test"],
      reason: "Remove personal emails before auditor sharing",
    },
  ]);

  await expect(peek).toBeVisible();
  await expect(redactionsList).toContainText(truncateMiddle(DIGEST_DOC_REDACTED_2));
  await expect(redactionsList).not.toContainText(DIGEST_DOC_REDACTED_2);
  await expect(redactionsList).toContainText("Redacted fields: email, employee_id");
});

test("CheckDetail displays retention due date and active holders and creates a check receipt redacted derivative", async ({ page }) => {
  await routeBaseSession(page, fullOperator);

  const checkRedactions: RedactionRecord[] = [];
  const redactionWrites: Array<Record<string, unknown>> = [];

  await page.route("**/api/check-summaries*", (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
        checks: [
          {
            id: sampleCheck.id,
            title: sampleCheck.title,
            repository: sampleCheck.repository,
            checkedAt: sampleCheck.checkedAt,
            status: sampleCheck.status,
            retentionDueAt: "2027-04-01T00:00:00Z",
          },
        ],
        nextCursor: null,
      },
    }),
  );
  await page.route(/\/api\/checks\/check-1(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
        check: sampleCheck,
        retentionDueAt: "2027-04-01T00:00:00Z",
      },
    }),
  );
  await page.route("**/api/checks/check-1/review", (route) =>
    route.fulfill({
      json: {
        workspaceId: fullOperator.workspaceId,
        memberId: fullOperator.memberId,
        role: fullOperator.role,
        checkId: sampleCheck.id,
        evidenceRevisionDigest: DIGEST_CHECK_ORIG,
        disposition: "pending_review",
        currentDisposition: null,
        dispositionHistory: [],
        followUps: [],
        evidence: sampleCheck,
      } satisfies ReviewResponse,
    }),
  );
  await page.route("**/api/retention/records/connector_receipts/check-1/status", (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
        evidenceClass: "connector_receipts",
        recordId: "check-1",
        retentionDueAt: "2027-04-01T00:00:00Z",
        tombstonedAt: null,
        blockers: [
          { id: "eng-1", kind: "open_engagement", label: "Q4 SOC 2 Audit", reason: "Selected in open engagement" },
          { id: "hold-3", kind: "legal_hold", label: "Audit preservation", reason: "Active legal hold" },
        ],
      } satisfies RecordRetentionStatusResponse,
    }),
  );
  await page.route(`**/api/checks/check-1/revisions/${encodeURIComponent(DIGEST_CHECK_ORIG)}/redactions*`, (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      redactionWrites.push(body);
      const created: RedactionRecord = {
        id: "red-chk-1",
        targetKind: "check_receipt",
        checkId: sampleCheck.id,
        evidenceRevisionDigest: DIGEST_CHECK_ORIG,
        originalDigest: DIGEST_CHECK_ORIG,
        redactedDigest: DIGEST_CHECK_REDACTED,
        redactedFields: body.redactedFields as string[],
        reason: String(body.reason),
        createdBy: priya,
        createdAt: "2026-12-08T12:15:00Z",
      };
      checkRedactions.unshift(created);
      return route.fulfill({
        status: 201,
        json: { access: fullOperator, redaction: created } satisfies RedactionResponse,
      });
    }
    return route.fulfill({
      json: {
        access: fullOperator,
        originalDigest: DIGEST_CHECK_ORIG,
        redactions: checkRedactions,
        nextBefore: null,
      } satisfies CheckRedactionListResponse,
    });
  });

  await page.goto("/evidence?check=check-1");

  const detail = page.locator("#check-detail");
  await expect(detail.getByRole("heading", { name: sampleCheck.title })).toBeVisible();
  await expect(detail.locator('time[datetime="2027-04-01T00:00:00Z"]')).toBeVisible();
  await expect(detail).toContainText("Active hold");
  await expect(detail).toContainText("Q4 SOC 2 Audit");
  await expect(detail).toContainText("Selected in open engagement");
  await expect(detail).toContainText("Audit preservation");
  await expect(detail).toContainText("Active legal hold");
  await detail.getByRole("button", { name: "Details", exact: true }).click();
  await expect(detail.getByRole("button", { name: "Copy revision fingerprint" })).toBeVisible();

  await detail.getByRole("button", { name: "Create redacted copy" }).click();
  const drawer = page.getByRole("dialog", { name: "Create redacted copy" });
  await expect(drawer).toBeVisible();
  await drawer.getByRole("checkbox", { name: "Observation sources" }).check();
  await drawer.getByLabel("Reason").fill("Mask author emails in GitHub review observations");
  await drawer.getByRole("button", { name: "Create redacted copy" }).click();

  await expect(drawer).toHaveCount(0);
  expect(redactionWrites).toEqual([
    {
      workspaceId: WORKSPACE_ID,
      memberId: priya.id,
      requestId: expect.stringMatching(/^chk-redact-/),
      redactedFields: ["observations.detail", "observations.source"],
      reason: "Mask author emails in GitHub review observations",
    },
  ]);

  const checkRedactionsList = detail.getByRole("list", { name: "Check redacted copies" });
  await expect(checkRedactionsList).toContainText(truncateMiddle(DIGEST_CHECK_REDACTED));
  await expect(checkRedactionsList).not.toContainText(DIGEST_CHECK_REDACTED);
  await expect(checkRedactionsList).not.toContainText(DIGEST_CHECK_ORIG);
  await expect(checkRedactionsList.getByRole("button", { name: "Copy redacted copy fingerprint" })).toHaveCount(1);
  await expect(checkRedactionsList.getByRole("button", { name: /View redacted copy red-chk-1/ })).toBeVisible();
  await expect(checkRedactionsList.getByRole("button", { name: "Download redacted copy red-chk-1" })).toHaveCount(0);
  await checkRedactionsList.getByRole("button", { name: "Actions for redacted copy red-chk-1", exact: true }).click();
  await expect(page.getByRole("menuitem", { name: "View redacted copy", exact: true })).toBeVisible();
  await expect(page.getByRole("menuitem", { name: "Download", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(checkRedactionsList).toContainText("Hidden: Observation details, Observation sources");
});

test("operator configures restricted exports, handles 409 redacted_derivative_required on handoff, and withdraws check and report while preserving export history", async ({ page }) => {
  await routeBaseSession(page, fullOperator);
  await routeAssuranceChoices(page, fullOperator);
  await routeContinuity(page, fullOperator);
  await mockPeriodPreview(page, { "check-1": { date: "2026-10-10", kind: "checked" } });

  const createPayloads: Array<Record<string, unknown>> = [];
  const restrictionPayloads: Array<Record<string, unknown>> = [];
  const checkWithdrawPayloads: Array<Record<string, unknown>> = [];
  const reportWithdrawPayloads: Array<Record<string, unknown>> = [];

  let restrictedExportClasses: components["schemas"]["RestrictedExportClass"][] = [];
  let checkWithdrawn: {
    withdrawnAt: string | null;
    withdrawnBy: components["schemas"]["PersonRef"] | null;
    withdrawnByMemberId: string | null;
    withdrawnByName: string | null;
    withdrawnReason: string | null;
  } = { withdrawnAt: null, withdrawnBy: null, withdrawnByMemberId: null, withdrawnByName: null, withdrawnReason: null };
  let reportWithdrawn: typeof checkWithdrawn = {
    withdrawnAt: null,
    withdrawnBy: null,
    withdrawnByMemberId: null,
    withdrawnByName: null,
    withdrawnReason: null,
  };

  const makeEngagement = (): AuditEngagement => ({
    id: "eng-1",
    workspaceId: WORKSPACE_ID,
    title: "Q4 SOC 2 Audit",
    ...releasedTeam,
    createdByMemberId: priya.id,
    createdBy: priya,
    createdAt: "2026-10-15T09:00:00Z",
    periodFrom: "2026-10-01",
    periodUntil: "2026-11-01",
    periodState: "ended",
    restrictedExportClasses,
  });

  const pastExport: HandoffExport = {
    id: "exp-1",
    exportedAt: "2026-11-05T14:00:00Z",
    exportedBy: priya,
    packageDigest: DIGEST_EXPORT_MANIFEST,
    packageSize: 64_512,
    keyFingerprint: `sha256:${"ee".repeat(32)}`,
    engagementState: "open",
  };

  await routeEvidenceCandidates(page, fullOperator, [checkCandidate(sampleCheck)]);
  await page.route("**/api/check-summaries*", (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
        checks: [
          {
            id: sampleCheck.id,
            title: sampleCheck.title,
            repository: sampleCheck.repository,
            checkedAt: sampleCheck.checkedAt,
            status: sampleCheck.status,
          },
        ],
        nextCursor: null,
      },
    }),
  );
  await page.route("**/api/checks/check-1/review", (route) =>
    route.fulfill({
      json: {
        workspaceId: WORKSPACE_ID,
        memberId: priya.id,
        role: "operator",
        checkId: sampleCheck.id,
        evidenceRevisionDigest: DIGEST_CHECK_ORIG,
        disposition: "pending_review",
        currentDisposition: null,
        dispositionHistory: [],
        followUps: [],
        evidence: sampleCheck,
      },
    }),
  );
  await page.route("**/api/external-findings", (route) => route.fulfill({ json: { findings: [], nextAfter: null } }));
  await page.route(/\/api\/program\/risks(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: fullOperator, risks: [], nextBefore: null } }),
  );
  await page.route("**/api/controls", (route) =>
    route.fulfill({ json: { access: fullOperator, controls: [], nextBefore: null } }),
  );
  await page.route("**/api/members*", (route) =>
    route.fulfill({ json: { access: fullOperator, signInMethod: "accessCode", nextAfter: null, members: [] } }),
  );
  await page.route(/\/api\/audit-engagements(?:\?|$)/, (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      createPayloads.push(body);
      restrictedExportClasses = (body.restrictedExportClasses as typeof restrictedExportClasses | undefined) ?? [];
      return route.fulfill({ status: 201, json: { ...makeEngagement(), id: "eng-created", title: String(body.title) } });
    }
    return route.fulfill({
      json: { access: fullOperator, engagements: [makeEngagement()], nextAfter: null },
    });
  });

  await page.route("**/api/audit-engagements/eng-1", (route) => {
    const selections: PinnedSelection[] = [
      {
        kind: "check",
        checkId: sampleCheck.id,
        evidenceRevisionDigest: DIGEST_CHECK_ORIG,
        title: sampleCheck.title,
        ...checkWithdrawn,
      },
      {
        kind: "report",
        findingId: "finding-1",
        reportId: "report-1",
        title: "External API penetration test",
        revisionNumber: 1,
        ...reportWithdrawn,
      },
    ];
    const documentVersions: SelectedDocumentVersion[] = [
      {
        controlId: "12",
        pinId: "41",
        documentId: "7",
        documentTitle: "Access review register",
        version: 1,
        digest: DIGEST_DOC_V1,
        fileName: "access-review.pdf",
        contentType: "application/pdf",
        sizeBytes: 42_000,
        uploadedAt: "2026-10-02T08:00:00Z",
        evidenceOn: "2026-10-02",
        withdrawnByMemberId: null,
        withdrawnByName: null,
        withdrawnAt: null,
        withdrawnReason: null,
      },
    ];
    return route.fulfill({
      json: {
        access: fullOperator,
        engagement: makeEngagement(),
        selections,
        documentVersions,
        reviewers: [],
      },
    });
  });
  await page.route("**/api/audit-engagements/eng-1/feedback*", (route) =>
    route.fulfill({ json: { access: fullOperator, entries: [], nextBefore: null } }),
  );
  await page.route(`**/api/audit-engagements/eng-1/checks/check-1/revisions/${encodeURIComponent(DIGEST_CHECK_ORIG)}`, (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
        evidenceRevisionDigest: DIGEST_CHECK_ORIG,
        captureDigest: null,
        evidence: sampleCheck,
        exception: null,
        coveredBy: null,
      },
    }),
  );
  await page.route("**/api/audit-engagements/eng-1/export-restrictions", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    restrictionPayloads.push(body);
    restrictedExportClasses = body.restrictedExportClasses as components["schemas"]["RestrictedExportClass"][];
    return route.fulfill({
      json: {
        access: fullOperator,
        engagementId: "eng-1",
        restrictedExportClasses,
      } satisfies EngagementExportRestrictionsResponse,
    });
  });
  await page.route("**/api/audit-engagements/eng-1/exports*", (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
        signingConfigured: true,
        signingFingerprint: pastExport.keyFingerprint,
        exports: [pastExport],
        nextAfter: null,
      },
    }),
  );
  await routeHandoffPreview(page, "eng-1", () =>
    makeHandoffPreview(fullOperator, {
      restrictedExportClasses,
      sections: { checks: 1, reports: 1, documentVersions: 1 },
    }),
  );
  await page.route("**/api/audit-engagements/eng-1/export", (route) =>
    route.fulfill({
      status: 409,
      json: {
        error: "redacted_derivative_required",
        missing: [
          { targetKind: "document_version", recordId: "7:v1" },
          { targetKind: "check_receipt", recordId: "check-1" },
          { targetKind: "check_receipt", recordId: UNKNOWN_LONG_CHECK_ID },
        ],
      },
    }),
  );
  await page.route(
    `**/api/audit-engagements/eng-1/checks/check-1/revisions/${encodeURIComponent(DIGEST_CHECK_ORIG)}/withdraw`,
    (route) => {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      checkWithdrawPayloads.push(body);
      checkWithdrawn = {
        withdrawnAt: "2026-12-08T13:00:00Z",
        withdrawnBy: priya,
        withdrawnByMemberId: priya.id,
        withdrawnByName: priya.displayName,
        withdrawnReason: String(body.reason),
      };
      return route.fulfill({
        json: {
          access: fullOperator,
          checkId: sampleCheck.id,
          digest: DIGEST_CHECK_ORIG,
          withdrawnAt: checkWithdrawn.withdrawnAt!,
          withdrawnBy: priya,
          withdrawnByMemberId: priya.id,
          withdrawnByName: priya.displayName,
          withdrawnReason: checkWithdrawn.withdrawnReason,
        } satisfies WithdrawnCheckResponse,
      });
    },
  );
  await page.route("**/api/audit-engagements/eng-1/findings/finding-1/reports/report-1/withdraw", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    reportWithdrawPayloads.push(body);
    const inactivePriya = { ...priya, active: false };
    reportWithdrawn = {
      withdrawnAt: "2026-12-08T13:05:00Z",
      withdrawnBy: inactivePriya,
      withdrawnByMemberId: priya.id,
      withdrawnByName: priya.displayName,
      withdrawnReason: String(body.reason),
    };
    return route.fulfill({
      json: {
        access: fullOperator,
        findingId: "finding-1",
        reportId: "report-1",
        withdrawnAt: reportWithdrawn.withdrawnAt!,
        withdrawnBy: inactivePriya,
        withdrawnByMemberId: priya.id,
        withdrawnByName: priya.displayName,
        withdrawnReason: reportWithdrawn.withdrawnReason,
      } satisfies WithdrawnReportResponse,
    });
  });

  // 1. Creating an engagement with restrictedExportClasses sends sorted classes in POST /api/audit-engagements.
  await page.goto("/audit-engagements");
  await page.getByRole("button", { name: "New engagement", exact: true }).click();
  const createForm = page.getByRole("dialog", { name: "Create audit engagement" });
  await createForm.getByLabel("Engagement title").fill("Restricted Q4 Audit");
  await chooseAuditType(page);
  await createForm.getByLabel("Audit period start").fill("2026-10-01");
  await createForm.getByLabel("Audit period end").fill("2026-11-01");
  await createForm.getByLabel("Access starts").fill("2026-12-01");
  await createForm.getByLabel("Access ends").fill("2027-01-31");
  await createForm.getByRole("checkbox", { name: "Uploaded documents" }).check();
  await createForm.getByRole("checkbox", { name: "Connector check receipts" }).check();
  await continueToEvidence(createForm);
  await createForm.getByRole("checkbox", { name: sampleCheck.title, exact: true }).check();
  await createForm.getByRole("button", { name: "Create engagement" }).click();
  await expect(createForm).toHaveCount(0);
  expect(createPayloads).toHaveLength(1);
  expect(createPayloads[0]!.restrictedExportClasses).toEqual(["check_receipts", "document_versions"]);

  // 2. Editing export restrictions on an open engagement submits PUT /export-restrictions with reason.
  restrictedExportClasses = [];
  await page.goto("/audit-engagements?engagement=eng-1&section=details");
  const detail = page.locator("#engagement-detail");
  await expect(detail.getByRole("heading", { name: "Q4 SOC 2 Audit" })).toBeVisible();

  await detail.getByRole("button", { name: "More engagement actions" }).click();
  await page.getByRole("menuitem", { name: "Edit export restrictions" }).click();
  const restrictDrawer = page.getByRole("dialog", { name: "Edit export restrictions" });
  await restrictDrawer.getByRole("checkbox", { name: "Uploaded documents" }).check();
  await restrictDrawer.getByRole("checkbox", { name: "Connector check receipts" }).check();
  await restrictDrawer.getByLabel("Reason").fill("SOC 2 external auditor receives redacted copies only");
  await restrictDrawer.getByRole("button", { name: "Save export restrictions" }).click();

  await expect(restrictDrawer).toHaveCount(0);
  expect(restrictionPayloads).toEqual([
    {
      workspaceId: WORKSPACE_ID,
      memberId: priya.id,
      restrictedExportClasses: ["document_versions", "check_receipts"],
      reason: "SOC 2 external auditor receives redacted copies only",
    },
  ]);
  const engagementDetailsRegion = detail.getByRole("region", { name: "Engagement details" });
  await expect(engagementDetailsRegion).toContainText(
    "Redacted copies only for Uploaded documents, Connector check receipts",
  );

  // 3. Handoff export 409 redacted_derivative_required shows human titles with middle-truncated fallback.
  await detail.getByRole("button", { name: "Export handoff" }).click();
  const exportPanel = page.getByRole("dialog", { name: "Export handoff package" });
  await expect(exportPanel).toContainText("Uploaded documents, Connector check receipts");
  await expect(exportPanel.getByRole("list", { name: "Past exports" })).toContainText(truncateMiddle(DIGEST_EXPORT_MANIFEST));
  const exportButton = exportPanel.getByRole("button", { name: "Export package" });
  await expect(exportButton).toBeEnabled();
  await exportButton.click();
  const exportAlert = exportPanel.getByRole("alert");
  await expect(exportAlert).toBeVisible();
  await expect(exportAlert).toContainText("Access review register v1");
  await expect(exportAlert).toContainText(sampleCheck.title);
  await expect(exportAlert).toContainText(`Check ${truncateMiddle(UNKNOWN_LONG_CHECK_ID)}`);
  await expect(exportAlert).not.toContainText(UNKNOWN_LONG_CHECK_ID);
  await expect(exportAlert).not.toContainText("Check check-1");
  await page.keyboard.press("Escape");
  await expect(exportPanel).toHaveCount(0);

  // 4. Withdraw selected check with required reason.
  await page.getByRole("navigation", { name: "Audit engagement sections", exact: true }).getByRole("link", { name: /^Selected evidence/ }).click();
  await detail.getByRole("button", { name: `More actions for ${sampleCheck.title}` }).click();
  await page.getByRole("menuitem", { name: "Withdraw access" }).click();
  const withdrawCheckDialog = page.getByRole("dialog", { name: `Withdraw "${sampleCheck.title}"?` });
  await withdrawCheckDialog.getByLabel("Reason").fill("Receipt includes unredacted personal email");
  await withdrawCheckDialog.getByRole("button", { name: "Withdraw access" }).click();
  await expect(withdrawCheckDialog).toHaveCount(0);
  expect(checkWithdrawPayloads).toEqual([
    {
      workspaceId: WORKSPACE_ID,
      memberId: priya.id,
      requestId: expect.stringMatching(/^audit-withdraw-/),
      reason: "Receipt includes unredacted personal email",
    },
  ]);

  const selectionsList = detail.getByRole("list", { name: "Pinned checks and reports" });
  const checkRow = selectionsList.getByRole("listitem").filter({ hasText: sampleCheck.title });
  await expect(checkRow).toContainText("Withdrawn");
  await expect(checkRow).toContainText("Priya Shah");
  await expect(checkRow).toContainText("Reason: Receipt includes unredacted personal email");

  // 5. Withdraw selected external report with required reason.
  await detail
    .getByRole("button", { name: "More actions for External report · External API penetration test, revision 1" })
    .click();
  await page.getByRole("menuitem", { name: "Withdraw access" }).click();
  const withdrawReportDialog = page.getByRole("dialog", {
    name: 'Withdraw "External report · External API penetration test, revision 1"?',
  });
  await withdrawReportDialog.getByLabel("Reason").fill("Superseded by retest report");
  await withdrawReportDialog.getByRole("button", { name: "Withdraw access" }).click();
  await expect(withdrawReportDialog).toHaveCount(0);
  expect(reportWithdrawPayloads).toEqual([
    {
      workspaceId: WORKSPACE_ID,
      memberId: priya.id,
      requestId: expect.stringMatching(/^audit-withdraw-/),
      reason: "Superseded by retest report",
    },
  ]);

  const reportRow = selectionsList.getByRole("listitem").filter({ hasText: "External API penetration test" });
  await expect(reportRow).toContainText("Withdrawn");
  await expect(reportRow).toContainText("Priya Shah");
  await expect(reportRow).toContainText("Left the workspace");
  await expect(reportRow).toContainText("Reason: Superseded by retest report");

  // 6. Earlier handoff export history remains visible and untouched after withdrawals.
  await detail.getByRole("button", { name: "Export handoff" }).click();
  const reopenedExportPanel = page.getByRole("dialog", { name: "Export handoff package" });
  await expect(reopenedExportPanel.getByRole("list", { name: "Past exports" })).toContainText(
    truncateMiddle(DIGEST_EXPORT_MANIFEST),
  );
  await expect(reopenedExportPanel.getByRole("list", { name: "Past exports" })).toContainText("Priya Shah");
});

test("reviewer sees redacted derivative digests, missing-redaction notices, and withdrawn records with zero forbidden fetches", async ({ page }) => {
  await routeBaseSession(page, reviewerAccess);
  await routeContinuity(page, reviewerAccess);

  const forbiddenFetches: string[] = [];
  const checkReadUrls: string[] = [];

  const restrictedEngagement: AuditEngagement = {
    id: "eng-restricted",
    workspaceId: WORKSPACE_ID,
    title: "Restricted External Audit",
    ...releasedTeam,
    createdByMemberId: priya.id,
    createdBy: priya,
    createdAt: "2026-10-15T09:00:00Z",
    periodFrom: "2026-10-01",
    periodUntil: "2026-11-01",
    periodState: "ended",
    restrictedExportClasses: ["document_versions", "check_receipts"],
  };

  const checkRedactionSummary = {
    id: "red-chk-1",
    originalDigest: DIGEST_CHECK_ORIG,
    redactedDigest: DIGEST_CHECK_REDACTED,
    redactedFields: ["observations.detail", "observations.source"],
    reason: "Mask reviewer email addresses",
    createdAt: "2026-11-01T10:00:00Z",
  };
  const docRedactionSummary = {
    id: "red-doc-1",
    originalDigest: DIGEST_DOC_V2,
    redactedDigest: DIGEST_DOC_REDACTED_1,
    redactedFields: ["email", "phone"],
    reason: "Remove personal contact fields",
    createdAt: "2026-11-01T10:05:00Z",
  };

  const selections: PinnedSelection[] = [
    {
      kind: "check",
      checkId: "check-1",
      evidenceRevisionDigest: DIGEST_CHECK_ORIG,
      title: "Production change approval",
      redacted: true,
      redactionMissing: false,
      originalDigest: DIGEST_CHECK_ORIG,
      redaction: checkRedactionSummary,
      withdrawnAt: null,
      withdrawnByMemberId: null,
      withdrawnByName: null,
      withdrawnReason: null,
    },
    {
      kind: "check",
      checkId: "check-missing",
      evidenceRevisionDigest: DIGEST_CHECK_MISSING,
      title: "Pending redaction check",
      redacted: false,
      redactionMissing: true,
      withdrawnAt: null,
      withdrawnByMemberId: null,
      withdrawnByName: null,
      withdrawnReason: null,
    },
    {
      kind: "check",
      checkId: "check-withdrawn",
      evidenceRevisionDigest: DIGEST_CHECK_WITHDRAWN,
      title: "Withdrawn identity check",
      withdrawnAt: "2026-11-20T15:00:00Z",
      withdrawnByMemberId: priya.id,
      withdrawnByName: priya.displayName,
      withdrawnReason: "Pulled back after scope change",
    },
    {
      kind: "report",
      findingId: "finding-2",
      reportId: "report-withdrawn",
      title: "Withdrawn pentest draft",
      revisionNumber: 1,
      withdrawnAt: "2026-11-21T16:00:00Z",
      withdrawnByMemberId: priya.id,
      withdrawnByName: priya.displayName,
      withdrawnReason: "Draft uploaded in error",
    },
  ];

  const documentVersions: SelectedDocumentVersion[] = [
    {
      controlId: "12",
      pinId: "51",
      documentId: "7",
      documentTitle: "Redacted access roster",
      version: 1,
      digest: DIGEST_DOC_REDACTED_1,
      originalDigest: DIGEST_DOC_V2,
      redacted: true,
      redactionMissing: false,
      redaction: docRedactionSummary,
      fileName: "access-roster-redacted.csv",
      contentType: "text/csv",
      sizeBytes: 1800,
      uploadedAt: "2026-10-05T09:00:00Z",
      evidenceOn: "2026-10-05",
      withdrawnAt: null,
      withdrawnByMemberId: null,
      withdrawnByName: null,
      withdrawnReason: null,
    },
    {
      controlId: "12",
      pinId: "52",
      documentId: "8",
      documentTitle: "Unredacted HR export",
      version: 2,
      digest: null,
      redacted: false,
      redactionMissing: true,
      fileName: "hr-export.csv",
      contentType: "text/csv",
      sizeBytes: 9400,
      uploadedAt: "2026-10-06T09:00:00Z",
      evidenceOn: "2026-10-06",
      withdrawnAt: null,
      withdrawnByMemberId: null,
      withdrawnByName: null,
      withdrawnReason: null,
    },
    {
      controlId: "12",
      pinId: "53",
      documentId: "9",
      documentTitle: "Withdrawn customer export",
      version: 3,
      digest: null,
      fileName: "customers.csv",
      contentType: "text/csv",
      sizeBytes: 3100,
      uploadedAt: "2026-10-07T09:00:00Z",
      evidenceOn: "2026-10-07",
      withdrawnAt: "2026-11-22T11:00:00Z",
      withdrawnBy: { id: priya.id, displayName: priya.displayName },
      withdrawnByMemberId: priya.id,
      withdrawnByName: priya.displayName,
      withdrawnReason: "Contains customer national identifiers",
    },
  ];

  await page.route("**/api/documents/**", (route) => {
    forbiddenFetches.push(route.request().url());
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });
  await page.route("**/api/checks/**", (route) => {
    forbiddenFetches.push(route.request().url());
    return route.fulfill({ status: 403, json: { error: "unredacted_export_restricted" } });
  });
  await page.route(/\/api\/audit-engagements(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: reviewerAccess, engagements: [restrictedEngagement], nextAfter: null } }),
  );
  await page.route("**/api/audit-engagements/eng-restricted", (route) =>
    route.fulfill({
      json: {
        access: reviewerAccess,
        engagement: restrictedEngagement,
        selections,
        documentVersions,
        reviewers: [
          {
            memberId: marco.id,
            displayName: marco.displayName,
            lead: true,
            invitedAt: "2026-10-16T09:00:00Z",
            invitedByMemberId: priya.id,
            invitedByDisplayName: priya.displayName,
            removedAt: null,
            removedByDisplayName: null,
            signedIn: true,
          },
        ],
      },
    }),
  );
  await page.route("**/api/audit-engagements/eng-restricted/feedback*", (route) =>
    route.fulfill({ json: { access: reviewerAccess, entries: [], nextBefore: null } }),
  );
  await page.route("**/api/audit-engagements/eng-restricted/checks/**", (route) => {
    const url = route.request().url();
    checkReadUrls.push(url);
    if (
      url.includes("variant=original")
      || url.includes("check-missing")
      || url.includes("check-withdrawn")
    ) {
      forbiddenFetches.push(url);
      return route.fulfill({ status: 403, json: { error: "unredacted_export_restricted" } });
    }
    return route.fulfill({
      json: {
        access: reviewerAccess,
        evidenceRevisionDigest: DIGEST_CHECK_REDACTED,
        captureDigest: null,
        evidence: redactedSampleCheck,
        exception: null,
        coveredBy: null,
        redacted: true,
        redaction: checkRedactionSummary,
      },
    });
  });
  await page.route("**/api/audit-engagements/eng-restricted/findings/**", (route) => {
    forbiddenFetches.push(route.request().url());
    return route.fulfill({ status: 403, json: { error: "audit_record_withdrawn" } });
  });

  await page.goto("/audit-engagements?engagement=eng-restricted&section=evidence");
  const detail = page.locator("#engagement-detail");
  await expect(detail.getByRole("heading", { name: "Restricted External Audit" })).toBeVisible();

  const selectionsList = detail.getByRole("list", { name: "Pinned checks and reports" });

  // Redacted check row shows only the redacted derivative digest; receipt details keep both copyable Identifiers.
  const redactedCheckRow = selectionsList.getByRole("listitem").filter({ hasText: "Production change approval" });
  await expect(redactedCheckRow.getByRole("link").first()).toBeVisible();
  await expect(redactedCheckRow).toContainText(truncateMiddle(DIGEST_CHECK_REDACTED));
  await expect(redactedCheckRow).not.toContainText(truncateMiddle(DIGEST_CHECK_ORIG));
  await expect(redactedCheckRow).not.toContainText(DIGEST_CHECK_REDACTED);
  await expect(redactedCheckRow).not.toContainText(DIGEST_CHECK_ORIG);
  await expect(redactedCheckRow.getByRole("button", { name: /Copy/ })).toHaveCount(0);
  await expect(redactedCheckRow).toContainText("Redacted fields: observations.detail, observations.source");
  await expect(detail.getByText("[REDACTED]").first()).toBeVisible();
  const redactionDetails = detail.getByLabel("Redacted copy details");
  await expect(redactionDetails).toContainText(truncateMiddle(DIGEST_CHECK_REDACTED));
  await expect(redactionDetails).toContainText(truncateMiddle(DIGEST_CHECK_ORIG));
  await expect(redactionDetails).not.toContainText(DIGEST_CHECK_REDACTED);
  await expect(redactionDetails.getByRole("button", { name: "Copy redacted digest" })).toBeVisible();
  await expect(redactionDetails.getByRole("button", { name: "Copy original digest" })).toBeVisible();

  // Missing-redaction check shows notice without open link.
  const missingCheckRow = selectionsList.getByRole("listitem").filter({ hasText: "Pending redaction check" });
  await expect(missingCheckRow).toBeVisible();
  await expect(missingCheckRow).not.toContainText("sha256:");
  await expect(missingCheckRow.getByRole("button", { name: /Copy/i })).toHaveCount(0);
  await expect(missingCheckRow.getByRole("link")).toHaveCount(0);

  // Withdrawn check & withdrawn report show Withdrawn + actor + reason without open link.
  const withdrawnCheckRow = selectionsList.getByRole("listitem").filter({ hasText: "Withdrawn identity check" });
  await expect(withdrawnCheckRow).toContainText("Withdrawn");
  await expect(withdrawnCheckRow).toContainText("Priya Shah");
  await expect(withdrawnCheckRow).toContainText("Reason: Pulled back after scope change");
  await expect(withdrawnCheckRow.getByRole("link")).toHaveCount(0);

  const withdrawnReportRow = selectionsList.getByRole("listitem").filter({ hasText: "Withdrawn pentest draft" });
  await expect(withdrawnReportRow).toContainText("Withdrawn");
  await expect(withdrawnReportRow).toContainText("Priya Shah");
  await expect(withdrawnReportRow).toContainText("Reason: Draft uploaded in error");
  await expect(withdrawnReportRow.getByRole("link")).toHaveCount(0);

  // Document rows: redacted shows only the redacted derivative digest without copy buttons + engagement download link; unredacted & withdrawn hide download links.
  const docsList = detail.getByRole("list", { name: "Selected document versions" });
  const redactedDocRow = docsList.getByRole("listitem").filter({ hasText: "Redacted access roster" });
  await expect(redactedDocRow).toContainText(truncateMiddle(DIGEST_DOC_REDACTED_1));
  await expect(redactedDocRow).not.toContainText(truncateMiddle(DIGEST_DOC_V2));
  await expect(redactedDocRow).not.toContainText(DIGEST_DOC_REDACTED_1);
  await expect(redactedDocRow).not.toContainText(DIGEST_DOC_V2);
  await expect(redactedDocRow.getByRole("button", { name: /Copy/ })).toHaveCount(0);
  await expect(redactedDocRow).toContainText("Redacted fields: email, phone");
  const redactedDownload = redactedDocRow.getByRole("link", { name: "Download version 1" });
  await expect(redactedDownload).toHaveAttribute(
    "href",
    "/api/audit-engagements/eng-restricted/documents/7/versions/1/download",
  );

  const missingDocRow = docsList.getByRole("listitem").filter({ hasText: "Unredacted HR export" });
  await expect(missingDocRow).toBeVisible();
  await expect(missingDocRow).not.toContainText("sha256:");
  await expect(missingDocRow).not.toContainText("null");
  await expect(missingDocRow.getByRole("button", { name: /Copy/i })).toHaveCount(0);
  await expect(missingDocRow.getByRole("link")).toHaveCount(0);

  const withdrawnDocRow = docsList.getByRole("listitem").filter({ hasText: "Withdrawn customer export" });
  await expect(withdrawnDocRow).toContainText("Withdrawn");
  await expect(withdrawnDocRow).toContainText("Priya Shah");
  await expect(withdrawnDocRow).toContainText("Reason: Contains customer national identifiers");
  await expect(withdrawnDocRow).not.toContainText("sha256:");
  await expect(withdrawnDocRow).not.toContainText("null");
  await expect(withdrawnDocRow.getByRole("button", { name: /Copy/i })).toHaveCount(0);
  await expect(withdrawnDocRow.getByRole("link")).toHaveCount(0);

  // Confirm direct navigation to a missing-redaction or withdrawn item via URL also triggers zero forbidden fetches.
  await page.goto(
    `/audit-engagements?engagement=eng-restricted&item=check&check=check-missing&revision=${encodeURIComponent(DIGEST_CHECK_MISSING)}`,
  );
  await expect(detail.getByRole("heading", { name: "Pending redaction check", level: 2 })).toBeVisible();
  await expect(detail.getByText("[REDACTED]")).toHaveCount(0);

  await page.goto(
    `/audit-engagements?engagement=eng-restricted&item=check&check=check-withdrawn&revision=${encodeURIComponent(DIGEST_CHECK_WITHDRAWN)}`,
  );
  await expect(detail.getByRole("heading", { name: "Withdrawn identity check" })).toBeVisible();

  expect(checkReadUrls.some((url) => url.includes("/checks/check-1/revisions/"))).toBe(true);
  expect(forbiddenFetches).toEqual([]);
});

test("open erasure DSR handles 409 retention_legal_basis_required, submits legalBasis, and displays tombstones and retained items", async ({ page }) => {
  await routeBaseSession(page, complianceManager);

  const settings: DsrSettings = { dueSoonDays: 7, retentionDays: 365, updatedAt: null };
  const summary: DataSubjectRequestSummary = {
    id: "201",
    requesterRef: "DSR-2026-075",
    receivedOn: "2026-11-15",
    intakeChannel: "email",
    processingRole: "controller",
    requesterType: "customer_user",
    requestTypes: ["erasure"],
    summary: "Erase personal records and uploaded evidence copies.",
    ownerMemberId: priya.id,
    owner: priya,
    identityVerificationStatus: "verified",
    initialDueOn: "2026-12-15",
    effectiveDueOn: "2026-12-15",
    extensionApplied: false,
    extensionMonths: 0,
    clockPaused: false,
    totalPausedDays: 0,
    queueState: "on_track",
    outcome: null,
    respondedOn: null,
    answeredLate: false,
    closedAt: null,
    anonymisedAt: null,
    art19Applicable: false,
    art19NoticeStatus: "not_applicable",
    createdAt: "2026-11-15T09:00:00Z",
    updatedAt: "2026-11-15T09:00:00Z",
  };

  type WireDsrEvent = {
    id: string;
    kind: DsrEventKind;
    actor: DataSubjectRequestDetail["createdBy"];
    occurredAt: string;
    detail: Record<string, unknown> | null;
  };
  type WireDsrDetail = Omit<DataSubjectRequestDetail, "events"> & { events: WireDsrEvent[] };

  let erasureTombstones: RetentionTombstone[] = [];
  let erasureRetainedItems: DsrErasureRetainedItem[] = [];
  const erasureCalls: Array<Record<string, unknown>> = [];

  const currentDetail = (): WireDsrDetail => ({
    ...summary,
    identityVerificationMethod: "signed_account_email",
    identityVerifiedOn: "2026-11-16",
    extensionReason: null,
    extensionNotifiedOn: null,
    extendedDueOn: null,
    extensionNoticeDueOn: summary.initialDueOn,
    deadlineRuleSummary: "One calendar month from receipt.",
    pauses: [],
    activePause: null,
    steps: {
      intakeDone: true,
      verificationDone: true,
      assessmentDone: true,
      executionDone: false,
      deliveryDone: false,
    },
    art19RecipientsNote: null,
    art19NotifiedOn: null,
    thirdPartyRightsRedacted: false,
    refusalReason: null,
    refusalLegalBasis: null,
    responseEvidenceRef: null,
    effectiveDueOnAtClose: null,
    closedBy: null,
    anonymisedBy: null,
    createdBy: priya,
    updatedBy: priya,
    affectedSystems: [],
    selectedEngagementIds: [],
    events: [
      {
        id: "ev-1",
        kind: "created",
        actor: priya,
        occurredAt: "2026-11-15T09:00:00Z",
        detail: { requestTypes: ["erasure"] },
      },
    ],
    eventsTotal: 1,
    eventsNextBefore: null,
    erasureTombstones,
    erasureRetainedItems,
    requesterDetails: {
      fullName: "Nadia Kowalski",
      contactEmail: "nadia.kowalski@example.test",
      contactDetails: null,
      identifyingNotes: null,
    },
  });

  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: complianceManager, entries: [], nextBefore: null } }),
  );
  await page.route("**/api/data-subject-requests/201", (route) =>
    route.fulfill({
      json: {
        access: complianceManager,
        canReadRequesterDetails: true,
        canManage: true,
        settings,
        request: currentDetail(),
      },
    }),
  );
  await page.route("**/api/data-subject-requests/201/erasure/execute", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    erasureCalls.push(body);
    const retainedBases = (body.retainedLegalBases as Array<{ legalBasis: string }> | undefined) ?? [];
    if (retainedBases.length === 0) {
      return route.fulfill({
        status: 409,
        json: {
          error: "retention_legal_basis_required",
          blockedItems: [
            {
              evidenceClass: "uploaded_documents",
              recordId: "7:v1",
              blockers: [
                {
                  id: "hold-2",
                  kind: "legal_hold",
                  label: "Matter 2026-09",
                  reason: "Counsel preservation order",
                },
              ],
            },
          ],
        },
      });
    }
    const tombstone: RetentionTombstone = {
      id: "tomb-dsr-1",
      evidenceClass: "people_records",
      recordId: "member:nadia-k",
      originalDigest: DIGEST_OLD_CHECK,
      recordedAt: "2026-06-01T00:00:00Z",
      retentionDueAt: null,
      deletedAt: "2026-12-08T14:00:00Z",
      deletedBy: priya,
      deletionTrigger: "dsr_erasure",
      deletionReason: "DSR #201 erasure",
      dsrRequestId: "201",
    };
    const retained: DsrErasureRetainedItem = {
      id: "ret-item-1",
      evidenceClass: "uploaded_documents",
      recordId: "7:v1",
      originalDigest: DIGEST_DOC_V1,
      holdBlockers: [
        {
          id: "hold-2",
          kind: "legal_hold",
          label: "Matter 2026-09",
          reason: "Counsel preservation order",
        },
      ],
      legalBasis: retainedBases[0]!.legalBasis,
      recordedBy: priya,
      recordedAt: "2026-12-08T14:00:00Z",
    };
    const retainedPin: DsrErasureRetainedItem = {
      id: "ret-2",
      evidenceClass: "connector_receipts",
      recordId: "check-pinned-1",
      originalDigest: DIGEST_CHECK_ORIG,
      holdBlockers: [
        {
          id: "pin-9",
          kind: "control_pin",
          label: "Quarterly access review",
          reason: "Pinned to control",
        },
      ],
      legalBasis: "ISO 27001 statutory audit trail requirement",
      recordedBy: priya,
      recordedAt: "2026-12-08T14:00:00Z",
    };
    erasureTombstones = [tombstone];
    erasureRetainedItems = [retained, retainedPin];
    return route.fulfill({
      json: {
        access: complianceManager,
        dsrId: "201",
        tombstones: erasureTombstones,
        retainedItems: erasureRetainedItems,
      } satisfies DsrErasureResultResponse,
    });
  });

  await page.goto("/data-subject-requests?request=201");
  const erasureRegion = page.getByRole("region", { name: "Evidence erasure and legal basis" });
  await expect(erasureRegion).toBeVisible();

  await erasureRegion.getByRole("button", { name: "Execute erasure" }).click();
  const drawer = page.getByRole("dialog", { name: "Execute evidence erasure" });
  await expect(drawer).toBeVisible();
  await drawer.getByLabel("Record ID").fill("7:v1");
  await drawer.getByRole("button", { name: "Execute erasure" }).click();

  const heldBanner = drawer.getByRole("status").filter({ hasText: /\S/ });
  await expect(heldBanner).toContainText("Uploaded documents (7:v1)");
  await expect(heldBanner).toContainText("Matter 2026-09 (Counsel preservation order)");

  const legalBasisText = "GDPR Art. 17(3)(e) establishment, exercise or defence of legal claims";
  await drawer.getByLabel("Legal basis for retention").fill(legalBasisText);
  await drawer.getByRole("button", { name: "Record legal basis and execute" }).click();

  await expect(drawer).toHaveCount(0);
  expect(erasureCalls).toHaveLength(2);
  expect(erasureCalls[0]!.requestId).not.toBe(erasureCalls[1]!.requestId);
  expect(erasureCalls[1]).toEqual({
    workspaceId: WORKSPACE_ID,
    memberId: priya.id,
    requestId: expect.stringMatching(/^dsr-erase-/),
    targets: [{ evidenceClass: "uploaded_documents", recordId: "7:v1" }],
    retainedLegalBases: [
      {
        evidenceClass: "uploaded_documents",
        recordId: "7:v1",
        legalBasis: legalBasisText,
      },
    ],
  });

  const tombstonesList = erasureRegion.getByRole("list", { name: "Erasure tombstones" });
  await expect(tombstonesList).toContainText("member:nadia-k");
  await expect(tombstonesList).toContainText(truncateMiddle(DIGEST_OLD_CHECK));
  await expect(tombstonesList).not.toContainText(DIGEST_OLD_CHECK);
  await expect(tombstonesList.getByRole("button", { name: /Copy/ })).toHaveCount(0);
  await expect(tombstonesList).toContainText("Reason: DSR #201 erasure");

  const retainedList = erasureRegion.getByRole("list", { name: "Retained items with legal basis" });
  const legalHoldRetainedRow = retainedList.getByRole("listitem").filter({ hasText: "7:v1" });
  await expect(legalHoldRetainedRow).toContainText("Active hold");
  await expect(legalHoldRetainedRow).toContainText(`Legal basis: ${legalBasisText}`);
  await expect(legalHoldRetainedRow).toContainText("Matter 2026-09 (Counsel preservation order)");
  await expect(legalHoldRetainedRow).toContainText(truncateMiddle(DIGEST_DOC_V1));
  await expect(legalHoldRetainedRow).not.toContainText(DIGEST_DOC_V1);
  await expect(legalHoldRetainedRow.getByRole("button", { name: /Copy/ })).toHaveCount(0);

  const pinRetainedRow = retainedList.getByRole("listitem").filter({ hasText: "check-pinned-1" });
  await expect(pinRetainedRow).toContainText("Retained under legal basis");
  await expect(pinRetainedRow).not.toContainText("Active hold");
  await expect(pinRetainedRow).toContainText("Quarterly access review (Pinned to control)");
  await expect(pinRetainedRow.getByRole("button", { name: /Copy/ })).toHaveCount(0);
});

test("Activity decodes retention, legal hold, redaction, withdrawal, and erasure lifecycle events with human labels and no raw internal keys", async ({ page }) => {
  await routeBaseSession(page, fullOperator);

  const baseEvent = {
    recordedAt: "2026-12-08T14:00:00Z",
    memberId: priya.id,
    member: priya,
    actor: null,
    previousMember: null,
    reviewer: null,
    controlId: null,
    controlRevision: null,
    checkId: null,
    externalFindingId: null,
    auditEngagementId: null,
    auditItemId: null,
  };

  const events: WireActivityEvent[] = [
    {
      ...baseEvent,
      id: "509",
      kind: "legal_hold_placed",
      recordedAt: "2026-12-08T14:09:00Z",
      memberId: ada.id,
      member: ada,
      retentionDueAt: "2027-12-08T14:09:00Z",
      lifecycleEvent: {
        evidenceClass: "uploaded_documents",
        targetKind: "legal_hold",
        targetRef: "7:v1",
        reason: "Pending regulatory inquiry",
        metadata: { title: "Matter 2026-09", recordId: "7:v1" },
      },
    },
    {
      ...baseEvent,
      id: "508",
      kind: "retention_run_completed",
      recordedAt: "2026-12-08T14:08:00Z",
      memberId: "system:retention-scheduler",
      member: { id: "system:retention-scheduler", displayName: "system:retention-scheduler", active: false },
      lifecycleEvent: {
        evidenceClass: null,
        targetKind: "retention_run",
        targetRef: "run-12",
        reason: "Scheduled nightly retention run",
        metadata: { deletedCount: 3, heldCount: 2 },
      },
    },
    {
      ...baseEvent,
      id: "507",
      kind: "evidence_redacted",
      recordedAt: "2026-12-08T14:07:00Z",
      lifecycleEvent: {
        evidenceClass: "uploaded_documents",
        targetKind: "document_version",
        targetRef: "7:v2",
        reason: "Prepared redacted copy for external audit",
        metadata: { redactedFields: ["email", "employee_id"] },
      },
    },
    {
      ...baseEvent,
      id: "506",
      kind: "audit_record_withdrawn",
      recordedAt: "2026-12-08T14:06:00Z",
      auditEngagementId: "eng-1",
      auditEngagementTitle: "Q4 SOC 2 Audit",
      lifecycleEvent: {
        evidenceClass: "connector_receipts",
        targetKind: "check_receipt",
        targetRef: "check-1",
        reason: "Superseded before final sign-off",
        metadata: {},
      },
    },
    {
      ...baseEvent,
      id: "505",
      kind: "retention_rule_updated",
      recordedAt: "2026-12-08T14:05:00Z",
      lifecycleEvent: {
        evidenceClass: "connector_receipts",
        targetKind: "retention_rule",
        targetRef: "connector_receipts",
        reason: "Aligned with GDPR retention schedule",
        metadata: { retentionDays: 30 },
      },
    },
    {
      ...baseEvent,
      id: "504",
      kind: "legal_hold_released",
      recordedAt: "2026-12-08T14:04:00Z",
      memberId: ada.id,
      member: ada,
      lifecycleEvent: {
        evidenceClass: "uploaded_documents",
        targetKind: "legal_hold",
        targetRef: "7:v1",
        reason: "Counsel confirmed closure",
        metadata: { title: "Matter 2026-09", scope: "class" },
      },
    },
    {
      ...baseEvent,
      id: "503",
      kind: "audit_export_restriction_updated",
      recordedAt: "2026-12-08T14:03:00Z",
      auditEngagementId: "eng-1",
      auditEngagementTitle: "Q4 SOC 2 Audit",
      lifecycleEvent: {
        evidenceClass: null,
        targetKind: "engagement",
        targetRef: "eng-1",
        reason: "Restrict handoff to redacted copies",
        metadata: { restrictedExportClasses: ["document_versions", "check_receipts"] },
      },
    },
    {
      ...baseEvent,
      id: "502",
      kind: "audit_record_access_denied",
      recordedAt: "2026-12-08T14:02:00Z",
      memberId: marco.id,
      member: marco,
      auditEngagementId: "eng-1",
      auditEngagementTitle: "Q4 SOC 2 Audit",
      lifecycleEvent: {
        evidenceClass: "connector_receipts",
        targetKind: "check_receipt",
        targetRef: "check-1",
        reason: "unredacted_export_restricted",
        metadata: {},
      },
    },
    {
      ...baseEvent,
      id: "501",
      kind: "dsr_erasure_executed",
      recordedAt: "2026-12-08T14:01:00Z",
      lifecycleEvent: {
        evidenceClass: null,
        targetKind: "dsr_erasure",
        targetRef: "201",
        reason: "Completed GDPR erasure execution",
        metadata: { tombstonedCount: 1, retainedCount: 1 },
      },
    },
  ];

  await page.route(/\/api\/workspace\/activity(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: fullOperator, events, nextBefore: null } }),
  );

  await page.goto("/activity");

  const table = page.getByRole("table", { name: "Activity events", exact: true });
  await expect(table).toBeVisible();

  const holdPlacedRow = table.getByRole("row").filter({ hasText: "Legal hold placed" });
  await expect(holdPlacedRow).toContainText("Ada Lin");
  await expect(holdPlacedRow).toContainText("Matter 2026-09");
  await expect(holdPlacedRow).toContainText("7:v1");
  await expect(holdPlacedRow).toContainText("Pending regulatory inquiry");
  await expect(holdPlacedRow).toContainText("Retention due");

  const runRow = table.getByRole("row").filter({ hasText: "Evidence retention run completed" });
  await expect(runRow).toContainText("Retention scheduler");
  await expect(runRow).toContainText("3 deleted to tombstones, 2 held");
  await expect(runRow).toContainText("Scheduled nightly retention run");

  const redactedRow = table.getByRole("row").filter({ hasText: "Redacted copy created" });
  await expect(redactedRow).toContainText("Priya Shah");
  await expect(redactedRow).toContainText("Document version: 7:v2");
  await expect(redactedRow).toContainText("Redacted fields: email, employee_id");
  await expect(redactedRow).toContainText("Prepared redacted copy for external audit");

  const withdrawnRow = table.getByRole("row").filter({ hasText: "Shared audit record withdrawn" });
  await expect(withdrawnRow).toContainText("Priya Shah");
  await expect(withdrawnRow).toContainText("Q4 SOC 2 Audit");
  await expect(withdrawnRow).toContainText("Check receipt: check-1");
  await expect(withdrawnRow).toContainText("Superseded before final sign-off");

  await expect(table.getByRole("row").filter({ hasText: "Evidence retention rule updated" })).toContainText("30 days");
  await expect(table.getByRole("row").filter({ hasText: "Legal hold released" })).toContainText("Counsel confirmed closure");
  await expect(table.getByRole("row").filter({ hasText: "Audit export restrictions updated" })).toContainText(
    "Uploaded documents, Connector check receipts",
  );
  await expect(table.getByRole("row").filter({ hasText: "Audit record access refused" })).toContainText(
    "Engagement is restricted to redacted copies",
  );
  await expect(table.getByRole("row").filter({ hasText: "DSR erasure executed" })).toContainText(
    "1 deleted to tombstones, 1 retained with legal basis",
  );

  // Raw internal event keys and system actor ID must never leak into rendered text.
  for (const rawKey of [
    "legal_hold_placed",
    "retention_run_completed",
    "evidence_redacted",
    "audit_record_withdrawn",
    "retention_rule_updated",
    "legal_hold_released",
    "audit_export_restriction_updated",
    "audit_record_access_denied",
    "dsr_erasure_executed",
    "system:retention-scheduler",
    "unredacted_export_restricted",
  ]) {
    await expect(table).not.toContainText(rawKey);
  }
});

test("Activity filters by system:retention-scheduler (Retention scheduler) from ActivityEventPeek and Actor combobox", async ({ page }) => {
  await routeBaseSession(page, fullOperator);

  const baseEvent = {
    recordedAt: "2026-12-08T14:00:00Z",
    memberId: priya.id,
    member: priya,
    actor: null,
    previousMember: null,
    reviewer: null,
    controlId: null,
    controlRevision: null,
    checkId: null,
    externalFindingId: null,
    auditEngagementId: null,
    auditItemId: null,
  };

  const scheduledEvent: WireActivityEvent = {
    ...baseEvent,
    id: "602",
    kind: "retention_run_completed",
    recordedAt: "2026-12-08T14:08:00Z",
    memberId: "system:retention-scheduler",
    member: { id: "system:retention-scheduler", displayName: "system:retention-scheduler", active: false },
    lifecycleEvent: {
      evidenceClass: null,
      targetKind: "retention_run",
      targetRef: "run-12",
      reason: "Scheduled nightly retention run",
      metadata: { deletedCount: 3, heldCount: 2 },
    },
  };
  const humanEvent: WireActivityEvent = {
    ...baseEvent,
    id: "601",
    kind: "retention_rule_updated",
    recordedAt: "2026-12-08T14:05:00Z",
    lifecycleEvent: {
      evidenceClass: "connector_receipts",
      targetKind: "retention_rule",
      targetRef: "connector_receipts",
      reason: "Aligned with GDPR retention schedule",
      metadata: { retentionDays: 30 },
    },
  };

  let allEvents: WireActivityEvent[] = [scheduledEvent, humanEvent];
  const requestedActors: Array<string | null> = [];

  await page.route(/\/api\/workspace\/activity(?:\?|$)/, (route) => {
    const url = new URL(route.request().url());
    const actorParam = url.searchParams.get("actor");
    const qParam = url.searchParams.get("q");
    requestedActors.push(actorParam);
    const filtered = allEvents.filter((event) => {
      if (actorParam) {
        const actors = actorParam.split(",").map((part) => part.trim()).filter(Boolean);
        if (!actors.includes(event.memberId)) return false;
      }
      if (qParam === "no-match-retention") return false;
      return true;
    });
    return route.fulfill({ json: { access: fullOperator, events: filtered, nextBefore: null } });
  });

  await page.goto("/activity");
  const table = page.getByRole("table", { name: "Activity events", exact: true });
  await expect(table).toContainText("Evidence retention run completed");
  await expect(table).toContainText("Evidence retention rule updated");

  // Open ActivityEventPeek for the scheduled run and click "Filter by this actor".
  await table.getByRole("link", { name: "Evidence retention run completed" }).click();
  const peek = page.getByRole("dialog", { name: "Evidence retention run completed" });
  await expect(peek).toBeVisible();
  await peek.getByRole("button", { name: "Filter the log", exact: true }).click();
  await page.getByRole("menuitem", { name: "Filter by this actor", exact: true }).click();

  await expect(page).toHaveURL(/actor=system%3Aretention-scheduler/);
  await expect.poll(() => requestedActors.includes("system:retention-scheduler")).toBe(true);
  await expect(table).toContainText("Evidence retention run completed");
  await expect(table).toContainText("Retention scheduler");
  await expect(table).not.toContainText("Evidence retention rule updated");
  await expect(table).not.toContainText("Unknown member");
  await expect(table).not.toContainText("system:retention-scheduler");

  // Export dialog displays the human label "Retention scheduler" for the active actor filter.
  await page.getByRole("button", { name: "Export", exact: true }).click();
  const exportDialog = page.getByRole("dialog", { name: "Export activity" });
  await expect(exportDialog).toContainText("Retention scheduler");
  await expect(exportDialog).not.toContainText("Unknown member");
  await expect(exportDialog).not.toContainText("system:retention-scheduler");
  await page.keyboard.press("Escape");
  await expect(exportDialog).toHaveCount(0);

  // Direct URL with actor=system%3Aretention-scheduler is preserved and renders "actor: Retention scheduler".
  await page.goto("/activity?actor=system%3Aretention-scheduler&q=no-match-retention");
  await expect(page).toHaveURL(/actor=system%3Aretention-scheduler/);
  await expect(page.getByRole("main").getByText(/actor: Retention scheduler/)).toBeVisible();
  await expect(page.getByRole("main").getByText("Unknown member")).toHaveCount(0);

  // "Retention scheduler" stays selectable in the Actor dropdown even when page 1 has only human events.
  allEvents = [humanEvent];
  await page.goto("/activity");
  await expect(table).toContainText("Evidence retention rule updated");
  await (await revealFilterButton(page, /Actor|All actors/i)).click();
  const schedulerOption = page.getByRole("option", { name: "Retention scheduler", exact: true });
  await expect(schedulerOption).toBeVisible();
  await schedulerOption.click();
  await page.keyboard.press("Escape");
  await expect(page).toHaveURL(/actor=system%3Aretention-scheduler/);

  // Record type = Member & sign-in excludes "Retention scheduler" (valid actor filter, not a member record).
  await (await revealFilterCombobox(page, /^Record type/)).click();
  await page.getByRole("option", { name: "Member & sign-in", exact: true }).click();
  await expect(page).toHaveURL(/recordType=member/);
  const recordCombobox = await revealFilterCombobox(page, /^Record(?! type)/);
  await expect(recordCombobox).toBeVisible();
  await recordCombobox.click();
  await expect(page.getByRole("option", { name: "System", exact: true })).toBeVisible();
  await expect(page.getByRole("option", { name: "Retention scheduler", exact: true })).toHaveCount(0);
});

function makeErasureDsrDetail(requesterRef: string, summary: string) {
  return {
    id: "201",
    requesterRef,
    receivedOn: "2026-11-15",
    intakeChannel: "email",
    processingRole: "controller",
    requesterType: "customer_user",
    requestTypes: ["erasure"],
    summary,
    ownerMemberId: priya.id,
    owner: priya,
    identityVerificationStatus: "verified",
    identityVerificationMethod: "signed_account_email",
    identityVerifiedOn: "2026-11-16",
    initialDueOn: "2026-12-15",
    effectiveDueOn: "2026-12-15",
    extensionApplied: false,
    extensionMonths: 0,
    extensionReason: null,
    extensionNotifiedOn: null,
    extendedDueOn: null,
    extensionNoticeDueOn: "2026-12-15",
    deadlineRuleSummary: "One calendar month from receipt.",
    clockPaused: false,
    totalPausedDays: 0,
    pauses: [],
    activePause: null,
    queueState: "on_track",
    outcome: null,
    respondedOn: null,
    answeredLate: false,
    closedAt: null,
    anonymisedAt: null,
    steps: {
      intakeDone: true,
      verificationDone: true,
      assessmentDone: true,
      executionDone: false,
      deliveryDone: false,
    },
    art19Applicable: false,
    art19NoticeStatus: "not_applicable",
    art19RecipientsNote: null,
    art19NotifiedOn: null,
    thirdPartyRightsRedacted: false,
    refusalReason: null,
    refusalLegalBasis: null,
    responseEvidenceRef: null,
    effectiveDueOnAtClose: null,
    closedBy: null,
    anonymisedBy: null,
    createdBy: priya,
    updatedBy: priya,
    createdAt: "2026-11-15T09:00:00Z",
    updatedAt: "2026-11-15T09:00:00Z",
    affectedSystems: [],
    selectedEngagementIds: [],
    events: [],
    eventsTotal: 0,
    eventsNextBefore: null,
    erasureTombstones: [],
    erasureRetainedItems: [],
    requesterDetails: null,
  };
}

test("MemberTable decodes and renders retentionDueAt and tombstonedAt on deactivated members and rejects malformed timestamps", async ({ page }) => {
  await routeBaseSession(page, fullOperator);

  type MemberRow = components["schemas"]["MemberRow"];
  let malformed = false;

  const validMembers: MemberRow[] = [
    {
      memberId: priya.id,
      displayName: priya.displayName,
      contactEmail: "priya@northwind.test",
      role: "operator",
      presets: ["administrator", "compliance_manager"],
      deactivatedAt: null,
      identityLinked: false,
      codeExpiresAt: null,
      lastSignedInAt: "2026-12-02T09:15:00Z",
      retentionDueAt: "2027-06-01T00:00:00Z",
      tombstonedAt: null,
      exampleRoster: false,
    },
    {
      memberId: "rex-former",
      displayName: "Rex Former",
      contactEmail: null,
      role: null,
      presets: [],
      deactivatedAt: "2026-10-01T08:00:00Z",
      identityLinked: false,
      codeExpiresAt: null,
      lastSignedInAt: "2026-09-20T10:00:00Z",
      retentionDueAt: "2027-01-01T00:00:00Z",
      tombstonedAt: null,
      exampleRoster: false,
    },
    {
      memberId: "tina-deleted",
      displayName: "Tina Deleted",
      contactEmail: null,
      role: null,
      presets: [],
      deactivatedAt: "2025-10-01T08:00:00Z",
      identityLinked: false,
      codeExpiresAt: null,
      lastSignedInAt: "2025-09-15T10:00:00Z",
      retentionDueAt: "2026-01-01T00:00:00Z",
      tombstonedAt: "2026-02-01T12:00:00Z",
      exampleRoster: false,
    },
  ];

  await page.route(/\/api\/members(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
        signInMethod: "accessCode",
        members: malformed
          ? [{ ...validMembers[1]!, retentionDueAt: "not-a-timestamp" }]
          : validMembers,
        nextAfter: null,
      },
    }),
  );

  await page.goto("/members");
  const table = page.getByRole("table", { name: "Workspace members" });
  await expect(table).toBeVisible();

  const activeRow = table.getByRole("row").filter({ hasText: "Priya Shah" });
  await expect(activeRow).not.toContainText("Retention due");
  await expect(activeRow).not.toContainText("Tombstoned");

  const dueRow = table.getByRole("row").filter({ hasText: "Rex Former" });
  await expect(dueRow).toContainText("Retention due");
  await expect(dueRow.locator('time[datetime="2027-01-01T00:00:00Z"]')).toBeVisible();
  await expect(dueRow).not.toContainText("Tombstoned");

  const tombstonedRow = table.getByRole("row").filter({ hasText: "Tina Deleted" });
  await expect(tombstonedRow).toContainText("Tombstoned");
  await expect(tombstonedRow.locator('time[datetime="2026-02-01T12:00:00Z"]')).toBeVisible();
  await expect(tombstonedRow).not.toContainText("Retention due");

  malformed = true;
  await page.goto("/members");
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(table).toHaveCount(0);
});

test("file-copy redaction upload, non-latest version targeting, redaction error/retry banners, and malformed empty DSR blockedItems", async ({ page }) => {
  await routeBaseSession(page, fullOperator);

  const v2Pdf: DocumentVersion = {
    version: 2,
    digest: DIGEST_DOC_V2,
    sizeBytes: 4096,
    contentType: "application/pdf",
    fileName: "report-v2.pdf",
    uploadedByMemberId: priya.id,
    uploadedBy: priya,
    uploadedAt: "2026-11-12T09:00:00Z",
    retentionDueAt: "2027-03-01T00:00:00Z",
    tombstonedAt: null,
  };
  const v1Csv: DocumentVersion = {
    version: 1,
    digest: DIGEST_DOC_V1,
    sizeBytes: 1536,
    contentType: "text/csv",
    fileName: "roster-v1.csv",
    uploadedByMemberId: priya.id,
    uploadedBy: priya,
    uploadedAt: "2026-09-01T09:00:00Z",
    retentionDueAt: "2027-01-01T00:00:00Z",
    tombstonedAt: null,
  };
  const doc: EvidenceDocument = {
    id: "8",
    title: "External access audit bundle",
    classification: "confidential",
    ownerMemberId: priya.id,
    owner: priya,
    createdByMemberId: priya.id,
    createdBy: priya,
    createdAt: v1Csv.uploadedAt,
    versionCount: 2,
    currentVersion: v2Pdf,
  };

  let failV2Redactions = true;
  let v2RedactionGetAttempts = 0;
  const v2Redactions: RedactionRecord[] = [];
  const v1Redactions: RedactionRecord[] = [];
  const fileRedactionPosts: Array<{ params: Record<string, string>; contentType: string | null }> = [];
  const v1TextRedactionPosts: Array<Record<string, unknown>> = [];
  const holdPosts: Array<Record<string, unknown>> = [];

  await page.route(/\/api\/documents(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
        limits: DOCUMENT_LIMITS,
        documents: [doc],
        total: 1,
        nextBefore: null,
      },
    }),
  );
  await page.route(/\/api\/documents\/8(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
        limits: DOCUMENT_LIMITS,
        document: doc,
        versions: [v2Pdf, v1Csv],
        nextBefore: null,
      },
    }),
  );
  await page.route(/\/api\/retention\/records\/uploaded_documents\/[^/]+\/status$/, (route) => {
    const recordId = decodeURIComponent(route.request().url().split("/uploaded_documents/")[1]!.split("/status")[0]!);
    return route.fulfill({
      json: {
        access: fullOperator,
        evidenceClass: "uploaded_documents",
        recordId,
        retentionDueAt: "2027-03-01T00:00:00Z",
        tombstonedAt: null,
        blockers: [],
      } satisfies RecordRetentionStatusResponse,
    });
  });
  await page.route(/\/api\/documents\/8\/versions\/2\/redactions(?:\?|$)/, (route) => {
    if (route.request().method() === "POST") {
      const url = new URL(route.request().url());
      const params = Object.fromEntries(url.searchParams.entries());
      fileRedactionPosts.push({
        params,
        contentType: route.request().headers()["content-type"] ?? null,
      });
      if (fileRedactionPosts.length === 1) {
        return route.fulfill({ status: 409, json: { error: "redaction_unchanged" } });
      }
      const created: RedactionRecord = {
        id: "red-file-1",
        targetKind: "document_version",
        documentId: "8",
        documentVersion: 2,
        originalDigest: DIGEST_DOC_V2,
        redactedDigest: DIGEST_DOC_REDACTED_1,
        redactedFileName: params.fileName ?? "report-v2-redacted.pdf",
        redactedContentType: "application/pdf",
        redactedSizeBytes: 256,
        redactedFields: (params.redactedFields ?? "").split(",").filter(Boolean),
        reason: params.reason ?? "",
        createdBy: priya,
        createdAt: "2026-12-08T12:00:00Z",
      };
      v2Redactions.unshift(created);
      return route.fulfill({
        status: 201,
        json: { access: fullOperator, redaction: created } satisfies RedactionResponse,
      });
    }
    v2RedactionGetAttempts += 1;
    if (failV2Redactions) {
      return route.fulfill({ status: 503, json: { error: "service_unavailable" } });
    }
    return route.fulfill({
      json: {
        access: fullOperator,
        originalDigest: DIGEST_DOC_V2,
        redactions: v2Redactions,
        nextBefore: null,
      } satisfies DocumentRedactionListResponse,
    });
  });
  await page.route(/\/api\/documents\/8\/versions\/1\/redactions(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
        originalDigest: DIGEST_DOC_V1,
        redactions: v1Redactions,
        nextBefore: null,
      } satisfies DocumentRedactionListResponse,
    }),
  );
  await page.route("**/api/documents/8/versions/1/redactions/text", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    v1TextRedactionPosts.push(body);
    const created: RedactionRecord = {
      id: "red-v1-text",
      targetKind: "document_version",
      documentId: "8",
      documentVersion: 1,
      originalDigest: DIGEST_DOC_V1,
      redactedDigest: DIGEST_DOC_REDACTED_2,
      redactedFileName: "roster-v1-redacted.csv",
      redactedContentType: "text/csv",
      redactedSizeBytes: 1200,
      redactedFields: body.redactedFields as string[],
      reason: String(body.reason),
      createdBy: priya,
      createdAt: "2026-12-08T12:10:00Z",
    };
    v1Redactions.unshift(created);
    return route.fulfill({
      status: 201,
      json: { access: fullOperator, redaction: created } satisfies RedactionResponse,
    });
  });
  await page.route(/\/api\/retention\/legal-holds(?:\?|$)/, (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      holdPosts.push(body);
      return route.fulfill({
        status: 201,
        json: {
          access: fullOperator,
          hold: {
            id: "hold-v1",
            evidenceClass: "uploaded_documents",
            recordId: String(body.recordId),
            title: String(body.title),
            reason: String(body.reason),
            placedBy: priya,
            placedAt: "2026-12-08T12:20:00Z",
            releasedBy: null,
            releasedAt: null,
            releaseReason: null,
          },
        } satisfies LegalHoldResponse,
      });
    }
    return route.fulfill({
      json: { access: fullOperator, canManageLegalHolds: true, holds: [], nextBefore: null } satisfies LegalHoldPage,
    });
  });

  // 1. DocumentVersionRedactions retries transient 503 once, shows error banner, and recovers via Retry.
  await page.goto("/evidence?section=documents&document=8");
  const peek = page.getByRole("dialog", { name: "External access audit bundle" });
  const v2ErrorBanner = peek.getByRole("alert").filter({ hasText: "Could not load redacted copies of version 2" });
  await expect(v2ErrorBanner).toBeVisible();
  expect(v2RedactionGetAttempts).toBeGreaterThanOrEqual(2);

  failV2Redactions = false;
  await peek.getByRole("button", { name: "Retry" }).click();
  await expect(v2ErrorBanner).toHaveCount(0);

  // 2. Binary PDF defaults to file-copy mode, handles 409 redaction_unchanged, and sends exact SHA-256 query param.
  await peek.getByRole("button", { name: "Create redacted copy" }).click();
  const redactDrawer = page.getByRole("dialog", { name: "Create redacted copy" });
  await expect(redactDrawer).toBeVisible();
  await expect(redactDrawer.getByRole("radio", { name: "Redact text values on the server" })).toHaveCount(0);
  await expect(redactDrawer.getByLabel("Values to redact")).toHaveCount(0);

  const unchangedBytes = Buffer.from("%PDF-1.7 Identical unredacted bytes");
  const modifiedBytes = Buffer.from("%PDF-1.7 Redacted report copy v2");
  const expectedSha256 = `sha256:${createHash("sha256").update(modifiedBytes).digest("hex")}`;

  await redactDrawer.locator("input[type=file]").setInputFiles({
    name: "report-v2-redacted.pdf",
    mimeType: "application/pdf",
    buffer: unchangedBytes,
  });
  await redactDrawer.getByLabel("Redacted fields").fill("ssn, email");
  await redactDrawer.getByLabel("Reason").fill("Mask personal identifiers in PDF report");
  await redactDrawer.getByRole("button", { name: "Create redacted copy" }).click();
  await expect(redactDrawer.getByRole("alert")).toContainText("The redacted copy matches the original version");

  await redactDrawer.locator("input[type=file]").setInputFiles({
    name: "report-v2-redacted.pdf",
    mimeType: "application/pdf",
    buffer: modifiedBytes,
  });
  await redactDrawer.getByRole("button", { name: "Create redacted copy" }).click();
  await expect(redactDrawer).toHaveCount(0);

  expect(fileRedactionPosts).toHaveLength(2);
  expect(fileRedactionPosts[1]!.contentType).toBe("application/pdf");
  expect(fileRedactionPosts[1]!.params).toEqual({
    workspaceId: WORKSPACE_ID,
    memberId: priya.id,
    requestId: expect.stringMatching(/^doc-redact-/),
    fileName: "report-v2-redacted.pdf",
    sha256: expectedSha256,
    redactedFields: "ssn,email",
    reason: "Mask personal identifiers in PDF report",
  });
  await expect(peek.getByRole("list", { name: "Redacted copies of version 2" })).toContainText(
    truncateMiddle(DIGEST_DOC_REDACTED_1),
  );

  // 3. Non-latest non-tombstoned version (v1) can be targeted for BOTH redaction and legal hold.
  await peek.getByRole("button", { name: "Create redacted copy" }).click();
  await expect(redactDrawer).toBeVisible();
  await redactDrawer.getByRole("combobox", { name: "Document version" }).click();
  await page.getByRole("option", { name: /Version 1 — roster-v1\.csv/ }).click();
  await expect(redactDrawer.getByLabel("Values to redact")).toBeVisible();
  await redactDrawer.getByLabel("Values to redact").fill("alice@northwind.test");
  await redactDrawer.getByLabel("Redacted fields").fill("email");
  await redactDrawer.getByLabel("Reason").fill("Redact historical v1 CSV roster");
  await redactDrawer.getByRole("button", { name: "Create redacted copy" }).click();
  await expect(redactDrawer).toHaveCount(0);
  expect(v1TextRedactionPosts).toHaveLength(1);
  await expect(peek.getByRole("list", { name: "Redacted copies of version 1" })).toContainText(
    truncateMiddle(DIGEST_DOC_REDACTED_2),
  );

  await peek.getByRole("button", { name: "More document actions" }).click();
  await page.getByRole("menuitem", { name: "Place legal hold" }).click();
  const holdDrawer = page.getByRole("dialog", { name: "Place legal hold" });
  await expect(holdDrawer).toBeVisible();
  await holdDrawer.getByRole("combobox", { name: "Record ID" }).click();
  await page.getByRole("option", { name: /Version 1 \(8:v1\)/ }).click();
  await holdDrawer.getByLabel("Title").fill("Preserve historical v1");
  await holdDrawer.getByLabel("Reason").fill("Needed for prior-year audit walk-through");
  await holdDrawer.getByRole("button", { name: "Place legal hold" }).click();
  await expect(holdDrawer).toHaveCount(0);
  expect(holdPosts).toEqual([
    {
      workspaceId: WORKSPACE_ID,
      memberId: priya.id,
      requestId: expect.stringMatching(/^hold-/),
      evidenceClass: "uploaded_documents",
      recordId: "8:v1",
      title: "Preserve historical v1",
      reason: "Needed for prior-year audit walk-through",
    },
  ]);

  // 4. CheckRedactionsRegion retries transient 503 once, shows error banner, and recovers via Retry.
  let failCheckRedactions = true;
  let checkRedactionGetAttempts = 0;
  await page.route("**/api/check-summaries*", (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
        checks: [
          {
            id: sampleCheck.id,
            title: sampleCheck.title,
            repository: sampleCheck.repository,
            checkedAt: sampleCheck.checkedAt,
            status: sampleCheck.status,
          },
        ],
        nextCursor: null,
      },
    }),
  );
  await page.route(/\/api\/checks\/check-1(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: fullOperator, check: sampleCheck } }),
  );
  await page.route("**/api/checks/check-1/review", (route) =>
    route.fulfill({
      json: {
        workspaceId: fullOperator.workspaceId,
        memberId: fullOperator.memberId,
        role: fullOperator.role,
        checkId: sampleCheck.id,
        evidenceRevisionDigest: DIGEST_CHECK_ORIG,
        disposition: "pending_review",
        currentDisposition: null,
        dispositionHistory: [],
        followUps: [],
        evidence: sampleCheck,
      } satisfies ReviewResponse,
    }),
  );
  await page.route("**/api/retention/records/connector_receipts/check-1/status", (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
        evidenceClass: "connector_receipts",
        recordId: "check-1",
        retentionDueAt: null,
        tombstonedAt: null,
        blockers: [],
      } satisfies RecordRetentionStatusResponse,
    }),
  );
  const checkRedactionCursors: Array<string | null> = [];
  await page.route(`**/api/checks/check-1/revisions/${encodeURIComponent(DIGEST_CHECK_ORIG)}/redactions*`, (route) => {
    checkRedactionGetAttempts += 1;
    if (failCheckRedactions) {
      return route.fulfill({ status: 503, json: { error: "service_unavailable" } });
    }
    const before = new URL(route.request().url()).searchParams.get("before");
    checkRedactionCursors.push(before);
    if (before === "red-chk-cursor-1") {
      return route.fulfill({
        json: {
          access: fullOperator,
          originalDigest: DIGEST_CHECK_ORIG,
          redactions: [
            {
              id: "red-chk-page-2",
              targetKind: "check_receipt",
              checkId: sampleCheck.id,
              evidenceRevisionDigest: DIGEST_CHECK_ORIG,
              originalDigest: DIGEST_CHECK_ORIG,
              redactedDigest: DIGEST_DOC_REDACTED_2,
              redactedFields: ["observations.source"],
              reason: "Older paged derivative",
              createdBy: priya,
              createdAt: "2026-12-08T11:00:00Z",
            },
          ],
          nextBefore: null,
        } satisfies CheckRedactionListResponse,
      });
    }
    return route.fulfill({
      json: {
        access: fullOperator,
        originalDigest: DIGEST_CHECK_ORIG,
        redactions: [
          {
            id: "red-chk-retry",
            targetKind: "check_receipt",
            checkId: sampleCheck.id,
            evidenceRevisionDigest: DIGEST_CHECK_ORIG,
            originalDigest: DIGEST_CHECK_ORIG,
            redactedDigest: DIGEST_CHECK_REDACTED,
            redactedFields: ["observations.detail"],
            reason: "Recovered after retry",
            createdBy: priya,
            createdAt: "2026-12-08T12:30:00Z",
          },
        ],
        nextBefore: "red-chk-cursor-1",
      } satisfies CheckRedactionListResponse,
    });
  });

  await page.goto("/evidence?check=check-1");
  const checkDetail = page.locator("#check-detail");
  const checkRedactionsError = checkDetail.getByRole("alert").filter({ hasText: "Could not load redacted copies" });
  await expect(checkRedactionsError).toBeVisible();
  expect(checkRedactionGetAttempts).toBeGreaterThanOrEqual(2);
  failCheckRedactions = false;
  await checkDetail.getByRole("button", { name: "Retry" }).click();
  await expect(checkRedactionsError).toHaveCount(0);
  const checkRedactionsList = checkDetail.getByRole("list", { name: "Check redacted copies" });
  await expect(checkRedactionsList).toContainText(truncateMiddle(DIGEST_CHECK_REDACTED));
  await checkDetail.getByRole("button", { name: "Load more redacted copies" }).click();
  await expect(checkRedactionsList).toContainText("Older paged derivative");
  expect(checkRedactionCursors).toEqual([null, "red-chk-cursor-1"]);

  // 5. DsrDetailRetentionSection renders an explicit error banner when 409 retention_legal_basis_required has empty blockedItems.
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: fullOperator, entries: [], nextBefore: null } }),
  );
  await page.route("**/api/data-subject-requests/201", (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
        canReadRequesterDetails: true,
        canManage: true,
        settings: { dueSoonDays: 7, retentionDays: 365, updatedAt: null },
        request: makeErasureDsrDetail("DSR-2026-076", "Verify empty blockedItems error handling."),
      },
    }),
  );
  let dsrErasureAttempt = 0;
  await page.route("**/api/data-subject-requests/201/erasure/execute", (route) => {
    dsrErasureAttempt += 1;
    if (dsrErasureAttempt === 1) {
      return route.fulfill({
        status: 409,
        json: { error: "retention_legal_basis_required", blockedItems: [] },
      });
    }
    return route.fulfill({
      status: 409,
      json: {
        error: "retention_legal_basis_required",
        blockedItems: [
          {
            evidenceClass: "connector_receipts",
            recordId: UNKNOWN_LONG_CHECK_ID,
            blockers: [
              {
                id: "task-7",
                kind: "open_remediation",
                label: "Remediation task #7",
                reason: "Referenced by an open remediation task",
              },
            ],
          },
        ],
      },
    });
  });

  await page.goto("/data-subject-requests?request=201");
  await page.getByRole("region", { name: "Evidence erasure and legal basis" }).getByRole("button", { name: "Execute erasure" }).click();
  const erasureDrawer = page.getByRole("dialog", { name: "Execute evidence erasure" });
  await erasureDrawer.getByRole("checkbox", { name: /External access audit bundle/ }).check();
  await erasureDrawer.getByRole("combobox", { name: "Version" }).click();
  await page.getByRole("option", { name: /Version 1/ }).click();
  await erasureDrawer.getByRole("button", { name: "Execute erasure" }).click();
  await expect(erasureDrawer.getByRole("alert")).toContainText("did not list the retained items");

  // Long held record IDs in DSR 409 warning banners are middle-truncated and open_remediation blockers decode cleanly.
  await erasureDrawer.getByRole("combobox", { name: "Evidence class" }).click();
  await page.getByRole("option", { name: "Connector receipts", exact: true }).click();
  await erasureDrawer.getByRole("checkbox", { name: /Production change approval/ }).check();
  await erasureDrawer.getByRole("button", { name: "Execute erasure" }).click();
  const longHeldBanner = erasureDrawer.getByRole("status").filter({ hasText: /Held record/ });
  await expect(longHeldBanner).toContainText(truncateMiddle(UNKNOWN_LONG_CHECK_ID));
  await expect(longHeldBanner).not.toContainText(UNKNOWN_LONG_CHECK_ID);
  await expect(longHeldBanner).toContainText("Remediation task #7");
});

test("demo workspace refuses evidence-retention and suppresses retention, hold, and redaction controls with zero retention API calls", async ({ page }) => {
  const demoOperator: WorkspaceAccess = { ...fullOperator, workspaceId: "demo" };
  await routeBaseSession(page, demoOperator);

  const forbiddenCalls: string[] = [];
  await page.route("**/api/retention/**", (route) => {
    forbiddenCalls.push(route.request().url());
    return route.fulfill({ status: 403, json: { error: "demo_not_supported" } });
  });
  await page.route("**/redactions*", (route) => {
    forbiddenCalls.push(route.request().url());
    return route.fulfill({ status: 403, json: { error: "demo_not_supported" } });
  });
  await page.route("**/api/documents/**", (route) => {
    forbiddenCalls.push(route.request().url());
    return route.fulfill({ status: 403, json: { error: "demo_not_supported" } });
  });
  await page.route("**/api/check-summaries*", (route) =>
    route.fulfill({
      json: {
        access: demoOperator,
        checks: [
          {
            id: sampleCheck.id,
            title: sampleCheck.title,
            repository: sampleCheck.repository,
            checkedAt: sampleCheck.checkedAt,
            status: sampleCheck.status,
          },
        ],
        nextCursor: null,
      },
    }),
  );
  await page.route(/\/api\/checks\/check-1(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: demoOperator, check: sampleCheck } }),
  );
  await page.route("**/api/checks/check-1/review", (route) =>
    route.fulfill({
      json: {
        workspaceId: demoOperator.workspaceId,
        memberId: demoOperator.memberId,
        role: demoOperator.role,
        checkId: sampleCheck.id,
        evidenceRevisionDigest: DIGEST_CHECK_ORIG,
        disposition: "pending_review",
        currentDisposition: null,
        dispositionHistory: [],
        followUps: [],
        evidence: sampleCheck,
      } satisfies ReviewResponse,
    }),
  );

  await page.goto("/evidence-retention");
  await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();

  await page.goto("/evidence?section=documents&document=7");
  await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();

  await page.goto("/evidence?check=check-1");
  const detail = page.locator("#check-detail");
  await expect(detail.getByRole("heading", { name: sampleCheck.title })).toBeVisible();
  await expect(detail.getByText("Retention due")).toHaveCount(0);
  await expect(detail.getByRole("button", { name: "Place legal hold" })).toHaveCount(0);
  const demoMore = detail.getByRole("button", { name: "More check actions" });
  if (await demoMore.count()) {
    await demoMore.click();
    await expect(page.getByRole("menuitem", { name: "Place legal hold" })).toHaveCount(0);
    await page.keyboard.press("Escape");
  }
  await expect(detail.getByRole("region", { name: "Redacted copies" })).toHaveCount(0);
  await expect(detail.getByRole("button", { name: "Create redacted copy" })).toHaveCount(0);
  expect(forbiddenCalls).toEqual([]);
});

test("in-screen evidence-retention tab and filter changes keep page mounted with zero redundant session calls, and check navigation closes stale legal hold drawer", async ({ page }) => {
  await routeBaseSession(page, fullOperator);

  let sessionCalls = 0;
  await page.route("**/api/session", (route) => {
    sessionCalls += 1;
    return route.fulfill({ json: fullOperator });
  });
  await page.route("**/api/retention/overview", (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
        canConfigureRetention: true,
        canManageLegalHolds: true,
        rules: unsetRules(),
        activeHoldCount: 0,
        tombstoneCount: 0,
        lastRun: null,
      } satisfies RetentionOverviewResponse,
    }),
  );
  await page.route(/\/api\/retention\/preview(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
        evaluatedAt: "2026-12-08T10:00:00Z",
        eligibleCount: 0,
        heldCount: 0,
        eligible: [],
        held: [],
      } satisfies RetentionPreviewResponse,
    }),
  );
  await page.route(/\/api\/retention\/legal-holds(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
        canManageLegalHolds: true,
        holds: [],
        nextBefore: null,
      } satisfies LegalHoldPage,
    }),
  );
  await page.route(/\/api\/retention\/tombstones(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
        tombstones: [],
        nextBefore: null,
      } satisfies RetentionTombstonePage,
    }),
  );

  await page.goto("/evidence-retention");
  const tablist = page.getByRole("tablist", { name: "Evidence retention sections" });
  await expect(tablist).toBeVisible();
  await tablist.evaluate((node) => {
    (node as HTMLElement).dataset.mountToken = "persisted";
  });
  const sessionCallsAfterLoad = sessionCalls;

  await retentionTab(page, "Deletion preview").click();
  await expect(page).toHaveURL(/\/settings\/evidence-retention\?tab=preview/);
  await retentionTab(page, "Legal holds").click();
  await expect(page).toHaveURL(/\/settings\/evidence-retention\?tab=holds/);
  await page.getByRole("combobox", { name: "Hold status" }).click();
  await page.getByRole("option", { name: "Released holds" }).click();
  await expect(page).toHaveURL(/status=released/);
  await page.getByRole("combobox", { name: "Evidence class" }).click();
  await page.getByRole("option", { name: "Uploaded documents" }).click();
  await expect(page).toHaveURL(/evidenceClass=uploaded_documents/);
  await retentionTab(page, "Deletion log").click();
  await expect(page).toHaveURL(/\/settings\/evidence-retention\?tab=tombstones/);
  await retentionTab(page, "Rules").click();

  await expect(tablist).toHaveAttribute("data-mount-token", "persisted");
  expect(sessionCalls).toBe(sessionCallsAfterLoad);

  // Navigating between checks closes any open Place legal hold drawer so it never targets a stale check.
  const secondCheck: Check = {
    ...sampleCheck,
    id: "check-2",
    title: "Branch protection enforcement",
  };
  await page.route("**/api/check-summaries*", (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
        checks: [
          {
            id: sampleCheck.id,
            title: sampleCheck.title,
            repository: sampleCheck.repository,
            checkedAt: sampleCheck.checkedAt,
            status: sampleCheck.status,
          },
          {
            id: secondCheck.id,
            title: secondCheck.title,
            repository: secondCheck.repository,
            checkedAt: secondCheck.checkedAt,
            status: secondCheck.status,
          },
        ],
        nextCursor: null,
      },
    }),
  );
  await page.route(/\/api\/checks\/check-1(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: fullOperator, check: sampleCheck } }),
  );
  await page.route(/\/api\/checks\/check-2(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: fullOperator, check: secondCheck } }),
  );
  await page.route("**/api/checks/*/review", (route) => {
    const isSecond = route.request().url().includes("/check-2/");
    const target = isSecond ? secondCheck : sampleCheck;
    return route.fulfill({
      json: {
        workspaceId: fullOperator.workspaceId,
        memberId: fullOperator.memberId,
        role: fullOperator.role,
        checkId: target.id,
        evidenceRevisionDigest: DIGEST_CHECK_ORIG,
        disposition: "pending_review",
        currentDisposition: null,
        dispositionHistory: [],
        followUps: [],
        evidence: target,
      } satisfies ReviewResponse,
    });
  });
  await page.route("**/api/retention/records/connector_receipts/*/status", (route) => {
    const recordId = route.request().url().includes("/check-2/") ? "check-2" : "check-1";
    return route.fulfill({
      json: {
        access: fullOperator,
        evidenceClass: "connector_receipts",
        recordId,
        retentionDueAt: null,
        tombstonedAt: null,
        blockers: [],
      } satisfies RecordRetentionStatusResponse,
    });
  });
  await page.route("**/api/checks/*/revisions/*/redactions*", (route) =>
    route.fulfill({
      json: {
        access: fullOperator,
        originalDigest: DIGEST_CHECK_ORIG,
        redactions: [],
        nextBefore: null,
      } satisfies CheckRedactionListResponse,
    }),
  );

  await page.goto("/evidence?check=check-1");
  await expect(page.locator("#check-detail").getByRole("heading", { name: sampleCheck.title })).toBeVisible();
  await page.locator("#check-detail").getByRole("button", { name: "More check actions" }).click();
  await page.getByRole("menuitem", { name: "Place legal hold" }).click();
  const holdDrawer = page.getByRole("dialog", { name: "Place legal hold" });
  await expect(holdDrawer).toBeVisible();
  // The check the drawer opened from is a fixed, copyable record, never a box someone could edit by hand.
  await expect(holdDrawer.getByRole("textbox", { name: "Record ID" })).toHaveCount(0);
  await expect(holdDrawer.getByRole("button", { name: "Copy record" })).toBeVisible();
  await expect(holdDrawer).toContainText("check-1");

  // In-place route transition to check-2 keeps EvidenceWorkspace mounted while closing the stale drawer.
  await page.evaluate(() => {
    window.history.pushState(null, "", "/evidence?check=check-2");
    window.dispatchEvent(new PopStateEvent("popstate"));
  });
  await expect(page.locator("#check-detail").getByRole("heading", { name: secondCheck.title })).toBeVisible();
  await expect(holdDrawer).toHaveCount(0);

  await page.locator("#check-detail").getByRole("button", { name: "More check actions" }).click();
  await page.getByRole("menuitem", { name: "Place legal hold" }).click();
  await expect(holdDrawer).toBeVisible();
  await expect(holdDrawer.getByRole("textbox", { name: "Record ID" })).toHaveCount(0);
  await expect(holdDrawer).toContainText("check-2");
});

test(
  "keyboard focus stays on evidence-retention tabs during updates and restores across drawers, menus, DocumentPeek child drawers, CheckDetail, and DSR erasure",
  { tag: ["@webkit"] },
  async ({ page }) => {
    await routeBaseSession(page, fullOperator);

    const activeHold: LegalHold = {
      id: "hold-focus-1",
      evidenceClass: "connector_receipts",
      recordId: null,
      title: "Baseline compliance inquiry",
      reason: "Preserve receipts during inquiry",
      placedBy: ada,
      placedAt: "2026-11-01T12:00:00Z",
      releasedBy: null,
      releasedAt: null,
      releaseReason: null,
    };
    const v1: DocumentVersion = {
      version: 1,
      digest: DIGEST_DOC_V1,
      sizeBytes: 2048,
      contentType: "text/csv",
      fileName: "joiners.csv",
      uploadedByMemberId: priya.id,
      uploadedBy: priya,
      uploadedAt: "2026-11-01T09:00:00Z",
      retentionDueAt: "2027-03-01T00:00:00Z",
      tombstonedAt: null,
    };
    const doc: EvidenceDocument = {
      id: "7",
      title: "Joiner and leaver roster",
      classification: "confidential",
      ownerMemberId: priya.id,
      owner: priya,
      createdByMemberId: priya.id,
      createdBy: priya,
      createdAt: v1.uploadedAt,
      versionCount: 1,
      currentVersion: v1,
    };

    await page.route("**/api/retention/overview", (route) =>
      route.fulfill({
        json: {
          access: fullOperator,
          canConfigureRetention: true,
          canManageLegalHolds: true,
          rules: unsetRules(),
          activeHoldCount: 1,
          tombstoneCount: 0,
          lastRun: null,
        } satisfies RetentionOverviewResponse,
      }),
    );
    await page.route(/\/api\/retention\/preview(?:\?|$)/, (route) =>
      route.fulfill({
        json: {
          access: fullOperator,
          evaluatedAt: "2026-12-08T10:00:00Z",
          eligibleCount: 0,
          heldCount: 0,
          eligible: [],
          held: [],
        } satisfies RetentionPreviewResponse,
      }),
    );
    await page.route(/\/api\/retention\/legal-holds(?:\?|$)/, (route) =>
      route.fulfill({
        json: {
          access: fullOperator,
          canManageLegalHolds: true,
          holds: [activeHold],
          nextBefore: null,
        } satisfies LegalHoldPage,
      }),
    );
    await page.route(/\/api\/documents(?:\?|$)/, (route) =>
      route.fulfill({
        json: {
          access: fullOperator,
          limits: DOCUMENT_LIMITS,
          documents: [doc],
          total: 1,
          nextBefore: null,
        },
      }),
    );
    await page.route(/\/api\/documents\/7(?:\?|$)/, (route) =>
      route.fulfill({
        json: {
          access: fullOperator,
          limits: DOCUMENT_LIMITS,
          document: doc,
          versions: [v1],
          nextBefore: null,
        },
      }),
    );
    await page.route("**/api/documents/7/versions/1/redactions*", (route) =>
      route.fulfill({
        json: {
          access: fullOperator,
          originalDigest: DIGEST_DOC_V1,
          redactions: [],
          nextBefore: null,
        } satisfies DocumentRedactionListResponse,
      }),
    );
    await page.route("**/api/retention/records/**", (route) =>
      route.fulfill({
        json: {
          access: fullOperator,
          evidenceClass: route.request().url().includes("/uploaded_documents/") ? "uploaded_documents" : "connector_receipts",
          recordId: route.request().url().includes("/uploaded_documents/") ? "7:v1" : "check-1",
          retentionDueAt: null,
          tombstonedAt: null,
          blockers: [],
        } satisfies RecordRetentionStatusResponse,
      }),
    );
    await page.route("**/api/check-summaries*", (route) =>
      route.fulfill({
        json: {
          access: fullOperator,
          checks: [
            {
              id: sampleCheck.id,
              title: sampleCheck.title,
              repository: sampleCheck.repository,
              checkedAt: sampleCheck.checkedAt,
              status: sampleCheck.status,
            },
          ],
          nextCursor: null,
        },
      }),
    );
    await page.route(/\/api\/checks\/check-1(?:\?|$)/, (route) =>
      route.fulfill({ json: { access: fullOperator, check: sampleCheck } }),
    );
    await page.route("**/api/checks/check-1/review", (route) =>
      route.fulfill({
        json: {
          workspaceId: fullOperator.workspaceId,
          memberId: fullOperator.memberId,
          role: fullOperator.role,
          checkId: sampleCheck.id,
          evidenceRevisionDigest: DIGEST_CHECK_ORIG,
          disposition: "pending_review",
          currentDisposition: null,
          dispositionHistory: [],
          followUps: [],
          evidence: sampleCheck,
        } satisfies ReviewResponse,
      }),
    );
    await page.route(`**/api/checks/check-1/revisions/${encodeURIComponent(DIGEST_CHECK_ORIG)}/redactions*`, (route) =>
      route.fulfill({
        json: {
          access: fullOperator,
          originalDigest: DIGEST_CHECK_ORIG,
          redactions: [],
          nextBefore: null,
        } satisfies CheckRedactionListResponse,
      }),
    );
    await page.route(/\/api\/program\/scope(?:\?|$)/, (route) =>
      route.fulfill({ json: { access: fullOperator, entries: [], nextBefore: null } }),
    );
    await page.route("**/api/data-subject-requests/201", (route) =>
      route.fulfill({
        json: {
          access: fullOperator,
          canReadRequesterDetails: true,
          canManage: true,
          settings: { dueSoonDays: 7, retentionDays: 365, updatedAt: null },
          request: makeErasureDsrDetail("DSR-2026-077", "Focus restore verification."),
        },
      }),
    );

    // 1. EvidenceRetentionPage: Configure drawer, keyboard tab activation preserving focus, Place legal hold, Release hold menu.
    await page.goto("/evidence-retention");
    const configureButton = page.getByRole("button", { name: "Configure Connector receipts" });
    await configureButton.click();
    await expect(page.getByRole("dialog", { name: "Configure connector receipts" })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog", { name: "Configure connector receipts" })).toHaveCount(0);
    await expect(configureButton).toBeFocused();

    const rulesTab = retentionTab(page, "Rules");
    const previewTab = retentionTab(page, "Deletion preview");
    const holdsTab = retentionTab(page, "Legal holds");
    await rulesTab.focus();
    await page.keyboard.press("ArrowRight");
    await page.keyboard.press("Enter");
    await expect(previewTab).toHaveAttribute("aria-selected", "true");
    await expect(previewTab).toBeFocused();
    await page.keyboard.press("ArrowRight");
    await page.keyboard.press("Enter");
    await expect(holdsTab).toHaveAttribute("aria-selected", "true");
    await expect(holdsTab).toBeFocused();

    const placeHoldHeaderButton = page.getByRole("button", { name: "Place legal hold" });
    await placeHoldHeaderButton.click();
    await expect(page.getByRole("dialog", { name: "Place legal hold" })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog", { name: "Place legal hold" })).toHaveCount(0);
    await expect(placeHoldHeaderButton).toBeFocused();

    const holdMoreButton = page.getByRole("button", { name: "More actions for Baseline compliance inquiry" });
    await holdMoreButton.click();
    await page.getByRole("menuitem", { name: "Release hold" }).click();
    await expect(page.getByRole("dialog", { name: 'Release legal hold "Baseline compliance inquiry"?' })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog", { name: 'Release legal hold "Baseline compliance inquiry"?' })).toHaveCount(0);
    await expect(holdMoreButton).toBeFocused();

    // 2. CheckDetail: mounted PlaceLegalHoldDrawer (via header MoreMenu) and CreateCheckRedactionDrawer restore trigger focus.
    await page.goto("/evidence?check=check-1");
    const checkDetail = page.locator("#check-detail");
    const checkMoreButton = checkDetail.getByRole("button", { name: "More check actions" });
    await checkMoreButton.click();
    await page.getByRole("menuitem", { name: "Place legal hold" }).click();
    await expect(page.getByRole("dialog", { name: "Place legal hold" })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog", { name: "Place legal hold" })).toHaveCount(0);
    await expect(checkMoreButton).toBeFocused();

    const checkRedactButton = checkDetail.getByRole("button", { name: "Create redacted copy" });
    await checkRedactButton.click();
    await expect(page.getByRole("dialog", { name: "Create redacted copy" })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog", { name: "Create redacted copy" })).toHaveCount(0);
    await expect(checkRedactButton).toBeFocused();

    // 3. DocumentPeek: child-drawer handoffs restore focus to the peek controls AND closing DocumentPeek restores focus to the Documents table row link.
    await page.goto("/evidence?section=documents");
    const docRowLink = page.getByRole("table", { name: "Documents" }).getByRole("link", { name: doc.title });
    await docRowLink.click();
    const peek = page.getByRole("dialog", { name: doc.title });
    await expect(peek).toBeVisible();

    const docMoreButton = peek.getByRole("button", { name: "More document actions" });
    await docMoreButton.click();
    await page.getByRole("menuitem", { name: "Place legal hold" }).click();
    await expect(page.getByRole("dialog", { name: "Place legal hold" })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog", { name: "Place legal hold" })).toHaveCount(0);
    await expect(peek).toBeVisible();
    await expect(docMoreButton).toBeFocused();

    await peek.getByRole("button", { name: "Create redacted copy" }).click();
    await expect(page.getByRole("dialog", { name: "Create redacted copy" })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog", { name: "Create redacted copy" })).toHaveCount(0);
    await expect(peek).toBeVisible();
    await expect(peek.getByRole("button", { name: "Create redacted copy" })).toBeFocused();

    await page.keyboard.press("Escape");
    await expect(peek).toHaveCount(0);
    await expect(docRowLink).toBeFocused();

    // 4. DsrDetailRetentionSection: Execute erasure button restores focus on Escape.
    await page.goto("/data-subject-requests?request=201");
    const executeErasureButton = page
      .getByRole("region", { name: "Evidence erasure and legal basis" })
      .getByRole("button", { name: "Execute erasure" });
    await executeErasureButton.click();
    await expect(page.getByRole("dialog", { name: "Execute evidence erasure" })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog", { name: "Execute evidence erasure" })).toHaveCount(0);
    await expect(executeErasureButton).toBeFocused();
  },
);

test("compliance manager without workspace administration only sees readable retention actions and keeps drafts when 403 role_not_allowed returns", async ({ page }) => {
  let activeAccess: WorkspaceAccess = complianceManager;
  const ruleWrites: string[] = [];
  const runWrites: Array<Record<string, unknown>> = [];

  await routeBaseSession(page, complianceManager);
  await page.route("**/api/session", (route) => route.fulfill({ json: activeAccess }));
  await page.route("**/api/retention/overview", (route) =>
    route.fulfill({
      json: {
        access: activeAccess,
        canConfigureRetention: true,
        canManageLegalHolds: false,
        rules: unsetRules(),
        activeHoldCount: 0,
        tombstoneCount: 0,
        lastRun: null,
      } satisfies RetentionOverviewResponse,
    }),
  );
  await page.route("**/api/retention/rules/*", (route) => {
    ruleWrites.push(new URL(route.request().url()).pathname);
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });
  const previewEligible: RetentionPreviewResponse["eligible"] = [
    {
      evidenceClass: "connector_receipts",
      recordId: "check-old-1",
      label: "Expired check receipt",
      originalDigest: DIGEST_OLD_CHECK,
      recordedAt: "2026-08-01T09:00:00Z",
      retentionDueAt: "2026-08-31T09:00:00Z",
    },
    {
      evidenceClass: "activity_log",
      recordId: "509",
      label: "Retention rule changed #509",
      originalDigest: DIGEST_DOC_V1,
      recordedAt: "2026-08-01T09:00:00Z",
      retentionDueAt: "2026-08-31T09:00:00Z",
    },
    {
      evidenceClass: "people_records",
      recordId: "member:former-staff",
      label: "Former staff profile",
      originalDigest: DIGEST_DOC_V2,
      recordedAt: "2026-08-01T09:00:00Z",
      retentionDueAt: "2026-08-31T09:00:00Z",
    },
  ];
  await page.route(/\/api\/retention\/preview(?:\?|$)/, (route) => {
    const filter = new URL(route.request().url()).searchParams.get("evidenceClass");
    const matched = filter ? previewEligible.filter((item) => item.evidenceClass === filter) : previewEligible;
    return route.fulfill({
      json: {
        access: activeAccess,
        evaluatedAt: "2026-12-08T10:00:00Z",
        eligibleCount: matched.length,
        heldCount: 0,
        eligible: matched,
        held: [],
      } satisfies RetentionPreviewResponse,
    });
  });
  await page.route("**/api/retention/run", (route) => {
    runWrites.push(route.request().postDataJSON() as Record<string, unknown>);
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });

  // 1. Rules tab: only readable classes activate Configure; unreadable rows stay visible without actions.
  await page.goto("/evidence-retention");
  const rulesList = page.getByRole("list", { name: "Retention rules by evidence class" });
  await expect(rulesList.getByRole("listitem")).toHaveCount(4);
  await expect(rulesList.getByRole("button", { name: "Configure Connector receipts" })).toBeVisible();
  await expect(rulesList.getByRole("button", { name: "Configure Uploaded documents" })).toBeVisible();
  await expect(rulesList.getByRole("button", { name: "Configure People records" })).toHaveCount(0);
  await expect(rulesList.getByRole("button", { name: "Configure Activity log" })).toHaveCount(0);

  await rulesList.getByRole("listitem").filter({ hasText: "People records" }).getByText("Kept indefinitely").click();
  await rulesList.getByRole("listitem").filter({ hasText: "Activity log" }).getByText("Kept indefinitely").click();
  await expect(overlaysOverSettings(page)).toHaveCount(0);

  // 2. Configure drawer: if 403 role_not_allowed still returns, keep the typed draft and show the denied notice without locking out the page.
  await rulesList.getByRole("button", { name: "Configure Connector receipts" }).click();
  const configDrawer = page.getByRole("dialog", { name: "Configure connector receipts" });
  await configDrawer.getByRole("radio", { name: "Delete after a set number of days" }).click();
  await configDrawer.getByLabel("Retention period (days)").fill("45");
  await configDrawer.getByLabel("Reason").fill("Preserve draft after denied rule update");
  await configDrawer.getByRole("button", { name: "Save retention rule" }).click();

  expect(ruleWrites).toEqual(["/api/retention/rules/connector_receipts"]);
  await expect(configDrawer).toBeVisible();
  await expect(configDrawer.getByRole("alert")).toBeVisible();
  await expect(configDrawer.getByLabel("Retention period (days)")).toHaveValue("45");
  await expect(configDrawer.getByLabel("Reason")).toHaveValue("Preserve draft after denied rule update");

  await configDrawer.getByRole("button", { name: "Cancel" }).click();
  await page.getByRole("alertdialog", { name: "Discard changes?" }).getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(configDrawer).toHaveCount(0);
  await expect(rulesList).toBeVisible();
  await expect(page.getByRole("heading", { name: /View unavailable|Evidence retention unavailable/ })).toHaveCount(0);

  // 3. Deletion preview: Run retention now is omitted on All classes, Activity log, and People records,
  // and offered only on a readable class.
  await retentionTab(page, "Deletion preview").click();
  await expect(page.getByRole("heading", { name: "Eligible for deletion", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Run retention now" })).toHaveCount(0);

  await page.getByRole("combobox", { name: "Evidence class" }).click();
  await page.getByRole("option", { name: "Activity log", exact: true }).click();
  await expect(page.getByRole("button", { name: "Run retention now" })).toHaveCount(0);

  await page.getByRole("combobox", { name: "Evidence class" }).click();
  await page.getByRole("option", { name: "People records", exact: true }).click();
  await expect(page.getByRole("button", { name: "Run retention now" })).toHaveCount(0);

  await page.getByRole("combobox", { name: "Evidence class" }).click();
  await page.getByRole("option", { name: "Connector receipts", exact: true }).click();
  await expect(page.getByRole("button", { name: "Run retention now" })).toBeVisible();

  // 4. Run retention dialog: if 403 role_not_allowed returns, keep the typed reason draft and show the denied notice without locking out the page.
  await page.getByRole("button", { name: "Run retention now" }).click();
  const runDialog = page.getByRole("dialog", { name: "Run retention now?" });
  await runDialog.getByLabel("Reason").fill("Preserve draft after denied manual run");
  await runDialog.getByRole("button", { name: "Run retention now" }).click();

  expect(runWrites).toHaveLength(1);
  expect(runWrites[0]).toMatchObject({
    evidenceClass: "connector_receipts",
    reason: "Preserve draft after denied manual run",
  });
  await expect(runDialog).toBeVisible();
  await expect(runDialog.getByRole("alert")).toBeVisible();
  await expect(runDialog.getByLabel("Reason")).toHaveValue("Preserve draft after denied manual run");

  await runDialog.getByRole("button", { name: "Cancel" }).click();
  await page.getByRole("alertdialog", { name: "Discard changes?" }).getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(runDialog).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Eligible for deletion", exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: /View unavailable|Evidence retention unavailable/ })).toHaveCount(0);

  // 5. Administrator + ComplianceManager regains all 4 Configure triggers and all-class Run retention now.
  activeAccess = fullOperator;
  await page.goto("/evidence-retention");
  await expect(rulesList.getByRole("button", { name: "Configure People records" })).toBeVisible();
  await expect(rulesList.getByRole("button", { name: "Configure Activity log" })).toBeVisible();
  await retentionTab(page, "Deletion preview").click();
  await expect(page.getByRole("button", { name: "Run retention now" })).toBeVisible();
});

test("compliance manager without workspace administration only sees readable erasure classes in DSR erasure drawer and keeps drafts on 403 role_not_allowed", async ({ page }) => {
  let activeAccess: WorkspaceAccess = complianceManager;
  const erasurePosts: Array<Record<string, unknown>> = [];

  await routeBaseSession(page, complianceManager);
  await page.route("**/api/session", (route) => route.fulfill({ json: activeAccess }));
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: activeAccess, entries: [], nextBefore: null } }),
  );
  await page.route("**/api/data-subject-requests/201", (route) =>
    route.fulfill({
      json: {
        access: activeAccess,
        canReadRequesterDetails: true,
        canManage: true,
        settings: { dueSoonDays: 7, retentionDays: 365, updatedAt: null },
        request: makeErasureDsrDetail("DSR-2026-085", "Scoped erasure class verification."),
      },
    }),
  );
  await page.route("**/api/data-subject-requests/201/erasure/execute", (route) => {
    erasurePosts.push(route.request().postDataJSON() as Record<string, unknown>);
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });

  await page.goto("/data-subject-requests?request=201");
  const erasureRegion = page.getByRole("region", { name: "Evidence erasure and legal basis" });
  await expect(erasureRegion).toBeVisible();
  await erasureRegion.getByRole("button", { name: "Execute erasure" }).click();

  const drawer = page.getByRole("dialog", { name: "Execute evidence erasure" });
  await expect(drawer).toBeVisible();

  // Only readable classes are offered in Evidence class.
  await drawer.getByRole("combobox", { name: "Evidence class" }).click();
  await expect(page.getByRole("option", { name: "Connector receipts", exact: true })).toBeVisible();
  await expect(page.getByRole("option", { name: "Uploaded documents", exact: true })).toBeVisible();
  await expect(page.getByRole("option", { name: "People records", exact: true })).toHaveCount(0);
  await expect(page.getByRole("option", { name: "Activity log", exact: true })).toHaveCount(0);
  await page.getByRole("option", { name: "Uploaded documents", exact: true }).click();

  // When 403 role_not_allowed still comes back, keep the typed draft and show the denied notice without locking out the DSR page.
  await drawer.getByLabel("Record ID").fill("12:v1");
  await drawer.getByRole("button", { name: "Execute erasure" }).click();

  expect(erasurePosts).toHaveLength(1);
  expect(erasurePosts[0]).toMatchObject({
    targets: [{ evidenceClass: "uploaded_documents", recordId: "12:v1" }],
  });
  await expect(drawer).toBeVisible();
  await expect(drawer.getByRole("alert")).toBeVisible();
  await expect(drawer.getByLabel("Record ID")).toHaveValue("12:v1");

  await drawer.getByRole("button", { name: "Cancel" }).click();
  await page.getByRole("alertdialog", { name: "Discard changes?" }).getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(drawer).toHaveCount(0);
  await expect(erasureRegion).toBeVisible();
  await expect(page.getByRole("heading", { name: "View unavailable" })).toHaveCount(0);

  // Administrator + ComplianceManager sees all four evidence classes in the erasure drawer.
  activeAccess = fullOperator;
  await page.goto("/data-subject-requests?request=201");
  await erasureRegion.getByRole("button", { name: "Execute erasure" }).click();
  await expect(drawer).toBeVisible();
  await drawer.getByRole("combobox", { name: "Evidence class" }).click();
  await expect(page.getByRole("option", { name: "Connector receipts", exact: true })).toBeVisible();
  await expect(page.getByRole("option", { name: "Uploaded documents", exact: true })).toBeVisible();
  await expect(page.getByRole("option", { name: "People records", exact: true })).toBeVisible();
  await expect(page.getByRole("option", { name: "Activity log", exact: true })).toBeVisible();
});
