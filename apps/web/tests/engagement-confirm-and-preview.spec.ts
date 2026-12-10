import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import { formatBytes } from "../src/evidence-documents/transport";
import type { components } from "../src/generated/schema";
import { truncateMiddle } from "../src/ui/truncate";
import { scanAccessibility } from "./support/accessibility";
import { releasedTeam } from "./support/auditTeam";
import { routeContinuity } from "./support/engagementAssurance";
import { person } from "./support/people";
import { notifications } from "./support/toast";

type AuditEngagement = components["schemas"]["AuditEngagement"];
type EngagementReviewer = components["schemas"]["EngagementReviewer"];
type HandoffExport = components["schemas"]["HandoffExport"];
type PinnedSelection = components["schemas"]["PinnedSelection"];
type SelectedDocumentVersion = components["schemas"]["SelectedDocumentVersion"];

const WORKSPACE_ID = "northwind";
const operator: WorkspaceAccess = { workspaceId: WORKSPACE_ID, memberId: "ilker-yoru", role: "operator" };
const leadReviewerAccess: WorkspaceAccess = { workspaceId: WORKSPACE_ID, memberId: "priya-shah", role: "reviewer" };
const memberReviewerAccess: WorkspaceAccess = { workspaceId: WORKSPACE_ID, memberId: "daniel-okafor", role: "reviewer" };

const ilker = person("ilker-yoru", "Ilker Yoru");
const priya = person("priya-shah", "Priya Shah");
const daniel = person("daniel-okafor", "Daniel Okafor");

const DIGEST_CHECK_1 = `sha256:${"1a".repeat(32)}`;
const DIGEST_CHECK_2 = `sha256:${"2b".repeat(32)}`;
const DIGEST_CHECK_3 = `sha256:${"3c".repeat(32)}`;
const DIGEST_CHECK_4 = `sha256:${"4d".repeat(32)}`;
const DIGEST_CHECK_5 = `sha256:${"5e".repeat(32)}`;
const DIGEST_REDACT_CHECK = `sha256:${"6f".repeat(32)}`;
const DIGEST_DOC_1 = `sha256:${"70".repeat(32)}`;
const DIGEST_DOC_2 = `sha256:${"81".repeat(32)}`;
const DIGEST_DOC_REDACT = `sha256:${"92".repeat(32)}`;
const DIGEST_POLICY_REV = `sha256:${"a3".repeat(32)}`;
const DIGEST_ROSTER = `sha256:${"b4".repeat(32)}`;
const DIGEST_PROWLER = `sha256:${"c5".repeat(32)}`;
const DIGEST_SNAPSHOT = `sha256:${"d6".repeat(32)}`;
const DIGEST_REPORT_DOC = `sha256:${"e7".repeat(32)}`;
const DIGEST_EXPORT_MANIFEST = `sha256:${"f8".repeat(32)}`;
const ACTIVE_FINGERPRINT = "3f1c 9a0e 7b42 d815 60ac e93b 2d7f 41c8 a5e0 9b36 0c72 f4d1 18be 6a09 c3f5 72e4";

const sampleCheck = {
  id: "check-1",
  title: "Production change approval",
  description: "Verify independent approval before production merge.",
  repository: "northwind/payments-api",
  checkedAt: "2026-10-12T10:15:00Z",
  status: "passed",
  rule: "Every production merge requires an independent approval.",
  bundleAvailable: true,
  observations: [
    {
      id: "obs-1",
      label: "Independent review",
      detail: "Approved by peer reviewer before merge.",
      recordedAt: "2026-10-12T10:10:00Z",
      source: "GitHub review #101",
    },
  ],
} as const;

const sampleReport = {
  id: "report-1",
  findingId: "finding-1",
  revisionNumber: 1,
  recordedByMemberId: ilker.id,
  recordedBy: ilker,
  assessedOn: "2026-10-14",
  recordedAt: "2026-10-14T16:00:00Z",
  documentReference: "pentest-q4-2026.pdf",
  documentDigest: DIGEST_REPORT_DOC,
  summary: "Verified session fixation fix on public endpoints.",
  outcome: "resolved",
} as const;

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function makeEngagement(overrides: Partial<AuditEngagement> = {}): AuditEngagement {
  return {
    id: "eng-1",
    workspaceId: WORKSPACE_ID,
    title: "FY2026 SOC 2 Type II",
    ...releasedTeam,
    assuranceType: "soc2_type2",
    periodFrom: "2026-01-01",
    periodUntil: "2026-12-31",
    periodState: "in_progress",
    accessStartsOn: "2026-11-01",
    accessEndsOn: "2027-03-31",
    createdByMemberId: operator.memberId,
    createdBy: ilker,
    createdByDisplayName: ilker.displayName,
    createdAt: "2026-11-01T09:00:00Z",
    revokedAt: null,
    revokedByMemberId: null,
    revokedBy: null,
    revokedByDisplayName: null,
    activeReviewers: 2,
    removedReviewers: 1,
    reviewItems: 4,
    itemsToReview: 2,
    ...overrides,
  };
}

function makeReviewer(
  memberId: string,
  displayName: string | null,
  overrides: Partial<EngagementReviewer> = {},
): EngagementReviewer {
  return {
    memberId,
    displayName,
    lead: false,
    invitedAt: "2026-11-01T09:30:00Z",
    invitedByMemberId: operator.memberId,
    invitedByDisplayName: ilker.displayName,
    removedAt: null,
    removedByDisplayName: null,
    signedIn: true,
    ...overrides,
  };
}

function makeDocumentVersion(overrides: Partial<SelectedDocumentVersion> = {}): SelectedDocumentVersion {
  return {
    documentId: "11",
    controlId: "101",
    pinId: "201",
    version: 1,
    documentTitle: "Access review register",
    fileName: "access-review-q4.pdf",
    contentType: "application/pdf",
    sizeBytes: 42_000,
    digest: DIGEST_DOC_1,
    evidenceOn: "2026-10-15",
    uploadedAt: "2026-10-16T08:00:00Z",
    withdrawnAt: null,
    withdrawnByMemberId: null,
    withdrawnByName: null,
    withdrawnReason: null,
    redacted: false,
    ...overrides,
  };
}

function memberRow(memberId: string, displayName: string, contactEmail: string, role: string) {
  return {
    memberId,
    displayName,
    contactEmail,
    role,
    deactivatedAt: null,
    identityLinked: true,
    codeExpiresAt: null,
    lastSignedInAt: "2026-11-30T09:00:00Z",
    exampleRoster: false,
  };
}

async function expectAccessible(page: Page) {
  const results = await scanAccessibility(page, (axe) =>
    axe.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"]));
  const violations = results.violations.map(({ id, nodes }) => ({
    id,
    targets: nodes.map(({ target }) => target),
  }));
  expect(violations).toEqual([]);
}

async function expectNoHorizontalOverflow(page: Page) {
  const layout = await page.evaluate(() => ({
    clientWidth: document.documentElement.clientWidth,
    scrollWidth: document.documentElement.scrollWidth,
  }));
  expect(layout.scrollWidth).toBeLessThanOrEqual(layout.clientWidth);
}

function factValue(container: Locator, label: string): Locator {
  return container
    .locator("dt", { hasText: new RegExp(`^${escapeRegExp(label)}$`) })
    .locator("xpath=following-sibling::dd[1]");
}

async function expectPackageRow(list: Locator, label: string, count: number) {
  const row = list.getByRole("listitem").filter({
    hasText: new RegExp(`^${escapeRegExp(label)}\\s*\\d+$`),
  });
  await expect(row).toHaveCount(1);
  await expect(row).toHaveText(new RegExp(`^${escapeRegExp(label)}\\s*${count}$`));
}

async function tabToLocator(page: Page, target: Locator, maxSteps = 25) {
  for (let step = 0; step < maxSteps; step += 1) {
    if (await target.evaluate((el) => document.activeElement === el)) return;
    await page.keyboard.press("Tab");
  }
  await expect(target).toBeFocused();
}

async function openRevokeFromFocusedMoreMenu(page: Page) {
  const moreButton = page.getByRole("button", { name: "More engagement actions", exact: true });
  await expect(moreButton).toBeFocused();
  await page.keyboard.press("Enter");
  const firstMenuItem = page.getByRole("menuitem").first();
  const revokeItem = page.getByRole("menuitem", { name: "Revoke engagement", exact: true });
  await expect(revokeItem).toBeVisible();
  await expect(firstMenuItem).toBeFocused();
  for (let step = 0; step < 10; step += 1) {
    if (await revokeItem.evaluate((el) => document.activeElement === el)) break;
    await page.keyboard.press("ArrowDown");
  }
  await expect(revokeItem).toBeFocused();
  await page.keyboard.press("Enter");
}

function buildMixedPreviewSelections(): PinnedSelection[] {
  return [
    {
      kind: "check",
      checkId: "check-1",
      evidenceRevisionDigest: DIGEST_CHECK_1,
      title: "Production change approval",
    },
    {
      kind: "check",
      checkId: "check-2",
      evidenceRevisionDigest: DIGEST_REDACT_CHECK,
      title: "MFA enforcement",
      redacted: true,
      originalDigest: DIGEST_CHECK_2,
      redaction: {
        id: "red-1",
        originalDigest: DIGEST_CHECK_2,
        redactedDigest: DIGEST_REDACT_CHECK,
        redactedFields: ["actor_email"],
        reason: "Mask reviewer email",
        createdAt: "2026-11-20T10:00:00Z",
      },
    },
    {
      kind: "check",
      checkId: "check-3",
      evidenceRevisionDigest: DIGEST_CHECK_3,
      title: "Legacy firewall review",
      withdrawnAt: "2026-12-01T11:00:00Z",
      withdrawnBy: ilker,
      withdrawnByMemberId: ilker.id,
      withdrawnByName: ilker.displayName,
      withdrawnReason: "Superseded",
    },
    {
      kind: "report",
      findingId: "finding-1",
      reportId: "report-1",
      revisionNumber: 1,
      title: "External API penetration test",
    },
  ];
}

test(
  "keyboard-only handoff export preview, package download, and engagement revocation with focus return",
  { tag: "@matrix" },
  async ({ page }) => {
    const engagement = makeEngagement({
      id: "eng-matrix",
      title: "FY2026 SOC 2 Type II",
      activeReviewers: 2,
      removedReviewers: 1,
    });
    const reviewers: EngagementReviewer[] = [
      makeReviewer("priya-shah", "Priya Shah", { lead: true }),
      makeReviewer("daniel-okafor", "Daniel Okafor"),
      makeReviewer("mina-kaya", "Mina Kaya", {
        removedAt: "2026-11-15T10:00:00Z",
        removedByDisplayName: ilker.displayName,
      }),
    ];
    const selections = buildMixedPreviewSelections();
    const documentVersions = [makeDocumentVersion()];
    const pastExports: HandoffExport[] = [];
    let exportCalls = 0;
    let revokeCalls = 0;

    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
    await page.route("**/api/members*", (route) => route.fulfill({
      json: {
        access: operator,
        signInMethod: "accessCode",
        nextAfter: null,
        members: [
          memberRow(operator.memberId, ilker.displayName, "ilker@northwind.example", "operator"),
          memberRow("priya-shah", "Priya Shah", "priya.shah@halden.example", "reviewer"),
          memberRow("daniel-okafor", "Daniel Okafor", "daniel.okafor@halden.example", "reviewer"),
          memberRow("mina-kaya", "Mina Kaya", "mina.kaya@halden.example", "reviewer"),
        ],
      },
    }));
    await routeContinuity(page, operator);
    await page.route(/\/api\/audit-engagements(?:\?.*)?$/, (route) => route.fulfill({
      json: { access: operator, engagements: [engagement], nextAfter: null },
    }));
    await page.route(/\/api\/audit-engagements\/eng-matrix$/, (route) => route.fulfill({
      json: {
        access: operator,
        engagement,
        reviewers,
        selections,
        documentVersions,
        reviewSummary: { accepted: 1, waitingForReview: 2, flagged: 0 },
      },
    }));
    await page.route(/\/api\/audit-engagements\/eng-matrix\/checks\/.+\/revisions\/.+$/, (route) => route.fulfill({
      json: {
        access: operator,
        evidenceRevisionDigest: DIGEST_CHECK_1,
        captureDigest: null,
        evidence: sampleCheck,
        exception: null,
        coveredBy: null,
      },
    }));
    await page.route(/\/api\/audit-engagements\/eng-matrix\/findings\/.+\/reports\/.+$/, (route) => route.fulfill({
      json: { access: operator, report: sampleReport },
    }));
    await page.route(/\/api\/audit-engagements\/eng-matrix\/feedback(?:\?.*)?$/, (route) => route.fulfill({
      json: { access: operator, entries: [], nextBefore: null },
    }));
    await page.route(/\/api\/audit-engagements\/eng-matrix\/exports(?:\?.*)?$/, (route) => route.fulfill({
      json: {
        access: operator,
        signingConfigured: true,
        signingFingerprint: pastExports.length > 0 ? ACTIVE_FINGERPRINT : null,
        exports: pastExports,
        nextAfter: null,
      },
    }));
    await page.route(/\/api\/audit-engagements\/eng-matrix\/export$/, (route) => {
      exportCalls += 1;
      expect(route.request().postDataJSON()).toEqual({
        workspaceId: operator.workspaceId,
        memberId: operator.memberId,
      });
      pastExports.unshift({
        id: String(exportCalls),
        exportedAt: "2026-12-10T14:20:00Z",
        exportedBy: ilker,
        engagementState: "open",
        packageDigest: DIGEST_EXPORT_MANIFEST,
        packageSize: 4_096,
        keyFingerprint: ACTIVE_FINGERPRINT,
      });
      return route.fulfill({
        status: 200,
        contentType: "application/zip",
        headers: { "x-package-digest": DIGEST_EXPORT_MANIFEST },
        body: Buffer.from("PK\u0005\u0006"),
      });
    });
    await page.route(/\/api\/audit-engagements\/eng-matrix\/revoke$/, (route) => {
      revokeCalls += 1;
      expect(route.request().postDataJSON()).toEqual({
        workspaceId: operator.workspaceId,
        memberId: operator.memberId,
      });
      Object.assign(engagement, {
        state: "access_ended",
        revokedAt: "2026-12-10T14:25:00Z",
        revokedByMemberId: operator.memberId,
        revokedByDisplayName: ilker.displayName,
        revokedBy: ilker,
      });
      return route.fulfill({ json: engagement });
    });

    await page.goto("/audit-engagements?engagement=eng-matrix");

    const heading = page.getByRole("heading", { name: engagement.title, level: 1, exact: true });
    await expect(heading).toBeVisible();
    await expect(heading).toBeFocused();

    // AC 1 placement: Revoke engagement never sits beside Export handoff as a top-level button.
    await expect(page.getByRole("button", { name: "Revoke engagement" })).toHaveCount(0);

    // Keyboard-only open Export handoff from the engagement heading.
    const exportHandoffButton = page.getByRole("button", { name: "Export handoff", exact: true });
    await tabToLocator(page, exportHandoffButton, 5);
    await page.keyboard.press("Enter");

    const exportPanel = page.getByRole("dialog", { name: "Export handoff package" });
    await expect(exportPanel).toBeVisible();

    // AC 3: Pre-export preview lists exact per-type, redacted, and withheld counts BEFORE any POST .../export.
    const contentsSection = exportPanel.getByRole("region", { name: "What the package holds" });
    const contentsList = contentsSection.getByRole("list", { name: "Package contents" });
    await expect(contentsList.getByRole("listitem")).toHaveCount(4);
    await expectPackageRow(contentsList, "Checks", 2);
    await expectPackageRow(contentsList, "External reports", 1);
    await expectPackageRow(contentsList, "Document versions", 1);
    await expectPackageRow(contentsList, "Audit team", 3);
    await expect(factValue(contentsSection, "Redacted")).toHaveText("1");
    await expect(factValue(contentsSection, "Withheld")).toHaveText(/^1 \(1 withdrawn\)$/);
    await expect(exportPanel.getByText("no certification decision and no audit opinion", { exact: false })).toBeVisible();
    expect(exportCalls).toBe(0);
    await expectNoHorizontalOverflow(page);
    await expectAccessible(page);

    // AC 5: Escape closes Export handoff without exporting and returns focus to Export handoff.
    await page.keyboard.press("Escape");
    await expect(exportPanel).toHaveCount(0);
    expect(exportCalls).toBe(0);
    await expect(exportHandoffButton).toBeFocused();

    // Keyboard-only reopen Export handoff and trigger Export package via keyboard.
    await page.keyboard.press("Enter");
    await expect(exportPanel).toBeVisible();
    const exportPackageButton = exportPanel.getByRole("button", { name: "Export package", exact: true });
    await expect(exportPackageButton).toBeEnabled();
    await tabToLocator(page, exportPackageButton, 20);
    const [download] = await Promise.all([
      page.waitForEvent("download"),
      page.keyboard.press("Enter"),
    ]);
    expect(download.suggestedFilename()).toBe("open-compliance-audit-handoff.zip");
    expect(exportCalls).toBe(1);
    await expect(notifications(page).getByText("Package exported", { exact: true })).toBeVisible();

    const pastExportsList = exportPanel.getByRole("list", { name: "Past exports" });
    await expect(pastExportsList.getByRole("listitem")).toHaveCount(1);
    await expect(pastExportsList.getByRole("listitem").first()).toContainText(truncateMiddle(DIGEST_EXPORT_MANIFEST));
    await expect(pastExportsList.getByRole("listitem").first()).toContainText(formatBytes(4_096));
    await expect(pastExportsList.getByRole("button", { name: "Copy manifest digest" })).toHaveCount(1);
    await expect(exportPanel.getByRole("button", { name: "Copy signing key fingerprint" })).toBeVisible();
    await expect(exportPackageButton).toBeEnabled();
    await expect(page.getByRole("tooltip")).toHaveCount(0);
    await expectAccessible(page);

    await page.keyboard.press("Escape");
    await expect(exportPanel).toHaveCount(0);
    await expect(exportHandoffButton).toBeFocused();

    // Keyboard-only move from Export handoff to More engagement actions -> Revoke engagement.
    const moreButton = page.getByRole("button", { name: "More engagement actions", exact: true });
    await page.keyboard.press("Tab");
    await expect(moreButton).toBeFocused();
    await openRevokeFromFocusedMoreMenu(page);

    const revokeDialog = page.getByRole("alertdialog", { name: `Revoke ${engagement.title}?` });
    await expect(revokeDialog).toBeVisible();
    const cancelButton = revokeDialog.getByRole("button", { name: "Cancel", exact: true });
    const confirmRevokeButton = revokeDialog.getByRole("button", { name: "Revoke engagement", exact: true });

    // AC 1 & AC 2: Default focus is Cancel; dialog names engagement + active reviewers only (never removed reviewer or raw IDs).
    await expect(cancelButton).toBeFocused();
    await expect(confirmRevokeButton).not.toBeFocused();
    await expect(revokeDialog).toContainText("Priya Shah");
    await expect(revokeDialog).toContainText("Daniel Okafor");
    await expect(revokeDialog).not.toContainText("Mina Kaya");
    await expect(revokeDialog).not.toContainText(/priya-shah|daniel-okafor|mina-kaya/);
    await expectNoHorizontalOverflow(page);
    await expectAccessible(page);

    // AC 5: Escape closes without revoking and returns focus to More engagement actions.
    await page.keyboard.press("Escape");
    await expect(revokeDialog).toHaveCount(0);
    expect(revokeCalls).toBe(0);
    await expect(page.getByText("Engagement revoked")).toHaveCount(0);
    await expect(moreButton).toBeFocused();

    // AC 5: Reopen via keyboard and press Enter on default-focused Cancel -> no change, focus returns.
    await openRevokeFromFocusedMoreMenu(page);
    await expect(revokeDialog).toBeVisible();
    await expect(cancelButton).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(revokeDialog).toHaveCount(0);
    expect(revokeCalls).toBe(0);
    await expect(page.getByText("Engagement revoked")).toHaveCount(0);
    await expect(moreButton).toBeFocused();

    // Reopen via keyboard, Tab to Revoke engagement, press Enter -> revokes cleanly.
    await openRevokeFromFocusedMoreMenu(page);
    await expect(revokeDialog).toBeVisible();
    await expect(cancelButton).toBeFocused();
    await page.keyboard.press("Tab");
    await expect(confirmRevokeButton).toBeFocused();
    await page.keyboard.press("Enter");

    await expect(revokeDialog).toHaveCount(0);
    expect(revokeCalls).toBe(1);
    await expect(notifications(page).getByText("Engagement access revoked", { exact: true })).toBeVisible();
    await expect(moreButton).toHaveCount(0);

    // AC 4: Revoked state shows revoked banner, actor and time, and focus moves to the engagement heading.
    await expect(page.getByText("Engagement revoked", { exact: true })).toBeVisible();
    const engagementDetails = page.getByRole("region", { name: "Engagement details" });
    const revokedFact = factValue(engagementDetails, "Revoked");
    await expect(revokedFact).toContainText(ilker.displayName);
    await expect(revokedFact).toContainText("10 Dec 2026, 14:25 UTC");
    await expect(heading).toBeFocused();
    await expectNoHorizontalOverflow(page);
    await expectAccessible(page);
  },
);

test("handoff export preview covers every selection category, redaction/withheld edge cases, excluded vendors, and all-withheld state", async ({ page }) => {
  const fullEngagement = makeEngagement({
    id: "eng-full",
    title: "FY2026 Full Scope ISO & SOC 2",
    assuranceType: "iso27001_stage2",
    restrictedExportClasses: ["check_receipts", "document_versions"],
    activeReviewers: 2,
    removedReviewers: 0,
    scopeEntries: [
      {
        id: "12",
        kind: "system",
        name: "Payments API",
        inScope: [{ inScopeFrom: "2025-11-01", retiredOn: null }],
      },
    ],
  });

  const fullSelections: PinnedSelection[] = [
    // 1. Normal included check
    {
      kind: "check",
      checkId: "check-1",
      evidenceRevisionDigest: DIGEST_CHECK_1,
      title: "Production change approval",
    },
    // 2. Redacted check WITH tombstonedAt set -> included + redacted (NOT withheld)
    {
      kind: "check",
      checkId: "check-2",
      evidenceRevisionDigest: DIGEST_REDACT_CHECK,
      title: "MFA enforcement",
      redacted: true,
      originalDigest: DIGEST_CHECK_2,
      redaction: {
        id: "red-check-2",
        originalDigest: DIGEST_CHECK_2,
        redactedDigest: DIGEST_REDACT_CHECK,
        redactedFields: ["actor_email"],
        reason: "Mask reviewer email",
        createdAt: "2026-11-20T10:00:00Z",
      },
      tombstonedAt: "2026-11-25T10:00:00Z",
    },
    // 3. Tombstoned unredacted check -> withheld (deleted under retention)
    {
      kind: "check",
      checkId: "check-3",
      evidenceRevisionDigest: DIGEST_CHECK_3,
      title: "Expired access log",
      redacted: false,
      tombstonedAt: "2026-11-28T10:00:00Z",
    },
    // 4. Restricted check awaiting redaction -> withheld (awaiting redaction)
    {
      kind: "check",
      checkId: "check-4",
      evidenceRevisionDigest: DIGEST_CHECK_4,
      title: "Production database audit",
      redactionMissing: true,
    },
    // 5. Withdrawn check (even with redactionMissing) -> withheld (withdrawn takes precedence)
    {
      kind: "check",
      checkId: "check-5",
      evidenceRevisionDigest: DIGEST_CHECK_5,
      title: "Legacy firewall check",
      redactionMissing: true,
      withdrawnAt: "2026-12-01T11:00:00Z",
      withdrawnBy: ilker,
      withdrawnByMemberId: ilker.id,
      withdrawnByName: ilker.displayName,
      withdrawnReason: "Superseded",
    },
    // 6. Active external report -> included
    {
      kind: "report",
      findingId: "finding-1",
      reportId: "report-1",
      revisionNumber: 1,
      title: "External API penetration test",
    },
    // 7. Withdrawn external report -> withheld (withdrawn)
    {
      kind: "report",
      findingId: "finding-1",
      reportId: "report-2",
      revisionNumber: 2,
      title: "External API penetration test",
      withdrawnAt: "2026-12-02T11:00:00Z",
      withdrawnBy: ilker,
      withdrawnByMemberId: ilker.id,
      withdrawnByName: ilker.displayName,
      withdrawnReason: "Replaced by final retest",
    },
  ];

  const fullDocuments: SelectedDocumentVersion[] = [
    // 1. Original document version -> included
    makeDocumentVersion({
      documentId: "11",
      pinId: "201",
      documentTitle: "Access review register",
      fileName: "access-review-q4.pdf",
      digest: DIGEST_DOC_1,
    }),
    // 2. Redacted document version WITH tombstonedAt set -> included + redacted (NOT withheld)
    makeDocumentVersion({
      documentId: "12",
      pinId: "202",
      documentTitle: "HR onboarding records",
      fileName: "onboarding-redacted.pdf",
      digest: DIGEST_DOC_REDACT,
      originalDigest: DIGEST_DOC_2,
      redacted: true,
      redaction: {
        id: "red-doc-12",
        originalDigest: DIGEST_DOC_2,
        redactedDigest: DIGEST_DOC_REDACT,
        redactedFields: ["employee_id"],
        reason: "Remove personal identifiers",
        createdAt: "2026-11-21T10:00:00Z",
      },
      tombstonedAt: "2026-11-26T10:00:00Z",
    }),
    // 3. Tombstoned unredacted document version -> withheld (deleted under retention)
    makeDocumentVersion({
      documentId: "13",
      pinId: "203",
      documentTitle: "Expired vendor SOC report",
      fileName: "expired-soc-report.pdf",
      digest: DIGEST_DOC_2,
      redacted: false,
      tombstonedAt: "2026-11-29T10:00:00Z",
    }),
    // 4. Restricted document version awaiting redaction -> withheld (awaiting redaction)
    makeDocumentVersion({
      documentId: "14",
      pinId: "204",
      documentTitle: "Customer access matrix",
      fileName: "customer-access-matrix.pdf",
      digest: null,
      redacted: false,
      redactionMissing: true,
    }),
    // 5. Withdrawn document version (even with redactionMissing) -> withheld (withdrawn takes precedence)
    makeDocumentVersion({
      documentId: "15",
      pinId: "205",
      documentTitle: "Draft vendor checklist",
      fileName: "draft-vendor-checklist.pdf",
      digest: null,
      redactionMissing: true,
      withdrawnAt: "2026-12-03T09:00:00Z",
      withdrawnBy: ilker,
      withdrawnByMemberId: ilker.id,
      withdrawnByName: ilker.displayName,
      withdrawnReason: "Wrong quarter",
    }),
  ];

  const allWithheldEngagement = makeEngagement({
    id: "eng-withheld",
    title: "Withheld Records Audit",
    activeReviewers: 0,
    removedReviewers: 0,
    reviewItems: 0,
    itemsToReview: 0,
  });

  const notSetUpEngagement = makeEngagement({
    id: "eng-not-set-up",
    title: "Unsigned Preview Audit",
    activeReviewers: 2,
    removedReviewers: 0,
  });

  const allWithheldSelections: PinnedSelection[] = [
    {
      kind: "check",
      checkId: "check-w1",
      evidenceRevisionDigest: DIGEST_CHECK_5,
      title: "Withdrawn check",
      withdrawnAt: "2026-12-01T11:00:00Z",
      withdrawnBy: ilker,
      withdrawnByMemberId: ilker.id,
      withdrawnByName: ilker.displayName,
      withdrawnReason: "Withdrawn before review",
    },
    {
      kind: "report",
      findingId: "finding-1",
      reportId: "report-2",
      revisionNumber: 2,
      title: "Withdrawn external report",
      withdrawnAt: "2026-12-02T11:00:00Z",
      withdrawnBy: ilker,
      withdrawnByMemberId: ilker.id,
      withdrawnByName: ilker.displayName,
      withdrawnReason: "Superseded",
    },
  ];

  let exportCalls = 0;

  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/members*", (route) => route.fulfill({
    json: {
      access: operator,
      signInMethod: "accessCode",
      nextAfter: null,
      members: [memberRow(operator.memberId, ilker.displayName, "ilker@northwind.example", "operator")],
    },
  }));
  await routeContinuity(page, operator);
  await page.route(/\/api\/audit-engagements(?:\?.*)?$/, (route) => route.fulfill({
    json: { access: operator, engagements: [fullEngagement, allWithheldEngagement, notSetUpEngagement], nextAfter: null },
  }));
  await page.route(/\/api\/audit-engagements\/eng-full$/, (route) => route.fulfill({
    json: {
      access: operator,
      engagement: fullEngagement,
      reviewers: [
        makeReviewer("priya-shah", "Priya Shah", { lead: true }),
        makeReviewer("daniel-okafor", "Daniel Okafor"),
      ],
      selections: fullSelections,
      documentVersions: fullDocuments,
      manualEvidenceSelections: [
        {
          controlId: "101",
          manualEvidenceId: "301",
          title: "Quarterly access review sign-off",
          controlTitle: "Access reviews",
          controlRevision: 1,
        },
      ],
      prowlerEvidence: [
        {
          controlId: "101",
          evidence: {
            id: "401",
            controlRevision: 1,
            scannerVersion: "5.52.0",
            accountId: "123456789012",
            checkId: "s3_account_level_public_access_blocks",
            resourceId: "arn:aws:s3:::northwind-audit",
            observedAt: "2026-10-15T12:00:00Z",
            sourceDigest: DIGEST_PROWLER,
            reportedVerdict: "pass",
            reportedCoverage: "complete",
            freshnessAtImport: "recent",
            submittedByMemberId: ilker.id,
            submittedBy: ilker,
            recordedAt: "2026-10-15T12:05:00Z",
          },
        },
      ],
      policies: [
        {
          policyId: "7",
          revision: 2,
          title: "Change management",
          effectiveFrom: "2026-03-01",
          supersededOn: null,
          revisionDigest: DIGEST_POLICY_REV,
          frozen: true,
          approval: {
            decision: "approved",
            reason: "Annual approval",
            reviewedAt: "2026-02-20T09:00:00Z",
            reviewedByMemberId: ilker.id,
            reviewedBy: ilker,
            singleOperator: false,
            publishedAt: "2026-02-20T09:05:00Z",
            publishedByMemberId: ilker.id,
            publishedBy: ilker,
            approvalRecorded: true,
          },
        },
      ],
      policyRosters: [
        {
          id: "41",
          policyId: "7",
          policyTitle: "Change management",
          revision: 2,
          roundNumber: 1,
          asOfOn: "2026-10-01",
          revisionDigest: DIGEST_POLICY_REV,
          rosterDigest: DIGEST_ROSTER,
          counts: {
            total: 12,
            requiredTotal: 12,
            acknowledged: 11,
            pending: 1,
            overdue: 0,
            excluded: 0,
            notRequired: 0,
          },
          selectedAt: "2026-11-01T09:00:00Z",
        },
      ],
      risks: [
        {
          id: "51",
          title: "Credential stuffing",
          riskStatement: "Unprotected sign-in endpoints could expose customer sessions.",
          revision: 1,
          ownerMemberId: ilker.id,
          owner: ilker,
          likelihood: "medium",
          impact: "high",
          treatment: { strategy: "mitigate", rationale: "Require MFA and rate limiting." },
          acceptance: null,
          ownerAcceptance: null,
        },
      ],
      riskSnapshots: [
        {
          id: "55",
          title: "Q4 2026 risk assessment",
          notes: "Frozen prior to stage 2 audit.",
          capturedAt: "2026-10-10T10:00:00Z",
          capturedOn: "2026-10-10",
          capturedByMemberId: ilker.id,
          capturedBy: ilker,
          riskCount: 1,
          hasMethod: true,
          contentDigest: DIGEST_SNAPSHOT,
        },
      ],
      iso27001Soa: {
        id: "71",
        versionNumber: 1,
        status: "approved",
        title: "ISO 27001 SoA 2026",
        edition: "2022",
        revision: 1,
        applicableCount: 80,
        excludedCount: 13,
        missingJustificationCount: 0,
        implementedCount: 75,
        inProgressCount: 5,
        notImplementedCount: 0,
        unlinkedApplicableCount: 0,
        createdAt: "2026-09-01T09:00:00Z",
        createdByMemberId: ilker.id,
        createdBy: ilker,
        updatedAt: "2026-09-10T09:00:00Z",
        updatedByMemberId: ilker.id,
        updatedBy: ilker,
        approvedAt: "2026-09-12T09:00:00Z",
        approvedByMemberId: ilker.id,
        approvedBy: ilker,
        singleOperator: false,
        approvalNote: "Approved for stage 2 audit",
        contentDigest: DIGEST_POLICY_REV,
        seededFromAdopted: true,
      },
      applicabilityStatement: {
        id: "72",
        title: "2026 Applicability statement",
        createdAt: "2026-09-15T09:00:00Z",
        createdByMemberId: ilker.id,
        createdBy: ilker,
        entryCount: 4,
      },
      githubWindowSample: {
        window: {
          collectionRunId: "18",
          installationId: "991234",
          repositoryId: "770011",
          windowFrom: "2026-10-12T00:00:00Z",
          windowUntil: "2026-10-13T00:00:00Z",
          recordedAt: "2026-10-14T12:00:00Z",
          populationCount: 2,
          sourceCoverage: "complete",
        },
        samples: [{ checkId: "check-1", evidenceRevisionDigest: DIGEST_CHECK_1 }],
      },
      internalAudits: [
        {
          id: "61",
          revision: 1,
          title: "H2 ISMS internal audit",
          scope: "Production services",
          criteria: "ISO/IEC 27001:2022",
          frameworkCodes: ["iso27001"],
          plannedDate: "2026-10-15",
          status: "completed",
          overdue: false,
          auditorMemberId: null,
          auditor: null,
          auditorName: "Nadia Vance",
          auditorAffiliation: "Independent",
          independenceNote: "No control ownership",
          independenceConflictControlIds: [],
          independenceConflictReason: null,
          independenceAcknowledgedByMemberId: null,
          independenceAcknowledgedBy: null,
          independenceAcknowledgedAt: null,
          testingGuardrails: null,
          auditDate: "2026-10-18",
          areasCovered: "Access control",
          evidenceReviewed: "Change logs",
          summary: "No major nonconformities",
          completedByMemberId: ilker.id,
          completedBy: ilker,
          completedAt: "2026-10-20T12:00:00Z",
          createdByMemberId: ilker.id,
          createdBy: ilker,
          createdAt: "2026-10-01T09:00:00Z",
          revisedByMemberId: ilker.id,
          revisedBy: ilker,
          revisedAt: "2026-10-20T12:00:00Z",
          findings: [],
        },
      ],
      managementReviews: [
        {
          id: "62",
          revision: 1,
          title: "Q4 ISMS management review",
          reviewDate: "2026-10-22",
          status: "completed",
          overdue: false,
          attendees: [{ name: "Ilker Yoru", roleTitle: "Compliance lead" }],
          inputs: [],
          decisions: [{ category: "continual_improvement", summary: "Maintain quarterly access reviews." }],
          summary: "Program remains effective.",
          completedByMemberId: ilker.id,
          completedBy: ilker,
          completedAt: "2026-10-22T15:00:00Z",
          createdByMemberId: ilker.id,
          createdBy: ilker,
          createdAt: "2026-10-20T09:00:00Z",
          revisedByMemberId: ilker.id,
          revisedBy: ilker,
          revisedAt: "2026-10-22T15:00:00Z",
          actions: [],
          linkedAudits: [],
          linkedNonconformities: [],
        },
      ],
      nonconformities: [
        {
          id: "63",
          revision: 1,
          remediationTaskId: null,
          sourceKind: "internal_audit",
          title: "Stale service account token",
          description: "Token rotation exceeded policy window.",
          correction: "Rotated token immediately.",
          rootCause: "Missing automated rotation alert.",
          correctiveAction: "Enable rotation schedule check.",
          severity: "medium",
          ownerMemberId: ilker.id,
          owner: ilker,
          discoveredOn: "2026-10-18",
          defaultDueOn: "2026-11-17",
          dueOn: "2026-11-17",
          dueReason: null,
          overdue: false,
          status: "open",
          controlId: null,
          controlTitle: null,
          internalAuditId: null,
          internalAuditFindingId: null,
          auditEngagementId: null,
          auditFeedbackId: null,
          checkId: null,
          managementReviewId: null,
          createdByMemberId: ilker.id,
          createdBy: ilker,
          createdAt: "2026-10-18T14:00:00Z",
          revisedByMemberId: ilker.id,
          revisedBy: ilker,
          revisedAt: "2026-10-18T14:00:00Z",
          internalAuditSource: null,
          engagementSource: null,
          checkSource: null,
          managementReviewSource: null,
          effectivenessReviews: [],
        },
      ],
      // Vendors are NOT exported in handoff packages and must NOT be counted in the preview.
      vendorIds: ["81"],
    },
  }));
  await page.route(/\/api\/audit-engagements\/eng-withheld$/, (route) => route.fulfill({
    json: {
      access: operator,
      engagement: allWithheldEngagement,
      reviewers: [],
      selections: allWithheldSelections,
    },
  }));
  await page.route(/\/api\/audit-engagements\/eng-not-set-up$/, (route) => route.fulfill({
    json: {
      access: operator,
      engagement: notSetUpEngagement,
      reviewers: [
        makeReviewer("priya-shah", "Priya Shah", { lead: true }),
        makeReviewer("daniel-okafor", "Daniel Okafor"),
      ],
      selections: buildMixedPreviewSelections(),
    },
  }));
  await page.route(/\/api\/audit-engagements\/[^/]+\/checks\/.+\/revisions\/.+$/, (route) => route.fulfill({
    json: {
      access: operator,
      evidenceRevisionDigest: DIGEST_CHECK_1,
      captureDigest: null,
      evidence: sampleCheck,
      exception: null,
      coveredBy: null,
    },
  }));
  await page.route(/\/api\/audit-engagements\/[^/]+\/findings\/.+\/reports\/.+$/, (route) => route.fulfill({
    json: { access: operator, report: sampleReport },
  }));
  await page.route(/\/api\/audit-engagements\/[^/]+\/feedback(?:\?.*)?$/, (route) => route.fulfill({
    json: { access: operator, entries: [], nextBefore: null },
  }));
  await page.route(/\/api\/audit-engagements\/([^/]+)\/exports(?:\?.*)?$/, (route) => {
    const isNotSetUp = route.request().url().includes("/eng-not-set-up/");
    return route.fulfill({
      json: {
        access: operator,
        signingConfigured: !isNotSetUp,
        signingFingerprint: isNotSetUp ? null : ACTIVE_FINGERPRINT,
        exports: [],
        nextAfter: null,
      },
    });
  });
  await page.route(/\/api\/audit-engagements\/eng-full\/export$/, (route) => {
    exportCalls += 1;
    return route.fulfill({
      status: 409,
      json: {
        error: "redacted_derivative_required",
        missing: [{ targetKind: "check_receipt", recordId: "check-4" }],
      },
    });
  });

  await page.goto("/audit-engagements?engagement=eng-full");
  await expect(page.getByRole("heading", { name: fullEngagement.title, level: 1 })).toBeVisible();
  await page.getByRole("button", { name: "Export handoff", exact: true }).click();

  const panel = page.getByRole("dialog", { name: "Export handoff package" });
  const contentsSection = panel.getByRole("region", { name: "What the package holds" });
  const contentsList = contentsSection.getByRole("list", { name: "Package contents" });

  // All 17 canonical package categories appear with exact counts; vendorIds is excluded.
  await expect(contentsList.getByRole("listitem")).toHaveCount(17);
  await expectPackageRow(contentsList, "Checks", 2);
  await expectPackageRow(contentsList, "External reports", 1);
  await expectPackageRow(contentsList, "Document versions", 2);
  await expectPackageRow(contentsList, "Manual evidence", 1);
  await expectPackageRow(contentsList, "Prowler evidence", 1);
  await expectPackageRow(contentsList, "Policy versions", 1);
  await expectPackageRow(contentsList, "Policy rosters", 1);
  await expectPackageRow(contentsList, "Risks", 1);
  await expectPackageRow(contentsList, "Risk snapshots", 1);
  await expectPackageRow(contentsList, "ISO 27001 Statement of Applicability", 1);
  await expectPackageRow(contentsList, "Applicability statement", 1);
  await expectPackageRow(contentsList, "GitHub collection window", 1);
  await expectPackageRow(contentsList, "Internal audits", 1);
  await expectPackageRow(contentsList, "Management reviews", 1);
  await expectPackageRow(contentsList, "Corrective actions", 1);
  await expectPackageRow(contentsList, "Program scope", 1);
  await expectPackageRow(contentsList, "Audit team", 2);
  await expect(contentsList).not.toContainText(/vendor/i);

  // Redacted includes tombstonedAt && redacted check + redacted+tombstoned document; Withheld breaks down all 3 causes.
  await expect(factValue(contentsSection, "Redacted")).toHaveText("2");
  await expect(factValue(contentsSection, "Withheld")).toHaveText(
    /^7 \(3 withdrawn, 2 deleted under retention, 2 awaiting redaction\)$/,
  );

  // Conditional awaiting-redaction notice shows, while Export package stays clickable so 409 path remains intact.
  await expect(contentsSection).toContainText(/prepare redacted/i);
  const exportButton = panel.getByRole("button", { name: "Export package", exact: true });
  await expect(exportButton).toBeEnabled();
  expect(exportCalls).toBe(0);
  await expectAccessible(page);

  await exportButton.click();
  expect(exportCalls).toBe(1);
  await expect(panel.getByRole("alert")).toContainText("Production database audit");

  // All-withheld engagement: zero active records, never contradicts itself by saying no records/evidence selected.
  await page.goto("/audit-engagements?engagement=eng-withheld");
  await expect(page.getByRole("heading", { name: allWithheldEngagement.title, level: 1 })).toBeVisible();
  await page.getByRole("button", { name: "Export handoff", exact: true }).click();

  const withheldPanel = page.getByRole("dialog", { name: "Export handoff package" });
  const withheldContents = withheldPanel.getByRole("region", { name: "What the package holds" });
  await expect(withheldContents.getByRole("list", { name: "Package contents" })).toHaveCount(0);
  await expect(withheldContents).not.toContainText(/no records selected|no selected evidence/i);
  await expect(withheldContents).not.toContainText(/prepare redacted/i);
  await expect(withheldContents).toContainText("no certification decision and no audit opinion");
  await expect(factValue(withheldContents, "Redacted")).toHaveText("0");
  await expect(factValue(withheldContents, "Withheld")).toHaveText(/^2 \(2 withdrawn\)$/);

  // Signing not set up: NotSetUp shows without an export action, while package contents preview still renders.
  await page.goto("/audit-engagements?engagement=eng-not-set-up");
  await expect(page.getByRole("heading", { name: notSetUpEngagement.title, level: 1 })).toBeVisible();
  await page.getByRole("button", { name: "Export handoff", exact: true }).click();

  const unsignedPanel = page.getByRole("dialog", { name: "Export handoff package" });
  await expect(unsignedPanel.getByRole("group", { name: "Audit handoff signing" })).toBeVisible();
  await expect(unsignedPanel.getByRole("button", { name: "Export package" })).toHaveCount(0);
  const unsignedContents = unsignedPanel.getByRole("region", { name: "What the package holds" });
  const unsignedList = unsignedContents.getByRole("list", { name: "Package contents" });
  await expectPackageRow(unsignedList, "Checks", 2);
  await expectPackageRow(unsignedList, "External reports", 1);
  await expectPackageRow(unsignedList, "Audit team", 2);
  await expect(factValue(unsignedContents, "Redacted")).toHaveText("1");
  await expect(factValue(unsignedContents, "Withheld")).toHaveText(/^1 \(1 withdrawn\)$/);
});

test("handoff export preview works from EngagementPeek and handles fallback loading, failure, and Retry", async ({ page }) => {
  const peekEngagement = makeEngagement({
    id: "eng-peek",
    title: "Peek Ready Audit",
    activeReviewers: 2,
    removedReviewers: 0,
    scopeEntries: [
      { id: "12", kind: "system", name: "Payments API", inScope: [{ inScopeFrom: "2025-11-01", retiredOn: null }] },
    ],
  });
  const fallbackEngagement = makeEngagement({
    id: "eng-fallback",
    title: "Peek Fallback Audit",
    activeReviewers: 2,
    removedReviewers: 0,
  });

  const sharedSelections = buildMixedPreviewSelections();
  const sharedReviewers = [
    makeReviewer("priya-shah", "Priya Shah", { lead: true }),
    makeReviewer("daniel-okafor", "Daniel Okafor"),
  ];

  let peekDetailCalls = 0;
  let fallbackDetailCalls = 0;
  let exportCalls = 0;

  let markFallbackStarted = () => {};
  const fallbackStarted = new Promise<void>((resolve) => { markFallbackStarted = resolve; });
  let releaseFallback = () => {};
  const fallbackGate = new Promise<void>((resolve) => { releaseFallback = resolve; });

  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await routeContinuity(page, operator);
  await page.route(/\/api\/audit-engagements(?:\?.*)?$/, (route) => route.fulfill({
    json: { access: operator, engagements: [peekEngagement, fallbackEngagement], nextAfter: null },
  }));
  await page.route(/\/api\/audit-engagements\/eng-peek$/, (route) => {
    peekDetailCalls += 1;
    return route.fulfill({
      json: {
        access: operator,
        engagement: peekEngagement,
        reviewers: sharedReviewers,
        selections: sharedSelections,
      },
    });
  });
  await page.route(/\/api\/audit-engagements\/eng-fallback$/, async (route) => {
    fallbackDetailCalls += 1;
    if (fallbackDetailCalls === 1) {
      // EngagementPeek's initial load fails so detail is undefined when Export handoff opens.
      return route.fulfill({ status: 500, json: { error: "temporary_unavailable" } });
    }
    if (fallbackDetailCalls === 2) {
      // HandoffExportPanel fallback query stays pending until observed, then fails 500.
      markFallbackStarted();
      await fallbackGate;
      return route.fulfill({ status: 500, json: { error: "temporary_unavailable" } });
    }
    return route.fulfill({
      json: {
        access: operator,
        engagement: fallbackEngagement,
        reviewers: sharedReviewers,
        selections: sharedSelections,
      },
    });
  });
  await page.route(/\/api\/audit-engagements\/[^/]+\/exports(?:\?.*)?$/, (route) => route.fulfill({
    json: {
      access: operator,
      signingConfigured: true,
      signingFingerprint: ACTIVE_FINGERPRINT,
      exports: [],
      nextAfter: null,
    },
  }));
  await page.route(/\/api\/audit-engagements\/[^/]+\/export$/, (route) => {
    exportCalls += 1;
    return route.fulfill({ status: 200, contentType: "application/zip", body: Buffer.from("PK\u0005\u0006") });
  });

  // 1. Settled EngagementPeek passes detail directly into HandoffExportPanel with zero extra detail fetch.
  await page.goto("/audit-engagements?peek=eng-peek");
  const peekDialog = page.getByRole("dialog", { name: peekEngagement.title });
  await expect(peekDialog).toBeVisible();
  await expect(peekDialog.getByRole("list", { name: "Engagement sections" })).toBeVisible();
  const detailCallsAfterPeekSettled = peekDetailCalls;

  await peekDialog.getByRole("button", { name: "Export handoff", exact: true }).click();
  const exportPanel = page.getByRole("dialog", { name: "Export handoff package" });
  const contentsSection = exportPanel.getByRole("region", { name: "What the package holds" });
  const contentsList = contentsSection.getByRole("list", { name: "Package contents" });

  await expectPackageRow(contentsList, "Checks", 2);
  await expectPackageRow(contentsList, "External reports", 1);
  await expectPackageRow(contentsList, "Program scope", 1);
  await expectPackageRow(contentsList, "Audit team", 2);
  await expect(factValue(contentsSection, "Redacted")).toHaveText("1");
  await expect(factValue(contentsSection, "Withheld")).toHaveText(/^1 \(1 withdrawn\)$/);
  expect(peekDetailCalls).toBe(detailCallsAfterPeekSettled);
  expect(exportCalls).toBe(0);

  // 2. Failed EngagementPeek triggers TanStack Query fallback: loading & error disable Export package; Retry recovers.
  await page.goto("/audit-engagements?peek=eng-fallback");
  const fallbackPeek = page.getByRole("dialog", { name: fallbackEngagement.title });
  await expect(fallbackPeek.getByRole("alert")).toBeVisible();

  const exportHistoryResolved = page.waitForResponse(
    (response) => response.url().includes("/api/audit-engagements/eng-fallback/exports") && response.status() === 200,
  );
  try {
    await fallbackPeek.getByRole("button", { name: "Export handoff", exact: true }).click();
    await Promise.all([fallbackStarted, exportHistoryResolved]);

    const fallbackExportPanel = page.getByRole("dialog", { name: "Export handoff package" });
    const fallbackContents = fallbackExportPanel.getByRole("region", { name: "What the package holds" });
    const exportPackageButton = fallbackExportPanel.getByRole("button", { name: "Export package", exact: true });

    // Even after export history is ready, Export package stays disabled while preview contents load.
    await expect(fallbackContents.getByRole("status", { name: "Loading package contents" })).toHaveCount(1);
    await expect(exportPackageButton).toBeDisabled();
  } finally {
    releaseFallback();
  }

  const fallbackExportPanel = page.getByRole("dialog", { name: "Export handoff package" });
  const fallbackContents = fallbackExportPanel.getByRole("region", { name: "What the package holds" });
  const exportPackageButton = fallbackExportPanel.getByRole("button", { name: "Export package", exact: true });

  // Preview load failure shows error + Retry and keeps Export package disabled.
  await expect(fallbackContents.getByRole("alert")).toBeVisible();
  const retryButton = fallbackContents.getByRole("button", { name: "Retry", exact: true });
  await expect(retryButton).toBeVisible();
  await expect(exportPackageButton).toBeDisabled();
  expect(exportCalls).toBe(0);

  // Retry succeeds -> preview counts appear and Export package enables.
  await retryButton.click();
  await expect(fallbackContents.getByRole("alert")).toHaveCount(0);
  const fallbackList = fallbackContents.getByRole("list", { name: "Package contents" });
  await expectPackageRow(fallbackList, "Checks", 2);
  await expectPackageRow(fallbackList, "External reports", 1);
  await expectPackageRow(fallbackList, "Audit team", 2);
  await expect(factValue(fallbackContents, "Redacted")).toHaveText("1");
  await expect(factValue(fallbackContents, "Withheld")).toHaveText(/^1 \(1 withdrawn\)$/);
  await expect(exportPackageButton).toBeEnabled();
  expect(fallbackDetailCalls).toBe(3);
  expect(exportCalls).toBe(0);
});

test("reopening EngagementPeek handoff preview clears stale counts and errors while reloading and handles fallback 404", async ({ page }) => {
  const reopenEngagement = makeEngagement({
    id: "eng-reopen",
    title: "Peek Reopen Audit",
    activeReviewers: 2,
    removedReviewers: 0,
  });
  const missingEngagement = makeEngagement({
    id: "eng-missing",
    title: "Peek Missing Audit",
    activeReviewers: 1,
    removedReviewers: 0,
  });

  const sharedReviewers = [
    makeReviewer("priya-shah", "Priya Shah", { lead: true }),
    makeReviewer("daniel-okafor", "Daniel Okafor"),
  ];
  const initialSelections = buildMixedPreviewSelections();
  const updatedSelections: PinnedSelection[] = [
    {
      kind: "check",
      checkId: "check-1",
      evidenceRevisionDigest: DIGEST_CHECK_1,
      title: "Production change approval",
    },
  ];

  let reopenDetailCalls = 0;
  let missingDetailCalls = 0;
  let missingEngagementExists = true;
  let exportCalls = 0;

  let markReopenFailStarted = () => {};
  const reopenFailStarted = new Promise<void>((resolve) => { markReopenFailStarted = resolve; });
  let releaseReopenFail = () => {};
  const reopenFailGate = new Promise<void>((resolve) => { releaseReopenFail = resolve; });

  let markReopenRecoverStarted = () => {};
  const reopenRecoverStarted = new Promise<void>((resolve) => { markReopenRecoverStarted = resolve; });
  let releaseReopenRecover = () => {};
  const reopenRecoverGate = new Promise<void>((resolve) => { releaseReopenRecover = resolve; });

  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await routeContinuity(page, operator);
  await page.route(/\/api\/audit-engagements(?:\?.*)?$/, (route) => route.fulfill({
    json: {
      access: operator,
      engagements: missingEngagementExists ? [reopenEngagement, missingEngagement] : [reopenEngagement],
      nextAfter: null,
    },
  }));
  await page.route(/\/api\/audit-engagements\/eng-reopen$/, async (route) => {
    reopenDetailCalls += 1;
    if (reopenDetailCalls === 1) {
      // Initial EngagementPeek mount fails so detail is undefined and HandoffExportPanel uses fallback.
      return route.fulfill({ status: 500, json: { error: "temporary_unavailable" } });
    }
    if (reopenDetailCalls === 2) {
      // First fallback open succeeds with mixed selections (2 checks, 1 report, 1 redacted, 1 withheld).
      return route.fulfill({
        json: {
          access: operator,
          engagement: reopenEngagement,
          reviewers: sharedReviewers,
          selections: initialSelections,
        },
      });
    }
    if (reopenDetailCalls === 3) {
      // Second fallback open stays pending while verified, then fails 500.
      markReopenFailStarted();
      await reopenFailGate;
      return route.fulfill({ status: 500, json: { error: "temporary_unavailable" } });
    }
    // Third fallback open stays pending while verified, then succeeds with updated counts (1 check only).
    markReopenRecoverStarted();
    await reopenRecoverGate;
    return route.fulfill({
      json: {
        access: operator,
        engagement: reopenEngagement,
        reviewers: sharedReviewers,
        selections: updatedSelections,
      },
    });
  });
  await page.route(/\/api\/audit-engagements\/eng-missing$/, (route) => {
    missingDetailCalls += 1;
    if (missingDetailCalls === 1) {
      return route.fulfill({ status: 500, json: { error: "temporary_unavailable" } });
    }
    missingEngagementExists = false;
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await page.route(/\/api\/audit-engagements\/[^/]+\/exports(?:\?.*)?$/, (route) => route.fulfill({
    json: {
      access: operator,
      signingConfigured: true,
      signingFingerprint: ACTIVE_FINGERPRINT,
      exports: [],
      nextAfter: null,
    },
  }));
  await page.route(/\/api\/audit-engagements\/[^/]+\/export$/, (route) => {
    exportCalls += 1;
    return route.fulfill({ status: 200, contentType: "application/zip", body: Buffer.from("PK\u0005\u0006") });
  });

  // 1. Open fallback preview after EngagementPeek 500 -> initial 200 populates counts & enables Export package.
  await page.goto("/audit-engagements?peek=eng-reopen");
  const reopenPeek = page.getByRole("dialog", { name: reopenEngagement.title });
  await expect(reopenPeek.getByRole("alert")).toBeVisible();

  await reopenPeek.getByRole("button", { name: "Export handoff", exact: true }).click();
  const exportPanel = page.getByRole("dialog", { name: "Export handoff package" });
  const contents = exportPanel.getByRole("region", { name: "What the package holds" });
  const exportButton = exportPanel.getByRole("button", { name: "Export package", exact: true });

  const initialList = contents.getByRole("list", { name: "Package contents" });
  await expectPackageRow(initialList, "Checks", 2);
  await expectPackageRow(initialList, "External reports", 1);
  await expectPackageRow(initialList, "Audit team", 2);
  await expect(factValue(contents, "Redacted")).toHaveText("1");
  await expect(factValue(contents, "Withheld")).toHaveText(/^1 \(1 withdrawn\)$/);
  await expect(exportButton).toBeEnabled();

  // 2. Close -> reopen while reload is pending -> skeleton shows, stale counts are absent, Export package disabled.
  await page.keyboard.press("Escape");
  await expect(exportPanel).toHaveCount(0);
  await expect(reopenPeek).toBeVisible();

  const secondHistoryResolved = page.waitForResponse(
    (response) => response.url().includes("/api/audit-engagements/eng-reopen/exports") && response.status() === 200,
  );
  try {
    await reopenPeek.getByRole("button", { name: "Export handoff", exact: true }).click();
    await Promise.all([reopenFailStarted, secondHistoryResolved]);

    await expect(contents.getByRole("status", { name: "Loading package contents" })).toHaveCount(1);
    await expect(contents.getByRole("list", { name: "Package contents" })).toHaveCount(0);
    await expect(contents.getByText("Redacted", { exact: true })).toHaveCount(0);
    await expect(contents.getByRole("alert")).toHaveCount(0);
    await expect(exportButton).toBeDisabled();
  } finally {
    releaseReopenFail();
  }

  // Reopen resolves 500 -> failure banner + Retry renders (never hidden behind stale counts), Export package disabled.
  await expect(contents.getByRole("alert")).toContainText("Package contents could not be loaded");
  await expect(contents.getByRole("button", { name: "Retry", exact: true })).toBeVisible();
  await expect(contents.getByRole("list", { name: "Package contents" })).toHaveCount(0);
  await expect(contents.getByText("Redacted", { exact: true })).toHaveCount(0);
  await expect(exportButton).toBeDisabled();

  // 3. Close from 500 error -> reopen while reload is pending -> stale error does NOT flash; 200 updates counts.
  await page.keyboard.press("Escape");
  await expect(exportPanel).toHaveCount(0);
  await expect(reopenPeek).toBeVisible();

  const thirdHistoryResolved = page.waitForResponse(
    (response) => response.url().includes("/api/audit-engagements/eng-reopen/exports") && response.status() === 200,
  );
  try {
    await reopenPeek.getByRole("button", { name: "Export handoff", exact: true }).click();
    await Promise.all([reopenRecoverStarted, thirdHistoryResolved]);

    await expect(contents.getByRole("status", { name: "Loading package contents" })).toHaveCount(1);
    await expect(contents.getByRole("alert")).toHaveCount(0);
    await expect(contents.getByRole("button", { name: "Retry", exact: true })).toHaveCount(0);
    await expect(contents.getByRole("list", { name: "Package contents" })).toHaveCount(0);
    await expect(exportButton).toBeDisabled();
  } finally {
    releaseReopenRecover();
  }

  await expect(contents.getByRole("alert")).toHaveCount(0);
  const updatedList = contents.getByRole("list", { name: "Package contents" });
  await expect(updatedList.getByRole("listitem")).toHaveCount(2);
  await expectPackageRow(updatedList, "Checks", 1);
  await expectPackageRow(updatedList, "Audit team", 2);
  await expect(updatedList).not.toContainText("External reports");
  await expect(factValue(contents, "Redacted")).toHaveText("0");
  await expect(factValue(contents, "Withheld")).toHaveText("0");
  await expect(exportButton).toBeEnabled();
  expect(reopenDetailCalls).toBe(4);
  expect(exportCalls).toBe(0);

  // 4. Fallback 404 closes the export panel and transitions EngagementPeek cleanly to Engagement unavailable.
  await page.goto("/audit-engagements?peek=eng-missing");
  const missingPeek = page.getByRole("dialog", { name: missingEngagement.title });
  await expect(missingPeek.getByRole("alert")).toBeVisible();
  await missingPeek.getByRole("button", { name: "Export handoff", exact: true }).click();

  await expect(page.getByRole("dialog", { name: "Export handoff package" })).toHaveCount(0);
  const unavailablePeek = page.getByRole("dialog", { name: "Audit engagement" });
  await expect(unavailablePeek.getByRole("heading", { name: "Engagement unavailable" })).toBeVisible();
  await expect(unavailablePeek.getByRole("button", { name: "Export handoff" })).toHaveCount(0);
  expect(missingDetailCalls).toBe(2);
  expect(exportCalls).toBe(0);
});

test("handoff export preview isolates cross-role scope across sign-out/sign-in and mid-session scope mismatch", async ({ page }) => {
  const scopeEngagement = makeEngagement({
    id: "eng-scope",
    title: "Cross-Role Scope Audit",
    activeReviewers: 1,
    removedReviewers: 1,
  });
  const operatorDetail = {
    access: operator,
    engagement: scopeEngagement,
    reviewers: [
      makeReviewer("daniel-okafor", "Daniel Okafor"),
      makeReviewer("mina-kaya", "Mina Kaya", {
        removedAt: "2026-11-15T10:00:00Z",
        removedByDisplayName: ilker.displayName,
      }),
    ],
    selections: buildMixedPreviewSelections(),
    documentVersions: [makeDocumentVersion()],
  };
  const reviewerDetail = {
    access: memberReviewerAccess,
    engagement: {
      ...scopeEngagement,
      activeReviewers: 1,
      removedReviewers: 0,
    },
    reviewers: [makeReviewer("daniel-okafor", "Daniel Okafor")],
    selections: [
      {
        kind: "check" as const,
        checkId: "check-1",
        evidenceRevisionDigest: DIGEST_CHECK_1,
        title: "Production change approval",
      },
    ],
  };

  let currentAccess: WorkspaceAccess | null = operator;
  let forcePeekErrorOnce = false;
  let forceMismatchedFallbackOnce = false;

  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/example/roster", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => {
    const method = route.request().method();
    if (method === "DELETE") {
      currentAccess = null;
      return route.fulfill({ status: 204 });
    }
    if (method === "POST") {
      currentAccess = memberReviewerAccess;
      return route.fulfill({ status: 204 });
    }
    return currentAccess
      ? route.fulfill({ json: currentAccess })
      : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.route("**/api/members*", (route) => {
    if (!currentAccess) return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    return route.fulfill({
      json: {
        access: currentAccess,
        signInMethod: "accessCode",
        nextAfter: null,
        members: [
          memberRow(operator.memberId, ilker.displayName, "ilker@northwind.example", "operator"),
          memberRow(memberReviewerAccess.memberId, daniel.displayName, "daniel@halden.example", "reviewer"),
        ],
      },
    });
  });
  await page.route("**/api/audit-engagements/*/continuity", (route) => {
    if (!currentAccess) return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    return route.fulfill({
      json: {
        access: currentAccess,
        from: "2026-01-01T00:00:00Z",
        until: "2026-12-31T00:00:00Z",
        githubConnected: false,
        uncheckedConnectors: [],
        checks: [],
      },
    });
  });
  await page.route(/\/api\/audit-engagements(?:\?.*)?$/, (route) => {
    if (!currentAccess) return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    return route.fulfill({
      json: {
        access: currentAccess,
        engagements: [currentAccess.role === "operator" ? scopeEngagement : reviewerDetail.engagement],
        nextAfter: null,
      },
    });
  });
  await page.route(/\/api\/audit-engagements\/eng-scope$/, (route) => {
    if (!currentAccess) return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    if (forcePeekErrorOnce) {
      forcePeekErrorOnce = false;
      return route.fulfill({ status: 500, json: { error: "temporary_unavailable" } });
    }
    if (forceMismatchedFallbackOnce) {
      forceMismatchedFallbackOnce = false;
      // Server switched to reviewer while stale UI session still holds operator.
      currentAccess = memberReviewerAccess;
      return route.fulfill({ json: reviewerDetail });
    }
    return route.fulfill({ json: currentAccess.role === "operator" ? operatorDetail : reviewerDetail });
  });
  await page.route(/\/api\/audit-engagements\/eng-scope\/checks\/.+\/revisions\/.+$/, (route) => {
    if (!currentAccess) return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    return route.fulfill({
      json: {
        access: currentAccess,
        evidenceRevisionDigest: DIGEST_CHECK_1,
        captureDigest: null,
        evidence: sampleCheck,
        exception: null,
        coveredBy: null,
      },
    });
  });
  await page.route(/\/api\/audit-engagements\/eng-scope\/feedback(?:\?.*)?$/, (route) => {
    if (!currentAccess) return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    return route.fulfill({ json: { access: currentAccess, entries: [], nextBefore: null } });
  });
  await page.route(/\/api\/audit-engagements\/eng-scope\/exports(?:\?.*)?$/, (route) => {
    if (!currentAccess) return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    return route.fulfill({
      json: {
        access: currentAccess,
        signingConfigured: true,
        signingFingerprint: ACTIVE_FINGERPRINT,
        exports: [],
        nextAfter: null,
      },
    });
  });

  // 1. Operator opens Export handoff and sees Operator counts (including removed reviewer, documents, withheld check).
  await page.goto("/audit-engagements?engagement=eng-scope");
  await expect(page.getByRole("heading", { name: scopeEngagement.title, level: 1 })).toBeVisible();
  await page.getByRole("button", { name: "Export handoff", exact: true }).click();

  const operatorPanel = page.getByRole("dialog", { name: "Export handoff package" });
  const operatorContents = operatorPanel.getByRole("region", { name: "What the package holds" });
  const operatorList = operatorContents.getByRole("list", { name: "Package contents" });
  await expectPackageRow(operatorList, "Checks", 2);
  await expectPackageRow(operatorList, "Document versions", 1);
  await expectPackageRow(operatorList, "Audit team", 2);
  await expect(factValue(operatorContents, "Redacted")).toHaveText("1");
  await expect(factValue(operatorContents, "Withheld")).toHaveText(/^1 \(1 withdrawn\)$/);
  await page.keyboard.press("Escape");
  await expect(operatorPanel).toHaveCount(0);

  // 2. Sign out and sign in as Reviewer within the same SPA session -> zero stale Operator preview data leaks.
  const rail = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  await rail.getByRole("button", { name: /Operator|Ilker Yoru/i }).click();
  await page.getByRole("menuitem", { name: "Sign out", exact: true }).click();
  await expect(page.getByLabel("Access code")).toBeVisible();

  await page.getByLabel("Access code").fill("reviewer-session-code");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: scopeEngagement.title, level: 1 })).toBeVisible();
  await expect(page.getByRole("button", { name: "More engagement actions" })).toHaveCount(0);

  await page.getByRole("button", { name: "Export handoff", exact: true }).click();
  const reviewerPanel = page.getByRole("dialog", { name: "Export handoff package" });
  const reviewerContents = reviewerPanel.getByRole("region", { name: "What the package holds" });
  const reviewerList = reviewerContents.getByRole("list", { name: "Package contents" });
  await expect(reviewerList.getByRole("listitem")).toHaveCount(2);
  await expectPackageRow(reviewerList, "Checks", 1);
  await expectPackageRow(reviewerList, "Audit team", 1);
  await expect(reviewerList).not.toContainText("Document versions");
  await expect(factValue(reviewerContents, "Redacted")).toHaveText("0");
  await expect(factValue(reviewerContents, "Withheld")).toHaveText("0");
  await expect(page.getByRole("main")).not.toContainText("Mina Kaya");

  // 3. Fallback detail query rejects a cross-scope response (ControlScopeError -> re-reads session cleanly).
  currentAccess = operator;
  forcePeekErrorOnce = true;
  forceMismatchedFallbackOnce = true;
  await page.goto("/audit-engagements?peek=eng-scope");
  const peek = page.getByRole("dialog", { name: scopeEngagement.title });
  await expect(peek.getByRole("alert")).toBeVisible();
  await peek.getByRole("button", { name: "Export handoff", exact: true }).click();

  // Scope mismatch triggers auth revalidation and lands cleanly on Reviewer's authorized scope without Operator controls.
  await expect(page.getByRole("heading", { name: scopeEngagement.title, level: 1 })).toBeVisible();
  await expect(page.getByRole("button", { name: "More engagement actions" })).toHaveCount(0);
  await page.getByRole("button", { name: "Export handoff", exact: true }).click();
  const rescopedContents = page.getByRole("dialog", { name: "Export handoff package" })
    .getByRole("region", { name: "What the package holds" });
  await expectPackageRow(rescopedContents.getByRole("list", { name: "Package contents" }), "Checks", 1);
  await expectPackageRow(rescopedContents.getByRole("list", { name: "Package contents" }), "Audit team", 1);
  await expect(factValue(rescopedContents, "Withheld")).toHaveText("0");
});

test("revoke failure keeps alertdialog open with error and Retry, Cancel leaves engagement unchanged, and Retry succeeds", async ({ page }) => {
  const engagement = makeEngagement({
    id: "eng-fail",
    title: "Q4 Failure Recovery Audit",
    activeReviewers: 2,
    removedReviewers: 1,
  });
  const reviewers: EngagementReviewer[] = [
    makeReviewer("priya-shah", "Priya Shah", { lead: true }),
    makeReviewer("daniel-okafor", "Daniel Okafor"),
    makeReviewer("mina-kaya", "Mina Kaya", {
      removedAt: "2026-11-15T10:00:00Z",
      removedByDisplayName: ilker.displayName,
    }),
  ];

  let revokeAttempts = 0;

  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/members*", (route) => route.fulfill({
    json: {
      access: operator,
      signInMethod: "accessCode",
      nextAfter: null,
      members: [memberRow(operator.memberId, ilker.displayName, "ilker@northwind.example", "operator")],
    },
  }));
  await routeContinuity(page, operator);
  await page.route(/\/api\/audit-engagements(?:\?.*)?$/, (route) => route.fulfill({
    json: { access: operator, engagements: [engagement], nextAfter: null },
  }));
  await page.route(/\/api\/audit-engagements\/eng-fail$/, (route) => route.fulfill({
    json: {
      access: operator,
      engagement,
      reviewers,
      selections: [
        { kind: "check", checkId: "check-1", evidenceRevisionDigest: DIGEST_CHECK_1, title: sampleCheck.title },
      ],
    },
  }));
  await page.route(/\/api\/audit-engagements\/eng-fail\/checks\/.+\/revisions\/.+$/, (route) => route.fulfill({
    json: {
      access: operator,
      evidenceRevisionDigest: DIGEST_CHECK_1,
      captureDigest: null,
      evidence: sampleCheck,
      exception: null,
      coveredBy: null,
    },
  }));
  await page.route(/\/api\/audit-engagements\/eng-fail\/feedback(?:\?.*)?$/, (route) => route.fulfill({
    json: { access: operator, entries: [], nextBefore: null },
  }));
  await page.route(/\/api\/audit-engagements\/eng-fail\/revoke$/, (route) => {
    revokeAttempts += 1;
    if (revokeAttempts <= 2) {
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    Object.assign(engagement, {
      state: "access_ended",
      revokedAt: "2026-12-10T15:00:00Z",
      revokedByMemberId: operator.memberId,
      revokedByDisplayName: ilker.displayName,
      revokedBy: ilker,
    });
    return route.fulfill({ json: engagement });
  });

  await page.goto("/audit-engagements?engagement=eng-fail");
  const heading = page.getByRole("heading", { name: engagement.title, level: 1, exact: true });
  await expect(heading).toBeVisible();

  // Attempt 1 fails with 500: alertdialog stays open with failure message & Retry, engagement unchanged.
  await page.getByRole("button", { name: "More engagement actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Revoke engagement", exact: true }).click();

  const dialog = page.getByRole("alertdialog", { name: `Revoke ${engagement.title}?` });
  await expect(dialog).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Cancel", exact: true })).toBeFocused();
  await dialog.getByRole("button", { name: "Revoke engagement", exact: true }).click();

  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText(/could not revoke|nothing was changed|try again/i);
  await expect(dialog.getByRole("button", { name: "Retry", exact: true })).toBeVisible();
  await expect(page.locator("#engagement-detail").getByRole("alert")).toHaveCount(0);
  await expect(page.getByText("Engagement revoked")).toHaveCount(0);
  expect(revokeAttempts).toBe(1);

  // Clicking Cancel after a failure closes the dialog cleanly and leaves the engagement unchanged.
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await expect(page.getByText("Engagement revoked")).toHaveCount(0);
  await expect(page.locator("#engagement-detail").getByRole("alert")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "More engagement actions", exact: true })).toBeVisible();

  // Reopen starts clean (no stale error), fails once more (500), then Retry succeeds (200).
  await page.getByRole("button", { name: "More engagement actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Revoke engagement", exact: true }).click();
  await expect(dialog).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Revoke engagement", exact: true })).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Retry", exact: true })).toHaveCount(0);

  await dialog.getByRole("button", { name: "Revoke engagement", exact: true }).click();
  await expect(dialog).toBeVisible();
  const retryButton = dialog.getByRole("button", { name: "Retry", exact: true });
  await expect(retryButton).toBeVisible();
  expect(revokeAttempts).toBe(2);

  await retryButton.click();
  await expect(dialog).toHaveCount(0);
  expect(revokeAttempts).toBe(3);
  await expect(notifications(page).getByText("Engagement access revoked", { exact: true })).toBeVisible();
  await expect(page.getByText("Engagement revoked", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "More engagement actions" })).toHaveCount(0);

  const revokedFact = factValue(page.getByRole("region", { name: "Engagement details" }), "Revoked");
  await expect(revokedFact).toContainText(ilker.displayName);
  await expect(revokedFact).toContainText("10 Dec 2026, 15:00 UTC");
  await expect(heading).toBeFocused();
});

test("revoke confirmation handles zero active reviewers, single reviewer, 3+ lead-first ordering, and nameless/whitespace reviewers", async ({ page }) => {
  const scenarios: Record<string, { engagement: AuditEngagement; reviewers: EngagementReviewer[] }> = {
    "eng-all-removed": {
      engagement: makeEngagement({
        id: "eng-all-removed",
        title: "All Removed Audit",
        activeReviewers: 0,
        removedReviewers: 2,
      }),
      reviewers: [
        makeReviewer("mina-kaya", "Mina Kaya", {
          removedAt: "2026-11-10T09:00:00Z",
          removedByDisplayName: ilker.displayName,
        }),
        makeReviewer("daniel-okafor", "Daniel Okafor", {
          removedAt: "2026-11-12T09:00:00Z",
          removedByDisplayName: ilker.displayName,
        }),
      ],
    },
    "eng-no-reviewers": {
      engagement: makeEngagement({
        id: "eng-no-reviewers",
        title: "Empty Team Audit",
        activeReviewers: 0,
        removedReviewers: 0,
      }),
      reviewers: [],
    },
    "eng-single": {
      engagement: makeEngagement({
        id: "eng-single",
        title: "Single Reviewer Audit",
        activeReviewers: 1,
        removedReviewers: 1,
      }),
      reviewers: [
        makeReviewer("daniel-okafor", "Daniel Okafor", { lead: true }),
        makeReviewer("mina-kaya", "Mina Kaya", {
          removedAt: "2026-11-10T09:00:00Z",
          removedByDisplayName: ilker.displayName,
        }),
      ],
    },
    "eng-three-lead-last": {
      engagement: makeEngagement({
        id: "eng-three-lead-last",
        title: "Three Reviewer Audit",
        activeReviewers: 3,
        removedReviewers: 1,
      }),
      reviewers: [
        makeReviewer("bora-demir", "Bora Demir"),
        makeReviewer("alex-kim", "Alex Kim"),
        makeReviewer("zara-noor", "Zara Noor", { lead: true }),
        makeReviewer("mina-kaya", "Mina Kaya", {
          removedAt: "2026-11-10T09:00:00Z",
          removedByDisplayName: ilker.displayName,
        }),
      ],
    },
    "eng-nameless": {
      engagement: makeEngagement({
        id: "eng-nameless",
        title: "Nameless Reviewer Audit",
        activeReviewers: 1,
        removedReviewers: 0,
      }),
      reviewers: [
        makeReviewer("rev-7c21a9", null, { lead: true, signedIn: false }),
      ],
    },
    "eng-whitespace-name": {
      engagement: makeEngagement({
        id: "eng-whitespace-name",
        title: "Whitespace Name Audit",
        activeReviewers: 1,
        removedReviewers: 0,
      }),
      reviewers: [
        makeReviewer("rev-9b44e1", "   ", { lead: true, signedIn: false }),
      ],
    },
  };

  let revokeCalls = 0;

  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/members*", (route) => route.fulfill({
    json: {
      access: operator,
      signInMethod: "accessCode",
      nextAfter: null,
      members: [memberRow(operator.memberId, ilker.displayName, "ilker@northwind.example", "operator")],
    },
  }));
  await routeContinuity(page, operator);
  await page.route(/\/api\/audit-engagements(?:\?.*)?$/, (route) => route.fulfill({
    json: {
      access: operator,
      engagements: Object.values(scenarios).map(({ engagement }) => engagement),
      nextAfter: null,
    },
  }));
  await page.route(/\/api\/audit-engagements\/([^/?#]+)$/, (route) => {
    const id = new URL(route.request().url()).pathname.split("/").pop() ?? "";
    const scenario = scenarios[id];
    if (!scenario) return route.fulfill({ status: 404, json: { error: "not_found" } });
    return route.fulfill({
      json: {
        access: operator,
        engagement: scenario.engagement,
        reviewers: scenario.reviewers,
        selections: [],
      },
    });
  });
  await page.route(/\/api\/audit-engagements\/[^/]+\/feedback(?:\?.*)?$/, (route) => route.fulfill({
    json: { access: operator, entries: [], nextBefore: null },
  }));
  await page.route(/\/api\/audit-engagements\/[^/]+\/revoke$/, (route) => {
    revokeCalls += 1;
    return route.fulfill({ status: 500, json: { error: "unexpected_revoke" } });
  });

  // 1. All reviewers already removed -> never names removed reviewers.
  await page.goto("/audit-engagements?engagement=eng-all-removed");
  await page.getByRole("button", { name: "More engagement actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Revoke engagement", exact: true }).click();
  const allRemovedDialog = page.getByRole("alertdialog", { name: "Revoke All Removed Audit?" });
  await expect(allRemovedDialog).toBeVisible();
  await expect(allRemovedDialog).toContainText(/no reviewers/i);
  await expect(allRemovedDialog).not.toContainText("Mina Kaya");
  await expect(allRemovedDialog).not.toContainText("Daniel Okafor");
  await page.keyboard.press("Escape");
  await expect(allRemovedDialog).toHaveCount(0);

  // 2. Zero reviewers invited -> states no reviewers have access.
  await page.goto("/audit-engagements?engagement=eng-no-reviewers");
  await page.getByRole("button", { name: "More engagement actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Revoke engagement", exact: true }).click();
  const emptyTeamDialog = page.getByRole("alertdialog", { name: "Revoke Empty Team Audit?" });
  await expect(emptyTeamDialog).toBeVisible();
  await expect(emptyTeamDialog).toContainText(/no reviewers/i);
  await page.keyboard.press("Escape");
  await expect(emptyTeamDialog).toHaveCount(0);

  // 3. Single active reviewer + 1 removed -> names active reviewer only (never raw member ID).
  await page.goto("/audit-engagements?engagement=eng-single");
  await page.getByRole("button", { name: "More engagement actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Revoke engagement", exact: true }).click();
  const singleDialog = page.getByRole("alertdialog", { name: "Revoke Single Reviewer Audit?" });
  await expect(singleDialog).toBeVisible();
  await expect(singleDialog).toContainText("Daniel Okafor");
  await expect(singleDialog).not.toContainText("Mina Kaya");
  await expect(singleDialog).not.toContainText("daniel-okafor");
  await page.keyboard.press("Escape");
  await expect(singleDialog).toHaveCount(0);

  // 4. Three active reviewers with lead sorting last alphabetically -> lead-first, then alphabetical ("Zara Noor, Alex Kim and Bora Demir").
  await page.goto("/audit-engagements?engagement=eng-three-lead-last");
  await page.getByRole("button", { name: "More engagement actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Revoke engagement", exact: true }).click();
  const threeDialog = page.getByRole("alertdialog", { name: "Revoke Three Reviewer Audit?" });
  await expect(threeDialog).toBeVisible();
  await expect(threeDialog).toContainText("Zara Noor, Alex Kim and Bora Demir");
  await expect(threeDialog).not.toContainText("Mina Kaya");
  await expect(threeDialog).not.toContainText(/bora-demir|alex-kim|zara-noor|mina-kaya/);
  await page.keyboard.press("Escape");
  await expect(threeDialog).toHaveCount(0);

  // 5. Nameless active reviewer -> formatted as "Name not set (rev-7c21a9)", never raw ID alone.
  await page.goto("/audit-engagements?engagement=eng-nameless");
  await page.getByRole("button", { name: "More engagement actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Revoke engagement", exact: true }).click();
  const namelessDialog = page.getByRole("alertdialog", { name: "Revoke Nameless Reviewer Audit?" });
  await expect(namelessDialog).toBeVisible();
  await expect(namelessDialog).toContainText("Name not set (rev-7c21a9)");
  const namelessText = await namelessDialog.innerText();
  expect(namelessText.replaceAll("Name not set (rev-7c21a9)", "")).not.toContain("rev-7c21a9");
  await page.keyboard.press("Escape");
  await expect(namelessDialog).toHaveCount(0);

  // 6. Whitespace-only displayName -> treated as nameless ("Name not set (rev-9b44e1)"), never blank or raw ID alone.
  await page.goto("/audit-engagements?engagement=eng-whitespace-name");
  await page.getByRole("button", { name: "More engagement actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Revoke engagement", exact: true }).click();
  const whitespaceDialog = page.getByRole("alertdialog", { name: "Revoke Whitespace Name Audit?" });
  await expect(whitespaceDialog).toBeVisible();
  await expect(whitespaceDialog).toContainText("Name not set (rev-9b44e1)");
  const whitespaceText = await whitespaceDialog.innerText();
  expect(whitespaceText.replaceAll("Name not set (rev-9b44e1)", "")).not.toContain("rev-9b44e1");
  await page.keyboard.press("Escape");
  await expect(whitespaceDialog).toHaveCount(0);

  expect(revokeCalls).toBe(0);
});

test("reviewer never sees Revoke engagement in DOM and export preview reflects only reviewer-authorized detail", async ({ page }) => {
  const engagement = makeEngagement({
    id: "eng-reviewer-boundary",
    title: "Reviewer Permission Boundary Audit",
    activeReviewers: 2,
    removedReviewers: 0,
  });
  const activeReviewersOnly: EngagementReviewer[] = [
    makeReviewer(leadReviewerAccess.memberId, priya.displayName, { lead: true }),
    makeReviewer(memberReviewerAccess.memberId, daniel.displayName),
  ];
  const reviewerSelections: PinnedSelection[] = [
    {
      kind: "check",
      checkId: "check-1",
      evidenceRevisionDigest: DIGEST_CHECK_1,
      title: "Production change approval",
    },
    {
      kind: "check",
      checkId: "check-2",
      evidenceRevisionDigest: DIGEST_REDACT_CHECK,
      title: "MFA enforcement",
      redacted: true,
      originalDigest: DIGEST_CHECK_2,
      redaction: {
        id: "red-rev-1",
        originalDigest: DIGEST_CHECK_2,
        redactedDigest: DIGEST_REDACT_CHECK,
        redactedFields: ["actor_email"],
        reason: "Mask reviewer email",
        createdAt: "2026-11-20T10:00:00Z",
      },
    },
    {
      kind: "report",
      findingId: "finding-1",
      reportId: "report-1",
      revisionNumber: 1,
      title: "External API penetration test",
    },
  ];

  async function mockForReviewer(targetPage: Page, access: WorkspaceAccess) {
    let exportCalls = 0;
    let revokeCalls = 0;

    await targetPage.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    await targetPage.route("**/api/session", (route) => route.fulfill({ json: access }));
    await routeContinuity(targetPage, access);
    await targetPage.route(/\/api\/audit-engagements(?:\?.*)?$/, (route) => route.fulfill({
      json: { access, engagements: [engagement], nextAfter: null },
    }));
    await targetPage.route(/\/api\/audit-engagements\/eng-reviewer-boundary$/, (route) => route.fulfill({
      json: {
        access,
        engagement,
        reviewers: activeReviewersOnly,
        selections: reviewerSelections,
      },
    }));
    await targetPage.route(/\/api\/audit-engagements\/eng-reviewer-boundary\/checks\/.+\/revisions\/.+$/, (route) => route.fulfill({
      json: {
        access,
        evidenceRevisionDigest: DIGEST_CHECK_1,
        captureDigest: null,
        evidence: sampleCheck,
        exception: null,
        coveredBy: null,
      },
    }));
    await targetPage.route(/\/api\/audit-engagements\/eng-reviewer-boundary\/findings\/.+\/reports\/.+$/, (route) => route.fulfill({
      json: { access, report: sampleReport },
    }));
    await targetPage.route(/\/api\/audit-engagements\/eng-reviewer-boundary\/feedback(?:\?.*)?$/, (route) => route.fulfill({
      json: { access, entries: [], nextBefore: null },
    }));
    await targetPage.route(/\/api\/audit-engagements\/eng-reviewer-boundary\/exports(?:\?.*)?$/, (route) => route.fulfill({
      json: {
        access,
        signingConfigured: true,
        signingFingerprint: ACTIVE_FINGERPRINT,
        exports: [],
        nextAfter: null,
      },
    }));
    await targetPage.route(/\/api\/audit-engagements\/eng-reviewer-boundary\/export$/, (route) => {
      exportCalls += 1;
      return route.fulfill({ status: 403, json: { error: "unexpected_export" } });
    });
    await targetPage.route(/\/api\/audit-engagements\/eng-reviewer-boundary\/revoke$/, (route) => {
      revokeCalls += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });

    return {
      get exportCalls() { return exportCalls; },
      get revokeCalls() { return revokeCalls; },
    };
  }

  // 1. Lead reviewer: More engagement actions exists for Complete engagement, never Revoke engagement.
  const leadCounts = await mockForReviewer(page, leadReviewerAccess);
  await page.goto("/audit-engagements?engagement=eng-reviewer-boundary");
  await expect(page.getByRole("heading", { name: engagement.title, level: 1 })).toBeVisible();
  await expect(page.getByRole("button", { name: "Revoke engagement" })).toHaveCount(0);

  await page.getByRole("button", { name: "More engagement actions", exact: true }).click();
  await expect(page.getByRole("menuitem", { name: "Complete engagement", exact: true })).toBeVisible();
  await expect(page.getByRole("menuitem", { name: "Revoke engagement" })).toHaveCount(0);
  await page.keyboard.press("Escape");

  await page.getByRole("button", { name: "Export handoff", exact: true }).click();
  const leadPanel = page.getByRole("dialog", { name: "Export handoff package" });
  const leadContents = leadPanel.getByRole("region", { name: "What the package holds" });
  const leadList = leadContents.getByRole("list", { name: "Package contents" });
  await expect(leadList.getByRole("listitem")).toHaveCount(3);
  await expectPackageRow(leadList, "Checks", 2);
  await expectPackageRow(leadList, "External reports", 1);
  await expectPackageRow(leadList, "Audit team", 2);
  await expect(factValue(leadContents, "Redacted")).toHaveText("1");
  await expect(factValue(leadContents, "Withheld")).toHaveText("0");
  expect(leadCounts.exportCalls).toBe(0);
  expect(leadCounts.revokeCalls).toBe(0);
  await expectAccessible(page);

  // 2. Non-lead reviewer: neither More engagement actions nor Revoke engagement exists in DOM.
  const memberPage = await page.context().newPage();
  const memberCounts = await mockForReviewer(memberPage, memberReviewerAccess);
  await memberPage.goto("/audit-engagements?engagement=eng-reviewer-boundary");
  await expect(memberPage.getByRole("heading", { name: engagement.title, level: 1 })).toBeVisible();
  await expect(memberPage.getByRole("button", { name: "More engagement actions" })).toHaveCount(0);
  await expect(memberPage.getByRole("button", { name: "Revoke engagement" })).toHaveCount(0);

  await memberPage.getByRole("button", { name: "Export handoff", exact: true }).click();
  const memberContents = memberPage.getByRole("dialog", { name: "Export handoff package" })
    .getByRole("region", { name: "What the package holds" });
  const memberList = memberContents.getByRole("list", { name: "Package contents" });
  await expect(memberList.getByRole("listitem")).toHaveCount(3);
  await expectPackageRow(memberList, "Checks", 2);
  await expectPackageRow(memberList, "External reports", 1);
  await expectPackageRow(memberList, "Audit team", 2);
  await expect(factValue(memberContents, "Redacted")).toHaveText("1");
  await expect(factValue(memberContents, "Withheld")).toHaveText("0");
  expect(memberCounts.exportCalls).toBe(0);
  expect(memberCounts.revokeCalls).toBe(0);
  await memberPage.close();
});
