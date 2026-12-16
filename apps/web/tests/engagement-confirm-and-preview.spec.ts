import { expect, test, type Locator, type Page, type Route } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { releasedTeam } from "./support/auditTeam";
import { makeHandoffPreview, routeHandoffPreview, type HandoffPreviewRouteInput } from "./support/handoffPreview";
import { person } from "./support/people";
import { notifications } from "./support/toast";

type AuditEngagement = components["schemas"]["AuditEngagement"];
type EngagementReviewer = components["schemas"]["EngagementReviewer"];
type HandoffExport = components["schemas"]["HandoffExport"];

const WORKSPACE_ID = "northwind";
const operator: WorkspaceAccess = { workspaceId: WORKSPACE_ID, memberId: "ilker-yoru", role: "operator" };
const reviewerAccess: WorkspaceAccess = { workspaceId: WORKSPACE_ID, memberId: "daniel-okafor", role: "reviewer" };
const ilker = person("ilker-yoru", "Ilker Yoru");

const DIGEST_CHECK_1 = `sha256:${"1a".repeat(32)}`;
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
  observations: [{
    id: "obs-1",
    label: "Independent review",
    detail: "Approved by peer reviewer before merge.",
    recordedAt: "2026-10-12T10:10:00Z",
    source: "GitHub review #101",
  }],
} as const;

const defaultSelection: components["schemas"]["PinnedSelection"] = {
  kind: "check",
  checkId: "check-1",
  evidenceRevisionDigest: DIGEST_CHECK_1,
  title: "Production change approval",
};

const escapeRegExp = (value: string) => value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

function makeEngagement(overrides: Partial<AuditEngagement> = {}): AuditEngagement {
  return {
    id: "eng-1", workspaceId: WORKSPACE_ID, title: "FY2026 SOC 2 Type II", ...releasedTeam,
    assuranceType: "soc2_type2", periodFrom: "2026-01-01", periodUntil: "2026-12-31", periodState: "in_progress",
    accessStartsOn: "2026-11-01", accessEndsOn: "2027-03-31",
    createdByMemberId: operator.memberId, createdBy: ilker, createdByDisplayName: ilker.displayName,
    createdAt: "2026-11-01T09:00:00Z", revokedAt: null, revokedByMemberId: null, revokedBy: null,
    revokedByDisplayName: null, activeReviewers: 2, removedReviewers: 1, reviewItems: 1, itemsToReview: 1,
    ...overrides,
  };
}

function makeReviewer(
  memberId: string,
  displayName: string | null,
  overrides: Partial<EngagementReviewer> = {},
): EngagementReviewer {
  return {
    memberId, displayName, lead: false, invitedAt: "2026-11-01T09:30:00Z",
    invitedByMemberId: operator.memberId, invitedByDisplayName: ilker.displayName,
    removedAt: null, removedByDisplayName: null, signedIn: true,
    ...overrides,
  };
}

type MockEngagementEntry = {
  engagement: AuditEngagement;
  reviewers?: EngagementReviewer[];
  preview?: HandoffPreviewRouteInput;
  exports?: HandoffExport[];
  onDetail?: (route: Route) => void | Promise<void>;
  onExport?: (route: Route) => void | Promise<void>;
  onRevoke?: (route: Route) => void | Promise<void>;
};

async function setupEngagementRoutes(
  page: Page,
  entries: readonly MockEngagementEntry[],
  options: { getAccess?: () => WorkspaceAccess; onSession?: () => void } = {},
) {
  const getAccess = options.getAccess ?? (() => operator);
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => {
    options.onSession?.();
    return route.fulfill({ json: getAccess() });
  });
  await page.route("**/api/members*", (route) => route.fulfill({
    json: { access: getAccess(), signInMethod: "accessCode", nextAfter: null, totals: null, members: [] },
  }));
  await page.route("**/api/audit-engagements/*/continuity", (route) => route.fulfill({
    json: {
      access: getAccess(), from: "2026-01-01T00:00:00Z", until: "2026-07-01T00:00:00Z",
      githubConnected: false, uncheckedConnectors: [], checks: [],
    },
  }));
  await page.route(/\/api\/audit-engagements(?:\?.*)?$/, (route) => route.fulfill({
    json: { access: getAccess(), engagements: entries.map((e) => e.engagement), nextAfter: null },
  }));

  for (const entry of entries) {
    const id = escapeRegExp(entry.engagement.id);
    await page.route(new RegExp(`/api/audit-engagements/${id}$`), (route) => {
      if (entry.onDetail) return entry.onDetail(route);
      return route.fulfill({
        json: {
          access: getAccess(),
          engagement: entry.engagement,
          reviewers: entry.reviewers ?? [],
          selections: [defaultSelection],
          reviewSummary: { accepted: 0, waitingForReview: 1, flagged: 0 },
        },
      });
    });
    await page.route(new RegExp(`/api/audit-engagements/${id}/checks/.+/revisions/.+$`), (route) => route.fulfill({
      json: {
        access: getAccess(), evidenceRevisionDigest: DIGEST_CHECK_1, captureDigest: null,
        evidence: sampleCheck, exception: null, coveredBy: null,
      },
    }));
    await page.route(new RegExp(`/api/audit-engagements/${id}/feedback(?:\\?.*)?$`), (route) => route.fulfill({
      json: { access: getAccess(), entries: [], nextBefore: null },
    }));
    await page.route(new RegExp(`/api/audit-engagements/${id}/exports(?:\\?.*)?$`), (route) => {
      const exportsList = entry.exports ?? [];
      return route.fulfill({
        json: {
          access: getAccess(), signingConfigured: true,
          signingFingerprint: exportsList.length > 0 ? ACTIVE_FINGERPRINT : null,
          exports: exportsList, nextAfter: null,
        },
      });
    });
    await routeHandoffPreview(
      page,
      entry.engagement.id,
      entry.preview ?? (() => makeHandoffPreview(getAccess(), { sections: { checks: 1 } })),
    );
    if (entry.onExport) await page.route(new RegExp(`/api/audit-engagements/${id}/export$`), entry.onExport);
    if (entry.onRevoke) await page.route(new RegExp(`/api/audit-engagements/${id}/revoke$`), entry.onRevoke);
  }
}

const factValue = (container: Locator, label: string): Locator =>
  container.locator("dt", { hasText: new RegExp(`^${escapeRegExp(label)}$`) }).locator("xpath=following-sibling::dd[1]");

const summaryList = (container: Locator): Locator =>
  container.getByRole("list", { name: "Redacted and left-out records" });

const summaryRow = (container: Locator, label: string): Locator =>
  summaryList(container).getByRole("listitem").filter({ hasText: new RegExp(`^${escapeRegExp(label)}`) });

async function expectPackageRow(list: Locator, label: string, count: number) {
  const row = list.getByRole("listitem").filter({ hasText: new RegExp(`^${escapeRegExp(label)}\\s*\\d+$`) });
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
  await expect(page.getByRole("button", { name: "More engagement actions", exact: true })).toBeFocused();
  await page.keyboard.press("Enter");
  const revokeItem = page.getByRole("menuitem", { name: "Revoke engagement", exact: true });
  await expect(revokeItem).toBeVisible();
  for (let step = 0; step < 10; step += 1) {
    if (await revokeItem.evaluate((el) => document.activeElement === el)) break;
    await page.keyboard.press("ArrowDown");
  }
  await expect(revokeItem).toBeFocused();
  await page.keyboard.press("Enter");
}

function readDialogDescription(dialog: Locator): Promise<string> {
  return dialog.evaluate((el) => {
    const id = el.getAttribute("aria-describedby");
    return (id ? document.getElementById(id)?.textContent : el.textContent)?.trim() ?? "";
  });
}

function applyRevoked(engagement: AuditEngagement) {
  Object.assign(engagement, {
    state: "access_ended",
    revokedAt: "2026-12-10T14:25:00Z",
    revokedByMemberId: operator.memberId,
    revokedByDisplayName: ilker.displayName,
    revokedBy: ilker,
  });
}

async function openEngagementDetails(page: Page) {
  await page
    .getByRole("navigation", { name: "Audit engagement sections", exact: true })
    .getByRole("link", { name: "Details", exact: true })
    .click();
}

test(
  "keyboard-only server export preview, Escape focus return, keyboard export, and keyboard revoke with active reviewers and focus return",
  async ({ page }) => {
    const engagement = makeEngagement({ id: "eng-matrix" });
    const pastExports: HandoffExport[] = [];
    let previewCalls = 0;
    let exportCalls = 0;
    let revokeCalls = 0;

    await setupEngagementRoutes(page, [{
      engagement,
      reviewers: [
        makeReviewer("priya-shah", "Priya Shah", { lead: true, signedIn: true }),
        makeReviewer("daniel-okafor", "Daniel Okafor", { signedIn: true }),
        makeReviewer("mina-kaya", "Mina Kaya", { removedAt: "2026-11-15T10:00:00Z", removedByDisplayName: ilker.displayName }),
      ],
      exports: pastExports,
      preview: () => {
        previewCalls += 1;
        return makeHandoffPreview(operator, {
          sections: { checks: 2, reports: 1, documentVersions: 1, githubRepositories: 2, feedback: 3, auditTeam: 3 },
          redacted: 1,
          omitted: { withdrawn: 1, tombstoned: 0 },
        });
      },
      onExport: (route) => {
        exportCalls += 1;
        expect(route.request().postDataJSON()).toEqual({ workspaceId: operator.workspaceId, memberId: operator.memberId });
        pastExports.unshift({
          id: String(exportCalls), exportedAt: "2026-12-10T14:20:00Z", exportedBy: ilker,
          engagementState: "open", packageDigest: DIGEST_EXPORT_MANIFEST, packageSize: 4_096,
          keyFingerprint: ACTIVE_FINGERPRINT,
        });
        return route.fulfill({
          status: 200, contentType: "application/zip",
          headers: { "x-package-digest": DIGEST_EXPORT_MANIFEST }, body: Buffer.from("PK\u0005\u0006"),
        });
      },
      onRevoke: (route) => {
        revokeCalls += 1;
        expect(route.request().postDataJSON()).toEqual({ workspaceId: operator.workspaceId, memberId: operator.memberId });
        applyRevoked(engagement);
        return route.fulfill({ json: engagement });
      },
    }]);

    await page.goto("/audit-engagements?engagement=eng-matrix");
    const heading = page.getByRole("heading", { name: engagement.title, level: 1, exact: true });
    await expect(heading).toBeVisible();
    await expect(heading).toBeFocused();
    await expect(page.getByRole("button", { name: "Revoke engagement" })).toHaveCount(0);

    // Keyboard-only open Export handoff -> GET /export-preview before POST /export.
    const exportHandoffButton = page.getByRole("button", { name: "Export handoff", exact: true });
    await tabToLocator(page, exportHandoffButton, 10);
    await page.keyboard.press("Enter");
    const exportPanel = page.getByRole("dialog", { name: "Export handoff package" });
    const contentsSection = exportPanel.getByRole("region", { name: "What the package holds" });
    const contentsList = contentsSection.getByRole("list", { name: "Package contents" });
    await expect(contentsList.getByRole("listitem")).toHaveCount(6);
    expect(previewCalls).toBe(1);
    expect(exportCalls).toBe(0);
    await expectPackageRow(contentsList, "Checks", 2);
    await expectPackageRow(contentsList, "External reports", 1);
    await expectPackageRow(contentsList, "Document versions", 1);
    await expectPackageRow(contentsList, "GitHub repositories", 2);
    await expectPackageRow(contentsList, "Dispositions and follow-ups", 3);
    await expectPackageRow(contentsList, "Audit team", 3);
    await expectPackageRow(summaryList(contentsSection), "Redacted", 1);
    await expect(summaryRow(contentsSection, "Left out")).toContainText("1 withdrawn");
    await expect(exportPanel.getByText("no certification decision and no audit opinion", { exact: false })).toBeVisible();

    // Escape closes export panel and returns focus to Export handoff.
    await page.keyboard.press("Escape");
    await expect(exportPanel).toHaveCount(0);
    expect(exportCalls).toBe(0);
    await expect(exportHandoffButton).toBeFocused();

    // Keyboard-only reopen and export package.
    await page.keyboard.press("Enter");
    const exportPackageButton = exportPanel.getByRole("button", { name: "Export package", exact: true });
    await expect(exportPackageButton).toBeEnabled();
    await tabToLocator(page, exportPackageButton, 20);
    const [download] = await Promise.all([page.waitForEvent("download"), page.keyboard.press("Enter")]);
    expect(download.suggestedFilename()).toBe("open-compliance-audit-handoff.zip");
    expect(exportCalls).toBe(1);
    await expect(notifications(page).getByText("Package exported", { exact: true })).toBeVisible();
    await expect(exportPanel.getByRole("list", { name: "Past exports" }).getByRole("listitem")).toHaveCount(1);
    await expect(exportPackageButton).toBeEnabled();
    await expect(page.getByRole("tooltip")).toHaveCount(0);

    await page.keyboard.press("Escape");
    await expect(exportPanel).toHaveCount(0);
    await expect(exportHandoffButton).toBeFocused();

    // Keyboard-only More engagement actions -> Revoke engagement (Cancel focused, active signed-in reviewers named).
    const moreButton = page.getByRole("button", { name: "More engagement actions", exact: true });
    // The menu now sits before the primary in the header, so it is one step back from Export handoff.
    await page.keyboard.press("Shift+Tab");
    await expect(moreButton).toBeFocused();
    await openRevokeFromFocusedMoreMenu(page);
    const revokeDialog = page.getByRole("alertdialog", { name: `Revoke ${engagement.title}?` });
    const cancelButton = revokeDialog.getByRole("button", { name: "Cancel", exact: true });
    const confirmRevokeButton = revokeDialog.getByRole("button", { name: "Revoke engagement", exact: true });
    await expect(cancelButton).toBeFocused();
    await expect(confirmRevokeButton).not.toBeFocused();
    await expect(revokeDialog).toContainText("Priya Shah");
    await expect(revokeDialog).toContainText("Daniel Okafor");
    await expect(revokeDialog).not.toContainText("Mina Kaya");
    await expect(revokeDialog).not.toContainText(/priya-shah|daniel-okafor|mina-kaya/);

    // Escape & Cancel return focus to More engagement actions without revoking.
    await page.keyboard.press("Escape");
    await expect(revokeDialog).toHaveCount(0);
    expect(revokeCalls).toBe(0);
    await expect(moreButton).toBeFocused();

    await openRevokeFromFocusedMoreMenu(page);
    await expect(cancelButton).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(revokeDialog).toHaveCount(0);
    expect(revokeCalls).toBe(0);
    await expect(moreButton).toBeFocused();

    // Confirm revoke -> Engagement revoked + <h1> focused, and Revoked actor/UTC time on Details.
    await openRevokeFromFocusedMoreMenu(page);
    await tabToLocator(page, confirmRevokeButton, 5);
    await page.keyboard.press("Enter");
    await expect(revokeDialog).toHaveCount(0);
    expect(revokeCalls).toBe(1);
    await expect(moreButton).toHaveCount(0);
    await expect(page.getByText("Engagement revoked", { exact: true })).toBeVisible();
    await expect(heading).toBeFocused();
    await openEngagementDetails(page);
    const revokedFact = factValue(page.getByRole("region", { name: "Engagement details" }), "Revoked");
    await expect(revokedFact).toContainText(ilker.displayName);
    await expect(revokedFact).toContainText("10 Dec 2026, 14:25 UTC");
  },
);

test("server export preview refreshes on reopen, separates blocking from left-out records, indicates all-left-out, and handles 422 and 500 + Retry", async ({ page }) => {
  const engagement = makeEngagement({
    id: "eng-preview",
    title: "FY2026 Full Scope Audit",
    restrictedExportClasses: ["check_receipts", "document_versions"],
  });

  let mode: "blocked_full" | "unblocked" | "all_left_out" | "too_large" | "fail_then_ok" = "blocked_full";
  let previewCalls = 0;
  let failedOnce = false;

  await setupEngagementRoutes(page, [{
    engagement,
    reviewers: [makeReviewer("priya-shah", "Priya Shah", { lead: true })],
    preview: (route) => {
      previewCalls += 1;
      if (mode === "blocked_full") {
        return route.fulfill({
          json: makeHandoffPreview(operator, {
            restrictedExportClasses: ["check_receipts", "document_versions"],
            sections: {
              checks: 2, reports: 1, documentVersions: 2, manualEvidence: 1, prowlerEvidence: 1,
              policies: 1, policyRosters: 1, risks: 1, riskSnapshots: 1, iso27001Soa: 1,
              applicabilityStatement: 1, githubWindowSample: 1, githubRepositories: 2,
              internalAudits: 1, managementReviews: 1, nonconformities: 1, scopeEntries: 1,
              feedback: 2, auditTeam: 2,
            },
            redacted: 2,
            omitted: { withdrawn: 3, tombstoned: 2 },
            blocking: { awaitingRedaction: 2 },
          }),
        });
      }
      if (mode === "unblocked") {
        return route.fulfill({
          json: makeHandoffPreview(operator, {
            restrictedExportClasses: [],
            sections: { checks: 4, documentVersions: 3, auditTeam: 2 },
            redacted: 4,
            omitted: { withdrawn: 1, tombstoned: 0 },
          }),
        });
      }
      if (mode === "all_left_out") {
        return route.fulfill({ json: makeHandoffPreview(operator, { omitted: { withdrawn: 2, tombstoned: 0 } }) });
      }
      if (mode === "too_large") {
        return route.fulfill({ status: 422, json: { error: "audit_handoff_too_large" } });
      }
      if (!failedOnce) {
        failedOnce = true;
        return route.fulfill({ status: 500, json: { error: "internal_error" } });
      }
      return route.fulfill({ json: makeHandoffPreview(operator, { sections: { checks: 1, auditTeam: 2 } }) });
    },
  }]);

  await page.goto("/audit-engagements?engagement=eng-preview");
  const openExportButton = page.getByRole("button", { name: "Export handoff", exact: true });
  const exportPanel = page.getByRole("dialog", { name: "Export handoff package" });
  const contentsSection = exportPanel.getByRole("region", { name: "What the package holds" });
  const contentsList = contentsSection.getByRole("list", { name: "Package contents" });
  const exportButton = exportPanel.getByRole("button", { name: "Export package", exact: true });

  const reopenWithMode = async (next: typeof mode) => {
    await page.keyboard.press("Escape");
    await expect(exportPanel).toHaveCount(0);
    mode = next;
    await openExportButton.click();
    await expect(exportPanel).toBeVisible();
  };

  // 1. All 19 sections + Left out (3+2=5, excluding blocking) + Blocking warning disabling Export with footer status.
  await openExportButton.click();
  await expect(contentsList.getByRole("listitem")).toHaveCount(19);
  expect(previewCalls).toBe(1);
  await expectPackageRow(contentsList, "Checks", 2);
  await expectPackageRow(contentsList, "GitHub repositories", 2);
  await expectPackageRow(contentsList, "Dispositions and follow-ups", 2);
  await expectPackageRow(summaryList(contentsSection), "Redacted", 2);
  const leftOut = summaryRow(contentsSection, "Left out");
  await expect(leftOut).toContainText("5");
  await expect(leftOut).toContainText("3 withdrawn");
  await expect(leftOut).toContainText("2 removed without a redacted copy");
  await expect(leftOut).not.toContainText("7");
  await expect(leftOut).not.toContainText(/await/i);
  await expect(contentsSection.getByText("Blocking export", { exact: true })).toBeVisible();
  await expect(exportButton).toBeDisabled();
  const footerStatus = exportPanel.getByRole("status").filter({ hasText: /\S/ });
  await expect(footerStatus).toHaveCount(1);
  await expect(footerStatus).toBeVisible();
  await expect(exportPanel.getByRole("region", { name: "Restricted export" })).toBeVisible();

  // 2. Reopen fetches a fresh 2nd preview; unblocked state clears blocking + restrictions and re-enables Export.
  await reopenWithMode("unblocked");
  await expect(contentsList.getByRole("listitem")).toHaveCount(3);
  expect(previewCalls).toBe(2);
  await expectPackageRow(contentsList, "Checks", 4);
  await expectPackageRow(contentsList, "Document versions", 3);
  await expectPackageRow(summaryList(contentsSection), "Redacted", 4);
  await expect(contentsSection.getByText("Blocking export", { exact: true })).toHaveCount(0);
  await expect(footerStatus).toHaveCount(0);
  await expect(exportPanel.getByRole("region", { name: "Restricted export" })).toHaveCount(0);
  await expect(exportButton).toBeEnabled();

  // 3. All-left-out engagement omits Package contents list and renders a visible tag-independent non-empty indicator.
  await reopenWithMode("all_left_out");
  await expect(summaryRow(contentsSection, "Left out")).toContainText("2");
  expect(previewCalls).toBe(3);
  await expect(contentsList).toHaveCount(0);
  await expect.poll(async () => contentsSection.evaluate((section) => {
    const walker = document.createTreeWalker(section, NodeFilter.SHOW_TEXT);
    const texts: string[] = [];
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      const text = node.textContent?.trim() ?? "";
      const parent = node.parentElement;
      if (!text || !parent || parent.closest("h1, h2, h3, h4, h5, h6, dl, ul, ol")) continue;
      if (text.toLowerCase().includes("certification decision")) continue;
      const rect = parent.getBoundingClientRect();
      if (rect.width > 0 && rect.height > 0) texts.push(text);
    }
    return texts.length;
  })).toBeGreaterThan(0);

  // 4. Preview 422 audit_handoff_too_large -> alert without Retry, Export disabled.
  await reopenWithMode("too_large");
  await expect(contentsSection.getByRole("alert")).toBeVisible();
  await expect(contentsSection.getByRole("button", { name: "Retry", exact: true })).toHaveCount(0);
  await expect(exportButton).toBeDisabled();

  // 5. Preview 500 load failure -> alert + Retry, Export disabled, recovers on Retry.
  await reopenWithMode("fail_then_ok");
  await expect(contentsSection.getByRole("alert")).toBeVisible();
  await expect(exportButton).toBeDisabled();
  await contentsSection.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(contentsSection.getByRole("alert")).toHaveCount(0);
  await expectPackageRow(contentsList, "Checks", 1);
  await expectPackageRow(contentsList, "Audit team", 2);
  await expect(exportButton).toBeEnabled();
});

test("revoke guards same-tick double-submit, keeps alertdialog open with role=alert Banner and focus on failure, returns focus on Escape and Cancel, and succeeds on Retry", async ({ page }) => {
  const engagement = makeEngagement({ id: "eng-fail", title: "Q4 Failure Recovery Audit", removedReviewers: 0 });
  let revokeAttempts = 0;
  let shouldSucceed = false;
  let releaseFirstRevoke: (() => void) | null = null;
  const firstRevokeGate = new Promise<void>((resolve) => { releaseFirstRevoke = resolve; });

  await setupEngagementRoutes(page, [{
    engagement,
    reviewers: [
      makeReviewer("priya-shah", "Priya Shah", { lead: true, signedIn: true }),
      makeReviewer("daniel-okafor", "Daniel Okafor", { signedIn: true }),
    ],
    onRevoke: async (route) => {
      revokeAttempts += 1;
      if (revokeAttempts === 1) await firstRevokeGate;
      if (!shouldSucceed) {
        await route.fulfill({ status: 500, json: { error: "internal_error" } });
        return;
      }
      applyRevoked(engagement);
      await route.fulfill({ json: engagement });
    },
  }]);

  await page.goto("/audit-engagements?engagement=eng-fail");
  const heading = page.getByRole("heading", { name: engagement.title, level: 1, exact: true });
  await expect(heading).toBeVisible();
  const moreButton = page.getByRole("button", { name: "More engagement actions", exact: true });
  const revokeDialog = page.getByRole("alertdialog", { name: `Revoke ${engagement.title}?` });
  const confirmButton = revokeDialog.getByRole("button", { name: "Revoke engagement", exact: true });
  const retryButton = revokeDialog.getByRole("button", { name: "Retry", exact: true });

  const openRevoke = async () => {
    await moreButton.click();
    await page.getByRole("menuitem", { name: "Revoke engagement", exact: true }).click();
    await expect(revokeDialog).toBeVisible();
  };

  // 1. Two activations in the same JS tick while gated -> exactly 1 POST /revoke request.
  await openRevoke();
  await tabToLocator(page, confirmButton, 5);
  await confirmButton.evaluate((el) => {
    (el as HTMLElement).click();
    (el as HTMLElement).click();
  });
  await expect.poll(() => revokeAttempts).toBe(1);
  await page.evaluate(() => new Promise((resolve) => setTimeout(resolve, 40)));
  expect(revokeAttempts).toBe(1);

  // 2. First attempt fails 500 -> alertdialog stays open with role="alert" Banner, Retry, focus inside dialog, 0 detail alerts.
  releaseFirstRevoke!();
  await expect(revokeDialog).toBeVisible();
  await expect(revokeDialog.getByRole("alert")).toBeVisible();
  await expect(page.locator("#engagement-detail").getByRole("alert")).toHaveCount(0);
  await expect(retryButton).toBeEnabled();
  await expect(revokeDialog.locator(":focus")).toHaveCount(1);

  // 3. Escape after failure closes dialog with no change and returns focus to More engagement actions.
  await page.keyboard.press("Escape");
  await expect(revokeDialog).toHaveCount(0);
  await expect(page.getByText("Engagement revoked")).toHaveCount(0);
  await expect(moreButton).toBeFocused();

  // 4. Reopen resets error -> fail 500 -> Cancel closes with no change and returns focus to More engagement actions.
  await openRevoke();
  await expect(revokeDialog.getByRole("alert")).toHaveCount(0);
  await expect(confirmButton).toBeVisible();
  await confirmButton.click();
  await expect(revokeDialog.getByRole("alert")).toBeVisible();
  await revokeDialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(revokeDialog).toHaveCount(0);
  await expect(page.getByText("Engagement revoked")).toHaveCount(0);
  await expect(moreButton).toBeFocused();

  // 5. Reopen -> fail 500 -> Retry succeeds -> closes, focuses <h1>, and shows revoked actor/UTC time on Details.
  await openRevoke();
  await confirmButton.click();
  await expect(revokeDialog.getByRole("alert")).toBeVisible();
  shouldSucceed = true;
  await retryButton.click();
  await expect(revokeDialog).toHaveCount(0);
  await expect(page.getByText("Engagement revoked", { exact: true })).toBeVisible();
  await expect(heading).toBeFocused();
  await openEngagementDetails(page);
  const revokedFact = factValue(page.getByRole("region", { name: "Engagement details" }), "Revoked");
  await expect(revokedFact).toContainText(ilker.displayName);
  await expect(revokedFact).toContainText("10 Dec 2026, 14:25 UTC");
});

test("revoke confirmation distinguishes signed-in vs invited-only reviewers, lead-first ordering, nameless reviewers, all non-open states, and hides revoke when already revoked", async ({ page }) => {
  const removedMina = makeReviewer("mina-kaya", "Mina Kaya", {
    removedAt: "2026-11-15T10:00:00Z", removedByDisplayName: ilker.displayName,
  });
  const entries: MockEngagementEntry[] = [
    {
      engagement: makeEngagement({ id: "eng-signed", title: "Signed-in Audit" }),
      reviewers: [
        makeReviewer("daniel-okafor", "Daniel Okafor", { signedIn: true }),
        makeReviewer("zara-patel", "Zara Patel", { lead: true, signedIn: true }),
        removedMina,
      ],
    },
    {
      engagement: makeEngagement({ id: "eng-invited", title: "Invited-only Audit", activeReviewers: 3 }),
      reviewers: [
        makeReviewer("nameless-1", null, { signedIn: false }),
        makeReviewer("blank-2", "   ", { signedIn: false }),
        makeReviewer("priya-shah", "Priya Shah", { lead: true, signedIn: false }),
        { ...removedMina, signedIn: false },
      ],
    },
    {
      engagement: makeEngagement({ id: "eng-mixed", title: "Mixed Access Audit", removedReviewers: 0 }),
      reviewers: [
        makeReviewer("daniel-okafor", "Daniel Okafor", { signedIn: true }),
        makeReviewer("priya-shah", "Priya Shah", { lead: true, signedIn: false }),
      ],
    },
    {
      engagement: makeEngagement({ id: "eng-empty", title: "Zero Active Audit", activeReviewers: 0 }),
      reviewers: [removedMina],
    },
    {
      engagement: makeEngagement({ id: "eng-draft", title: "Draft Audit", state: "draft", releasedAt: null, activeReviewers: 1, removedReviewers: 0 }),
      reviewers: [makeReviewer("daniel-okafor", "Daniel Okafor", { signedIn: false })],
    },
    {
      engagement: makeEngagement({ id: "eng-scheduled", title: "Scheduled Audit", state: "access_scheduled", accessStartsOn: "2027-01-15", activeReviewers: 1, removedReviewers: 0 }),
      reviewers: [makeReviewer("daniel-okafor", "Daniel Okafor", { signedIn: false })],
    },
    {
      engagement: makeEngagement({ id: "eng-completed", title: "Completed Audit", state: "completed", completedAt: "2026-12-01T12:00:00Z", completedByMemberId: operator.memberId, activeReviewers: 1, removedReviewers: 0 }),
      reviewers: [makeReviewer("daniel-okafor", "Daniel Okafor", { signedIn: true })],
    },
    {
      engagement: makeEngagement({ id: "eng-ended", title: "Access Ended Audit", state: "access_ended", accessEndsOn: "2026-11-15", activeReviewers: 1, removedReviewers: 0 }),
      reviewers: [makeReviewer("daniel-okafor", "Daniel Okafor", { signedIn: true })],
    },
    {
      engagement: makeEngagement({ id: "eng-removed", title: "Removed Audit", state: "reviewer_removed", activeReviewers: 0 }),
      reviewers: [removedMina],
    },
    {
      engagement: makeEngagement({
        id: "eng-revoked", title: "Revoked Audit", state: "access_ended",
        revokedAt: "2026-12-01T10:00:00Z", revokedByMemberId: operator.memberId,
        revokedByDisplayName: ilker.displayName, revokedBy: ilker,
      }),
      reviewers: [],
    },
  ];
  await setupEngagementRoutes(page, entries);

  const inspectRevokeCopy = async (id: string, title: string): Promise<string> => {
    await page.goto(`/audit-engagements?engagement=${id}`);
    await expect(page.getByRole("heading", { name: title, level: 1, exact: true })).toBeVisible();
    await page.getByRole("button", { name: "More engagement actions", exact: true }).click();
    await page.getByRole("menuitem", { name: "Revoke engagement", exact: true }).click();
    const dialog = page.getByRole("alertdialog", { name: `Revoke ${title}?` });
    await expect(dialog).toBeVisible();
    const description = await readDialogDescription(dialog);
    await page.keyboard.press("Escape");
    await expect(dialog).toHaveCount(0);
    return description;
  };

  // Signed-in: lead-first ordering, removed excluded, no raw IDs.
  const signedCopy = await inspectRevokeCopy("eng-signed", "Signed-in Audit");
  expect(signedCopy).toContain("Zara Patel");
  expect(signedCopy).toContain("Daniel Okafor");
  expect(signedCopy.indexOf("Zara Patel")).toBeLessThan(signedCopy.indexOf("Daniel Okafor"));
  expect(signedCopy).not.toContain("Mina Kaya");
  expect(signedCopy).not.toMatch(/zara-patel|daniel-okafor|mina-kaya/);
  expect(signedCopy).toMatch(/\blose\b.*access/i);

  // Invited-only + nameless/whitespace: lead-first alphabetical, Name not set (<id>) with no raw ID leak, no access-loss claim.
  const invitedCopy = await inspectRevokeCopy("eng-invited", "Invited-only Audit");
  expect(invitedCopy).toContain("Priya Shah");
  expect(invitedCopy).toContain("Name not set (blank-2)");
  expect(invitedCopy).toContain("Name not set (nameless-1)");
  expect(invitedCopy.indexOf("Priya Shah")).toBeLessThan(invitedCopy.indexOf("Name not set (blank-2)"));
  expect(invitedCopy.indexOf("Name not set (blank-2)")).toBeLessThan(invitedCopy.indexOf("Name not set (nameless-1)"));
  expect(invitedCopy).not.toContain("Mina Kaya");
  expect(invitedCopy.replaceAll("Name not set (blank-2)", "").replaceAll("Name not set (nameless-1)", ""))
    .not.toMatch(/priya-shah|blank-2|nameless-1|mina-kaya/);
  expect(invitedCopy).not.toBe(signedCopy);
  expect(invitedCopy).not.toMatch(/\bloses? access\b/i);
  expect(invitedCopy).toMatch(/invitation/i);

  // Mixed signed-in + invited-only reflects both immediate access loss and cancelled pending invitation.
  const mixedCopy = await inspectRevokeCopy("eng-mixed", "Mixed Access Audit");
  expect(mixedCopy).toContain("Daniel Okafor");
  expect(mixedCopy).toContain("Priya Shah");
  expect(mixedCopy).not.toBe(signedCopy);
  expect(mixedCopy).not.toBe(invitedCopy);
  expect(mixedCopy).toMatch(/\bloses? access\b/i);
  expect(mixedCopy).toMatch(/invitation/i);

  // Zero active reviewers and all 5 non-open states show distinct 1-sentence consequences without active access-loss claims.
  const zeroActiveCopy = await inspectRevokeCopy("eng-empty", "Zero Active Audit");
  expect(zeroActiveCopy).not.toContain("Mina Kaya");
  expect(zeroActiveCopy).not.toMatch(/\bloses? access\b/i);

  const draftCopy = await inspectRevokeCopy("eng-draft", "Draft Audit");
  const scheduledCopy = await inspectRevokeCopy("eng-scheduled", "Scheduled Audit");
  const completedCopy = await inspectRevokeCopy("eng-completed", "Completed Audit");
  const endedCopy = await inspectRevokeCopy("eng-ended", "Access Ended Audit");
  const removedStateCopy = await inspectRevokeCopy("eng-removed", "Removed Audit");

  expect(draftCopy).toContain("Daniel Okafor");
  expect(scheduledCopy).toContain("Daniel Okafor");
  expect(removedStateCopy).not.toContain("Mina Kaya");
  const nonOpenCopies = [draftCopy, scheduledCopy, completedCopy, endedCopy, removedStateCopy];
  for (const copy of nonOpenCopies) {
    expect(copy.length).toBeGreaterThan(0);
    expect(copy).not.toMatch(/\bloses? access now\b/i);
    expect(copy.split(".").filter((part) => part.trim().length > 0)).toHaveLength(1);
  }
  expect(new Set(nonOpenCopies).size).toBe(nonOpenCopies.length);
  expect(removedStateCopy).toBe(zeroActiveCopy);

  // Already revoked hides Revoke engagement.
  await page.goto("/audit-engagements?engagement=eng-revoked");
  await expect(page.getByRole("heading", { name: "Revoked Audit", level: 1, exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "More engagement actions" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Revoke engagement" })).toHaveCount(0);
});

test("Export handoff chosen from the More menu of a draft engagement returns focus to that menu when the panel closes", { tag: "@narrow" }, async ({ page }) => {
  await setupEngagementRoutes(page, [{
    engagement: makeEngagement({ id: "eng-draft", title: "Draft Audit", state: "draft", releasedAt: null, activeReviewers: 1, removedReviewers: 0 }),
    reviewers: [makeReviewer("daniel-okafor", "Daniel Okafor", { signedIn: false })],
  }]);
  await page.goto("/audit-engagements?engagement=eng-draft");
  await expect(page.getByRole("heading", { name: "Draft Audit", level: 1, exact: true })).toBeVisible();
  const more = page.getByRole("button", { name: "More engagement actions", exact: true });
  const exportButton = page.getByRole("button", { name: "Export handoff", exact: true });
  const folded = (page.viewportSize()?.width ?? 1440) < 640;
  if (folded) {
    await expect(exportButton, "Export handoff is a menu item below 640 px").toHaveCount(0);
    await more.click();
    await page.getByRole("menuitem", { name: "Export handoff", exact: true }).click();
  } else {
    await exportButton.click();
  }
  const exportPanel = page.getByRole("dialog", { name: "Export handoff package" });
  await expect(exportPanel).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(exportPanel).toHaveCount(0);
  await expect(folded ? more : exportButton).toBeFocused();
});

test("EngagementPeek loads fresh server preview without detail pass-through, enforces session scope isolation, and renders reviewer-scoped server preview", async ({ page }) => {
  const engagement = makeEngagement({ id: "eng-peek", title: "Peek Preview Audit", activeReviewers: 1 });
  let currentAccess: WorkspaceAccess = operator;
  let sessionCalls = 0;
  let previewCalls = 0;
  let failDetail = true;
  let switchScopeOnNextPreview = false;

  await setupEngagementRoutes(
    page,
    [{
      engagement,
      reviewers: [makeReviewer("daniel-okafor", "Daniel Okafor", { lead: true, signedIn: true })],
      onDetail: (route) => {
        if (failDetail) return route.fulfill({ status: 500, json: { error: "temporary_unavailable" } });
        return route.fulfill({
          json: {
            access: currentAccess, engagement,
            reviewers: [makeReviewer("daniel-okafor", "Daniel Okafor", { lead: true, signedIn: true })],
            selections: [defaultSelection], reviewSummary: { accepted: 0, waitingForReview: 1, flagged: 0 },
          },
        });
      },
      preview: (route) => {
        previewCalls += 1;
        if (switchScopeOnNextPreview) {
          switchScopeOnNextPreview = false;
          currentAccess = reviewerAccess;
          failDetail = false;
          return route.fulfill({ json: makeHandoffPreview(reviewerAccess, { sections: { checks: 1, auditTeam: 1 } }) });
        }
        return route.fulfill({
          json: currentAccess.role === "operator"
            ? makeHandoffPreview(operator, {
              sections: { checks: 2, documentVersions: 1, feedback: 1, auditTeam: 2 },
              redacted: 1, omitted: { withdrawn: 1, tombstoned: 0 },
            })
            : makeHandoffPreview(reviewerAccess, { sections: { checks: 1, auditTeam: 1 } }),
        });
      },
    }],
    { getAccess: () => currentAccess, onSession: () => { sessionCalls += 1; } },
  );

  // 1. Peek detail fails 500 -> Export handoff still loads fresh server preview without detail pass-through.
  await page.goto("/audit-engagements?peek=eng-peek");
  const peek = page.getByRole("dialog", { name: engagement.title });
  await expect(peek.getByRole("alert")).toBeVisible();
  await peek.getByRole("button", { name: "Export handoff", exact: true }).click();
  const exportPanel = page.getByRole("dialog", { name: "Export handoff package" });
  const contentsSection = exportPanel.getByRole("region", { name: "What the package holds" });
  const contentsList = contentsSection.getByRole("list", { name: "Package contents" });
  await expectPackageRow(contentsList, "Checks", 2);
  await expectPackageRow(contentsList, "Document versions", 1);
  await expectPackageRow(contentsList, "Dispositions and follow-ups", 1);
  await expectPackageRow(contentsList, "Audit team", 2);
  await expectPackageRow(summaryList(contentsSection), "Redacted", 1);
  await expect(summaryRow(contentsSection, "Left out")).toContainText("1 withdrawn");
  expect(previewCalls).toBe(1);

  await page.keyboard.press("Escape");
  await expect(exportPanel).toHaveCount(0);
  await expect(peek).toBeVisible();

  // 2. Scope-mismatched /export-preview triggers ControlScopeError -> auth revalidation into reviewer scope.
  const sessionsBeforeMismatch = sessionCalls;
  switchScopeOnNextPreview = true;
  await peek.getByRole("button", { name: "Export handoff", exact: true }).click();
  await expect.poll(() => sessionCalls).toBeGreaterThan(sessionsBeforeMismatch);
  await page.getByRole("link", { name: engagement.title, exact: true }).click();
  await expect(page.getByRole("heading", { name: engagement.title, level: 1, exact: true })).toBeVisible();

  // 3. Reviewer opens Export handoff -> displays reviewer-scoped server preview (auditTeam: 1).
  await page.getByRole("button", { name: "Export handoff", exact: true }).click();
  const reviewerContents = page.getByRole("dialog", { name: "Export handoff package" })
    .getByRole("region", { name: "What the package holds" });
  const reviewerList = reviewerContents.getByRole("list", { name: "Package contents" });
  await expect(reviewerList.getByRole("listitem")).toHaveCount(2);
  await expectPackageRow(reviewerList, "Checks", 1);
  await expectPackageRow(reviewerList, "Audit team", 1);
  await expect(reviewerList).not.toContainText("Document versions");
  await expectPackageRow(summaryList(reviewerContents), "Redacted", 0);
  await expectPackageRow(summaryList(reviewerContents), "Left out", 0);
});

test("a completed engagement names the operator who closed it as You, like Created by", async ({ page }) => {
  await setupEngagementRoutes(page, [{
    engagement: makeEngagement({
      id: "eng-closed", title: "Closed Audit", state: "completed",
      completedAt: "2026-12-01T12:00:00Z", completedByMemberId: operator.memberId, completedBy: ilker,
    }),
    reviewers: [makeReviewer("daniel-okafor", "Daniel Okafor")],
  }]);
  await page.goto("/audit-engagements?engagement=eng-closed");
  await expect(page.getByRole("heading", { name: "Closed Audit", level: 1, exact: true })).toBeVisible();
  await openEngagementDetails(page);
  const details = page.getByRole("region", { name: "Engagement details" });
  await expect(factValue(details, "Created by")).toContainText("You");
  await expect(factValue(details, "Closed")).toContainText(ilker.displayName);
  await expect(factValue(details, "Closed")).toContainText("You");
});
