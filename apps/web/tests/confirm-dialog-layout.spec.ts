import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { waitForFiniteAnimations } from "./support/animations";
import { releasedTeam } from "./support/auditTeam";
import { makeHandoffPreview, routeHandoffPreview } from "./support/handoffPreview";
import { person } from "./support/people";

type ApiTokenRow = components["schemas"]["ApiTokenRow"];
type AuditEngagement = components["schemas"]["AuditEngagement"];
type EngagementReviewer = components["schemas"]["EngagementReviewer"];

const WORKSPACE_ID = "confirm-dialog-fixture";
const operator: WorkspaceAccess = { workspaceId: WORKSPACE_ID, memberId: "priya-shah", role: "operator" };
const priya = person("priya-shah", "Priya Shah");
const expiry = { defaultExpiresOn: "2027-01-05", earliestExpiresOn: "2026-12-07", latestExpiresOn: "2027-12-07" };

const SHORT_TOKEN_NAME = "Nightly export";
const UNBROKEN_TOKEN_NAME = "production_eu_west_1_customer_audit_evidence_export_token_2026_q4";
const LONG_ENGAGEMENT_TITLE = "Example change approval review (synthetic)";

const tokenRows: ApiTokenRow[] = [
  {
    id: "7",
    name: SHORT_TOKEN_NAME,
    scopes: ["read_status"],
    customRules: [],
    controls: [],
    evidenceRequests: [],
    hint: "oct_1a2b3c4d5e6f7081",
    state: "active",
    createdBy: priya,
    createdAt: "2026-12-01T09:00:00Z",
    expiresAt: "2027-01-01T00:00:00Z",
    lastUsedAt: "2026-12-05T08:30:00Z",
    revokedAt: null,
    revokedBy: null,
  },
  {
    id: "8",
    name: UNBROKEN_TOKEN_NAME,
    scopes: ["read_status"],
    customRules: [],
    controls: [],
    evidenceRequests: [],
    hint: "oct_2b3c4d5e6f708192",
    state: "active",
    createdBy: priya,
    createdAt: "2026-12-02T09:00:00Z",
    expiresAt: "2027-01-01T00:00:00Z",
    lastUsedAt: null,
    revokedAt: null,
    revokedBy: null,
  },
];

const longEngagement: AuditEngagement = {
  id: "eng-long-title",
  workspaceId: WORKSPACE_ID,
  title: LONG_ENGAGEMENT_TITLE,
  ...releasedTeam,
  assuranceType: "soc2_type2",
  periodFrom: "2026-01-01",
  periodUntil: "2026-12-31",
  periodState: "in_progress",
  accessStartsOn: "2026-11-01",
  accessEndsOn: "2027-03-31",
  createdByMemberId: operator.memberId,
  createdBy: priya,
  createdByDisplayName: priya.displayName,
  createdAt: "2026-11-01T09:00:00Z",
  revokedAt: null,
  revokedByMemberId: null,
  revokedBy: null,
  revokedByDisplayName: null,
  activeReviewers: 1,
  removedReviewers: 0,
  reviewItems: 0,
  itemsToReview: 0,
};

const activeReviewer: EngagementReviewer = {
  memberId: "daniel-okafor",
  displayName: "Daniel Okafor",
  lead: true,
  invitedAt: "2026-11-01T09:30:00Z",
  invitedByMemberId: operator.memberId,
  invitedByDisplayName: priya.displayName,
  removedAt: null,
  removedByDisplayName: null,
  signedIn: true,
};

async function setupRoutes(page: Page) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/members*", (route) => route.fulfill({
    json: { access: operator, signInMethod: "accessCode", nextAfter: null, members: [] },
  }));
  await page.route(/\/api\/api-tokens(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, tokens: tokenRows, nextAfter: null, expiry, requestsPerMinute: 60 },
  }));
  await page.route(/\/api\/audit-engagements(?:\?.*)?$/, (route) => route.fulfill({
    json: { access: operator, engagements: [longEngagement], nextAfter: null },
  }));
  await page.route(/\/api\/audit-engagements\/eng-long-title$/, (route) => route.fulfill({
    json: {
      access: operator,
      engagement: longEngagement,
      reviewers: [activeReviewer],
      selections: [],
      reviewSummary: { accepted: 0, waitingForReview: 0, flagged: 0 },
    },
  }));
  await page.route(/\/api\/audit-engagements\/eng-long-title\/continuity/, (route) => route.fulfill({
    json: {
      access: operator,
      from: "2026-01-01T00:00:00Z",
      until: "2026-07-01T00:00:00Z",
      githubConnected: false,
      uncheckedConnectors: [],
      checks: [],
    },
  }));
  await page.route(/\/api\/audit-engagements\/eng-long-title\/feedback(?:\?.*)?$/, (route) => route.fulfill({
    json: { access: operator, entries: [], nextBefore: null },
  }));
  await page.route(/\/api\/audit-engagements\/eng-long-title\/exports(?:\?.*)?$/, (route) => route.fulfill({
    json: { access: operator, signingConfigured: true, signingFingerprint: null, exports: [], nextAfter: null },
  }));
  await routeHandoffPreview(page, longEngagement.id, () => makeHandoffPreview(operator, {}));
}

type ExpectConfirmDialogOptions = {
  expectMultiLineTitle?: boolean;
};

async function expectConfirmDialogSeparated(
  page: Page,
  dialog: Locator,
  options: ExpectConfirmDialogOptions = {},
) {
  await expect(dialog).toBeVisible();
  await waitForFiniteAnimations(page);

  const metrics = await dialog.evaluate((el) => {
    const titleId = el.getAttribute("aria-labelledby");
    const descId = el.getAttribute("aria-describedby");
    const titleEl = titleId ? document.getElementById(titleId) : null;
    const descEl = descId ? document.getElementById(descId) : null;
    const buttonTops = [...el.querySelectorAll("button")]
      .map((button) => button.getBoundingClientRect())
      .filter((rect) => rect.width > 0 && rect.height > 0)
      .map((rect) => rect.top);
    const topButtonY = buttonTops.length > 0 ? Math.min(...buttonTops) : Number.NaN;

    const probe = document.createElement("div");
    probe.style.position = "fixed";
    probe.style.visibility = "hidden";
    probe.style.height = "var(--spacing-3)";
    el.appendChild(probe);
    const spacingTokenPx = probe.getBoundingClientRect().height;
    probe.remove();

    function measureTextRange(element: HTMLElement) {
      const range = document.createRange();
      range.selectNodeContents(element);
      const boundingRect = range.getBoundingClientRect();
      const lineBands: Array<{ top: number; bottom: number }> = [];
      for (const rect of [...range.getClientRects()]) {
        if (rect.width <= 0.5 || rect.height <= 0.5) continue;
        const band = lineBands.find((existing) => {
          const tolerance = Math.max(2, Math.min(existing.bottom - existing.top, rect.height) * 0.5);
          return Math.abs(existing.top - rect.top) <= tolerance;
        });
        if (band) {
          band.top = Math.min(band.top, rect.top);
          band.bottom = Math.max(band.bottom, rect.bottom);
        } else {
          lineBands.push({ top: rect.top, bottom: rect.bottom });
        }
      }
      const computed = getComputedStyle(element);
      const clipsVertical = computed.overflowY === "hidden" || computed.overflowY === "clip";
      return {
        left: boundingRect.left,
        right: boundingRect.right,
        top: boundingRect.top,
        bottom: boundingRect.bottom,
        width: boundingRect.width,
        lineCount: lineBands.length,
        overflowX: element.scrollWidth - element.clientWidth,
        overflowYClipped: clipsVertical ? element.scrollHeight - element.clientHeight : 0,
      };
    }

    function collectContainerChain(startEl: HTMLElement, stopEl: Element) {
      const containers: Array<{ label: string; overflowX: number; scrollWidth: number; clientWidth: number }> = [];
      let current: Element | null = startEl;
      let depth = 0;
      let reachedDialog = false;
      while (current) {
        const tag = current.tagName.toLowerCase();
        const role = current.getAttribute("role");
        const label = `${tag}${role ? `[role=${role}]` : ""}[depth=${depth}]`;
        containers.push({
          label,
          overflowX: current.scrollWidth - current.clientWidth,
          scrollWidth: current.scrollWidth,
          clientWidth: current.clientWidth,
        });
        if (current === stopEl) {
          reachedDialog = true;
          break;
        }
        current = current.parentElement;
        depth += 1;
      }
      return { containers, reachedDialog };
    }

    const dialogRect = el.getBoundingClientRect();
    const titleRect = titleEl?.getBoundingClientRect() ?? null;
    const descRect = descEl?.getBoundingClientRect() ?? null;
    const titleText = titleEl ? measureTextRange(titleEl) : null;
    const descText = descEl ? measureTextRange(descEl) : null;
    const titleChain = titleEl ? collectContainerChain(titleEl, el) : null;
    const descChain = descEl ? collectContainerChain(descEl, el) : null;
    return {
      hasTitle: Boolean(titleEl),
      hasDesc: Boolean(descEl),
      buttonCount: buttonTops.length,
      spacingTokenPx,
      dialogRect: {
        left: dialogRect.left,
        right: dialogRect.right,
        width: dialogRect.width,
      },
      titleRect: titleRect
        ? {
            left: titleRect.left,
            right: titleRect.right,
            top: titleRect.top,
            bottom: titleRect.bottom,
            height: titleRect.height,
          }
        : null,
      descRect: descRect
        ? {
            left: descRect.left,
            right: descRect.right,
            top: descRect.top,
            bottom: descRect.bottom,
            height: descRect.height,
          }
        : null,
      titleText,
      descText,
      titleContainers: titleChain?.containers ?? [],
      titleInsideDialog: titleChain?.reachedDialog ?? false,
      descContainers: descChain?.containers ?? [],
      descInsideDialog: descChain?.reachedDialog ?? false,
      topButtonY,
      dialogOverflowX: el.scrollWidth - el.clientWidth,
      docOverflowX: document.documentElement.scrollWidth - document.documentElement.clientWidth,
      viewportWidth: window.innerWidth,
    };
  });

  expect(metrics.hasTitle, "confirm dialog must link its title via aria-labelledby").toBe(true);
  expect(metrics.hasDesc, "confirm dialog must link its description via aria-describedby").toBe(true);
  expect(metrics.titleInsideDialog, "confirm dialog title must live inside the dialog").toBe(true);
  expect(metrics.descInsideDialog, "confirm dialog description must live inside the dialog").toBe(true);
  expect(metrics.spacingTokenPx, "Astryx --spacing-3 token must resolve to a positive gap").toBeGreaterThan(0);

  const titleToDescGap = metrics.descRect!.top - metrics.titleRect!.bottom;
  expect(
    titleToDescGap,
    `confirm dialog title and description must be separated by at least the --spacing-3 token (${metrics.spacingTokenPx}px)`,
  ).toBeGreaterThanOrEqual(metrics.spacingTokenPx - 1);

  expect(
    metrics.buttonCount,
    "confirm dialog must render cancel and confirm footer buttons",
  ).toBeGreaterThanOrEqual(2);
  expect(
    Number.isFinite(metrics.topButtonY),
    "confirm dialog footer button position must be finite",
  ).toBe(true);
  expect(
    metrics.topButtonY - metrics.descRect!.bottom,
    "confirm dialog footer buttons must sit below the description",
  ).toBeGreaterThan(0);

  expect(metrics.titleText!.width, "confirm dialog title text must render with positive width").toBeGreaterThan(0);
  expect(metrics.titleText!.lineCount, "confirm dialog title text must render on at least one line").toBeGreaterThanOrEqual(1);
  if (options.expectMultiLineTitle) {
    expect(
      metrics.titleText!.lineCount,
      "long confirm dialog title must wrap onto more than one line",
    ).toBeGreaterThanOrEqual(2);
  }
  expect(
    metrics.titleText!.left,
    "confirm dialog title text must stay within the heading's left edge",
  ).toBeGreaterThanOrEqual(metrics.titleRect!.left - 1);
  expect(
    metrics.titleText!.right,
    "confirm dialog title text must stay within the heading's right edge without overflowing or clipping",
  ).toBeLessThanOrEqual(metrics.titleRect!.right + 1);
  expect(
    metrics.titleText!.overflowX,
    "confirm dialog title element must not overflow horizontally",
  ).toBeLessThanOrEqual(1);
  expect(
    metrics.titleText!.overflowYClipped,
    "confirm dialog title element must not be clipped vertically",
  ).toBeLessThanOrEqual(1);

  expect(metrics.descText!.width, "confirm dialog description text must render with positive width").toBeGreaterThan(0);
  expect(
    metrics.descText!.left,
    "confirm dialog description text must stay within the description's left edge",
  ).toBeGreaterThanOrEqual(metrics.descRect!.left - 1);
  expect(
    metrics.descText!.right,
    "confirm dialog description text must stay within the description's right edge",
  ).toBeLessThanOrEqual(metrics.descRect!.right + 1);
  expect(
    metrics.descText!.overflowX,
    "confirm dialog description element must not overflow horizontally",
  ).toBeLessThanOrEqual(1);
  expect(
    metrics.descText!.overflowYClipped,
    "confirm dialog description element must not be clipped vertically",
  ).toBeLessThanOrEqual(1);

  for (const container of metrics.titleContainers) {
    expect(
      container.overflowX,
      `confirm dialog container ${container.label} around title must not overflow horizontally (scrollWidth=${container.scrollWidth}, clientWidth=${container.clientWidth})`,
    ).toBeLessThanOrEqual(1);
  }
  for (const container of metrics.descContainers) {
    expect(
      container.overflowX,
      `confirm dialog container ${container.label} around description must not overflow horizontally (scrollWidth=${container.scrollWidth}, clientWidth=${container.clientWidth})`,
    ).toBeLessThanOrEqual(1);
  }

  expect(metrics.titleRect!.left).toBeGreaterThanOrEqual(metrics.dialogRect.left - 1);
  expect(metrics.titleRect!.right).toBeLessThanOrEqual(metrics.dialogRect.right + 1);
  expect(metrics.descRect!.left).toBeGreaterThanOrEqual(metrics.dialogRect.left - 1);
  expect(metrics.descRect!.right).toBeLessThanOrEqual(metrics.dialogRect.right + 1);
  expect(metrics.dialogRect.left).toBeGreaterThanOrEqual(0);
  expect(metrics.dialogRect.right).toBeLessThanOrEqual(metrics.viewportWidth + 1);
  expect(metrics.dialogOverflowX, "confirm dialog must not overflow horizontally").toBeLessThanOrEqual(1);
  expect(metrics.docOverflowX, "page must not overflow horizontally while confirm dialog is open").toBeLessThanOrEqual(0);

  const scan = await scanAccessibility(page, (axe) =>
    axe.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"]));
  expect(scan.violations.map(({ id, nodes }) => ({ id, targets: nodes.map((n) => n.target) }))).toEqual([]);
}

test(
  "confirm dialogs keep a design-token gap between title and description for short, long, and unbroken record names",
  { tag: "@matrix" },
  async ({ page }) => {
    await setupRoutes(page);

    // 1. Short title: revoking an API token.
    await page.goto("/tokens");
    const expectedTokensHeading = (page.viewportSize()?.width ?? 1440) < 1024 ? "Settings" : "API tokens";
    await expect(page.getByRole("heading", { level: 1, name: expectedTokensHeading, exact: true })).toBeVisible();
    await page.getByRole("button", { name: `Actions for ${SHORT_TOKEN_NAME}`, exact: true }).click();
    await page.getByRole("menuitem", { name: "Revoke", exact: true }).click();
    const shortConfirm = page.getByRole("alertdialog", { name: `Revoke ${SHORT_TOKEN_NAME}?` });
    await expectConfirmDialogSeparated(page, shortConfirm);
    await expect(shortConfirm.getByRole("button", { name: "Cancel", exact: true })).toBeFocused();
    await page.keyboard.press("Escape");
    await expect(shortConfirm).toHaveCount(0);

    // 2. Unbroken long token name (no spaces, hyphens, or slashes): exercises overflow-wrap inside the dialog.
    await page.getByRole("button", { name: `Actions for ${UNBROKEN_TOKEN_NAME}`, exact: true }).click();
    await page.getByRole("menuitem", { name: "Revoke", exact: true }).click();
    const unbrokenConfirm = page.getByRole("alertdialog", { name: `Revoke ${UNBROKEN_TOKEN_NAME}?` });
    await expectConfirmDialogSeparated(page, unbrokenConfirm, { expectMultiLineTitle: true });
    await expect(unbrokenConfirm.getByRole("button", { name: "Cancel", exact: true })).toBeFocused();
    await page.keyboard.press("Escape");
    await expect(unbrokenConfirm).toHaveCount(0);

    // 3. Long multi-word record name: revoking an audit engagement.
    await page.goto(`/audit-engagements?engagement=${longEngagement.id}`);
    await expect(page.getByRole("heading", { level: 1, name: LONG_ENGAGEMENT_TITLE, exact: true })).toBeVisible();
    await page.getByRole("button", { name: "More engagement actions", exact: true }).click();
    await page.getByRole("menuitem", { name: "Revoke engagement", exact: true }).click();
    const longConfirm = page.getByRole("alertdialog", { name: `Revoke ${LONG_ENGAGEMENT_TITLE}?` });
    await expectConfirmDialogSeparated(page, longConfirm, { expectMultiLineTitle: true });
    await expect(longConfirm.getByRole("button", { name: "Cancel", exact: true })).toBeFocused();
    await page.keyboard.press("Escape");
    await expect(longConfirm).toHaveCount(0);
  },
);
