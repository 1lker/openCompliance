import { expect, test, type Page } from "@playwright/test";
import type { Check, WorkspaceAccess } from "../src/api";
import type { ReviewResponse } from "../src/auditor-review/types";
import type { components } from "../src/generated/schema";
import { waitForFiniteAnimations } from "./support/animations";
import { routeChecks } from "./support/checkRoutes";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";

type Control = components["schemas"]["Control"];
type ControlReviewPage = components["schemas"]["ControlReviewPage"];
type RecordRetentionStatusResponse = components["schemas"]["RecordRetentionStatusResponse"];
type CheckRedactionListResponse = components["schemas"]["CheckRedactionListResponse"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const priya = person(operator.memberId, "Priya Shah");
const digest = `sha256:${"a".repeat(64)}`;

const control: Control = {
  id: "12",
  title: "Quarterly access review",
  objective: "Confirm timely access reviews.",
  scope: "Production",
  ownerMemberId: operator.memberId,
  ownerActive: true,
  owner: priya,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-01-12",
  createdByMemberId: operator.memberId,
  createdAt: "2026-12-01T09:00:00Z",
  revision: 2,
  revisedByMemberId: operator.memberId,
  revisedBy: priya,
  revisedAt: "2026-12-01T12:00:00Z",
};

const secondControl: Control = {
  ...control,
  id: "13",
  title: "Backup restore verification",
  objective: "Verify backups restore cleanly.",
};

const reviewPage: ControlReviewPage = {
  access: operator,
  schedule: {
    dueOn: "2027-01-12",
    revision: 2,
    intervalMonths: 3,
    intervalMonthsMax: 36,
    state: null,
  },
  reviews: [],
  nextBefore: null,
};

const failedCheck: Check = {
  id: "check-10",
  title: "Production change approval",
  repository: "northwind/dispatch",
  status: "failed",
  description: "Recorded approval verification for a pull request.",
  rule: "Independent approval must precede the merge.",
  checkedAt: "2026-12-03T13:11:12Z",
  observations: [],
};

const passedCheck: Check = {
  id: "check-11",
  title: "Branch protection check",
  repository: "northwind/dispatch",
  status: "passed",
  description: "Verified required reviews before merge.",
  rule: "Default branch requires independent approval.",
  checkedAt: "2026-12-03T12:00:00Z",
  observations: [],
};

const evidenceChecks: Check[] = [failedCheck, passedCheck];

test.beforeEach(async ({ page }) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
});

async function setViewportAcross640(page: Page, width: number) {
  const expectNarrow = width < 640;
  await page.setViewportSize({ width, height: 800 });
  await expect
    .poll(() => page.evaluate(() => window.matchMedia("(width < 40rem)").matches))
    .toBe(expectNarrow);
  await waitForFiniteAnimations(page);
}

async function mockSession(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

const offeredLibraryChange: components["schemas"]["EvidenceItemLibraryChange"] = {
  libraryItemId: "access-review/review-schedule",
  change: "added",
  itemId: null,
  adopted: null,
  shipped: {
    name: "Review schedule naming each in-scope system and its owner",
    description: "Which systems are reviewed, by whom and how often.",
    type: "document",
    cadence: "kept_current",
    interval: null,
    providingRole: "IT",
    need: "suggested",
    requiredWhen: null,
    rule: null,
  },
};

async function mockControlWorkspace(page: Page, options?: { prowlerAccountId?: string | null; withLibraryChanges?: boolean }) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await mockSession(page);
  await page.route(/\/api\/controls(?:\?|$)/, (route) => {
    const url = new URL(route.request().url());
    const q = (url.searchParams.get("q") ?? "").trim().toLowerCase();
    const list = [control, secondControl].filter((item) => !q || item.title.toLowerCase().includes(q));
    return route.fulfill({ json: { access: operator, controls: list, nextBefore: null } });
  });
  await page.route("**/api/controls/12", (route) =>
    route.fulfill({ json: { access: operator, control } }));
  await page.route("**/api/controls/12/revisions*", (route) =>
    route.fulfill({ json: { access: operator, revisions: [control], nextBefore: null } }));
  await page.route("**/api/controls/12/reviews*", (route) =>
    route.fulfill({ json: reviewPage }));
  await page.route("**/api/controls/12/evidence-items*", (route) =>
    route.fulfill({ json: { access: operator, items: [], nextAfter: null } }));
  await page.route("**/api/controls/12/evidence-items/library-changes*", (route) =>
    route.fulfill({ json: { access: operator, version: 1, changes: options?.withLibraryChanges ? [offeredLibraryChange] : [] } }));
  await page.route("**/api/controls/12/evidence-links*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/controls/12/evidence-requests*", (route) =>
    route.fulfill({ json: { access: operator, requests: [], nextBefore: null } }));
  await page.route("**/api/controls/12/manual-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], nextBefore: null } }));
  await page.route("**/api/controls/12/document-pins*", (route) =>
    route.fulfill({ json: { access: operator, pins: [], nextBefore: null } }));
  await page.route("**/api/controls/12/prowler-evidence*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        evidence: [],
        configuredAccountId: options?.prowlerAccountId ?? null,
        nextBefore: null,
      },
    }));
  await page.route("**/api/controls/12/prowler-findings*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        controlId: control.id,
        catalogRuleIds: [],
        summary: {
          passingCount: 0,
          failingCount: 0,
          exceptedCount: 0,
          insufficientEvidenceCount: 0,
          notAssessedCount: 0,
          hasPassingEvidence: false,
        },
        scopeAssessments: [],
        findings: [],
        nextAfter: null,
      },
    }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: memberPage(operator, [[operator.memberId, "Priya Shah"]]) }));
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, packs: [], nextBefore: null } }));
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, entries: [], nextBefore: null } }));
}

async function mockEvidenceWorkspace(page: Page, options?: { pendingException?: boolean }) {
  const byId = new Map(evidenceChecks.map((check) => [check.id, check]));
  const dana = person("dana-okafor", "Dana Okafor");
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await mockSession(page);
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks: evidenceChecks } }));
  await page.route("**/api/checks/*/review", (route) => {
    const match = /\/api\/checks\/([^/]+)\/review/.exec(route.request().url());
    const id = match?.[1] ? decodeURIComponent(match[1]) : failedCheck.id;
    const check = byId.get(id) ?? failedCheck;
    const response: ReviewResponse = {
      ...operator,
      checkId: check.id,
      evidenceRevisionDigest: digest,
      evidence: check,
      disposition: "pending_review",
      currentDisposition: null,
      dispositionHistory: [],
      followUps: [],
    };
    return route.fulfill({ json: response });
  });
  await page.route("**/api/checks/*/exceptions*", (route) => {
    const match = /\/api\/checks\/([^/]+)\/exceptions/.exec(route.request().url());
    const checkId = match?.[1] ? decodeURIComponent(match[1]) : failedCheck.id;
    const exception = options?.pendingException && checkId === failedCheck.id
      ? {
          id: "42",
          checkId,
          ownerMemberId: dana.id,
          owner: dana,
          proposedByMemberId: dana.id,
          proposedBy: dana,
          proposedAt: "2026-12-03T14:00:00Z",
          reasonCode: null,
          reason: "Temporary compensating review remains active during migration.",
          expiresAt: "2027-06-01T00:00:00Z",
          state: "pending",
          decision: null,
        }
      : null;
    return route.fulfill({
      json: {
        access: operator,
        checkId,
        evidenceRevisionDigest: digest,
        eligible: true,
        exception,
        earlier: [],
      },
    });
  });
  await page.route("**/api/retention/records/connector_receipts/*/status", (route) => {
    const match = /\/connector_receipts\/([^/]+)\/status/.exec(route.request().url());
    const recordId = match?.[1] ? decodeURIComponent(match[1]) : failedCheck.id;
    const response: RecordRetentionStatusResponse = {
      access: operator,
      evidenceClass: "connector_receipts",
      recordId,
      retentionDueAt: null,
      tombstonedAt: null,
      blockers: [],
    };
    return route.fulfill({ json: response });
  });
  await page.route("**/api/checks/*/revisions/*/redactions*", (route) => {
    const response: CheckRedactionListResponse = {
      access: operator,
      originalDigest: digest,
      redactions: [],
      nextBefore: null,
    };
    return route.fulfill({ json: response });
  });
  await page.route("**/api/documents*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        documents: [],
        total: 0,
        nextBefore: null,
        limits: { maxBytes: 8388608, contentTypes: ["application/pdf"] },
      },
    }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: memberPage(operator, [[operator.memberId, "Priya Shah"]]) }));
  await page.route(/\/api\/program\/risks(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, risks: [], nextBefore: null } }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, controls: [control], nextBefore: null } }));
}

test("focused Region actions keep focus and DOM identity across 640 px, with and without a description", { tag: "@webkit" }, async ({ page }) => {
  await mockControlWorkspace(page, { withLibraryChanges: true });
  await setViewportAcross640(page, 768);
  await page.goto("/controls/12");

  // 1. Region with actions and no description (Pinned documents).
  const pinnedRegion = page.getByRole("region", { name: "Pinned documents", exact: true });
  const pinButton = pinnedRegion.getByRole("button", { name: "Pin document", exact: true });
  await expect(pinButton).toBeVisible();
  await pinButton.focus();
  await expect(pinButton).toBeFocused();
  const pinHandle = await pinButton.elementHandle();
  expect(pinHandle).not.toBeNull();

  await setViewportAcross640(page, 360);
  await expect(pinnedRegion.locator(".oc-actions-stretched")).toHaveCount(1);
  await expect(pinButton, "Pin document keeps focus when shrinking below 640 px").toBeFocused();
  expect(await pinButton.evaluate((node, orig) => node === orig, pinHandle!)).toBe(true);
  expect(await page.evaluate((orig) => document.activeElement === orig, pinHandle!)).toBe(true);

  await setViewportAcross640(page, 768);
  await expect(pinnedRegion.locator(".oc-actions-stretched")).toHaveCount(0);
  await expect(pinButton, "Pin document keeps focus when widening past 640 px").toBeFocused();
  expect(await pinButton.evaluate((node, orig) => node === orig, pinHandle!)).toBe(true);
  expect(await page.evaluate((orig) => document.activeElement === orig, pinHandle!)).toBe(true);
  await pinHandle!.dispose();

  // 2. Region with actions and a description (Evidence items with starter library updates offered).
  const itemsRegion = page.getByRole("region", { name: "Evidence items", exact: true });
  const reviewItemsButton = itemsRegion.getByRole("button", { name: "Review items", exact: true });
  await expect(reviewItemsButton).toBeVisible();
  await reviewItemsButton.focus();
  await expect(reviewItemsButton).toBeFocused();
  const reviewHandle = await reviewItemsButton.elementHandle();
  expect(reviewHandle).not.toBeNull();

  await setViewportAcross640(page, 360);
  await expect(itemsRegion.locator(".oc-actions-stretched")).toHaveCount(1);
  await expect(reviewItemsButton, "Review items keeps focus when shrinking below 640 px").toBeFocused();
  expect(await reviewItemsButton.evaluate((node, orig) => node === orig, reviewHandle!)).toBe(true);
  expect(await page.evaluate((orig) => document.activeElement === orig, reviewHandle!)).toBe(true);

  await setViewportAcross640(page, 768);
  await expect(itemsRegion.locator(".oc-actions-stretched")).toHaveCount(0);
  await expect(reviewItemsButton, "Review items keeps focus when widening past 640 px").toBeFocused();
  expect(await reviewItemsButton.evaluate((node, orig) => node === orig, reviewHandle!)).toBe(true);
  expect(await page.evaluate((orig) => document.activeElement === orig, reviewHandle!)).toBe(true);
  await reviewHandle!.dispose();

  // 3. Region with multiple actions (Reviews on Details tab).
  await page.goto("/controls/12?tab=details");
  const reviewsRegion = page.getByRole("region", { name: "Reviews", exact: true });
  const recordButton = reviewsRegion.getByRole("button", { name: "Record review", exact: true });
  await expect(recordButton).toBeVisible();
  await recordButton.focus();
  await expect(recordButton).toBeFocused();
  const recordHandle = await recordButton.elementHandle();
  expect(recordHandle).not.toBeNull();

  await setViewportAcross640(page, 360);
  await expect(reviewsRegion.locator(".oc-actions-stretched")).toHaveCount(1);
  await expect(recordButton, "Record review keeps focus when shrinking below 640 px").toBeFocused();
  expect(await recordButton.evaluate((node, orig) => node === orig, recordHandle!)).toBe(true);
  expect(await page.evaluate((orig) => document.activeElement === orig, recordHandle!)).toBe(true);

  await setViewportAcross640(page, 768);
  await expect(reviewsRegion.locator(".oc-actions-stretched")).toHaveCount(0);
  await expect(recordButton, "Record review keeps focus when widening past 640 px").toBeFocused();
  expect(await recordButton.evaluate((node, orig) => node === orig, recordHandle!)).toBe(true);
  expect(await page.evaluate((orig) => document.activeElement === orig, recordHandle!)).toBe(true);
  await recordHandle!.dispose();
});

test("an open menu in a Region stays open and interactive across 640 px", { tag: "@webkit" }, async ({ page }) => {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await mockSession(page);
  await page.route(/\/api\/trust-center(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        documentStorageAvailable: true,
        settings: {
          slug: operator.workspaceId,
          title: "Trust Center",
          summary: null,
          subprocessorsEnabled: true,
          updatedAt: null,
          updatedBy: null,
        },
        documents: [],
        publishedCount: 0,
        withdrawnCount: 0,
        subprocessors: [],
      },
    }),
  );
  await setViewportAcross640(page, 768);
  await page.goto("/trust-center");

  const subprocessorRegion = page.getByRole("region", { name: "Subprocessor list", exact: true });
  const menuTrigger = subprocessorRegion.getByRole("button", { name: "Subprocessor list actions", exact: true });
  await expect(menuTrigger).toBeVisible();
  const triggerHandle = await menuTrigger.elementHandle();
  expect(triggerHandle).not.toBeNull();

  await menuTrigger.click();
  const turnOffItem = page.getByRole("menuitem", { name: "Turn off", exact: true });
  await expect(turnOffItem).toBeVisible();
  await expect(menuTrigger).toHaveAttribute("aria-expanded", "true");

  await setViewportAcross640(page, 360);
  expect(await menuTrigger.evaluate((node, orig) => node === orig, triggerHandle!)).toBe(true);
  await expect(menuTrigger).toHaveAttribute("aria-expanded", "true");
  await expect(turnOffItem, "Region menu stays open when shrinking below 640 px").toBeVisible();

  await setViewportAcross640(page, 768);
  expect(await menuTrigger.evaluate((node, orig) => node === orig, triggerHandle!)).toBe(true);
  await expect(menuTrigger).toHaveAttribute("aria-expanded", "true");
  await expect(turnOffItem, "Region menu stays open when widening past 640 px").toBeVisible();

  // Clicking the surviving menu item still opens its confirmation dialog.
  await turnOffItem.click();
  await expect(page.getByRole("alertdialog")).toBeVisible();
  await triggerHandle!.dispose();
});

test("typed FilterBar text, focus, and DOM identity survive crossing 640 px", { tag: "@webkit" }, async ({ page }) => {
  await mockControlWorkspace(page);
  await setViewportAcross640(page, 768);
  await page.goto("/controls");

  const searchInput = page.getByRole("searchbox", { name: "Search controls", exact: true });
  await expect(searchInput).toBeVisible();
  await searchInput.focus();
  await page.keyboard.type("quarterly");
  await expect(searchInput).toBeFocused();
  await expect(searchInput).toHaveValue("quarterly");
  const inputHandle = await searchInput.elementHandle();
  expect(inputHandle).not.toBeNull();

  await setViewportAcross640(page, 360);
  await expect(searchInput, "FilterBar search input keeps focus when shrinking below 640 px").toBeFocused();
  expect(await searchInput.evaluate((node, orig) => node === orig, inputHandle!)).toBe(true);
  expect(await page.evaluate((orig) => document.activeElement === orig, inputHandle!)).toBe(true);
  await expect(searchInput).toHaveValue("quarterly");

  await page.keyboard.type(" access");
  await expect(searchInput).toHaveValue("quarterly access");

  await setViewportAcross640(page, 768);
  await expect(searchInput, "FilterBar search input keeps focus when widening past 640 px").toBeFocused();
  expect(await searchInput.evaluate((node, orig) => node === orig, inputHandle!)).toBe(true);
  expect(await page.evaluate((orig) => document.activeElement === orig, inputHandle!)).toBe(true);
  await expect(searchInput).toHaveValue("quarterly access");

  await page.keyboard.type(" review");
  await expect(searchInput).toHaveValue("quarterly access review");

  // Clear the search so both controls are visible, check both rows, and verify checked bulk selection
  // and FilterBar DOM identity survive SelectionToolbarSlot toggling activeSelectionToolbar across 640 px.
  await searchInput.fill("");
  const controlsTable = page.getByRole("table", { name: "Control definitions", exact: true });
  const firstCheckbox = controlsTable.getByRole("checkbox", { name: `Select ${control.title}`, exact: true });
  const secondCheckbox = controlsTable.getByRole("checkbox", { name: `Select ${secondControl.title}`, exact: true });
  await expect(firstCheckbox).toBeVisible();
  await expect(secondCheckbox).toBeVisible();
  await firstCheckbox.check();
  await secondCheckbox.check();

  const selectionToolbar = page.getByRole("toolbar", { name: "Selected controls", exact: true });
  await expect(selectionToolbar).toBeVisible();
  await expect(firstCheckbox).toBeChecked();
  await expect(secondCheckbox).toBeChecked();

  await setViewportAcross640(page, 360);
  await expect(firstCheckbox, "First control bulk checkbox stays checked below 640 px").toBeChecked();
  await expect(secondCheckbox, "Second control bulk checkbox stays checked below 640 px").toBeChecked();
  await expect(selectionToolbar).toBeVisible();
  await expect(searchInput).toBeVisible();
  expect(await searchInput.evaluate((node, orig) => node === orig, inputHandle!)).toBe(true);

  await setViewportAcross640(page, 768);
  await expect(firstCheckbox, "First control bulk checkbox stays checked after widening past 640 px").toBeChecked();
  await expect(secondCheckbox, "Second control bulk checkbox stays checked after widening past 640 px").toBeChecked();
  await expect(selectionToolbar).toBeVisible();
  expect(await page.evaluate((orig) => orig.isConnected, inputHandle!)).toBe(true);
  expect(await page.locator('input[type="search"]').evaluate((node, orig) => node === orig, inputHandle!)).toBe(true);
  await inputHandle!.dispose();
});

test("a focused check table cell control keeps focus and DOM identity across 640 px", { tag: "@webkit" }, async ({ page }) => {
  await mockEvidenceWorkspace(page);
  await setViewportAcross640(page, 768);
  await page.goto("/evidence");

  const checksRegion = page.getByRole("region", { name: "Checks", exact: true });
  const headers = checksRegion.locator("table thead th");
  await expect(headers).toHaveCount(2);

  const selectedCheckLink = checksRegion.getByRole("link", { name: /Production change approval/ });
  await expect(selectedCheckLink).toHaveAttribute("aria-current", "true");

  const checkLink = checksRegion.getByRole("link", { name: /Branch protection check/ });
  await expect(checkLink).toBeVisible();
  await checkLink.focus();
  await expect(checkLink).toBeFocused();
  const linkHandle = await checkLink.elementHandle();
  const cellHandle = await checkLink.evaluateHandle((node) => node.closest("td"));
  expect(linkHandle).not.toBeNull();

  await setViewportAcross640(page, 360);
  await expect(headers, "CheckTable switches to its single narrow column below 640 px").toHaveCount(1);
  await expect(selectedCheckLink, "Already-selected check row keeps aria-current below 640 px").toHaveAttribute("aria-current", "true");
  await expect(checkLink, "CheckTable row link keeps focus when shrinking below 640 px").toBeFocused();
  expect(await checkLink.evaluate((node, orig) => node === orig, linkHandle!)).toBe(true);
  expect(await checkLink.evaluate((node, origCell) => node.closest("td") === origCell, cellHandle)).toBe(true);
  expect(await page.evaluate((orig) => document.activeElement === orig, linkHandle!)).toBe(true);

  await setViewportAcross640(page, 768);
  await expect(headers, "CheckTable restores its two desktop columns above 640 px").toHaveCount(2);
  await expect(selectedCheckLink, "Already-selected check row keeps aria-current after widening past 640 px").toHaveAttribute("aria-current", "true");
  await expect(checkLink, "CheckTable row link keeps focus when widening past 640 px").toBeFocused();
  expect(await checkLink.evaluate((node, orig) => node === orig, linkHandle!)).toBe(true);
  expect(await checkLink.evaluate((node, origCell) => node.closest("td") === origCell, cellHandle)).toBe(true);
  expect(await page.evaluate((orig) => document.activeElement === orig, linkHandle!)).toBe(true);

  // Activating the surviving focused link selects the check and keeps aria-current across 640 px.
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { name: passedCheck.title })).toBeVisible();
  await expect(checkLink).toHaveAttribute("aria-current", "true");

  // Also verify CheckTable's FilterBar selector keeps focus and selected row keeps aria-current across 640 px.
  const resultSelector = checksRegion.getByRole("combobox", { name: "Result", exact: true });
  await resultSelector.focus();
  await expect(resultSelector).toBeFocused();
  const selectorHandle = await resultSelector.elementHandle();
  expect(selectorHandle).not.toBeNull();

  await setViewportAcross640(page, 360);
  await expect(checkLink, "Newly selected check row keeps aria-current below 640 px").toHaveAttribute("aria-current", "true");
  await expect(resultSelector).toBeFocused();
  expect(await resultSelector.evaluate((node, orig) => node === orig, selectorHandle!)).toBe(true);

  await setViewportAcross640(page, 768);
  await expect(checkLink, "Newly selected check row keeps aria-current after widening past 640 px").toHaveAttribute("aria-current", "true");
  await expect(resultSelector).toBeFocused();
  expect(await resultSelector.evaluate((node, orig) => node === orig, selectorHandle!)).toBe(true);

  await linkHandle!.dispose();
  await cellHandle.dispose();
  await selectorHandle!.dispose();
});

test("a Region at 640 px or wider wraps actions under the heading when space is tight and keeps heading width", { tag: "@webkit" }, async ({ page }) => {
  // 1. Evidence SplitView detail pane narrowed to its 320 px minimum at desktop width (>= 1024 px).
  await mockEvidenceWorkspace(page, { pendingException: true });
  await setViewportAcross640(page, 1280);
  await page.goto(`/evidence?check=${failedCheck.id}`);

  const detailPane = page.getByRole("complementary", { name: "Selected check", exact: true });
  await expect(detailPane).toBeVisible();
  const separator = page.getByRole("separator", { name: "Resize selected check", exact: true });
  await expect(separator).toBeVisible();
  await separator.focus();
  await page.keyboard.press("Home");
  await expect
    .poll(async () => (await detailPane.boundingBox())?.width ?? 9999)
    .toBeLessThanOrEqual(336);

  // Region with action + overflow menu inside the narrowed SplitView detail pane.
  const governanceRegion = detailPane.getByRole("region", { name: "Exception governance", exact: true });
  const governanceHeading = governanceRegion.getByRole("heading", { name: "Exception governance", exact: true });
  const decideButton = governanceRegion.getByRole("button", { name: "Record exception decision", exact: true });
  const governanceMenu = governanceRegion.getByRole("button", { name: "More exception actions", exact: true });
  await governanceRegion.scrollIntoViewIfNeeded();
  await expect(decideButton).toBeVisible();
  await expect(governanceMenu).toBeVisible();

  const govRegionBox = await governanceRegion.boundingBox();
  const govHeadingBox = await governanceHeading.boundingBox();
  const govButtonBox = await decideButton.boundingBox();
  const govMenuBox = await governanceMenu.boundingBox();
  expect(govRegionBox).not.toBeNull();
  expect(govHeadingBox).not.toBeNull();
  expect(govButtonBox).not.toBeNull();
  expect(govMenuBox).not.toBeNull();
  expect(govButtonBox!.y, "Exception governance action wraps below heading in narrow SplitView pane")
    .toBeGreaterThanOrEqual(govHeadingBox!.y + govHeadingBox!.height - 2);
  expect(Math.abs(govMenuBox!.y - govButtonBox!.y), "Overflow menu stays with wrapped action in narrow SplitView pane")
    .toBeLessThanOrEqual(4);
  expect(govHeadingBox!.width, "Exception governance heading keeps its full pane width when actions wrap")
    .toBeGreaterThanOrEqual(govRegionBox!.width - 4);

  // Region with a long single action inside the narrowed SplitView detail pane.
  const redactionsRegion = detailPane.getByRole("region", { name: "Redacted derivatives", exact: true });
  const redactionsHeading = redactionsRegion.getByRole("heading", { name: "Redacted derivatives", exact: true });
  const createDerivativeButton = redactionsRegion.getByRole("button", { name: "Create redacted derivative", exact: true });
  await redactionsRegion.scrollIntoViewIfNeeded();
  await expect(createDerivativeButton).toBeVisible();

  const redRegionBox = await redactionsRegion.boundingBox();
  const redHeadingBox = await redactionsHeading.boundingBox();
  const redButtonBox = await createDerivativeButton.boundingBox();
  expect(redRegionBox).not.toBeNull();
  expect(redHeadingBox).not.toBeNull();
  expect(redButtonBox).not.toBeNull();
  expect(redButtonBox!.y, "Redacted derivatives action wraps below heading in narrow SplitView pane")
    .toBeGreaterThanOrEqual(redHeadingBox!.y + redHeadingBox!.height - 2);
  expect(redHeadingBox!.width, "Redacted derivatives heading keeps its full pane width when action wraps")
    .toBeGreaterThanOrEqual(redRegionBox!.width - 4);

  const splitOverflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(splitOverflow).toBeLessThanOrEqual(0);

  // 2. Multi-action Region with description at 640 px (>= 40rem): actions wrap below description while
  //    keeping the heading/description width floor, stay mounted across 640 px, and return beside the
  //    heading when space allows at 1440 px.
  await page.unrouteAll({ behavior: "ignoreErrors" });
  await mockControlWorkspace(page, { withLibraryChanges: true });
  await setViewportAcross640(page, 640);
  await page.goto("/controls/12");

  const itemsRegion = page.getByRole("region", { name: "Evidence items", exact: true });
  const itemsHeading = itemsRegion.getByRole("heading", { name: "Evidence items", exact: true });
  const itemsDesc = itemsRegion.locator(".oc-region-description");
  const reviewButton = itemsRegion.getByRole("button", { name: "Review items", exact: true });
  const addButton = itemsRegion.getByRole("button", { name: "Add item", exact: true });
  await expect(reviewButton).toBeVisible();
  await expect(addButton).toBeVisible();

  const itemsRegionBox = await itemsRegion.boundingBox();
  const itemsDescBox = await itemsDesc.boundingBox();
  const reviewBox640 = await reviewButton.boundingBox();
  const addBox640 = await addButton.boundingBox();
  expect(itemsRegionBox).not.toBeNull();
  expect(itemsDescBox).not.toBeNull();
  expect(reviewBox640).not.toBeNull();
  expect(addBox640).not.toBeNull();
  expect(reviewBox640!.y, "Multi-action Region wraps actions below description at 640 px")
    .toBeGreaterThanOrEqual(itemsDescBox!.y + itemsDescBox!.height - 2);
  expect(addBox640!.y, "Second Region action wraps below description at 640 px")
    .toBeGreaterThanOrEqual(itemsDescBox!.y + itemsDescBox!.height - 2);
  expect(itemsDescBox!.width, "Region heading/description keeps full width when actions wrap at 640 px")
    .toBeGreaterThanOrEqual(itemsRegionBox!.width - 4);

  // Crossing 640 px still keeps the focused action button mounted and focused.
  await reviewButton.focus();
  await expect(reviewButton).toBeFocused();
  const reviewHandle = await reviewButton.elementHandle();
  expect(reviewHandle).not.toBeNull();

  await setViewportAcross640(page, 360);
  await expect(itemsRegion.locator(".oc-actions-stretched")).toHaveCount(1);
  await expect(reviewButton).toBeFocused();
  expect(await reviewButton.evaluate((node, orig) => node === orig, reviewHandle!)).toBe(true);

  await setViewportAcross640(page, 640);
  await expect(itemsRegion.locator(".oc-actions-stretched")).toHaveCount(0);
  await expect(reviewButton).toBeFocused();
  expect(await reviewButton.evaluate((node, orig) => node === orig, reviewHandle!)).toBe(true);

  // Widening to 1440 px brings the actions back beside the heading on the top row.
  await setViewportAcross640(page, 1440);
  const itemsHeadingBox1440 = await itemsHeading.boundingBox();
  const itemsDescBox1440 = await itemsDesc.boundingBox();
  const reviewBox1440 = await reviewButton.boundingBox();
  expect(itemsHeadingBox1440).not.toBeNull();
  expect(itemsDescBox1440).not.toBeNull();
  expect(reviewBox1440).not.toBeNull();
  expect(Math.abs(reviewBox1440!.y - itemsHeadingBox1440!.y), "Actions sit beside heading again at 1440 px")
    .toBeLessThanOrEqual(12);
  expect(reviewBox1440!.x).toBeGreaterThan(itemsHeadingBox1440!.x);
  expect(itemsDescBox1440!.width).toBeGreaterThanOrEqual(288);
  await reviewHandle!.dispose();
});
