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

async function mockControlWorkspace(page: Page) {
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
    route.fulfill({ json: { access: operator, version: 1, changes: [] } }));
  await page.route("**/api/controls/12/evidence-links*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/controls/12/evidence-requests*", (route) =>
    route.fulfill({ json: { access: operator, requests: [], nextBefore: null } }));
  await page.route("**/api/controls/12/manual-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], nextBefore: null } }));
  await page.route("**/api/controls/12/document-pins*", (route) =>
    route.fulfill({ json: { access: operator, pins: [], nextBefore: null } }));
  await page.route("**/api/controls/12/prowler-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], configuredAccountId: null, nextBefore: null } }));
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

async function mockEvidenceWorkspace(page: Page) {
  const byId = new Map(evidenceChecks.map((check) => [check.id, check]));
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
    return route.fulfill({
      json: {
        access: operator,
        checkId,
        evidenceRevisionDigest: digest,
        eligible: true,
        exception: null,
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
  await mockControlWorkspace(page);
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

  // 2. Region with actions and a description (Prowler scanner results).
  const prowlerRegion = page.getByRole("region", { name: "Prowler scanner results", exact: true });
  const importButton = prowlerRegion.getByRole("link", { name: "Import Prowler scan", exact: true });
  await expect(importButton).toBeVisible();
  await importButton.focus();
  await expect(importButton).toBeFocused();
  const importHandle = await importButton.elementHandle();
  expect(importHandle).not.toBeNull();

  await setViewportAcross640(page, 360);
  await expect(prowlerRegion.locator(".oc-actions-stretched")).toHaveCount(1);
  await expect(importButton, "Import Prowler scan keeps focus when shrinking below 640 px").toBeFocused();
  expect(await importButton.evaluate((node, orig) => node === orig, importHandle!)).toBe(true);
  expect(await page.evaluate((orig) => document.activeElement === orig, importHandle!)).toBe(true);

  await setViewportAcross640(page, 768);
  await expect(prowlerRegion.locator(".oc-actions-stretched")).toHaveCount(0);
  await expect(importButton, "Import Prowler scan keeps focus when widening past 640 px").toBeFocused();
  expect(await importButton.evaluate((node, orig) => node === orig, importHandle!)).toBe(true);
  expect(await page.evaluate((orig) => document.activeElement === orig, importHandle!)).toBe(true);
  await importHandle!.dispose();

  // 3. Region with both actions and an overflow menu (Reviews on Details tab).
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
  await mockControlWorkspace(page);
  await setViewportAcross640(page, 768);
  await page.goto("/controls/12?tab=details");

  const reviewsRegion = page.getByRole("region", { name: "Reviews", exact: true });
  const menuTrigger = reviewsRegion.getByRole("button", { name: "More review actions", exact: true });
  await expect(menuTrigger).toBeVisible();
  const triggerHandle = await menuTrigger.elementHandle();
  expect(triggerHandle).not.toBeNull();

  await menuTrigger.click();
  const setIntervalItem = page.getByRole("menuitem", { name: "Set interval", exact: true });
  await expect(setIntervalItem).toBeVisible();
  await expect(menuTrigger).toHaveAttribute("aria-expanded", "true");

  await setViewportAcross640(page, 360);
  await expect(reviewsRegion.locator(".oc-actions-stretched")).toHaveCount(1);
  expect(await menuTrigger.evaluate((node, orig) => node === orig, triggerHandle!)).toBe(true);
  await expect(menuTrigger).toHaveAttribute("aria-expanded", "true");
  await expect(setIntervalItem, "Region menu stays open when shrinking below 640 px").toBeVisible();

  await setViewportAcross640(page, 768);
  await expect(reviewsRegion.locator(".oc-actions-stretched")).toHaveCount(0);
  expect(await menuTrigger.evaluate((node, orig) => node === orig, triggerHandle!)).toBe(true);
  await expect(menuTrigger).toHaveAttribute("aria-expanded", "true");
  await expect(setIntervalItem, "Region menu stays open when widening past 640 px").toBeVisible();

  // Clicking the surviving menu item still opens its dialog.
  await setIntervalItem.click();
  await expect(page.getByRole("dialog")).toBeVisible();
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
  await inputHandle!.dispose();
});

test("a focused check table cell control keeps focus and DOM identity across 640 px", { tag: "@webkit" }, async ({ page }) => {
  await mockEvidenceWorkspace(page);
  await setViewportAcross640(page, 768);
  await page.goto("/evidence");

  const checksRegion = page.getByRole("region", { name: "Checks", exact: true });
  const headers = checksRegion.locator("table thead th");
  await expect(headers).toHaveCount(2);

  const checkLink = checksRegion.getByRole("link", { name: /Branch protection check/ });
  await expect(checkLink).toBeVisible();
  await checkLink.focus();
  await expect(checkLink).toBeFocused();
  const linkHandle = await checkLink.elementHandle();
  const cellHandle = await checkLink.evaluateHandle((node) => node.closest("td"));
  expect(linkHandle).not.toBeNull();

  await setViewportAcross640(page, 360);
  await expect(headers, "CheckTable switches to its single narrow column below 640 px").toHaveCount(1);
  await expect(checkLink, "CheckTable row link keeps focus when shrinking below 640 px").toBeFocused();
  expect(await checkLink.evaluate((node, orig) => node === orig, linkHandle!)).toBe(true);
  expect(await checkLink.evaluate((node, origCell) => node.closest("td") === origCell, cellHandle)).toBe(true);
  expect(await page.evaluate((orig) => document.activeElement === orig, linkHandle!)).toBe(true);

  await setViewportAcross640(page, 768);
  await expect(headers, "CheckTable restores its two desktop columns above 640 px").toHaveCount(2);
  await expect(checkLink, "CheckTable row link keeps focus when widening past 640 px").toBeFocused();
  expect(await checkLink.evaluate((node, orig) => node === orig, linkHandle!)).toBe(true);
  expect(await checkLink.evaluate((node, origCell) => node.closest("td") === origCell, cellHandle)).toBe(true);
  expect(await page.evaluate((orig) => document.activeElement === orig, linkHandle!)).toBe(true);

  // Activating the surviving focused link still selects the check.
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { name: passedCheck.title })).toBeVisible();

  // Also verify CheckTable's FilterBar selector keeps focus across 640 px.
  const resultSelector = checksRegion.getByRole("combobox", { name: "Result", exact: true });
  await resultSelector.focus();
  await expect(resultSelector).toBeFocused();
  const selectorHandle = await resultSelector.elementHandle();
  expect(selectorHandle).not.toBeNull();

  await setViewportAcross640(page, 360);
  await expect(resultSelector).toBeFocused();
  expect(await resultSelector.evaluate((node, orig) => node === orig, selectorHandle!)).toBe(true);

  await setViewportAcross640(page, 768);
  await expect(resultSelector).toBeFocused();
  expect(await resultSelector.evaluate((node, orig) => node === orig, selectorHandle!)).toBe(true);

  await linkHandle!.dispose();
  await cellHandle.dispose();
  await selectorHandle!.dispose();
});
