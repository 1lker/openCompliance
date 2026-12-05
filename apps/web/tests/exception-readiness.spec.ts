import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { routeChecks } from "./support/checkRoutes";
import { person } from "./support/people";

type Row = components["schemas"]["ExceptionReadinessRow"];
type Bucket = components["schemas"]["ExceptionReadinessScope"];
type Counts = components["schemas"]["ExceptionReadinessCounts"];
const actor = { workspaceId: "exceptions-fixture", memberId: "fixture-operator", role: "operator" } satisfies WorkspaceAccess;
const path = /\/api\/workspace\/readiness\/exceptions(?:\?|$)/;
/** A time reads to the minute in UTC: no seconds, no fraction, and the zone said once. */
const TO_THE_MINUTE_UTC = /^\d{1,2} [A-Z][a-z]{2} \d{4}, \d{2}:\d{2} UTC$/;
const asOf = "2026-12-03T10:00:00.123456Z";
const later = "2026-12-03T10:00:00.123457Z";
const digest = `sha256:${"a".repeat(64)}`;
const pending: Row = {
  exceptionId: "9007199254740992", checkId: "example.pending-check", checkTitle: "Pinned pending deployment check",
  evidenceRevisionDigest: digest, pinnedCheckResult: "failed", ownerMemberId: actor.memberId, owner: person(actor.memberId, "Priya Shah"),
  ownerActive: true, expiresAt: "2026-12-06T15:00:00.000001Z", state: "pending", recordedDecision: null, hasVerifiedRetest: false,
};
const approved: Row = { ...pending, exceptionId: "9007199254740993", checkId: "example.approved-check",
  checkTitle: "Pinned approved deployment check", state: "approved", recordedDecision: "approved", hasVerifiedRetest: true };
const newer: Row = { ...pending, exceptionId: "1", checkId: "example.later-check", checkTitle: "One microsecond later",
  expiresAt: "2026-12-06T15:00:00.000002Z" };
const rejected: Row = { ...pending, exceptionId: "7", checkId: "example.rejected-check", checkTitle: "Pinned rejected deployment check",
  ownerMemberId: "sam-okafor", owner: person("sam-okafor", "Sam Okafor", false), ownerActive: false,
  expiresAt: "2026-12-01T07:00:01Z", state: "rejected", recordedDecision: "rejected" };
const expired: Row = { ...approved, exceptionId: "9", checkId: "example.expired-check",
  checkTitle: `Pinned expired deployment check ${"x".repeat(200)}`, ownerMemberId: "marco-alvarez", owner: person("marco-alvarez", "Marco Alvarez"), ownerActive: false,
  expiresAt: "2026-12-02T08:00:01.123456Z", state: "expired" };
const counts = { pending: 1, approved: 1, rejected: 1, expired: 1, lapsed: 0, undecidable: 0 };

function pageBody(scope: Bucket, exceptions: Row[], totals: Counts = counts, after: Row | null = null, date = asOf) {
  return { access: actor, scope, asOf: date, counts: totals, exceptions, nextAfter: after && {
    expiresAt: after.expiresAt, exceptionId: after.exceptionId, checkId: after.checkId,
  } };
}

function href(row: Row) {
  return `/evidence?${new URLSearchParams({ check: row.checkId, revision: row.evidenceRevisionDigest, exception: row.exceptionId })}`;
}

async function workspace(page: Page, getAccess: () => WorkspaceAccess | undefined = () => actor) {
  await page.route("**/api/session", (route) => {
    const access = getAccess();
    return access ? route.fulfill({ json: access }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/overview", (route) => route.fulfill({ json: { access: getAccess(), total: 0, passed: 0, failed: 0,
    insufficientEvidence: 0, repositoryCount: 0, latestCheckedAt: null, recentChecks: [] } }));
  await page.route("**/api/connectors/github/schedule*", (route) => route.fulfill({ status: 404 }));
  await page.route("**/api/remediations/github*", (route) => route.fulfill({ status: 404 }));
  await page.route("**/api/connectors/github/coverage", (route) => route.fulfill({ status: 404 }));
  await page.route("**/api/program/scope*", (route) => route.fulfill({ json: { access: getAccess(), entries: [], nextBefore: null } }));
  await page.route("**/api/workspace/readiness/evidence-requests*", (route) => route.fulfill({ json: { access: getAccess(),
    scope: "mine", asOf: "2026-12-03", totalOverdue: 0, requests: [], nextAfter: null } }));
}

function panel(page: Page) {
  return page.getByRole("region", { name: "Exception readiness", exact: true });
}

function deferred() {
  let release!: () => void;
  const promise = new Promise<void>((resolve) => { release = resolve; });
  return { promise, release };
}

test("shows Open and Closed exception facts without fetching underlying evidence", async ({ page }) => {
  await workspace(page);
  const extra: string[] = [];
  page.on("request", (request) => {
    const pathname = new URL(request.url()).pathname;
    if (pathname.startsWith("/api/check") || pathname.startsWith("/api/controls") || pathname.endsWith("/verify")) extra.push(pathname);
  });
  await page.route(path, (route) => {
    const scope = new URL(route.request().url()).searchParams.get("scope");
    return route.fulfill({ json: scope === "closed" ? pageBody("closed", [rejected, expired]) : pageBody("open", [pending, approved]) });
  });
  await page.goto("/");
  const readiness = panel(page);
  const rows = readiness.getByRole("list", { name: "Exceptions", exact: true });
  await expect(readiness.getByRole("button", { name: "Open", exact: true })).toHaveAttribute("aria-pressed", "true");
  await expect(rows.getByRole("link")).toHaveText([pending.checkTitle, approved.checkTitle]);
  await expect(readiness.locator(`time[datetime="${asOf}"]`)).toHaveCount(1);
  await expect(readiness.locator(`time[datetime="${asOf}"]`)).toHaveText(TO_THE_MINUTE_UTC);
  await expect(readiness.getByText("As of", { exact: true })).toBeVisible();
  await readiness.getByRole("button", { name: "Closed", exact: true }).press("Enter");
  await expect(rows.getByRole("link")).toHaveText([rejected.checkTitle, expired.checkTitle]);
  const row = rows.getByRole("listitem").filter({ hasText: expired.checkTitle });
  await expect(row.getByRole("link")).toHaveAttribute("href", href(expired));
  await expect(row.getByText("Failed", { exact: true })).toBeVisible();
  await expect(row).toContainText("Exception state · Expired");
  await expect(row).toContainText("Recorded decision · Approved");
  await expect(row).toContainText("Verified retest recorded");
  await expect(row).toContainText("Marco Alvarez");
  await expect(row).toContainText("Owner · No longer an operator");
  await expect(row).not.toContainText("marco-alvarez");
  await expect(row).not.toContainText("Left the workspace");
  const leaver = rows.getByRole("listitem").filter({ hasText: rejected.checkTitle });
  await expect(leaver).toContainText("Sam Okafor");
  await expect(leaver).toContainText("Owner · Left the workspace");
  await expect(leaver).not.toContainText("sam-okafor");
  await expect(leaver).not.toContainText("No longer an operator");
  await expect(row.locator(`time[datetime="${expired.expiresAt}"]`)).toHaveText(TO_THE_MINUTE_UTC);
  await expect(leaver.locator(`time[datetime="${rejected.expiresAt}"]`)).toHaveCount(0);
  expect(extra).toEqual([]);
  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("counts a proposal that can no longer be decided apart from pending and lists it under Closed", async ({ page }) => {
  await workspace(page);
  const stale: Row = { ...pending, exceptionId: "12", checkId: "example.stale-check",
    checkTitle: "Pinned undecidable deployment check", state: "undecidable" };
  const totals = { pending: 1, approved: 1, rejected: 1, expired: 0, lapsed: 0, undecidable: 1 };
  await page.route(path, (route) => {
    const scope = new URL(route.request().url()).searchParams.get("scope");
    return route.fulfill({ json: scope === "closed"
      ? pageBody("closed", [rejected, stale], totals) : pageBody("open", [pending, approved], totals) });
  });
  await page.goto("/");
  const readiness = panel(page);
  const rows = readiness.getByRole("list", { name: "Exceptions", exact: true });
  await expect(rows.getByRole("link")).toHaveText([pending.checkTitle, approved.checkTitle]);
  await expect(readiness.getByText("Can no longer be decided", { exact: true })).toHaveCount(1);
  await readiness.getByRole("button", { name: "Closed", exact: true }).press("Enter");
  await expect(rows.getByRole("link")).toHaveText([rejected.checkTitle, stale.checkTitle]);
  const row = rows.getByRole("listitem").filter({ hasText: stale.checkTitle });
  await expect(row).toContainText("Exception state · Can no longer be decided");
  await expect(row).not.toContainText("Pending decision");
  // Neither a proposal that can never take effect nor a rejected one has an expiry.
  await expect(row.locator("time")).toHaveCount(0);
  await expect(rows.getByRole("listitem").filter({ hasText: rejected.checkTitle }).locator("time")).toHaveCount(0);
  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("reads an exception that lapsed undecided apart from one that expired after approval", async ({ page }) => {
  await workspace(page);
  const lapsed: Row = { ...pending, exceptionId: "13", checkId: "example.lapsed-check",
    checkTitle: "Pinned lapsed deployment check", expiresAt: "2026-12-02T09:00:01Z", state: "lapsed", recordedDecision: null };
  const totals = { pending: 1, approved: 1, rejected: 1, expired: 1, lapsed: 1, undecidable: 0 };
  await page.route(path, (route) => {
    const scope = new URL(route.request().url()).searchParams.get("scope");
    return route.fulfill({ json: scope === "closed"
      ? pageBody("closed", [expired, lapsed], totals) : pageBody("open", [pending, approved], totals) });
  });
  await page.goto("/");
  const readiness = panel(page);
  // Each has its own count: the one that was in force and the one that never was.
  await expect(readiness.getByText("Expired", { exact: true })).toHaveCount(1);
  await expect(readiness.getByText("Lapsed undecided", { exact: true })).toHaveCount(1);
  await readiness.getByRole("button", { name: "Closed", exact: true }).press("Enter");
  const rows = readiness.getByRole("list", { name: "Exceptions", exact: true });
  await expect(rows.getByRole("link")).toHaveText([expired.checkTitle, lapsed.checkTitle]);
  const ranOut = rows.getByRole("listitem").filter({ hasText: expired.checkTitle });
  await expect(ranOut).toContainText("Exception state · Expired");
  await expect(ranOut).toContainText("Recorded decision · Approved");
  await expect(ranOut).toContainText("Expires");
  const never = rows.getByRole("listitem").filter({ hasText: lapsed.checkTitle });
  await expect(never).toContainText("Exception state · Lapsed undecided");
  await expect(never).toContainText("Recorded decision · None recorded");
  // It was never in force, so it neither says it expired nor gives its date as an expiry.
  await expect(never).not.toContainText("Expire");
  await expect(never).toContainText("Requested until");
  await expect(never.locator(`time[datetime="${lapsed.expiresAt}"]`)).toHaveText(TO_THE_MINUTE_UTC);
});

test("retries the exact composite cursor and focuses the first new exception on the final page", async ({ page }) => {
  await workspace(page);
  const totals = { ...counts, pending: 2 };
  const seen: URLSearchParams[] = [];
  let failed = false;
  await page.route(path, (route) => {
    const query = new URL(route.request().url()).searchParams;
    seen.push(query);
    if (!query.has("afterExceptionId")) return route.fulfill({ json: pageBody("open", [pending, approved], totals, approved) });
    if (!failed) {
      failed = true;
      return route.fulfill({ status: 503, json: { error: "access_unavailable" } });
    }
    return route.fulfill({ json: pageBody("open", [newer], totals, null, later) });
  });
  await page.goto("/");
  const readiness = panel(page);
  await readiness.getByRole("button", { name: "Load more exceptions", exact: true }).press("Enter");
  await expect(readiness.getByRole("alert")).toContainText("Could not load more exceptions.");
  const retry = readiness.getByRole("button", { name: "Retry loading exceptions", exact: true });
  await expect(retry).toBeFocused();
  await retry.press("Enter");
  await expect(readiness.getByRole("link", { name: newer.checkTitle, exact: true })).toBeFocused();
  await expect(readiness.getByRole("listitem")).toHaveCount(3);
  expect(seen.slice(1).map((query) => Object.fromEntries(query))).toEqual(Array.from({ length: 2 }, () => ({
    scope: "open", afterExpiresAt: approved.expiresAt, afterExceptionId: approved.exceptionId, afterCheckId: approved.checkId,
  })));
});

test("restores Closed, paging depth and focus on Back after a fresh check, with a heading fallback for vanished rows", async ({ page }) => {
  await workspace(page);
  await routeChecks(page, (route) => route.fulfill({ json: { access: actor, checks: [] } }));
  await page.route(`**/api/checks/${expired.checkId}/review/revisions/*`, (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route(`**/api/checks/${expired.checkId}/exceptions?*`, (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  let vanished = false;
  let closedPages = 0;
  await page.route(path, (route) => {
    const query = new URL(route.request().url()).searchParams;
    if (query.get("scope") !== "closed") return route.fulfill({ json: pageBody("open", [pending, approved]) });
    closedPages += 1;
    if (vanished) return route.fulfill({ json: pageBody("closed", [rejected], { ...counts, expired: 0 }) });
    return route.fulfill({ json: query.has("afterExceptionId") ? pageBody("closed", [expired]) : pageBody("closed", [rejected], counts, rejected) });
  });
  await page.goto("/");
  const readiness = panel(page);
  const closed = readiness.getByRole("button", { name: "Closed", exact: true });
  await closed.press("Enter");
  await readiness.getByRole("button", { name: "Load more exceptions", exact: true }).press("Enter");
  const row = readiness.getByRole("link", { name: expired.checkTitle, exact: true });
  await expect(row).toBeFocused();
  await row.press("Enter");
  await expect(page).toHaveURL(href(expired));
  await page.goBack();
  await expect(closed).toHaveAttribute("aria-pressed", "true");
  await expect(row).toBeFocused();
  expect(closedPages).toBe(4);
  await row.press("Enter");
  await expect(page).toHaveURL(href(expired));
  vanished = true;
  await page.goBack();
  await expect(closed).toHaveAttribute("aria-pressed", "true");
  await expect(readiness.getByRole("heading", { name: "Exception readiness", exact: true })).toBeFocused();
  await expect(row).toHaveCount(0);
  expect(closedPages).toBe(5);
});

test("ignores a stale held bucket response after switching scope", async ({ page }) => {
  await workspace(page);
  const held = deferred();
  const settled = deferred();
  await page.route(path, async (route) => {
    if (new URL(route.request().url()).searchParams.get("scope") === "closed") {
      return route.fulfill({ json: pageBody("closed", [rejected, expired]) });
    }
    await held.promise;
    try {
      await route.fulfill({ json: { ...pageBody("open", [pending, approved]), access: { ...actor, memberId: "previous-operator" } } });
    } catch {
      // Selecting Closed cancels the earlier Open request.
    } finally {
      settled.release();
    }
  });
  const initial = page.waitForRequest(path);
  const readiness = panel(page);
  try {
    await page.goto("/");
    await initial;
    await readiness.getByRole("button", { name: "Closed", exact: true }).press("Enter");
    await expect(readiness.getByRole("link", { name: expired.checkTitle, exact: true })).toBeVisible();
  } finally {
    held.release();
    await settled.promise;
  }
  await expect(readiness.getByRole("link")).toHaveText([rejected.checkTitle, expired.checkTitle]);
});

test("discards malformed microsecond ordering, scope echoes and forged decision states", async ({ page }) => {
  await workspace(page);
  let shape: unknown = pageBody("open", [newer, approved, pending], { ...counts, pending: 2 });
  await page.route(path, (route) => route.fulfill({ json: shape }));
  await page.goto("/");
  const readiness = panel(page);
  const unavailable = readiness.getByRole("alert").filter({ hasText: "Exception readiness is unavailable." });
  await expect(unavailable).toBeVisible();
  await expect(readiness.getByRole("listitem")).toHaveCount(0);
  shape = { ...pageBody("closed", [rejected, expired]), access: { ...actor, workspaceId: "different-workspace" } };
  let response = page.waitForResponse(path);
  await readiness.getByRole("button", { name: "Closed", exact: true }).press("Enter");
  await response;
  await expect(unavailable).toBeVisible();
  await expect(readiness.getByRole("listitem")).toHaveCount(0);
  shape = pageBody("open", [{ ...pending, recordedDecision: "approved" }, approved]);
  response = page.waitForResponse(path);
  await readiness.getByRole("button", { name: "Open", exact: true }).press("Enter");
  await response;
  await expect(unavailable).toBeVisible();
  await expect(readiness.getByRole("listitem")).toHaveCount(0);
  shape = pageBody("closed", [rejected, { ...expired, expiresAt: "2026-11-31T14:00:00Z" }]);
  response = page.waitForResponse(path);
  await readiness.getByRole("button", { name: "Closed", exact: true }).press("Enter");
  await response;
  await expect(unavailable).toBeVisible();
  await expect(readiness.getByRole("listitem")).toHaveCount(0);
});

test("removes existing exceptions on authorization failure and keeps the dashboard private", async ({ page }) => {
  let access: WorkspaceAccess | undefined = actor;
  await workspace(page, () => access);
  let reads = 0;
  await page.route(path, (route) => {
    if (++reads === 1) return route.fulfill({ json: pageBody("open", [pending, approved]) });
    access = undefined;
    return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.goto("/");
  const readiness = panel(page);
  await expect(readiness.getByRole("link", { name: pending.checkTitle, exact: true })).toBeVisible();
  await readiness.getByRole("button", { name: "Closed", exact: true }).press("Enter");
  await expect(page.getByRole("heading", { name: "Sign in to Open Compliance", exact: true })).toBeVisible();
  await expect(readiness).toHaveCount(0);
  access = { ...actor, role: "reviewer" };
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Overview", level: 1, exact: true })).toBeVisible();
  await expect(readiness).toHaveCount(0);
  expect(reads).toBe(2);
});
