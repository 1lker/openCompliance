import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { truncateMiddle } from "../src/ui/truncate";
import { scanAccessibility } from "./support/accessibility";
import { person } from "./support/people";
import { notifications } from "./support/toast";

type Row = components["schemas"]["OverdueEvidenceRequest"];
type EvidenceRequest = import("../src/controls/evidenceRequestTransport").EvidenceRequest;
type OverdueScope = components["schemas"]["OverdueScope"];
const actor = { workspaceId: "overdue-fixture", memberId: "fixture-operator", role: "operator" } satisfies WorkspaceAccess;
const old: Row = {
  id: "9007199254740993", controlId: "9007199254740995", controlRevision: 1, controlTitle: "Original deployment control",
  prompt: "Provide the deployment receipt", assigneeMemberId: actor.memberId, assigneeActive: true,
  assignee: person(actor.memberId, "Priya Shah"),
  dueOn: "2026-12-03", requestedAt: "2026-12-02T03:00:00Z", requestedByMemberId: "requesting-operator",
};
const second: Row = { ...old, controlId: "9007199254740997", prompt: "Confirm the original custodian" };
const third: Row = { ...old, id: "9007199254740997", prompt: "Produce the approval record", dueOn: "2026-12-05" };
const former: Row = { ...third, assigneeMemberId: "former-operator", assigneeActive: false,
  assignee: person("former-operator", "Marco Alvarez", false),
  prompt: `Record the former owner’s receipt ${"r".repeat(260)}` };
const current: Control = {
  id: old.controlId, title: "Current deployment control", objective: "Maintain deployment evidence.", scope: "Fixture deployments",
  ownerMemberId: actor.memberId, ownerActive: true, applicability: "applicable", applicabilityRationale: null, nextReviewOn: "2027-01-15",
  createdAt: "2026-11-03T08:11:00Z", createdByMemberId: actor.memberId,
  revision: 3, revisedAt: "2026-12-03T08:11:00Z", revisedByMemberId: actor.memberId,
};
const request: EvidenceRequest = { ...old, status: "open", overdue: true, submission: null };
const readiness = /\/api\/workspace\/readiness\/evidence-requests(?:\?|$)/;
const exactControl = `**/api/controls/${old.controlId}/revisions`;
const exactRequest = `**/api/controls/${old.controlId}/evidence-requests/${old.id}`;
const focusPath = `/controls?control=${old.controlId}&request=${old.id}`;
const plainControlsTitle = "Controls · Open Compliance";
const focusedControlTitle = `${current.title} · ${plainControlsTitle}`;
const asOf = "2026-12-10";

function cursor(row: Row) {
  return { dueOn: row.dueOn, id: row.id, controlId: row.controlId };
}

function pageBody(scope: OverdueScope, requests: Row[], totalOverdue = requests.length, nextAfter: Row | null = null, date = asOf) {
  return { access: actor, scope, asOf: date, requests, totalOverdue, nextAfter: nextAfter && cursor(nextAfter) };
}

async function mockWorkspace(page: Page, getAccess: () => WorkspaceAccess | undefined = () => actor) {
  await page.route("**/api/session", (route) => {
    const access = getAccess();
    return access ? route.fulfill({ json: access }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/overview", (route) => route.fulfill({ json: { access: getAccess(), total: 0, passed: 0, failed: 0,
    insufficientEvidence: 0, repositoryCount: 0, latestCheckedAt: null, recentChecks: [] } }));
  await page.route("**/api/connectors/github/schedule*", (route) => route.fulfill({ status: 404 }));
  await page.route("**/api/remediations/github*", (route) => route.fulfill({ status: 404 }));
}

function panel(page: Page) {
  return page.getByRole("region", { name: "Overdue evidence requests", exact: true });
}

function focused(page: Page) {
  return page.getByRole("region", { name: "Evidence request", exact: true });
}

function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((release) => { resolve = release; });
  return { promise, resolve };
}

test("opens an exact overdue request by keyboard and submits evidence to its pinned revision", async ({ page }) => {
  await page.addInitScript(() => {
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText: async (text: string) => { (window as unknown as { copied: string }).copied = text; } },
    });
  });
  await mockWorkspace(page);
  let complete = false;
  let genericReads = 0;
  const found: string[] = [];
  await page.route(readiness, (route) => route.fulfill({ json: pageBody("mine", complete ? [] : [old]) }));
  await page.route("**/api/controls", (route) => { genericReads += 1; return route.abort(); });
  await page.route(`**/api/controls/${old.controlId}/evidence-requests`, (route) => { genericReads += 1; return route.abort(); });
  await page.route(exactControl, (route) => {
    found.push("latest control");
    return route.fulfill({ json: { access: actor, revisions: [current], nextBefore: null } });
  });
  await page.route(exactRequest, (route) => {
    found.push("exact request");
    return route.fulfill({ json: { access: actor, request } });
  });
  let body: components["schemas"]["SubmitEvidenceRequest"] | undefined;
  const digest = `sha256:${"a".repeat(64)}`;
  await page.route(`${exactRequest}/submit`, (route) => {
    body = route.request().postDataJSON();
    complete = true;
    return route.fulfill({ status: 201, json: { access: actor, request: {
      ...request, status: "submitted", overdue: false,
      submission: { attempt: 1, submittedAt: "2026-12-10T01:02:03Z", submittedByMemberId: actor.memberId, manualEvidenceId: null,
        evidence: {
          controlRevision: 1, title: "Custody receipt", documentReference: "rotation-2026", documentDigest: digest,
          evidenceOn: "2026-12-10", coversFrom: null, coversTo: null, validUntil: null, recordedAt: "2026-12-10T01:02:03Z",
        } },
    } } });
  });

  await page.goto("/");
  const overdue = panel(page);
  await expect(overdue.getByRole("radio", { name: "Assigned to me", exact: true })).toBeChecked();
  await expect(overdue).toContainText("1 overdue · As of 10 Dec 2026 (UTC)");
  const link = overdue.getByRole("link", { name: old.prompt, exact: true });
  await expect(link).toHaveAttribute("href", focusPath);
  await link.press("Enter");
  const entry = focused(page);
  await expect(entry.getByRole("heading", { name: "Evidence request", exact: true })).toBeFocused();
  await expect(entry).toContainText(`Current control · ${current.title} · Revision 3`);
  await expect(page).toHaveTitle(/^Current deployment control · /);
  await expect(entry).toContainText(`${old.controlTitle} · Revision 1`);
  await expect(entry.getByRole("button", { name: "Request evidence", exact: true })).toHaveCount(0);
  await entry.getByRole("button", { name: "Submit evidence", exact: true }).press("Enter");
  const form = page.getByRole("dialog", { name: "Submit evidence", exact: true });
  await form.getByRole("radio", { name: "Reference a document kept elsewhere" }).check();
  await form.getByLabel("Evidence title").fill("Custody receipt");
  await form.getByLabel("Evidence date").fill("2026-12-10");
  await form.getByLabel("Custodian document reference").fill("rotation-2026");
  await form.getByLabel("SHA-256 checksum").fill("a".repeat(64));
  await form.getByRole("button", { name: "Submit evidence", exact: true }).press("Enter");
  await expect(notifications(page).getByText("Evidence submitted.", { exact: true })).toBeVisible();
  await expect(entry).toContainText("Control revision 1");
  await expect(entry).toContainText(truncateMiddle(digest));
  await expect(entry).not.toContainText(digest);
  await entry.getByRole("button", { name: "Copy SHA-256 hash", exact: true }).click();
  await expect.poll(() => page.evaluate(() => (window as unknown as { copied?: string }).copied)).toBe(digest);
  expect(body).toEqual({ workspaceId: actor.workspaceId, memberId: actor.memberId, requestId: body?.requestId,
    submission: { kind: "record", title: "Custody receipt", documentReference: "rotation-2026", documentDigest: digest, evidenceOn: "2026-12-10" } });
  expect(found).toEqual(["latest control", "exact request"]);
  expect(genericReads).toBe(0);
  await page.goBack();
  await expect(overdue).toContainText("No overdue evidence requests assigned to you.");
});

test("paginates using the exact composite cursor and shows inactive assignees only in their actual scope", { tag: "@narrow" }, async ({ page }) => {
  await mockWorkspace(page);
  const last = { ...third, id: "9007199254740998", prompt: "Confirm final overdue approval" };
  const seen: Array<{ scope: string | null; due: string | null; id: string | null; control: string | null }> = [];
  let ready = false;
  await page.route(readiness, (route) => {
    const query = new URL(route.request().url()).searchParams;
    const scope = query.get("scope");
    seen.push({ scope, due: query.get("afterDueOn"), id: query.get("afterId"), control: query.get("afterControlId") });
    if (!ready) return route.fulfill({ status: 503, json: { error: "access_unavailable" } });
    if (scope === "all") return route.fulfill({ json: pageBody("all", [old, second, former]) });
    if (query.get("afterId") === third.id) return route.fulfill({ json: pageBody("mine", [last], 4) });
    if (query.has("afterId")) return route.fulfill({ json: pageBody("mine", [third], 4, third) });
    return route.fulfill({ json: pageBody("mine", [old, second], 4, second) });
  });
  await page.goto("/");
  const overdue = panel(page);
  // The failure is the page's one banner; the section says it has nothing to show.
  const failure = page.getByRole("alert").filter({ hasText: /Could not load .*overdue evidence requests/ });
  await expect(failure).toBeVisible();
  await expect(overdue.getByText("Not available", { exact: true })).toBeVisible();
  ready = true;
  await page.locator(".astryx-banner").filter({ has: failure }).getByRole("button", { name: "Retry", exact: true }).press("Enter");
  const links = overdue.getByRole("link");
  await expect(links).toHaveText([old.prompt, second.prompt]);
  const loadMore = overdue.getByRole("button", { name: "Load more overdue requests", exact: true });
  await loadMore.press("Enter");
  await expect(links).toHaveText([old.prompt, second.prompt, third.prompt]);
  await expect(loadMore).toBeFocused();
  expect(seen[2]).toEqual({ scope: "mine", due: second.dueOn, id: second.id, control: second.controlId });
  await loadMore.press("Enter");
  await expect(overdue.getByRole("link", { name: last.prompt, exact: true })).toBeFocused();
  await expect(loadMore).toHaveCount(0);
  await overdue.getByRole("radio", { name: "All overdue", exact: true }).press("Enter");
  await expect(links).toHaveText([old.prompt, second.prompt, former.prompt]);
  const inactive = overdue.getByRole("listitem").filter({ hasText: former.prompt });
  await expect(inactive).toContainText("Marco Alvarez");
  await expect(inactive).toContainText("Assignee");
  await expect(inactive).toContainText("Left the workspace");
  await expect(inactive).not.toContainText(former.assigneeMemberId);
  await expect(overdue.getByRole("radio", { name: "All overdue", exact: true })).toBeFocused();
  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("refreshes the full first page after the UTC day changes during paging", async ({ page }) => {
  await mockWorkspace(page);
  let day = asOf;
  await page.route(readiness, (route) => {
    if (new URL(route.request().url()).searchParams.has("afterId")) {
      day = "2026-12-11";
      return route.fulfill({ json: pageBody("mine", [third], 3, null, day) });
    }
    return route.fulfill({ json: day === asOf ? pageBody("mine", [old, second], 3, second)
      : pageBody("mine", [old], 1, null, day) });
  });
  await page.goto("/");
  const overdue = panel(page);
  await expect(overdue.getByRole("link", { name: old.prompt, exact: true })).toBeVisible();
  await overdue.getByRole("button", { name: "Load more overdue requests" }).press("Enter");
  await expect(overdue).toContainText("1 overdue · As of 11 Dec 2026 (UTC)");
  await expect(overdue.getByRole("link")).toHaveText([old.prompt]);
  await expect(overdue.getByRole("heading", { name: "Overdue evidence requests" })).toBeFocused();
});

test("terminal paging leaves focus where the user moved it while waiting", async ({ page }) => {
  await mockWorkspace(page);
  const held = deferred();
  await page.route(readiness, async (route) => {
    if (new URL(route.request().url()).searchParams.has("afterId")) {
      await held.promise;
      return route.fulfill({ json: pageBody("mine", [third], 2) });
    }
    return route.fulfill({ json: pageBody("mine", [old], 2, old) });
  });
  await page.goto("/");
  const overdue = panel(page);
  const laterPage = page.waitForRequest((request) => readiness.test(request.url()) && new URL(request.url()).searchParams.has("afterId"));
  const all = overdue.getByRole("radio", { name: "All overdue", exact: true });
  try {
    await overdue.getByRole("button", { name: "Load more overdue requests", exact: true }).press("Enter");
    await laterPage;
    await all.focus();
  } finally {
    held.resolve();
  }
  await expect(overdue.getByRole("link", { name: third.prompt, exact: true })).toBeVisible();
  await expect(all).toBeFocused();
});

test("ignores a held older-scope response after switching the filter", async ({ page }) => {
  await mockWorkspace(page);
  const held = deferred();
  const settled = deferred();
  await page.route(readiness, async (route) => {
    if (new URL(route.request().url()).searchParams.get("scope") === "all") {
      return route.fulfill({ json: pageBody("all", [former]) });
    }
    await held.promise;
    try {
      await route.fulfill({ json: pageBody("mine", [old]) });
    } catch {
      // The active overview scope now belongs to the All filter.
    } finally {
      settled.resolve();
    }
  });
  const initial = page.waitForRequest(readiness);
  const overdue = panel(page);
  try {
    await page.goto("/");
    await initial;
    await overdue.getByRole("radio", { name: "All overdue", exact: true }).press("Enter");
    await expect(overdue.getByRole("link", { name: former.prompt, exact: true })).toBeVisible();
  } finally {
    held.resolve();
    await settled.promise;
  }
  await expect(overdue.getByRole("link")).toHaveText([former.prompt]);
});

async function mockEmptyControlDetail(page: Page, controlId: string) {
  await page.route(new RegExp(`/api/controls/${controlId}/evidence-items/library-changes(?:\\?|$)`), (route) =>
    route.fulfill({ json: { access: actor, version: 1, changes: [] } }));
  await page.route(new RegExp(`/api/controls/${controlId}/evidence-items(?:\\?|$)`), (route) =>
    route.fulfill({ json: { access: actor, items: [], nextAfter: null } }));
  await page.route(new RegExp(`/api/controls/${controlId}/evidence-links(?:\\?|$)`), (route) =>
    route.fulfill({ json: { access: actor, links: [], nextBefore: null } }));
  await page.route(new RegExp(`/api/controls/${controlId}/evidence-requests(?:\\?|$)`), (route) =>
    route.fulfill({ json: { access: actor, requests: [], nextBefore: null } }));
  await page.route(new RegExp(`/api/controls/${controlId}/manual-evidence(?:\\?|$)`), (route) =>
    route.fulfill({ json: { access: actor, evidence: [], nextBefore: null } }));
  await page.route(new RegExp(`/api/controls/${controlId}/document-pins(?:\\?|$)`), (route) =>
    route.fulfill({ json: { access: actor, pins: [], nextBefore: null } }));
  await page.route(new RegExp(`/api/controls/${controlId}/prowler-evidence(?:\\?|$)`), (route) =>
    route.fulfill({ json: { access: actor, evidence: [], configuredAccountId: null, nextBefore: null } }));
  await page.route(new RegExp(`/api/controls/${controlId}/prowler-findings(?:\\?|$)`), (route) =>
    route.fulfill({
      json: {
        access: actor, controlId, catalogRuleIds: [],
        summary: { passingCount: 0, failingCount: 0, exceptedCount: 0, insufficientEvidenceCount: 0, notAssessedCount: 0, hasPassingEvidence: false },
        scopeAssessments: [], findings: [], nextAfter: null,
      },
    }));
}

test("a mismatched exact request never reveals another request or falls back to the control catalogue", async ({ page }) => {
  await mockWorkspace(page);
  await mockEmptyControlDetail(page, old.controlId);
  let requested = 0;
  let outcome: "mismatched-id" | "mismatched-control" | "not-found" | "server-error" | "ok" = "mismatched-id";
  let holdRequest: ReturnType<typeof deferred> | undefined;

  await page.route(exactControl, (route) => route.fulfill({ json: { access: actor, revisions: [current], nextBefore: null } }));
  await page.route(exactRequest, async (route) => {
    requested += 1;
    const held = holdRequest;
    if (held) await held.promise;
    if (outcome === "mismatched-id") {
      return route.fulfill({ json: { access: actor, request: { ...request, id: second.controlId, prompt: "Unexpected request" } } });
    }
    if (outcome === "mismatched-control") {
      return route.fulfill({ json: { access: actor, request: { ...request, controlId: second.controlId, prompt: "Unexpected request" } } });
    }
    if (outcome === "not-found") {
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    }
    if (outcome === "server-error") {
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    return route.fulfill({ json: { access: actor, request } });
  });

  // Mismatched request id keeps the plain Controls title and reveals neither request nor control.
  await page.goto(focusPath);
  await expect(page.getByRole("alert").filter({ hasText: "Evidence request unavailable." })).toBeVisible();
  await expect(page.getByText("Unexpected request", { exact: true })).toHaveCount(0);
  await expect(page.getByText(/Current deployment control/)).toHaveCount(0);
  await expect(page).toHaveTitle(plainControlsTitle);

  // Request belonging to another control also keeps the plain Controls title.
  outcome = "mismatched-control";
  await page.goto(focusPath);
  await expect(page.getByRole("alert").filter({ hasText: "Evidence request unavailable." })).toBeVisible();
  await expect(page.getByText("Unexpected request", { exact: true })).toHaveCount(0);
  await expect(page.getByText(/Current deployment control/)).toHaveCount(0);
  await expect(page).toHaveTitle(plainControlsTitle);

  // Malformed duplicate request query parameter does not fetch the request and keeps the plain title.
  await page.goto(`${focusPath}&request=5`);
  await expect(page.getByRole("alert").filter({ hasText: "Evidence request unavailable." })).toBeVisible();
  await expect(page).toHaveTitle(plainControlsTitle);
  expect(requested).toBe(2);

  // 404 after control revisions resolve keeps the plain Controls title.
  outcome = "not-found";
  await page.goto(focusPath);
  await expect(page.getByRole("alert").filter({ hasText: "Evidence request unavailable." })).toBeVisible();
  await expect(page.getByText(/Current deployment control/)).toHaveCount(0);
  await expect(page).toHaveTitle(plainControlsTitle);

  // 500 after control revisions resolve keeps the plain Controls title.
  outcome = "server-error";
  await page.goto(focusPath);
  const errorAlert = page.getByRole("alert").filter({ hasText: "Could not load the evidence request." });
  await expect(errorAlert).toBeVisible();
  await expect(page.getByText(/Current deployment control/)).toHaveCount(0);
  await expect(page).toHaveTitle(plainControlsTitle);

  // Loading keeps the plain Controls title after control revisions resolve, then names the control once loaded.
  outcome = "ok";
  const retryHold = deferred();
  holdRequest = retryHold;
  const retryStarted = page.waitForRequest(exactRequest);
  try {
    await page.getByRole("button", { name: "Retry", exact: true }).click();
    await retryStarted;
    await expect(page.getByRole("status", { name: "Loading evidence request", exact: true })).toBeVisible();
    await page.evaluate(() => new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
    await expect(page).toHaveTitle(plainControlsTitle);
    await expect(page.getByText(/Current deployment control/)).toHaveCount(0);
  } finally {
    holdRequest = undefined;
    retryHold.resolve();
  }
  await expect(focused(page).getByRole("heading", { name: "Evidence request", exact: true })).toBeVisible();
  await expect(page).toHaveTitle(focusedControlTitle);

  // Control detail with no request focused still sets the control record title without clashing.
  await page.getByRole("navigation", { name: "Evidence request navigation" })
    .getByRole("link", { name: current.title, exact: true })
    .click();
  await expect(page.getByRole("heading", { level: 1, name: current.title, exact: true })).toBeVisible();
  await expect(page).toHaveTitle(focusedControlTitle);

  // Navigating back from loaded control detail to a loading then 404 focused request clears the control title.
  outcome = "not-found";
  const backHold = deferred();
  holdRequest = backHold;
  const backStarted = page.waitForRequest(exactRequest);
  try {
    await page.goBack();
    await backStarted;
    await expect(page.getByRole("status", { name: "Loading evidence request", exact: true })).toBeVisible();
    await page.evaluate(() => new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
    await expect(page).toHaveTitle(plainControlsTitle);
  } finally {
    holdRequest = undefined;
    backHold.resolve();
  }
  await expect(page.getByRole("alert").filter({ hasText: "Evidence request unavailable." })).toBeVisible();
  await expect(page).toHaveTitle(plainControlsTitle);
});

test("withholds malformed ordered rows and inconsistent terminal totals", async ({ page }) => {
  await mockWorkspace(page);
  await page.route(readiness, (route) => {
    const scope = new URL(route.request().url()).searchParams.get("scope");
    return route.fulfill({ json: scope === "mine" ? pageBody("mine", [second, old]) : pageBody("all", [former], 2) });
  });
  await page.goto("/");
  const overdue = panel(page);
  const unavailable = overdue
    .getByRole("alert")
    .filter({ has: page.getByRole("heading", { name: "Overdue evidence requests unavailable", level: 3, exact: true }) });
  await expect(unavailable).toBeVisible();
  await expect(overdue.getByRole("link")).toHaveCount(0);
  const allRead = page.waitForResponse((response) => new URL(response.url()).searchParams.get("scope") === "all");
  await overdue.getByRole("radio", { name: "All overdue", exact: true }).press("Enter");
  await allRead;
  await expect(unavailable).toBeVisible();
  await expect(overdue.getByRole("link")).toHaveCount(0);
});

test("keeps overdue requests and exact Controls detail private to workspace operators", async ({ page }) => {
  let access: WorkspaceAccess | undefined = { ...actor, role: "reviewer" };
  await mockWorkspace(page, () => access);
  let calls = 0;
  await page.route(readiness, (route) => { calls += 1; return route.abort(); });
  await page.route(exactControl, (route) => { calls += 1; return route.abort(); });
  await page.route(exactRequest, (route) => { calls += 1; return route.abort(); });
  await page.route("**/api/my-work", (route) => route.fulfill({
    json: {
      access,
      asOf: "2026-12-10T09:00:00Z",
      dueSoonDays: 7,
      asked: ["engagement"],
      groups: {
        overdue: { total: 0, items: [], nextCursor: null },
        dueSoon: { total: 0, items: [], nextCursor: null },
        upcoming: { total: 0, items: [], nextCursor: null },
        waiting: { total: 0, items: [], nextCursor: null },
        noDate: { total: 0, items: [], nextCursor: null },
      },
    },
  }));
  await page.goto("/");
  await expect(page).toHaveURL("/my-work");
  await expect(page.getByRole("heading", { level: 1, name: "My work", exact: true })).toBeVisible();
  await expect(panel(page)).toHaveCount(0);
  for (const role of ["reviewer", "tester"] as const) {
    access = { ...actor, role };
    await page.goto(focusPath);
    await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
    await expect(focused(page)).toHaveCount(0);
  }
  expect(calls).toBe(0);
});

test("shows the shared empty state when nothing is overdue and titles the unavailable banner", async ({ page }) => {
  await mockWorkspace(page);
  let unavailable = false;
  await page.route(readiness, (route) => {
    if (unavailable) return route.fulfill({ status: 404, json: { error: "not_found" } });
    const scope = (new URL(route.request().url()).searchParams.get("scope") ?? "mine") as OverdueScope;
    return route.fulfill({ json: pageBody(scope, []) });
  });

  await page.goto("/");
  const overdue = panel(page);
  await expect(overdue.getByRole("heading", { level: 3 })).toBeVisible();
  await expect(overdue.getByRole("link", { name: "Open Controls", exact: true })).toHaveAttribute("href", "/controls");
  await expect(overdue.getByRole("listitem")).toHaveCount(0);

  await overdue.getByRole("radio", { name: "All overdue", exact: true }).click();
  await expect(overdue.getByRole("heading", { level: 3 })).toBeVisible();
  await expect(overdue.getByRole("link", { name: "Open Controls", exact: true })).toHaveAttribute("href", "/controls");
  await expect(overdue.getByRole("listitem")).toHaveCount(0);

  unavailable = true;
  await overdue.getByRole("radio", { name: "Assigned to me", exact: true }).click();
  const alert = overdue.getByRole("alert");
  await expect(alert).toHaveCount(1);
  await expect(alert.getByRole("heading", { level: 3 })).toBeVisible();
  await expect(overdue.getByRole("listitem")).toHaveCount(0);
});

test("aligns a wrapped overdue mark to the first line and clips middots at every line break", { tag: "@webkit" }, async ({ page }) => {
  await mockWorkspace(page);
  await page.route(readiness, (route) => route.fulfill({ json: pageBody("mine", [old]) }));
  await page.goto("/");

  const overdue = panel(page);
  await expect(overdue.getByText("Overdue · due 3 Dec 2026 · 7 days late")).toBeVisible();

  const status = overdue.locator('[data-status-form="attention"]').first();
  const measured = await status.evaluate((el) => {
    const mark = el.querySelector<HTMLElement>(".oc-status-mark");
    const partsBox = el.querySelector<HTMLElement>(".oc-due-parts");
    const first = el.querySelector<HTMLElement>(".oc-due-part-first");
    const trailing = [...el.querySelectorAll<HTMLElement>(".oc-due-part")];
    if (!mark || !partsBox || !first || trailing.length < 2) {
      return { ok: false as const, reason: "missing due-parts structure" };
    }
    const firstRect = first.getBoundingClientRect();
    const secondRect = trailing[0]!.getBoundingClientRect();
    const thirdRect = trailing[1]!.getBoundingClientRect();
    const markRect = mark.getBoundingClientRect();
    const partsRect = partsBox.getBoundingClientRect();
    const prefixWidth = partsRect.left - markRect.left;
    const twoLineWidth = Math.ceil(prefixWidth + (secondRect.right - firstRect.left) + 8);
    const threeLineWidth = Math.ceil(prefixWidth + Math.max(firstRect.width, secondRect.width, thirdRect.width));
    return { ok: true as const, twoLineWidth, threeLineWidth };
  });
  expect(measured.ok, measured.ok ? undefined : measured.reason).toBe(true);
  if (!measured.ok) return;

  for (const [expectedLines, width] of [[2, measured.twoLineWidth], [3, measured.threeLineWidth]] as const) {
    const check = await status.evaluate((node, maxWidth) => {
      const el = node as HTMLElement;
      el.style.width = `${maxWidth}px`;
      try {
        const mark = el.querySelector<HTMLElement>(".oc-status-mark")!;
        const partsBox = el.querySelector<HTMLElement>(".oc-due-parts")!;
        const first = el.querySelector<HTMLElement>(".oc-due-part-first")!;
        const trailing = [...el.querySelectorAll<HTMLElement>(".oc-due-part")];
        const allParts = [first, ...trailing];
        const boxRect = partsBox.getBoundingClientRect();
        const markRect = mark.getBoundingClientRect();
        const firstRect = first.getBoundingClientRect();
        const lineCount = new Set(allParts.map((part) => Math.round(part.getBoundingClientRect().top))).size;
        const markCenterY = markRect.top + markRect.height / 2;
        const iconOnFirstLine = markCenterY >= firstRect.top && markCenterY <= firstRect.bottom;
        const sepChecks = trailing.map((part, idx) => {
          const sep = part.querySelector<HTMLElement>(".oc-due-sep");
          if (!sep) return { ok: false, reason: `missing separator ${idx}` };
          const prevRect = allParts[idx]!.getBoundingClientRect();
          const partRect = part.getBoundingClientRect();
          const sepRect = sep.getBoundingClientRect();
          const startsNewLine = partRect.top > prevRect.top + 4;
          if (startsNewLine) {
            const clipped = sepRect.right <= boxRect.left + 0.5 && getComputedStyle(partsBox).overflowX !== "visible";
            return { ok: clipped, reason: clipped ? "" : `wrapped sep not clipped: sep.right=${sepRect.right} box.left=${boxRect.left}` };
          }
          const between = sepRect.left >= prevRect.right - 0.5
            && sepRect.left >= boxRect.left - 0.5
            && sepRect.right <= partRect.right + 0.5;
          return { ok: between, reason: between ? "" : `inline sep misaligned: sep=[${sepRect.left},${sepRect.right}] prev.right=${prevRect.right}` };
        });
        return { lineCount, iconOnFirstLine, sepChecks };
      } finally {
        el.style.width = "";
      }
    }, width);

    expect(check.lineCount, `width=${width}`).toBe(expectedLines);
    expect(check.iconOnFirstLine, `width=${width}`).toBe(true);
    for (const sepCheck of check.sepChecks) {
      expect(sepCheck.ok, `width=${width}: ${sepCheck.reason}`).toBe(true);
    }
  }
});
