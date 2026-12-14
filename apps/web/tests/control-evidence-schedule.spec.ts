import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { EvidencePeriodPage } from "../src/controls/evidencePeriodsTransport";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import type { ControlEvidenceReadiness, ScopeEvidenceControl } from "../src/scoped-control-evidence/transport";

type ScopeEntry = components["schemas"]["ScopeEntry"];

const SCREENSHOTS = process.env.OC_SCREENSHOT_DIR;
const actor = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const priya = { id: "priya-shah", displayName: "Priya Shah", active: true };

const scope: ScopeEntry = {
  id: "41",
  kind: "system",
  name: "Northwind payments",
  description: "Card payments platform.",
  createdAt: "2026-01-05T09:00:00Z",
  createdByMemberId: actor.memberId,
};

const registerEntry = {
  ...scope,
  createdBy: priya,
  revision: 1,
  revisedAt: scope.createdAt,
  revisedByMemberId: actor.memberId,
  revisedBy: priya,
  status: "active",
  latestPeriodId: "5",
  inScopeFrom: "2026-01-05",
  retiredOn: null,
  linkedControls: 4,
  linkedRisks: 0,
};

const accessReview: Control = {
  id: "73",
  title: "Quarterly access review",
  objective: "Review who can reach production every quarter.",
  scope: "Production accounts for Northwind payments.",
  ownerMemberId: actor.memberId,
  ownerActive: true,
  owner: priya,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-03-01",
  createdAt: "2026-01-05T09:00:00Z",
  createdByMemberId: actor.memberId,
  revision: 1,
  revisedAt: "2026-01-05T09:00:00Z",
  revisedByMemberId: actor.memberId,
  evidenceCadence: "periodic_manual",
  evidenceInterval: "quarterly",
  evidenceGraceDays: 14,
  evidenceAssigneeMemberId: null,
};

function row(id: string, title: string, freshness: ScopeEvidenceControl["freshness"], evidenced: boolean): ScopeEvidenceControl {
  return {
    id,
    title,
    revision: 1,
    ownerMemberId: actor.memberId,
    ownerActive: true,
    owner: priya,
    evidenceStatus: freshness?.state === "never_provided" ? "none" : freshness?.state === "stale" ? "stale" : "current",
    hasCurrentManualEvidence: freshness?.state !== "never_provided",
    hasCurrentCheckEvidence: false,
    currentCheckOutcomes: { passed: 0, failed: 0, insufficientEvidence: 0 },
    freshness,
    evidenced,
  };
}

const readiness: ControlEvidenceReadiness = {
  access: actor,
  scopeEntry: { id: scope.id, kind: scope.kind, name: scope.name },
  asOf: "2026-12-03T09:15:00Z",
  counts: {
    currentEvidence: 2,
    staleEvidence: 1,
    earlierEvidenceOnly: 0,
    noEvidence: 1,
    earlierScopeOnly: 0,
    currentCheckOutcomes: { passed: 0, failed: 0, insufficientEvidence: 0 },
    freshness: { current: 1, dueSoon: 1, stale: 1, neverProvided: 1, evidenced: 2, checkNotPassing: 0 },
  },
  controls: [
    row(accessReview.id, accessReview.title, { state: "stale", date: "2026-09-30" }, false),
    row("72", "Monthly backup restore test", { state: "due_soon", date: "2026-12-15" }, true),
    row("71", "Production change approval", { state: "current", date: "2026-12-02" }, true),
    row("70", "Annual penetration test", { state: "never_provided", date: null }, false),
  ],
  nextBefore: null,
};

const openRequest = { id: "904", submitted: false, covered: false, overdue: true, assignee: priya, assigneeActive: true, reassignedFrom: null, dueOn: "2026-10-15" };
const submittedRequest = { id: "903", submitted: true, covered: false, overdue: false, assignee: priya, assigneeActive: true, reassignedFrom: null, dueOn: "2026-07-15" };

const periods: EvidencePeriodPage = {
  access: actor,
  asOf: "2026-12-03T09:15:00Z",
  revision: 1,
  evidenceCadence: "periodic_manual",
  evidenceInterval: "quarterly",
  periods: [
    { start: "2026-10-01", end: "2026-12-31", state: "open", revision: 1, evidenceCount: 0, otherRevisionEvidence: [],
      request: openRequest },
    { start: "2026-07-01", end: "2026-09-30", state: "covered", revision: 1, evidenceCount: 1, otherRevisionEvidence: [],
      request: submittedRequest },
    { start: "2026-04-01", end: "2026-06-30", state: "gap", revision: 1, evidenceCount: 0, otherRevisionEvidence: [], request: null },
    { start: "2026-01-01", end: "2026-03-31", state: "covered", revision: 1, evidenceCount: 2, otherRevisionEvidence: [], request: null },
  ],
  nextBefore: null,
};

/**
 * The same control after revision 4 took effect this quarter: a record left on revision 3 in this
 * quarter, two earlier quarters with records added on revision 4, and a quarter that ended under
 * revision 2, which asked for no recurring evidence.
 */
const revisedPeriods: EvidencePeriodPage = {
  ...periods,
  revision: 4,
  periods: [
    { start: "2026-10-01", end: "2026-12-31", state: "open", revision: 4, evidenceCount: 0,
      otherRevisionEvidence: [{ revision: 3, evidenceCount: 1, counted: false }], request: openRequest },
    { start: "2026-07-01", end: "2026-09-30", state: "covered", revision: 3, evidenceCount: 2,
      otherRevisionEvidence: [{ revision: 4, evidenceCount: 1, counted: true }], request: submittedRequest },
    { start: "2026-04-01", end: "2026-06-30", state: "covered", revision: 3, evidenceCount: 1,
      otherRevisionEvidence: [{ revision: 4, evidenceCount: 1, counted: true }], request: null },
    { start: "2026-01-01", end: "2026-03-31", state: "not_required", revision: 2, evidenceCount: 0,
      otherRevisionEvidence: [{ revision: 1, evidenceCount: 1, counted: false }], request: null },
  ],
};

async function mockWorkspace(page: Page, scoped: ControlEvidenceReadiness = readiness) {
  await page.route("**/api/session", (route) => route.fulfill({ json: actor }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/overview", (route) =>
    route.fulfill({ json: { access: actor, total: 0, passed: 0, failed: 0, insufficientEvidence: 0,
      repositoryCount: 0, latestCheckedAt: null, recentChecks: [] } }));
  await page.route("**/api/connectors/github/schedule*", (route) => route.fulfill({ status: 404 }));
  await page.route("**/api/connectors/github/coverage", (route) => route.fulfill({ status: 404 }));
  await page.route("**/api/remediations/github*", (route) => route.fulfill({ status: 404 }));
  await page.route("**/api/workspace/readiness/evidence-requests*", (route) =>
    route.fulfill({ json: { access: actor, scope: "mine", asOf: "2026-12-03", totalOverdue: 0, requests: [], nextAfter: null } }));
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: actor, entries: [registerEntry], nextBefore: null } }));
  await page.route(`**/api/program/scope/${scope.id}`, (route) =>
    route.fulfill({
      json: {
        access: actor,
        entry: registerEntry,
        periods: [{
          id: registerEntry.latestPeriodId, inScopeFrom: registerEntry.inScopeFrom, enteredAt: scope.createdAt,
          enteredByMemberId: actor.memberId, enteredBy: priya, entryReason: null,
          retiredOn: null, retiredAt: null, retiredByMemberId: null, retiredBy: null, retirementReason: null,
        }],
      },
    }));
  await page.route(`**/api/program/scope/${scope.id}/revisions`, (route) =>
    route.fulfill({
      json: {
        access: actor,
        revisions: [{
          revision: 1, name: scope.name, description: scope.description, revisedAt: scope.createdAt,
          revisedByMemberId: actor.memberId, revisedBy: priya,
        }],
        nextBefore: null,
      },
    }));
  await page.route(`**/api/program/scope/${scope.id}/open-work`, (route) =>
    route.fulfill({ json: { access: actor, evidenceRequests: [], openEvidenceRequests: 0 } }));
  await page.route(/\/api\/workspace\/readiness\/control-evidence(?:\?|$)/, (route) => route.fulfill({ json: scoped }));
  await page.route("**/api/workspace/members?*", (route) =>
    route.fulfill({ json: { access: actor, memberIds: [actor.memberId], nextAfter: null } }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: actor, controls: [accessReview], nextBefore: null } }));
  await page.route(`**/api/controls/${accessReview.id}/revisions*`, (route) =>
    route.fulfill({ json: { access: actor, revisions: [accessReview], nextBefore: null } }));
  await page.route(`**/api/controls/${accessReview.id}/evidence-periods*`, (route) => route.fulfill({ json: periods }));
  await page.route(`**/api/controls/${accessReview.id}/evidence-items*`, (route) =>
    route.fulfill({ json: { access: actor, items: [], nextAfter: null } }));
  await page.route(`**/api/controls/${accessReview.id}/evidence-items/library-changes*`, (route) =>
    route.fulfill({ json: { access: actor, version: 1, changes: [] } }));
  await page.route(`**/api/controls/${accessReview.id}/evidence-links*`, (route) =>
    route.fulfill({ json: { access: actor, links: [], nextBefore: null } }));
  await page.route(`**/api/controls/${accessReview.id}/evidence-requests*`, (route) =>
    route.fulfill({ json: { access: actor, requests: [], nextBefore: null } }));
  await page.route(`**/api/controls/${accessReview.id}/manual-evidence*`, (route) =>
    route.fulfill({ json: { access: actor, evidence: [], nextBefore: null } }));
  await page.route(`**/api/controls/${accessReview.id}/document-pins*`, (route) =>
    route.fulfill({ json: { access: actor, pins: [], nextBefore: null } }));
  await page.route(`**/api/controls/${accessReview.id}/prowler-evidence*`, (route) =>
    route.fulfill({ json: { access: actor, evidence: [], configuredAccountId: null, nextBefore: null } }));
  await page.route(`**/api/controls/${accessReview.id}/prowler-findings*`, (route) => {
    const controlId = /\/api\/controls\/([^/]+)\/prowler-findings/.exec(route.request().url())?.[1] ?? "12";
    return route.fulfill({
      json: {
        access: actor, controlId, catalogRuleIds: [],
        summary: { passingCount: 0, failingCount: 0, exceptedCount: 0, insufficientEvidenceCount: 0, notAssessedCount: 0, hasPassingEvidence: false },
        scopeAssessments: [], findings: [], nextAfter: null,
      },
    });
  });
}

async function capture(page: Page, name: string) {
  if (!SCREENSHOTS) return;
  const width = page.viewportSize()?.width ?? 1440;
  await page.screenshot({ path: `${SCREENSHOTS}/${name}-${width}.png`, fullPage: true });
}

test("shows stale and due-soon evidence for a scope entry in Program scope", async ({ page }) => {
  await mockWorkspace(page);
  await page.goto(`/program-scope?entry=${scope.id}`);
  const section = page.getByRole("dialog", { name: scope.name, exact: true })
    .getByRole("region", { name: "Control evidence", exact: true });
  await expect(section.getByRole("term").filter({ hasText: /^Evidenced$/ }).locator("+ dd")).toHaveText("2 of 4");
  await expect(section.getByRole("term").filter({ hasText: /^Due soon$/ }).locator("+ dd")).toHaveText("1");
  await expect(section.getByRole("term").filter({ hasText: /^Stale$/ }).locator("+ dd")).toHaveText("1");
  await expect(section.getByRole("term").filter({ hasText: /^Never provided$/ }).locator("+ dd")).toHaveText("1");
  await expect(section.getByText("Stale · collected 30 Sep 2026")).toBeVisible();
  await expect(section.getByText("Due 15 Dec 2026")).toBeVisible();
  await expect(section.getByText("Current · collected 2 Dec 2026")).toBeVisible();
  await expect(section.getByRole("list", { name: "Scoped controls", exact: true }).getByText("Never provided", { exact: true })).toBeVisible();
  await capture(page, "readiness-stale-due-soon-after");
});

test("lists each evidence period of a quarterly control with the skipped quarter as a gap", async ({ page }) => {
  await mockWorkspace(page);
  await page.goto(`/?view=controls&control=${accessReview.id}&revision=1`);
  await expect(page.getByRole("heading", { level: 1, name: accessReview.title, exact: true })).toBeVisible();
  const periodsRegion = page.getByRole("region", { name: "Evidence periods", exact: true });
  await expect(periodsRegion).toContainText("Recurring evidence");
  await expect(periodsRegion).toContainText("Every quarter");
  await expect(periodsRegion).toContainText("14 days of grace");
  const table = page.getByRole("table", { name: "Evidence periods" });
  await expect(table).toBeVisible();
  const rows = table.getByRole("row");
  await expect(rows).toHaveCount(5);
  await expect(rows.nth(3)).toContainText("1 Apr 2026 – 30 Jun 2026");
  await expect(rows.nth(3)).toContainText("Not covered");
  await expect(rows.nth(3)).toContainText("Not requested");
  await expect(rows.nth(1)).toContainText("Not covered yet");
  await expect(rows.nth(1)).toContainText("Priya Shah");
  await expect(rows.nth(2)).toContainText("Covered · 1 record");
  await capture(page, "control-detail-gap-after");
});

test("names the revision behind each period of a revised control and every record left on another revision", async ({ page }) => {
  await mockWorkspace(page);
  await page.route(`**/api/controls/${accessReview.id}/evidence-periods*`, (route) => route.fulfill({ json: revisedPeriods }));
  await page.goto(`/?view=controls&control=${accessReview.id}&revision=1`);
  const rows = page.getByRole("table", { name: "Evidence periods" }).getByRole("row");
  await expect(rows).toHaveCount(5);
  await expect(rows.nth(1)).toContainText("Not covered yet");
  await expect(rows.nth(1)).toContainText("1 record on revision 3, not counted");
  await expect(rows.nth(1)).not.toContainText("Judged under");
  await expect(rows.nth(1)).toContainText("Priya Shah");
  await expect(rows.nth(2)).toContainText("Covered · 2 records");
  await expect(rows.nth(2)).toContainText("Judged under revision 3");
  await expect(rows.nth(2)).toContainText("1 of 2 records on revision 4, recorded after this period ended");
  await expect(rows.nth(3)).toContainText("Covered · 1 record");
  await expect(rows.nth(3)).toContainText("Recorded on revision 4, after this period ended");
  await expect(rows.nth(3)).not.toContainText("1 record on revision 4");
  await expect(rows.nth(4)).toContainText("Not required");
  await expect(rows.nth(4)).toContainText("Under revision 2");
  await expect(rows.nth(4)).not.toContainText("Covered");
  await expect(rows.nth(4)).not.toContainText("Not covered");
  await expect(rows.nth(4)).not.toContainText("Judged under");
  await expect(rows.nth(4)).toContainText("1 record on revision 1, not counted");
});

test("asks for the interval, grace window and assignee only for recurring evidence", async ({ page }) => {
  await mockWorkspace(page);
  await page.goto("/?view=controls");
  await page.getByRole("button", { name: "New control" }).click();
  const form = page.getByRole("dialog", { name: "New control" });
  await expect(form.getByRole("combobox", { name: "Collection interval" })).toHaveCount(0);
  await form.getByRole("combobox", { name: "Evidence type" }).click();
  await page.getByRole("option", { name: /^Recurring evidence/ }).click();
  await expect(form.getByRole("combobox", { name: "Collection interval" })).toBeVisible();
  await expect(form.getByLabel("Grace window")).toBeVisible();
  await expect(form.getByRole("combobox", { name: "Evidence assignee" })).toBeVisible();
  await capture(page, "control-form-periodic-after");
  await form.getByRole("combobox", { name: "Evidence type" }).click();
  await page.getByRole("option", { name: /^Design evidence/ }).click();
  await expect(form.getByRole("combobox", { name: "Collection interval" })).toHaveCount(0);
});

test("failed older evidence periods page retries in place without re-reading page 1 and restores paging until exhausted", async ({ page }) => {
  await mockWorkspace(page);
  const cursors: Array<string | null> = [];
  let remainingPage2Failures = 2;

  const page1Periods: EvidencePeriodPage = {
    ...periods,
    periods: periods.periods.slice(0, 2),
    nextBefore: "2026-07-01",
  };
  const page2Periods: EvidencePeriodPage = {
    ...periods,
    periods: periods.periods.slice(2, 4),
    nextBefore: "2026-01-01",
  };
  const page3Periods: EvidencePeriodPage = {
    ...periods,
    periods: [
      { start: "2025-10-01", end: "2025-12-31", state: "covered", revision: 1, evidenceCount: 1, otherRevisionEvidence: [], request: null },
    ],
    nextBefore: null,
  };

  await page.route(`**/api/controls/${accessReview.id}/evidence-periods*`, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    cursors.push(before);
    if (before === null) return route.fulfill({ json: page1Periods });
    if (before === "2026-07-01") {
      if (remainingPage2Failures > 0) {
        remainingPage2Failures -= 1;
        return route.fulfill({ status: 500, json: { error: "internal_error" } });
      }
      return route.fulfill({ json: page2Periods });
    }
    if (before === "2026-01-01") return route.fulfill({ json: page3Periods });
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  await page.goto(`/?view=controls&control=${accessReview.id}&revision=1`);
  const region = page.getByRole("region", { name: "Evidence periods", exact: true });
  const table = region.getByRole("table", { name: "Evidence periods" });
  const loadOlder = region.getByRole("button", { name: "Load older periods", exact: true });
  const alert = region.getByRole("alert");
  const banner = region.locator(".astryx-banner").filter({ has: page.getByRole("alert") });
  const retry = banner.getByRole("button", { name: "Retry", exact: true });

  await expect(table.getByRole("row")).toHaveCount(3);
  await expect(table).toContainText("1 Oct 2026 – 31 Dec 2026");
  await expect(table).toContainText("1 Jul 2026 – 30 Sep 2026");
  await expect(loadOlder).toBeVisible();

  await loadOlder.click();
  await expect(alert).toBeVisible();
  await expect(retry).toBeVisible();
  await expect(loadOlder).toHaveCount(0);
  await expect(table.getByRole("row")).toHaveCount(3);
  await expect(table).toContainText("1 Oct 2026 – 31 Dec 2026");
  await expect(table).toContainText("1 Jul 2026 – 30 Sep 2026");
  expect(cursors).toEqual([null, "2026-07-01"]);

  // A consecutive failure on Retry keeps the banner, Retry button, loaded rows, and cursor intact.
  await retry.click();
  await expect.poll(() => cursors.length).toBe(3);
  await expect(alert).toBeVisible();
  await expect(retry).toBeVisible();
  await expect(loadOlder).toHaveCount(0);
  await expect(table.getByRole("row")).toHaveCount(3);
  expect(cursors).toEqual([null, "2026-07-01", "2026-07-01"]);

  await retry.click();
  await expect(alert).toHaveCount(0);
  await expect(table.getByRole("row")).toHaveCount(5);
  await expect(table).toContainText("1 Oct 2026 – 31 Dec 2026");
  await expect(table).toContainText("1 Jul 2026 – 30 Sep 2026");
  await expect(table).toContainText("1 Apr 2026 – 30 Jun 2026");
  await expect(table).toContainText("1 Jan 2026 – 31 Mar 2026");
  expect(cursors).toEqual([null, "2026-07-01", "2026-07-01", "2026-07-01"]);
  await expect(loadOlder).toBeVisible();

  await loadOlder.click();
  await expect(table.getByRole("row")).toHaveCount(6);
  await expect(table).toContainText("1 Oct 2025 – 31 Dec 2025");
  await expect(loadOlder).toHaveCount(0);
  await expect(alert).toHaveCount(0);
  expect(cursors).toEqual([null, "2026-07-01", "2026-07-01", "2026-07-01", "2026-01-01"]);
});

test("a period that evidence covered before its request was answered reads the request as covered and asks for nothing (IAN-782)", async ({ page }) => {
  await mockWorkspace(page);
  const covered: EvidencePeriodPage = {
    ...periods,
    periods: [
      { start: "2026-10-01", end: "2026-12-31", state: "covered", revision: 1, evidenceCount: 1, otherRevisionEvidence: [],
        request: { ...openRequest, covered: true, overdue: false } },
      ...periods.periods.slice(1),
    ],
  };
  await page.route(`**/api/controls/${accessReview.id}/evidence-periods*`, (route) => route.fulfill({ json: covered }));
  await page.goto(`/?view=controls&control=${accessReview.id}&revision=1`);
  const row = page.getByRole("table", { name: "Evidence periods" }).getByRole("row").nth(1);
  await expect(row).toContainText("1 Oct 2026 – 31 Dec 2026");
  await expect(row).toContainText("Priya Shah");
  await expect(row).toContainText("Covered by other evidence");
  await expect(row).not.toContainText("Due 15 Oct 2026");
  await expect(row.getByRole("button", { name: /Submit evidence|Upload evidence/ })).toHaveCount(0);
});

test("a period only a failed check covers keeps its request waiting for the assignee (IAN-904)", async ({ page }) => {
  await mockWorkspace(page);
  const failedCheckOnly: EvidencePeriodPage = {
    ...periods,
    periods: [
      { start: "2026-10-01", end: "2026-12-31", state: "covered", revision: 1, evidenceCount: 1, otherRevisionEvidence: [],
        request: openRequest },
      ...periods.periods.slice(1),
    ],
  };
  await page.route(`**/api/controls/${accessReview.id}/evidence-periods*`, (route) => route.fulfill({ json: failedCheckOnly }));
  await page.goto(`/?view=controls&control=${accessReview.id}&revision=1`);
  const row = page.getByRole("table", { name: "Evidence periods" }).getByRole("row").nth(1);
  await expect(row).toContainText("1 Oct 2026 – 31 Dec 2026");
  await expect(row).toContainText("Due 15 Oct 2026");
  await expect(row).not.toContainText("Covered by other evidence");
  await expect(row.getByRole("button", { name: "Submit evidence", exact: true })).toHaveCount(1);
});

test("Upload evidence is offered on an uncovered period only to a member who may add evidence to the control", async ({ page }) => {
  await mockWorkspace(page);
  await page.goto(`/?view=controls&control=${accessReview.id}&revision=1`);
  const gap = page.getByRole("table", { name: "Evidence periods" }).getByRole("row").filter({ hasText: "1 Apr 2026 – 30 Jun 2026" });
  await expect(gap.getByRole("button", { name: "Upload evidence", exact: true })).toBeVisible();

  // A control owner who does not own this control may read it but not add evidence to it.
  const ownsOthers = {
    ...actor, presets: ["control_owner"], capabilities: [{ capability: "contribution", reach: "own_controls" }],
  } satisfies WorkspaceAccess;
  const omars: Control = { ...accessReview, ownerMemberId: "omar-haddad", owner: { id: "omar-haddad", displayName: "Omar Haddad", active: true } };
  await page.route("**/api/session", (route) => route.fulfill({ json: ownsOthers }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: ownsOthers, controls: [omars], nextBefore: null } }));
  await page.route(`**/api/controls/${accessReview.id}/revisions*`, (route) =>
    route.fulfill({ json: { access: ownsOthers, revisions: [omars], nextBefore: null } }));
  await page.reload();
  await expect(gap).toContainText("Not requested");
  await expect(gap.getByRole("button", { name: "Upload evidence", exact: true })).toHaveCount(0);
});
