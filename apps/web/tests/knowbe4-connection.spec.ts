import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Knowbe4Connection } from "../src/knowbe4-connection/transport";
import { scanAccessibility } from "./support/accessibility";
import { expectNotSetUp } from "./support/notSetUp";
import { dismissToasts, notifications } from "./support/toast";

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" } satisfies WorkspaceAccess;
const tester = { workspaceId: "northwind", memberId: "elena-vargas", role: "tester" } satisfies WorkspaceAccess;
const participant = { workspaceId: "northwind", memberId: "sam-patel", role: "participant" } satisfies WorkspaceAccess;

const connectionPath = "**/api/connectors/knowbe4";
const runPath = "**/api/connectors/knowbe4/runs";
const schedulePath = "**/api/connectors/knowbe4/schedule";
const disconnectPath = "**/api/connectors/inventory/knowbe4/disconnect";
const reconnectPath = "**/api/connectors/inventory/knowbe4/reconnect";
const catalogPath = /\/api\/test-catalog(?:\?|$)/;

const RULE_ID = "knowbe4-training-completion";
const RULE_TITLE = "Every active person completed security awareness training in the window";

const defaultScopes: Knowbe4Connection["scopes"] = [
  { scope: "GET /v1/account", purpose: "Read KnowBe4 console metadata and subscription plan tier.", granted: null },
  { scope: "GET /v1/users", purpose: "List active and archived KnowBe4 users to match against HR work emails.", granted: null },
  { scope: "GET /v1/training/campaigns", purpose: "List training campaigns so cancelled campaigns are excluded.", granted: null },
  { scope: "GET /v1/training/enrollments", purpose: "List non-archived user training enrolments and completion timestamps.", granted: null },
];

function baseConnection(overrides: Partial<Knowbe4Connection> = {}): Knowbe4Connection {
  return {
    access: operator,
    configured: true,
    baseUrl: "https://us.api.knowbe4.com",
    regionLabel: "us",
    health: "configured",
    disconnected: false,
    schedule: null,
    nextRunAt: null,
    running: false,
    scopes: defaultScopes,
    parameters: {
      trainingWindowDays: 365,
      onboardingGraceDays: 30,
      excludedEmails: ["elena@northwind.example"],
    },
    latestRun: null,
    ...overrides,
  };
}

function completedConnection(overrides: Partial<Knowbe4Connection> = {}): Knowbe4Connection {
  return baseConnection({
    health: "verified",
    schedule: { enabled: true, intervalHours: 24 },
    nextRunAt: "2026-12-09T09:00:00Z",
    scopes: defaultScopes.map((scope) => ({ ...scope, granted: true })),
    latestRun: {
      trigger: "scheduled",
      startedAt: "2026-12-08T08:59:30Z",
      finishedAt: "2026-12-08T09:00:00Z",
      outcome: "failed",
      failure: null,
      checkId: "chk-knowbe4-latest",
      assessment: {
        outcome: "failed",
        coverage: "complete",
        coverageReasons: [],
        missingParameters: [],
        sourceError: null,
        anonymizedConsole: false,
        accountName: "Northwind Trading",
        subscriptionLevel: "Diamond",
        rosterSource: "Rippling",
        rosterComplete: true,
        campaignsObserved: 2,
        cancelledCampaignsIgnored: 1,
        inScope: 5,
        completed: 1,
        withinOnboardingGrace: 1,
        overdue: 1,
        incomplete: 0,
        notEnrolled: 1,
        undecided: 1,
        excluded: 1,
        people: [
          {
            rosterPersonId: "hr-alice",
            workEmail: "alice@northwind.example",
            department: "Engineering",
            startDate: "2025-02-01",
            knowbe4UserId: 101,
            knowbe4Status: "active",
            campaignName: "Annual Security Awareness",
            moduleName: "2026 Security Foundations",
            enrollmentStatus: "Completed",
            latestCompletionAt: "2026-11-18T10:15:00Z",
            enrollmentCount: 1,
            standing: "completed",
            reason: "Completed within 365 days.",
          },
          {
            rosterPersonId: "hr-bob",
            workEmail: "bob@northwind.example",
            department: "Sales",
            startDate: "2025-03-01",
            knowbe4UserId: 102,
            knowbe4Status: "active",
            campaignName: "Annual Security Awareness",
            moduleName: "2026 Security Foundations",
            enrollmentStatus: "Past Due",
            latestCompletionAt: null,
            enrollmentCount: 1,
            standing: "overdue",
            reason: "Has Past Due training enrolment.",
          },
          {
            rosterPersonId: "hr-clara",
            workEmail: "clara@northwind.example",
            department: "Operations",
            startDate: "2026-12-03",
            knowbe4UserId: 103,
            knowbe4Status: "active",
            campaignName: null,
            moduleName: null,
            enrollmentStatus: null,
            latestCompletionAt: null,
            enrollmentCount: 0,
            standing: "within_onboarding_grace",
            reason: "Within 30-day onboarding grace.",
          },
          {
            rosterPersonId: "hr-dev",
            workEmail: "dev@northwind.example",
            department: "Finance",
            startDate: "2025-04-01",
            knowbe4UserId: null,
            knowbe4Status: null,
            campaignName: null,
            moduleName: null,
            enrollmentStatus: null,
            latestCompletionAt: null,
            enrollmentCount: 0,
            standing: "not_enrolled",
            reason: "No active KnowBe4 user or training enrolment matched.",
          },
          {
            rosterPersonId: "hr-no-email",
            workEmail: null,
            department: "Facilities",
            startDate: "2025-05-01",
            knowbe4UserId: null,
            knowbe4Status: null,
            campaignName: null,
            moduleName: null,
            enrollmentStatus: null,
            latestCompletionAt: null,
            enrollmentCount: 0,
            standing: "no_work_email",
            reason: "Missing work email on HR roster.",
          },
          {
            rosterPersonId: "hr-elena",
            workEmail: "elena@northwind.example",
            department: "Legal",
            startDate: "2025-01-15",
            knowbe4UserId: 105,
            knowbe4Status: "active",
            campaignName: null,
            moduleName: null,
            enrollmentStatus: null,
            latestCompletionAt: null,
            enrollmentCount: 0,
            standing: "excluded",
            reason: "Excluded by operator setting.",
          },
        ],
        unmatchedRosterPeople: [
          {
            rosterPersonId: "hr-dev",
            workEmail: "dev@northwind.example",
            department: "Finance",
            startDate: "2025-04-01",
            archivedKnowbe4UserId: 909,
            standing: "not_enrolled",
          },
        ],
        unmatchedKnowbe4Users: [
          {
            userId: 106,
            email: "frank@northwind.example",
            status: "active",
            department: "Support",
            hrRosterStatus: "leaver",
          },
        ],
      },
    },
    ...overrides,
  });
}

async function mockSession(page: Page, access: WorkspaceAccess | null = operator) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) =>
    access ? route.fulfill({ json: access }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
  await page.route("**/api/example/roster", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
}

async function mockCatalog(page: Page, entries: unknown[] = []) {
  await page.route(catalogPath, (route) => route.fulfill({
    json: { access: operator, entries, unknown: [] },
  }));
}

async function expectAccessible(page: Page) {
  const results = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(results.violations.map(({ id }) => id)).toEqual([]);
}

function pageMainStatuses(page: Page) {
  return page.getByRole("main").getByRole("status").filter({ hasText: /\S/ }).filter({ hasNotText: /^Loading / });
}

test("shows the unconfigured state with NotSetUp, read-only endpoints, no env var names, and zero credential inputs", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);
  await page.route(connectionPath, (route) => route.fulfill({
    json: baseConnection({ configured: false, baseUrl: null, regionLabel: null, health: "not_configured" }),
  }));

  await page.goto("/knowbe4");
  await expect(page.getByRole("heading", { name: "KnowBe4", level: 1 })).toBeVisible();
  await expectNotSetUp(page.getByRole("group", { name: "KnowBe4", exact: true }), { isOperator: true });
  await expect(page.getByRole("main")).not.toContainText(/\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+){2,}\b/);

  const accessRegion = page.getByRole("region", { name: "Access", exact: true });
  await expect(accessRegion).toContainText("GET /v1/account");
  await expect(accessRegion).toContainText("GET /v1/users");
  await expect(accessRegion).toContainText("GET /v1/training/campaigns");
  await expect(accessRegion).toContainText("GET /v1/training/enrollments");

  await expect(page.getByRole("textbox")).toHaveCount(0);
  await expect(page.locator('input[type="password"]')).toHaveCount(0);
  await expect(page.getByRole("button", { name: /Run|Enable schedule/i })).toHaveCount(0);
  await expectAccessible(page);
});

test("renders tests, people & enrolments, unmatched people on both sides, and granted Reporting API endpoints", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page, [{
    ruleId: RULE_ID,
    title: RULE_TITLE,
    provider: "knowbe4",
    version: `${RULE_ID}@1`,
    permissions: ["KnowBe4 Reporting API (read-only)"],
    resourceScope: "Active HR roster people matched against KnowBe4 training enrolments.",
    cadence: { kind: "scheduled", intervalHours: 24 },
    requirements: [],
    howToFix: "Enrol people in security awareness training.",
    versions: [{ version: `${RULE_ID}@1`, checks: "-", passesWhen: "-", failsWhen: "-", insufficientWhen: "-" }],
    connectorHealth: "verified",
    state: "run",
    scopes: [{
      targetId: "https://us.api.knowbe4.com",
      targetName: "KnowBe4 (us)",
      result: "passed",
      coverage: "complete",
      coverageReasons: [],
      checkedAt: "2026-12-07T09:00:00Z",
      checkId: "chk-knowbe4-older",
    }],
  }]);
  await page.route(connectionPath, (route) => route.fulfill({ json: completedConnection() }));

  await page.goto("/knowbe4");
  await expect(page.getByRole("heading", { name: "KnowBe4", level: 1 })).toBeVisible();
  await expect(page.getByRole("button", { name: "Run again" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
  await expect(page.getByRole("textbox")).toHaveCount(0);
  await expect(page.locator('input[type="password"]')).toHaveCount(0);

  // Tests region uses the fresher run checkId rather than the stale catalog checkId.
  const testsTable = page.getByRole("table", { name: "KnowBe4 tests" });
  await expect(testsTable.getByRole("link", { name: RULE_TITLE }))
    .toHaveAttribute("href", `/tests?rule=${RULE_ID}`);
  await expect(testsTable.getByRole("link", { name: "Open check" }))
    .toHaveAttribute("href", "/evidence?check=chk-knowbe4-latest");
  await expect(testsTable).toContainText("1 of 5 completed");
  await expect(testsTable).toContainText("1 within onboarding grace");
  await expect(testsTable).not.toContainText("2 of 5 completed");
  await expect(testsTable.locator('[data-status-form="badge"]')).toHaveCount(1);

  // People & enrolments region links to Test settings tab, separates completed from grace, and renders every standing + both unmatched tables.
  const peopleRegion = page.getByRole("region", { name: "People & enrolments" });
  await expect(peopleRegion.getByRole("link", { name: "Test settings" }))
    .toHaveAttribute("href", `/tests?rule=${RULE_ID}&tab=settings`);
  await expect(peopleRegion.locator("dl dt", { hasText: /^Completed$/ })).toHaveCount(1);
  await expect(peopleRegion.locator("dl dt", { hasText: /^Within onboarding grace$/ })).toHaveCount(1);
  const peopleFactLabels = (await peopleRegion.locator("dl dt").allInnerTexts()).map((label) => label.trim());
  await expect(peopleRegion.locator("dl dd").nth(peopleFactLabels.indexOf("Completed"))).toHaveText("1 of 5");
  await expect(peopleRegion.locator("dl dd").nth(peopleFactLabels.indexOf("Within onboarding grace"))).toHaveText("1");
  const peopleTable = page.getByRole("table", { name: "KnowBe4 people and training enrolments" });
  await expect(peopleTable).toContainText("alice@northwind.example");
  await expect(peopleTable).toContainText("bob@northwind.example");
  await expect(peopleTable).toContainText("clara@northwind.example");
  await expect(peopleTable).toContainText("dev@northwind.example");
  await expect(peopleTable).toContainText("hr-no-email");
  await expect(peopleTable).toContainText("elena@northwind.example");
  await expect(peopleTable.getByRole("row").filter({ hasText: "clara@northwind.example" })).not.toContainText("KnowBe4: active");

  const unmatchedHrTable = page.getByRole("table", { name: "Unmatched HR roster people" });
  await expect(unmatchedHrTable).toContainText("dev@northwind.example");
  const unmatchedKb4Table = page.getByRole("table", { name: "Unmatched KnowBe4 users" });
  await expect(unmatchedKb4Table).toContainText("frank@northwind.example");

  const accessRegion = page.getByRole("region", { name: "Access", exact: true });
  await expect(page.getByRole("main").getByText("US (us.api.knowbe4.com)")).toHaveCount(1);
  await expect(accessRegion).not.toContainText("US (us.api.knowbe4.com)");
  await expect(accessRegion).toContainText("GET /v1/account");
  await expect(accessRegion).toContainText("GET /v1/users");
  await expect(accessRegion).toContainText("GET /v1/training/campaigns");
  await expect(accessRegion).toContainText("GET /v1/training/enrollments");
  await expect(accessRegion.locator('[data-status-form="on"]')).toHaveCount(4);
  await expectAccessible(page);
});

test("starts a manual run with the signed-in member payload and handles 409/404/500 errors", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);
  let state = baseConnection();
  let connectionReads = 0;
  const requests: unknown[] = [];
  let nextStatus = 202;
  let nextError = "";

  await page.route(connectionPath, (route) => {
    connectionReads += 1;
    return route.fulfill({ json: state });
  });
  await page.route(runPath, (route) => {
    requests.push(route.request().postDataJSON());
    if (nextStatus !== 202) {
      return route.fulfill({ status: nextStatus, json: { error: nextError } });
    }
    state = baseConnection({ running: true });
    return route.fulfill({ status: 202, json: state });
  });

  await page.goto("/knowbe4");
  await page.getByRole("button", { name: "Run now" }).click();
  await expect.poll(() => requests).toEqual([{ workspaceId: "northwind", memberId: "priya-shah" }]);
  await expect(page.getByRole("button", { name: "Run now" })).toBeDisabled();
  await dismissToasts(page);

  // Conflict: run already in progress.
  state = baseConnection({ running: false });
  await page.reload();
  nextStatus = 409;
  nextError = "knowbe4_run_in_progress";
  await page.getByRole("button", { name: "Run now" }).click();
  await expect(notifications(page)).toContainText(/already in progress/i);
  await expect(notifications(page).getByRole("button", { name: /retry/i })).toHaveCount(0);
  await dismissToasts(page);

  // Conflict: connector disconnected.
  nextStatus = 409;
  nextError = "connector_disconnected";
  await page.getByRole("button", { name: "Run now" }).click();
  await expect(notifications(page)).toContainText(/disconnected/i);
  await expect(notifications(page).getByRole("button", { name: /retry/i })).toHaveCount(0);
  await dismissToasts(page);

  // Conflict: collection paused refreshes state without offering Retry or exposing raw code.
  const readsBeforePaused = connectionReads;
  nextStatus = 409;
  nextError = "collection_paused";
  await page.getByRole("button", { name: "Run now" }).click();
  await expect.poll(() => connectionReads).toBeGreaterThan(readsBeforePaused);
  await expect(notifications(page)).toContainText(/paused/i);
  await expect(notifications(page)).not.toContainText("collection_paused");
  await expect(notifications(page).getByRole("button", { name: /retry/i })).toHaveCount(0);
  await dismissToasts(page);

  // Not found: connector no longer configured.
  nextStatus = 404;
  nextError = "not_found";
  await page.getByRole("button", { name: "Run now" }).click();
  await expect(notifications(page)).toContainText(/not configured/i);
  await expect(notifications(page).getByRole("button", { name: /retry/i })).toHaveCount(0);
  await dismissToasts(page);

  // Transient server error offers Retry.
  nextStatus = 500;
  nextError = "internal";
  await page.getByRole("button", { name: "Run now" }).click();
  await expect(notifications(page).getByRole("button", { name: /retry/i })).toBeVisible();
});

test("enables, validates, handles disconnected 409, and disables the recurring schedule", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);
  let state = baseConnection();
  const payloads: unknown[] = [];
  let failCode: string | null = null;

  await page.route(connectionPath, (route) => route.fulfill({ json: state }));
  await page.route(schedulePath, (route) => {
    const body = route.request().postDataJSON() as {
      workspaceId: string;
      memberId: string;
      intervalHours: number;
      enabled: boolean;
    };
    payloads.push(body);
    if (failCode) {
      const code = failCode;
      failCode = null;
      return route.fulfill({ status: code === "connector_disconnected" ? 409 : 400, json: { error: code } });
    }
    state = baseConnection({
      schedule: { enabled: body.enabled, intervalHours: body.intervalHours },
      nextRunAt: body.enabled ? "2026-12-09T09:00:00Z" : null,
    });
    return route.fulfill({ json: state });
  });

  await page.goto("/knowbe4");
  await page.getByRole("button", { name: "Enable schedule" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();

  // Server 400 invalid_schedule_interval keeps dialog open with guidance.
  failCode = "invalid_schedule_interval";
  await dialog.getByRole("textbox").fill("12");
  await dialog.getByRole("button", { name: /Save|Enable/i }).click();
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText(/1 to 168/i);

  // Server 409 connector_disconnected keeps dialog open with disconnected message.
  failCode = "connector_disconnected";
  await dialog.getByRole("button", { name: /Save|Enable/i }).click();
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText(/disconnected/i);

  // Valid save succeeds and updates header actions.
  await dialog.getByRole("button", { name: /Save|Enable/i }).click();
  await expect(dialog).toBeHidden();
  expect(payloads.at(-1)).toEqual({
    workspaceId: "northwind",
    memberId: "priya-shah",
    intervalHours: 12,
    enabled: true,
  });
  await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);

  // Disable schedule via action menu.
  await page.getByRole("button", { name: "KnowBe4 connection actions" }).click();
  await page.getByRole("menuitem", { name: "Disable schedule" }).click();
  await expect.poll(() => payloads.at(-1)).toEqual({
    workspaceId: "northwind",
    memberId: "priya-shah",
    intervalHours: 12,
    enabled: false,
  });
  await expect(page.getByRole("button", { name: "Enable schedule" })).toBeVisible();
});

test("disconnects through confirmation dialog and reconnects via connector inventory", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);
  let state = completedConnection();
  const called: string[] = [];

  const inventoryConnector = (disconnected: boolean) => ({
    provider: "knowbe4",
    collection: disconnected ? "disconnected" : "connected",
    health: disconnected ? "disconnected" : "healthy",
    healthReason: null,
    resources: ["https://us.api.knowbe4.com"],
    secretReference: { source: "file", reference: "/run/secrets/knowbe4_reporting_api_key" },
    previousSecretReference: null,
    rotatedAt: null,
    disconnected: disconnected
      ? { at: "2026-12-08T09:10:00Z", by: { id: "priya-shah", displayName: "Priya Shah", active: true } }
      : null,
    lastAttemptAt: "2026-12-08T09:00:00Z",
    lastCompleteRunAt: "2026-12-08T09:00:00Z",
    lastRunCoverage: "complete",
    nextRunAt: disconnected ? null : "2026-12-09T09:00:00Z",
    collectedResource: null,
    secretProblem: null,
    actions: { validate: false, changeScope: false, rotateSecret: false },
  });

  await page.route(connectionPath, (route) => route.fulfill({ json: state }));
  await page.route(disconnectPath, (route) => {
    called.push("disconnect");
    state = completedConnection({ disconnected: true, nextRunAt: null });
    return route.fulfill({ json: { access: operator, connector: inventoryConnector(true) } });
  });
  await page.route(reconnectPath, (route) => {
    called.push("reconnect");
    state = completedConnection({ disconnected: false });
    return route.fulfill({ json: { access: operator, connector: inventoryConnector(false) } });
  });

  await page.goto("/knowbe4");
  await page.getByRole("button", { name: "KnowBe4 connection actions" }).click();
  await page.getByRole("menuitem", { name: "Disconnect" }).click();

  const dialog = page.getByRole("alertdialog", { name: "Disconnect KnowBe4?" });
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: "Disconnect" }).click();
  await expect(dialog).toBeHidden();
  expect(called).toEqual(["disconnect"]);
  await expect(page.getByRole("button", { name: "Run again" })).toBeDisabled();

  await page.getByRole("button", { name: "KnowBe4 connection actions" }).click();
  await page.getByRole("menuitem", { name: "Reconnect" }).click();
  await expect.poll(() => called).toEqual(["disconnect", "reconnect"]);
  await expect(page.getByRole("button", { name: "Run again" })).toBeEnabled();
});

test("surfaces load error, unreadable key, refused scopes, rate limit, pagination gap, revoked token, out-of-licence, roster gaps, anonymized console, and unset settings", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);

  let state: Knowbe4Connection | null = null;
  let loadStatus = 500;
  await page.route(connectionPath, (route) => {
    if (loadStatus !== 200 || !state) return route.fulfill({ status: loadStatus, json: { error: "internal" } });
    return route.fulfill({ json: state });
  });

  const emptyIncompleteAssessment = (
    overrides: Partial<NonNullable<Knowbe4Connection["latestRun"]>["assessment"]>,
  ): NonNullable<Knowbe4Connection["latestRun"]>["assessment"] => ({
    ...completedConnection().latestRun!.assessment,
    outcome: "insufficient_evidence",
    coverage: "unknown",
    coverageReasons: ["source_unavailable"],
    inScope: 0,
    completed: 0,
    withinOnboardingGrace: 0,
    overdue: 0,
    incomplete: 0,
    notEnrolled: 0,
    undecided: 0,
    excluded: 0,
    people: [],
    unmatchedRosterPeople: [],
    unmatchedKnowbe4Users: [],
    ...overrides,
  });

  // 1. Initial load error with Retry -> recovers to secret_unreadable (role="alert").
  await page.goto("/knowbe4");
  await expect(page.getByRole("alert")).toBeVisible();
  loadStatus = 200;
  state = completedConnection({
    health: "revoked",
    latestRun: {
      ...completedConnection().latestRun!,
      outcome: "insufficient_evidence",
      failure: "secret_unreadable",
      assessment: emptyIncompleteAssessment({ sourceError: "authentication" }),
    },
  });
  await page.getByRole("button", { name: "Retry" }).click();
  await expect(page.getByRole("main").getByRole("alert")).toContainText("OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE");

  // 2. Refused Reporting API endpoint scope.
  state = completedConnection({
    health: "degraded",
    scopes: defaultScopes.map((scope, idx) => ({ ...scope, granted: idx === 0 })),
    latestRun: {
      ...completedConnection().latestRun!,
      outcome: "insufficient_evidence",
      failure: null,
      assessment: emptyIncompleteAssessment({
        sourceError: "access_denied",
        coverageReasons: ["missing_permission"],
      }),
    },
  });
  await page.reload();
  await expect(pageMainStatuses(page).first()).toContainText("GET /v1/users");

  // 3. Rate limit.
  state = completedConnection({
    health: "degraded",
    latestRun: {
      ...completedConnection().latestRun!,
      outcome: "insufficient_evidence",
      failure: null,
      assessment: emptyIncompleteAssessment({
        coverage: "partial",
        sourceError: "rate_limited",
        coverageReasons: ["rate_limit"],
      }),
    },
  });
  await page.reload();
  await expect(pageMainStatuses(page).first()).toContainText(/rate-limit/i);

  // 4. Pagination gap.
  state = completedConnection({
    health: "degraded",
    latestRun: {
      ...completedConnection().latestRun!,
      outcome: "insufficient_evidence",
      failure: null,
      assessment: emptyIncompleteAssessment({
        coverage: "partial",
        sourceError: "pagination_gap",
        coverageReasons: ["pagination_gap"],
      }),
    },
  });
  await page.reload();
  await expect(pageMainStatuses(page).first()).toContainText(/pagination/i);

  // 5. Revoked token (HTTP 401 -> health: revoked, role="alert").
  state = completedConnection({
    health: "revoked",
    scopes: defaultScopes,
    latestRun: {
      ...completedConnection().latestRun!,
      outcome: "insufficient_evidence",
      failure: null,
      assessment: emptyIncompleteAssessment({
        sourceError: "authentication",
        coverageReasons: ["source_unavailable"],
        rosterSource: null,
        rosterComplete: false,
      }),
    },
  });
  await page.reload();
  await expect(page.getByRole("main").getByRole("alert")).toContainText("OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE");

  // 6. Out of licence (403 plan exclusion).
  state = completedConnection({
    health: "degraded",
    scopes: defaultScopes,
    latestRun: {
      ...completedConnection().latestRun!,
      outcome: "insufficient_evidence",
      failure: null,
      assessment: emptyIncompleteAssessment({
        sourceError: "out_of_licence",
        coverageReasons: ["out_of_licence"],
      }),
    },
  });
  await page.reload();
  await expect(pageMainStatuses(page).first()).toContainText(/Platinum|Diamond|SAT Foundation|SAT Advanced/);

  // 7. Missing HR roster links to Connectors.
  state = completedConnection({
    health: "verified",
    latestRun: {
      ...completedConnection().latestRun!,
      outcome: "insufficient_evidence",
      failure: null,
      assessment: emptyIncompleteAssessment({
        rosterSource: null,
        rosterComplete: false,
      }),
    },
  });
  await page.reload();
  const missingRosterBanner = pageMainStatuses(page).first();
  await expect(missingRosterBanner).toContainText(/HR roster/i);
  await expect(missingRosterBanner.getByRole("link", { name: "Connectors" })).toHaveAttribute("href", "/connectors");

  // 8. Incomplete HR roster names provider and links to Connectors.
  state = completedConnection({
    health: "verified",
    latestRun: {
      ...completedConnection().latestRun!,
      outcome: "insufficient_evidence",
      failure: null,
      assessment: emptyIncompleteAssessment({
        rosterSource: "Rippling",
        rosterComplete: false,
      }),
    },
  });
  await page.reload();
  const incompleteRosterBanner = pageMainStatuses(page).first();
  await expect(incompleteRosterBanner).toContainText(/Rippling/);
  await expect(incompleteRosterBanner).toContainText(/incomplete/i);
  await expect(incompleteRosterBanner.getByRole("link", { name: "Connectors" })).toHaveAttribute("href", "/connectors");

  // 9a. Non-anonymized source_unavailable with verified health & complete roster does NOT blame anonymization.
  state = completedConnection({
    health: "verified",
    latestRun: {
      ...completedConnection().latestRun!,
      outcome: "insufficient_evidence",
      failure: null,
      assessment: emptyIncompleteAssessment({
        anonymizedConsole: false,
        rosterSource: "Rippling",
        rosterComplete: true,
      }),
    },
  });
  await page.reload();
  const nonAnonymizedBanner = pageMainStatuses(page).first();
  await expect(nonAnonymizedBanner).not.toContainText(/anonymized/i);
  await expect(nonAnonymizedBanner).toContainText(/KnowBe4/i);

  // 9b. Anonymized / unidentifiable console response.
  state = completedConnection({
    health: "verified",
    latestRun: {
      ...completedConnection().latestRun!,
      outcome: "insufficient_evidence",
      failure: null,
      assessment: emptyIncompleteAssessment({
        anonymizedConsole: true,
        rosterSource: "Rippling",
        rosterComplete: true,
      }),
    },
  });
  await page.reload();
  await expect(pageMainStatuses(page).first()).toContainText(/anonymized/i);

  // 10. Generic degraded source_unavailable (5xx) does not blame HR roster.
  state = completedConnection({
    health: "degraded",
    scopes: defaultScopes,
    latestRun: {
      ...completedConnection().latestRun!,
      outcome: "insufficient_evidence",
      failure: null,
      assessment: emptyIncompleteAssessment({
        sourceError: "unavailable",
        rosterSource: null,
        rosterComplete: false,
      }),
    },
  });
  await page.reload();
  const unavailableBanner = pageMainStatuses(page).first();
  await expect(unavailableBanner).toContainText(/KnowBe4/i);
  await expect(unavailableBanner.getByRole("link", { name: "Connectors" })).toHaveCount(0);

  // 11. Unset test settings links directly to the test's Settings tab and keeps people table visible.
  state = completedConnection({
    parameters: { trainingWindowDays: null, onboardingGraceDays: null, excludedEmails: null },
    latestRun: {
      ...completedConnection().latestRun!,
      outcome: "insufficient_evidence",
      assessment: {
        ...completedConnection().latestRun!.assessment,
        outcome: "insufficient_evidence",
        coverage: "complete",
        coverageReasons: ["setting_not_set"],
        missingParameters: ["trainingWindowDays", "onboardingGraceDays"],
      },
    },
  });
  await page.reload();
  await expect(pageMainStatuses(page).first().locator(`a[href="/tests?rule=${RULE_ID}&tab=settings"]`)).toBeVisible();
  const testsTable = page.getByRole("table", { name: "KnowBe4 tests" });
  await expect(testsTable).toContainText("Training completion window");
  await expect(testsTable).toContainText("New-hire onboarding grace days");
  await expect(page.getByRole("table", { name: "KnowBe4 people and training enrolments" })).toBeVisible();
});

test("omits Completed count when collection is incomplete and reports HR roster incomplete in facts", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);

  let state = completedConnection({
    health: "verified",
    latestRun: {
      ...completedConnection().latestRun!,
      outcome: "insufficient_evidence",
      failure: null,
      assessment: {
        ...completedConnection().latestRun!.assessment,
        outcome: "insufficient_evidence",
        coverage: "unknown",
        coverageReasons: ["source_unavailable"],
        rosterSource: "Rippling",
        rosterComplete: false,
        inScope: 0,
        completed: 0,
        withinOnboardingGrace: 0,
        overdue: 0,
        incomplete: 0,
        notEnrolled: 0,
        undecided: 0,
        excluded: 0,
        people: [],
        unmatchedRosterPeople: [],
        unmatchedKnowbe4Users: [],
      },
    },
  });
  await page.route(connectionPath, (route) => route.fulfill({ json: state }));

  await page.goto("/knowbe4");
  const connectionFacts = page.getByRole("region", { name: "Connection" });
  await expect(connectionFacts).toContainText("Rippling (incomplete)");

  const peopleRegion = page.getByRole("region", { name: "People & enrolments" });
  await expect(peopleRegion.locator("dl dt", { hasText: /^Completed$/ })).toHaveCount(0);
  await expect(peopleRegion.locator("dl dt", { hasText: /^Within onboarding grace$/ })).toHaveCount(0);
  await expect(peopleRegion).not.toContainText("0 of 0");

  // Completed run with zero active people DOES show Completed = 0 of 0 and Within onboarding grace = 0.
  state = completedConnection({
    health: "verified",
    latestRun: {
      ...completedConnection().latestRun!,
      outcome: "insufficient_evidence",
      failure: null,
      assessment: {
        ...completedConnection().latestRun!.assessment,
        outcome: "insufficient_evidence",
        coverage: "complete",
        coverageReasons: [],
        rosterSource: "Rippling",
        rosterComplete: true,
        inScope: 0,
        completed: 0,
        withinOnboardingGrace: 0,
        overdue: 0,
        incomplete: 0,
        notEnrolled: 0,
        undecided: 0,
        excluded: 0,
        people: [],
        unmatchedRosterPeople: [],
        unmatchedKnowbe4Users: [],
      },
    },
  });
  await page.reload();
  await expect(peopleRegion.locator("dl dt", { hasText: /^Completed$/ })).toHaveCount(1);
  await expect(peopleRegion.locator("dl dt", { hasText: /^Within onboarding grace$/ })).toHaveCount(1);
  await expect(peopleRegion).toContainText("0 of 0");
});

test("enforces 401 session expiry, 403 refusal, and hides the page from non-operator roles", async ({ page }) => {
  // 403 on the connection endpoint shows unavailable banner without action buttons.
  await mockSession(page, operator);
  await mockCatalog(page);
  await page.route(connectionPath, (route) => route.fulfill({ status: 403, json: { error: "role_not_allowed" } }));
  await page.goto("/knowbe4");
  await expect(page.getByRole("button", { name: /Run|Enable schedule/i })).toHaveCount(0);

  // 401 on the connection endpoint triggers sign-in flow when session expires.
  let signedIn = true;
  await page.unroute("**/api/session");
  await page.route("**/api/session", (route) =>
    signedIn ? route.fulfill({ json: operator }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
  await page.unroute(connectionPath);
  await page.route(connectionPath, (route) => {
    signedIn = false;
    return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.goto("/knowbe4");
  await expect(page.getByRole("heading", { level: 1, name: /Sign in/i })).toBeVisible();

  // Reviewer, tester, and participant never fetch the KnowBe4 endpoint.
  for (const roleAccess of [reviewer, tester, participant]) {
    let fetched = 0;
    await page.unroute("**/api/session");
    await page.unroute(connectionPath);
    await mockSession(page, roleAccess);
    await page.route(connectionPath, (route) => {
      fetched += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });
    await page.goto("/knowbe4");
    await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
    expect(fetched, roleAccess.role).toBe(0);
  }
});

test("rejects malformed connection payloads and invalid dates, schedules, or parameters and recovers on Retry", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);

  const valid = completedConnection();
  const missingAnonymized: Record<string, unknown> = {
    ...valid,
    latestRun: {
      ...valid.latestRun!,
      assessment: Object.fromEntries(
        Object.entries(valid.latestRun!.assessment).filter(([key]) => key !== "anonymizedConsole"),
      ),
    },
  };
  const missingCampaigns: Record<string, unknown> = {
    ...valid,
    latestRun: {
      ...valid.latestRun!,
      assessment: Object.fromEntries(
        Object.entries(valid.latestRun!.assessment).filter(([key]) => key !== "campaignsObserved"),
      ),
    },
  };
  const invalidPersonStartDate: Record<string, unknown> = {
    ...valid,
    latestRun: {
      ...valid.latestRun!,
      assessment: {
        ...valid.latestRun!.assessment,
        people: [
          { ...valid.latestRun!.assessment.people[0]!, startDate: "not-a-date" },
          ...valid.latestRun!.assessment.people.slice(1),
        ],
      },
    },
  };
  const invalidUnmatchedStartDate: Record<string, unknown> = {
    ...valid,
    latestRun: {
      ...valid.latestRun!,
      assessment: {
        ...valid.latestRun!.assessment,
        unmatchedRosterPeople: [
          { ...valid.latestRun!.assessment.unmatchedRosterPeople[0]!, startDate: "2026-02-30" },
        ],
      },
    },
  };
  const outOfRangeSchedule: Record<string, unknown> = {
    ...valid,
    schedule: { enabled: true, intervalHours: 169 },
  };
  const zeroTrainingWindow: Record<string, unknown> = {
    ...valid,
    parameters: { trainingWindowDays: 0, onboardingGraceDays: 30, excludedEmails: [] },
  };

  const malformedPayloads: unknown[] = [
    missingAnonymized,
    missingCampaigns,
    invalidPersonStartDate,
    invalidUnmatchedStartDate,
    outOfRangeSchedule,
    zeroTrainingWindow,
  ];
  let payload: unknown = malformedPayloads[0];
  await page.route(connectionPath, (route) => route.fulfill({ json: payload }));

  for (const [index, malformed] of malformedPayloads.entries()) {
    payload = malformed;
    if (index === 0) {
      await page.goto("/knowbe4");
    } else {
      const response = page.waitForResponse((res) => res.url().endsWith("/api/connectors/knowbe4"));
      await page.getByRole("button", { name: "Retry" }).click();
      expect((await response).status()).toBe(200);
    }
    await expect(page.getByRole("alert")).toBeVisible();
    await expect(page.getByRole("table", { name: "KnowBe4 tests" })).toHaveCount(0);
    await expect(page.getByRole("main")).not.toContainText("Date unavailable");
  }

  payload = valid;
  await page.getByRole("button", { name: "Retry" }).click();
  await expect(page.getByRole("table", { name: "KnowBe4 tests" })).toBeVisible();
});
