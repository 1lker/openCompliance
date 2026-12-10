import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { DeelAssessment, DeelConnection, HrPerson } from "../src/deel-connection/transport";
import { scanAccessibility } from "./support/accessibility";
import { expectNotSetUp } from "./support/notSetUp";
import { dismissToasts, notifications } from "./support/toast";

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const administratorOnly = {
  workspaceId: "northwind",
  memberId: "ada-lin",
  role: "operator",
  presets: ["administrator"],
  capabilities: [{ capability: "workspace_administration", reach: "workspace" }],
} satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" } satisfies WorkspaceAccess;
const tester = { workspaceId: "northwind", memberId: "elena-vargas", role: "tester" } satisfies WorkspaceAccess;
const participant = { workspaceId: "northwind", memberId: "sam-patel", role: "participant" } satisfies WorkspaceAccess;

const connectionPath = "**/api/connectors/deel";
const runPath = "**/api/connectors/deel/runs";
const schedulePath = "**/api/connectors/deel/schedule";
const periodPath = /\/api\/connectors\/deel\/joiners-and-leavers\?/;
const disconnectPath = "**/api/connectors/inventory/deel/disconnect";
const reconnectPath = "**/api/connectors/inventory/deel/reconnect";
const catalogPath = /\/api\/test-catalog(?:\?|$)/;

const defaultScopes: DeelConnection["scopes"] = [
  {
    scope: "people:read",
    purpose: "Required today: lists every person in the organization with status, start and completion dates, work email, manager, department, and job title (GET /rest/people).",
    granted: null,
  },
  {
    scope: "worker:read",
    purpose: "Required today: required alongside people:read by GET /rest/people to read worker records.",
    granted: null,
  },
  {
    scope: "contracts:read",
    purpose: "Included in Read-only preset (future): signed worker and client contracts; not read by the people roster check today.",
    granted: null,
  },
  {
    scope: "screenings:read",
    purpose: "Included in Read-only preset (future): identity verification (KYC) and AML screening records; not read by the people roster check today.",
    granted: null,
  },
];

const rosterPeople: HrPerson[] = [
  {
    id: "deel-201",
    status: "active",
    sourceStatus: "active",
    startDate: "2026-01-15",
    endDate: null,
    workEmail: "nina@northwind.example",
    managerId: "deel-200",
    department: "Platform",
    title: "Principal Engineer",
  },
  {
    id: "deel-202",
    status: "active",
    sourceStatus: "active",
    startDate: "2025-11-01",
    endDate: null,
    workEmail: null,
    managerId: "deel-201",
    department: "Operations",
    title: "Contractor",
  },
  {
    id: "deel-203",
    status: "leaver",
    sourceStatus: "terminated",
    startDate: "2024-05-01",
    endDate: "2026-02-28",
    workEmail: "omar@northwind.example",
    managerId: "deel-201",
    department: "Platform",
    title: "Engineer",
  },
  {
    id: "deel-204",
    status: "not_started",
    sourceStatus: "onboarding",
    startDate: "2027-01-10",
    endDate: null,
    workEmail: "tara@northwind.example",
    managerId: "deel-201",
    department: "Platform",
    title: "Engineer",
  },
];

function baseConnection(overrides: Partial<DeelConnection> = {}): DeelConnection {
  return {
    access: operator,
    configured: true,
    health: "configured",
    disconnected: false,
    schedule: null,
    nextRunAt: null,
    running: false,
    scopes: defaultScopes,
    latestRun: null,
    roster: null,
    ...overrides,
  };
}

function completedConnection(overrides: Partial<DeelConnection> = {}): DeelConnection {
  const finishedAt = "2026-12-08T09:00:00Z";
  return baseConnection({
    health: "verified",
    schedule: { enabled: true, intervalHours: 24 },
    nextRunAt: "2026-12-09T09:00:00Z",
    scopes: defaultScopes.map((item) => ({
      ...item,
      granted: item.scope === "people:read" || item.scope === "worker:read" ? true : null,
    })),
    latestRun: {
      trigger: "scheduled",
      startedAt: "2026-12-08T08:59:30Z",
      finishedAt,
      outcome: "failed",
      failure: null,
      checkId: "chk-deel-latest",
      assessment: {
        outcome: "failed",
        coverage: "complete",
        coverageReasons: [],
        rosterComplete: true,
        totalPeople: 4,
        active: 2,
        leavers: 1,
        notStarted: 1,
        other: 0,
        peopleWithMissingFields: 1,
        leaversWithoutEndDate: 0,
        people: [
          {
            id: "deel-202",
            status: "active",
            sourceStatus: "active",
            startDate: "2025-11-01",
            endDate: null,
            workEmail: null,
            missingFields: ["work_email"],
          },
          {
            id: "deel-203",
            status: "leaver",
            sourceStatus: "terminated",
            startDate: "2024-05-01",
            endDate: "2026-02-28",
            workEmail: "omar@northwind.example",
            missingFields: [],
          },
          {
            id: "deel-201",
            status: "active",
            sourceStatus: "active",
            startDate: "2026-01-15",
            endDate: null,
            workEmail: "nina@northwind.example",
            missingFields: [],
          },
          {
            id: "deel-204",
            status: "not_started",
            sourceStatus: "onboarding",
            startDate: "2027-01-10",
            endDate: null,
            workEmail: "tara@northwind.example",
            missingFields: [],
          },
        ],
      },
    },
    roster: { asOf: finishedAt, complete: true, people: rosterPeople },
    ...overrides,
  });
}

function incompleteConnection(
  coverage: DeelAssessment["coverage"],
  coverageReasons: DeelAssessment["coverageReasons"],
): DeelConnection {
  const finishedAt = "2026-12-08T09:00:00Z";
  return baseConnection({
    health: "degraded",
    latestRun: {
      trigger: "manual",
      startedAt: "2026-12-08T08:59:30Z",
      finishedAt,
      outcome: "insufficient_evidence",
      failure: null,
      checkId: `chk-deel-${coverage}`,
      assessment: {
        outcome: "insufficient_evidence",
        coverage,
        coverageReasons,
        rosterComplete: false,
        totalPeople: 0,
        active: 0,
        leavers: 0,
        notStarted: 0,
        other: 0,
        peopleWithMissingFields: 0,
        leaversWithoutEndDate: 0,
        people: [],
      },
    },
    roster: { asOf: finishedAt, complete: false, people: [] },
  });
}

function catalogEntry(
  ruleId: string,
  title: string,
  provider: string,
  scope?: { targetId: string; targetName: string; result: "passed" | "failed" | "insufficient_evidence"; checkId: string; checkedAt: string },
) {
  return {
    ruleId,
    title,
    provider,
    version: `${ruleId}@1`,
    permissions: [],
    resourceScope: "Connected HR roster.",
    cadence: { kind: "scheduled", intervalHours: 24 },
    requirements: [],
    howToFix: "Fix the finding and run again.",
    versions: [{ version: `${ruleId}@1`, checks: "-", passesWhen: "-", failsWhen: "-", insufficientWhen: "-" }],
    connectorHealth: "verified",
    state: scope ? "run" : "never_run",
    scopes: scope ? [{
      targetId: scope.targetId,
      targetName: scope.targetName,
      result: scope.result,
      ruleVersion: `${ruleId}@1`,
      versionKnown: true,
      checkId: scope.checkId,
      checkedAt: scope.checkedAt,
      coverage: "complete",
      coverageReasons: [],
      runReason: null,
      lastCompleteRunAt: scope.checkedAt,
    }] : [],
  };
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

async function expectNoHorizontalOverflow(page: Page) {
  const { content, viewport } = await page.evaluate(() => ({
    content: document.documentElement.scrollWidth,
    viewport: document.documentElement.clientWidth,
  }));
  expect(content).toBeLessThanOrEqual(viewport);
}

test("shows the unconfigured state with scopes from the API and no token inputs", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);
  await page.route(connectionPath, (route) => route.fulfill({
    json: baseConnection({ configured: false, health: "not_configured" }),
  }));

  await page.goto("/deel");
  await expect(page.getByRole("heading", { name: "Deel", level: 1 })).toBeVisible();
  await expectNotSetUp(page.getByRole("group", { name: "Deel", exact: true }), { isOperator: true });

  const accessRegion = page.getByRole("region", { name: "Access" });
  for (const scope of ["people:read", "worker:read", "contracts:read", "screenings:read"]) {
    await expect(accessRegion).toContainText(scope);
  }
  expect(await accessRegion.innerText()).not.toMatch(/OPEN_COMPLIANCE_|\bHTTP\s+[45]\d\d\b/i);
  await expect(page.getByRole("textbox")).toHaveCount(0);
  await expect(page.locator('input[type="password"]')).toHaveCount(0);
  await expect(page.getByRole("button", { name: /Run|Enable schedule/i })).toHaveCount(0);
  await expectAccessible(page);
});

test("renders facts, tests, people roster with missing fields and leavers, scopes, and zero overflow", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page, [
    catalogEntry(
      "deel.roster-complete",
      "Deel people roster is complete and current",
      "deel",
      { targetId: "deel", targetName: "Deel", result: "passed", checkId: "chk-deel-older", checkedAt: "2026-12-07T09:00:00Z" },
    ),
    catalogEntry(
      "google-workspace.leavers-suspended",
      "Accounts of people who left are suspended",
      "google_workspace",
      { targetId: "C01234", targetName: "northwind.example", result: "failed", checkId: "chk-google-leavers", checkedAt: "2026-12-08T08:00:00Z" },
    ),
    catalogEntry(
      "slack.leavers-deactivated",
      "Slack accounts of people who left are deactivated",
      "slack",
      { targetId: "T01234", targetName: "Northwind", result: "passed", checkId: "chk-slack-leavers", checkedAt: "2026-12-08T08:30:00Z" },
    ),
  ]);
  await page.route(connectionPath, (route) => route.fulfill({ json: completedConnection() }));

  await page.goto("/deel");
  await expect(page.getByRole("heading", { name: "Deel", level: 1 })).toBeVisible();
  await expect(page.getByRole("button", { name: "Run again" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);

  const facts = page.getByRole("region", { name: "Connection" });
  await expect(facts).toContainText("Deel");
  await expect(facts).toContainText("Every 24 hours");
  await expect(facts).toContainText("2 active · 1 leaver");

  const testsTable = page.getByRole("table", { name: "Deel tests" });
  const ownRow = testsTable.getByRole("row").filter({ hasText: "Deel people roster is complete and current" });
  await expect(ownRow.getByRole("link", { name: "Deel people roster is complete and current" }))
    .toHaveAttribute("href", "/tests?rule=deel.roster-complete");
  await expect(ownRow.getByRole("link", { name: "Open check" }))
    .toHaveAttribute("href", "/evidence?check=chk-deel-latest");
  await expect(ownRow).toContainText("Failed");

  const rosterRegion = page.getByRole("region", { name: "People roster" });
  await expect(rosterRegion).toContainText("deel-202");
  await expect(rosterRegion).toContainText(/work email/i);
  await expect(rosterRegion).toContainText("omar@northwind.example");
  await expect(rosterRegion).toContainText("nina@northwind.example");
  if ((page.viewportSize()?.width ?? 1440) >= 640) {
    const missingRow = page.getByRole("table", { name: "Deel people roster" })
      .getByRole("row")
      .filter({ hasText: "deel-202" });
    expect((await missingRow.innerText()).match(/Missing work email/g) ?? []).toHaveLength(1);
  }

  const accessRegion = page.getByRole("region", { name: "Access" });
  await expect(accessRegion).toContainText("people:read");
  await expect(accessRegion).toContainText("worker:read");
  await expect(accessRegion.locator('[data-status-form="on"]')).toHaveCount(2);

  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);
});

test("distinguishes non-credential listing failures from a complete zero-person listing", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);

  let state = incompleteConnection("partial", ["pagination_gap"]);
  await page.route(connectionPath, (route) => route.fulfill({ json: state }));

  await page.goto("/deel");
  const rosterRegion = page.getByRole("region", { name: "People roster" });
  await expect(rosterRegion).toContainText(/did not read .* in full/i);
  await expect(rosterRegion).not.toContainText(/returned zero/i);

  state = incompleteConnection("unknown", ["source_unavailable"]);
  await page.reload();
  await expect(rosterRegion).toContainText(/did not read .* in full/i);
  await expect(rosterRegion).not.toContainText(/returned zero/i);

  state = incompleteConnection("complete", []);
  await page.reload();
  await expect(rosterRegion).toContainText(/returned zero/i);
  await expect(rosterRegion).not.toContainText(/did not read .* in full/i);
});

test("starts a manual run and polls to completion, refreshing the test catalog", async ({ page }) => {
  // The interval every connector screen revalidates at (REVALIDATE_INTERVAL_MS).
  const revalidateIntervalMs = 15_000;
  await page.clock.install();
  await mockSession(page, operator);
  let catalogReads = 0;
  await page.route(catalogPath, (route) => {
    catalogReads += 1;
    return route.fulfill({ json: { access: operator, entries: [], unknown: [] } });
  });
  let state = baseConnection();
  const requests: unknown[] = [];

  await page.route(connectionPath, (route) => route.fulfill({ json: state }));
  await page.route(runPath, (route) => {
    requests.push(route.request().postDataJSON());
    state = baseConnection({ running: true });
    return route.fulfill({ status: 202, json: state });
  });

  await page.goto("/deel");
  await page.getByRole("button", { name: "Run now" }).click();
  await expect.poll(() => requests).toEqual([{ workspaceId: "northwind", memberId: "priya-shah" }]);
  await expect(page.getByRole("button", { name: "Run now" })).toBeDisabled();

  const catalogBeforeComplete = catalogReads;
  state = completedConnection({ running: false });
  await page.clock.runFor(revalidateIntervalMs);
  await expect(page.getByRole("button", { name: "Run again" })).toBeEnabled();
  await expect.poll(() => catalogReads).toBeGreaterThan(catalogBeforeComplete);
});

test("handles 404, 409 conflicts, and 500 retry on manual runs", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);
  let nextStatus = 409;
  let nextError = "deel_run_in_progress";

  await page.route(connectionPath, (route) => route.fulfill({ json: completedConnection() }));
  await page.route(runPath, (route) =>
    route.fulfill({ status: nextStatus, json: { error: nextError } }));

  await page.goto("/deel");
  for (const [status, code] of [
    [409, "deel_run_in_progress"],
    [409, "connector_disconnected"],
    [409, "collection_paused"],
    [404, "not_found"],
  ] as const) {
    nextStatus = status;
    nextError = code;
    await page.getByRole("button", { name: "Run again" }).click();
    await expect(notifications(page)).toContainText(/\S/);
    await expect(notifications(page).getByRole("button", { name: /retry/i })).toHaveCount(0);
    await expect(notifications(page)).not.toContainText(code);
    await dismissToasts(page);
  }

  nextStatus = 500;
  nextError = "internal_error";
  await page.getByRole("button", { name: "Run again" }).click();
  await expect(notifications(page).getByRole("button", { name: /retry/i })).toBeVisible();
});

test("enables, edits with error handling, and disables the recurring schedule", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);
  let state = baseConnection();
  const posted: unknown[] = [];
  let nextScheduleError: { status: number; error: string } | null = null;

  await page.route(connectionPath, (route) => route.fulfill({ json: state }));
  await page.route(schedulePath, (route) => {
    const body = route.request().postDataJSON() as { workspaceId: string; memberId: string; intervalHours: number; enabled: boolean };
    posted.push(body);
    if (nextScheduleError) {
      return route.fulfill({ status: nextScheduleError.status, json: { error: nextScheduleError.error } });
    }
    state = baseConnection({
      schedule: { enabled: body.enabled, intervalHours: body.intervalHours },
      nextRunAt: body.enabled ? "2026-12-09T12:00:00Z" : null,
    });
    return route.fulfill({ json: state });
  });

  await page.goto("/deel");
  await page.getByRole("button", { name: "Enable schedule" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel(/hours/i).fill("8");
  await dialog.getByRole("button", { name: /save|enable/i }).click();
  await expect(dialog).toBeHidden();
  expect(posted.at(-1)).toEqual({ workspaceId: "northwind", memberId: "priya-shah", intervalHours: 8, enabled: true });
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Every 8 hours");
  await dismissToasts(page);

  await page.getByRole("button", { name: "Deel connection actions" }).click();
  await page.getByRole("menuitem", { name: "Edit schedule" }).click();
  const editDialog = page.getByRole("dialog", { name: "Edit schedule" });
  await expect(editDialog.getByLabel(/hours/i)).toHaveValue("8");
  await editDialog.getByLabel(/hours/i).fill("6");

  for (const failure of [
    { status: 400, error: "invalid_schedule_interval" },
    { status: 409, error: "connector_disconnected" },
    { status: 404, error: "not_found" },
    { status: 500, error: "internal_error" },
  ]) {
    nextScheduleError = failure;
    await editDialog.getByRole("button", { name: "Save schedule" }).click();
    await expect(editDialog).toBeVisible();
    const alert = editDialog.getByRole("alert").filter({ hasText: /\S/ });
    await expect(alert).toBeVisible();
    await expect(alert).not.toContainText(failure.error);
  }

  nextScheduleError = null;
  await editDialog.getByRole("button", { name: "Save schedule" }).click();
  await expect(editDialog).toBeHidden();
  expect(posted.at(-1)).toEqual({ workspaceId: "northwind", memberId: "priya-shah", intervalHours: 6, enabled: true });
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Every 6 hours");
  await dismissToasts(page);

  await page.getByRole("button", { name: "Deel connection actions" }).click();
  await page.getByRole("menuitem", { name: "Disable schedule" }).click();
  await expect.poll(() => posted.at(-1)).toEqual({
    workspaceId: "northwind",
    memberId: "priya-shah",
    intervalHours: 6,
    enabled: false,
  });
  await expect(page.getByRole("button", { name: "Enable schedule" })).toBeVisible();
});

test("queries joiners and leavers for a period and handles 200, 500 refetch, 400, and 409 roster_incomplete", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);
  let connectionReads = 0;
  let connectionState = completedConnection();
  let periodStatus = 200;
  const queries: string[] = [];

  await page.route(connectionPath, (route) => {
    connectionReads += 1;
    return route.fulfill({ json: connectionState });
  });
  await page.route(periodPath, (route) => {
    queries.push(new URL(route.request().url()).search);
    if (periodStatus === 500) {
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    if (periodStatus === 409) {
      return route.fulfill({ status: 409, json: { error: "roster_incomplete" } });
    }
    if (periodStatus === 400) {
      return route.fulfill({ status: 400, json: { error: "invalid_request" } });
    }
    return route.fulfill({
      json: {
        access: operator,
        joiners: [rosterPeople[0]!],
        leavers: [rosterPeople[2]!],
      },
    });
  });

  await page.goto("/deel");
  const main = page.getByRole("main");
  const region = page.getByRole("region", { name: "Joiners and leavers" });

  await region.getByLabel("From").fill("2026-03-01");
  await region.getByLabel("To").fill("2026-02-01");
  await expect(region.getByRole("button", { name: "Show" })).toBeDisabled();

  await region.getByLabel("From").fill("2026-01-01");
  await region.getByLabel("To").fill("2026-03-31");
  await region.getByRole("button", { name: "Show" }).click();
  await expect(region.getByRole("table", { name: "Joiners" })).toContainText("nina@northwind.example");
  await expect(region.getByRole("table", { name: "Leavers" })).toContainText("omar@northwind.example");
  expect(queries).toEqual(["?from=2026-01-01&to=2026-03-31"]);

  // 500 refetch keeps both tables visible, shows load time and a single page-level warning banner, and recovers on Retry.
  periodStatus = 500;
  await region.getByRole("button", { name: "Show" }).click();
  await expect(region.getByRole("table", { name: "Joiners" })).toContainText("nina@northwind.example");
  await expect(region.getByRole("table", { name: "Leavers" })).toContainText("omar@northwind.example");
  await expect(region.locator("time").first()).toBeVisible();
  const refetchBanner = main.getByRole("status").filter({ hasText: /Joiners and leavers/i });
  await expect(refetchBanner).toHaveCount(1);
  await expect(refetchBanner.locator("time")).toHaveCount(1);
  await expect(region.getByRole("status").filter({ hasText: /\S/ })).toHaveCount(0);
  await expect(region.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(0);
  periodStatus = 200;
  await refetchBanner.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(refetchBanner).toHaveCount(0);
  await expect(region.getByRole("table", { name: "Joiners" })).toContainText("nina@northwind.example");

  // 400 invalid range shows a single page-level alert banner without Retry.
  periodStatus = 400;
  await region.getByLabel("To").fill("2026-04-01");
  await region.getByRole("button", { name: "Show" }).click();
  const invalidBanner = main.getByRole("alert").filter({ hasText: /\S/ });
  await expect(invalidBanner).toHaveCount(1);
  await expect(invalidBanner.getByRole("button", { name: "Retry" })).toHaveCount(0);
  await expect(region.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(0);

  // 409 roster_incomplete replaces loaded tables with plain text without stacking a second Banner and revalidates connection state.
  periodStatus = 200;
  await region.getByLabel("To").fill("2026-04-02");
  await region.getByRole("button", { name: "Show" }).click();
  await expect(region.getByRole("table", { name: "Joiners" })).toContainText("nina@northwind.example");
  connectionState = completedConnection({ health: "degraded" });
  const readsBeforeConflict = connectionReads;
  periodStatus = 409;
  await region.getByRole("button", { name: "Show" }).click();
  await expect(region).toContainText(/not read in full/i);
  await expect(region.getByRole("table", { name: "Joiners" })).toHaveCount(0);
  await expect(region.getByRole("status").filter({ hasText: /\S/ })).toHaveCount(0);
  await expect(region.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(0);
  await expect.poll(() => connectionReads).toBeGreaterThan(readsBeforeConflict);
  await expect(main.getByRole("status").filter({ hasText: /\S/ })).toHaveCount(1);
});

test("recovers from initial load 500, catalog 500, and combined refresh failures via Retry while keeping loaded data", async ({ page }) => {
  await mockSession(page, operator);
  let connectionStatus = 500;
  let catalogStatus = 500;
  let periodStatus = 500;
  let connectionReads = 0;
  let catalogReads = 0;

  await page.route(connectionPath, (route) => {
    connectionReads += 1;
    if (connectionStatus !== 200) return route.fulfill({ status: connectionStatus, json: { error: "internal_error" } });
    return route.fulfill({ json: completedConnection() });
  });
  await page.route(catalogPath, (route) => {
    catalogReads += 1;
    if (catalogStatus !== 200) return route.fulfill({ status: catalogStatus, json: { error: "internal_error" } });
    return route.fulfill({
      json: {
        access: operator,
        entries: [
          catalogEntry(
            "google-workspace.leavers-suspended",
            "Accounts of people who left are suspended",
            "google_workspace",
            { targetId: "C01234", targetName: "northwind.example", result: "failed", checkId: "chk-google-leavers", checkedAt: "2026-12-08T08:00:00Z" },
          ),
        ],
        unknown: [],
      },
    });
  });
  await page.route(periodPath, (route) => {
    if (periodStatus !== 200) return route.fulfill({ status: periodStatus, json: { error: "internal_error" } });
    return route.fulfill({
      json: {
        access: operator,
        joiners: [rosterPeople[0]!],
        leavers: [rosterPeople[2]!],
      },
    });
  });
  await page.route(runPath, (route) => route.fulfill({ status: 409, json: { error: "deel_run_in_progress" } }));

  await page.goto("/deel");
  const main = page.getByRole("main");
  await expect(main.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(1);
  await expect(page.getByRole("region", { name: "Connection" })).toHaveCount(0);

  connectionStatus = 200;
  await main.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(page.getByRole("region", { name: "Connection" })).toBeVisible();
  const testsTable = page.getByRole("table", { name: "Deel tests" });
  const googleRow = testsTable.getByRole("row").filter({ hasText: "Accounts of people who left are suspended" });
  await expect(googleRow).toContainText("Not available");
  await expect(googleRow).not.toContainText("Not run");
  await expect(main.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(1);

  // Initial catalog 500 + initial joiners-and-leavers 500 merges into one alert without a false stale load time.
  const periodRegion = page.getByRole("region", { name: "Joiners and leavers" });
  await periodRegion.getByLabel("From").fill("2026-01-01");
  await periodRegion.getByLabel("To").fill("2026-03-31");
  await periodRegion.getByRole("button", { name: "Show" }).click();
  const combinedLoadAlert = main.getByRole("alert").filter({ hasText: /joiners and leavers/i });
  await expect(combinedLoadAlert).toHaveCount(1);
  await expect(combinedLoadAlert).not.toContainText(/Showing results loaded at/i);
  await expect(combinedLoadAlert.locator("time")).toHaveCount(0);
  await expect(main.getByRole("button", { name: "Retry", exact: true })).toHaveCount(1);

  catalogStatus = 200;
  periodStatus = 200;
  await main.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(main.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(0);
  await expect(googleRow).toContainText("Failed");
  await expect(periodRegion.getByRole("table", { name: "Joiners" })).toContainText("nina@northwind.example");

  connectionStatus = 500;
  catalogStatus = 500;
  await page.getByRole("button", { name: "Run again" }).click();
  const refreshBanner = main.getByRole("status").filter({ hasText: /\S/ });
  await expect(refreshBanner).toHaveCount(1);
  await expect(refreshBanner.locator("time")).toHaveCount(1);
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Every 24 hours");
  await expect(googleRow).toContainText("Failed");

  const connBeforeRetry = connectionReads;
  const catBeforeRetry = catalogReads;
  connectionStatus = 200;
  catalogStatus = 200;
  await refreshBanner.getByRole("button", { name: "Retry", exact: true }).click();
  await expect.poll(() => connectionReads).toBeGreaterThan(connBeforeRetry);
  await expect.poll(() => catalogReads).toBeGreaterThan(catBeforeRetry);
  await expect(refreshBanner).toHaveCount(0);
});

test("reconciles Not started and Other counts, withholds roster on token failure, and marks refused scopes missing", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);

  const completed = completedConnection();
  let state: DeelConnection = {
    ...completed,
    latestRun: {
      ...completed.latestRun!,
      assessment: {
        ...completed.latestRun!.assessment,
        totalPeople: 10,
        active: 5,
        leavers: 2,
        notStarted: 2,
        other: 1,
        peopleWithMissingFields: 1,
      },
    },
  };
  await page.route(connectionPath, (route) => route.fulfill({ json: state }));

  await page.goto("/deel");
  const rosterRegion = page.getByRole("region", { name: "People roster" });
  const summaryText = (await rosterRegion.innerText()).replace(/\s+/g, " ");
  for (const [label, value] of [
    ["People", "10"],
    ["Active", "5"],
    ["Left", "2"],
    ["Not started · Other", "2 not started · 1 other"],
    ["Missing fields", "1"],
  ]) {
    expect(summaryText, label).toContain(`${label} ${value}`);
  }

  state = baseConnection({
    health: "revoked",
    latestRun: {
      trigger: "manual",
      startedAt: "2026-12-08T08:59:30Z",
      finishedAt: "2026-12-08T09:00:00Z",
      outcome: "insufficient_evidence",
      failure: "token_refused",
      checkId: "chk-deel-token-fail",
      assessment: {
        outcome: "insufficient_evidence",
        coverage: "unknown",
        coverageReasons: ["source_unavailable"],
        rosterComplete: false,
        totalPeople: 0,
        active: 0,
        leavers: 0,
        notStarted: 0,
        other: 0,
        peopleWithMissingFields: 0,
        leaversWithoutEndDate: 0,
        people: [],
      },
    },
    roster: null,
  });
  await page.reload();
  const main = page.getByRole("main");
  await expect(main.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(1);
  await expect(page.getByRole("table", { name: "Deel people roster" })).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Joiners and leavers" })).toHaveCount(0);
  await expect(main).not.toContainText("token_refused");

  state = baseConnection({
    health: "degraded",
    scopes: defaultScopes.map((item) => ({ ...item, granted: item.scope === "people:read" ? false : null })),
    latestRun: {
      trigger: "manual",
      startedAt: "2026-12-08T08:59:30Z",
      finishedAt: "2026-12-08T09:00:00Z",
      outcome: "insufficient_evidence",
      failure: null,
      checkId: "chk-deel-scope-fail",
      assessment: {
        outcome: "insufficient_evidence",
        coverage: "unknown",
        coverageReasons: ["missing_permission"],
        rosterComplete: false,
        totalPeople: 0,
        active: 0,
        leavers: 0,
        notStarted: 0,
        other: 0,
        peopleWithMissingFields: 0,
        leaversWithoutEndDate: 0,
        people: [],
      },
    },
    roster: null,
  });
  await page.reload();
  await expect(main.getByRole("alert").filter({ hasText: /people:read/i })).toHaveCount(1);
  const accessList = page.getByRole("list", { name: "Deel scopes" });
  const peopleReadItem = accessList.getByRole("listitem").filter({ hasText: "people:read" }).first();
  await expect(peopleReadItem).toContainText("Missing");
  await expect(peopleReadItem.locator('[data-status-form="attention"]')).toHaveCount(1);
});

test("disconnects and reconnects via the header menu and confirmation dialog", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);
  let state = completedConnection();
  const posted: string[] = [];

  await page.route(connectionPath, (route) => route.fulfill({ json: state }));
  await page.route(disconnectPath, (route) => {
    posted.push("disconnect");
    state = completedConnection({ disconnected: true, nextRunAt: null });
    return route.fulfill({
      json: {
        access: operator,
        connector: {
          provider: "deel",
          collection: "disconnected",
          health: "disconnected",
          healthReason: null,
          resources: ["deel"],
          secretReference: { source: "file", reference: "/run/secrets/deel_token" },
          previousSecretReference: null,
          rotatedAt: null,
          disconnected: { at: "2026-12-08T10:00:00Z", by: { id: "priya-shah", displayName: "Priya Shah", active: true } },
          lastAttemptAt: "2026-12-08T09:00:00Z",
          lastCompleteRunAt: "2026-12-08T09:00:00Z",
          lastRunCoverage: "complete",
          nextRunAt: null,
          collectedResource: null,
          secretProblem: null,
          actions: { validate: false, changeScope: false, rotateSecret: false },
        },
      },
    });
  });
  await page.route(reconnectPath, (route) => {
    posted.push("reconnect");
    state = completedConnection({ disconnected: false });
    return route.fulfill({
      json: {
        access: operator,
        connector: {
          provider: "deel",
          collection: "connected",
          health: "healthy",
          healthReason: null,
          resources: ["deel"],
          secretReference: { source: "file", reference: "/run/secrets/deel_token" },
          previousSecretReference: null,
          rotatedAt: null,
          disconnected: null,
          lastAttemptAt: "2026-12-08T09:00:00Z",
          lastCompleteRunAt: "2026-12-08T09:00:00Z",
          lastRunCoverage: "complete",
          nextRunAt: "2026-12-09T09:00:00Z",
          collectedResource: null,
          secretProblem: null,
          actions: { validate: false, changeScope: false, rotateSecret: false },
        },
      },
    });
  });

  await page.goto("/deel");
  await page.getByRole("button", { name: "Deel connection actions" }).click();
  await page.getByRole("menuitem", { name: "Disconnect" }).click();
  const dialog = page.getByRole("alertdialog", { name: "Disconnect Deel?" });
  await dialog.getByRole("button", { name: "Disconnect" }).click();
  await expect(dialog).toBeHidden();
  expect(posted).toEqual(["disconnect"]);
  await expect(page.getByRole("button", { name: "Run again" })).toBeDisabled();
  await expect(page.getByRole("main")).toContainText(/disconnected/i);
  await dismissToasts(page);

  await page.getByRole("button", { name: "Deel connection actions" }).click();
  await page.getByRole("menuitem", { name: "Reconnect" }).click();
  await expect.poll(() => posted).toEqual(["disconnect", "reconnect"]);
  await expect(page.getByRole("button", { name: "Run again" })).toBeEnabled();
});

test("handles 403 from /api/test-catalog gracefully for administrator-only sessions without losing latestRun", async ({ page }) => {
  await mockSession(page, administratorOnly);
  let catalogReads = 0;
  await page.route(catalogPath, (route) => {
    catalogReads += 1;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });
  await page.route(connectionPath, (route) => route.fulfill({ json: completedConnection({ access: administratorOnly }) }));

  await page.goto("/deel");
  await expect(page.getByRole("heading", { name: "Deel", level: 1 })).toBeVisible();
  await expect(page.getByRole("heading", { name: "View unavailable" })).toHaveCount(0);
  const testsTable = page.getByRole("table", { name: "Deel tests" });
  const ownRow = testsTable.getByRole("row").filter({ hasText: "Deel people roster is complete and current" });
  await expect(ownRow).toContainText("Failed");
  await expect(ownRow.getByRole("link", { name: "Open check" })).toHaveAttribute("href", "/evidence?check=chk-deel-latest");
  const googleRow = testsTable.getByRole("row").filter({ hasText: "Accounts of people who left are suspended" });
  await expect(googleRow).toContainText("Not available");
  await expect(page.getByRole("main").getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(0);
  expect(catalogReads).toBe(0);

  await page.unroute("**/api/session");
  await mockSession(page, operator);
  await page.unroute(catalogPath);
  await page.route(catalogPath, (route) => {
    catalogReads += 1;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });
  await page.unroute(connectionPath);
  await page.route(connectionPath, (route) => route.fulfill({ json: completedConnection() }));
  await page.reload();
  await expect(page.getByRole("heading", { name: "Deel", level: 1 })).toBeVisible();
  await expect(page.getByRole("heading", { name: "View unavailable" })).toHaveCount(0);
  await expect(testsTable.getByRole("row").filter({ hasText: "Deel people roster is complete and current" })).toContainText("Failed");
  await expect(page.getByRole("main").getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(0);
  expect(catalogReads).toBeGreaterThan(0);
});

test("enforces 401 session expiry, 403 refusal, and hides the page from non-operator roles", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);
  await page.route(connectionPath, (route) => route.fulfill({ status: 403, json: { error: "role_not_allowed" } }));
  await page.goto("/deel");
  await expect(page.getByRole("heading", { name: /unavailable/i })).toBeVisible();
  await expect(page.getByRole("button", { name: "Retry" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /Run|Enable schedule/i })).toHaveCount(0);

  let signedIn = true;
  await page.unroute("**/api/session");
  await page.route("**/api/session", (route) =>
    signedIn ? route.fulfill({ json: operator }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
  await page.unroute(connectionPath);
  await page.route(connectionPath, (route) => {
    signedIn = false;
    return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.goto("/deel");
  await expect(page.getByRole("heading", { level: 1, name: /Sign in/i })).toBeVisible();

  for (const role of [reviewer, tester, participant]) {
    let reads = 0;
    await page.unroute("**/api/session");
    await mockSession(page, role);
    await page.unroute(connectionPath);
    await page.route(connectionPath, (route) => {
      reads += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });
    await page.goto("/deel");
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
    expect(reads).toBe(0);
  }
});
