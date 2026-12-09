import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { setAppearance } from "./support/marks";
import { expectNotSetUp } from "./support/notSetUp";
import { dismissToasts, notifications } from "./support/toast";

type SnykConnection = components["schemas"]["SnykConnection"];
type SnykRun = components["schemas"]["SnykRun"];
type SnykRepositoryStatus = components["schemas"]["SnykRepositoryStatus"];
type SnykFindingSummary = components["schemas"]["SnykFindingSummary"];
type SnykIgnoredIssue = components["schemas"]["SnykIgnoredIssue"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" } satisfies WorkspaceAccess;
const tester = { workspaceId: "northwind", memberId: "amara-okafor", role: "tester" } satisfies WorkspaceAccess;
const participant = { workspaceId: "northwind", memberId: "jonas-weber", role: "participant" } satisfies WorkspaceAccess;

const connectionPath = "**/api/connectors/snyk";
const finishedAt = "2026-12-09T09:00:00Z";
const orgId = "11111111-2222-3333-4444-555555555555";

const defaultPermissions: SnykConnection["permissions"] = [
  {
    permission: "View Organization (org.read)",
    purpose: "List accessible Snyk organizations via GET /orgs. Granted by Group Viewer or a custom read-only org role; never use Organization Collaborator.",
    granted: true,
  },
  {
    permission: "View Projects (org.project.read)",
    purpose: "Read imported repository targets and active project scan timestamps.",
    granted: true,
  },
  {
    permission: "View Project history (org.project.snapshot.read)",
    purpose: "Read open project vulnerability issues and ignored triage records alongside org.read and org.project.read.",
    granted: true,
  },
];

const repositoriesFixture: SnykRepositoryStatus[] = [
  {
    canonicalKey: "northwind/payments-api",
    displayName: "northwind/payments-api",
    webUrl: "https://github.com/northwind/payments-api",
    scmProvider: "github",
    orgIds: [orgId],
    targetIds: ["tgt-payments"],
    activeProjects: 2,
    inactiveProjects: 0,
    lastScannedAt: "2026-12-09T08:00:00Z",
    openCritical: 1,
    openHigh: 1,
    openMedium: 2,
    openLow: 0,
    ignoredCount: 1,
    standing: "monitored_recent",
    outcome: "passed",
    reason: "Active Snyk project scanned within scan window.",
  },
  {
    canonicalKey: "northwind/ledger-worker",
    displayName: "northwind/ledger-worker",
    webUrl: "https://github.com/northwind/ledger-worker",
    scmProvider: "github",
    orgIds: [],
    targetIds: [],
    activeProjects: 0,
    inactiveProjects: 0,
    lastScannedAt: null,
    openCritical: 0,
    openHigh: 0,
    openMedium: 0,
    openLow: 0,
    ignoredCount: 0,
    standing: "never_scanned",
    outcome: "failed",
    reason: "Repository is not imported as a Snyk target.",
  },
  {
    canonicalKey: "northwind/checkout-web",
    displayName: "northwind/checkout-web",
    webUrl: "https://github.com/northwind/checkout-web",
    scmProvider: "github",
    orgIds: [orgId],
    targetIds: ["tgt-checkout"],
    activeProjects: 1,
    inactiveProjects: 0,
    lastScannedAt: "2026-11-15T08:00:00Z",
    openCritical: 0,
    openHigh: 0,
    openMedium: 0,
    openLow: 0,
    ignoredCount: 0,
    standing: "stale_scan",
    outcome: "insufficient_evidence",
    reason: "Latest scan is older than the scan freshness window.",
  },
];

const openFindingsFixture: SnykFindingSummary[] = [
  {
    id: "iss-crit-01",
    key: "SNYK-JS-FASTJWT-9001",
    title: "Signature verification bypass in fast-jwt",
    severity: "critical",
    orgId,
    repository: "northwind/payments-api",
    projectName: "northwind/payments-api:package.json",
    createdAt: "2026-11-20T09:00:00Z",
    ageDays: 19,
    deadlineDays: 7,
    overdue: true,
    fixAvailable: true,
    problemIds: ["CVE-2026-10001"],
  },
  {
    id: "iss-high-02",
    key: "SNYK-JS-UNDICI-9002",
    title: "Request smuggling in undici HTTP client",
    severity: "high",
    orgId,
    repository: "northwind/payments-api",
    projectName: "northwind/payments-api:package.json",
    createdAt: "2026-12-06T09:00:00Z",
    ageDays: 3,
    deadlineDays: 14,
    overdue: false,
    fixAvailable: true,
    problemIds: ["CVE-2026-10002"],
  },
];

const ignoredIssuesFixture: SnykIgnoredIssue[] = [
  {
    id: "iss-ign-03",
    key: "SNYK-JS-LODASH-9003",
    title: "Prototype pollution in build-time template helper",
    severity: "critical",
    orgId,
    repository: "northwind/payments-api",
    projectName: "northwind/payments-api:package.json",
    ignoreId: "ign-88442211-aabb-ccdd-eeff-001122334455",
    createdAt: "2026-11-01T09:00:00Z",
    updatedAt: "2026-11-02T09:00:00Z",
  },
];

function makeRun(overrides: Partial<SnykRun> = {}): SnykRun {
  return {
    trigger: "manual",
    startedAt: "2026-12-09T08:59:30Z",
    finishedAt,
    outcome: "failed",
    complete: true,
    failure: null,
    monitoredCheckId: "snyk-monitored-01",
    slaCheckId: "snyk-sla-01",
    orgs: [{ id: orgId, name: "Northwind Engineering", slug: "northwind-eng" }],
    tests: [
      {
        ruleId: "snyk.repositories-monitored",
        title: "In-scope repositories actively scanned by Snyk",
        outcome: "failed",
        coverage: "complete",
        coverageReasons: [],
        missingParameters: [],
        checkId: "snyk-monitored-01",
      },
      {
        ruleId: "snyk.critical-high-within-sla",
        title: "Critical and high Snyk findings fixed within deadline",
        outcome: "failed",
        coverage: "complete",
        coverageReasons: [],
        missingParameters: [],
        checkId: "snyk-sla-01",
      },
    ],
    monitored: {
      outcome: "failed",
      reason: "1 repository is never scanned and 1 has a stale scan.",
      coverage: "complete",
      coverageReasons: [],
      missingParameters: [],
      scopeSource: "scm_connectors",
      inScopeRepositories: 3,
      monitoredRecent: 1,
      neverScanned: 1,
      staleScan: 1,
      notDecided: 0,
      repositories: repositoriesFixture,
    },
    sla: {
      outcome: "failed",
      reason: "1 open critical finding exceeds the remediation deadline.",
      coverage: "complete",
      coverageReasons: [],
      missingParameters: [],
      scopeSource: "scm_connectors",
      inScopeRepositories: 3,
      monitoredRecentRepositories: 1,
      openCritical: 1,
      openHigh: 1,
      openMedium: 2,
      openLow: 0,
      openInfo: 0,
      overdueCritical: 1,
      overdueHigh: 0,
      ignoredCount: 1,
      ignoredCritical: 1,
      ignoredHigh: 0,
      orphanIssueCount: 0,
      openFindings: openFindingsFixture,
      ignoredIssues: ignoredIssuesFixture,
    },
    vulnerabilitySync: {
      batchId: "42",
      createdCount: 2,
      updatedCount: 1,
      unchangedCount: 0,
      closedAsFixedCount: 0,
      closeMissingApplied: false,
    },
    ...overrides,
  };
}

function makeConnection(overrides: Partial<SnykConnection> = {}): SnykConnection {
  return {
    access: operator,
    configured: true,
    region: "SNYK-US-01",
    orgId,
    scopeId: `SNYK-US-01:${orgId}`,
    credentialSource: "Enterprise Service Account API token file on the server (OPEN_COMPLIANCE_SNYK_API_TOKEN_FILE)",
    health: "verified",
    healthReason: null,
    healthCoverageReason: null,
    disconnected: false,
    schedule: { enabled: true, intervalHours: 24 },
    nextRunAt: "2026-12-10T09:00:00Z",
    running: false,
    permissions: defaultPermissions.map((item) => ({ ...item })),
    parameters: {
      scanWindowDays: 7,
      slaScanWindowDays: 7,
      criticalDays: 7,
      highDays: 14,
      inScopeRepositories: [],
      slaInScopeRepositories: [],
    },
    latestRun: makeRun(),
    ...overrides,
  };
}

async function mockSession(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
  await page.route("**/api/example/roster", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
}

async function openActionsMenu(page: Page) {
  await page.getByRole("button", { name: "Snyk connection actions" }).click();
}

test("shows not-set-up guidance with narrow read-only permissions and without env vars or HTTP status codes", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(connectionPath, (route) => route.fulfill({
    json: makeConnection({
      configured: false,
      region: null,
      orgId: null,
      scopeId: null,
      credentialSource: null,
      health: "not_configured",
      schedule: null,
      nextRunAt: null,
      permissions: defaultPermissions.map((item) => ({ ...item, granted: null })),
      parameters: {
        scanWindowDays: null,
        slaScanWindowDays: null,
        criticalDays: null,
        highDays: null,
        inScopeRepositories: [],
        slaInScopeRepositories: [],
      },
      latestRun: null,
    }),
  }));

  await page.goto("/snyk");
  const group = page.getByRole("group", { name: "Snyk", exact: true });
  await expectNotSetUp(group, { isOperator: true });
  await expect(page.getByRole("button", { name: /Run (now|again)/ })).toHaveCount(0);
  await expect(page.getByText(/OPEN_COMPLIANCE_SNYK_/)).toHaveCount(0);
  await expect(page.getByText(/HTTP (401|403|404)/i)).toHaveCount(0);

  const access = page.getByRole("region", { name: "Access" });
  await expect(access).toContainText("View Organization (org.read)");
  await expect(access).toContainText("View Projects (org.project.read)");
  await expect(access).toContainText("View Project history (org.project.snapshot.read)");
  await expect(access).toContainText(/Enterprise/i);
  await expect(access).toContainText(/Group Viewer/i);

  const results = await scanAccessibility(page, (axe) =>
    axe.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"]));
  expect(results.violations.map(({ id }) => id)).toEqual([]);
});

test("renders connected facts, test links, scanned repositories, overdue findings, ignored triage trail, and vulnerabilities link", async ({ page }) => {
  await mockSession(page, operator);
  await setAppearance(page, "light");
  await page.route(connectionPath, (route) => route.fulfill({ json: makeConnection() }));

  await page.goto("/snyk");

  const facts = page.getByRole("region", { name: "Connection" });
  await expect(facts).toContainText("SNYK-US-01");
  await expect(facts).toContainText("Northwind Engineering");
  await expect(facts).toContainText("Every 24 hours");
  await expect(facts).toContainText("2 added · 1 updated");

  const testsRegion = page.getByRole("region", { name: "Tests" });
  await expect(testsRegion.locator('a[href="/tests?rule=snyk.repositories-monitored"]')).toBeVisible();
  await expect(testsRegion.locator('a[href="/tests?rule=snyk.critical-high-within-sla"]')).toBeVisible();
  await expect(testsRegion.locator('a[href="/evidence?check=snyk-monitored-01"]')).toBeVisible();
  await expect(testsRegion.locator('a[href="/evidence?check=snyk-sla-01"]')).toBeVisible();

  const reposRegion = page.getByRole("region", { name: "Scanned repositories" });
  await expect(reposRegion.locator('a[href="/tests?rule=snyk.repositories-monitored&tab=settings"]')).toBeVisible();
  const repoTable = reposRegion.getByRole("table", { name: "Snyk scanned repositories" });
  await expect(repoTable.getByRole("row")).toHaveCount(4);
  await expect(repoTable).toContainText("northwind/payments-api");
  await expect(repoTable).toContainText("Monitored");
  await expect(repoTable).toContainText("northwind/ledger-worker");
  await expect(repoTable).toContainText("Never scanned");
  await expect(repoTable).toContainText("northwind/checkout-web");
  await expect(repoTable).toContainText("Scan stale");

  const findingsRegion = page.getByRole("region", { name: "Findings and triage" });
  await expect(findingsRegion.locator('a[href="/vulnerabilities"]')).toBeVisible();
  await expect(findingsRegion.locator('a[href="/tests?rule=snyk.critical-high-within-sla&tab=settings"]')).toBeVisible();
  const findingsTable = findingsRegion.getByRole("table", { name: "Snyk findings and triage" });
  await expect(findingsTable.getByRole("row")).toHaveCount(4);
  await expect(findingsTable).toContainText("Signature verification bypass in fast-jwt");
  await expect(findingsTable).toContainText("Past deadline");
  await expect(findingsTable).toContainText("Request smuggling in undici HTTP client");
  await expect(findingsTable).toContainText("Within deadline");
  await expect(findingsTable).toContainText("Prototype pollution in build-time template helper");
  await expect(findingsTable).toContainText("Ignored in Snyk");

  const accessRegion = page.getByRole("region", { name: "Access" });
  await expect(accessRegion.getByRole("list", { name: "Snyk permissions" }).getByRole("listitem")).toHaveCount(3);

  const results = await scanAccessibility(page, (axe) =>
    axe.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"]));
  expect(results.violations.map(({ id }) => id)).toEqual([]);
});

test("displays plain-English notices for token refusal, missing permission, rate limit, and unset settings", async ({ page }) => {
  await mockSession(page, operator);

  // Refused token (wrong region or revoked).
  let state = makeConnection({
    health: "revoked",
    healthReason: "Snyk refused the token (HTTP 401).",
    latestRun: makeRun({ outcome: "insufficient_evidence", complete: false, failure: "token_refused" }),
  });
  await page.route(connectionPath, (route) => route.fulfill({ json: state }));

  await page.goto("/snyk");
  await expect(page.getByRole("alert")).toContainText(/refused the API token/i);
  await expect(page.getByText(/OPEN_COMPLIANCE_SNYK_/)).toHaveCount(0);
  await expect(page.getByText(/HTTP 401/i)).toHaveCount(0);
  await expect(page.getByText("token_refused")).toHaveCount(0);

  // Missing permission (`org.project.snapshot.read` denied on `/issues`).
  state = makeConnection({
    health: "degraded",
    healthReason: "Snyk denied access (HTTP 403).",
    healthCoverageReason: "missing_permission",
    permissions: [
      { ...defaultPermissions[0]!, granted: true },
      { ...defaultPermissions[1]!, granted: true },
      { ...defaultPermissions[2]!, granted: false },
    ],
    latestRun: makeRun({
      outcome: "insufficient_evidence",
      complete: false,
      failure: null,
      sla: {
        ...makeRun().sla,
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["missing_permission"],
        openFindings: [],
        ignoredIssues: [],
      },
    }),
  });
  await page.goto("/snyk");
  await expect(page.getByRole("status").filter({ hasText: /View Project history/ })).toBeVisible();
  await expect(page.getByRole("list", { name: "Snyk permissions" }).getByRole("listitem").filter({ hasText: "org.project.snapshot.read" })).toContainText("Missing");
  await expect(page.getByText(/HTTP 403/i)).toHaveCount(0);

  // Rate limit.
  state = makeConnection({
    health: "degraded",
    healthCoverageReason: "rate_limit",
    latestRun: makeRun({
      outcome: "insufficient_evidence",
      complete: false,
      failure: null,
      monitored: { ...makeRun().monitored, outcome: "insufficient_evidence", coverage: "partial", coverageReasons: ["rate_limit"] },
    }),
  });
  await page.goto("/snyk");
  await expect(page.getByRole("status").filter({ hasText: /rate-limited/i })).toBeVisible();

  // Unset operator parameters (`scan_window_days`, `critical_days`, `high_days`).
  state = makeConnection({
    health: "verified",
    healthReason: null,
    healthCoverageReason: null,
    parameters: {
      scanWindowDays: null,
      slaScanWindowDays: null,
      criticalDays: null,
      highDays: null,
      inScopeRepositories: [],
      slaInScopeRepositories: [],
    },
    latestRun: makeRun({
      outcome: "insufficient_evidence",
      complete: true,
      failure: null,
      tests: [
        {
          ruleId: "snyk.repositories-monitored",
          title: "In-scope repositories actively scanned by Snyk",
          outcome: "insufficient_evidence",
          coverage: "partial",
          coverageReasons: ["setting_not_set"],
          missingParameters: ["scan_window_days"],
          checkId: "snyk-monitored-unset",
        },
        {
          ruleId: "snyk.critical-high-within-sla",
          title: "Critical and high Snyk findings fixed within deadline",
          outcome: "insufficient_evidence",
          coverage: "partial",
          coverageReasons: ["setting_not_set"],
          missingParameters: ["scan_window_days", "critical_days", "high_days"],
          checkId: "snyk-sla-unset",
        },
      ],
      monitored: {
        ...makeRun().monitored,
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["setting_not_set"],
        missingParameters: ["scan_window_days"],
      },
      sla: {
        ...makeRun().sla,
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["setting_not_set"],
        missingParameters: ["scan_window_days", "critical_days", "high_days"],
      },
    }),
  });
  await page.goto("/snyk");
  const settingBanner = page.getByRole("status").filter({ hasText: /Scan freshness window/ });
  await expect(settingBanner).toBeVisible();
  await expect(settingBanner.locator('a[href="/tests?rule=snyk.repositories-monitored&tab=settings"]')).toBeVisible();
  await expect(settingBanner.locator('a[href="/tests?rule=snyk.critical-high-within-sla&tab=settings"]')).toBeVisible();

  const testsTable = page.getByRole("table", { name: "Snyk tests" });
  await expect(testsTable).toContainText("Scan freshness window");
  await expect(testsTable).toContainText("Days to fix a critical finding");
  await expect(testsTable).toContainText("Days to fix a high finding");
});

test("omits vacuous 0 of 0 and empty-scope copy when a run with failure null could not read listings", async ({ page }) => {
  await mockSession(page, operator);

  let state = makeConnection({
    health: "degraded",
    healthCoverageReason: "missing_permission",
    permissions: [
      { ...defaultPermissions[0]!, granted: true },
      { ...defaultPermissions[1]!, granted: false },
      { ...defaultPermissions[2]!, granted: false },
    ],
    latestRun: makeRun({
      outcome: "insufficient_evidence",
      complete: false,
      failure: null,
      monitored: {
        ...makeRun().monitored,
        outcome: "insufficient_evidence",
        coverage: "unknown",
        coverageReasons: ["missing_permission"],
        missingParameters: [],
        inScopeRepositories: 0,
        monitoredRecent: 0,
        neverScanned: 0,
        staleScan: 0,
        notDecided: 0,
        repositories: [],
      },
      sla: {
        ...makeRun().sla,
        outcome: "insufficient_evidence",
        coverage: "unknown",
        coverageReasons: ["missing_permission"],
        missingParameters: [],
        inScopeRepositories: 0,
        monitoredRecentRepositories: 0,
        openCritical: 0,
        openHigh: 0,
        overdueCritical: 0,
        overdueHigh: 0,
        ignoredCount: 0,
        openFindings: [],
        ignoredIssues: [],
      },
    }),
  });
  await page.route(connectionPath, (route) => route.fulfill({ json: state }));

  await page.goto("/snyk");
  const testsRegion = page.getByRole("region", { name: "Tests" });
  const reposRegion = page.getByRole("region", { name: "Scanned repositories" });
  const findingsRegion = page.getByRole("region", { name: "Findings and triage" });

  await expect(testsRegion).not.toContainText("0 of 0");
  await expect(reposRegion).not.toContainText("0 of 0");
  await expect(reposRegion).not.toContainText("No repositories in scope");
  await expect(findingsRegion).not.toContainText("No open critical or high findings");

  // Partial collection with empty coverageReasons and 0 repos must still avoid vacuous empty copy.
  state = makeConnection({
    health: "degraded",
    latestRun: makeRun({
      outcome: "insufficient_evidence",
      complete: false,
      failure: null,
      monitored: {
        ...makeRun().monitored,
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: [],
        missingParameters: [],
        inScopeRepositories: 0,
        monitoredRecent: 0,
        neverScanned: 0,
        staleScan: 0,
        notDecided: 0,
        repositories: [],
      },
      sla: {
        ...makeRun().sla,
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["missing_permission"],
        missingParameters: [],
        inScopeRepositories: 2,
        overdueCritical: 0,
        overdueHigh: 0,
        openFindings: [],
        ignoredIssues: [],
      },
    }),
  });
  await page.goto("/snyk");
  await expect(reposRegion).not.toContainText("0 of 0");
  await expect(reposRegion).not.toContainText("No repositories in scope");
  await expect(findingsRegion).not.toContainText("No open critical or high findings");
});

test("Run now returns 202 while running, polls until complete, and transitions to Run again", async ({ page }) => {
  const interval = 15_000;
  await page.clock.install();
  await mockSession(page, operator);

  let current = makeConnection({ latestRun: null, running: false, health: "configured" });
  let reads = 0;
  const posts: unknown[] = [];
  await page.route(connectionPath, (route) => {
    reads += 1;
    return route.fulfill({ json: current });
  });
  await page.route("**/api/connectors/snyk/runs", (route) => {
    expect(route.request().method()).toBe("POST");
    posts.push(route.request().postDataJSON());
    current = { ...current, running: true };
    return route.fulfill({ status: 202, json: current });
  });

  await page.goto("/snyk");
  await expect(page.getByRole("button", { name: "Run now", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Run again", exact: true })).toHaveCount(0);

  await page.getByRole("button", { name: "Run now", exact: true }).click();
  expect(posts).toEqual([{ workspaceId: operator.workspaceId, memberId: operator.memberId }]);
  await expect(page.getByRole("button", { name: "Run now", exact: true })).toBeDisabled();

  current = makeConnection({ running: false, latestRun: makeRun() });
  const beforePoll = reads;
  await page.clock.runFor(interval);
  await expect.poll(() => reads).toBeGreaterThan(beforePoll);
  await expect(page.getByRole("button", { name: "Run again", exact: true })).toBeEnabled();
  await expect(page.getByRole("region", { name: "Scanned repositories" })).toContainText("northwind/payments-api");
});

test("handles 409 conflicts, schedule dialog error recovery, save and disable schedule, and disconnect/reconnect", async ({ page }) => {
  await mockSession(page, operator);
  let state = makeConnection({ schedule: null, nextRunAt: null, latestRun: null });
  const calls: string[] = [];
  let runAttempts = 0;
  let scheduleAttempts = 0;

  await page.route(connectionPath, (route) => route.fulfill({ json: state }));
  await page.route("**/api/connectors/snyk/runs", (route) => {
    runAttempts += 1;
    calls.push("POST /api/connectors/snyk/runs");
    if (runAttempts === 1) return route.fulfill({ status: 409, json: { error: "snyk_run_in_progress" } });
    if (runAttempts === 2) return route.fulfill({ status: 409, json: { error: "collection_paused" } });
    state = makeConnection({ schedule: null, nextRunAt: null, running: false, latestRun: makeRun() });
    return route.fulfill({ status: 202, json: state });
  });
  await page.route("**/api/connectors/snyk/schedule", (route) => {
    const body = route.request().postDataJSON() as { intervalHours: number; enabled: boolean };
    scheduleAttempts += 1;
    if (scheduleAttempts === 1) return route.fulfill({ status: 400, json: { error: "invalid_schedule_interval" } });
    if (scheduleAttempts === 2) return route.fulfill({ status: 409, json: { error: "connector_disconnected" } });
    calls.push(`POST /api/connectors/snyk/schedule:${body.intervalHours}:${body.enabled}`);
    state = makeConnection({
      schedule: { enabled: body.enabled, intervalHours: body.intervalHours },
      nextRunAt: body.enabled ? "2026-12-10T09:00:00Z" : null,
      latestRun: state.latestRun,
    });
    return route.fulfill({ json: state });
  });
  await page.route(/\/api\/connectors\/inventory\/snyk\/(disconnect|reconnect)$/, (route) => {
    const action = route.request().url().endsWith("/disconnect") ? "disconnect" : "reconnect";
    calls.push(`POST /api/connectors/inventory/snyk/${action}`);
    state = makeConnection({
      disconnected: action === "disconnect",
      nextRunAt: null,
      schedule: state.schedule,
      latestRun: state.latestRun,
    });
    return route.fulfill({
      json: {
        access: operator,
        connector: {
          provider: "snyk",
          collection: action === "disconnect" ? "disconnected" : "connected",
          health: action === "disconnect" ? "disconnected" : "healthy",
          healthReason: null,
          resources: [`SNYK-US-01:${orgId}`],
          secretReference: { source: "setting", reference: "OPEN_COMPLIANCE_SNYK_API_TOKEN_FILE" },
          previousSecretReference: null,
          rotatedAt: null,
          disconnected: action === "disconnect"
            ? { at: "2026-12-09T10:00:00Z", by: { id: "priya-shah", displayName: "Priya Shah", active: true } }
            : null,
          lastAttemptAt: finishedAt,
          lastCompleteRunAt: finishedAt,
          lastRunCoverage: "complete",
          nextRunAt: null,
          collectedResource: null,
          secretProblem: null,
          actions: { validate: false, changeScope: false, rotateSecret: false },
        },
      },
    });
  });

  await page.goto("/snyk");

  await page.getByRole("button", { name: "Run now" }).click();
  await expect(notifications(page).getByText(/already in progress/i)).toBeVisible();
  await expect(page.getByText("snyk_run_in_progress")).toHaveCount(0);
  await dismissToasts(page);

  await page.getByRole("button", { name: "Run now" }).click();
  await expect(notifications(page).getByText(/collection is paused/i)).toBeVisible();
  await expect(page.getByText("collection_paused")).toHaveCount(0);
  await dismissToasts(page);

  await page.getByRole("button", { name: "Run now" }).click();
  await expect(page.getByRole("button", { name: "Run again" })).toBeVisible();
  await dismissToasts(page);

  // Schedule dialog: recover from 400 and 409, then save and disable.
  await page.getByRole("button", { name: "Enable schedule" }).click();
  const scheduleDialog = page.getByRole("dialog", { name: "Enable schedule" });
  const dialogAlert = scheduleDialog.locator('[role="alert"]:not([data-astryx-modal-live-region])');
  await scheduleDialog.getByLabel("Interval (hours)").fill("12");
  await scheduleDialog.getByRole("button", { name: "Enable schedule" }).click();
  await expect(scheduleDialog).toBeVisible();
  await expect(dialogAlert).toBeVisible();
  await expect(scheduleDialog).not.toContainText("invalid_schedule_interval");

  await scheduleDialog.getByRole("button", { name: "Enable schedule" }).click();
  await expect(scheduleDialog).toBeVisible();
  await expect(dialogAlert).toBeVisible();
  await expect(scheduleDialog).not.toContainText("connector_disconnected");

  await scheduleDialog.getByRole("button", { name: "Enable schedule" }).click();
  await expect(scheduleDialog).toBeHidden();
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Every 12 hours");

  await openActionsMenu(page);
  await page.getByRole("menuitem", { name: "Disable schedule" }).click();
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Off");

  // Disconnect and reconnect.
  await openActionsMenu(page);
  await page.getByRole("menuitem", { name: "Disconnect" }).click();
  const disconnectDialog = page.getByRole("alertdialog", { name: "Disconnect Snyk?" });
  await disconnectDialog.getByRole("button", { name: "Disconnect" }).click();
  await expect(disconnectDialog).toBeHidden();
  await expect(page.getByRole("button", { name: "Run again" })).toBeDisabled();

  await openActionsMenu(page);
  await page.getByRole("menuitem", { name: "Reconnect" }).click();
  await expect(page.getByRole("button", { name: "Run again" })).toBeEnabled();

  expect(calls).toEqual([
    "POST /api/connectors/snyk/runs",
    "POST /api/connectors/snyk/runs",
    "POST /api/connectors/snyk/runs",
    "POST /api/connectors/snyk/schedule:12:true",
    "POST /api/connectors/snyk/schedule:12:false",
    "POST /api/connectors/inventory/snyk/disconnect",
    "POST /api/connectors/inventory/snyk/reconnect",
  ]);
});

test("handles 500 with Retry, 403 unavailable with no actions, and 401 session expiry on reads and mutations", async ({ page }) => {
  await mockSession(page, operator);
  let status = 500;
  let runReturns401 = false;
  await page.route(connectionPath, (route) => {
    if (status === 500) return route.fulfill({ status: 500, json: { error: "internal" } });
    if (status === 403) return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    if (status === 401) return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    return route.fulfill({ json: makeConnection() });
  });
  await page.route("**/api/connectors/snyk/runs", (route) => {
    if (runReturns401) return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    return route.fulfill({ status: 202, json: makeConnection({ running: true }) });
  });

  await page.goto("/snyk");
  await expect(page.getByRole("alert").first()).toBeVisible();
  await expect(page.getByRole("region", { name: "Connection" })).toHaveCount(0);

  status = 200;
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(page.getByRole("region", { name: "Connection" })).toBeVisible();

  // 401 on mutation routes cleanly to sign-in.
  runReturns401 = true;
  await page.getByRole("button", { name: "Run again", exact: true }).click();
  await expect(page.getByRole("heading", { level: 1, name: /^Sign in/ })).toBeVisible();

  // 403 unavailable: zero Retry and zero action buttons.
  runReturns401 = false;
  status = 403;
  await page.goto("/snyk");
  await expect(page.getByRole("heading", { name: /unavailable/i })).toBeVisible();
  await expect(page.getByRole("button", { name: "Retry" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);

  // 401 on initial read routes to sign-in.
  status = 401;
  await page.goto("/snyk");
  await expect(page.getByRole("heading", { level: 1, name: /^Sign in/ })).toBeVisible();
  await expect(page.getByRole("region", { name: "Tests" })).toHaveCount(0);
});

test("restricts reviewer, tester, and participant from viewing /snyk without requesting its API", async ({ page }) => {
  for (const denied of [reviewer, tester, participant]) {
    await page.unrouteAll({ behavior: "wait" });
    await mockSession(page, denied);
    let reads = 0;
    await page.route(connectionPath, (route) => {
      reads += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });
    await page.goto("/snyk");
    await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
    expect(reads, denied.role).toBe(0);
  }
});

test("renders stacked responsive tables and ScheduleDialog cleanly on narrow viewports", { tag: ["@narrow"] }, async ({ page }) => {
  await mockSession(page, operator);
  await setAppearance(page, "light");
  let state = makeConnection();
  await page.route(connectionPath, (route) => route.fulfill({ json: state }));
  await page.route("**/api/connectors/snyk/schedule", (route) => {
    const body = route.request().postDataJSON() as { intervalHours: number; enabled: boolean };
    state = makeConnection({
      schedule: { enabled: body.enabled, intervalHours: body.intervalHours },
      nextRunAt: "2026-12-10T09:00:00Z",
    });
    return route.fulfill({ json: state });
  });

  await page.goto("/snyk");

  await expect(page.getByRole("table", { name: "Snyk tests" })).toContainText("In-scope repositories actively scanned by Snyk");
  await expect(page.getByRole("table", { name: "Snyk scanned repositories" })).toContainText("northwind/payments-api");
  await expect(page.getByRole("table", { name: "Snyk findings and triage" })).toContainText("Signature verification bypass in fast-jwt");

  await openActionsMenu(page);
  await page.getByRole("menuitem", { name: "Edit schedule" }).click();
  const scheduleDialog = page.getByRole("dialog", { name: "Edit schedule" });
  await expect(scheduleDialog).toBeVisible();
  await scheduleDialog.getByLabel("Interval (hours)").fill("6");
  await scheduleDialog.getByRole("button", { name: "Save schedule" }).click();
  await expect(scheduleDialog).toBeHidden();
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Every 6 hours");

  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(0);

  const results = await scanAccessibility(page, (axe) =>
    axe.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"]));
  expect(results.violations.map(({ id }) => id)).toEqual([]);
});
