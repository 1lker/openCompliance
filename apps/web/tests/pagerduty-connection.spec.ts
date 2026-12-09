import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { PagerdutyConnection } from "../src/pagerduty-connection/transport";
import { scanAccessibility } from "./support/accessibility";
import { expectNotSetUp } from "./support/notSetUp";
import { dismissToasts, notifications } from "./support/toast";

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" } satisfies WorkspaceAccess;
const tester = { workspaceId: "northwind", memberId: "elena-vargas", role: "tester" } satisfies WorkspaceAccess;
const participant = { workspaceId: "northwind", memberId: "sam-patel", role: "participant" } satisfies WorkspaceAccess;
const controlOwner: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "omar-haddad",
  role: "operator",
  presets: ["control_owner"],
  capabilities: [{ capability: "contribution", reach: "own_controls" }],
};

const connectionPath = "**/api/connectors/pagerduty";
const runPath = "**/api/connectors/pagerduty/runs";
const schedulePath = "**/api/connectors/pagerduty/schedule";

const defaultScopes: PagerdutyConnection["scopes"] = [
  { scope: "services.read", purpose: "List PagerDuty services and their assigned escalation policies.", granted: null, state: "unchecked", planGated: false },
  { scope: "escalation_policies.read", purpose: "Read escalation policies to verify each active service targets an on-call schedule.", granted: null, state: "unchecked", planGated: false },
  { scope: "schedules.read", purpose: "Read on-call schedules referenced by escalation policies.", granted: null, state: "unchecked", planGated: false },
  { scope: "oncalls.read", purpose: "Verify an active on-call responder is currently on call for each service schedule.", granted: null, state: "unchecked", planGated: false },
  { scope: "users.read", purpose: "Resolve responder names and details for active on-call assignments.", granted: null, state: "unchecked", planGated: false },
  { scope: "incidents.read", purpose: "List incidents and overview log entries to verify acknowledgement and resolution times.", granted: null, state: "unchecked", planGated: false },
  { scope: "incident_reviews.read", purpose: "Read post-incident reviews and follow-up action items for resolved major incidents.", granted: null, state: "unchecked", planGated: true },
  { scope: "audit_records.read", purpose: "Optional scope to check whether the PagerDuty account audit trail API is available on this plan.", granted: null, state: "unchecked", planGated: true },
];

const grantedScopes: PagerdutyConnection["scopes"] = defaultScopes.map((item) => ({
  ...item,
  granted: true,
  state: "granted",
}));

function baseConnection(overrides: Partial<PagerdutyConnection> = {}): PagerdutyConnection {
  return {
    access: operator,
    configured: true,
    region: "us",
    subdomain: "northwind",
    authMode: "oauth_app",
    targetId: "https://northwind.pagerduty.com",
    credentialSource: "OAuth client secret file on the server",
    health: "configured",
    healthReason: null,
    disconnected: false,
    schedule: null,
    nextRunAt: null,
    running: false,
    scopes: defaultScopes,
    parameters: {
      incidentLookbackDays: 30,
      reviewLookbackDays: 30,
      majorIncidentPriorities: null,
    },
    latestRun: null,
    ...overrides,
  };
}

function completedConnection(overrides: Partial<PagerdutyConnection> = {}): PagerdutyConnection {
  return baseConnection({
    health: "verified",
    schedule: { enabled: true, intervalHours: 24 },
    nextRunAt: "2026-12-09T09:00:00Z",
    scopes: grantedScopes,
    latestRun: {
      trigger: "scheduled",
      startedAt: "2026-12-08T08:59:30Z",
      finishedAt: "2026-12-08T09:00:00Z",
      complete: true,
      failure: null,
      serviceCoverageCheckId: "chk-pd-services-1",
      incidentTimingsCheckId: "chk-pd-timings-1",
      postIncidentReviewsCheckId: "chk-pd-reviews-1",
      auditTrailCheckId: "chk-pd-audit-1",
      tests: [
        {
          ruleId: "pagerduty-service-oncall-coverage",
          title: "PagerDuty services have active on-call schedules and escalation policies",
          outcome: "failed",
          coverage: "complete",
          coverageReasons: [],
          checkId: "chk-pd-services-1",
        },
        {
          ruleId: "pagerduty-incident-acknowledgement-and-resolution",
          title: "PagerDuty incidents record acknowledgement and resolution times",
          outcome: "passed",
          coverage: "complete",
          coverageReasons: [],
          checkId: "chk-pd-timings-1",
        },
        {
          ruleId: "pagerduty-post-incident-reviews-completed",
          title: "PagerDuty major incidents have completed post-incident reviews and follow-ups",
          outcome: "failed",
          coverage: "complete",
          coverageReasons: [],
          checkId: "chk-pd-reviews-1",
        },
        {
          ruleId: "pagerduty-audit-trail-available",
          title: "PagerDuty account audit trail is enabled and readable",
          outcome: "passed",
          coverage: "complete",
          coverageReasons: [],
          checkId: "chk-pd-audit-1",
        },
      ],
      serviceCoverage: {
        outcome: "failed",
        coverage: "complete",
        coverageReasons: [],
        totalServices: 3,
        enabledServices: 3,
        disabledServices: 0,
        coveredServices: 1,
        missingEscalationPolicyServices: 1,
        noScheduleServices: 0,
        noActiveOncallServices: 1,
        services: [
          {
            serviceId: "PSVC1",
            serviceName: "Payments API",
            serviceStatus: "active",
            escalationPolicyId: "PEP1",
            escalationPolicyName: "Payments Primary",
            scheduleId: "PSCH1",
            scheduleName: "Payments On-Call",
            currentResponderId: "PUSR1",
            currentResponderName: "Priya Shah",
            status: "covered",
            reason: "Active responder Priya Shah is on call.",
          },
          {
            serviceId: "PSVC2",
            serviceName: "Billing Worker",
            serviceStatus: "active",
            escalationPolicyId: null,
            escalationPolicyName: null,
            scheduleId: null,
            scheduleName: null,
            currentResponderId: null,
            currentResponderName: null,
            status: "missing_escalation_policy",
            reason: "Service has no escalation policy.",
          },
          {
            serviceId: "PSVC3",
            serviceName: "Checkout Queue",
            serviceStatus: "active",
            escalationPolicyId: "PEP3",
            escalationPolicyName: "Checkout Escalation",
            scheduleId: "PSCH3",
            scheduleName: "Checkout Schedule",
            currentResponderId: null,
            currentResponderName: null,
            status: "no_active_oncall",
            reason: "Schedule has no active responder.",
          },
        ],
      },
      incidentTimings: {
        outcome: "passed",
        coverage: "complete",
        coverageReasons: [],
        windowFrom: "2026-11-08T09:00:00Z",
        lookbackDays: 30,
        totalIncidents: 2,
        recordedResolved: 2,
        openAcknowledged: 0,
        openUnacknowledged: 0,
        missingLifecycleTimestamps: 0,
        integrityError: null,
        incidents: [],
      },
      postIncidentReviews: {
        outcome: "failed",
        coverage: "complete",
        coverageReasons: [],
        windowFrom: "2026-11-08T09:00:00Z",
        lookbackDays: 30,
        majorIncidents: 2,
        completedReviews: 1,
        missingReviews: 1,
        incompleteReviews: 0,
        incompleteFollowUps: 0,
        planGated: false,
        integrityError: null,
        incidents: [],
      },
      auditTrail: {
        outcome: "passed",
        coverage: "complete",
        coverageReasons: [],
        recordCount: 18,
        latestExecutionTime: "2026-12-08T08:40:00Z",
        planGated: false,
        summary: "Audit trail is enabled and readable (18 records read in the observed window).",
      },
      incidents: [
        {
          incidentId: "PINC1",
          incidentNumber: 401,
          title: "Database failover in EU cluster",
          serviceName: "Payments API",
          status: "resolved",
          urgency: "high",
          priorityName: "P1",
          majorIncident: true,
          createdAt: "2026-12-06T10:00:00Z",
          acknowledgedAt: "2026-12-06T10:04:00Z",
          resolvedAt: "2026-12-06T11:15:00Z",
          timeToAcknowledgeSeconds: 240,
          timeToResolveSeconds: 4500,
          timingStatus: "recorded",
          reviewStatus: "completed",
          reviewCompletedAt: "2026-12-07T14:00:00Z",
          actionItemsTotal: 2,
          actionItemsCompleted: 2,
          reason: "Review completed with all follow-ups closed.",
        },
        {
          incidentId: "PINC2",
          incidentNumber: 402,
          title: "Checkout API elevated 5xx errors",
          serviceName: "Checkout Queue",
          status: "resolved",
          urgency: "high",
          priorityName: "P1",
          majorIncident: true,
          createdAt: "2026-12-07T15:00:00Z",
          acknowledgedAt: "2026-12-07T15:05:00Z",
          resolvedAt: "2026-12-07T15:50:00Z",
          timeToAcknowledgeSeconds: 300,
          timeToResolveSeconds: 3000,
          timingStatus: "recorded",
          reviewStatus: "missing_review",
          reviewCompletedAt: null,
          actionItemsTotal: 0,
          actionItemsCompleted: 0,
          reason: "No post-incident review recorded for resolved major incident.",
        },
      ],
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

async function expectAccessible(page: Page) {
  const results = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(results.violations.map(({ id }) => id)).toEqual([]);
}

test("not-set-up view shows env var guidance, setup guide link, and all 8 scopes without credential inputs", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(connectionPath, (route) => route.fulfill({
    json: baseConnection({
      configured: false,
      region: null,
      subdomain: null,
      authMode: null,
      targetId: null,
      credentialSource: null,
      health: "not_configured",
    }),
  }));

  await page.goto("/pagerduty");
  await expect(page.getByRole("heading", { name: "PagerDuty", level: 1 })).toBeVisible();
  await expectNotSetUp(page.getByRole("group", { name: "PagerDuty", exact: true }), { isOperator: true });

  const accessRegion = page.getByRole("region", { name: "Access" });
  await expect(accessRegion.getByRole("link", { name: "Setup guide" }))
    .toHaveAttribute("href", /docs\/connector-setup\.md#pagerduty-setup$/);
  for (const setting of [
    "OPEN_COMPLIANCE_PAGERDUTY_WORKSPACE",
    "OPEN_COMPLIANCE_PAGERDUTY_API_KEY_FILE",
    "OPEN_COMPLIANCE_PAGERDUTY_SUBDOMAIN",
    "OPEN_COMPLIANCE_PAGERDUTY_CLIENT_ID",
    "OPEN_COMPLIANCE_PAGERDUTY_CLIENT_SECRET_FILE",
  ]) {
    await expect(accessRegion).toContainText(setting);
  }
  const scopesList = accessRegion.getByRole("list", { name: "PagerDuty scopes" });
  await expect(scopesList.getByRole("listitem")).toHaveCount(8);
  for (const item of defaultScopes) {
    await expect(scopesList).toContainText(item.scope);
    await expect(scopesList).toContainText(item.purpose);
  }

  await expect(page.getByRole("textbox")).toHaveCount(0);
  await expect(page.locator('input[type="password"]')).toHaveCount(0);
  await expect(page.getByRole("button", { name: /Run|Enable schedule/i })).toHaveCount(0);
  await expectAccessible(page);
});

test("connected view renders all 4 tests, covered & uncovered services, incidents, audit trail, scopes, and zero secrets", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page, operator);
  await page.route(connectionPath, (route) => route.fulfill({ json: completedConnection() }));

  await page.goto("/pagerduty");
  await expect(page.getByRole("heading", { name: "PagerDuty", level: 1 })).toBeVisible();
  await expect(page.getByRole("button", { name: "Run again" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
  await expect(page.getByRole("textbox")).toHaveCount(0);
  await expect(page.locator('input[type="password"]')).toHaveCount(0);

  // All 4 tests from latestRun.tests render with test and check links.
  const testsTable = page.getByRole("table", { name: "PagerDuty tests" });
  await expect(testsTable.getByRole("row")).toHaveCount(5);
  await expect(testsTable.getByRole("link", { name: "PagerDuty services have active on-call schedules and escalation policies" }))
    .toHaveAttribute("href", "/tests?rule=pagerduty-service-oncall-coverage");
  await expect(testsTable.getByRole("link", { name: "PagerDuty incidents record acknowledgement and resolution times" }))
    .toHaveAttribute("href", "/tests?rule=pagerduty-incident-acknowledgement-and-resolution");
  await expect(testsTable.getByRole("link", { name: "PagerDuty major incidents have completed post-incident reviews and follow-ups" }))
    .toHaveAttribute("href", "/tests?rule=pagerduty-post-incident-reviews-completed");
  await expect(testsTable.getByRole("link", { name: "PagerDuty account audit trail is enabled and readable" }))
    .toHaveAttribute("href", "/tests?rule=pagerduty-audit-trail-available");
  await expect(testsTable.getByRole("link", { name: "Open check" }).first())
    .toHaveAttribute("href", "/evidence?check=chk-pd-services-1");

  // Services table renders covered and uncovered services.
  const servicesTable = page.getByRole("table", { name: "PagerDuty services" });
  await expect(servicesTable).toContainText("Payments API");
  await expect(servicesTable).toContainText("Priya Shah");
  await expect(servicesTable).toContainText("Billing Worker");
  await expect(servicesTable).toContainText("Checkout Queue");
  await expect(servicesTable).toContainText("No escalation policy");
  await expect(servicesTable).toContainText("No active responder");

  // Incidents table renders completed and unreviewed major incidents.
  const incidentsTable = page.getByRole("table", { name: "PagerDuty incidents" });
  await expect(incidentsTable).toContainText("#401 Database failover in EU cluster");
  await expect(incidentsTable).toContainText("2 of 2 completed");
  await expect(incidentsTable).toContainText("#402 Checkout API elevated 5xx errors");
  await expect(incidentsTable).toContainText("Missing review");

  // Audit trail summary renders record count and latest event timestamp.
  const auditRegion = page.getByRole("region", { name: "Audit trail" });
  await expect(auditRegion).toContainText("18");
  await expect(auditRegion.locator('time[datetime="2026-12-08T08:40:00Z"]')).toHaveCount(1);

  // Access region lists all 8 scopes as granted and never displays raw secret values or file paths.
  const accessRegion = page.getByRole("region", { name: "Access" });
  await expect(accessRegion.getByRole("list", { name: "PagerDuty scopes" }).getByRole("listitem")).toHaveCount(8);
  await expect(accessRegion.locator('[data-status-form="on"]')).toHaveCount(8);

  const renderedText = await page.getByRole("main").innerText();
  expect(renderedText).not.toMatch(/\/run\/secrets\/|Authorization:\s*Token|Bearer\s+[A-Za-z0-9._-]{10,}|u\+[A-Za-z0-9_-]{12,}/i);
  await expectAccessible(page);
});

test("reports plan-gated post-incident reviews and audit trail as not on this plan and insufficient evidence", async ({ page }) => {
  await mockSession(page, operator);
  const completed = completedConnection();
  const planGatedConnection = completedConnection({
    health: "degraded",
    healthReason: "out_of_licence",
    scopes: grantedScopes.map((item) =>
      item.planGated
        ? { ...item, granted: null, state: "plan_gated" as const }
        : item),
    latestRun: {
      ...completed.latestRun!,
      tests: [
        completed.latestRun!.tests[0]!,
        completed.latestRun!.tests[1]!,
        {
          ruleId: "pagerduty-post-incident-reviews-completed",
          title: "PagerDuty major incidents have completed post-incident reviews and follow-ups",
          outcome: "insufficient_evidence",
          coverage: "partial",
          coverageReasons: ["out_of_licence"],
          checkId: "chk-pd-reviews-gated",
        },
        {
          ruleId: "pagerduty-audit-trail-available",
          title: "PagerDuty account audit trail is enabled and readable",
          outcome: "insufficient_evidence",
          coverage: "unknown",
          coverageReasons: ["out_of_licence"],
          checkId: "chk-pd-audit-gated",
        },
      ],
      postIncidentReviews: {
        ...completed.latestRun!.postIncidentReviews,
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["out_of_licence"],
        planGated: true,
      },
      auditTrail: {
        outcome: "insufficient_evidence",
        coverage: "unknown",
        coverageReasons: ["out_of_licence"],
        recordCount: 0,
        latestExecutionTime: null,
        planGated: true,
        summary: "Audit trail is not on this PagerDuty plan.",
      },
      incidents: completed.latestRun!.incidents.map((row) => ({
        ...row,
        reviewStatus: null,
        reviewCompletedAt: null,
        actionItemsTotal: 0,
        actionItemsCompleted: 0,
      })),
    },
  });

  await page.route(connectionPath, (route) => route.fulfill({ json: planGatedConnection }));
  await page.goto("/pagerduty");

  const statusBanner = page.getByRole("main").getByRole("status").filter({ hasText: /not on this plan/i }).first();
  await expect(statusBanner).toBeVisible();

  const testsTable = page.getByRole("table", { name: "PagerDuty tests" });
  const pirRow = testsTable.getByRole("row").filter({ hasText: "post-incident reviews" });
  await expect(pirRow).toContainText("Insufficient evidence");
  await expect(pirRow).toContainText(/not on this plan/i);
  await expect(pirRow).not.toContainText("Passed");

  const auditRow = testsTable.getByRole("row").filter({ hasText: "audit trail" });
  await expect(auditRow).toContainText("Insufficient evidence");
  await expect(auditRow).toContainText(/not on this plan/i);
  await expect(auditRow).not.toContainText("Passed");

  const incidentsTable = page.getByRole("table", { name: "PagerDuty incidents" });
  await expect(incidentsTable).toContainText("Not on this plan");
  await expect(incidentsTable).not.toContainText("Missing review");
  await expect(incidentsTable).not.toContainText("No review");

  const auditRegion = page.getByRole("region", { name: "Audit trail" });
  await expect(auditRegion).toContainText(/not on this PagerDuty plan/i);

  const accessRegion = page.getByRole("region", { name: "Access" });
  await expect(accessRegion.getByRole("list", { name: "PagerDuty scopes" })).toContainText("Not on this plan");
});

test("starts a manual run with workspaceId/memberId only and handles 202, 409 conflicts, 404, and 500 errors", async ({ page }) => {
  await mockSession(page, operator);
  let state = baseConnection();
  let connectionReads = 0;
  const requests: unknown[] = [];
  let nextStatus = 202;
  let nextError = "";
  let initialFail = true;

  await page.route(connectionPath, (route) => {
    connectionReads += 1;
    if (initialFail) {
      return route.fulfill({ status: 500, json: { error: "internal" } });
    }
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

  // Initial load 500 shows error banner and Retry recovers.
  await page.goto("/pagerduty");
  await expect(page.getByRole("alert")).toBeVisible();
  initialFail = false;
  await page.getByRole("button", { name: "Retry" }).click();
  await expect(page.getByRole("button", { name: "Run now" })).toBeVisible();

  // Manual run sends only { workspaceId, memberId } and handles 202 Accepted.
  await page.getByRole("button", { name: "Run now" }).click();
  await expect.poll(() => requests).toEqual([{ workspaceId: "northwind", memberId: "priya-shah" }]);
  await expect(page.getByRole("button", { name: "Run now" })).toBeDisabled();
  await dismissToasts(page);

  // Conflict: run already in progress.
  state = baseConnection({ running: false });
  await page.reload();
  nextStatus = 409;
  nextError = "pagerduty_run_in_progress";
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

  // Conflict: collection paused refreshes state without leaking raw code.
  const readsBeforePaused = connectionReads;
  nextStatus = 409;
  nextError = "collection_paused";
  await page.getByRole("button", { name: "Run now" }).click();
  await expect.poll(() => connectionReads).toBeGreaterThan(readsBeforePaused);
  await expect(notifications(page)).toContainText(/paused/i);
  await expect(notifications(page)).not.toContainText("collection_paused");
  await dismissToasts(page);

  // Not found: connector no longer configured refreshes state without Retry.
  const readsBeforeNotFound = connectionReads;
  nextStatus = 404;
  nextError = "not_found";
  await page.getByRole("button", { name: "Run now" }).click();
  await expect.poll(() => connectionReads).toBeGreaterThan(readsBeforeNotFound);
  await expect(notifications(page)).toContainText(/not configured/i);
  await expect(notifications(page).getByRole("button", { name: /retry/i })).toHaveCount(0);
  await dismissToasts(page);

  // Transient server error offers Retry.
  nextStatus = 500;
  nextError = "internal";
  await page.getByRole("button", { name: "Run now" }).click();
  await expect(notifications(page).getByRole("button", { name: /retry/i })).toBeVisible();
});

test("enables, validates, and disables the recurring schedule via ScheduleDialog", async ({ page }) => {
  await mockSession(page, operator);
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
      return route.fulfill({ status: 400, json: { error: code } });
    }
    state = baseConnection({
      schedule: { enabled: body.enabled, intervalHours: body.intervalHours },
      nextRunAt: body.enabled ? "2026-12-09T09:00:00Z" : null,
    });
    return route.fulfill({ json: state });
  });

  await page.goto("/pagerduty");
  await page.getByRole("button", { name: "Enable schedule" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();

  // Server 400 keeps dialog open with validation message.
  failCode = "invalid_schedule_interval";
  await dialog.getByRole("textbox").fill("12");
  await dialog.getByRole("button", { name: /Save|Enable/i }).click();
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText(/1 to 168/i);

  // Valid save posts exact schedule payload and closes dialog.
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
  await page.getByRole("button", { name: "PagerDuty connection actions" }).click();
  await page.getByRole("menuitem", { name: "Disable schedule" }).click();
  await expect.poll(() => payloads.at(-1)).toEqual({
    workspaceId: "northwind",
    memberId: "priya-shah",
    intervalHours: 12,
    enabled: false,
  });
  await expect(page.getByRole("button", { name: "Enable schedule" })).toBeVisible();
});

test("surfaces credential failure and missing scope banners without leaking secrets", async ({ page }) => {
  await mockSession(page, operator);
  let state = completedConnection({
    authMode: "api_key",
    credentialSource: "API key file on the server",
    health: "revoked",
    latestRun: {
      ...completedConnection().latestRun!,
      complete: false,
      failure: "secret_unreadable",
    },
  });
  await page.route(connectionPath, (route) => route.fulfill({ json: state }));

  await page.goto("/pagerduty");
  await expect(page.getByRole("main").getByRole("alert")).toContainText("OPEN_COMPLIANCE_PAGERDUTY_API_KEY_FILE");

  state = completedConnection({
    health: "degraded",
    healthReason: "missing_permission",
    scopes: grantedScopes.map((item) =>
      item.scope === "incidents.read"
        ? { ...item, granted: false, state: "missing" as const }
        : item),
  });
  await page.reload();
  await expect(page.getByRole("main").getByRole("alert")).toContainText("incidents.read");
});

test("enforces 401 session expiry, 403 refusal, and hides the page from non-operator and non-admin roles", async ({ page }) => {
  // 403 on the connection endpoint shows unavailable banner with no actions.
  await mockSession(page, operator);
  await page.route(connectionPath, (route) => route.fulfill({ status: 403, json: { error: "role_not_allowed" } }));
  await page.goto("/pagerduty");
  await expect(page.getByRole("button", { name: /Run|Enable schedule/i })).toHaveCount(0);

  // 401 on the connection endpoint triggers sign-in flow.
  let signedIn = true;
  await page.unroute("**/api/session");
  await page.route("**/api/session", (route) =>
    signedIn ? route.fulfill({ json: operator }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
  await page.unroute(connectionPath);
  await page.route(connectionPath, (route) => {
    signedIn = false;
    return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.goto("/pagerduty");
  await expect(page.getByRole("heading", { level: 1, name: /Sign in/i })).toBeVisible();

  // Reviewer, tester, participant, and control_owner never fetch the PagerDuty endpoint.
  for (const roleAccess of [reviewer, tester, participant, controlOwner]) {
    await page.unrouteAll({ behavior: "ignoreErrors" });
    await mockSession(page, roleAccess);
    let reads = 0;
    await page.route(connectionPath, (route) => {
      reads += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });
    await page.goto("/pagerduty");
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    expect(reads, roleAccess.memberId).toBe(0);
  }
});

test("handles configured-before-first-run, running, disconnected, and malformed API payloads gracefully", async ({ page }) => {
  await mockSession(page, operator);
  const pageErrors: string[] = [];
  page.on("pageerror", (error) => pageErrors.push(error.message));

  let payload: unknown = baseConnection();
  await page.route(connectionPath, (route) => route.fulfill({ json: payload }));

  // 1. Configured before first run (latestRun: null).
  await page.goto("/pagerduty");
  await expect(page.getByRole("button", { name: "Run now" })).toBeEnabled();
  await expect(page.getByRole("button", { name: "Enable schedule" })).toBeEnabled();
  const testsTable = page.getByRole("table", { name: "PagerDuty tests" });
  await expect(testsTable.getByRole("row")).toHaveCount(5);
  await expect(testsTable).toContainText("Not run yet");
  await expect(page.getByRole("region", { name: "Services and on-call coverage" })).toContainText("No run yet");
  await expect(page.getByRole("region", { name: "Incidents and post-incident reviews" })).toContainText("No run yet");
  await expect(page.getByRole("region", { name: "Audit trail" })).toContainText("Not run yet");

  // 2. Active run in progress (running: true, latestRun: null).
  payload = baseConnection({ running: true });
  await page.reload();
  await expect(page.getByRole("button", { name: "Run now" })).toBeDisabled();
  await expect(page.getByRole("main")).toContainText("Run in progress");

  // 3. Disconnected state disables manual runs and schedule enabling.
  payload = baseConnection({ disconnected: true });
  await page.reload();
  await expect(page.getByRole("main")).toContainText("PagerDuty is disconnected");
  await expect(page.getByRole("main")).toContainText("Stopped");
  await expect(page.getByRole("button", { name: "Run now" })).toBeDisabled();
  await expect(page.getByRole("button", { name: "Enable schedule" })).toBeDisabled();

  // 4. Malformed API JSON payloads fail closed to the error banner with zero uncaught TypeErrors.
  for (const malformed of [
    {},
    { ...baseConnection(), scopes: null },
    { ...baseConnection(), latestRun: { trigger: "unknown", tests: null } },
    { ...baseConnection(), health: "unknown_health_state" },
  ]) {
    payload = malformed;
    await page.reload();
    await expect(page.getByRole("alert")).toContainText("Could not load the PagerDuty connection");
    await expect(page.getByRole("button", { name: "Retry" })).toBeVisible();
  }
  expect(pageErrors).toEqual([]);
});

test("renders un-evaluated reviews and nullable timings honestly and prioritizes source_unavailable over plan-gated notices", async ({ page }) => {
  await mockSession(page, operator);
  const completed = completedConnection();

  // 1. Non-plan-gated PIR failure (missing_permission, reviewStatus: null) renders "Not evaluated", never "Missing review" / "No review".
  let state: PagerdutyConnection = completedConnection({
    health: "degraded",
    healthReason: "missing_permission",
    scopes: grantedScopes.map((item) =>
      item.scope === "incident_reviews.read"
        ? { ...item, granted: false, state: "missing" as const }
        : item),
    latestRun: {
      ...completed.latestRun!,
      postIncidentReviews: {
        ...completed.latestRun!.postIncidentReviews,
        outcome: "insufficient_evidence",
        coverage: "unknown",
        coverageReasons: ["missing_permission"],
        planGated: false,
      },
      incidents: completed.latestRun!.incidents.map((row) => ({
        ...row,
        reviewStatus: null,
        reviewCompletedAt: null,
        actionItemsTotal: 0,
        actionItemsCompleted: 0,
      })),
    },
  });
  await page.route(connectionPath, (route) => route.fulfill({ json: state }));

  await page.goto("/pagerduty");
  const incidentsTable = page.getByRole("table", { name: "PagerDuty incidents" });
  const unEvaluatedRow = incidentsTable.getByRole("row").filter({ hasText: "#401 Database failover in EU cluster" });
  await expect(unEvaluatedRow).toContainText("Not evaluated");
  await expect(unEvaluatedRow).not.toContainText("Missing review");
  await expect(unEvaluatedRow).not.toContainText("No review");

  // 2. Rule-3-only incident row (timingStatus: null, reviewStatus: "missing_review") renders "Not evaluated" timing alongside "Missing review".
  state = completedConnection({
    latestRun: {
      ...completed.latestRun!,
      incidents: [
        ...completed.latestRun!.incidents,
        {
          incidentId: "PINC3",
          incidentNumber: 389,
          title: "Legacy database failover",
          serviceName: "Payments API",
          status: "resolved",
          urgency: "high",
          priorityName: "P1",
          majorIncident: true,
          createdAt: "2026-10-15T10:00:00Z",
          acknowledgedAt: null,
          resolvedAt: "2026-10-15T11:00:00Z",
          timeToAcknowledgeSeconds: null,
          timeToResolveSeconds: 3600,
          timingStatus: null,
          reviewStatus: "missing_review",
          reviewCompletedAt: null,
          actionItemsTotal: 0,
          actionItemsCompleted: 0,
          reason: "No post-incident review recorded for resolved major incident.",
        },
      ],
    },
  });
  await page.reload();
  const rule3OnlyRow = incidentsTable.getByRole("row").filter({ hasText: "#389 Legacy database failover" });
  await expect(rule3OnlyRow).toContainText("Not evaluated");
  await expect(rule3OnlyRow).toContainText("Missing review");
  await expect(rule3OnlyRow).toContainText("No review");

  // 3. source_unavailable banner wins over planGated when both are present.
  state = completedConnection({
    health: "degraded",
    healthReason: "source_unavailable",
    scopes: grantedScopes.map((item) =>
      item.planGated
        ? { ...item, granted: null, state: "plan_gated" as const }
        : item),
    latestRun: {
      ...completed.latestRun!,
      serviceCoverage: {
        ...completed.latestRun!.serviceCoverage,
        outcome: "insufficient_evidence",
        coverage: "unknown",
        coverageReasons: ["source_unavailable"],
        services: [],
      },
      postIncidentReviews: {
        ...completed.latestRun!.postIncidentReviews,
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["out_of_licence"],
        planGated: true,
      },
      auditTrail: {
        outcome: "insufficient_evidence",
        coverage: "unknown",
        coverageReasons: ["out_of_licence"],
        recordCount: 0,
        latestExecutionTime: null,
        planGated: true,
        summary: "Audit trail is not on this PagerDuty plan.",
      },
    },
  });
  await page.reload();
  await expect(page.getByRole("main").getByRole("status").filter({ hasText: "PagerDuty could not be read completely" })).toBeVisible();
  await expect(page.getByRole("main").getByRole("status").filter({ hasText: /not on this plan/i })).toHaveCount(0);
});

test("disconnects after confirmation and reconnects through the header actions menu", async ({ page }) => {
  await mockSession(page, operator);
  let current = completedConnection();
  const inventoryCalls: string[] = [];

  await page.route(connectionPath, (route) => route.fulfill({ json: current }));
  await page.route(/\/api\/connectors\/inventory\/pagerduty\/(disconnect|reconnect)$/, (route) => {
    const pathname = new URL(route.request().url()).pathname;
    inventoryCalls.push(`${route.request().method()} ${pathname}`);
    const isDisconnect = pathname.endsWith("/disconnect");
    current = completedConnection({
      disconnected: isDisconnect,
      nextRunAt: isDisconnect ? null : "2026-12-08T10:00:00Z",
    });
    return route.fulfill({
      json: {
        access: operator,
        connector: {
          provider: "pagerduty",
          collection: isDisconnect ? "disconnected" : "connected",
          health: isDisconnect ? "disconnected" : "healthy",
          healthReason: null,
          resources: ["https://northwind.pagerduty.com"],
          secretReference: { source: "file", reference: "/run/secrets/pagerduty_oauth_client_secret" },
          previousSecretReference: null,
          rotatedAt: null,
          disconnected: isDisconnect
            ? { at: "2026-12-07T10:05:00Z", by: { id: "priya-shah", displayName: "Priya Shah", active: true } }
            : null,
          lastAttemptAt: "2026-12-07T10:00:00Z",
          lastCompleteRunAt: "2026-12-07T10:00:00Z",
          lastRunCoverage: "complete",
          nextRunAt: isDisconnect ? null : "2026-12-08T10:00:00Z",
          collectedResource: null,
          secretProblem: null,
          actions: { validate: false, changeScope: false, rotateSecret: false },
        },
      },
    });
  });

  await page.goto("/pagerduty");
  const menu = page.getByRole("button", { name: "PagerDuty connection actions", exact: true });
  await menu.click();
  await expect(page.getByRole("menuitem", { name: "Open Setup check" })).toHaveAttribute("href", "/setup-check");
  await expect(page.getByRole("menuitem", { name: "Manage connectors" })).toHaveAttribute("href", "/connectors");
  await page.getByRole("menuitem", { name: "Disconnect", exact: true }).click();

  const dialog = page.getByRole("alertdialog", { name: "Disconnect PagerDuty?" });
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: "Disconnect", exact: true }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByRole("button", { name: "Run again", exact: true })).toBeDisabled();
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Stopped");

  await menu.click();
  await page.getByRole("menuitem", { name: "Reconnect", exact: true }).click();
  await expect(page.getByRole("button", { name: "Run again", exact: true })).toBeEnabled();
  expect(inventoryCalls).toEqual([
    "POST /api/connectors/inventory/pagerduty/disconnect",
    "POST /api/connectors/inventory/pagerduty/reconnect",
  ]);
});
