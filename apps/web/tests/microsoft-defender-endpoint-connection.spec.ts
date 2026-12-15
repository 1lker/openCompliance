import { expect, test, type Page } from "@playwright/test";
import type { Check, WorkspaceAccess } from "../src/api";
import type { components, paths } from "../src/generated/schema";
import { truncateMiddle } from "../src/ui/truncate";
import { scanAccessibility } from "./support/accessibility";
import { routeChecks } from "./support/checkRoutes";
import { setAppearance } from "./support/marks";
import { expectNotSetUp } from "./support/notSetUp";
import { dismissToasts, notifications } from "./support/toast";

type DefenderConnection = components["schemas"]["MicrosoftDefenderEndpointConnection"];
type DefenderRun = components["schemas"]["MicrosoftDefenderEndpointRun"];
type DefenderAssessment = components["schemas"]["MicrosoftDefenderEndpointAssessment"];
type DefenderComputerResult = components["schemas"]["MicrosoftDefenderEndpointComputerResult"];
type DefenderUnmatchedMachine = components["schemas"]["MicrosoftDefenderEndpointUnmatchedMachine"];
type TestCatalog = components["schemas"]["TestCatalog"];
type TestCatalogEntry = components["schemas"]["TestCatalogEntry"];
type ReviewResponse = paths["/api/checks/{id}/review"]["get"]["responses"][200]["content"]["application/json"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" } satisfies WorkspaceAccess;
const tester = { workspaceId: "northwind", memberId: "amara-okafor", role: "tester" } satisfies WorkspaceAccess;
const participant = { workspaceId: "northwind", memberId: "jonas-weber", role: "participant" } satisfies WorkspaceAccess;

const connectionPath = "**/api/connectors/microsoft-defender-endpoint";
const catalogPath = "**/api/test-catalog";
const ruleId = "microsoft-defender-endpoint-sensor-coverage";
const ruleTitle = "Every managed computer is onboarded to Defender for Endpoint and reporting";
const finishedAt = "2026-12-05T09:00:00Z";
const rosterAsOf = "2026-12-05T08:30:00Z";
const tenantId = "11111111-2222-3333-4444-555555555555";
const clientId = "abcdef12-3456-7890-abcd-ef1234567890";
const machineId1 = "mde-machine-0001-aaaaaaaaaaaaaaaaaaaaaaaa";
const machineId2 = "mde-machine-0002-bbbbbbbbbbbbbbbbbbbbbbbb";
const unmatchedMachineId = "mde-unmatched-0009-cccccccccccccccccccccc";

const defenderPermissions: DefenderConnection["permissions"] = [
  {
    permission: "Machine.Read.All",
    purpose:
      "Lists every machine in Microsoft Defender for Endpoint with its onboarding status, health status and last-seen report (token scope https://api.securitycenter.microsoft.com/.default).",
    optional: false,
    granted: true,
  },
];

function makeFivePermissions(
  overrides: Partial<Record<string, boolean | null>> = {},
): DefenderConnection["permissions"] {
  const granted = (name: string, fallback: boolean | null): boolean | null =>
    Object.prototype.hasOwnProperty.call(overrides, name) ? (overrides[name] ?? null) : fallback;
  return [
    {
      permission: "Machine.Read.All",
      purpose: "Lists Defender machines and preview Authenticated Network Device Scan definitions and history.",
      optional: false,
      granted: granted("Machine.Read.All", true),
    },
    {
      permission: "Vulnerability.Read.All",
      purpose: "Reads per-machine software vulnerability exports and recent MDVM CVE catalog updates.",
      optional: false,
      granted: granted("Vulnerability.Read.All", true),
    },
    {
      permission: "SecurityAlert.Read.All",
      purpose: "Lists unresolved Microsoft Defender for Endpoint security alerts from Microsoft Graph.",
      optional: false,
      granted: granted("SecurityAlert.Read.All", true),
    },
    {
      permission: "SecurityIncident.Read.All",
      purpose: "Lists correlated Microsoft Defender XDR security incidents from Microsoft Graph.",
      optional: false,
      granted: granted("SecurityIncident.Read.All", true),
    },
    {
      permission: "ThreatHunting.Read.All",
      purpose: "Optional read-only Microsoft Graph advanced hunting telemetry.",
      optional: true,
      granted: granted("ThreatHunting.Read.All", false),
    },
  ];
}

const sampleComputers: DefenderComputerResult[] = [
  {
    deviceId: "dev-win-01",
    name: "northwind-win-01.corp.example",
    serialNumber: "SN-MDE-001",
    entraDeviceId: "aad-device-0001-1111-2222-333333333333",
    platform: "windows",
    matchedMachineId: machineId1,
    matchedBy: "entra_device_id",
    onboardingStatus: "Onboarded",
    healthStatus: "Active",
    lastSeen: "2026-12-05T08:15:00Z",
    standing: "onboarded",
    reason: "Onboarded to Defender for Endpoint and reported within 7 days.",
  },
  {
    deviceId: "dev-mac-02",
    name: "northwind-mac-02.corp.example",
    serialNumber: "C02MDE002",
    entraDeviceId: null,
    platform: "macos",
    matchedMachineId: machineId2,
    matchedBy: "hostname",
    onboardingStatus: "Onboarded",
    healthStatus: "Inactive",
    lastSeen: "2026-11-20T08:15:00Z",
    standing: "stale",
    reason: "Onboarded to Defender for Endpoint, but lastSeen is older than the 7-day window.",
  },
  {
    deviceId: "dev-lin-03",
    name: "build-agent-03.corp.example",
    serialNumber: "SN-MDE-003",
    entraDeviceId: null,
    platform: "linux",
    matchedMachineId: null,
    matchedBy: null,
    onboardingStatus: null,
    healthStatus: null,
    lastSeen: null,
    standing: "unmatched",
    reason: "No matching machine returned by Microsoft Defender for Endpoint.",
  },
  {
    deviceId: "dev-ios-04",
    name: "exec-iphone-04",
    serialNumber: "SN-IOS-004",
    entraDeviceId: null,
    platform: "ios",
    matchedMachineId: null,
    matchedBy: null,
    onboardingStatus: null,
    healthStatus: null,
    lastSeen: null,
    standing: "out_of_scope",
    reason: "Mobile or browser-OS device out of scope for desktop EDR coverage.",
  },
];

const sampleUnmatchedMachines: DefenderUnmatchedMachine[] = [
  {
    machineId: unmatchedMachineId,
    computerDnsName: "orphan-host-09.corp.example",
    aadDeviceId: "aad-device-9999-1111-2222-333333333333",
    osPlatform: "Windows11",
    onboardingStatus: "Onboarded",
    healthStatus: "Active",
    lastSeen: "2026-12-05T07:45:00Z",
  },
];

function makeAssessment(overrides: Partial<DefenderAssessment> = {}): DefenderAssessment {
  return {
    outcome: "failed",
    coverage: "complete",
    coverageReasons: [],
    missingParameters: [],
    rosterSource: "Microsoft Intune",
    rosterAsOf,
    inScope: 3,
    onboarded: 1,
    notOnboarded: 0,
    stale: 1,
    unmatched: 1,
    undecided: 0,
    excluded: 0,
    computers: sampleComputers,
    unmatchedComputers: [
      {
        deviceId: "dev-lin-03",
        name: "build-agent-03.corp.example",
        serialNumber: "SN-MDE-003",
        entraDeviceId: null,
        platform: "linux",
      },
    ],
    unmatchedMachines: sampleUnmatchedMachines,
    ...overrides,
  };
}

function makeRun(overrides: Partial<DefenderRun> = {}): DefenderRun {
  return {
    checkId: "check-mde-sensor-coverage",
    startedAt: "2026-12-05T08:59:30Z",
    finishedAt,
    trigger: "manual",
    outcome: "failed",
    failure: null,
    graphFailure: null,
    machinesError: null,
    assessment: makeAssessment(),
    ...overrides,
  };
}

function makeConnection(overrides: Partial<DefenderConnection> = {}): DefenderConnection {
  return {
    access: operator,
    configured: true,
    tenantId,
    clientId,
    credentialSource: "client_secret",
    health: "verified",
    disconnected: false,
    schedule: { enabled: true, intervalHours: 24 },
    nextRunAt: "2026-12-06T09:00:00Z",
    running: false,
    permissions: defenderPermissions,
    settings: {
      maxDaysSinceLastSeen: 7,
      excludedDeviceNames: ["kiosk-01.corp.example"],
    },
    latestRun: makeRun(),
    ...overrides,
  };
}

function makeCatalog(
  scope?: {
    targetId?: string;
    result: "passed" | "failed" | "insufficient_evidence";
    checkId: string;
    checkedAt: string;
  } | null,
  access: WorkspaceAccess = operator,
): TestCatalog {
  const entry: TestCatalogEntry = {
    ruleId,
    title: ruleTitle,
    provider: "microsoft_defender_endpoint",
    version: `${ruleId}@1`,
    permissions: ["Machine.Read.All"],
    resourceScope: "Managed computers on the workspace's device roster matched against Defender machines.",
    cadence: { kind: "scheduled", intervalHours: 24 },
    requirements: [],
    howToFix: "Onboard the listed computers to Microsoft Defender for Endpoint.",
    versions: [{
      version: `${ruleId}@1`,
      checks: ruleTitle,
      passesWhen: "Every in-scope computer is onboarded and reporting within the last-seen window.",
      failsWhen: "Any in-scope computer is missing, not onboarded, or stale.",
      insufficientWhen: "Permissions, roster, or Defender data are missing.",
    }],
    connectorHealth: "verified",
    state: scope ? "run" : "never_run",
    scopes: scope ? [{
      targetId: scope.targetId ?? tenantId,
      targetName: `Microsoft Defender for Endpoint (${scope.targetId ?? tenantId})`,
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
  return { access, entries: [entry], unknown: [] };
}

async function mockSession(
  page: Page,
  access: WorkspaceAccess,
  catalog: TestCatalog | null = makeCatalog({
    result: "failed",
    checkId: "check-mde-sensor-coverage",
    checkedAt: finishedAt,
  }),
) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
  if (access.role === "operator" && catalog) {
    await page.route(catalogPath, (route) => route.fulfill({ json: catalog }));
  }
}

function pageHeader(page: Page) {
  return page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) });
}

function pageAlerts(page: Page) {
  return page.getByRole("main").getByRole("alert").filter({ hasText: /\S/ });
}

function pageStatuses(page: Page) {
  return page.getByRole("main").getByRole("status").filter({ hasText: /\S/ }).filter({ hasNotText: /^Loading / });
}

function testRow(page: Page, title: string) {
  return page.getByRole("region", { name: "Tests" }).getByRole("row").filter({ hasText: title });
}

async function expectAccessible(page: Page) {
  const results = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(results.violations.map(({ id, nodes }) => ({ id, targets: nodes.map(({ target }) => target) }))).toEqual([]);
}

async function expectNoHorizontalOverflow(page: Page) {
  const { content, viewport } = await page.evaluate(() => ({
    content: document.documentElement.scrollWidth,
    viewport: document.documentElement.clientWidth,
  }));
  expect(content).toBeLessThanOrEqual(viewport);
}

test("loads Defender connection, renders facts, tests, managed computers, unmatched machines, and Entra app access without credential inputs", async ({ page }) => {
  await mockSession(page, operator);
  let connectionReads = 0;
  let catalogReads = 0;
  let current = makeConnection();

  await page.route(connectionPath, (route) => {
    connectionReads += 1;
    return route.fulfill({ json: current });
  });
  await page.route(catalogPath, (route) => {
    catalogReads += 1;
    return route.fulfill({
      json: makeCatalog({ result: "failed", checkId: "check-mde-sensor-coverage", checkedAt: finishedAt }),
    });
  });

  await page.goto("/microsoft-defender-endpoint");
  await expect(pageHeader(page).getByRole("heading", { name: "Microsoft Defender for Endpoint", level: 1 })).toBeVisible();
  await expect.poll(() => connectionReads).toBe(1);
  await expect.poll(() => catalogReads).toBe(1);

  // PO decision 2: no credential input or file upload exists on the connection page.
  await expect(page.locator('input[type="password"], input[type="file"], textarea')).toHaveCount(0);

  const facts = page.getByRole("region", { name: "Connection" });
  await expect(facts.locator("dl dt", { hasText: /^Tenant$/ })).toBeVisible();
  await expect(facts).toContainText(truncateMiddle(tenantId));
  await expect(facts.getByRole("button", { name: "Copy tenant ID" })).toBeVisible();
  await expect(facts).toContainText("Every 24 hours");
  await expect(facts.locator(`time[datetime="${finishedAt}"]`)).toHaveCount(1);
  await expect(facts).toContainText("Microsoft Intune");
  await expect(facts).not.toContainText(/incomplete/i);
  await expect(facts).not.toContainText(/Client (secret|certificate) file/);

  const row = testRow(page, ruleTitle);
  await expect(row.getByRole("link", { name: ruleTitle }))
    .toHaveAttribute("href", `/tests?rule=${ruleId}`);
  await expect(row.getByRole("link", { name: "Open check" }))
    .toHaveAttribute("href", /check-mde-sensor-coverage/);
  await expect(row).toContainText("1 of 3 onboarded");

  const computersRegion = page.getByRole("region", { name: "Managed computers" });
  await expect(computersRegion.getByRole("link", { name: "Test settings" }))
    .toHaveAttribute("href", `/tests?rule=${ruleId}`);
  await expect(computersRegion).toContainText("7 days");
  await expect(computersRegion).toContainText("kiosk-01.corp.example");
  await expect(computersRegion.locator(`time[datetime="${rosterAsOf}"]`)).toHaveCount(1);

  const computersTable = computersRegion.getByRole("table", { name: "Managed computers" });
  await expect(computersTable).toContainText("northwind-win-01.corp.example");
  await expect(computersTable).toContainText("Matched by Entra device ID");
  await expect(computersTable).toContainText("northwind-mac-02.corp.example");
  await expect(computersTable).toContainText("Matched by hostname");
  await expect(computersTable).toContainText("build-agent-03.corp.example");
  // Out-of-scope mobile devices are excluded from the managed computers table.
  await expect(computersTable).not.toContainText("exec-iphone-04");

  const unmatchedTable = computersRegion.getByRole("table", { name: "Unmatched Defender machines" });
  await expect(unmatchedTable).toContainText("orphan-host-09.corp.example");

  const accessRegion = page.getByRole("region", { name: "Access" });
  await expect(accessRegion).toContainText(truncateMiddle(clientId));
  await expect(accessRegion.getByRole("button", { name: "Copy application client ID" })).toBeVisible();
  await expect(accessRegion).toContainText("Client secret file");
  const permList = accessRegion.getByRole("list", { name: "Microsoft Defender for Endpoint permissions" });
  await expect(permList.getByRole("listitem")).toHaveCount(1);
  await expect(permList).toContainText("Machine.Read.All");
  await expect(permList).toContainText("Granted");

  // Certificate-authenticated tenants show the certificate credential source in Access.
  current = makeConnection({ credentialSource: "client_certificate" });
  await page.reload();
  await expect(page.getByRole("region", { name: "Access" })).toContainText("Client certificate file");
});

test("opens a Defender evidence check cleanly and names its source as a Microsoft Defender for Endpoint tenant", async ({ page }) => {
  const defenderCheck: Check = {
    id: "check-mde-sensor-coverage",
    title: ruleTitle,
    description: "Microsoft Defender for Endpoint sensor onboarding and reporting across 3 computers in scope.",
    repository: `Microsoft Defender for Endpoint (${tenantId})`,
    checkedAt: finishedAt,
    status: "passed",
    rule: "Every managed computer on the device roster matches an onboarded reporting Defender machine.",
    observations: [],
    source: {
      provider: "microsoft_defender_endpoint",
      targetName: `Microsoft Defender for Endpoint (${tenantId})`,
      health: "verified",
      coverage: "complete",
      coverageReasons: [],
    },
  };
  await mockSession(page, operator, null);
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks: [defenderCheck] } }));
  await page.route("**/api/checks/*/review", (route) => route.fulfill({
    json: {
      ...operator,
      checkId: defenderCheck.id,
      evidenceRevisionDigest: `sha256:${"b".repeat(64)}`,
      disposition: "pending_review",
      currentDisposition: null,
      dispositionHistory: [],
      followUps: [],
      evidence: defenderCheck,
    } satisfies ReviewResponse,
  }));
  await page.route("**/api/checks/*/exceptions*", (route) => route.fulfill({
    json: {
      access: operator,
      checkId: defenderCheck.id,
      evidenceRevisionDigest: `sha256:${"b".repeat(64)}`,
      eligible: false,
      exception: null,
    },
  }));
  await page.route("**/api/checks/*/drafts*", (route) => route.fulfill({
    json: { draft: null, earlier: [], drafting: "not_configured" },
  }));
  await page.route("**/api/retention/records/connector_receipts/*/status", (route) => route.fulfill({
    json: {
      access: operator,
      evidenceClass: "connector_receipts",
      recordId: defenderCheck.id,
      retentionDueAt: null,
      tombstonedAt: null,
      blockers: [],
    } satisfies components["schemas"]["RecordRetentionStatusResponse"],
  }));
  await page.route("**/api/checks/*/revisions/*/redactions*", (route) => route.fulfill({
    json: {
      access: operator,
      originalDigest: `sha256:${"b".repeat(64)}`,
      redactions: [],
      nextBefore: null,
    } satisfies components["schemas"]["CheckRedactionListResponse"],
  }));
  await page.route("**/api/example/roster", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));

  await page.goto(`/evidence?check=${defenderCheck.id}`);
  await expect(page.getByRole("heading", { name: defenderCheck.title }).first()).toBeVisible();
  await expect(page.getByText("Microsoft Defender for Endpoint tenant", { exact: true })).toBeVisible();
  await expect(page.getByText("Repository", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(0);
});

test("unconfigured Defender connection shows NotSetUp without run, schedule, or disconnect controls and lists Machine.Read.All", async ({ page }) => {
  await mockSession(page, operator, null);
  let catalogReads = 0;
  await page.route(catalogPath, (route) => {
    catalogReads += 1;
    return route.fulfill({ json: makeCatalog(null) });
  });
  await page.route(connectionPath, (route) => route.fulfill({
    json: makeConnection({
      configured: false,
      tenantId: null,
      clientId: null,
      credentialSource: null,
      health: "not_configured",
      schedule: null,
      nextRunAt: null,
      latestRun: null,
      permissions: defenderPermissions.map((item) => ({ ...item, granted: null })),
      settings: { maxDaysSinceLastSeen: 7, excludedDeviceNames: null },
    }),
  }));

  await page.goto("/microsoft-defender-endpoint");
  const group = page.getByRole("group", { name: "Microsoft Defender for Endpoint", exact: true });
  await expectNotSetUp(group, { isOperator: true });
  await page.getByRole("button", { name: "Permissions it needs" }).click();
  await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Microsoft Defender for Endpoint connection actions" })).toHaveCount(0);
  const permissions = page.getByRole("list", { name: "Microsoft Defender for Endpoint permissions" });
  await expect(permissions.getByRole("listitem")).toHaveCount(1);
  await expect(permissions).toContainText("Machine.Read.All");
  await expect(permissions).not.toContainText(/\b(Granted|Missing)\b/);
  expect(catalogReads).toBe(0);
});

for (const access of [reviewer, tester, participant]) {
  test(`blocks ${access.role} from viewing Microsoft Defender for Endpoint and makes no Defender API requests`, async ({ page }) => {
    await mockSession(page, access, null);
    let reads = 0;
    await page.route(`${connectionPath}**`, (route) => {
      reads += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });

    await page.goto("/microsoft-defender-endpoint");
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
    expect(reads).toBe(0);
  });
}

test("handles 401 session expiry, 403 refusal, and 500 initial load failure with Retry", async ({ page }) => {
  await mockSession(page, operator);
  let status = 500;
  await page.route(connectionPath, (route) => {
    if (status === 500) return route.fulfill({ status: 500, json: { error: "internal" } });
    if (status === 403) return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    if (status === 401) return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    return route.fulfill({ json: makeConnection() });
  });

  await page.goto("/microsoft-defender-endpoint");
  await expect(page.getByRole("alert").first()).toBeVisible();
  await expect(page.getByRole("region", { name: "Connection" })).toHaveCount(0);

  status = 200;
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(page.getByRole("region", { name: "Connection" })).toBeVisible();

  status = 403;
  await page.goto("/microsoft-defender-endpoint");
  await expect(page.getByRole("heading", { name: /unavailable/i })).toBeVisible();
  await expect(page.getByRole("button", { name: "Retry" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);

  status = 401;
  await page.goto("/microsoft-defender-endpoint");
  await expect(page.getByRole("heading", { level: 1, name: /^Sign in/ })).toBeVisible();
  await expect(page.getByRole("region", { name: "Tests" })).toHaveCount(0);
});

test("Run now posts operator scope, polls while running, and transitions to Run again once finished", async ({ page }) => {
  const interval = 15_000;
  await page.clock.install();
  await mockSession(page, operator, makeCatalog(null));

  let current = makeConnection({ latestRun: null, running: false, health: "configured" });
  let reads = 0;
  const posts: unknown[] = [];
  await page.route(connectionPath, (route) => {
    reads += 1;
    return route.fulfill({ json: current });
  });
  await page.route("**/api/connectors/microsoft-defender-endpoint/runs", (route) => {
    expect(route.request().method()).toBe("POST");
    posts.push(route.request().postDataJSON());
    current = { ...current, running: true };
    return route.fulfill({ status: 202, json: current });
  });

  await page.goto("/microsoft-defender-endpoint");
  await expect(pageHeader(page).getByRole("button", { name: "Run now", exact: true })).toBeVisible();
  await expect(pageHeader(page).getByRole("button", { name: "Run again", exact: true })).toHaveCount(0);

  await pageHeader(page).getByRole("button", { name: "Run now", exact: true }).click();
  expect(posts).toEqual([{ workspaceId: operator.workspaceId, memberId: operator.memberId }]);
  await expect(pageHeader(page).getByRole("button", { name: "Run now", exact: true })).toBeDisabled();

  current = makeConnection({ running: false, latestRun: makeRun() });
  const beforePoll = reads;
  await page.clock.runFor(interval);
  await expect.poll(() => reads).toBeGreaterThan(beforePoll);
  await expect(pageHeader(page).getByRole("button", { name: "Run again", exact: true })).toBeEnabled();
  await expect(testRow(page, ruleTitle)).toContainText("Failed");
});

test("handles 401, 404, and all 409 conflict codes on POST /api/connectors/microsoft-defender-endpoint/runs without leaking raw codes", async ({ page }) => {
  await mockSession(page, operator);
  let reads = 0;
  await page.route(connectionPath, (route) => {
    reads += 1;
    return route.fulfill({ json: makeConnection() });
  });

  let runResponse: { status: number; json: Record<string, unknown> } = {
    status: 409,
    json: { error: "microsoft_defender_endpoint_run_in_progress" },
  };
  await page.route("**/api/connectors/microsoft-defender-endpoint/runs", (route) => route.fulfill(runResponse));

  await page.goto("/microsoft-defender-endpoint");
  const messages: string[] = [];
  for (const failure of [
    { status: 409, error: "microsoft_defender_endpoint_run_in_progress" },
    { status: 409, error: "connector_disconnected" },
    { status: 409, error: "collection_paused" },
    { status: 404, error: "not_found" },
  ] as const) {
    runResponse = { status: failure.status, json: { error: failure.error } };
    const beforeReads = reads;
    await pageHeader(page).getByRole("button", { name: "Run again", exact: true }).click();
    await expect.poll(() => reads, failure.error).toBeGreaterThan(beforeReads);
    let toastText = "";
    await expect.poll(async () => (toastText = (await notifications(page).innerText()).trim()), failure.error).not.toBe("");
    expect(toastText, failure.error).not.toContain(failure.error);
    messages.push(toastText);
    await dismissToasts(page);
  }
  expect(new Set(messages).size).toBe(4);

  runResponse = { status: 401, json: { error: "sign_in_required" } };
  await pageHeader(page).getByRole("button", { name: "Run again", exact: true }).click();
  await expect(page.getByRole("heading", { level: 1, name: /^Sign in/ })).toBeVisible();
});

test("enables, validates, edits, handles errors on, and disables the Defender schedule", async ({ page }) => {
  await mockSession(page, operator);
  let current = makeConnection({ schedule: null, nextRunAt: null });
  let connectionReads = 0;
  const posts: unknown[] = [];
  let overrideError: { status: number; error: string } | null = null;

  await page.route(connectionPath, (route) => {
    connectionReads += 1;
    return route.fulfill({ json: current });
  });
  await page.route("**/api/connectors/microsoft-defender-endpoint/schedule", (route) => {
    expect(route.request().method()).toBe("POST");
    if (overrideError) {
      return route.fulfill({ status: overrideError.status, json: { error: overrideError.error } });
    }
    const body = route.request().postDataJSON() as {
      workspaceId: string;
      memberId: string;
      intervalHours: number;
      enabled: boolean;
    };
    posts.push(body);
    current = {
      ...current,
      schedule: { enabled: body.enabled, intervalHours: body.intervalHours },
      nextRunAt: body.enabled ? "2026-12-06T09:00:00Z" : null,
    };
    return route.fulfill({ json: current });
  });

  await page.goto("/microsoft-defender-endpoint");
  const facts = page.getByRole("region", { name: "Connection" });
  await expect(facts).toContainText("Off");

  await pageHeader(page).getByRole("button", { name: "Enable schedule", exact: true }).click();
  const enableDialog = page.getByRole("dialog", { name: "Enable schedule" });
  for (const invalid of ["0", "169", "1.5", ""]) {
    await enableDialog.getByLabel("Interval (hours)").fill(invalid);
    await expect(enableDialog.getByRole("button", { name: "Enable schedule" })).toBeDisabled();
  }
  expect(posts).toEqual([]);

  await enableDialog.getByLabel("Interval (hours)").fill("12");
  await enableDialog.getByRole("button", { name: "Enable schedule" }).click();
  await expect(enableDialog).toBeHidden();
  expect(posts).toEqual([{
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    intervalHours: 12,
    enabled: true,
  }]);
  await expect(facts).toContainText("Every 12 hours");
  await expect(pageHeader(page).getByRole("button", { name: "Enable schedule" })).toHaveCount(0);

  const menu = pageHeader(page).getByRole("button", {
    name: "Microsoft Defender for Endpoint connection actions",
    exact: true,
  });
  await menu.click();
  await page.getByRole("menuitem", { name: "Edit schedule", exact: true }).click();
  const editDialog = page.getByRole("dialog", { name: "Edit schedule" });
  await expect(editDialog.getByLabel("Interval (hours)")).toHaveValue("12");

  const errorMessages: string[] = [];
  for (const failure of [
    { status: 400, error: "invalid_schedule_interval" },
    { status: 404, error: "not_found" },
    { status: 409, error: "connector_disconnected" },
  ] as const) {
    overrideError = failure;
    const beforeReads = connectionReads;
    await editDialog.getByLabel("Interval (hours)").fill("6");
    await editDialog.getByRole("button", { name: "Save schedule" }).click();
    await expect.poll(() => connectionReads, failure.error).toBeGreaterThan(beforeReads);
    await expect(editDialog).toBeVisible();
    const alert = editDialog.getByRole("alert").filter({ hasText: /\S/ }).first();
    await expect(alert, failure.error).toBeVisible();
    const text = (await alert.innerText()).trim();
    expect(text, failure.error).not.toContain(failure.error);
    errorMessages.push(text);
  }
  expect(new Set(errorMessages).size).toBe(3);

  overrideError = null;
  await editDialog.getByLabel("Interval (hours)").fill("6");
  await editDialog.getByRole("button", { name: "Save schedule" }).click();
  await expect(editDialog).toBeHidden();
  await expect(facts).toContainText("Every 6 hours");

  await menu.click();
  await page.getByRole("menuitem", { name: "Disable schedule", exact: true }).click();
  await expect(facts).toContainText("Off");
  await expect(pageHeader(page).getByRole("button", { name: "Enable schedule", exact: true })).toBeVisible();
  expect(posts).toEqual([
    { workspaceId: operator.workspaceId, memberId: operator.memberId, intervalHours: 12, enabled: true },
    { workspaceId: operator.workspaceId, memberId: operator.memberId, intervalHours: 6, enabled: true },
    { workspaceId: operator.workspaceId, memberId: operator.memberId, intervalHours: 6, enabled: false },
  ]);
});

test("disconnects after confirmation and reconnects through the header actions menu", async ({ page }) => {
  await mockSession(page, operator);
  let current = makeConnection();
  const inventoryCalls: string[] = [];

  await page.route(connectionPath, (route) => route.fulfill({ json: current }));
  await page.route(/\/api\/connectors\/inventory\/microsoft_defender_endpoint\/(disconnect|reconnect)$/, (route) => {
    const pathname = new URL(route.request().url()).pathname;
    inventoryCalls.push(`${route.request().method()} ${pathname}`);
    const isDisconnect = pathname.endsWith("/disconnect");
    current = makeConnection({ disconnected: isDisconnect, nextRunAt: isDisconnect ? null : "2026-12-06T09:00:00Z" });
    return route.fulfill({
      json: {
        access: operator,
        connector: {
          provider: "microsoft_defender_endpoint",
          collection: isDisconnect ? "disconnected" : "connected",
          health: isDisconnect ? "disconnected" : "healthy",
          healthReason: null,
          resources: [tenantId],
          secretReference: { source: "file", reference: "/run/secrets/defender_client_secret" },
          previousSecretReference: null,
          rotatedAt: null,
          disconnected: isDisconnect
            ? { at: "2026-12-05T10:00:00Z", by: { id: "priya-shah", displayName: "Priya Shah", active: true } }
            : null,
          lastAttemptAt: finishedAt,
          lastCompleteRunAt: finishedAt,
          lastRunCoverage: "complete",
          nextRunAt: isDisconnect ? null : "2026-12-06T09:00:00Z",
          collectedResource: null,
          secretProblem: null,
          actions: { validate: false, changeScope: false, rotateSecret: false },
        },
      },
    });
  });

  await page.goto("/microsoft-defender-endpoint");
  const menu = pageHeader(page).getByRole("button", {
    name: "Microsoft Defender for Endpoint connection actions",
    exact: true,
  });
  await menu.click();
  await expect(page.getByRole("menuitem", { name: "Open Workspace settings" })).toHaveAttribute("href", "/settings/workspace?section=server-health");
  await page.getByRole("menuitem", { name: "Disconnect", exact: true }).click();

  const dialog = page.getByRole("alertdialog", { name: "Disconnect Microsoft Defender for Endpoint?" });
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: "Disconnect", exact: true }).click();
  await expect(dialog).toBeHidden();
  await expect(pageHeader(page).getByRole("button", { name: "Run again", exact: true })).toBeDisabled();
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Stopped");

  await menu.click();
  await page.getByRole("menuitem", { name: "Reconnect", exact: true }).click();
  await expect(pageHeader(page).getByRole("button", { name: "Run again", exact: true })).toBeEnabled();
  expect(inventoryCalls).toEqual([
    "POST /api/connectors/inventory/microsoft_defender_endpoint/disconnect",
    "POST /api/connectors/inventory/microsoft_defender_endpoint/reconnect",
  ]);
});

test("surfaces all 6 token failure modes, missing permission, missing parameters, page-1 404 retention state, roster gaps, and pagination/rate-limit warnings", async ({ page }) => {
  await mockSession(page, operator, null);
  const defaultCatalog = makeCatalog({
    result: "failed",
    checkId: "check-mde-sensor-coverage",
    checkedAt: finishedAt,
  });
  let currentCatalog = defaultCatalog;
  await page.route(catalogPath, (route) => route.fulfill({ json: currentCatalog }));
  let current = makeConnection();
  await page.route(connectionPath, (route) => route.fulfill({ json: current }));

  // 1. All 6 MicrosoftDefenderEndpointRunFailure values produce distinct alert banners without raw codes.
  const failureTexts: string[] = [];
  for (const failure of [
    "credential_unreadable",
    "not_rsa_key",
    "consent_missing",
    "token_refused",
    "rate_limited",
    "token_unavailable",
  ] as const) {
    current = makeConnection({
      health: failure === "credential_unreadable" || failure === "not_rsa_key" || failure === "token_refused"
        ? "revoked"
        : "degraded",
      latestRun: makeRun({
        failure,
        outcome: "insufficient_evidence",
        assessment: makeAssessment({
          outcome: "insufficient_evidence",
          coverage: "unknown",
          coverageReasons: [failure === "consent_missing" ? "missing_permission" : failure === "rate_limited" ? "rate_limit" : "source_unavailable"],
          inScope: 0,
          onboarded: 0,
          stale: 0,
          unmatched: 0,
          computers: [],
          unmatchedComputers: [],
          unmatchedMachines: [],
        }),
      }),
    });
    await page.goto("/microsoft-defender-endpoint");
    await expect(page.getByRole("region", { name: "Connection" })).toBeVisible();
    const alert = pageAlerts(page).first();
    await expect(alert, failure).toBeVisible();
    const text = (await alert.innerText()).trim();
    expect(text, failure).not.toContain(failure);
    expect(text, failure).not.toMatch(/\bHTTP\s+[45]\d\d\b/i);
    failureTexts.push(text);
  }
  expect(new Set(failureTexts).size).toBe(6);

  // 2. credential_unreadable names the certificate env var when client_certificate is configured.
  current = makeConnection({
    credentialSource: "client_certificate",
    health: "revoked",
    latestRun: makeRun({
      failure: "credential_unreadable",
      outcome: "insufficient_evidence",
      assessment: makeAssessment({
        outcome: "insufficient_evidence",
        coverage: "unknown",
        coverageReasons: ["source_unavailable"],
        computers: [],
        unmatchedComputers: [],
        unmatchedMachines: [],
      }),
    }),
  });
  await page.goto("/microsoft-defender-endpoint");
  await expect(pageAlerts(page).first()).toContainText(
    "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE",
  );

  // 3. Missing Machine.Read.All marks the permission Missing and warns.
  current = makeConnection({
    health: "degraded",
    permissions: [{ ...defenderPermissions[0]!, granted: false }],
    latestRun: makeRun({
      outcome: "insufficient_evidence",
      assessment: makeAssessment({
        outcome: "insufficient_evidence",
        coverage: "unknown",
        coverageReasons: ["missing_permission"],
        computers: [],
        unmatchedComputers: [],
        unmatchedMachines: [],
      }),
    }),
  });
  await page.goto("/microsoft-defender-endpoint");
  const permList = page.getByRole("list", { name: "Microsoft Defender for Endpoint permissions" });
  await expect(permList).toContainText("Machine.Read.All");
  await expect(permList).toContainText("Missing");
  await expect(pageStatuses(page).first()).toContainText("Machine.Read.All");

  // 4. Missing excludedDeviceNames parameter surfaces human label, links to Test Settings,
  //    names unset settings on both run-backed and catalog-backed rows, and keeps the
  //    Managed computers table and Scope counts visible.
  const staleCatalog = makeCatalog({
    result: "failed",
    checkId: "check-mde-older",
    checkedAt: "2026-12-04T09:00:00Z",
  });
  const catalogOnlyRuleTitle = "Defender tamper protection policy";
  const catalogOnlyEntry: TestCatalogEntry = {
    ruleId: "microsoft-defender-endpoint-tamper-policy",
    title: catalogOnlyRuleTitle,
    provider: "microsoft_defender_endpoint",
    version: "microsoft-defender-endpoint-tamper-policy@1",
    permissions: ["Machine.Read.All"],
    resourceScope: "Connected Microsoft Defender for Endpoint tenant.",
    cadence: { kind: "scheduled", intervalHours: 24 },
    requirements: [],
    howToFix: "Configure the approved tamper protection policy.",
    versions: [{
      version: "microsoft-defender-endpoint-tamper-policy@1",
      checks: catalogOnlyRuleTitle,
      passesWhen: "Tamper protection matches approved policy.",
      failsWhen: "Tamper protection is disabled.",
      insufficientWhen: "Approved tamper policy is not set.",
    }],
    connectorHealth: "verified",
    state: "run",
    scopes: [{
      targetId: tenantId,
      targetName: `Microsoft Defender for Endpoint (${tenantId})`,
      result: "insufficient_evidence",
      ruleVersion: "microsoft-defender-endpoint-tamper-policy@1",
      versionKnown: true,
      checkId: "check-mde-tamper-policy",
      checkedAt: finishedAt,
      coverage: "partial",
      coverageReasons: ["setting_not_set"],
      unsetSettings: ["Approved tamper policy"],
      runReason: null,
      lastCompleteRunAt: null,
    }],
  };
  currentCatalog = {
    ...staleCatalog,
    entries: [...staleCatalog.entries, catalogOnlyEntry],
  };
  current = makeConnection({
    settings: { maxDaysSinceLastSeen: 7, excludedDeviceNames: null },
    latestRun: makeRun({
      outcome: "insufficient_evidence",
      assessment: makeAssessment({
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["setting_not_set"],
        missingParameters: ["excludedDeviceNames"],
      }),
    }),
  });
  await page.goto("/microsoft-defender-endpoint");
  const missingParamBanner = pageStatuses(page).first();
  await expect(missingParamBanner).toContainText("Excluded device names");
  await expect(missingParamBanner.locator(`a[href="/tests?rule=${ruleId}"]`)).toBeVisible();
  const sensorRow = testRow(page, ruleTitle);
  await expect(sensorRow).toContainText("Excluded device names is not set");
  await expect(sensorRow).toContainText("1 of 3 onboarded");
  await expect(sensorRow).not.toContainText("Not read in full");
  const catalogRow = testRow(page, catalogOnlyRuleTitle);
  await expect(catalogRow).toContainText("Approved tamper policy is not set");
  const computersTable = page.getByRole("table", { name: "Managed computers" });
  await expect(computersTable).toBeVisible();
  await expect(computersTable).toContainText("northwind-win-01.corp.example");
  currentCatalog = defaultCatalog;

  // 5. Distinct diagnostics for page-1 HTTP 404 retention state, missing roster, incomplete roster, rate limit, and pagination gap.
  const incompleteCases = [
    {
      label: "retention_404",
      connection: makeConnection({
        health: "degraded",
        permissions: [{ ...defenderPermissions[0]!, granted: true }],
        latestRun: makeRun({
          outcome: "insufficient_evidence",
          machinesError: "no_machines_in_retention",
          assessment: makeAssessment({
            outcome: "insufficient_evidence",
            coverage: "unknown",
            coverageReasons: ["source_unavailable"],
            rosterSource: "Microsoft Intune",
            computers: [],
            unmatchedComputers: [],
            unmatchedMachines: [],
          }),
        }),
      }),
      expectToken: /404|retention/i,
    },
    {
      label: "missing_roster",
      connection: makeConnection({
        health: "verified",
        latestRun: makeRun({
          outcome: "insufficient_evidence",
          assessment: makeAssessment({
            outcome: "insufficient_evidence",
            coverage: "unknown",
            coverageReasons: ["source_unavailable"],
            rosterSource: null,
            rosterAsOf: null,
            computers: [],
            unmatchedComputers: [],
            unmatchedMachines: [],
          }),
        }),
      }),
      expectToken: /device roster/i,
    },
    {
      label: "incomplete_roster",
      connection: makeConnection({
        health: "verified",
        latestRun: makeRun({
          outcome: "insufficient_evidence",
          assessment: makeAssessment({
            outcome: "insufficient_evidence",
            coverage: "unknown",
            coverageReasons: ["source_unavailable"],
            rosterSource: "Jamf Pro",
            computers: [],
            unmatchedComputers: [],
            unmatchedMachines: [],
          }),
        }),
      }),
      expectToken: /Jamf Pro/,
    },
    {
      label: "rate_limit",
      connection: makeConnection({
        health: "degraded",
        latestRun: makeRun({
          outcome: "insufficient_evidence",
          machinesError: "rate_limited",
          assessment: makeAssessment({
            outcome: "insufficient_evidence",
            coverage: "partial",
            coverageReasons: ["rate_limit"],
            computers: [],
            unmatchedComputers: [],
            unmatchedMachines: [],
          }),
        }),
      }),
      expectToken: /429|throttl/i,
    },
    {
      label: "pagination_gap",
      connection: makeConnection({
        health: "degraded",
        latestRun: makeRun({
          outcome: "insufficient_evidence",
          machinesError: "pagination_gap",
          assessment: makeAssessment({
            outcome: "insufficient_evidence",
            coverage: "partial",
            coverageReasons: ["pagination_gap"],
            computers: [],
            unmatchedComputers: [],
            unmatchedMachines: [],
          }),
        }),
      }),
      expectToken: /pagination|every Defender machine/i,
    },
  ] as const;

  const diagnosticTexts: string[] = [];
  for (const item of incompleteCases) {
    current = item.connection;
    await page.goto("/microsoft-defender-endpoint");
    const facts = page.getByRole("region", { name: "Connection" });
    await expect(facts).toBeVisible();
    const banner = pageStatuses(page).first();
    await expect(banner, item.label).toBeVisible();
    const text = (await banner.innerText()).trim();
    expect(text, item.label).toMatch(item.expectToken);
    expect(text, item.label).not.toMatch(/\bHTTP\s+[45]\d\d\b/i);
    if (item.label === "retention_404") {
      expect(await page.getByRole("region", { name: "Managed computers" }).innerText()).not.toMatch(/\bHTTP\s+[45]\d\d\b/i);
    }
    if (item.label === "incomplete_roster") {
      await expect(facts).toContainText(/Jamf Pro.*incomplete/i);
    }
    diagnosticTexts.push(text);
  }
  expect(new Set(diagnosticTexts).size).toBe(incompleteCases.length);
});

for (const mode of ["light", "dark"] as const) {
  test(`meets WCAG 2.1 AA with no horizontal overflow in ${mode} mode`, { tag: "@narrow" }, async ({ page }) => {
    await setAppearance(page, mode);
    await mockSession(page, operator);
    await page.route(connectionPath, (route) => route.fulfill({ json: makeConnection() }));

    await page.goto("/microsoft-defender-endpoint");
    await expect(page.locator("html")).toHaveAttribute("data-theme", mode);
    await expect(pageHeader(page).getByRole("heading", { name: "Microsoft Defender for Endpoint", level: 1 })).toBeVisible();
    await expect(page.getByRole("region", { name: "Tests" })).toBeVisible();
    await expect(page.getByRole("region", { name: "Managed computers" })).toBeVisible();
    await expect(page.getByRole("region", { name: "Access" })).toBeVisible();
    await expectNoHorizontalOverflow(page);
    await expectAccessible(page);
  });
}

test("optional ThreatHunting.Read.All ungranted emits no blocking banner and missing Graph vs Defender permissions surface accurate scopes", async ({ page }) => {
  await mockSession(page, operator);
  let current = makeConnection({
    configured: false,
    tenantId: null,
    clientId: null,
    credentialSource: null,
    health: "not_configured",
    schedule: null,
    nextRunAt: null,
    latestRun: null,
    permissions: makeFivePermissions({
      "Machine.Read.All": null,
      "Vulnerability.Read.All": null,
      "SecurityAlert.Read.All": null,
      "SecurityIncident.Read.All": null,
      "ThreatHunting.Read.All": null,
    }),
  });
  await page.route(connectionPath, (route) => route.fulfill({ json: current }));

  // 1. Unconfigured tenant: optional ThreatHunting.Read.All shows unchecked Optional state without Granted/Missing.
  await page.goto("/microsoft-defender-endpoint");
  await page.getByRole("button", { name: "Permissions it needs" }).click();
  const permList = page.getByRole("list", { name: "Microsoft Defender for Endpoint permissions" });
  await expect(permList.getByRole("listitem")).toHaveCount(5);
  const huntingItem = permList.getByRole("listitem").filter({ hasText: "ThreatHunting.Read.All" });
  await expect(huntingItem).toContainText("Not checked yet");
  await expect(huntingItem).toContainText("Optional");
  await expect(permList).not.toContainText(/\b(Granted|Missing)\b/);

  // 2. Healthy verified tenant with optional ThreatHunting.Read.All ungranted: ZERO warning/alert banners and no amber Missing status.
  current = makeConnection({
    health: "verified",
    permissions: makeFivePermissions({ "ThreatHunting.Read.All": false }),
    latestRun: makeRun({ outcome: "passed", assessment: makeAssessment({ outcome: "passed", stale: 0, unmatched: 0, onboarded: 3 }) }),
  });
  await page.goto("/microsoft-defender-endpoint");
  await expect(page.getByRole("region", { name: "Connection" })).toBeVisible();
  await expect(pageAlerts(page)).toHaveCount(0);
  await expect(pageStatuses(page)).toHaveCount(0);
  await expect(huntingItem).toContainText("Optional · Not granted");
  await expect(huntingItem).not.toContainText("Missing");
  await expect(huntingItem.locator("svg")).toHaveCount(0);

  // 3. Optional ThreatHunting.Read.All granted shows Granted · Optional and emits no banner.
  current = makeConnection({
    health: "verified",
    permissions: makeFivePermissions({ "ThreatHunting.Read.All": true }),
    latestRun: makeRun({ outcome: "passed", assessment: makeAssessment({ outcome: "passed", stale: 0, unmatched: 0, onboarded: 3 }) }),
  });
  await page.goto("/microsoft-defender-endpoint");
  await expect(page.getByRole("region", { name: "Connection" })).toBeVisible();
  await expect(pageAlerts(page)).toHaveCount(0);
  await expect(pageStatuses(page)).toHaveCount(0);
  await expect(huntingItem).toContainText("Granted");
  await expect(huntingItem).toContainText("Optional");

  // 4. Optional ThreatHunting.Read.All ungranted does NOT shadow a real missing-roster notice.
  current = makeConnection({
    health: "verified",
    permissions: makeFivePermissions({ "ThreatHunting.Read.All": false }),
    latestRun: makeRun({
      outcome: "insufficient_evidence",
      assessment: makeAssessment({
        outcome: "insufficient_evidence",
        coverage: "unknown",
        coverageReasons: ["source_unavailable"],
        rosterSource: null,
        rosterAsOf: null,
        computers: [],
        unmatchedComputers: [],
        unmatchedMachines: [],
      }),
    }),
  });
  await page.goto("/microsoft-defender-endpoint");
  const unshadowedRosterBanner = pageStatuses(page).first();
  await expect(unshadowedRosterBanner).toBeVisible();
  await expect(unshadowedRosterBanner).toContainText(/device roster/i);
  await expect(unshadowedRosterBanner.locator('a[href="/connectors"]')).toBeVisible();
  await expect(unshadowedRosterBanner).not.toContainText(/ThreatHunting\.Read\.All|retention/i);
  await expect(page.getByRole("table", { name: "Managed computers" })).toHaveCount(0);

  // 5. Missing Microsoft Graph permission names Graph scope and never blames Machine.Read.All or sensor coverage.
  current = makeConnection({
    health: "degraded",
    permissions: makeFivePermissions({ "SecurityAlert.Read.All": false, "ThreatHunting.Read.All": false }),
  });
  await page.goto("/microsoft-defender-endpoint");
  const graphMissingText = (await pageStatuses(page).first().innerText()).trim();
  expect(graphMissingText).toContain("SecurityAlert.Read.All");
  expect(graphMissingText).toContain("https://graph.microsoft.com/.default");
  expect(graphMissingText).not.toContain("Machine.Read.All");
  expect(graphMissingText).not.toContain("api.securitycenter.microsoft.com");
  expect(graphMissingText).not.toMatch(/sensor coverage/i);
  expect(graphMissingText).not.toContain("ThreatHunting.Read.All");
  expect(graphMissingText).not.toMatch(/\bHTTP\s+[45]\d\d\b/i);

  // 6. Missing WindowsDefenderATP Vulnerability.Read.All names Defender scope without blaming Machine.Read.All or sensor coverage.
  current = makeConnection({
    health: "degraded",
    permissions: makeFivePermissions({ "Vulnerability.Read.All": false, "ThreatHunting.Read.All": false }),
  });
  await page.goto("/microsoft-defender-endpoint");
  const defenderMissingText = (await pageStatuses(page).first().innerText()).trim();
  expect(defenderMissingText).toContain("Vulnerability.Read.All");
  expect(defenderMissingText).toContain("https://api.securitycenter.microsoft.com/.default");
  expect(defenderMissingText).not.toContain("Machine.Read.All");
  expect(defenderMissingText).not.toContain("graph.microsoft.com");
  expect(defenderMissingText).not.toMatch(/sensor coverage/i);
  expect(defenderMissingText).not.toMatch(/\bHTTP\s+[45]\d\d\b/i);

  // 7. Missing permissions across both APIs name both WindowsDefenderATP and Microsoft Graph scopes.
  current = makeConnection({
    health: "degraded",
    permissions: makeFivePermissions({
      "Vulnerability.Read.All": false,
      "SecurityIncident.Read.All": false,
      "ThreatHunting.Read.All": false,
    }),
  });
  await page.goto("/microsoft-defender-endpoint");
  const bothMissingText = (await pageStatuses(page).first().innerText()).trim();
  expect(bothMissingText).toContain("Vulnerability.Read.All");
  expect(bothMissingText).toContain("SecurityIncident.Read.All");
  expect(bothMissingText).toContain("https://api.securitycenter.microsoft.com/.default");
  expect(bothMissingText).toContain("https://graph.microsoft.com/.default");
  expect(bothMissingText).not.toContain("ThreatHunting.Read.All");
  expect(bothMissingText).not.toMatch(/\bHTTP\s+[45]\d\d\b/i);
});

test("Graph-only token failure keeps Managed computers visible and attributes Graph", async ({ page }) => {
  await mockSession(page, operator);
  let current = makeConnection();
  await page.route(connectionPath, (route) => route.fulfill({ json: current }));

  const computersTable = page.getByRole("table", { name: "Managed computers" });
  const sensorRow = testRow(page, ruleTitle);

  // All 6 Graph-only token failure modes preserve Managed computers and sensor scope while attributing Graph with the right banner role.
  const graphFailureCases = [
    { failure: "consent_missing", role: "status", health: "degraded", graphPermsGranted: false },
    { failure: "token_refused", role: "alert", health: "revoked", graphPermsGranted: null },
    { failure: "rate_limited", role: "status", health: "degraded", graphPermsGranted: null },
    { failure: "credential_unreadable", role: "alert", health: "revoked", graphPermsGranted: null },
    { failure: "not_rsa_key", role: "alert", health: "revoked", graphPermsGranted: null },
    { failure: "token_unavailable", role: "status", health: "degraded", graphPermsGranted: null },
  ] as const;

  const graphFailureTexts: string[] = [];
  for (const item of graphFailureCases) {
    current = makeConnection({
      health: item.health,
      permissions: makeFivePermissions({
        "SecurityAlert.Read.All": item.graphPermsGranted,
        "SecurityIncident.Read.All": item.graphPermsGranted,
        "ThreatHunting.Read.All": item.graphPermsGranted,
      }),
      latestRun: makeRun({
        failure: null,
        graphFailure: item.failure,
        machinesError: null,
      }),
    });
    await page.goto("/microsoft-defender-endpoint");
    const banner = item.role === "alert" ? pageAlerts(page).first() : pageStatuses(page).first();
    await expect(banner, item.failure).toBeVisible();
    await expect(item.role === "alert" ? pageStatuses(page) : pageAlerts(page), item.failure).toHaveCount(0);
    const text = (await banner.innerText()).trim();
    expect(text, item.failure).toContain("Microsoft Graph");
    expect(text, item.failure).toContain("https://graph.microsoft.com/.default");
    expect(text, item.failure).not.toContain("Machine.Read.All");
    expect(text, item.failure).not.toContain("api.securitycenter.microsoft.com");
    expect(text, item.failure).not.toContain(item.failure);
    expect(text, item.failure).not.toMatch(/\bHTTP\s+[45]\d\d\b/i);
    graphFailureTexts.push(text);

    await expect(computersTable, item.failure).toBeVisible();
    await expect(computersTable, item.failure).toContainText("northwind-win-01.corp.example");
    await expect(sensorRow, item.failure).toContainText("1 of 3 onboarded");
    await expect(sensorRow, item.failure).not.toContainText("Authentication failed");
  }
  expect(new Set(graphFailureTexts).size).toBe(graphFailureCases.length);

  // Graph credential_unreadable names the certificate env var when client_certificate is configured.
  current = makeConnection({
    credentialSource: "client_certificate",
    health: "revoked",
    permissions: makeFivePermissions({
      "SecurityAlert.Read.All": null,
      "SecurityIncident.Read.All": null,
      "ThreatHunting.Read.All": null,
    }),
    latestRun: makeRun({
      failure: null,
      graphFailure: "credential_unreadable",
      machinesError: null,
    }),
  });
  await page.goto("/microsoft-defender-endpoint");
  await expect(pageAlerts(page).first()).toContainText(
    "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE",
  );
  await expect(computersTable).toBeVisible();
});

test("missing roster with degraded companion check does not misreport retention 404 and companion degraded/revoked renders fallback notice", async ({ page }) => {
  await mockSession(page, operator);
  let current = makeConnection({
    health: "degraded",
    permissions: makeFivePermissions({ "ThreatHunting.Read.All": false }),
    latestRun: makeRun({
      outcome: "insufficient_evidence",
      failure: null,
      graphFailure: null,
      machinesError: null,
      assessment: makeAssessment({
        outcome: "insufficient_evidence",
        coverage: "unknown",
        coverageReasons: ["source_unavailable"],
        rosterSource: null,
        rosterAsOf: null,
        inScope: 0,
        onboarded: 0,
        stale: 0,
        unmatched: 0,
        computers: [],
        unmatchedComputers: [],
        unmatchedMachines: [],
      }),
    }),
  });
  await page.route(connectionPath, (route) => route.fulfill({ json: current }));

  // 1. Missing device roster + degraded companion check (machinesError === null) reports missing roster, NEVER retention 404.
  await page.goto("/microsoft-defender-endpoint");
  const rosterBanner = pageStatuses(page).first();
  await expect(rosterBanner).toBeVisible();
  const rosterBannerText = (await rosterBanner.innerText()).trim();
  expect(rosterBannerText).toMatch(/device roster/i);
  expect(rosterBannerText).not.toMatch(/retention/i);
  expect(rosterBannerText).not.toMatch(/\bHTTP\s+[45]\d\d\b/i);
  await expect(rosterBanner.locator('a[href="/connectors"]')).toBeVisible();
  const sensorRow = testRow(page, ruleTitle);
  await expect(sensorRow).toContainText(/device roster/i);
  await expect(sensorRow).not.toContainText(/retention/i);
  const computersRegion = page.getByRole("region", { name: "Managed computers" });
  await expect(computersRegion.getByRole("table", { name: "Managed computers" })).toHaveCount(0);
  const computersRegionText = (await computersRegion.innerText()).trim();
  expect(computersRegionText).toMatch(/device roster/i);
  expect(computersRegionText).not.toMatch(/retention/i);

  // 2. Complete sensor-coverage + degraded companion check renders a fallback warning notice while keeping Managed computers visible.
  current = makeConnection({
    health: "degraded",
    permissions: makeFivePermissions({ "ThreatHunting.Read.All": false }),
    latestRun: makeRun({
      outcome: "passed",
      failure: null,
      graphFailure: null,
      machinesError: null,
      assessment: makeAssessment({ outcome: "passed", stale: 0, unmatched: 0, onboarded: 3 }),
    }),
  });
  await page.goto("/microsoft-defender-endpoint");
  const degradedBanner = pageStatuses(page).first();
  await expect(degradedBanner).toBeVisible();
  const degradedText = (await degradedBanner.innerText()).trim();
  expect(degradedText).toMatch(/Defender|Microsoft Graph/i);
  expect(degradedText).not.toMatch(/machines endpoint|retention|device roster/i);
  expect(degradedText).not.toMatch(/\bHTTP\s+[45]\d\d\b/i);
  await expect(page.getByRole("table", { name: "Managed computers" })).toBeVisible();

  // 3. Complete sensor-coverage + revoked companion check renders a fallback error alert notice while keeping Managed computers visible.
  current = makeConnection({
    health: "revoked",
    permissions: makeFivePermissions({ "ThreatHunting.Read.All": false }),
    latestRun: makeRun({
      outcome: "passed",
      failure: null,
      graphFailure: null,
      machinesError: null,
      assessment: makeAssessment({ outcome: "passed", stale: 0, unmatched: 0, onboarded: 3 }),
    }),
  });
  await page.goto("/microsoft-defender-endpoint");
  const revokedBanner = pageAlerts(page).first();
  await expect(revokedBanner).toBeVisible();
  const revokedText = (await revokedBanner.innerText()).trim();
  expect(revokedText).toMatch(/Defender|Microsoft Graph/i);
  expect(revokedText).not.toMatch(/machines endpoint|retention|device roster/i);
  expect(revokedText).not.toMatch(/\bHTTP\s+[45]\d\d\b/i);
  await expect(page.getByRole("table", { name: "Managed computers" })).toBeVisible();

  // 4. Missing roster (machinesError === null) + companion revoked renders error alert naming Defender / Graph without blaming machines endpoint.
  current = makeConnection({
    health: "revoked",
    permissions: makeFivePermissions({ "ThreatHunting.Read.All": false }),
    latestRun: makeRun({
      outcome: "insufficient_evidence",
      failure: null,
      graphFailure: null,
      machinesError: null,
      assessment: makeAssessment({
        outcome: "insufficient_evidence",
        coverage: "unknown",
        coverageReasons: ["source_unavailable"],
        rosterSource: null,
        rosterAsOf: null,
        inScope: 0,
        onboarded: 0,
        stale: 0,
        unmatched: 0,
        computers: [],
        unmatchedComputers: [],
        unmatchedMachines: [],
      }),
    }),
  });
  await page.goto("/microsoft-defender-endpoint");
  const missingRosterRevokedBanner = pageAlerts(page).first();
  await expect(missingRosterRevokedBanner).toBeVisible();
  await expect(pageStatuses(page)).toHaveCount(0);
  const missingRosterRevokedText = (await missingRosterRevokedBanner.innerText()).trim();
  expect(missingRosterRevokedText).toMatch(/Defender|Microsoft Graph/i);
  expect(missingRosterRevokedText).not.toMatch(/machines endpoint|retention|device roster/i);
  expect(missingRosterRevokedText).not.toMatch(/\bHTTP\s+[45]\d\d\b/i);
  await expect(computersRegion.getByRole("table", { name: "Managed computers" })).toHaveCount(0);

  // 5. Companion revoked ahead of rate_limit warning: error alert takes priority and does not blame machines endpoint.
  current = makeConnection({
    health: "revoked",
    permissions: makeFivePermissions({ "ThreatHunting.Read.All": false }),
    latestRun: makeRun({
      outcome: "insufficient_evidence",
      failure: null,
      graphFailure: null,
      machinesError: "rate_limited",
      assessment: makeAssessment({
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["rate_limit"],
        computers: [],
        unmatchedComputers: [],
        unmatchedMachines: [],
      }),
    }),
  });
  await page.goto("/microsoft-defender-endpoint");
  const rateLimitRevokedBanner = pageAlerts(page).first();
  await expect(rateLimitRevokedBanner).toBeVisible();
  await expect(pageStatuses(page)).toHaveCount(0);
  const rateLimitRevokedText = (await rateLimitRevokedBanner.innerText()).trim();
  expect(rateLimitRevokedText).toMatch(/Defender|Microsoft Graph/i);
  expect(rateLimitRevokedText).not.toMatch(/machines endpoint/i);
  expect(rateLimitRevokedText).not.toMatch(/\bHTTP\s+[45]\d\d\b/i);

  // 6. Machines-specific unauthorized error (machinesError === "unauthorized") attributes the machines endpoint.
  current = makeConnection({
    health: "revoked",
    permissions: makeFivePermissions({ "ThreatHunting.Read.All": false }),
    latestRun: makeRun({
      outcome: "insufficient_evidence",
      failure: null,
      graphFailure: null,
      machinesError: "unauthorized",
      assessment: makeAssessment({
        outcome: "insufficient_evidence",
        coverage: "unknown",
        coverageReasons: ["source_unavailable"],
        computers: [],
        unmatchedComputers: [],
        unmatchedMachines: [],
      }),
    }),
  });
  await page.goto("/microsoft-defender-endpoint");
  const machinesRevokedBanner = pageAlerts(page).first();
  await expect(machinesRevokedBanner).toBeVisible();
  const machinesRevokedText = (await machinesRevokedBanner.innerText()).trim();
  expect(machinesRevokedText).toMatch(/machines endpoint/i);
  expect(machinesRevokedText).not.toMatch(/\bHTTP\s+[45]\d\d\b/i);
});
