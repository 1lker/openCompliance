import { expect, test, type Page } from "@playwright/test";
import type { Check, WorkspaceAccess } from "../src/api";
import type { components, paths } from "../src/generated/schema";
import { truncateMiddle } from "../src/ui/truncate";
import { scanAccessibility } from "./support/accessibility";
import { routeChecks } from "./support/checkRoutes";
import { setAppearance } from "./support/marks";
import { expectNotSetUp } from "./support/notSetUp";
import { dismissToasts, notifications } from "./support/toast";

type IntuneConnection = components["schemas"]["IntuneConnection"];
type IntuneRun = components["schemas"]["IntuneRun"];
type IntuneDiskEncryptionDeviceResult = components["schemas"]["IntuneDiskEncryptionDeviceResult"];
type IntuneAntimalwareDeviceResult = components["schemas"]["IntuneAntimalwareDeviceResult"];
type IntuneDefenderDeviceResult = components["schemas"]["IntuneDefenderDeviceResult"];
type IntuneDefenderTamperDeviceResult = components["schemas"]["IntuneDefenderTamperDeviceResult"];
type TestCatalog = components["schemas"]["TestCatalog"];
type TestCatalogEntry = components["schemas"]["TestCatalogEntry"];
type ReviewResponse = paths["/api/checks/{id}/review"]["get"]["responses"][200]["content"]["application/json"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" } satisfies WorkspaceAccess;
const tester = { workspaceId: "northwind", memberId: "amara-okafor", role: "tester" } satisfies WorkspaceAccess;
const participant = { workspaceId: "northwind", memberId: "jonas-weber", role: "participant" } satisfies WorkspaceAccess;

const connectionPath = "**/api/connectors/intune";
const catalogPath = "**/api/test-catalog";
const finishedAt = "2026-12-05T09:00:00Z";
const tenantId = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
const clientId = "12345678-90ab-cdef-1234-567890abcdef";

const intuneTests: IntuneConnection["tests"] = [
  {
    ruleId: "microsoft-intune.disk-encryption",
    title: "Disk encryption on Intune managed devices",
    permissions: ["DeviceManagementManagedDevices.Read.All"],
  },
  {
    ruleId: "microsoft-intune.antimalware-policy",
    title: "Anti-malware compliance policy on Intune Windows devices",
    permissions: ["DeviceManagementManagedDevices.Read.All", "DeviceManagementConfiguration.Read.All"],
  },
  {
    ruleId: "microsoft-intune.defender-protection-state",
    title: "Microsoft Defender protection state on Intune Windows devices",
    permissions: ["DeviceManagementManagedDevices.Read.All"],
  },
  {
    ruleId: "microsoft-intune.defender-tamper-protection",
    title: "Microsoft Defender Tamper Protection on Intune Windows devices",
    permissions: ["DeviceManagementManagedDevices.Read.All"],
  },
];

const intunePermissions: IntuneConnection["permissions"] = [
  {
    permission: "DeviceManagementManagedDevices.Read.All",
    unlocks: "Managed devices, disk encryption state and Windows Defender protection state",
    licence: "Microsoft Intune",
    granted: true,
  },
  {
    permission: "DeviceManagementConfiguration.Read.All",
    unlocks: "Compliance policies and per-device compliance states",
    licence: "Microsoft Intune",
    granted: true,
  },
];

const diskEncryptionDevices: IntuneDiskEncryptionDeviceResult[] = [
  {
    id: "dev-win-01",
    deviceName: "NORTHWIND-WIN-01",
    serialNumber: "SN-INTUNE-01",
    operatingSystem: "Windows",
    osVersion: "10.0.22631",
    managedDeviceOwnerType: "company",
    userPrincipalName: "ana@northwind.example",
    isEncrypted: true,
    lastSyncDateTime: "2026-12-05T07:00:00Z",
    standing: "encrypted",
    outcome: "passed",
    reason: "Encrypted and synced within window.",
  },
  {
    id: "dev-win-02",
    deviceName: "NORTHWIND-WIN-02",
    serialNumber: "SN-INTUNE-02",
    operatingSystem: "Windows",
    osVersion: "10.0.22631",
    managedDeviceOwnerType: "company",
    userPrincipalName: "ben@northwind.example",
    isEncrypted: false,
    lastSyncDateTime: "2026-12-05T07:10:00Z",
    standing: "not_encrypted",
    outcome: "failed",
    reason: "Disk encryption is off.",
  },
  {
    id: "dev-personal-03",
    deviceName: "PERSONAL-IOS-03",
    serialNumber: "SN-INTUNE-OUT",
    operatingSystem: "iOS",
    osVersion: "18.1",
    managedDeviceOwnerType: "personal",
    userPrincipalName: "cleo@northwind.example",
    isEncrypted: true,
    lastSyncDateTime: "2026-12-05T07:15:00Z",
    standing: "out_of_scope",
    outcome: null,
    reason: "Personal device out of scope.",
  },
];

const antimalwareDevices: IntuneAntimalwareDeviceResult[] = [
  {
    id: "dev-win-01",
    deviceName: "NORTHWIND-WIN-01",
    serialNumber: "SN-INTUNE-01",
    operatingSystem: "Windows",
    osVersion: "10.0.22631",
    userPrincipalName: "ana@northwind.example",
    policyStatus: "compliant",
    lastSyncDateTime: "2026-12-05T07:00:00Z",
    lastReportedDateTime: "2026-12-05T07:00:00Z",
    standing: "compliant",
    outcome: "passed",
    reason: "Compliance policy satisfied.",
  },
  {
    id: "dev-win-02",
    deviceName: "NORTHWIND-WIN-02",
    serialNumber: "SN-INTUNE-02",
    operatingSystem: "Windows",
    osVersion: "10.0.22631",
    userPrincipalName: "ben@northwind.example",
    policyStatus: "noncompliant",
    lastSyncDateTime: "2026-12-05T07:10:00Z",
    lastReportedDateTime: "2026-12-05T07:10:00Z",
    standing: "non_compliant",
    outcome: "failed",
    reason: "Compliance policy failed.",
  },
];

const defenderDevices: IntuneDefenderDeviceResult[] = [
  {
    id: "dev-win-01",
    deviceName: "NORTHWIND-WIN-01",
    serialNumber: "SN-INTUNE-01",
    operatingSystem: "Windows",
    osVersion: "10.0.22631",
    userPrincipalName: "ana@northwind.example",
    lastReportedDateTime: "2026-12-05T07:00:00Z",
    malwareProtectionEnabled: true,
    realTimeProtectionEnabled: true,
    tamperProtectionEnabled: true,
    quickScanOverdue: false,
    signatureUpdateOverdue: false,
    signatureVersion: "1.421.100.0",
    productStatus: "noStatus",
    standing: "protected",
    outcome: "passed",
    reason: "Defender real-time protection is active.",
  },
  {
    id: "dev-win-02",
    deviceName: "NORTHWIND-WIN-02",
    serialNumber: "SN-INTUNE-02",
    operatingSystem: "Windows",
    osVersion: "10.0.22631",
    userPrincipalName: "ben@northwind.example",
    lastReportedDateTime: "2026-12-05T07:10:00Z",
    malwareProtectionEnabled: true,
    realTimeProtectionEnabled: false,
    tamperProtectionEnabled: false,
    quickScanOverdue: true,
    signatureUpdateOverdue: false,
    signatureVersion: "1.421.100.0",
    productStatus: "serviceNotRunning",
    standing: "protection_off",
    outcome: "failed",
    reason: "Real-time protection is disabled.",
  },
];

const defenderTamperDevices: IntuneDefenderTamperDeviceResult[] = [
  {
    id: "dev-win-01",
    deviceName: "NORTHWIND-WIN-01",
    serialNumber: "SN-INTUNE-01",
    operatingSystem: "Windows",
    osVersion: "10.0.22631",
    userPrincipalName: "ana@northwind.example",
    lastSyncDateTime: "2026-12-05T07:00:00Z",
    lastReportedDateTime: "2026-12-05T07:00:00Z",
    tamperProtectionEnabled: true,
    standing: "protected",
    outcome: "passed",
    reason: "Microsoft Defender Tamper Protection is enabled.",
  },
];

function makeRun(overrides: Partial<IntuneRun> = {}): IntuneRun {
  return {
    checkId: "check-intune-disk-encryption",
    complete: true,
    startedAt: "2026-12-05T08:59:30Z",
    finishedAt,
    trigger: "manual",
    outcome: "failed",
    failure: null,
    diskEncryption: {
      outcome: "failed",
      coverage: "complete",
      coverageReasons: [],
      missingParameters: [],
      inScope: 2,
      encrypted: 1,
      notEncrypted: 1,
      undecided: 0,
      reason: "1 of 2 devices is not encrypted.",
      devices: diskEncryptionDevices,
    },
    antimalwarePolicy: {
      outcome: "failed",
      coverage: "complete",
      coverageReasons: [],
      missingParameters: [],
      missingPolicyIds: [],
      inScope: 2,
      compliant: 1,
      nonCompliant: 1,
      undecided: 0,
      reason: "1 of 2 Windows devices is non-compliant.",
      devices: antimalwareDevices,
    },
    defenderProtectionState: {
      outcome: "passed",
      coverage: "complete",
      coverageReasons: [],
      missingParameters: [],
      inScope: 1,
      protected: 1,
      unprotected: 0,
      undecided: 0,
      reason: "All in-scope Windows devices are protected.",
      devices: defenderDevices.slice(0, 1),
    },
    defenderTamperProtection: {
      outcome: "passed",
      coverage: "complete",
      coverageReasons: [],
      missingParameters: [],
      inScope: 1,
      protected: 1,
      unprotected: 0,
      undecided: 0,
      reason: "All in-scope Windows devices have Defender Tamper Protection enabled.",
      devices: defenderTamperDevices,
    },
    ...overrides,
  };
}

function makeConnection(overrides: Partial<IntuneConnection> = {}): IntuneConnection {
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
    tests: intuneTests,
    permissions: intunePermissions,
    parameters: {
      diskEncryption: {
        excludedDeviceIds: [],
        includedOwnerTypes: ["company"],
        includedPlatforms: ["windows", "macos"],
        maxDaysSinceLastSync: 7,
      },
      antimalwarePolicy: {
        excludedDeviceIds: [],
        includedOwnerTypes: ["company"],
        maxDaysSinceLastSync: 14,
        selectedCompliancePolicyIds: ["policy-av-01"],
      },
      defenderProtectionState: {
        excludedDeviceIds: [],
        includedOwnerTypes: ["company"],
        maxDaysSinceLastSync: 30,
      },
      defenderTamperProtection: {
        excludedDeviceIds: [],
        includedOwnerTypes: ["company"],
        maxDaysSinceLastSync: 21,
      },
    },
    latestRun: makeRun(),
    ...overrides,
  };
}

type CatalogScopeInput = {
  targetId?: string;
  targetName?: string;
  result: "passed" | "failed" | "insufficient_evidence";
  checkId: string;
  checkedAt: string;
};

function isScopeList(value: CatalogScopeInput | readonly CatalogScopeInput[]): value is readonly CatalogScopeInput[] {
  return Array.isArray(value);
}

function catalogEntry(
  ruleId: string,
  title: string,
  scope?: CatalogScopeInput | readonly CatalogScopeInput[],
): TestCatalogEntry {
  const scopes: readonly CatalogScopeInput[] = !scope ? [] : isScopeList(scope) ? scope : [scope];
  return {
    ruleId,
    title,
    provider: "intune",
    version: `${ruleId}@1`,
    permissions: [],
    resourceScope: "Intune managed devices.",
    cadence: { kind: "scheduled", intervalHours: 24 },
    requirements: [],
    howToFix: "Remediate the non-compliant device in Microsoft Intune.",
    versions: [{
      version: `${ruleId}@1`,
      checks: title,
      passesWhen: "All in-scope devices satisfy the requirement.",
      failsWhen: "Any in-scope device fails the requirement.",
      insufficientWhen: "Required Intune data or settings are missing.",
    }],
    connectorHealth: "verified",
    state: scopes.length > 0 ? "run" : "never_run",
    scopes: scopes.map((item) => ({
      targetId: item.targetId ?? tenantId,
      targetName: item.targetName ?? "Northwind Intune tenant",
      result: item.result,
      ruleVersion: `${ruleId}@1`,
      versionKnown: true,
      checkId: item.checkId,
      checkedAt: item.checkedAt,
      coverage: "complete",
      coverageReasons: [],
      runReason: null,
      lastCompleteRunAt: item.checkedAt,
    })),
  };
}

function makeCatalog(
  scopes: Partial<Record<string, CatalogScopeInput | readonly CatalogScopeInput[]>> = {
    "microsoft-intune.disk-encryption": { result: "failed", checkId: "check-intune-disk-encryption", checkedAt: finishedAt },
    "microsoft-intune.antimalware-policy": { result: "failed", checkId: "check-intune-antimalware", checkedAt: finishedAt },
    "microsoft-intune.defender-protection-state": { result: "passed", checkId: "check-intune-defender", checkedAt: finishedAt },
    "microsoft-intune.defender-tamper-protection": { result: "passed", checkId: "check-intune-defender-tamper", checkedAt: finishedAt },
  },
  access: WorkspaceAccess = operator,
): TestCatalog {
  return {
    access,
    entries: intuneTests.map(({ ruleId, title }) => catalogEntry(ruleId, title, scopes[ruleId])),
    unknown: [],
  };
}

async function mockSession(page: Page, access: WorkspaceAccess, catalog: TestCatalog | null = makeCatalog()) {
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

test("loads Intune connection, lists all 4 tests with distinct check links, keeps per-rule parameters apart, and shows permissions", async ({ page }) => {
  await mockSession(page, operator);
  let connectionReads = 0;
  let catalogReads = 0;
  const tamperMissingStateSyncAt = "2026-12-05T08:00:00Z";
  const tamperStaleSyncAt = "2026-10-20T06:00:00Z";
  const tamperFreshReportAt = "2026-12-05T08:30:00Z";
  const tamperDevices: IntuneDefenderTamperDeviceResult[] = [
    ...defenderTamperDevices,
    {
      id: "dev-win-tamper-missing",
      deviceName: "NORTHWIND-TAMPER-MISSING",
      serialNumber: "SN-TAMPER-02",
      operatingSystem: "Windows",
      osVersion: "10.0.22631",
      userPrincipalName: "dana@northwind.example",
      lastSyncDateTime: tamperMissingStateSyncAt,
      lastReportedDateTime: null,
      tamperProtectionEnabled: null,
      standing: "protection_state_missing",
      outcome: "insufficient_evidence",
      reason: "Windows Defender protection state was not returned.",
    },
    {
      id: "dev-win-tamper-stale",
      deviceName: "NORTHWIND-TAMPER-STALE",
      serialNumber: "SN-TAMPER-03",
      operatingSystem: "Windows",
      osVersion: "10.0.22631",
      userPrincipalName: "evan@northwind.example",
      lastSyncDateTime: tamperStaleSyncAt,
      lastReportedDateTime: tamperFreshReportAt,
      tamperProtectionEnabled: true,
      standing: "report_stale",
      outcome: "insufficient_evidence",
      reason: "Last device sync is older than the configured window.",
    },
    {
      id: "dev-tamper-out-of-scope",
      deviceName: "PERSONAL-TAMPER-OUT",
      serialNumber: "SN-TAMPER-OUT",
      operatingSystem: "Windows",
      osVersion: "10.0.22631",
      userPrincipalName: "finn@northwind.example",
      lastSyncDateTime: "2026-12-05T07:20:00Z",
      lastReportedDateTime: "2026-12-05T07:20:00Z",
      tamperProtectionEnabled: true,
      standing: "out_of_scope",
      outcome: null,
      reason: "Personal device out of scope.",
    },
  ];
  await page.route(connectionPath, (route) => {
    connectionReads += 1;
    return route.fulfill({
      json: makeConnection({
        latestRun: makeRun({
          defenderTamperProtection: {
            outcome: "insufficient_evidence",
            coverage: "complete",
            coverageReasons: [],
            missingParameters: [],
            inScope: 3,
            protected: 1,
            unprotected: 0,
            undecided: 2,
            reason: "2 of 3 Windows devices have undecided Defender Tamper Protection state.",
            devices: tamperDevices,
          },
        }),
      }),
    });
  });
  await page.route(catalogPath, (route) => {
    catalogReads += 1;
    return route.fulfill({ json: makeCatalog() });
  });

  await page.goto("/intune");
  await expect(pageHeader(page).getByRole("heading", { name: "Microsoft Intune", level: 1 })).toBeVisible();
  await expect.poll(() => connectionReads).toBe(1);
  await expect.poll(() => catalogReads).toBe(1);

  const facts = page.getByRole("region", { name: "Connection" });
  await expect(facts.locator("dl dt", { hasText: /^Tenant$/ })).toBeVisible();
  await expect(facts).toContainText(truncateMiddle(tenantId));
  await expect(facts.getByRole("button", { name: "Copy tenant ID" })).toBeVisible();
  await expect(facts).toContainText("Every 24 hours");
  await expect(facts.locator(`time[datetime="${finishedAt}"]`)).toHaveCount(1);
  // Credential source belongs in Access only, never duplicated into Connection facts.
  await expect(facts).not.toContainText(/Client (secret|certificate) file/);

  const diskRow = testRow(page, "Disk encryption on Intune managed devices");
  await expect(diskRow.getByRole("link", { name: "Disk encryption on Intune managed devices" }))
    .toHaveAttribute("href", "/tests?rule=microsoft-intune.disk-encryption");
  await expect(diskRow.getByRole("link", { name: "Open check" }))
    .toHaveAttribute("href", /check-intune-disk-encryption/);

  const antimalwareRow = testRow(page, "Anti-malware compliance policy on Intune Windows devices");
  await expect(antimalwareRow.getByRole("link", { name: "Anti-malware compliance policy on Intune Windows devices" }))
    .toHaveAttribute("href", "/tests?rule=microsoft-intune.antimalware-policy");
  await expect(antimalwareRow.getByRole("link", { name: "Open check" }))
    .toHaveAttribute("href", /check-intune-antimalware/);

  const defenderRow = testRow(page, "Microsoft Defender protection state on Intune Windows devices");
  await expect(defenderRow.getByRole("link", { name: "Microsoft Defender protection state on Intune Windows devices" }))
    .toHaveAttribute("href", "/tests?rule=microsoft-intune.defender-protection-state");
  await expect(defenderRow.getByRole("link", { name: "Open check" }))
    .toHaveAttribute("href", /check-intune-defender/);

  const tamperRow = testRow(page, "Microsoft Defender Tamper Protection on Intune Windows devices");
  await expect(tamperRow.getByRole("link", { name: "Microsoft Defender Tamper Protection on Intune Windows devices" }))
    .toHaveAttribute("href", "/tests?rule=microsoft-intune.defender-tamper-protection");
  await expect(tamperRow.getByRole("link", { name: "Open check" }))
    .toHaveAttribute("href", /check-intune-defender-tamper/);

  // Divergent per-rule last-sync windows (7, 14, 30, 21 days) stay scoped to each rule's own parameter row.
  const devices = page.getByRole("region", { name: "Devices", exact: true });
  const parameters = devices.getByRole("list", { name: "Microsoft Intune parameters by check" });
  const diskParams = parameters.getByRole("listitem").filter({ hasText: "Disk encryption" });
  await expect(diskParams).toContainText("7 days");
  await expect(diskParams).not.toContainText("14 days");
  await expect(diskParams).not.toContainText("30 days");
  await expect(diskParams).not.toContainText("21 days");
  await expect(diskParams.locator('a[href="/tests?rule=microsoft-intune.disk-encryption&tab=settings"]')).toBeVisible();

  const antimalwareParams = parameters.getByRole("listitem").filter({ hasText: "Anti-malware policy" });
  await expect(antimalwareParams).toContainText("14 days");
  await expect(antimalwareParams).toContainText("policy-av-01");
  await expect(antimalwareParams).not.toContainText("7 days");
  await expect(antimalwareParams).not.toContainText("30 days");
  await expect(antimalwareParams).not.toContainText("21 days");
  await expect(antimalwareParams.locator('a[href="/tests?rule=microsoft-intune.antimalware-policy&tab=settings"]')).toBeVisible();

  const defenderParams = parameters.getByRole("listitem").filter({ hasText: "Defender protection state" });
  await expect(defenderParams).toContainText("30 days");
  await expect(defenderParams).not.toContainText("7 days");
  await expect(defenderParams).not.toContainText("14 days");
  await expect(defenderParams).not.toContainText("21 days");
  await expect(defenderParams.locator('a[href="/tests?rule=microsoft-intune.defender-protection-state&tab=settings"]')).toBeVisible();

  const tamperParams = parameters.getByRole("listitem").filter({ hasText: "Defender Tamper Protection" });
  await expect(tamperParams).toContainText("21 days");
  await expect(tamperParams).not.toContainText("7 days");
  await expect(tamperParams).not.toContainText("14 days");
  await expect(tamperParams).not.toContainText("30 days");
  await expect(tamperParams.locator('a[href="/tests?rule=microsoft-intune.defender-tamper-protection&tab=settings"]')).toBeVisible();

  // In-scope devices show standings; out-of-scope devices are not mixed into active failure/pass rows.
  await expect(devices).toContainText("NORTHWIND-WIN-01");
  await expect(devices).toContainText("NORTHWIND-WIN-02");
  await expect(devices).not.toContainText("PERSONAL-IOS-03");

  // Defender Tamper Protection devices table keeps reported and sync timestamps distinct and excludes out-of-scope rows.
  const tamperTable = devices.getByRole("table", { name: "Defender Tamper Protection devices" });
  await expect(tamperTable).toBeVisible();
  await expect(tamperTable).toContainText("NORTHWIND-WIN-01");
  await expect(tamperTable).not.toContainText("PERSONAL-TAMPER-OUT");

  const tamperMissingRow = tamperTable.getByRole("row").filter({ hasText: "NORTHWIND-TAMPER-MISSING" });
  await expect(tamperMissingRow.getByText("Never", { exact: true })).toBeVisible();
  await expect(tamperMissingRow.locator("time")).toHaveCount(1);
  await expect(tamperMissingRow.locator(`time[datetime="${tamperMissingStateSyncAt}"]`)).toHaveCount(1);
  await expect(tamperMissingRow).toContainText("No Defender state");

  const tamperStaleRow = tamperTable.getByRole("row").filter({ hasText: "NORTHWIND-TAMPER-STALE" });
  await expect(tamperStaleRow.locator("time")).toHaveCount(2);
  await expect(tamperStaleRow.locator(`time[datetime="${tamperFreshReportAt}"]`)).toHaveCount(1);
  await expect(tamperStaleRow.locator(`time[datetime="${tamperStaleSyncAt}"]`)).toHaveCount(1);
  await expect(tamperStaleRow).toContainText("Report too old");

  const access = page.getByRole("region", { name: "Access" });
  await expect(access).toContainText("Client secret file");
  await expect(access).toContainText(truncateMiddle(clientId));
  await expect(access.getByRole("button", { name: "Copy application client ID" })).toBeVisible();
  const permissions = access.getByRole("list", { name: "Microsoft Intune permissions" });
  await expect(permissions.getByRole("listitem")).toHaveCount(2);
  await expect(permissions).toContainText("DeviceManagementManagedDevices.Read.All");
  await expect(permissions).toContainText("DeviceManagementConfiguration.Read.All");
});

test("non-primary Intune rules never fall back to latestRun.checkId when absent from the test catalog", async ({ page }) => {
  await mockSession(page, operator, makeCatalog({}));
  await page.route(connectionPath, (route) => route.fulfill({ json: makeConnection() }));

  await page.goto("/intune");
  const diskRow = testRow(page, "Disk encryption on Intune managed devices");
  const antimalwareRow = testRow(page, "Anti-malware compliance policy on Intune Windows devices");
  const defenderRow = testRow(page, "Microsoft Defender protection state on Intune Windows devices");
  const tamperRow = testRow(page, "Microsoft Defender Tamper Protection on Intune Windows devices");

  // Only the primary rule (disk-encryption) may fall back to latestRun.checkId.
  await expect(diskRow.getByRole("link", { name: "Open check" }))
    .toHaveAttribute("href", /check-intune-disk-encryption/);
  await expect(antimalwareRow.getByRole("link", { name: "Open check" })).toHaveCount(0);
  await expect(defenderRow.getByRole("link", { name: "Open check" })).toHaveCount(0);
  await expect(tamperRow.getByRole("link", { name: "Open check" })).toHaveCount(0);

  // Non-primary rules still display their latest outcome and timestamp from latestRun.
  await expect(antimalwareRow).toContainText("Failed");
  await expect(defenderRow).toContainText("Passed");
  await expect(tamperRow).toContainText("Passed");
  await expect(antimalwareRow.locator(`time[datetime="${finishedAt}"]`)).toHaveCount(1);
  await expect(defenderRow.locator(`time[datetime="${finishedAt}"]`)).toHaveCount(1);
  await expect(tamperRow.locator(`time[datetime="${finishedAt}"]`)).toHaveCount(1);
});

test("non-primary Intune rules ignore stale catalog scopes and scopes for other tenants until the matching run updates", async ({ page }) => {
  const run1At = "2026-12-05T08:00:00Z";
  const run2At = finishedAt;
  const newerOtherTenantAt = "2026-12-05T10:00:00Z";
  const otherTenantId = "99999999-8888-7777-6666-555555555555";
  const baseRun = makeRun();
  const run2 = makeRun({
    checkId: "chk-intune-disk-run2",
    finishedAt: run2At,
    outcome: "passed",
    diskEncryption: { ...baseRun.diskEncryption, outcome: "passed" },
    antimalwarePolicy: { ...baseRun.antimalwarePolicy, outcome: "passed" },
    defenderProtectionState: { ...baseRun.defenderProtectionState, outcome: "passed" },
  });

  await mockSession(page, operator, null);
  let catalogReads = 0;
  let currentCatalog = makeCatalog({
    "microsoft-intune.disk-encryption": { result: "failed", checkId: "chk-intune-disk-run1", checkedAt: run1At },
    "microsoft-intune.antimalware-policy": { result: "failed", checkId: "chk-intune-antimalware-run1", checkedAt: run1At },
    "microsoft-intune.defender-protection-state": { result: "failed", checkId: "chk-intune-defender-run1", checkedAt: run1At },
  });
  await page.route(connectionPath, (route) => route.fulfill({ json: makeConnection({ latestRun: run2 }) }));
  await page.route(catalogPath, (route) => {
    catalogReads += 1;
    return route.fulfill({ json: currentCatalog });
  });

  const waitForCatalogSettled = async (action: () => Promise<unknown>, expectedReads: number) => {
    const response = page.waitForResponse((res) => res.url().includes("/api/test-catalog") && res.status() === 200);
    await action();
    await (await response).finished();
    await expect.poll(() => catalogReads).toBe(expectedReads);
    await page.evaluate(() => new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
  };

  // 1. Stale Run 1 catalog scopes (T1 < T2) must never attach old check IDs to Run 2 non-primary rows.
  await waitForCatalogSettled(() => page.goto("/intune"), 1);
  const diskRow = testRow(page, "Disk encryption on Intune managed devices");
  const antimalwareRow = testRow(page, "Anti-malware compliance policy on Intune Windows devices");
  const defenderRow = testRow(page, "Microsoft Defender protection state on Intune Windows devices");

  await expect(diskRow).toContainText("Passed");
  await expect(diskRow.locator(`time[datetime="${run2At}"]`)).toHaveCount(1);
  await expect(diskRow.getByRole("link", { name: "Open check" })).toHaveAttribute("href", /chk-intune-disk-run2/);

  await expect(antimalwareRow).toContainText("Passed");
  await expect(antimalwareRow.locator(`time[datetime="${run2At}"]`)).toHaveCount(1);
  await expect(antimalwareRow.getByRole("link", { name: "Open check" })).toHaveCount(0);

  await expect(defenderRow).toContainText("Passed");
  await expect(defenderRow.locator(`time[datetime="${run2At}"]`)).toHaveCount(1);
  await expect(defenderRow.getByRole("link", { name: "Open check" })).toHaveCount(0);

  // 2. Scopes belonging to a different tenant targetId (at T2 or even T3 > T2) are ignored.
  currentCatalog = makeCatalog({
    "microsoft-intune.disk-encryption": [
      { targetId: tenantId, result: "failed", checkId: "chk-intune-disk-run1", checkedAt: run1At },
      { targetId: otherTenantId, targetName: "Other Intune tenant", result: "failed", checkId: "chk-intune-disk-other", checkedAt: run2At },
    ],
    "microsoft-intune.antimalware-policy": [
      { targetId: tenantId, result: "failed", checkId: "chk-intune-antimalware-run1", checkedAt: run1At },
      { targetId: otherTenantId, targetName: "Other Intune tenant", result: "failed", checkId: "chk-intune-antimalware-other", checkedAt: run2At },
    ],
    "microsoft-intune.defender-protection-state": [
      { targetId: otherTenantId, targetName: "Other Intune tenant", result: "failed", checkId: "chk-intune-defender-other", checkedAt: newerOtherTenantAt },
    ],
  });
  await waitForCatalogSettled(() => page.reload(), 2);

  await expect(diskRow.getByRole("link", { name: "Open check" })).toHaveAttribute("href", /chk-intune-disk-run2/);
  await expect(antimalwareRow).toContainText("Passed");
  await expect(antimalwareRow.locator(`time[datetime="${run2At}"]`)).toHaveCount(1);
  await expect(antimalwareRow.getByRole("link", { name: "Open check" })).toHaveCount(0);
  await expect(defenderRow).toContainText("Passed");
  await expect(defenderRow.locator(`time[datetime="${run2At}"]`)).toHaveCount(1);
  await expect(defenderRow.getByRole("link", { name: "Open check" })).toHaveCount(0);

  // 3. Once the catalog updates to T2 for the matching tenantId, non-primary rows link to Run 2's check IDs.
  currentCatalog = makeCatalog({
    "microsoft-intune.disk-encryption": [
      { targetId: otherTenantId, targetName: "Other Intune tenant", result: "failed", checkId: "chk-intune-disk-other", checkedAt: newerOtherTenantAt },
      { targetId: tenantId, result: "passed", checkId: "chk-intune-disk-run2", checkedAt: run2At },
    ],
    "microsoft-intune.antimalware-policy": [
      { targetId: otherTenantId, targetName: "Other Intune tenant", result: "failed", checkId: "chk-intune-antimalware-other", checkedAt: newerOtherTenantAt },
      { targetId: tenantId, result: "passed", checkId: "chk-intune-antimalware-run2", checkedAt: run2At },
    ],
    "microsoft-intune.defender-protection-state": [
      { targetId: otherTenantId, targetName: "Other Intune tenant", result: "failed", checkId: "chk-intune-defender-other", checkedAt: newerOtherTenantAt },
      { targetId: tenantId, result: "passed", checkId: "chk-intune-defender-run2", checkedAt: run2At },
    ],
  });
  await waitForCatalogSettled(() => page.reload(), 3);

  await expect(diskRow.getByRole("link", { name: "Open check" })).toHaveAttribute("href", /chk-intune-disk-run2/);
  await expect(antimalwareRow.getByRole("link", { name: "Open check" })).toHaveAttribute("href", /chk-intune-antimalware-run2/);
  await expect(defenderRow.getByRole("link", { name: "Open check" })).toHaveAttribute("href", /chk-intune-defender-run2/);
});

test("opens an Intune evidence check cleanly and names its source as a Microsoft Intune tenant", async ({ page }) => {
  const intuneCheck: Check = {
    id: "check-intune-disk-encryption",
    title: "Disk encryption on Intune managed devices",
    description: "In-scope Intune managed devices have disk encryption enabled.",
    repository: "Northwind Intune tenant",
    checkedAt: finishedAt,
    status: "passed",
    rule: "Every in-scope managed device reports disk encryption enabled.",
    observations: [],
    source: {
      provider: "intune",
      targetName: "Northwind Intune tenant",
      health: "verified",
      coverage: "complete",
      coverageReasons: [],
    },
  };
  await mockSession(page, operator, null);
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks: [intuneCheck] } }));
  await page.route("**/api/checks/*/review", (route) => route.fulfill({
    json: {
      ...operator,
      checkId: intuneCheck.id,
      evidenceRevisionDigest: `sha256:${"a".repeat(64)}`,
      disposition: "pending_review",
      currentDisposition: null,
      dispositionHistory: [],
      followUps: [],
      evidence: intuneCheck,
    } satisfies ReviewResponse,
  }));
  await page.route("**/api/checks/*/exceptions*", (route) => route.fulfill({
    json: { access: operator, checkId: intuneCheck.id, evidenceRevisionDigest: `sha256:${"a".repeat(64)}`, eligible: false, exception: null },
  }));
  await page.route("**/api/checks/*/drafts*", (route) => route.fulfill({
    json: { draft: null, earlier: [], drafting: "not_configured" },
  }));
  await page.route("**/api/retention/records/connector_receipts/*/status", (route) => route.fulfill({
    json: {
      access: operator,
      evidenceClass: "connector_receipts",
      recordId: intuneCheck.id,
      retentionDueAt: null,
      tombstonedAt: null,
      blockers: [],
    } satisfies components["schemas"]["RecordRetentionStatusResponse"],
  }));
  await page.route("**/api/checks/*/revisions/*/redactions*", (route) => route.fulfill({
    json: {
      access: operator,
      originalDigest: `sha256:${"a".repeat(64)}`,
      redactions: [],
      nextBefore: null,
    } satisfies components["schemas"]["CheckRedactionListResponse"],
  }));
  await page.route("**/api/example/roster", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));

  await page.goto(`/evidence?check=${intuneCheck.id}`);
  await expect(page.getByRole("heading", { name: intuneCheck.title }).first()).toBeVisible();
  await expect(page.getByText("Microsoft Intune tenant", { exact: true })).toBeVisible();
  await expect(page.getByText("Northwind Intune tenant").first()).toBeVisible();
  await expect(page.getByText("Repository", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(0);
});

test("an unconfigured Intune connection offers no run, schedule or disconnect controls and still lists required Graph permissions", async ({ page }) => {
  await mockSession(page, operator, null);
  let catalogReads = 0;
  await page.route(catalogPath, (route) => {
    catalogReads += 1;
    return route.fulfill({ json: makeCatalog() });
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
      permissions: intunePermissions.map((item) => ({ ...item, granted: null })),
      parameters: {
        diskEncryption: { excludedDeviceIds: [], includedOwnerTypes: null, includedPlatforms: null, maxDaysSinceLastSync: null },
        antimalwarePolicy: { excludedDeviceIds: [], includedOwnerTypes: null, maxDaysSinceLastSync: null, selectedCompliancePolicyIds: null },
        defenderProtectionState: { excludedDeviceIds: [], includedOwnerTypes: null, maxDaysSinceLastSync: null },
        defenderTamperProtection: { excludedDeviceIds: [], includedOwnerTypes: null, maxDaysSinceLastSync: null },
      },
    }),
  }));

  await page.goto("/intune");
  const group = page.getByRole("group", { name: "Microsoft Intune", exact: true });
  await expectNotSetUp(group, { isOperator: true });
  await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Microsoft Intune connection actions" })).toHaveCount(0);
  const permissions = page.getByRole("list", { name: "Microsoft Intune permissions" });
  await expect(permissions.getByRole("listitem")).toHaveCount(2);
  await expect(permissions).toContainText("DeviceManagementManagedDevices.Read.All");
  await expect(permissions).toContainText("DeviceManagementConfiguration.Read.All");
  expect(catalogReads).toBe(0);
});

for (const access of [reviewer, tester, participant]) {
  test(`blocks ${access.role} from viewing Microsoft Intune and makes no Intune API requests`, async ({ page }) => {
    await mockSession(page, access, null);
    let reads = 0;
    await page.route(`${connectionPath}**`, (route) => {
      reads += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });

    await page.goto("/intune");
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

  await page.goto("/intune");
  const failure = page.getByRole("alert").first();
  await expect(failure).toBeVisible();
  await expect(page.getByRole("region", { name: "Connection" })).toHaveCount(0);

  status = 200;
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(page.getByRole("region", { name: "Connection" })).toBeVisible();

  status = 403;
  await page.goto("/intune");
  await expect(page.getByRole("heading", { name: /unavailable/i })).toBeVisible();
  await expect(page.getByRole("button", { name: "Retry" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);

  status = 401;
  await page.goto("/intune");
  await expect(page.getByRole("heading", { level: 1, name: /^Sign in/ })).toBeVisible();
  await expect(page.getByRole("region", { name: "Tests" })).toHaveCount(0);
});

test("Run now posts operator scope, polls while running, and updates to Run again once complete", async ({ page }) => {
  const interval = 15_000;
  await page.clock.install();
  await mockSession(page, operator, makeCatalog({}));

  let current = makeConnection({ latestRun: null, running: false, health: "configured" });
  let reads = 0;
  const posts: unknown[] = [];
  await page.route(connectionPath, (route) => {
    reads += 1;
    return route.fulfill({ json: current });
  });
  await page.route("**/api/connectors/intune/runs", (route) => {
    expect(route.request().method()).toBe("POST");
    posts.push(route.request().postDataJSON());
    current = { ...current, running: true };
    return route.fulfill({ status: 202, json: current });
  });

  await page.goto("/intune");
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
  await expect(testRow(page, "Disk encryption on Intune managed devices")).toContainText("Failed");
});

test("handles 401 and all 409 conflict codes on POST /api/connectors/intune/runs without leaking raw error codes", async ({ page }) => {
  await mockSession(page, operator);
  let reads = 0;
  await page.route(connectionPath, (route) => {
    reads += 1;
    return route.fulfill({ json: makeConnection() });
  });

  let runResponse: { status: number; json: Record<string, unknown> } = { status: 409, json: { error: "intune_run_in_progress" } };
  await page.route("**/api/connectors/intune/runs", (route) => route.fulfill(runResponse));

  await page.goto("/intune");
  const messages: string[] = [];
  for (const code of ["intune_run_in_progress", "connector_disconnected", "collection_paused"] as const) {
    runResponse = { status: 409, json: { error: code } };
    const beforeReads = reads;
    await pageHeader(page).getByRole("button", { name: "Run again", exact: true }).click();
    await expect.poll(() => reads, code).toBeGreaterThan(beforeReads);
    let toastText = "";
    await expect.poll(async () => (toastText = (await notifications(page).innerText()).trim()), code).not.toBe("");
    expect(toastText, code).not.toContain(code);
    messages.push(toastText);
    await dismissToasts(page);
  }
  expect(new Set(messages).size).toBe(3);

  // 401 during manual run transitions to sign-in.
  runResponse = { status: 401, json: { error: "sign_in_required" } };
  await pageHeader(page).getByRole("button", { name: "Run again", exact: true }).click();
  await expect(page.getByRole("heading", { level: 1, name: /^Sign in/ })).toBeVisible();
});

test("enables, validates, edits, handles errors on, and disables the Intune schedule", async ({ page }) => {
  await mockSession(page, operator);
  let current = makeConnection({ schedule: null, nextRunAt: null });
  let connectionReads = 0;
  const posts: unknown[] = [];
  let overrideError: { status: number; error: string } | null = null;

  await page.route(connectionPath, (route) => {
    connectionReads += 1;
    return route.fulfill({ json: current });
  });
  await page.route("**/api/connectors/intune/schedule", (route) => {
    expect(route.request().method()).toBe("POST");
    if (overrideError) {
      return route.fulfill({ status: overrideError.status, json: { error: overrideError.error } });
    }
    const body = route.request().postDataJSON() as { workspaceId: string; memberId: string; intervalHours: number; enabled: boolean };
    posts.push(body);
    current = {
      ...current,
      schedule: { enabled: body.enabled, intervalHours: body.intervalHours },
      nextRunAt: body.enabled ? "2026-12-06T09:00:00Z" : null,
    };
    return route.fulfill({ json: current });
  });

  await page.goto("/intune");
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
  expect(posts).toEqual([{ workspaceId: operator.workspaceId, memberId: operator.memberId, intervalHours: 12, enabled: true }]);
  await expect(facts).toContainText("Every 12 hours");
  await expect(pageHeader(page).getByRole("button", { name: "Enable schedule" })).toHaveCount(0);

  // Edit schedule & verify server error responses (400, 404, 409) stay inside dialog without raw codes.
  const menu = pageHeader(page).getByRole("button", { name: "Microsoft Intune connection actions", exact: true });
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
  await page.route(/\/api\/connectors\/inventory\/intune\/(disconnect|reconnect)$/, (route) => {
    const pathname = new URL(route.request().url()).pathname;
    inventoryCalls.push(`${route.request().method()} ${pathname}`);
    const isDisconnect = pathname.endsWith("/disconnect");
    current = makeConnection({ disconnected: isDisconnect, nextRunAt: isDisconnect ? null : "2026-12-06T09:00:00Z" });
    return route.fulfill({
      json: {
        access: operator,
        connector: {
          provider: "intune",
          collection: isDisconnect ? "disconnected" : "connected",
          health: isDisconnect ? "disconnected" : "healthy",
          healthReason: null,
          resources: [tenantId],
          secretReference: { source: "file", reference: "/run/secrets/intune_client_secret" },
          previousSecretReference: null,
          rotatedAt: null,
          disconnected: isDisconnect ? { at: "2026-12-05T10:00:00Z", by: { id: "priya-shah", displayName: "Priya Shah", active: true } } : null,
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

  await page.goto("/intune");
  const menu = pageHeader(page).getByRole("button", { name: "Microsoft Intune connection actions", exact: true });
  await menu.click();
  await expect(page.getByRole("menuitem", { name: "Open Setup check" })).toHaveAttribute("href", "/settings/workspace");
  await expect(page.getByRole("menuitem", { name: "Manage connectors" })).toHaveAttribute("href", "/connectors");
  await page.getByRole("menuitem", { name: "Disconnect", exact: true }).click();

  const dialog = page.getByRole("alertdialog", { name: "Disconnect Microsoft Intune?" });
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: "Disconnect", exact: true }).click();
  await expect(dialog).toBeHidden();
  await expect(pageHeader(page).getByRole("button", { name: "Run again", exact: true })).toBeDisabled();
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Stopped");

  await menu.click();
  await page.getByRole("menuitem", { name: "Reconnect", exact: true }).click();
  await expect(pageHeader(page).getByRole("button", { name: "Run again", exact: true })).toBeEnabled();
  expect(inventoryCalls).toEqual([
    "POST /api/connectors/inventory/intune/disconnect",
    "POST /api/connectors/inventory/intune/reconnect",
  ]);
});

test("surfaces run failure modes, missing Graph permissions, missing parameters, missing policy IDs, and partial reads", async ({ page }) => {
  await mockSession(page, operator, null);
  let current = makeConnection();
  let currentCatalog = makeCatalog();
  await page.route(connectionPath, (route) => route.fulfill({ json: current }));
  await page.route(catalogPath, (route) => route.fulfill({ json: currentCatalog }));

  // 1. All four IntuneRunFailure values produce distinct alert diagnostics and never leak raw codes.
  const failureTexts: string[] = [];
  for (const failure of ["unreadable", "not_rsa_key", "refused", "unavailable"] as const) {
    current = makeConnection({
      health: failure === "refused" ? "revoked" : "degraded",
      latestRun: makeRun({ failure, outcome: "insufficient_evidence", complete: false }),
    });
    await page.goto("/intune");
    await expect(page.getByRole("region", { name: "Connection" })).toBeVisible();
    const alert = pageAlerts(page).first();
    await expect(alert, failure).toBeVisible();
    const text = (await alert.innerText()).trim();
    expect(text, failure).not.toContain("not_rsa_key");
    failureTexts.push(text);
  }
  expect(new Set(failureTexts).size).toBe(4);

  // 2. Missing Graph permission marks the missing permission and warns.
  current = makeConnection({
    health: "degraded",
    permissions: [
      { ...intunePermissions[0]!, granted: true },
      { ...intunePermissions[1]!, granted: false },
    ],
  });
  await page.goto("/intune");
  await expect(page.getByRole("region", { name: "Connection" })).toBeVisible();
  const permList = page.getByRole("list", { name: "Microsoft Intune permissions" });
  await expect(permList.getByRole("listitem").filter({ hasText: "DeviceManagementConfiguration.Read.All" })).toContainText("Missing");
  await expect(permList.getByRole("listitem").filter({ hasText: "DeviceManagementManagedDevices.Read.All" })).toContainText("Granted");
  await expect(pageStatuses(page).first()).toBeVisible();

  // 3. Missing parameters surface human labels and link to test settings.
  const baseRun = makeRun();
  current = makeConnection({
    parameters: {
      diskEncryption: { excludedDeviceIds: [], includedOwnerTypes: ["company"], includedPlatforms: ["windows"], maxDaysSinceLastSync: null },
      antimalwarePolicy: { excludedDeviceIds: [], includedOwnerTypes: ["company"], maxDaysSinceLastSync: 7, selectedCompliancePolicyIds: null },
      defenderProtectionState: { excludedDeviceIds: [], includedOwnerTypes: ["company"], maxDaysSinceLastSync: 7 },
      defenderTamperProtection: { excludedDeviceIds: [], includedOwnerTypes: null, maxDaysSinceLastSync: 7 },
    },
    latestRun: makeRun({
      outcome: "insufficient_evidence",
      diskEncryption: { ...baseRun.diskEncryption, outcome: "insufficient_evidence", missingParameters: ["maxDaysSinceLastSync"] },
      antimalwarePolicy: { ...baseRun.antimalwarePolicy, outcome: "insufficient_evidence", missingParameters: ["selectedCompliancePolicyIds"] },
      defenderTamperProtection: {
        outcome: "insufficient_evidence",
        coverage: "complete",
        coverageReasons: [],
        missingParameters: ["includedOwnerTypes"],
        inScope: 1,
        protected: 1,
        unprotected: 0,
        undecided: 0,
        reason: "Owner types in scope is not set.",
        devices: defenderTamperDevices,
      },
    }),
  });
  await page.goto("/intune");
  await expect(page.getByRole("region", { name: "Connection" })).toBeVisible();
  const missingParamBanner = pageStatuses(page).first();
  await expect(missingParamBanner).toContainText("Last-sync window");
  await expect(missingParamBanner).toContainText("Selected anti-malware compliance policies");
  await expect(missingParamBanner).toContainText("Owner types in scope");
  await expect(missingParamBanner.locator('a[href="/tests?rule=microsoft-intune.disk-encryption&tab=settings"]')).toBeVisible();
  await expect(missingParamBanner.locator('a[href="/tests?rule=microsoft-intune.antimalware-policy&tab=settings"]')).toBeVisible();
  await expect(missingParamBanner.locator('a[href="/tests?rule=microsoft-intune.defender-tamper-protection&tab=settings"]')).toBeVisible();

  // 4. Missing compliance policy IDs are surfaced explicitly.
  current = makeConnection({
    latestRun: makeRun({
      antimalwarePolicy: {
        ...baseRun.antimalwarePolicy,
        outcome: "insufficient_evidence",
        missingPolicyIds: ["policy-deleted-99"],
      },
    }),
  });
  await page.goto("/intune");
  await expect(page.getByRole("region", { name: "Connection" })).toBeVisible();
  const missingPolicyBanner = pageStatuses(page).first();
  await expect(missingPolicyBanner).toContainText("policy-deleted-99");
  await expect(missingPolicyBanner.locator('a[href="/tests?rule=microsoft-intune.antimalware-policy&tab=settings"]')).toBeVisible();

  // 5. Partial read (complete: false) without sign-in failure renders a status warning cleanly.
  current = makeConnection({
    health: "degraded",
    latestRun: makeRun({
      complete: false,
      outcome: "insufficient_evidence",
      diskEncryption: { ...baseRun.diskEncryption, outcome: "insufficient_evidence", coverage: "partial", coverageReasons: ["rate_limit"] },
    }),
  });
  await page.goto("/intune");
  await expect(page.getByRole("region", { name: "Connection" })).toBeVisible();
  await expect(pageStatuses(page).first()).toBeVisible();

  // 6. Pre-PR legacy receipts (defenderTamperProtection: null, parameters omitted) decode and render cleanly.
  currentCatalog = makeCatalog({
    "microsoft-intune.disk-encryption": { result: "failed", checkId: "check-intune-disk-encryption", checkedAt: finishedAt },
    "microsoft-intune.antimalware-policy": { result: "failed", checkId: "check-intune-antimalware", checkedAt: finishedAt },
    "microsoft-intune.defender-protection-state": { result: "passed", checkId: "check-intune-defender", checkedAt: finishedAt },
  });
  current = makeConnection({
    parameters: {
      diskEncryption: {
        excludedDeviceIds: [],
        includedOwnerTypes: ["company"],
        includedPlatforms: ["windows", "macos"],
        maxDaysSinceLastSync: 7,
      },
      antimalwarePolicy: {
        excludedDeviceIds: [],
        includedOwnerTypes: ["company"],
        maxDaysSinceLastSync: 14,
        selectedCompliancePolicyIds: ["policy-av-01"],
      },
      defenderProtectionState: {
        excludedDeviceIds: [],
        includedOwnerTypes: ["company"],
        maxDaysSinceLastSync: 30,
      },
    },
    latestRun: makeRun({ defenderTamperProtection: null }),
  });
  await page.goto("/intune");
  await expect(page.getByRole("region", { name: "Connection" })).toBeVisible();
  await expect(testRow(page, "Microsoft Defender Tamper Protection on Intune Windows devices")).toContainText("Not run");
  const legacyDevices = page.getByRole("region", { name: "Devices", exact: true });
  const legacyTamperParams = legacyDevices
    .getByRole("list", { name: "Microsoft Intune parameters by check" })
    .getByRole("listitem")
    .filter({ hasText: "Defender Tamper Protection" });
  await expect(legacyTamperParams).toContainText("Not set");
  await expect(legacyDevices.getByRole("table", { name: "Disk encryption devices" })).toBeVisible();
  await expect(legacyDevices.getByRole("table", { name: "Anti-malware policy devices" })).toBeVisible();
  await expect(legacyDevices.getByRole("table", { name: "Defender protection devices" })).toBeVisible();
  await expect(legacyDevices.getByRole("table", { name: "Defender Tamper Protection devices" })).toHaveCount(0);
  await expect(pageAlerts(page)).toHaveCount(0);
});

for (const mode of ["light", "dark"] as const) {
  test(`meets WCAG 2.1 AA with no horizontal overflow in ${mode} mode`, { tag: "@narrow" }, async ({ page }) => {
    await setAppearance(page, mode);
    await mockSession(page, operator);
    await page.route(connectionPath, (route) => route.fulfill({ json: makeConnection() }));

    await page.goto("/intune");
    await expect(page.locator("html")).toHaveAttribute("data-theme", mode);
    await expect(pageHeader(page).getByRole("heading", { name: "Microsoft Intune", level: 1 })).toBeVisible();
    await expect(page.getByRole("region", { name: "Tests" })).toBeVisible();
    await expectNoHorizontalOverflow(page);
    await expectAccessible(page);
  });
}
