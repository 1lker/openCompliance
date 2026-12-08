import { expect, test, type Page } from "@playwright/test";
import type { Check, WorkspaceAccess } from "../src/api";
import type { components, paths } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { routeChecks } from "./support/checkRoutes";
import { setAppearance } from "./support/marks";
import { expectNotSetUp } from "./support/notSetUp";
import { dismissToasts, notifications } from "./support/toast";

type JamfProConnection = components["schemas"]["JamfProConnection"];
type JamfProRun = components["schemas"]["JamfProRun"];
type JamfProFileVaultComputerResult = components["schemas"]["JamfProFileVaultComputerResult"];
type JamfProAntimalwareComputerResult = components["schemas"]["JamfProAntimalwareComputerResult"];
type TestCatalog = components["schemas"]["TestCatalog"];
type TestCatalogEntry = components["schemas"]["TestCatalogEntry"];
type ReviewResponse = paths["/api/checks/{id}/review"]["get"]["responses"][200]["content"]["application/json"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" } satisfies WorkspaceAccess;
const tester = { workspaceId: "northwind", memberId: "amara-okafor", role: "tester" } satisfies WorkspaceAccess;
const participant = { workspaceId: "northwind", memberId: "jonas-weber", role: "participant" } satisfies WorkspaceAccess;

const connectionPath = "**/api/connectors/jamf-pro";
const catalogPath = "**/api/test-catalog";
const finishedAt = "2026-12-05T09:00:00Z";
const serverHost = "northwind.jamfcloud.com";

const jamfRules = [
  { ruleId: "jamf-pro.filevault-enabled", title: "FileVault enabled on managed Macs" },
  { ruleId: "jamf-pro.antimalware-installed", title: "Approved anti-malware or EDR installed on managed Macs" },
] as const;

const defaultPrivileges: JamfProConnection["privileges"] = [
  {
    privilege: "Read Computers",
    purpose: "Managed Mac inventory, FileVault status and installed applications.",
    granted: true,
  },
];

const filevaultComputers: JamfProFileVaultComputerResult[] = [
  {
    computerId: "101",
    name: "Northwind-Mac-01",
    serialNumber: "C02MAC0001",
    userEmail: "ana@northwind.example",
    reportDate: "2026-12-05T07:00:00Z",
    partitionName: "Macintosh HD",
    filevaultState: "ALL_ENCRYPTED",
    filevaultPercent: 100,
    encryptionConfigurationName: "Northwind FileVault 2",
    standing: "encrypted",
    outcome: "passed",
    reason: "Boot partition is encrypted.",
  },
  {
    computerId: "102",
    name: "Northwind-Mac-02",
    serialNumber: "C02MAC0002",
    userEmail: "ben@northwind.example",
    reportDate: "2026-12-05T07:10:00Z",
    partitionName: "Macintosh HD",
    filevaultState: "NOT_ENCRYPTED",
    filevaultPercent: 0,
    encryptionConfigurationName: null,
    standing: "not_encrypted",
    outcome: "failed",
    reason: "FileVault is off.",
  },
  {
    computerId: "103",
    name: "Northwind-Mac-03",
    serialNumber: "C02MAC0003",
    userEmail: "cleo@northwind.example",
    reportDate: "2026-12-05T07:20:00Z",
    partitionName: "Macintosh HD",
    filevaultState: "ENCRYPTING",
    filevaultPercent: 45,
    encryptionConfigurationName: "Northwind FileVault 2",
    standing: "undecided_state",
    outcome: "insufficient_evidence",
    reason: "FileVault encryption is still in progress.",
  },
  {
    computerId: "104",
    name: "Lab-Mac-Excluded",
    serialNumber: "C02MACOUT1",
    userEmail: "lab@northwind.example",
    reportDate: "2026-12-05T07:25:00Z",
    partitionName: "Macintosh HD",
    filevaultState: "NOT_ENCRYPTED",
    filevaultPercent: 0,
    encryptionConfigurationName: null,
    standing: "out_of_scope",
    outcome: null,
    reason: "Member of excluded computer group.",
  },
];

const antimalwareComputers: JamfProAntimalwareComputerResult[] = [
  {
    computerId: "101",
    name: "Northwind-Mac-01",
    serialNumber: "C02MAC0001",
    userEmail: "ana@northwind.example",
    reportDate: "2026-12-05T07:00:00Z",
    matchedApplication: { name: "CrowdStrike Falcon", bundleId: "com.crowdstrike.falcon.Agent", version: "7.14.0" },
    standing: "installed",
    outcome: "passed",
    reason: "Approved EDR agent installed.",
  },
  {
    computerId: "102",
    name: "Northwind-Mac-02",
    serialNumber: "C02MAC0002",
    userEmail: "ben@northwind.example",
    reportDate: "2026-12-05T07:10:00Z",
    matchedApplication: null,
    standing: "missing",
    outcome: "failed",
    reason: "No approved anti-malware application installed.",
  },
];

function makeRun(overrides: Partial<JamfProRun> = {}): JamfProRun {
  return {
    checkId: "check-jamf-pro-filevault",
    startedAt: "2026-12-05T08:59:30Z",
    finishedAt,
    trigger: "manual",
    outcome: "failed",
    failure: null,
    filevault: {
      outcome: "failed",
      coverage: "complete",
      coverageReasons: [],
      missingParameters: [],
      inScope: 3,
      encrypted: 1,
      notEncrypted: 1,
      undecided: 1,
      reason: "1 Mac is not encrypted and 1 is undecided.",
      computers: filevaultComputers,
    },
    antimalware: {
      outcome: "failed",
      coverage: "complete",
      coverageReasons: [],
      missingParameters: [],
      inScope: 2,
      installed: 1,
      missing: 1,
      undecided: 0,
      reason: "1 Mac is missing an approved anti-malware application.",
      computers: antimalwareComputers,
    },
    ...overrides,
  };
}

function makeConnection(overrides: Partial<JamfProConnection> = {}): JamfProConnection {
  return {
    access: operator,
    configured: true,
    serverHost,
    health: "verified",
    healthReason: null,
    disconnected: false,
    schedule: { enabled: true, intervalHours: 24 },
    nextRunAt: "2026-12-06T09:00:00Z",
    running: false,
    privileges: defaultPrivileges,
    filevaultParameters: {
      excludedComputerGroupIds: ["12"],
      maxDaysSinceInventoryReport: 7,
    },
    antimalwareParameters: {
      approvedApplications: ["crowdstrike falcon", "sentinelone"],
      excludedComputerGroupIds: [],
      maxDaysSinceInventoryReport: 30,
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
    provider: "jamf_pro",
    version: `${ruleId}@1`,
    permissions: [],
    resourceScope: "Jamf Pro managed Macs.",
    cadence: { kind: "scheduled", intervalHours: 24 },
    requirements: [],
    howToFix: "Remediate the managed Mac in Jamf Pro.",
    versions: [{
      version: `${ruleId}@1`,
      checks: title,
      passesWhen: "All managed Macs in scope pass.",
      failsWhen: "Any managed Mac in scope fails.",
      insufficientWhen: "Inventory data or test settings are incomplete.",
    }],
    connectorHealth: "verified",
    state: scopes.length > 0 ? "run" : "never_run",
    scopes: scopes.map((item) => ({
      targetId: item.targetId ?? serverHost,
      targetName: item.targetName ?? item.targetId ?? serverHost,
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
    "jamf-pro.filevault-enabled": { result: "failed", checkId: "check-jamf-pro-filevault", checkedAt: finishedAt },
    "jamf-pro.antimalware-installed": { result: "failed", checkId: "check-jamf-pro-antimalware", checkedAt: finishedAt },
  },
  access: WorkspaceAccess = operator,
): TestCatalog {
  return {
    access,
    entries: jamfRules.map(({ ruleId, title }) => catalogEntry(ruleId, title, scopes[ruleId])),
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

test("loads Jamf Pro connection, lists both tests with distinct check links, keeps per-rule parameters apart, and shows Read Computers", async ({ page }) => {
  await mockSession(page, operator);
  let connectionReads = 0;
  let catalogReads = 0;
  await page.route(connectionPath, (route) => {
    connectionReads += 1;
    return route.fulfill({ json: makeConnection() });
  });
  await page.route(catalogPath, (route) => {
    catalogReads += 1;
    return route.fulfill({ json: makeCatalog() });
  });

  await page.goto("/jamf-pro");
  await expect(pageHeader(page).getByRole("heading", { name: "Jamf Pro", level: 1 })).toBeVisible();
  await expect.poll(() => connectionReads).toBe(1);
  await expect.poll(() => catalogReads).toBe(1);

  const facts = page.getByRole("region", { name: "Connection" });
  await expect(facts).toContainText(serverHost);
  await expect(facts).toContainText("Every 24 hours");
  await expect(facts.locator(`time[datetime="${finishedAt}"]`)).toHaveCount(1);

  const filevaultRow = testRow(page, "FileVault enabled on managed Macs");
  await expect(filevaultRow.getByRole("link", { name: "FileVault enabled on managed Macs" }))
    .toHaveAttribute("href", "/tests?rule=jamf-pro.filevault-enabled");
  await expect(filevaultRow.getByRole("link", { name: "Open check" }))
    .toHaveAttribute("href", /check-jamf-pro-filevault/);

  const antimalwareRow = testRow(page, "Approved anti-malware or EDR installed on managed Macs");
  await expect(antimalwareRow.getByRole("link", { name: "Approved anti-malware or EDR installed on managed Macs" }))
    .toHaveAttribute("href", "/tests?rule=jamf-pro.antimalware-installed");
  await expect(antimalwareRow.getByRole("link", { name: "Open check" }))
    .toHaveAttribute("href", /check-jamf-pro-antimalware/);

  // Divergent per-rule parameters (7 days vs 30 days) and approved applications stay scoped to each rule's sub-region.
  const macs = page.getByRole("region", { name: "Managed Macs" });
  const filevault = macs.getByRole("region", { name: "FileVault", exact: true });
  const filevaultParams = filevault.locator("dl");
  await expect(filevaultParams).toContainText("7 days");
  await expect(filevaultParams).not.toContainText("30 days");
  await expect(filevault.locator('a[href="/tests?rule=jamf-pro.filevault-enabled"]')).toBeVisible();

  const antimalware = macs.getByRole("region", { name: "Anti-malware", exact: true });
  const antimalwareParams = antimalware.locator("dl");
  await expect(antimalwareParams).toContainText("30 days");
  await expect(antimalwareParams).not.toContainText("7 days");
  await expect(antimalwareParams).toContainText(/crowdstrike falcon/i);
  await expect(antimalwareParams).toContainText(/sentinelone/i);
  await expect(antimalware.locator('a[href="/tests?rule=jamf-pro.antimalware-installed"]')).toBeVisible();

  // In-scope Macs show their standings including raw FileVault state for undecided Macs; out-of-scope Macs are omitted.
  await expect(macs).toContainText("Northwind-Mac-01");
  await expect(macs).toContainText("Northwind-Mac-02");
  await expect(macs).toContainText("Northwind-Mac-03");
  await expect(macs).toContainText("ENCRYPTING");
  await expect(macs).not.toContainText("Lab-Mac-Excluded");
  await expect(macs).not.toContainText("undecided_state");

  const privileges = page.getByRole("list", { name: "Jamf Pro privileges" });
  await expect(privileges.getByRole("listitem")).toHaveCount(1);
  await expect(privileges).toContainText("Read Computers");
});

test("jamf-pro.antimalware-installed never falls back to latestRun.checkId when absent from the test catalog", async ({ page }) => {
  await mockSession(page, operator, makeCatalog({}));
  await page.route(connectionPath, (route) => route.fulfill({ json: makeConnection() }));

  await page.goto("/jamf-pro");
  const filevaultRow = testRow(page, "FileVault enabled on managed Macs");
  const antimalwareRow = testRow(page, "Approved anti-malware or EDR installed on managed Macs");

  // Only the primary FileVault rule may fall back to latestRun.checkId.
  await expect(filevaultRow.getByRole("link", { name: "Open check" }))
    .toHaveAttribute("href", /check-jamf-pro-filevault/);
  await expect(antimalwareRow.getByRole("link", { name: "Open check" })).toHaveCount(0);

  // Anti-malware row still surfaces its latest outcome and timestamp from latestRun.
  await expect(antimalwareRow).toContainText("Failed");
  await expect(antimalwareRow.locator(`time[datetime="${finishedAt}"]`)).toHaveCount(1);
});

test("jamf-pro.antimalware-installed ignores stale catalog scopes and scopes for other servers until the matching run updates", async ({ page }) => {
  const run1At = "2026-12-05T08:00:00Z";
  const run2At = finishedAt;
  const newerOtherServerAt = "2026-12-05T10:00:00Z";
  const otherServerHost = "staging.jamfcloud.com";
  const baseRun = makeRun();
  const run2 = makeRun({
    checkId: "chk-jamf-pro-filevault-run2",
    finishedAt: run2At,
    outcome: "passed",
    filevault: { ...baseRun.filevault, outcome: "passed" },
    antimalware: { ...baseRun.antimalware, outcome: "passed" },
  });

  await mockSession(page, operator, null);
  let catalogReads = 0;
  let currentCatalog = makeCatalog({
    "jamf-pro.filevault-enabled": { result: "failed", checkId: "chk-jamf-pro-filevault-run1", checkedAt: run1At },
    "jamf-pro.antimalware-installed": { result: "failed", checkId: "chk-jamf-pro-antimalware-run1", checkedAt: run1At },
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

  // 1. Stale Run 1 catalog scopes (T1 < T2) must never attach old check IDs to Run 2's anti-malware row.
  await waitForCatalogSettled(() => page.goto("/jamf-pro"), 1);
  const filevaultRow = testRow(page, "FileVault enabled on managed Macs");
  const antimalwareRow = testRow(page, "Approved anti-malware or EDR installed on managed Macs");

  await expect(filevaultRow).toContainText("Passed");
  await expect(filevaultRow.locator(`time[datetime="${run2At}"]`)).toHaveCount(1);
  await expect(filevaultRow.getByRole("link", { name: "Open check" })).toHaveAttribute("href", /chk-jamf-pro-filevault-run2/);

  await expect(antimalwareRow).toContainText("Passed");
  await expect(antimalwareRow.locator(`time[datetime="${run2At}"]`)).toHaveCount(1);
  await expect(antimalwareRow.getByRole("link", { name: "Open check" })).toHaveCount(0);

  // 2. Scopes belonging to a different Jamf Pro server targetId (at T2 or even T3 > T2) are ignored.
  currentCatalog = makeCatalog({
    "jamf-pro.filevault-enabled": [
      { targetId: serverHost, result: "failed", checkId: "chk-jamf-pro-filevault-run1", checkedAt: run1At },
      { targetId: otherServerHost, result: "failed", checkId: "chk-jamf-pro-filevault-other", checkedAt: run2At },
    ],
    "jamf-pro.antimalware-installed": [
      { targetId: serverHost, result: "failed", checkId: "chk-jamf-pro-antimalware-run1", checkedAt: run1At },
      { targetId: otherServerHost, result: "failed", checkId: "chk-jamf-pro-antimalware-other", checkedAt: run2At },
      { targetId: otherServerHost, result: "failed", checkId: "chk-jamf-pro-antimalware-other-newer", checkedAt: newerOtherServerAt },
    ],
  });
  await waitForCatalogSettled(() => page.reload(), 2);

  await expect(filevaultRow.getByRole("link", { name: "Open check" })).toHaveAttribute("href", /chk-jamf-pro-filevault-run2/);
  await expect(antimalwareRow).toContainText("Passed");
  await expect(antimalwareRow.locator(`time[datetime="${run2At}"]`)).toHaveCount(1);
  await expect(antimalwareRow.getByRole("link", { name: "Open check" })).toHaveCount(0);

  // 3. Once the catalog updates to T2 for the matching serverHost, anti-malware links to Run 2's check ID.
  currentCatalog = makeCatalog({
    "jamf-pro.filevault-enabled": [
      { targetId: otherServerHost, result: "failed", checkId: "chk-jamf-pro-filevault-other", checkedAt: newerOtherServerAt },
      { targetId: serverHost, result: "passed", checkId: "chk-jamf-pro-filevault-run2", checkedAt: run2At },
    ],
    "jamf-pro.antimalware-installed": [
      { targetId: otherServerHost, result: "failed", checkId: "chk-jamf-pro-antimalware-other-newer", checkedAt: newerOtherServerAt },
      { targetId: serverHost, result: "passed", checkId: "chk-jamf-pro-antimalware-run2", checkedAt: run2At },
    ],
  });
  await waitForCatalogSettled(() => page.reload(), 3);

  await expect(filevaultRow.getByRole("link", { name: "Open check" })).toHaveAttribute("href", /chk-jamf-pro-filevault-run2/);
  await expect(antimalwareRow.getByRole("link", { name: "Open check" })).toHaveAttribute("href", /chk-jamf-pro-antimalware-run2/);
});

test("opens a Jamf Pro evidence check cleanly and names its source as a Jamf Pro server", async ({ page }) => {
  const jamfCheck: Check = {
    id: "check-jamf-pro-filevault",
    title: "FileVault enabled on managed Macs",
    description: "Every managed Mac in scope has FileVault enabled.",
    repository: serverHost,
    checkedAt: finishedAt,
    status: "passed",
    rule: "Every managed Mac reports FileVault encryption active.",
    observations: [],
    source: {
      provider: "jamf_pro",
      targetName: serverHost,
      health: "verified",
      coverage: "complete",
      coverageReasons: [],
    },
  };
  await mockSession(page, operator, null);
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks: [jamfCheck] } }));
  await page.route("**/api/checks/*/review", (route) => route.fulfill({
    json: {
      ...operator,
      checkId: jamfCheck.id,
      evidenceRevisionDigest: `sha256:${"b".repeat(64)}`,
      disposition: "pending_review",
      currentDisposition: null,
      dispositionHistory: [],
      followUps: [],
      evidence: jamfCheck,
    } satisfies ReviewResponse,
  }));
  await page.route("**/api/checks/*/exceptions*", (route) => route.fulfill({
    json: { access: operator, checkId: jamfCheck.id, evidenceRevisionDigest: `sha256:${"b".repeat(64)}`, eligible: false, exception: null },
  }));
  await page.route("**/api/checks/*/drafts*", (route) => route.fulfill({
    json: { draft: null, earlier: [], drafting: "not_configured" },
  }));
  await page.route("**/api/example/roster", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));

  await page.goto(`/evidence?check=${jamfCheck.id}`);
  await expect(page.getByRole("heading", { name: jamfCheck.title }).first()).toBeVisible();
  await expect(page.getByText("Jamf Pro server", { exact: true })).toBeVisible();
  await expect(page.getByText(serverHost).first()).toBeVisible();
  await expect(page.getByText("Repository", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(0);
});

test("an unconfigured Jamf Pro connection offers no run, schedule or disconnect controls and still lists Read Computers", async ({ page }) => {
  await mockSession(page, operator, null);
  let catalogReads = 0;
  await page.route(catalogPath, (route) => {
    catalogReads += 1;
    return route.fulfill({ json: makeCatalog() });
  });
  await page.route(connectionPath, (route) => route.fulfill({
    json: makeConnection({
      configured: false,
      serverHost: null,
      health: "not_configured",
      healthReason: null,
      schedule: null,
      nextRunAt: null,
      latestRun: null,
      privileges: [{ ...defaultPrivileges[0]!, granted: null }],
      filevaultParameters: { excludedComputerGroupIds: [], maxDaysSinceInventoryReport: null },
      antimalwareParameters: { approvedApplications: null, excludedComputerGroupIds: [], maxDaysSinceInventoryReport: null },
    }),
  }));

  await page.goto("/jamf-pro");
  const group = page.getByRole("group", { name: "Jamf Pro", exact: true });
  await expectNotSetUp(group, { isOperator: true });
  await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Jamf Pro connection actions" })).toHaveCount(0);
  const privileges = page.getByRole("list", { name: "Jamf Pro privileges" });
  await expect(privileges.getByRole("listitem")).toHaveCount(1);
  await expect(privileges).toContainText("Read Computers");
  expect(catalogReads).toBe(0);
});

for (const access of [reviewer, tester, participant]) {
  test(`blocks ${access.role} from viewing Jamf Pro and makes no Jamf Pro API requests`, async ({ page }) => {
    await mockSession(page, access, null);
    let reads = 0;
    await page.route(`${connectionPath}**`, (route) => {
      reads += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });

    await page.goto("/jamf-pro");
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

  await page.goto("/jamf-pro");
  await expect(page.getByRole("alert").first()).toBeVisible();
  await expect(page.getByRole("region", { name: "Connection" })).toHaveCount(0);

  status = 200;
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(page.getByRole("region", { name: "Connection" })).toBeVisible();

  status = 403;
  await page.goto("/jamf-pro");
  await expect(page.getByRole("heading", { name: /unavailable/i })).toBeVisible();
  await expect(page.getByRole("button", { name: "Retry" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);

  status = 401;
  await page.goto("/jamf-pro");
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
  await page.route("**/api/connectors/jamf-pro/runs", (route) => {
    expect(route.request().method()).toBe("POST");
    posts.push(route.request().postDataJSON());
    current = { ...current, running: true };
    return route.fulfill({ status: 202, json: current });
  });

  await page.goto("/jamf-pro");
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
  await expect(testRow(page, "FileVault enabled on managed Macs")).toContainText("Failed");
});

test("handles 401 and all 409 conflict codes on POST /api/connectors/jamf-pro/runs without leaking raw error codes", async ({ page }) => {
  await mockSession(page, operator);
  let reads = 0;
  await page.route(connectionPath, (route) => {
    reads += 1;
    return route.fulfill({ json: makeConnection() });
  });

  let runResponse: { status: number; json: Record<string, unknown> } = { status: 409, json: { error: "jamf_pro_run_in_progress" } };
  await page.route("**/api/connectors/jamf-pro/runs", (route) => route.fulfill(runResponse));

  await page.goto("/jamf-pro");
  const messages: string[] = [];
  for (const code of ["jamf_pro_run_in_progress", "connector_disconnected", "collection_paused"] as const) {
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

  runResponse = { status: 401, json: { error: "sign_in_required" } };
  await pageHeader(page).getByRole("button", { name: "Run again", exact: true }).click();
  await expect(page.getByRole("heading", { level: 1, name: /^Sign in/ })).toBeVisible();
});

test("enables, validates, edits, handles errors on, and disables the Jamf Pro schedule", async ({ page }) => {
  await mockSession(page, operator);
  let current = makeConnection({ schedule: null, nextRunAt: null });
  let connectionReads = 0;
  const posts: unknown[] = [];
  let overrideError: { status: number; error: string } | null = null;

  await page.route(connectionPath, (route) => {
    connectionReads += 1;
    return route.fulfill({ json: current });
  });
  await page.route("**/api/connectors/jamf-pro/schedule", (route) => {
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

  await page.goto("/jamf-pro");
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

  const menu = pageHeader(page).getByRole("button", { name: "Jamf Pro connection actions", exact: true });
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
  await page.route(/\/api\/connectors\/inventory\/jamf_pro\/(disconnect|reconnect)$/, (route) => {
    const pathname = new URL(route.request().url()).pathname;
    inventoryCalls.push(`${route.request().method()} ${pathname}`);
    const isDisconnect = pathname.endsWith("/disconnect");
    current = makeConnection({ disconnected: isDisconnect, nextRunAt: isDisconnect ? null : "2026-12-06T09:00:00Z" });
    return route.fulfill({
      json: {
        access: operator,
        connector: {
          provider: "jamf_pro",
          collection: isDisconnect ? "disconnected" : "connected",
          health: isDisconnect ? "disconnected" : "healthy",
          healthReason: null,
          resources: [serverHost],
          secretReference: { source: "file", reference: "/run/secrets/jamf_pro_client_secret" },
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

  await page.goto("/jamf-pro");
  const menu = pageHeader(page).getByRole("button", { name: "Jamf Pro connection actions", exact: true });
  await menu.click();
  await expect(page.getByRole("menuitem", { name: "Open Setup check" })).toHaveAttribute("href", "/setup-check");
  await expect(page.getByRole("menuitem", { name: "Manage connectors" })).toHaveAttribute("href", "/connectors");
  await page.getByRole("menuitem", { name: "Disconnect", exact: true }).click();

  const dialog = page.getByRole("alertdialog", { name: "Disconnect Jamf Pro?" });
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: "Disconnect", exact: true }).click();
  await expect(dialog).toBeHidden();
  await expect(pageHeader(page).getByRole("button", { name: "Run again", exact: true })).toBeDisabled();
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Stopped");

  await menu.click();
  await page.getByRole("menuitem", { name: "Reconnect", exact: true }).click();
  await expect(pageHeader(page).getByRole("button", { name: "Run again", exact: true })).toBeEnabled();
  expect(inventoryCalls).toEqual([
    "POST /api/connectors/inventory/jamf_pro/disconnect",
    "POST /api/connectors/inventory/jamf_pro/reconnect",
  ]);
});

test("surfaces healthReason during latestRun.failure, distinguishes run failure modes, and shows missing privileges and parameters", async ({ page }) => {
  await mockSession(page, operator);
  let current = makeConnection();
  await page.route(connectionPath, (route) => route.fulfill({ json: current }));

  // 1. Critical diagnostic invariant: healthReason (e.g., server < 11.30.0) MUST be shown even when latestRun.failure === "unavailable".
  const versionDiagnostic = "Jamf Pro 11.29.1 is below the minimum supported version 11.30.0.";
  current = makeConnection({
    health: "degraded",
    healthReason: versionDiagnostic,
    latestRun: makeRun({ failure: "unavailable", outcome: "insufficient_evidence" }),
  });
  await page.goto("/jamf-pro");
  await expect(page.getByRole("region", { name: "Connection" })).toBeVisible();
  const versionAlert = pageAlerts(page).first();
  await expect(versionAlert).toBeVisible();
  await expect(versionAlert).toContainText(versionDiagnostic);

  // 2. All three JamfProRunFailure values with null healthReason produce distinct alert text and never leak raw enum codes.
  const failureTexts: string[] = [];
  for (const failure of ["secret_unreadable", "credentials_refused", "unavailable"] as const) {
    current = makeConnection({
      health: failure === "credentials_refused" ? "revoked" : "degraded",
      healthReason: null,
      latestRun: makeRun({ failure, outcome: "insufficient_evidence" }),
    });
    await page.goto("/jamf-pro");
    await expect(page.getByRole("region", { name: "Connection" })).toBeVisible();
    const alert = pageAlerts(page).first();
    await expect(alert, failure).toBeVisible();
    const text = (await alert.innerText()).trim();
    expect(text, failure).not.toContain("secret_unreadable");
    expect(text, failure).not.toContain("credentials_refused");
    failureTexts.push(text);
  }
  expect(new Set(failureTexts).size).toBe(3);

  // 3. Degraded healthReason without latestRun.failure surfaces in status banner.
  current = makeConnection({
    health: "degraded",
    healthReason: "Jamf Pro refused Read Computers on the inventory endpoint.",
    latestRun: makeRun({ failure: null }),
  });
  await page.goto("/jamf-pro");
  await expect(page.getByRole("region", { name: "Connection" })).toBeVisible();
  await expect(pageStatuses(page).first()).toContainText("Read Computers");

  // 4. Missing Read Computers privilege marks Missing in Access list.
  current = makeConnection({
    health: "degraded",
    healthReason: null,
    privileges: [{ ...defaultPrivileges[0]!, granted: false }],
    latestRun: makeRun({ failure: null }),
  });
  await page.goto("/jamf-pro");
  await expect(page.getByRole("region", { name: "Connection" })).toBeVisible();
  const privileges = page.getByRole("list", { name: "Jamf Pro privileges" });
  await expect(privileges.getByRole("listitem").filter({ hasText: "Read Computers" })).toContainText("Missing");
  await expect(pageStatuses(page).first()).toContainText("Read Computers");

  // 5. Missing parameters surface human labels and link to test settings.
  const baseRun = makeRun();
  current = makeConnection({
    filevaultParameters: { excludedComputerGroupIds: [], maxDaysSinceInventoryReport: null },
    antimalwareParameters: { approvedApplications: null, excludedComputerGroupIds: [], maxDaysSinceInventoryReport: 7 },
    latestRun: makeRun({
      outcome: "insufficient_evidence",
      filevault: { ...baseRun.filevault, outcome: "insufficient_evidence", missingParameters: ["maxDaysSinceInventoryReport"] },
      antimalware: { ...baseRun.antimalware, outcome: "insufficient_evidence", missingParameters: ["approvedAntimalwareApplications"] },
    }),
  });
  await page.goto("/jamf-pro");
  await expect(page.getByRole("region", { name: "Connection" })).toBeVisible();
  const missingBanner = pageStatuses(page).first();
  await expect(missingBanner).toContainText("Inventory report age window");
  await expect(missingBanner).toContainText("Approved anti-malware applications");
  await expect(missingBanner.locator('a[href^="/tests?rule="]').first()).toBeVisible();
});

test("missing Read Computers notice does not require secret rotation and credentials refused notice avoids role-change invalidation", async ({ page }) => {
  await mockSession(page, operator);
  let current = makeConnection({
    health: "degraded",
    healthReason: null,
    privileges: [{ ...defaultPrivileges[0]!, granted: false }],
    latestRun: makeRun({ failure: null }),
  });
  await page.route(connectionPath, (route) => route.fulfill({ json: current }));

  // Missing Read Computers: adding a privilege to the existing API role takes effect without rotating the client secret.
  await page.goto("/jamf-pro");
  await expect(page.getByRole("region", { name: "Connection" })).toBeVisible();
  const privilegeNotice = pageStatuses(page).first();
  await expect(privilegeNotice).toBeVisible();
  await expect(privilegeNotice).toContainText("Read Computers");
  await expect(privilegeNotice).toContainText(/existing API role/i);
  await expect(privilegeNotice).toContainText(/without rotating/i);
  await expect(privilegeNotice).not.toContainText(/and rotates the client secret/i);

  // Refused credentials: points to disabled client / revoked or rotated secret, not API role invalidation.
  current = makeConnection({
    health: "revoked",
    healthReason: null,
    latestRun: makeRun({ failure: "credentials_refused", outcome: "insufficient_evidence" }),
  });
  await page.goto("/jamf-pro");
  await expect(page.getByRole("region", { name: "Connection" })).toBeVisible();
  const refusedNotice = pageAlerts(page).first();
  await expect(refusedNotice).toBeVisible();
  await expect(refusedNotice).toContainText("OPEN_COMPLIANCE_JAMF_PRO_CLIENT_SECRET_FILE");
  await expect(refusedNotice).toContainText(/disabled|revoked/i);
  await expect(refusedNotice).not.toContainText(/invalidated/i);
  await expect(refusedNotice).not.toContainText(/API role/i);
});

for (const mode of ["light", "dark"] as const) {
  test(`meets WCAG 2.1 AA with no horizontal overflow in ${mode} mode`, { tag: "@matrix" }, async ({ page }) => {
    await setAppearance(page, mode);
    await mockSession(page, operator);
    await page.route(connectionPath, (route) => route.fulfill({ json: makeConnection() }));

    await page.goto("/jamf-pro");
    await expect(page.locator("html")).toHaveAttribute("data-theme", mode);
    await expect(pageHeader(page).getByRole("heading", { name: "Jamf Pro", level: 1 })).toBeVisible();
    await expect(page.getByRole("region", { name: "Tests" })).toBeVisible();
    await expectNoHorizontalOverflow(page);
    await expectAccessible(page);
  });
}
