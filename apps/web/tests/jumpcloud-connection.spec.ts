import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type {
  JumpcloudAdministrator,
  JumpcloudConnection,
  JumpcloudRun,
} from "../src/jumpcloud-connection/transport";
import { scanAccessibility } from "./support/accessibility";
import { expectNotSetUp } from "./support/notSetUp";
import { dismissToasts, notifications } from "./support/toast";

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" } satisfies WorkspaceAccess;
const tester = { workspaceId: "northwind", memberId: "lena-fischer", role: "tester" } satisfies WorkspaceAccess;
const participant = { workspaceId: "northwind", memberId: "jonas-weber", role: "participant" } satisfies WorkspaceAccess;
const controlOwner: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "omar-haddad",
  role: "operator",
  presets: ["control_owner"],
  capabilities: [{ capability: "contribution", reach: "own_controls" }],
};
const demoOperator = { workspaceId: "demo", memberId: "demo-operator", role: "operator" } satisfies WorkspaceAccess;

const basePath = "**/api/connectors/jumpcloud";
const finishedAt = "2026-12-06T09:00:00Z";

const defaultScopes = [
  { scope: "organizations.readonly", purpose: "Reads organisation settings.", granted: true as boolean | null },
  { scope: "providers.readonly", purpose: "Lists provider administrators.", granted: null as boolean | null },
  { scope: "users.readonly", purpose: "Lists system users.", granted: true as boolean | null },
  { scope: "directoryinsights.readonly", purpose: "Probes Directory Insights events.", granted: true as boolean | null },
  { scope: "systems.readonly", purpose: "Lists managed systems and full-disk encryption summary.", granted: true as boolean | null },
  { scope: "systeminsights.readonly", purpose: "Reads System Insights disk encryption and BitLocker tables.", granted: true as boolean | null },
];

const providerAdmins: JumpcloudAdministrator[] = [
  { id: "adm-1", email: "priya.shah@northwind.example", roleName: "Administrator With Billing", suspended: false, enableMultiFactor: true },
  { id: "adm-2", email: "marcus.lee@northwind.example", roleName: "Administrator", suspended: false, enableMultiFactor: false },
  { id: "adm-3", email: "sam.carter@northwind.example", roleName: "Read Only", suspended: true, enableMultiFactor: false },
  { id: "adm-4", email: null, roleName: "Help Desk", suspended: false, enableMultiFactor: null },
];

function makeRun(overrides: Partial<JumpcloudRun> = {}): JumpcloudRun {
  return {
    trigger: "manual",
    startedAt: "2026-12-06T08:59:30Z",
    finishedAt,
    complete: true,
    failure: null,
    checks: [
      { ruleId: "jumpcloud.admin-mfa", checkId: "jc-chk-admin-mfa", outcome: "insufficient_evidence", description: "Organisation requires admin MFA; manual screenshot required for single-org tenant." },
      { ruleId: "jumpcloud.users-mfa-configured", checkId: "jc-chk-users-mfa", outcome: "passed", description: "All active users have MFA configured." },
      { ruleId: "jumpcloud.leavers-suspended", checkId: "jc-chk-leavers", outcome: "failed", description: "One leaver remains active." },
      { ruleId: "jumpcloud.directory-insights-enabled", checkId: "jc-chk-insights", outcome: "passed", description: "Directory Insights is enabled and responded." },
      { ruleId: "jumpcloud.disk-encryption", checkId: "jc-chk-disk-encryption", outcome: "passed", description: "All managed computers report full-disk encryption." },
    ],
    receipt: {
      receiptVersion: "jumpcloud-receipt@1",
      inputs: {
        orgId: "64d1f2a01234567890abcdef",
        orgName: "Northwind Corp",
        providerId: null,
        startedAt: "2026-12-06T08:59:30Z",
        observedAt: finishedAt,
        missingScopes: [],
        organization: {
          id: "64d1f2a01234567890abcdef",
          displayName: "Northwind Corp",
          requireAdminMfa: true,
          directoryInsights: { enabled: true },
          directoryInsightsPremium: null,
        },
        organizationError: null,
        administrators: null,
        administratorsError: null,
        users: [],
        usersError: null,
        insightsEventCount: 18,
        insightsError: null,
        hrRoster: null,
        usersMfaSettings: [],
        leaversSettings: [],
      },
      assessment: {
        adminMfa: {
          ruleId: "jumpcloud.admin-mfa",
          ruleVersion: "jumpcloud.admin-mfa@1",
          outcome: "insufficient_evidence",
          coverage: "partial",
          coverageReasons: [],
          description: "Organisation requires admin MFA; manual screenshot required for single-org tenant.",
        },
        usersMfa: {
          ruleId: "jumpcloud.users-mfa-configured",
          ruleVersion: "jumpcloud.users-mfa-configured@2",
          outcome: "passed",
          coverage: "complete",
          coverageReasons: [],
          description: "All active users have MFA configured.",
        },
        leavers: {
          ruleId: "jumpcloud.leavers-suspended",
          ruleVersion: "jumpcloud.leavers-suspended@1",
          outcome: "failed",
          coverage: "complete",
          coverageReasons: [],
          description: "One leaver remains active.",
        },
        directoryInsights: {
          ruleId: "jumpcloud.directory-insights-enabled",
          ruleVersion: "jumpcloud.directory-insights-enabled@1",
          outcome: "passed",
          coverage: "complete",
          coverageReasons: [],
          description: "Directory Insights is enabled and responded.",
        },
        diskEncryption: {
          ruleId: "jumpcloud.disk-encryption",
          ruleVersion: "jumpcloud.disk-encryption@1",
          outcome: "passed",
          coverage: "complete",
          coverageReasons: [],
          description: "All managed computers report full-disk encryption.",
        },
        diskEncryptionDetail: {
          outcome: "passed",
          coverage: "complete",
          coverageReasons: [],
          missingParameters: [],
          inScope: 1,
          encrypted: 1,
          notEncrypted: 0,
          keyNotEscrowed: 0,
          missingEncryptionReport: 0,
          missingFromRoster: 0,
          undecided: 0,
          reason: "All managed computers report full-disk encryption.",
          devices: [
            {
              systemId: "sys-mac-1",
              hostname: "northwind-mac-01",
              displayName: "Northwind Mac 01",
              serialNumber: "C02JCMAC01",
              os: "Mac OS X",
              osVersion: "15.1",
              platform: "macos",
              active: true,
              lastContact: "2026-12-06T08:30:00Z",
              fdeActive: true,
              keyPresent: true,
              collectionTime: "2026-12-06T08:25:00Z",
              standing: "encrypted",
              outcome: "passed",
              reason: "FileVault active with key escrowed.",
            },
          ],
        },
      },
    },
    ...overrides,
  };
}

function makeConnection(overrides: Partial<JumpcloudConnection> = {}): JumpcloudConnection {
  return {
    configured: true,
    region: "eu",
    health: "verified",
    disconnected: false,
    scopes: defaultScopes.map((scope) => ({ ...scope })),
    connection: {
      orgId: "64d1f2a01234567890abcdef",
      orgName: "Northwind Corp",
      sendOrgHeader: false,
      providerId: null,
      schedule: { enabled: true, intervalHours: 24 },
      nextRunAt: "2026-12-07T09:00:00Z",
      running: false,
      connectedAt: "2026-12-05T10:00:00Z",
      connectedBy: { id: "priya-shah", displayName: "Priya Shah", active: true },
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
  await page.getByRole("button", { name: "JumpCloud connection actions" }).click();
}

test("shows the shared not-set-up view when JumpCloud is not configured on the server", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(basePath, (route) => route.fulfill({
    json: makeConnection({ configured: false, region: null, health: "not_configured", connection: null, latestRun: null }),
  }));

  await page.goto("/jumpcloud");
  const group = page.getByRole("group", { name: "JumpCloud", exact: true });
  await expectNotSetUp(group, { isOperator: true });
  await expect(page.getByRole("button", { name: "Connect JumpCloud" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /Run (now|again)/ })).toHaveCount(0);

  const results = await scanAccessibility(page, (axe) =>
    axe.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"]));
  expect(results.violations.map(({ id }) => id)).toEqual([]);
});

test("connects single-org and MSP JumpCloud tenants without sending an API key and handles 409 and 502 errors", async ({ page }) => {
  await mockSession(page, operator);
  let state = makeConnection({ health: "not_configured", connection: null, latestRun: null });
  const payloads: unknown[] = [];

  await page.route(basePath, (route) => route.fulfill({ json: state }));
  await page.route("**/api/connectors/jumpcloud/connect", async (route) => {
    const body = route.request().postDataJSON();
    payloads.push(body);
    if (payloads.length === 1) {
      return route.fulfill({ status: 409, json: { error: "jumpcloud_org_id_required" } });
    }
    if (payloads.length === 2) {
      return route.fulfill({ status: 502, json: { error: "jumpcloud_unavailable" } });
    }
    state = makeConnection({
      connection: {
        ...makeConnection().connection!,
        orgId: "64d1f2a01234567890abcdef",
        orgName: "Northwind MSP Org",
        sendOrgHeader: true,
        providerId: "prov-01",
        schedule: null,
        nextRunAt: null,
      },
      latestRun: null,
    });
    return route.fulfill({ json: state });
  });

  await page.goto("/jumpcloud");
  await page.getByRole("button", { name: "Connect JumpCloud" }).click();
  const drawer = page.getByRole("dialog", { name: "Connect JumpCloud" });
  await expect(drawer).toBeVisible();
  // No API key input exists in the form.
  await expect(drawer.locator('input[type="password"]')).toHaveCount(0);
  await expect(drawer.getByLabel(/api key/i)).toHaveCount(0);

  // Invalid ID blocks submission before calling the API.
  await drawer.getByLabel("Organization ID").fill("bad org id!");
  await expect(drawer.getByRole("button", { name: "Connect JumpCloud" })).toBeDisabled();
  await drawer.getByLabel("Organization ID").fill("");

  // Single-org connect sends empty object; 409 jumpcloud_org_id_required shows an alert without raw code.
  const drawerAlert = drawer.locator('[role="alert"]:not([data-astryx-modal-live-region])');
  await drawer.getByRole("button", { name: "Connect JumpCloud" }).click();
  await expect(drawerAlert).toBeVisible();
  await expect(drawer).not.toContainText("jumpcloud_org_id_required");

  // Multi-tenant MSP connect sends orgId and providerId; 502 shows retryable alert.
  await drawer.getByLabel("Organization ID").fill("64d1f2a01234567890abcdef");
  await drawer.getByLabel("Provider ID").fill("prov-01");
  await drawer.getByRole("button", { name: "Connect JumpCloud" }).click();
  await expect(drawerAlert).toBeVisible();
  await expect(drawer).not.toContainText("jumpcloud_unavailable");

  // Third submit succeeds and transitions to the connected view.
  await drawer.getByRole("button", { name: "Connect JumpCloud" }).click();
  await expect(drawer).toBeHidden();
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Northwind MSP Org");
  await expect(page.getByRole("button", { name: "Run now" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Enable schedule" })).toBeVisible();
  expect(payloads).toEqual([
    {},
    { orgId: "64d1f2a01234567890abcdef", providerId: "prov-01" },
    { orgId: "64d1f2a01234567890abcdef", providerId: "prov-01" },
  ]);
});

test("displays all five JumpCloud tests, scopes, check links, managed computers, and provider administrators when present", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page, operator);
  const mspRun = makeRun();
  mspRun.receipt.inputs.providerId = "prov-northwind";
  mspRun.receipt.inputs.administrators = providerAdmins;
  mspRun.checks[0] = {
    ruleId: "jumpcloud.admin-mfa",
    checkId: "jc-chk-admin-mfa",
    outcome: "failed",
    description: "One active provider administrator lacks MFA.",
  };
  mspRun.receipt.assessment.adminMfa = {
    ruleId: "jumpcloud.admin-mfa",
    ruleVersion: "jumpcloud.admin-mfa@1",
    outcome: "failed",
    coverage: "complete",
    coverageReasons: [],
    description: "One active provider administrator lacks MFA.",
  };
  mspRun.receipt.assessment.diskEncryptionDetail = {
    ...mspRun.receipt.assessment.diskEncryptionDetail!,
    inScope: 2,
    encrypted: 2,
    devices: [
      ...mspRun.receipt.assessment.diskEncryptionDetail!.devices,
      {
        systemId: "sys-linux-2",
        hostname: "northwind-linux-02",
        displayName: "Northwind Linux 02",
        serialNumber: "LNXJC002",
        os: "Ubuntu",
        osVersion: "24.04",
        platform: "linux",
        active: true,
        lastContact: "2026-12-06T08:25:00Z",
        fdeActive: true,
        keyPresent: null,
        collectionTime: "2026-12-06T08:20:00Z",
        standing: "encrypted",
        outcome: "passed",
        reason: "System Insights reports encrypted root volume.",
      },
    ],
  };
  const mspConnection = makeConnection({
    scopes: defaultScopes.map((scope) => ({ ...scope, granted: true })),
    connection: { ...makeConnection().connection!, providerId: "prov-northwind" },
    latestRun: mspRun,
  });

  await page.route(basePath, (route) => route.fulfill({ json: mspConnection }));
  await page.goto("/jumpcloud");

  const facts = page.getByRole("region", { name: "Connection" });
  await expect(facts).toContainText("Northwind Corp");
  await expect(facts).toContainText("EU");
  await expect(facts).toContainText("Every 24 hours");

  const testsRegion = page.getByRole("region", { name: "Tests" });
  for (const ruleId of [
    "jumpcloud.admin-mfa",
    "jumpcloud.users-mfa-configured",
    "jumpcloud.leavers-suspended",
    "jumpcloud.directory-insights-enabled",
    "jumpcloud.disk-encryption",
  ]) {
    await expect(testsRegion.locator(`a[href="/tests?rule=${ruleId}"]`)).toBeVisible();
  }
  for (const checkId of ["jc-chk-admin-mfa", "jc-chk-users-mfa", "jc-chk-leavers", "jc-chk-insights", "jc-chk-disk-encryption"]) {
    await expect(testsRegion.locator(`a[href="/evidence?check=${checkId}"]`)).toBeVisible();
  }
  await expect(testsRegion).toContainText("One active provider administrator lacks MFA.");

  const adminsRegion = page.getByRole("region", { name: "Administrators" });
  await expect(adminsRegion.getByRole("row")).toHaveCount(1 + providerAdmins.length);
  await expect(adminsRegion).toContainText("priya.shah@northwind.example");
  await expect(adminsRegion).toContainText("marcus.lee@northwind.example");
  await expect(adminsRegion).toContainText("sam.carter@northwind.example");
  await expect(adminsRegion).toContainText("adm-4");
  await expect(adminsRegion).toContainText("Enrolled");
  await expect(adminsRegion).toContainText("Not enrolled");
  await expect(adminsRegion).toContainText("Suspended");
  await expect(adminsRegion).toContainText("Not counted");
  await expect(adminsRegion).toContainText("Not reported");

  const computersRegion = page.getByRole("region", { name: "Managed computers" });
  await expect(computersRegion.locator('a[href="/tests?rule=jumpcloud.disk-encryption&tab=settings"]')).toBeVisible();
  await expect(computersRegion).toContainText("Northwind Mac 01");
  await expect(computersRegion).toContainText("Encrypted");
  const linuxRow = computersRegion.getByRole("row").filter({ hasText: "Northwind Linux 02" });
  await expect(linuxRow).toContainText("Not supported");
  await expect(linuxRow).not.toContainText("Not escrowed");
  await expect(linuxRow).not.toContainText("Not reported");

  const accessRegion = page.getByRole("region", { name: "Access" });
  await expect(accessRegion).toContainText("64d1f2a01234567890abcdef");
  await expect(accessRegion).toContainText("prov-northwind");
  await expect(accessRegion).toContainText("systems.readonly");
  await expect(accessRegion).toContainText("systeminsights.readonly");
  await expect(accessRegion.getByRole("list", { name: "JumpCloud access" }).getByRole("listitem")).toHaveCount(6);

  const results = await scanAccessibility(page, (axe) =>
    axe.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"]));
  expect(results.violations.map(({ id }) => id)).toEqual([]);
});

test("displays JumpCloud System Insights notices across blocking, info, and identity-only states, disk encryption standings, and decodes legacy 4-rule runs cleanly", async ({ page }) => {
  await mockSession(page, operator);

  // (1a) System Insights unlicensed blocking scope (out_of_licence) shows plain-language warning without HTTP 402 or raw enum codes.
  const sysInsightsBlockedRun = makeRun();
  sysInsightsBlockedRun.receipt.inputs.diskEncryptionError = "payment_required";
  sysInsightsBlockedRun.receipt.assessment.diskEncryption = {
    ...sysInsightsBlockedRun.receipt.assessment.diskEncryption!,
    outcome: "failed",
    coverage: "partial",
    coverageReasons: ["out_of_licence"],
  };
  sysInsightsBlockedRun.receipt.assessment.diskEncryptionDetail = {
    ...sysInsightsBlockedRun.receipt.assessment.diskEncryptionDetail!,
    outcome: "failed",
    coverage: "partial",
    coverageReasons: ["out_of_licence"],
    inScope: 3,
    encrypted: 0,
    notEncrypted: 1,
    keyNotEscrowed: 0,
    missingEncryptionReport: 0,
    missingFromRoster: 1,
    undecided: 1,
    devices: [
      {
        systemId: "sys-sleep",
        hostname: "sleeping-laptop",
        displayName: "Sleeping Laptop",
        serialNumber: "C02SLEEP01",
        os: "Mac OS X",
        osVersion: "15.1",
        platform: "macos",
        active: false,
        lastContact: "2026-12-06T08:00:00Z",
        fdeActive: false,
        keyPresent: true,
        collectionTime: null,
        standing: "not_encrypted",
        outcome: "failed",
        reason: "FDE disabled on sleeping laptop.",
      },
      {
        systemId: "sys-orphan",
        hostname: "orphan-win",
        displayName: null,
        serialNumber: null,
        os: "Windows",
        osVersion: "11",
        platform: "windows",
        active: null,
        lastContact: null,
        fdeActive: null,
        keyPresent: null,
        collectionTime: null,
        standing: "missing_from_roster",
        outcome: "failed",
        reason: "System Insights row missing from /api/systems.",
      },
      {
        systemId: "sys-linux",
        hostname: "ubuntu-eng-01",
        displayName: "Ubuntu Eng 01",
        serialNumber: "LNX001",
        os: "Ubuntu",
        osVersion: "24.04",
        platform: "linux",
        active: true,
        lastContact: "2026-12-06T08:00:00Z",
        fdeActive: true,
        keyPresent: false,
        collectionTime: null,
        standing: "undecided_state",
        outcome: "insufficient_evidence",
        reason: "System Insights is required to verify Linux disk encryption.",
      },
      {
        systemId: "sys-ios",
        hostname: "company-iphone",
        displayName: "Company iPhone",
        serialNumber: "IOS001",
        os: "iOS",
        osVersion: "18",
        platform: "ios",
        active: true,
        lastContact: "2026-12-06T08:00:00Z",
        fdeActive: null,
        keyPresent: null,
        collectionTime: null,
        standing: "out_of_scope",
        outcome: null,
        reason: "Non-computer device.",
      },
    ],
  };
  let state = makeConnection({ latestRun: sysInsightsBlockedRun });
  await page.route(basePath, (route) => route.fulfill({ json: state }));

  await page.goto("/jumpcloud");
  const blockedBanner = page.getByRole("status").filter({ hasText: /System Insights is not enabled/i });
  await expect(blockedBanner).toBeVisible();
  await expect(blockedBanner).toContainText(/undecided/i);
  await expect(page.getByText("payment_required")).toHaveCount(0);
  await expect(page.getByText(/HTTP 402/i)).toHaveCount(0);
  await expect(page.getByText("out_of_licence")).toHaveCount(0);

  const computers = page.getByRole("region", { name: "Managed computers" });
  await expect(computers).toContainText("Sleeping Laptop");
  await expect(computers).toContainText("Offline");
  await expect(computers).toContainText("Not encrypted");
  await expect(computers).toContainText("orphan-win");
  await expect(computers).toContainText("Missing from roster");
  await expect(computers).toContainText("Missing serial");
  await expect(computers).toContainText("Ubuntu Eng 01");
  await expect(computers).not.toContainText("Company iPhone");
  const linuxRow = computers.getByRole("row").filter({ hasText: "Ubuntu Eng 01" });
  await expect(linuxRow.getByRole("cell").nth(2)).toHaveText("Not supported");
  await expect(linuxRow.getByRole("cell").nth(2)).not.toContainText("Not escrowed");
  const sleepingRow = computers.getByRole("row").filter({ hasText: "Sleeping Laptop" });
  await expect(sleepingRow.getByRole("cell").nth(2)).toHaveText("Escrowed");

  // (1b) System Insights unlicensed on macOS/Windows fleet (no out_of_licence, inScope > 0) renders info banner cleanly.
  const sysInsightsInfoRun = makeRun();
  sysInsightsInfoRun.receipt.inputs.diskEncryptionError = "payment_required";
  sysInsightsInfoRun.receipt.inputs.bitlockerError = "payment_required";
  state = makeConnection({ latestRun: sysInsightsInfoRun });
  await page.goto("/jumpcloud");
  const infoBanner = page.getByRole("status").filter({ hasText: /System Insights is not enabled/i });
  await expect(infoBanner).toBeVisible();
  await expect(infoBanner).not.toContainText(/undecided/i);
  await expect(page.getByText(/HTTP 402/i)).toHaveCount(0);
  await expect(page.getByText("out_of_licence")).toHaveCount(0);

  // (1c) Identity-only JumpCloud org (inScope === 0, no out_of_licence) does NOT show a System Insights banner.
  const identityOnlyRun = makeRun();
  identityOnlyRun.receipt.inputs.diskEncryptionError = "payment_required";
  identityOnlyRun.receipt.inputs.bitlockerError = "payment_required";
  identityOnlyRun.receipt.assessment.diskEncryptionDetail = {
    ...identityOnlyRun.receipt.assessment.diskEncryptionDetail!,
    inScope: 0,
    encrypted: 0,
    devices: [],
  };
  state = makeConnection({ latestRun: identityOnlyRun });
  await page.goto("/jumpcloud");
  await expect(page.getByRole("status").filter({ hasText: /System Insights/i })).toHaveCount(0);

  // (2) Legacy pre-MDM 4-rule jumpcloud-receipt@1 without diskEncryption or diskEncryptionDetail.
  const legacyRun = makeRun();
  legacyRun.checks = legacyRun.checks.filter((c) => c.ruleId !== "jumpcloud.disk-encryption");
  delete legacyRun.receipt.assessment.diskEncryption;
  delete legacyRun.receipt.assessment.diskEncryptionDetail;
  state = makeConnection({ latestRun: legacyRun });
  await page.goto("/jumpcloud");

  await expect(page.getByRole("region", { name: "Managed computers" })).toHaveCount(0);
  const diskRow = page.getByRole("table", { name: "JumpCloud tests" }).getByRole("row").filter({ hasText: "Full-disk encryption" });
  await expect(diskRow).toContainText("Not run");
  await expect(diskRow).toContainText("Not run yet");

  // (3) Failed run (key_refused) omits Managed computers so 0 of 0 never appears beneath "Nothing was read".
  const refusedRun = makeRun({ complete: false, failure: "key_refused" });
  refusedRun.receipt.assessment.diskEncryptionDetail = {
    ...refusedRun.receipt.assessment.diskEncryptionDetail!,
    outcome: "insufficient_evidence",
    coverage: "unknown",
    coverageReasons: ["source_unavailable"],
    inScope: 0,
    encrypted: 0,
    devices: [],
    reason: "JumpCloud refused the API key.",
  };
  state = makeConnection({ health: "revoked", latestRun: refusedRun });
  await page.goto("/jumpcloud");

  await expect(page.getByRole("alert")).toContainText(/Nothing was read/i);
  await expect(page.getByRole("region", { name: "Managed computers" })).toHaveCount(0);
  await expect(page.getByText("0 of 0")).toHaveCount(0);
  await expect(page.getByText("No managed computers in scope in the latest run.")).toHaveCount(0);

  // (4) Unreadable systems listing (systemsError: scope_denied, 0 devices) omits 0 of 0 and shows the reason.
  const systemsDeniedRun = makeRun({ complete: false, failure: null });
  systemsDeniedRun.receipt.inputs.systemsError = "scope_denied";
  systemsDeniedRun.receipt.inputs.missingScopes = ["systems.readonly"];
  systemsDeniedRun.receipt.assessment.diskEncryptionDetail = {
    ...systemsDeniedRun.receipt.assessment.diskEncryptionDetail!,
    outcome: "insufficient_evidence",
    coverage: "unknown",
    coverageReasons: ["missing_permission"],
    inScope: 0,
    encrypted: 0,
    devices: [],
    reason: "JumpCloud denied systems.readonly when listing managed systems.",
  };
  state = makeConnection({
    health: "degraded",
    scopes: defaultScopes.map((scope) => ({
      ...scope,
      granted: scope.scope === "systems.readonly" ? false : true,
    })),
    latestRun: systemsDeniedRun,
  });
  await page.goto("/jumpcloud");

  const deniedRegion = page.getByRole("region", { name: "Managed computers" });
  await expect(deniedRegion).toBeVisible();
  await expect(deniedRegion).toContainText("JumpCloud denied systems.readonly when listing managed systems.");
  await expect(deniedRegion).not.toContainText("0 of 0");
  await expect(deniedRegion).not.toContainText("No managed computers in scope in the latest run.");
});

test("shows missing scope, HTTP 402 payment-required, and run failure notices without exposing raw API codes", async ({ page }) => {
  await mockSession(page, operator);
  let state = makeConnection({
    latestRun: (() => {
      const r = makeRun();
      r.receipt.inputs.missingScopes = ["users.readonly"];
      return r;
    })(),
    scopes: defaultScopes.map((scope) => ({
      ...scope,
      granted: scope.scope === "users.readonly" ? false : true,
    })),
  });
  await page.route(basePath, (route) => route.fulfill({ json: state }));

  await page.goto("/jumpcloud");
  const missingScopeBanner = page.getByRole("status").filter({ hasText: "users.readonly" });
  await expect(missingScopeBanner).toBeVisible();
  await expect(page.getByRole("list", { name: "JumpCloud access" }).getByRole("listitem").filter({ hasText: "users.readonly" })).toContainText("Missing");

  // Directory Insights out of licence (plain wording without HTTP 402 or raw enum codes).
  const outOfLicenceRun = makeRun();
  outOfLicenceRun.receipt.inputs.insightsError = "payment_required";
  state = makeConnection({ latestRun: outOfLicenceRun });
  await page.goto("/jumpcloud");
  const outOfLicenceBanner = page.getByRole("status").filter({ hasText: /Directory Insights is not enabled/i });
  await expect(outOfLicenceBanner).toBeVisible();
  await expect(page.getByText("payment_required")).toHaveCount(0);
  await expect(page.getByText(/HTTP 402/i)).toHaveCount(0);
  await expect(page.getByText("out_of_licence")).toHaveCount(0);

  // Run failure (refused key).
  state = makeConnection({
    health: "revoked",
    latestRun: makeRun({ complete: false, failure: "key_refused" }),
  });
  await page.goto("/jumpcloud");
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.getByText("key_refused")).toHaveCount(0);
});

test("shows Check-in age window not set banner and unset-setting state on the disk encryption test row", async ({ page }) => {
  await mockSession(page, operator);
  const unsetRun = makeRun({ complete: false, failure: null });
  unsetRun.checks = unsetRun.checks.map((check) => (
    check.ruleId === "jumpcloud.disk-encryption"
      ? {
        ...check,
        outcome: "insufficient_evidence",
        description: "Full-disk encryption of 1 managed computers in scope in Northwind Corp.",
      }
      : check
  ));
  unsetRun.receipt.assessment.diskEncryption = {
    ...unsetRun.receipt.assessment.diskEncryption!,
    outcome: "insufficient_evidence",
    coverage: "partial",
    coverageReasons: ["setting_not_set"],
    description: "Full-disk encryption of 1 managed computers in scope in Northwind Corp.",
  };
  unsetRun.receipt.assessment.diskEncryptionDetail = {
    ...unsetRun.receipt.assessment.diskEncryptionDetail!,
    outcome: "insufficient_evidence",
    coverage: "partial",
    coverageReasons: ["setting_not_set"],
    missingParameters: ["maxDaysSinceLastCheckin"],
    encrypted: 0,
    undecided: 1,
    reason: "Required operator parameter not set: maxDaysSinceLastCheckin.",
  };
  await page.route(basePath, (route) => route.fulfill({ json: makeConnection({ latestRun: unsetRun }) }));

  await page.goto("/jumpcloud");
  const settingBanner = page.getByRole("status").filter({ hasText: "Check-in age window not set" });
  await expect(settingBanner).toBeVisible();
  await expect(settingBanner.locator('a[href="/tests?rule=jumpcloud.disk-encryption&tab=settings"]')).toBeVisible();

  const diskRow = page.getByRole("table", { name: "JumpCloud tests" })
    .getByRole("row")
    .filter({ hasText: "Full-disk encryption" });
  const resultCell = diskRow.getByRole("cell").nth(1);
  await expect(resultCell).toContainText("Insufficient evidence");
  await expect(resultCell).toContainText("Check-in age window is not set");
});

test("verifies, updates preserving schedule, runs now, edits and disables schedule, and handles 409 and 404 conflicts", async ({ page }) => {
  await mockSession(page, operator);
  let state = makeConnection({
    connection: { ...makeConnection().connection!, schedule: null, nextRunAt: null },
    latestRun: null,
  });
  const postedSchedules: unknown[] = [];
  const postedConnects: unknown[] = [];
  let verifyAttempts = 0;
  let runAttempts = 0;

  await page.route(basePath, (route) => route.fulfill({ json: state }));
  await page.route("**/api/connectors/jumpcloud/verify", (route) => {
    verifyAttempts += 1;
    if (verifyAttempts === 1) {
      return route.fulfill({ status: 409, json: { error: "jumpcloud_api_key_refused" } });
    }
    return route.fulfill({ json: state });
  });
  await page.route("**/api/connectors/jumpcloud/runs", (route) => {
    runAttempts += 1;
    if (runAttempts === 1) {
      return route.fulfill({ status: 409, json: { error: "jumpcloud_run_in_progress" } });
    }
    state = makeConnection({
      connection: state.connection,
      latestRun: makeRun(),
    });
    return route.fulfill({ json: state });
  });
  await page.route("**/api/connectors/jumpcloud/schedule", (route) => {
    const body = route.request().postDataJSON() as { intervalHours: number; enabled: boolean };
    postedSchedules.push(body);
    state = makeConnection({
      connection: {
        ...state.connection!,
        schedule: { enabled: body.enabled, intervalHours: body.intervalHours },
        nextRunAt: body.enabled ? "2026-12-07T09:00:00Z" : null,
      },
      latestRun: state.latestRun,
    });
    return route.fulfill({ json: state });
  });
  await page.route("**/api/connectors/jumpcloud/connect", (route) => {
    const body = route.request().postDataJSON();
    postedConnects.push(body);
    state = makeConnection({
      connection: { ...state.connection!, providerId: "prov-updated" },
      latestRun: state.latestRun,
    });
    return route.fulfill({ json: state });
  });

  await page.goto("/jumpcloud");

  // Verify returns 409 on first attempt, 200 on second.
  await openActionsMenu(page);
  await page.getByRole("menuitem", { name: "Verify connection" }).click();
  await expect(notifications(page).getByText(/refused.*API key/i)).toBeVisible();
  await expect(notifications(page)).not.toContainText("jumpcloud_api_key_refused");
  await expect(page.getByText("jumpcloud_api_key_refused")).toHaveCount(0);
  await dismissToasts(page);
  await openActionsMenu(page);
  await page.getByRole("menuitem", { name: "Verify connection" }).click();
  await expect(notifications(page).getByText(/verified/i)).toBeVisible();
  await dismissToasts(page);

  // Run now handles 409 jumpcloud_run_in_progress, then succeeds on retry.
  await page.getByRole("button", { name: "Run now" }).click();
  await expect(notifications(page).getByText(/already in progress/i)).toBeVisible();
  await expect(notifications(page)).not.toContainText("jumpcloud_run_in_progress");
  await expect(page.getByText("jumpcloud_run_in_progress")).toHaveCount(0);
  await dismissToasts(page);
  await page.getByRole("button", { name: "Run now" }).click();
  await expect(page.getByRole("button", { name: "Run again" })).toBeVisible();

  // Enable schedule via dialog.
  await page.getByRole("button", { name: "Enable schedule" }).click();
  const dialog = page.getByRole("dialog", { name: "Enable schedule" });
  await dialog.getByLabel("Interval (hours)").fill("12");
  await dialog.getByRole("button", { name: "Enable schedule" }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Every 12 hours");

  // Update connection preserves active schedule (intervalHours: 12, enabled: true) so ON CONFLICT does not wipe it.
  await openActionsMenu(page);
  await page.getByRole("menuitem", { name: "Update connection" }).click();
  const updateDrawer = page.getByRole("dialog", { name: "Update JumpCloud connection" });
  await updateDrawer.getByLabel("Provider ID").fill("prov-updated");
  await updateDrawer.getByRole("button", { name: "Save connection" }).click();
  await expect(updateDrawer).toBeHidden();

  // Disable schedule via menu.
  await openActionsMenu(page);
  await page.getByRole("menuitem", { name: "Disable schedule" }).click();
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Off");

  expect(postedSchedules).toEqual([
    { intervalHours: 12, enabled: true },
    { intervalHours: 12, enabled: false },
  ]);
  expect(postedConnects).toEqual([
    { providerId: "prov-updated", intervalHours: 12, enabled: true },
  ]);
});

test("disconnects JumpCloud via its endpoint, keeps earlier results visible, and reconnects via inventory", async ({ page }) => {
  await mockSession(page, operator);
  let state = makeConnection();
  const calls: string[] = [];

  await page.route(basePath, (route) => route.fulfill({ json: state }));
  await page.route("**/api/connectors/jumpcloud/disconnect", (route) => {
    calls.push("POST /api/connectors/jumpcloud/disconnect");
    state = makeConnection({
      health: "not_configured",
      disconnected: true,
      connection: null,
      latestRun: makeRun(),
    });
    return route.fulfill({ json: state });
  });
  await page.route("**/api/connectors/inventory/jumpcloud/reconnect", (route) => {
    calls.push("POST /api/connectors/inventory/jumpcloud/reconnect");
    state = makeConnection({
      health: "not_configured",
      disconnected: false,
      connection: null,
      latestRun: makeRun(),
    });
    return route.fulfill({
      json: {
        access: operator,
        connector: {
          provider: "jumpcloud", collection: "connected", health: "unchecked", healthReason: null,
          resources: ["jumpcloud"], secretReference: { source: "file", reference: "/run/secrets/jumpcloud_api_key" },
          previousSecretReference: null, rotatedAt: null, disconnected: null,
          lastAttemptAt: null, lastCompleteRunAt: finishedAt, lastRunCoverage: "complete",
          nextRunAt: null, collectedResource: null, secretProblem: null,
          actions: { validate: false, changeScope: false, rotateSecret: false },
        },
      },
    });
  });

  await page.goto("/jumpcloud");
  await openActionsMenu(page);
  await page.getByRole("menuitem", { name: "Disconnect" }).click();
  const dialog = page.getByRole("alertdialog", { name: "Disconnect JumpCloud?" });
  await dialog.getByRole("button", { name: "Disconnect" }).click();
  await expect(dialog).toBeHidden();

  // Earlier results stay visible while Connect is disabled until reconnected.
  await expect(page.getByRole("button", { name: "Connect JumpCloud" })).toBeDisabled();
  await expect(page.getByRole("region", { name: "Tests" }).locator('a[href="/evidence?check=jc-chk-users-mfa"]')).toBeVisible();

  // Reconnect enables Connect JumpCloud again.
  await page.getByRole("button", { name: "Reconnect" }).click();
  await expect(page.getByRole("button", { name: "Connect JumpCloud" })).toBeEnabled();
  expect(calls).toEqual([
    "POST /api/connectors/jumpcloud/disconnect",
    "POST /api/connectors/inventory/jumpcloud/reconnect",
  ]);
});

test("enforces 401 sign-in expiry, 403 refusal, 404 disconnect-race handling, and role restrictions", async ({ page }) => {
  // Reviewer, tester, participant, public demo, and control owner never request /api/connectors/jumpcloud.
  for (const denied of [reviewer, tester, participant, controlOwner, demoOperator]) {
    await page.unrouteAll({ behavior: "wait" });
    await mockSession(page, denied);
    let reads = 0;
    await page.route(basePath, (route) => {
      reads += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });
    await page.goto("/jumpcloud");
    await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
    expect(reads, `${denied.role}:${denied.workspaceId}`).toBe(0);
  }

  // 404 on run refreshes back to disconnected/unconnected state without dropping the session.
  await page.unrouteAll({ behavior: "wait" });
  await mockSession(page, operator);
  let current = makeConnection();
  await page.route(basePath, (route) => route.fulfill({ json: current }));
  await page.route("**/api/connectors/jumpcloud/runs", (route) => {
    current = makeConnection({ health: "not_configured", connection: null, latestRun: null });
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await page.goto("/jumpcloud");
  await page.getByRole("button", { name: "Run again" }).click();
  await expect(page.getByRole("button", { name: "Connect JumpCloud" })).toBeVisible();

  // 401 session expiry drops back to the JumpCloud sign-in prompt.
  await page.unrouteAll({ behavior: "wait" });
  let sessionAlive = true;
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => sessionAlive
    ? route.fulfill({ json: operator })
    : route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
  await page.route(basePath, (route) => {
    sessionAlive = false;
    return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.goto("/jumpcloud");
  await expect(page.getByRole("heading", { level: 1, name: "Sign in to view the JumpCloud connection" })).toBeVisible();
});

test("handles 409 collection_paused across connect, verify, run, and disconnect, and confirms dirty-close discard on the connect drawer", async ({ page }) => {
  await mockSession(page, operator);
  const state = makeConnection();
  let connectAttempts = 0;

  await page.route(basePath, (route) => route.fulfill({ json: state }));
  await page.route("**/api/connectors/jumpcloud/verify", (route) =>
    route.fulfill({ status: 409, json: { error: "collection_paused" } }));
  await page.route("**/api/connectors/jumpcloud/runs", (route) =>
    route.fulfill({ status: 409, json: { error: "collection_paused" } }));
  await page.route("**/api/connectors/jumpcloud/connect", (route) => {
    connectAttempts += 1;
    return route.fulfill({ status: 409, json: { error: "collection_paused" } });
  });
  await page.route("**/api/connectors/jumpcloud/disconnect", (route) =>
    route.fulfill({ status: 409, json: { error: "collection_paused" } }));

  await page.goto("/jumpcloud");

  // Verify connection shows human-readable paused toast without raw code.
  await openActionsMenu(page);
  await page.getByRole("menuitem", { name: "Verify connection" }).click();
  await expect(notifications(page).getByText(/collection is paused/i)).toBeVisible();
  await expect(page.getByText("collection_paused")).toHaveCount(0);
  await dismissToasts(page);

  // Run again shows human-readable paused toast without raw code or generic failure retry.
  await page.getByRole("button", { name: "Run again" }).click();
  await expect(notifications(page).getByText(/collection is paused/i)).toBeVisible();
  await expect(notifications(page)).not.toContainText(/could not run/i);
  await expect(page.getByText("collection_paused")).toHaveCount(0);
  await dismissToasts(page);

  // Update connection shows paused alert inside the drawer and asks to discard dirty edits on cancel.
  await openActionsMenu(page);
  await page.getByRole("menuitem", { name: "Update connection" }).click();
  const drawer = page.getByRole("dialog", { name: "Update JumpCloud connection" });
  const drawerAlert = drawer.locator('[role="alert"]:not([data-astryx-modal-live-region])');
  await drawer.getByLabel("Provider ID").fill("prov-paused");
  await drawer.getByRole("button", { name: "Save connection" }).click();
  await expect(drawerAlert).toContainText(/collection is paused/i);
  await expect(drawer).not.toContainText("collection_paused");
  expect(connectAttempts).toBe(1);

  // Dirty close opens Discard changes?, Keep editing keeps typed input, Discard changes closes without saving.
  await drawer.getByRole("button", { name: "Cancel" }).click();
  const discardDialog = page.getByRole("alertdialog", { name: "Discard changes?" });
  await expect(discardDialog).toBeVisible();
  await discardDialog.getByRole("button", { name: "Keep editing" }).click();
  await expect(discardDialog).toBeHidden();
  await expect(drawer.getByLabel("Provider ID")).toHaveValue("prov-paused");

  await drawer.getByRole("button", { name: "Cancel" }).click();
  await expect(discardDialog).toBeVisible();
  await discardDialog.getByRole("button", { name: "Discard changes" }).click();
  await expect(drawer).toBeHidden();
  expect(connectAttempts).toBe(1);

  // Disconnect dialog stays open and explains collection is paused without raw code.
  await openActionsMenu(page);
  await page.getByRole("menuitem", { name: "Disconnect" }).click();
  const disconnectDialog = page.getByRole("alertdialog", { name: "Disconnect JumpCloud?" });
  await disconnectDialog.getByRole("button", { name: "Disconnect" }).click();
  await expect(disconnectDialog).toBeVisible();
  await expect(disconnectDialog).toContainText(/collection is paused/i);
  await expect(disconnectDialog).not.toContainText("collection_paused");
});

test("preserves typed organization and provider IDs when Update connection hits 409 connector_disconnected", async ({ page }) => {
  await mockSession(page, operator);
  let state = makeConnection({
    connection: {
      ...makeConnection().connection!,
      orgId: "org-1",
      sendOrgHeader: true,
      providerId: "prov-1",
    },
  });
  let reads = 0;

  await page.route(basePath, (route) => {
    reads += 1;
    return route.fulfill({ json: state });
  });
  await page.route("**/api/connectors/jumpcloud/connect", (route) => {
    state = makeConnection({
      health: "not_configured",
      disconnected: true,
      connection: null,
      latestRun: makeRun(),
    });
    return route.fulfill({ status: 409, json: { error: "connector_disconnected" } });
  });

  await page.goto("/jumpcloud");
  await openActionsMenu(page);
  await page.getByRole("menuitem", { name: "Update connection" }).click();
  const drawer = page.getByRole("dialog", { name: "Update JumpCloud connection" });
  await expect(drawer.getByLabel("Organization ID")).toHaveValue("org-1");
  await expect(drawer.getByLabel("Provider ID")).toHaveValue("prov-1");

  await drawer.getByLabel("Organization ID").fill("org-2");
  await drawer.getByLabel("Provider ID").fill("prov-2");
  const readsBeforeSubmit = reads;
  await drawer.getByRole("button", { name: "Save connection" }).click();

  // Conflict triggers refresh() reloading details = null, yet the open drawer keeps typed input intact.
  await expect.poll(() => reads).toBeGreaterThan(readsBeforeSubmit);
  const drawerAlert = drawer.locator('[role="alert"]:not([data-astryx-modal-live-region])');
  await expect(drawerAlert).toContainText(/disconnected/i);
  await expect(drawer).not.toContainText("connector_disconnected");
  await expect(drawer.getByLabel("Organization ID")).toHaveValue("org-2");
  await expect(drawer.getByLabel("Provider ID")).toHaveValue("prov-2");
});

test("suppresses stale run failure notices and disconnected copy when no connection is active or after a verified update", async ({ page }) => {
  await mockSession(page, operator);
  // (1) Reconnected via inventory (disconnected: false, connection: null) with a prior failed run.
  const priorFailedRun = makeRun({ complete: false, failure: "key_refused" });
  priorFailedRun.receipt.inputs.missingScopes = ["users.readonly"];
  priorFailedRun.receipt.inputs.insightsError = "payment_required";
  let state = makeConnection({
    health: "not_configured",
    disconnected: false,
    connection: null,
    latestRun: priorFailedRun,
  });
  await page.route(basePath, (route) => route.fulfill({ json: state }));

  const main = page.getByRole("main");
  await page.goto("/jumpcloud");
  await expect(page.getByRole("button", { name: "Connect JumpCloud" })).toBeEnabled();
  await expect(main.getByRole("alert")).toHaveCount(0);
  await expect(main.getByRole("status").filter({ hasText: /users\.readonly|Directory Insights is not enabled/i })).toHaveCount(0);
  const testsRegion = page.getByRole("region", { name: "Tests" });
  await expect(testsRegion).toBeVisible();
  await expect(testsRegion).not.toContainText(/after JumpCloud is disconnected/i);
  await expect(testsRegion).toContainText(/Connect JumpCloud/i);

  // (2) Operator fixes key file and updates connection (health: verified, connectedAt > latestRun.finishedAt).
  state = makeConnection({
    health: "verified",
    disconnected: false,
    connection: {
      ...makeConnection().connection!,
      connectedAt: "2026-12-06T11:00:00Z",
    },
    latestRun: makeRun({ complete: false, failure: "key_refused", finishedAt: "2026-12-06T09:00:00Z" }),
  });
  await page.goto("/jumpcloud");
  await expect(main.getByRole("alert")).toHaveCount(0);
  await expect(main.getByRole("status").filter({ hasText: /run again/i })).toBeVisible();
  await expect(main.getByText(/update the connection/i)).toHaveCount(0);
});

test("omits server environment variable names across connected mode, update drawer, and unreadable API key errors", async ({ page }) => {
  await mockSession(page, operator);
  const state = makeConnection({
    health: "revoked",
    latestRun: makeRun({ complete: false, failure: "key_unreadable" }),
  });
  await page.route(basePath, (route) => route.fulfill({ json: state }));
  await page.route("**/api/connectors/jumpcloud/connect", (route) =>
    route.fulfill({ status: 409, json: { error: "jumpcloud_api_key_unreadable" } }));

  await page.goto("/jumpcloud");
  const main = page.getByRole("main");
  await expect(main.getByRole("alert")).toBeVisible();
  await expect(main).not.toContainText(/OPEN_COMPLIANCE_[A-Z0-9_]+/);
  await expect(main).not.toContainText("key_unreadable");

  await openActionsMenu(page);
  await page.getByRole("menuitem", { name: "Update connection" }).click();
  const drawer = page.getByRole("dialog", { name: "Update JumpCloud connection" });
  await expect(drawer).toBeVisible();
  await expect(drawer).not.toContainText(/OPEN_COMPLIANCE_[A-Z0-9_]+/);

  await drawer.getByRole("button", { name: "Save connection" }).click();
  const drawerAlert = drawer.locator('[role="alert"]:not([data-astryx-modal-live-region])');
  await expect(drawerAlert).toBeVisible();
  await expect(drawer).not.toContainText(/OPEN_COMPLIANCE_[A-Z0-9_]+/);
  await expect(drawer).not.toContainText("jumpcloud_api_key_unreadable");
});
