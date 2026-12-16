import { expect, test, type Locator, type Page, type Route } from "@playwright/test";
import { connectorTables, openConnectorGroups } from "./support/connectorList";
import { navigationToggle } from "./support/workspaceNavigation";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { truncateMiddle } from "../src/ui/truncate";
import { scanAccessibility } from "./support/accessibility";
import { expectNotSetUp } from "./support/notSetUp";
import { dismissToasts, expectOneToastOnly } from "./support/toast";

type Connection = components["schemas"]["EntraConnection"];
type Evidence = components["schemas"]["EntraEvidence"];
type Account = components["schemas"]["EntraAccount"];
type Holder = components["schemas"]["EntraRoleHolder"];
type TestCatalog = components["schemas"]["TestCatalog"];
type TestCatalogEntry = components["schemas"]["TestCatalogEntry"];

const connectionPath = "**/api/connectors/entra";
const catalogPath = "**/api/test-catalog";
const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" } satisfies WorkspaceAccess;

const tenant = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
const readAt = "2026-12-04T06:00:00Z";

const permissions: Connection["permissions"] = [
  { permission: "RoleManagement.Read.Directory", unlocks: "Active directory role assignments and role names", licence: null },
  {
    permission: "RoleEligibilitySchedule.Read.Directory",
    unlocks: "Eligible role assignments through Privileged Identity Management",
    licence: "Microsoft Entra ID P2 or Microsoft Entra ID Governance",
  },
  { permission: "GroupMember.ReadBasic.All", unlocks: "Members of groups that hold a role", licence: null },
  { permission: "User.Read.All", unlocks: "Whether each account is enabled and whether it is a guest", licence: null },
  {
    permission: "AuditLog.Read.All",
    unlocks: "Registration details: MFA capable, MFA registered and the methods registered",
    licence: "Microsoft Entra ID P1 or P2",
  },
  {
    permission: "Policy.Read.All",
    unlocks: "Security defaults and Conditional Access policies, which say whether MFA is enforced",
    licence: "Microsoft Entra ID P1",
  },
];

function account(objectId: string, overrides: Partial<Account>): Account {
  return {
    objectId,
    displayName: null,
    userPrincipalName: null,
    enabled: true,
    roles: [],
    capability: "capable",
    registered: true,
    methods: [],
    enforcement: "enforced",
    enforcedBy: "conditional_access",
    policies: ["Require MFA for administrators"],
    outcome: "passed",
    excluded: null,
    accountObservedAt: readAt,
    rolesObservedAt: readAt,
    registrationObservedAt: "2026-12-03T18:30:00Z",
    enforcementObservedAt: readAt,
    ...overrides,
  };
}

const priya = account("11111111-aaaa-4aaa-8aaa-000000000001", {
  displayName: "Priya Shah",
  userPrincipalName: "priya.shah@northwind.example",
  roles: [{ role: "Global Administrator", held: "active", scope: "tenant" }],
});
const marcus = account("11111111-aaaa-4aaa-8aaa-000000000002", {
  displayName: "Marcus Lee",
  userPrincipalName: "marcus.lee@northwind.example",
  roles: [{ role: "Privileged Role Administrator", held: "active", scope: "tenant" }],
  capability: "registered_not_capable",
  outcome: "failed",
});
const elif = account("11111111-aaaa-4aaa-8aaa-000000000003", {
  displayName: "Elif Demir",
  userPrincipalName: "elif.demir@northwind.example",
  roles: [{ role: "User Administrator", held: "eligible", scope: "tenant" }],
  enforcedBy: "security_defaults",
  policies: [],
});
const hannah = account("11111111-aaaa-4aaa-8aaa-000000000004", {
  displayName: "Hannah Brooks",
  userPrincipalName: "hannah.brooks@northwind.example",
  enabled: false,
  roles: [{ role: "Helpdesk Administrator", held: "active", scope: "tenant" }],
  capability: "not_registered",
  registered: false,
  outcome: "excluded",
  excluded: "disabled",
});
const samir = account("11111111-aaaa-4aaa-8aaa-000000000005", {
  userPrincipalName: "samir.patel@northwind.example",
  roles: [{ role: "Security Administrator", held: "group", scope: "tenant" }],
  capability: "not_read",
  registered: null,
  outcome: "insufficient_evidence",
});

/** An account nothing was read for: neither a display name nor a sign-in name. */
const unreadAccount = account("11111111-aaaa-4aaa-8aaa-000000000006", {
  roles: [{ role: "Global Administrator", held: "active", scope: "tenant" }],
  capability: "not_read",
  registered: null,
  outcome: "insufficient_evidence",
});

/** A service principal Microsoft Graph returned without a name. */
const unnamedHolder: Holder = {
  objectId: "22222222-bbbb-4bbb-8bbb-000000000004",
  displayName: null,
  userPrincipalName: null,
  kind: "service_principal",
  roles: [{ role: "Application Administrator", held: "active", scope: "tenant" }],
  exclusion: null,
};

const guest: Holder = {
  objectId: "22222222-bbbb-4bbb-8bbb-000000000001",
  displayName: "Jordan Ellis",
  userPrincipalName: null,
  kind: "guest",
  roles: [{ role: "Security Reader", held: "active", scope: "tenant" }],
  exclusion: null,
};

const otherHolders: Holder[] = [
  guest,
  {
    objectId: "22222222-bbbb-4bbb-8bbb-000000000002",
    displayName: "Northwind Provisioning",
    userPrincipalName: null,
    kind: "service_principal",
    roles: [{ role: "User Administrator", held: "active", scope: "tenant" }],
    exclusion: null,
  },
  {
    objectId: "22222222-bbbb-4bbb-8bbb-000000000003",
    displayName: "Chloe Martin",
    userPrincipalName: null,
    kind: "not_selected",
    roles: [{ role: "Reports Reader", held: "group", scope: "tenant" }],
    exclusion: null,
  },
];

const evidence: Evidence = {
  capability: { satisfied: 2, total: 4 },
  enforcement: { satisfied: 4, total: 4 },
  securityDefaults: false,
  eligibleAssignments: "read",
  registrationDetails: "refused",
  conditionalAccess: "read",
  accounts: [priya, marcus, elif, hannah, samir],
  otherHolders,
  differences: [],
};

const configured: Connection = {
  access: operator,
  configured: true,
  test: { ruleId: "microsoft-entra-id-admin-mfa", title: "Administrator MFA" },
  permissions,
  registrationLagHours: 36,
  tenantId: tenant,
  clientId: "12345678-90ab-cdef-1234-567890abcdef",
  credentialSource: "client_secret",
  selectedAccounts: 5,
  roster: [],
  schedule: { enabled: true, intervalHours: 24 },
  health: "degraded",
  disconnected: false,
  lastRun: { startedAt: "2026-12-04T05:59:00Z", finishedAt: readAt, complete: false, coverage: "partial", signInFailure: null,
    requested: false, running: false },
  nextRunAt: "2026-12-05T06:00:00Z",
  result: {
    result: "failed",
    coverage: "partial",
    coverageReasons: ["missing_permission", "out_of_licence"],
    checkedAt: readAt,
    checkId: "check-microsoft-entra-id-admin-mfa-1",
    evidence,
  },
};

const notConfigured: Connection = {
  ...configured,
  configured: false,
  tenantId: null,
  clientId: null,
  credentialSource: null,
  selectedAccounts: 0,
  schedule: null,
  health: "not_configured",
  lastRun: null,
  nextRunAt: null,
  result: null,
};

/** The configured connection with the latest result's evidence changed. */
function withEvidence(overrides: Partial<Evidence>): Connection {
  return { ...configured, result: { ...configured.result!, evidence: { ...evidence, ...overrides } } };
}

const running: Connection = {
  ...configured,
  lastRun: { startedAt: "2026-12-05T06:00:00Z", finishedAt: null, complete: null, coverage: null, signInFailure: null,
    requested: true, running: true },
  nextRunAt: null,
};

async function mockSession(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
}

async function expectAccessible(page: Page) {
  const results = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(results.violations.map(({ id }) => id)).toEqual([]);
}

/** The sidebar from 1024 px; below that, the navigation drawer, opened. */
async function openNavigation(page: Page): Promise<Locator> {
  if ((page.viewportSize()?.width ?? 1440) >= 1024) {
    const sidebar = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    await expect(sidebar).toBeVisible();
    return sidebar;
  }
  await navigationToggle(page).click();
  const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });
  await expect(drawer).toBeVisible();
  return drawer;
}

async function openConnection(
  page: Page,
  connection: Connection,
  options?: { catalog?: TestCatalog | ((route: Route) => Promise<void> | void) },
) {
  await mockSession(page, operator);
  let reads = 0;
  let current = connection;
  await page.route(connectionPath, (route) => {
    reads += 1;
    return route.fulfill({ json: current });
  });
  await page.route(catalogPath, (route) => {
    if (typeof options?.catalog === "function") return options.catalog(route);
    return route.fulfill({ json: options?.catalog ?? { access: operator, entries: [], unknown: [] } });
  });
  await page.goto("/entra");
  await expect(page.getByRole("heading", { name: "Microsoft Entra ID", level: 1 })).toBeVisible();
  return {
    reads: () => reads,
    serve: (next: Connection) => {
      current = next;
    },
  };
}

const testsTable = (page: Page) => page.getByRole("table", { name: "Microsoft Entra ID tests" });

const accountsTable = (page: Page) => page.getByRole("table", { name: "Selected accounts" });
const holdersTable = (page: Page) => page.getByRole("table", { name: "Other role holders" });
const rowOf = (table: Locator, name: string) => table.getByRole("row").filter({ hasText: name });
/** Every Astryx banner on the page, whatever its status; the target class is stable across versions. */
const banners = (page: Page) => page.getByRole("main").locator(".astryx-banner-message");
/** The one refusal a 403 leaves in place of the screen. */
const roleRefusal = (page: Page) => page.getByRole("main").getByRole("alert").filter({
  has: page.getByRole("heading", { level: 2, name: "View unavailable" }),
});
const pageBanners = (page: Page) => page.getByRole("main").locator(".astryx-banner");
const permissionList = (page: Page) => page.getByRole("list", { name: "Microsoft Entra ID permissions" });
const permissionRow = (page: Page, permission: string) =>
  permissionList(page).getByRole("listitem").filter({ hasText: permission });
const attentionMark = '[data-status-form="attention"]';
const isNarrowScreen = (page: Page) => (page.viewportSize()?.width ?? 1440) < 640;
const section = (page: Page, name: string) => page.getByRole("region", { name, exact: true });
const connectionRegion = (page: Page) => section(page, "Connection");
const pageHeader = (page: Page) => page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) });
/** The facts of a region: one MetadataList is one `dl`, and each fact has one `dt`. */
async function factLabels(region: Locator) {
  await expect(region.locator("dl")).toHaveCount(1);
  return (await region.locator("dl dt").allInnerTexts()).map((label) => label.trim());
}
const menuItem = (page: Page, name: string) => page.getByRole("menuitem", { name, exact: true });
/** Opens the page header's connection actions menu. */
async function openConnectionMenu(page: Page) {
  await pageHeader(page).getByRole("button", { name: "Microsoft Entra ID connection actions", exact: true }).click();
}

test("an unconfigured connection says it is not set up and lists the permissions it would need", async ({ page }) => {
  const firstTestTitle = "Distinct single-test title";
  await openConnection(page, {
    ...notConfigured,
    test: { ...notConfigured.test, title: firstTestTitle },
  });
  const group = page.getByRole("group", { name: "Microsoft Entra ID" });
  await expectNotSetUp(group, { isOperator: true });
  await page.getByRole("button", { name: "Permissions it needs" }).click();
  const header = pageHeader(page);
  const breadcrumbs = header.getByRole("navigation", { name: "Page location", exact: true });
  await expect(breadcrumbs.getByRole("link", { name: "Connectors", exact: true })).toHaveAttribute("href", "/connectors");
  await expect(header).not.toContainText(firstTestTitle);
  await expect(header).not.toContainText("Administrator MFA");
  await expect(group).not.toContainText(firstTestTitle);
  await expect(group).not.toContainText("Administrator MFA");
  await expect(group).toContainText(/Microsoft Entra ID/i);
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
  await expect(group.getByRole("heading")).toHaveCount(0);
  const list = page.getByRole("list", { name: "Microsoft Entra ID permissions" });
  await expect(list.getByRole("listitem")).toHaveCount(6);
  await expect(list).toContainText("AuditLog.Read.All");
  await expect(page.getByRole("button", { name: /Run|Verify/ })).toHaveCount(0);
  await expectAccessible(page);
});

test("shows each selected account by name with its roles, capability and enforcement kept apart", { tag: "@narrow" }, async ({ page }) => {
  const { reads } = await openConnection(page, configured);
  const table = accountsTable(page);
  await expect(table.getByRole("row")).toHaveCount(6);
  // On a phone each account's facts are label and value pairs on one line, not labels over values.
  if ((page.viewportSize()?.width ?? 0) < 640) {
    const priya = rowOf(table, "Priya Shah");
    const label = await priya.getByText("MFA registered", { exact: true }).boundingBox();
    const value = await priya.getByText("Registered", { exact: true }).boundingBox();
    expect(Math.abs((label?.y ?? 0) - (value?.y ?? 99))).toBeLessThanOrEqual(4);
    expect(value?.x ?? 0).toBeGreaterThan((label?.x ?? 0) + (label?.width ?? 0));
  }

  // Capable and enforced: passed, with the Conditional Access policy that enforces it.
  const passed = rowOf(table, "Priya Shah");
  await expect(passed).toContainText("Global Administrator");
  await expect(passed).toContainText("Active");
  await expect(passed).toContainText("Capable");
  await expect(passed).toContainText("Enforced");
  await expect(passed).toContainText("Conditional Access: Require MFA for administrators");
  await expect(passed).toContainText("Passed");

  // Registered is weaker than capable, and it fails the account.
  const failed = rowOf(table, "Marcus Lee");
  await expect(failed).toContainText("Registered, not capable");
  await expect(failed).toContainText("Failed");

  // An eligible assignment through PIM counts as holding the role; security defaults enforce it.
  const eligible = rowOf(table, "Elif Demir");
  await expect(eligible).toContainText("User Administrator");
  await expect(eligible).toContainText("Eligible through PIM");
  await expect(eligible).toContainText("Security defaults");
  await expect(eligible).toContainText("Passed");

  // A disabled account is listed and left out of the outcome, as plain text and not as a badge.
  const disabled = rowOf(table, "Hannah Brooks");
  await expect(disabled).toContainText("Excluded: disabled");
  await expect(disabled.locator('[data-status-form="badge"]')).toHaveCount(0);
  await expect(disabled).not.toContainText(/Passed|Failed|Insufficient evidence/);

  // An account named only by its sign-in name is shown by it; a role held through a group says so.
  const unread = rowOf(table, "samir.patel@northwind.example");
  await expect(unread).toContainText("Security Administrator");
  await expect(unread).toContainText("Through a group");
  await expect(unread).toContainText("Not observed");
  await expect(unread).toContainText("Insufficient evidence");

  // Every fact says when it was read; the object ID is never the label.
  await expect(passed.locator("time").first()).toHaveAttribute("datetime", /^2026-12-0\dT/);
  await expect(table).not.toContainText(priya.objectId);
  expect(reads()).toBe(1);
  await expectAccessible(page);
});

test("the result keeps the outcome, coverage and the two MFA counts as separate facts", async ({ page }) => {
  await openConnection(page, configured);
  const tests = section(page, "Tests");
  await expect(tests.getByRole("link", { name: "Administrator MFA" }))
    .toHaveAttribute("href", "/tests?rule=microsoft-entra-id-admin-mfa");
  await expect(tests).toContainText("Failed");
  await expect(tests).toContainText("Partly covered");
  await expect(tests).toContainText("A permission is missing");
  await expect(tests).toContainText("Outside the provider licence");
  await expect(tests.locator("time").first()).toHaveAttribute("datetime", readAt);
  await expect(tests.getByRole("link", { name: "Open check" })).toHaveAttribute("href", /\/evidence\?.*check=/);

  const accounts = section(page, "Selected accounts");
  await expect(accounts).toContainText(/MFA capable\s*2 of 4 accounts/);
  await expect(accounts).toContainText(/MFA enforced\s*4 of 4 accounts/);
  // Registration details can be a day and a half old, and the screen says how old.
  await expect(accounts).toContainText("up to 36 hours");
  // No digest, no raw date, no percentage in the body.
  const text = await tests.innerText();
  expect(text).not.toContain("check-microsoft-entra-id-admin-mfa-1");
  expect(text).not.toMatch(/\d{4}-\d{2}-\d{2}T|%/);
});

test("a read the tenant refused is marked on its own permission, with one banner, and is not a failure", async ({ page }) => {
  const { serve } = await openConnection(page, configured);
  const tests = section(page, "Tests");
  const refusals: { permission: string; licence: string; overrides: Partial<Evidence> }[] = [
    { permission: "RoleEligibilitySchedule.Read.Directory", licence: "Microsoft Entra ID P2 or Microsoft Entra ID Governance",
      overrides: { registrationDetails: "read", eligibleAssignments: "refused" } },
    { permission: "AuditLog.Read.All", licence: "Microsoft Entra ID P1 or P2", overrides: { registrationDetails: "refused" } },
    { permission: "Policy.Read.All", licence: "Microsoft Entra ID P1",
      overrides: { registrationDetails: "read", conditionalAccess: "refused" } },
  ];
  // The default connection has registration details refused; the other two reads are marked only when they are refused.
  for (const refusal of refusals) {
    serve(withEvidence(refusal.overrides));
    await page.reload();
    const row = permissionRow(page, refusal.permission);
    await expect(row.locator(attentionMark)).toHaveCount(1);
    await expect(row).toContainText(refusal.licence);
    // Only that permission is marked: the other reads were answered.
    await expect(permissionList(page).locator(attentionMark)).toHaveCount(1);
    // One banner for the page, however many reads were not observed; a refusal is never a failure and never an alert.
    await expect(banners(page)).toHaveCount(1);
    await expect(tests.getByRole("alert")).toHaveCount(0);
  }
  // Every read refused still shows one banner, with one mark on each of the three permissions.
  serve(withEvidence({ eligibleAssignments: "refused", registrationDetails: "refused", conditionalAccess: "refused" }));
  await page.reload();
  await expect(permissionList(page).locator(attentionMark)).toHaveCount(3);
  await expect(banners(page)).toHaveCount(1);
  // A read that failed for another reason is marked on the same permission but not said as a refusal.
  serve(withEvidence({ registrationDetails: "refused" }));
  await page.reload();
  const refused = permissionRow(page, "AuditLog.Read.All").locator(attentionMark);
  await expect(refused).toHaveCount(1);
  const refusedText = await refused.innerText();
  serve(withEvidence({ registrationDetails: "unread" }));
  await page.reload();
  const unread = permissionRow(page, "AuditLog.Read.All").locator(attentionMark);
  await expect(unread).toHaveCount(1);
  expect(await unread.innerText()).not.toBe(refusedText);
  await expect(banners(page)).toHaveCount(1);
  // Nothing refused: no banner and no mark.
  serve(withEvidence({ registrationDetails: "read" }));
  await page.reload();
  await expect(accountsTable(page)).toBeVisible();
  await expect(banners(page)).toHaveCount(0);
  await expect(permissionList(page).locator(attentionMark)).toHaveCount(0);
});

test("a run that read nothing from Microsoft Graph shows one banner and marks no single read", async ({ page }) => {
  const noRun = (health: Connection["health"]): Connection => ({
    ...configured,
    health,
    result: {
      ...configured.result!,
      result: "insufficient_evidence",
      coverage: "unknown",
      coverageReasons: [],
      evidence: {
        ...evidence,
        capability: { satisfied: 0, total: 0 },
        enforcement: { satisfied: 0, total: 0 },
        securityDefaults: null,
        eligibleAssignments: "unread",
        registrationDetails: "unread",
        conditionalAccess: "unread",
        accounts: [unreadAccount],
        otherHolders: [],
      },
    },
  });
  const { serve } = await openConnection(page, noRun("degraded"));
  // The credential file could not be read or the token endpoint was down, and then Microsoft refused the credential.
  for (const health of ["degraded", "revoked"] as const) {
    serve(noRun(health));
    await page.reload();
    await expect(accountsTable(page)).toBeVisible();
    await expect(banners(page)).toHaveCount(1);
    // Nothing was read, so no one read is blamed: the Permissions list carries no mark.
    await expect(permissionList(page).locator(attentionMark)).toHaveCount(0);
    await expect(page.getByRole("main").getByRole("alert")).toHaveCount(0);
  }
});

const nothingRead = (signInFailure: NonNullable<Connection["lastRun"]>["signInFailure"]): Connection => ({
  ...configured,
  health: "degraded",
  lastRun: { ...configured.lastRun!, coverage: "unknown", signInFailure },
  result: {
    ...configured.result!,
    result: "insufficient_evidence",
    coverage: "unknown",
    coverageReasons: [],
    evidence: { ...evidence, accounts: [unreadAccount], otherHolders: [] },
  },
});

test("a certificate whose key is not RSA is its own reason, not an unreadable credential file", async ({ page }) => {
  const { serve } = await openConnection(page, nothingRead("unreadable"));
  const banner = async () => {
    await expect(banners(page)).toHaveCount(1);
    return banners(page).first().innerText();
  };
  const unreadable = await banner();
  serve(nothingRead("not_rsa_key"));
  await page.reload();
  await expect(accountsTable(page)).toBeVisible();
  const notRsa = await banner();
  expect(notRsa).not.toBe(unreadable);
  serve(nothingRead("unavailable"));
  await page.reload();
  await expect(accountsTable(page)).toBeVisible();
  expect(new Set([unreadable, notRsa, await banner()]).size).toBe(3);
});

/** The status a fact of a region shows, without its detail. */
async function statusOf(region: Locator, label: string) {
  const labels = await factLabels(region);
  const mark = region.locator("dl dd").nth(labels.indexOf(label)).locator("[data-status-form]").first();
  return (await mark.innerText()).split("·")[0]?.trim();
}

test("the latest run's coverage is the coverage of the check it stored", async ({ page }) => {
  const { serve } = await openConnection(page, nothingRead("unavailable"));
  const testCoverage = async () => {
    const mark = section(page, "Tests").locator('[data-status-form]:not([data-status-form="badge"])').first();
    return (await mark.innerText()).split("·")[0]?.trim();
  };
  // Nothing was read: the latest run is not assessed, as the result is, never partly covered.
  await expect(accountsTable(page)).toBeVisible();
  const notAssessed = await testCoverage();
  expect(await statusOf(connectionRegion(page), "Latest run")).toBe(notAssessed);
  // A partial run reads as the partial result does.
  serve(configured);
  await page.reload();
  await expect(accountsTable(page)).toBeVisible();
  expect(await statusOf(connectionRegion(page), "Latest run")).toBe(await testCoverage());
  // A run that stored no check assessed nothing, whatever an earlier result says.
  serve({ ...configured, lastRun: { ...configured.lastRun!, complete: true, coverage: null } });
  await page.reload();
  await expect(accountsTable(page)).toBeVisible();
  expect(await statusOf(connectionRegion(page), "Latest run")).toBe(notAssessed);
});

test("a role scoped to part of the directory is named as scoped on the account's row", async ({ page }) => {
  const tenantWide = account("11111111-aaaa-4aaa-8aaa-0000000000b1", {
    displayName: "Tess Tenant",
    roles: [{ role: "User Administrator", held: "active", scope: "tenant" }],
  });
  const scoped = (id: string, displayName: string, scope: "administrative_unit" | "object") => account(id, {
    displayName,
    roles: [{ role: "User Administrator", held: "active", scope }],
    enforcement: "not_enforced",
    enforcedBy: null,
    policies: [],
    outcome: "failed",
  });
  await openConnection(page, withEvidence({
    accounts: [tenantWide, scoped("11111111-aaaa-4aaa-8aaa-0000000000b2", "Una Unit", "administrative_unit"),
      scoped("11111111-aaaa-4aaa-8aaa-0000000000b3", "Obi Object", "object")],
  }));
  const table = accountsTable(page);
  const rolesOf = async (name: string) => {
    const row = rowOf(table, name);
    const text = await row.getByRole("listitem").first().innerText();
    return text.split("\n").map((line) => line.trim()).filter(Boolean);
  };
  const tess = await rolesOf("Tess Tenant");
  const unit = await rolesOf("Una Unit");
  const object = await rolesOf("Obi Object");
  // The same role, held the same way: each scope reads differently, and a tenant-wide role says no more.
  expect(unit[0]).toBe(tess[0]);
  expect(new Set([tess.join(" / "), unit.join(" / "), object.join(" / ")]).size).toBe(3);
  expect(unit.join(" ").length).toBeGreaterThan(tess.join(" ").length);
  await expectAccessible(page);
});

test("a disconnected connector keeps the page to its one banner, and its refused reads stay marked", async ({ page }) => {
  await openConnection(page, {
    ...withEvidence({ eligibleAssignments: "refused", conditionalAccess: "refused" }),
    disconnected: true,
    nextRunAt: null,
  });
  await expect(accountsTable(page)).toBeVisible();
  await expect(banners(page)).toHaveCount(1);
  await expect(page.getByRole("main").getByRole("link", { name: "Open Connectors" })).toHaveAttribute("href", "/connectors");
  await expect(permissionList(page).locator(attentionMark)).toHaveCount(3);
});

test("an enforcement that is not determined names the policy that leaves it open", async ({ page }) => {
  const open = account(priya.objectId, {
    ...priya,
    enforcement: "not_determined",
    enforcedBy: null,
    policies: ["Admins outside trusted locations"],
    outcome: "insufficient_evidence",
  });
  await openConnection(page, withEvidence({ accounts: [open] }));
  const row = rowOf(accountsTable(page), "Priya Shah");
  await expect(row).toContainText("Conditional Access leaves it open: Admins outside trusted locations");
  await expect(row).toContainText("Insufficient evidence");
});

test("guests, service principals and unselected accounts are listed apart and not evaluated", async ({ page }) => {
  await openConnection(page, configured);
  const table = holdersTable(page);
  await expect(table.getByRole("row")).toHaveCount(4);
  await expect(rowOf(table, "Jordan Ellis")).toContainText("Guest account");
  await expect(rowOf(table, "Jordan Ellis")).toContainText("Security Reader");
  await expect(rowOf(table, "Northwind Provisioning")).toContainText("Service principal");
  await expect(rowOf(table, "Chloe Martin")).toContainText("Account not selected");
  await expect(rowOf(table, "Chloe Martin")).toContainText("Through a group");
  // Nothing evaluated about them: no outcome in the holders table.
  await expect(table.locator('[data-status-form="badge"]')).toHaveCount(0);
  await expect(accountsTable(page)).not.toContainText("Jordan Ellis");
});

test("lists every permission with the fact it unlocks and the licence it needs", async ({ page }) => {
  await openConnection(page, configured);
  const list = page.getByRole("list", { name: "Microsoft Entra ID permissions" });
  await expect(list.getByRole("listitem")).toHaveCount(6);
  const eligible = list.getByRole("listitem").filter({ hasText: "RoleEligibilitySchedule.Read.Directory" });
  await expect(eligible).toContainText("Eligible role assignments through Privileged Identity Management");
  await expect(eligible).toContainText("Microsoft Entra ID P2 or Microsoft Entra ID Governance");
  await expect(list.getByRole("listitem").filter({ hasText: "User.Read.All" })).toContainText("No licence needed");
  await expect(list.getByRole("listitem").filter({ hasText: "Policy.Read.All" })).toContainText("Microsoft Entra ID P1");
});

test("shows the connection health in the header and the facts in the strip and Access section", async ({ page }) => {
  await openConnection(page, configured);
  await expect(pageHeader(page).locator('[data-status-tone="warning"]').first()).toContainText("Needs attention");
  const connection = connectionRegion(page);
  await expect(connection.getByRole("button", { name: "Copy tenant ID" })).toBeVisible();
  await expect(connection).toContainText("Every 24 hours");
  await expect(connection.locator("time").first()).toHaveAttribute("datetime", readAt);
  await expect(connection.locator('[data-status-form="attention"]')).toHaveCount(1);
  const access = section(page, "Access");
  await expect(access).toContainText("Client secret file");
  await expect(access.getByRole("button", { name: "Copy application client ID" })).toBeVisible();
});

test("every region's facts are one list of at most five", async ({ page }) => {
  await openConnection(page, configured);
  expect(await factLabels(connectionRegion(page))).toEqual([
    "Tenant", "Schedule", "Latest run", "Next run",
  ]);
  expect(await factLabels(section(page, "Selected accounts"))).toEqual(["MFA capable", "MFA enforced"]);
  expect(await factLabels(section(page, "Access"))).toEqual(["Application", "Signs in with"]);
  const counts = await page.getByRole("main").locator("dl").evaluateAll((lists) =>
    lists.map((list) => list.querySelectorAll("dt").length));
  expect(counts).toHaveLength(3);
  for (const count of counts) expect(count).toBeLessThanOrEqual(5);
});

test("has no primary action and runs again from the page header", async ({ page }) => {
  const { reads, serve } = await openConnection(page, configured);
  let started = 0;
  await page.route("**/api/connectors/entra/runs", (route) => {
    started += 1;
    expect(route.request().method()).toBe("POST");
    serve(running);
    return route.fulfill({ status: 202, json: { access: operator, runId: "7" } });
  });
  const header = pageHeader(page);
  const run = header.getByRole("button", { name: "Run again" });
  await expect(run).toBeVisible();
  await run.click();
  await expect(page.getByLabel("Notifications").getByText("Run started.")).toBeVisible();
  expect(started).toBe(1);
  await expect(connectionRegion(page)).toContainText("Running since");
  await expect(header.getByRole("button", { name: "Run again" })).toBeDisabled();
  expect(reads()).toBe(2);
});

test("a first run starts from Run now and records the result", async ({ page }) => {
  const { serve } = await openConnection(page, { ...configured, health: "configured", lastRun: null, result: null });
  await expect(section(page, "Tests")).toContainText("Not run");
  await expect(connectionRegion(page)).toContainText("No run yet");
  await expect(accountsTable(page)).toHaveCount(0);
  let started = 0;
  await page.route("**/api/connectors/entra/runs", (route) => {
    started += 1;
    serve({ ...configured, result: null, lastRun: { ...running.lastRun!, startedAt: "2026-12-05T06:00:00Z" } });
    return route.fulfill({ status: 202, json: { access: operator, runId: "1" } });
  });
  await pageHeader(page).getByRole("button", { name: "Run now" }).click();
  await expect(page.getByLabel("Notifications").getByText("Run started.")).toBeVisible();
  expect(started).toBe(1);
  await expect(section(page, "Tests")).toContainText("Run in progress");
  await expect(pageHeader(page).getByRole("button", { name: "Run again" })).toBeDisabled();
});

test("a run already in progress says so, and the connection is read again", async ({ page }) => {
  const { reads, serve } = await openConnection(page, configured);
  let attempts = 0;
  await page.route("**/api/connectors/entra/runs", (route) => {
    attempts += 1;
    serve(running);
    return route.fulfill({ status: 409, json: { error: "entra_run_in_progress" } });
  });
  await pageHeader(page).getByRole("button", { name: "Run again" }).click();
  await expect(page.getByLabel("Notifications").getByText("A run is already in progress.")).toBeVisible();
  expect(attempts).toBe(1);
  await expect(connectionRegion(page)).toContainText("Running since");
  await expect(pageHeader(page).getByRole("button", { name: "Run again" })).toBeDisabled();
  expect(reads()).toBe(2);
});

test("a run that is under way when the screen opens keeps the earlier result and cannot be started again", async ({ page }) => {
  await openConnection(page, running);
  await expect(connectionRegion(page)).toContainText("Running since");
  await expect(pageHeader(page).getByRole("button", { name: "Run again" })).toBeDisabled();
  await expect(rowOf(accountsTable(page), "Priya Shah")).toBeVisible();
});

test("a disconnected connector says the schedule stopped and cannot run", async ({ page }) => {
  await openConnection(page, { ...configured, schedule: null, disconnected: true, nextRunAt: null });
  await expect(page.getByRole("main").getByText("Microsoft Entra ID is disconnected", { exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Open Connectors" })).toHaveAttribute("href", "/connectors");
  await expect(pageHeader(page).getByRole("button", { name: "Run again" })).toBeDisabled();
  await expect(pageHeader(page).getByRole("button", { name: "Enable schedule" })).toBeDisabled();
  await expect(connectionRegion(page)).toContainText("Stopped");
  await expectAccessible(page);
});

test("an operator enables the schedule from a day's interval, edits it and disables it, all through the shared header menu and dialog", async ({ page }) => {
  const { reads } = await openConnection(page, { ...configured, schedule: null, nextRunAt: null });
  const saved: unknown[] = [];
  await page.route("**/api/connectors/entra/schedule", (route) => {
    expect(route.request().method()).toBe("PUT");
    const body = route.request().postDataJSON() as { enabled: boolean; intervalHours: number };
    saved.push(body);
    return route.fulfill({ json: {
      ...configured,
      schedule: body,
      nextRunAt: body.enabled ? "2026-12-05T06:00:00Z" : null,
    } });
  });
  const facts = connectionRegion(page);
  const header = pageHeader(page);
  await expect(facts).toContainText("Off");
  // Turned off, Enable schedule is a visible secondary action in the header, and the menu has links out and Disconnect.
  await openConnectionMenu(page);
  await expect(menuItem(page, "Edit schedule")).toHaveCount(0);
  await expect(menuItem(page, "Disable schedule")).toHaveCount(0);
  await page.keyboard.press("Escape");

  const enable = header.getByRole("button", { name: "Enable schedule" });
  await expect(enable).toBeVisible();
  await enable.click();
  const dialog = page.getByRole("dialog", { name: "Enable schedule" });
  await expect(dialog.getByLabel("Interval (hours)")).toHaveValue("24");
  await expect(dialog.getByRole("textbox")).toHaveCount(1);
  await expectAccessible(page);
  await dialog.getByRole("button", { name: "Enable schedule" }).click();
  await expect(dialog).toBeHidden();
  await expect(facts).toContainText("Every 24 hours");

  // Turned on, Edit schedule and Disable schedule move into the header menu.
  await expect(header.getByRole("button", { name: /^(Edit|Disable|Enable) schedule$/ })).toHaveCount(0);
  await openConnectionMenu(page);
  await menuItem(page, "Edit schedule").click();
  const edit = page.getByRole("dialog", { name: "Edit schedule" });
  await expect(edit.getByRole("textbox")).toHaveCount(1);
  await expect(edit.getByLabel("Interval (hours)")).toHaveValue("24");
  for (const invalid of ["0", "169", "1.5", ""]) {
    await edit.getByLabel("Interval (hours)").fill(invalid);
    await expect(edit.getByRole("button", { name: "Save schedule" })).toBeDisabled();
  }
  await edit.getByLabel("Interval (hours)").fill("12");
  await edit.getByRole("button", { name: "Save schedule" }).click();
  await expect(edit).toBeHidden();
  await expect(facts).toContainText("Every 12 hours");

  await openConnectionMenu(page);
  await menuItem(page, "Disable schedule").click();
  await expect(facts).toContainText("Off");
  await expect(header.getByRole("button", { name: "Enable schedule" })).toBeVisible();
  expect(saved).toEqual([
    { enabled: true, intervalHours: 24 },
    { enabled: true, intervalHours: 12 },
    { enabled: false, intervalHours: 12 },
  ]);
  // The saved connection comes back with each change; nothing is read again.
  expect(reads()).toBe(1);
});

test("shows whether each account is registered for MFA beside whether it is capable, with the methods registered", { tag: ["@narrow", "@webkit"] }, async ({ page }) => {
  const strong = account("11111111-aaaa-4aaa-8aaa-0000000000a1", {
    displayName: "Ada Strong",
    capability: "capable",
    registered: true,
    methods: ["fido2", "microsoftAuthenticatorPush"],
  });
  const weak = account("11111111-aaaa-4aaa-8aaa-0000000000a2", {
    displayName: "Wes Weak",
    capability: "registered_not_capable",
    registered: true,
    methods: ["email"],
    outcome: "failed",
  });
  const none = account("11111111-aaaa-4aaa-8aaa-0000000000a3", {
    displayName: "Nora None",
    capability: "not_registered",
    registered: false,
    outcome: "failed",
  });
  const unseen = account("11111111-aaaa-4aaa-8aaa-0000000000a4", {
    displayName: "Una Unseen",
    capability: "not_read",
    registered: null,
    outcome: "insufficient_evidence",
  });
  await openConnection(page, withEvidence({ accounts: [strong, weak, none, unseen] }));
  const table = accountsTable(page);
  await expect(table.getByRole("row")).toHaveCount(5);
  // The methods Microsoft lists are shown for the account that registered them, and for no other.
  await expect(rowOf(table, "Ada Strong")).toContainText("fido2");
  await expect(rowOf(table, "Ada Strong")).toContainText("microsoftAuthenticatorPush");
  await expect(rowOf(table, "Wes Weak")).toContainText("email");
  await expect(rowOf(table, "Nora None")).not.toContainText(/fido2|email|microsoftAuthenticatorPush/);
  await expect(rowOf(table, "Una Unseen")).not.toContainText(/fido2|email|microsoftAuthenticatorPush/);
  if (isNarrowScreen(page)) {
    // Stacked in one cell, the registration is its own captioned fact beside capability.
    for (const name of ["Ada Strong", "Wes Weak", "Nora None", "Una Unseen"]) {
      await expect(rowOf(table, name).getByText("MFA registered", { exact: true })).toHaveCount(1);
    }
    return;
  }
  // From 640 px it is the line under capability, in the MFA capable column.
  const headers = await table.getByRole("columnheader").allInnerTexts();
  const capable = headers.indexOf("MFA capable");
  expect(capable).toBeGreaterThanOrEqual(0);
  const lines = async (name: string) =>
    (await rowOf(table, name).getByRole("cell").nth(capable).innerText()).split("\n").map((line) => line.trim()).filter(Boolean);
  const registration = async (name: string) => (await lines(name))[1]?.split(" · ")[0];
  // A capable account is shown as registered too, as is a registered one that is not capable.
  const ada = await registration("Ada Strong");
  expect(await registration("Wes Weak")).toBe(ada);
  // Where capability already says it, the cell never says the same thing twice.
  for (const name of ["Ada Strong", "Wes Weak", "Nora None", "Una Unseen"]) {
    const cell = await lines(name);
    expect(new Set(cell).size, `${name}: ${cell.join(" / ")}`).toBe(cell.length);
  }
});

test("from 640 px every column of the accounts table, Outcome last, fits inside the table", { tag: "@webkit" }, async ({ page }) => {
  test.skip(isNarrowScreen(page), "Below 640 px the table is one stacked column");
  // A tablet is the narrowest screen that shows the columns.
  await page.setViewportSize({ width: 768, height: 1024 });
  await openConnection(page, configured);
  const table = accountsTable(page);
  await expect(table).toBeVisible();
  // The page clips a table wider than its column, so the last header must end inside the screen.
  const outcome = await table.getByRole("columnheader", { name: "Outcome", exact: true }).boundingBox();
  expect(outcome).not.toBeNull();
  expect(outcome!.x + outcome!.width).toBeLessThanOrEqual(768);
  // A status never truncates: the longest result, insufficient evidence, reads in full.
  const column = (await table.getByRole("columnheader").allInnerTexts()).indexOf("Outcome");
  const cell = rowOf(table, "samir.patel").getByRole("cell").nth(column);
  await expect(cell).not.toBeEmpty();
  const clipped = await cell.evaluate((root) => [...root.querySelectorAll("*")]
    .filter((element) => element.children.length === 0 && element.textContent?.trim()
      && element.scrollWidth > element.clientWidth + 1).length);
  expect(clipped).toBe(0);
});

test("a Disable schedule that fails says so in an error toast and leaves the schedule on", async ({ page }) => {
  await openConnection(page, configured);
  let attempts = 0;
  await page.route("**/api/connectors/entra/schedule", (route) => {
    attempts += 1;
    return route.fulfill({ status: 500, json: { error: "internal_error" } });
  });
  const facts = connectionRegion(page);
  await openConnectionMenu(page);
  await menuItem(page, "Disable schedule").click();
  await expectOneToastOnly(page);
  expect(attempts).toBe(1);
  // No form is open to show it, the schedule is still on, and the menu item is usable again.
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(facts).toContainText("Every 24 hours");
  await dismissToasts(page);
  await openConnectionMenu(page);
  await expect(menuItem(page, "Disable schedule")).toBeEnabled();
});

test("a schedule that is on cannot be edited while the connector is disconnected, but can still be turned off", async ({ page }) => {
  await openConnection(page, { ...configured, disconnected: true, nextRunAt: null });
  const saved: unknown[] = [];
  await page.route("**/api/connectors/entra/schedule", (route) => {
    const body = route.request().postDataJSON() as { enabled: boolean; intervalHours: number };
    saved.push(body);
    return route.fulfill({ json: { ...configured, disconnected: true, schedule: body, nextRunAt: null } });
  });
  await openConnectionMenu(page);
  await expect(menuItem(page, "Edit schedule")).toBeDisabled();
  await expect(menuItem(page, "Disable schedule")).toBeEnabled();
  await menuItem(page, "Disable schedule").click();
  await expect(connectionRegion(page)).toContainText("Off");
  expect(saved).toEqual([{ enabled: false, intervalHours: 24 }]);
});

test("object IDs are plain secondary text in both tables, never a copy chip", async ({ page }) => {
  await openConnection(page, configured);
  for (const table of [accountsTable(page), holdersTable(page)]) {
    await expect(table).toBeVisible();
    await expect(table.getByRole("button", { name: /^Copy/ })).toHaveCount(0);
    await expect(table.locator("code")).toHaveCount(0);
  }
  await expect(page.getByRole("button", { name: "Copy object ID" })).toHaveCount(0);
  // The ID is still there to tell two accounts with one name apart, shortened, and it is never the label.
  const row = rowOf(accountsTable(page), "Priya Shah");
  await expect(row).toContainText(truncateMiddle(priya.objectId));
  await expect(row).not.toContainText(priya.objectId);
  await expect(rowOf(holdersTable(page), "Jordan Ellis")).toContainText(truncateMiddle(guest.objectId));
});

test("an account or holder with no name is labelled as unread, without an avatar", async ({ page }) => {
  await openConnection(page, withEvidence({ accounts: [priya, unreadAccount], otherHolders: [guest, unnamedHolder] }));
  const accounts = accountsTable(page);
  const holders = holdersTable(page);
  await expect(accounts.getByRole("row")).toHaveCount(3);
  await expect(holders.getByRole("row")).toHaveCount(3);
  const unnamed = [rowOf(accounts, truncateMiddle(unreadAccount.objectId)), rowOf(holders, truncateMiddle(unnamedHolder.objectId))];
  for (const row of unnamed) {
    // A person is an avatar and a name; nothing was read here, so there is neither, and the ID is the one thing to go by.
    await expect(row).toBeVisible();
    await expect(row.locator(".oc-person")).toHaveCount(0);
    await expect(row).not.toContainText("Name not set");
  }
  // A named account keeps its avatar and name.
  await expect(rowOf(accounts, "Priya Shah").locator(".oc-person")).toHaveCount(1);
  await expect(rowOf(holders, "Jordan Ellis").locator(".oc-person")).toHaveCount(1);
});

test("fits a 360 px screen with long names and no horizontal scroll", { tag: "@webkit" }, async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 800 });
  const long = account("33333333-cccc-4ccc-8ccc-000000000001", {
    displayName: "Alexandra Konstantinopoulos-Westmoreland",
    userPrincipalName: "alexandra.konstantinopoulos-westmoreland@northwind-holdings.example",
    roles: [
      { role: "Privileged Authentication Administrator", held: "eligible", scope: "tenant" },
      { role: "Conditional Access Administrator", held: "group", scope: "tenant" },
    ],
    enforcedBy: "conditional_access",
    policies: ["Require multifactor authentication for every administrator role in every region"],
  });
  await openConnection(page, withEvidence({ accounts: [long, ...evidence.accounts] }));
  await expect(rowOf(accountsTable(page), "Alexandra Konstantinopoulos-Westmoreland")).toContainText("Eligible through PIM");
  await expect(rowOf(accountsTable(page), "Marcus Lee")).toContainText("Registered, not capable");
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(360);
  await expectAccessible(page);
});

test("permission codes, descriptions and long licence sentences stay readable without clipping at every width", { tag: "@matrix" }, async ({ page }) => {
  const backupPermission = {
    permission: "BackupRestore-Configuration.Read.All",
    unlocks: "Microsoft 365 Backup protection policies and retention settings",
    licence: "Microsoft 365 Backup Storage and a registered Backup Controller app",
  };
  const purviewPermission = {
    permission: "AuditLogsQuery-Exchange.Read.All",
    unlocks: "Microsoft Purview Unified Audit Log search queries and Exchange audit records",
    licence: "Microsoft Purview Audit (Standard or Premium, global cloud)",
  };
  await openConnection(page, {
    ...notConfigured,
    permissions: [...permissions, backupPermission, purviewPermission],
  });
  await page.getByRole("button", { name: "Permissions it needs" }).click();

  const viewportWidth = page.viewportSize()?.width ?? 1440;
  for (const item of [permissions[1]!, backupPermission, purviewPermission]) {
    const row = permissionRow(page, item.permission);
    await expect(row).toBeVisible();
    const code = row.locator("code");
    const description = row.getByText(item.unlocks, { exact: true });
    const licence = row.getByText(item.licence!, { exact: true });
    await expect(code).toBeVisible();
    await expect(description).toBeVisible();
    await expect(licence).toBeVisible();

    const [rowBox, codeBox, descriptionBox, licenceBox] = await Promise.all([
      row.boundingBox(),
      code.boundingBox(),
      description.boundingBox(),
      licence.boundingBox(),
    ]);
    expect(rowBox).not.toBeNull();
    expect(codeBox).not.toBeNull();
    expect(descriptionBox).not.toBeNull();
    expect(licenceBox).not.toBeNull();

    for (const part of [codeBox!, descriptionBox!, licenceBox!]) {
      expect(part.x + part.width).toBeLessThanOrEqual(rowBox!.x + rowBox!.width + 1);
      expect(part.x + part.width).toBeLessThanOrEqual(viewportWidth + 1);
    }
    expect(await row.evaluate((el) => el.scrollWidth <= el.clientWidth + 1)).toBe(true);

    if (isNarrowScreen(page)) {
      // Below 640 px the licence stacks beneath the code and description so neither collapses into a narrow column.
      expect(licenceBox!.y).toBeGreaterThanOrEqual(descriptionBox!.y + descriptionBox!.height - 1);
      expect(codeBox!.width).toBeGreaterThan(rowBox!.width / 2);
      expect(descriptionBox!.width).toBeGreaterThan(rowBox!.width / 2);
    }
  }

  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(viewportWidth);
  await expectAccessible(page);
});

test("the header menu links to Setup check and confirms Disconnect", async ({ page }) => {
  const { serve } = await openConnection(page, configured);
  let disconnected = 0;
  await page.route("**/api/connectors/inventory/entra/disconnect", (route) => {
    disconnected += 1;
    expect(route.request().method()).toBe("POST");
    serve({ ...configured, disconnected: true, nextRunAt: null });
    return route.fulfill({
      json: {
        access: operator,
        connector: {
          provider: "entra",
          collection: "disconnected",
          health: "disconnected",
          healthReason: null,
          resources: [tenant],
          secretReference: { source: "file", reference: "/run/secrets/entra_client_secret" },
          previousSecretReference: null,
          rotatedAt: null,
          disconnected: { at: "2026-12-05T10:00:00Z", by: { id: "priya-shah", displayName: "Priya Shah", active: true } },
          lastAttemptAt: readAt,
          lastCompleteRunAt: null,
          lastRunCoverage: "incomplete",
          nextRunAt: null,
          collectedResource: null,
          secretProblem: null,
          actions: { validate: false, changeScope: false, rotateSecret: false },
        },
      },
    });
  });
  await openConnectionMenu(page);
  await expect(menuItem(page, "Open Workspace settings")).toHaveAttribute("href", "/settings/workspace?section=server-health");
  await menuItem(page, "Disconnect").click();
  const confirm = page.getByRole("alertdialog", { name: "Disconnect Microsoft Entra ID?" });
  await expect(confirm).toBeVisible();
  await confirm.getByRole("button", { name: "Disconnect" }).click();
  await expect(confirm).toBeHidden();
  expect(disconnected).toBe(1);
  await expect(page.getByRole("main").getByText("Microsoft Entra ID is disconnected", { exact: true })).toBeVisible();
});

test("is reached from Connectors for an operator, and is not offered to a reviewer", { tag: "@narrow" }, async ({ page }) => {
  await openConnection(page, configured);
  const operatorNavigation = await openNavigation(page);
  await expect(operatorNavigation.getByRole("link", { name: "Microsoft Entra ID", exact: true })).toHaveCount(0);
  await page.route(/\/api\/connectors\/inventory$/, (route) => route.fulfill({ json: { access: operator, connectors: [] } }));
  for (const path of [/\/api\/connectors\/google-cloud$/, /\/api\/connectors\/slack$/, /\/api\/email-domains$/, /\/api\/people-joins$/]) {
    await page.route(path, (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  }
  await page.goto("/connectors");
  await openConnectorGroups(page);
  await expect(connectorTables(page).getByRole("link", { name: "Microsoft Entra ID", exact: true }))
    .toHaveAttribute("href", "/entra");
  await page.unrouteAll({ behavior: "ignoreErrors" });
  await mockSession(page, reviewer);
  let reads = 0;
  await page.route(connectionPath, (route) => {
    reads += 1;
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await page.route("**/api/checks**", (route) => route.fulfill({ json: { access: reviewer, checks: [], nextCursor: null } }));
  await page.goto("/entra");
  const reviewerNavigation = await openNavigation(page);
  await expect(reviewerNavigation.getByRole("link", { name: "Microsoft Entra ID", exact: true })).toHaveCount(0);
  await expect(accountsTable(page)).toHaveCount(0);
  expect(reads).toBe(0);
});

function catalogEntry(overrides: Partial<TestCatalogEntry> & Pick<TestCatalogEntry, "ruleId" | "title">): TestCatalogEntry {
  return {
    provider: "entra",
    version: `${overrides.ruleId}@1`,
    state: "never_run",
    connectorHealth: "degraded",
    cadence: { kind: "scheduled", intervalHours: 24 },
    resourceScope: "Tenant-wide Microsoft 365 configuration.",
    howToFix: "Review the Microsoft 365 setting in the admin center.",
    permissions: [],
    requirements: [],
    scopes: [],
    versions: [],
    ...overrides,
  };
}

test("shows all Microsoft Entra ID and Microsoft 365 tests with outcomes, coverage reasons and check links", { tag: "@narrow" }, async ({ page }) => {
  const entries: TestCatalogEntry[] = [
    // Duplicate of primary rule must stay single and backed by connection.result.
    catalogEntry({ ruleId: "microsoft-entra-id-admin-mfa", title: "Administrator MFA" }),
    // Non-Entra entry must never appear on the Entra connection page.
    catalogEntry({ provider: "github", ruleId: "github.change-approval", title: "Change approval" }),
    catalogEntry({
      ruleId: "microsoft-entra-id-m365-sharepoint-external-sharing",
      title: "SharePoint and OneDrive external sharing restricted",
      state: "run",
      scopes: [
        {
          targetId: tenant,
          targetName: tenant,
          result: "failed",
          coverage: "complete",
          coverageReasons: [],
          checkedAt: "2026-12-03T06:00:00Z",
          lastCompleteRunAt: "2026-12-03T06:00:00Z",
          checkId: "check-m365-sharepoint-old",
          ruleVersion: "microsoft-entra-id-m365-sharepoint-external-sharing@1",
          runReason: null,
          versionKnown: true,
        },
        {
          targetId: tenant,
          targetName: tenant,
          result: "passed",
          coverage: "complete",
          coverageReasons: [],
          checkedAt: readAt,
          lastCompleteRunAt: readAt,
          checkId: "check-m365-sharepoint-latest",
          ruleVersion: "microsoft-entra-id-m365-sharepoint-external-sharing@1",
          runReason: null,
          versionKnown: true,
        },
        {
          targetId: "other-tenant-id",
          targetName: "other-tenant-id",
          result: "failed",
          coverage: "complete",
          coverageReasons: [],
          checkedAt: "2026-12-05T06:00:00Z",
          lastCompleteRunAt: "2026-12-05T06:00:00Z",
          checkId: "check-other-tenant",
          ruleVersion: "microsoft-entra-id-m365-sharepoint-external-sharing@1",
          runReason: null,
          versionKnown: true,
        },
      ],
    }),
    catalogEntry({
      ruleId: "microsoft-entra-id-m365-security-alerts-triage",
      title: "Microsoft 365 security alerts resolved within SLA",
      state: "run",
      scopes: [{
        targetId: tenant,
        targetName: tenant,
        result: "insufficient_evidence",
        coverage: "unknown",
        coverageReasons: ["out_of_licence"],
        checkedAt: readAt,
        lastCompleteRunAt: null,
        checkId: "check-m365-alerts-1",
        ruleVersion: "microsoft-entra-id-m365-security-alerts-triage@1",
        runReason: null,
        versionKnown: true,
      }],
    }),
    catalogEntry({
      ruleId: "microsoft-entra-id-m365-secure-score-controls",
      title: "Microsoft 365 Secure Score controls implemented",
      state: "run",
      scopes: [{
        targetId: tenant,
        targetName: tenant,
        result: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["setting_not_set"],
        unsetSettings: ["Required Secure Score controls", "Maximum Secure Score age"],
        checkedAt: readAt,
        lastCompleteRunAt: null,
        checkId: "check-m365-secure-score-1",
        ruleVersion: "microsoft-entra-id-m365-secure-score-controls@1",
        runReason: null,
        versionKnown: true,
      }],
    }),
    catalogEntry({
      ruleId: "microsoft-entra-id-m365-audit-log-activity",
      title: "Microsoft Purview Unified Audit Log activity observed",
      state: "never_run",
      scopes: [],
    }),
  ];

  await openConnection(page, configured, { catalog: { access: operator, entries, unknown: [] } });
  const table = testsTable(page);
  // Header + primary Admin MFA + 4 M365 checks (duplicate Admin MFA and GitHub entry excluded).
  await expect(table.getByRole("row")).toHaveCount(6);
  await expect(table).not.toContainText("Change approval");

  const sharepoint = rowOf(table, "SharePoint and OneDrive external sharing restricted");
  await expect(sharepoint.getByRole("link", { name: "SharePoint and OneDrive external sharing restricted" }))
    .toHaveAttribute("href", "/tests?rule=microsoft-entra-id-m365-sharepoint-external-sharing");
  await expect(sharepoint).toContainText("Passed");
  await expect(sharepoint).toContainText("Covered");
  await expect(sharepoint.getByRole("link", { name: "Open check" }))
    .toHaveAttribute("href", /\/evidence\?.*check=check-m365-sharepoint-latest/);

  const alerts = rowOf(table, "Microsoft 365 security alerts resolved within SLA");
  await expect(alerts.getByRole("link", { name: "Microsoft 365 security alerts resolved within SLA" }))
    .toHaveAttribute("href", "/tests?rule=microsoft-entra-id-m365-security-alerts-triage");
  await expect(alerts).toContainText("Insufficient evidence");
  await expect(alerts).toContainText("Outside the provider licence");
  await expect(alerts.getByRole("link", { name: "Open check" }))
    .toHaveAttribute("href", /\/evidence\?.*check=check-m365-alerts-1/);

  const secureScore = rowOf(table, "Microsoft 365 Secure Score controls implemented");
  await expect(secureScore).toContainText("Insufficient evidence");
  await expect(secureScore).toContainText("Required Secure Score controls and Maximum Secure Score age are not set");
  await expect(secureScore.getByRole("link", { name: "Open check" }))
    .toHaveAttribute("href", /\/evidence\?.*check=check-m365-secure-score-1/);

  const auditLog = rowOf(table, "Microsoft Purview Unified Audit Log activity observed");
  await expect(auditLog.getByRole("link", { name: "Microsoft Purview Unified Audit Log activity observed" }))
    .toHaveAttribute("href", "/tests?rule=microsoft-entra-id-m365-audit-log-activity");
  await expect(auditLog).toContainText("Not run");

  // Keep Tests free of raw ISO timestamps and percentages.
  const testsText = await section(page, "Tests").innerText();
  expect(testsText).not.toMatch(/\d{4}-\d{2}-\d{2}T|%/);

  const viewportWidth = page.viewportSize()?.width ?? 1440;
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(viewportWidth);
  await expectAccessible(page);
});

test("shows a skeleton while the test catalog loads, surfaces initial failure in the page banner, and keeps keyboard focus on Retry", async ({ page }) => {
  let attempts = 0;
  let markInitialRequested!: () => void;
  const initialRequested = new Promise<void>((resolve) => {
    markInitialRequested = resolve;
  });
  let releaseInitial!: () => void;
  const holdInitial = new Promise<void>((resolve) => {
    releaseInitial = resolve;
  });
  let releaseRetry!: () => void;
  const holdRetry = new Promise<void>((resolve) => {
    releaseRetry = resolve;
  });
  const sharepointEntry = catalogEntry({
    ruleId: "microsoft-entra-id-m365-sharepoint-external-sharing",
    title: "SharePoint and OneDrive external sharing restricted",
    state: "never_run",
  });

  try {
    await openConnection(page, withEvidence({ registrationDetails: "read" }), {
      catalog: async (route) => {
        attempts += 1;
        if (attempts === 1) {
          markInitialRequested();
          await holdInitial;
          await route.fulfill({ status: 500, json: { error: "internal_error" } }).catch(() => undefined);
          return;
        }
        await holdRetry;
        await route.fulfill({ json: { access: operator, entries: [sharepointEntry], unknown: [] } }).catch(() => undefined);
      },
    });

    await initialRequested;
    const tests = section(page, "Tests");
    await expect(rowOf(testsTable(page), "Administrator MFA")).toBeVisible();
    await expect(tests).not.toHaveAttribute("aria-busy", "true");
    await expect(tests.locator('[aria-busy="true"]')).toBeVisible();

    releaseInitial();

    await expect(tests.locator('[aria-busy="true"]')).toHaveCount(0);
    await expect(rowOf(testsTable(page), "Administrator MFA")).toBeVisible();
    await expect(banners(page)).toHaveCount(1);
    await expect(banners(page).first()).toHaveAttribute("role", "alert");
    await expect(tests.getByRole("button", { name: "Retry", exact: true })).toHaveCount(0);

    const retryButton = pageBanners(page).first().getByRole("button", { name: "Retry", exact: true });
    await expect(retryButton).toBeVisible();
    await retryButton.focus();
    await expect(retryButton).toBeFocused();
    const retryRequest = page.waitForRequest(catalogPath);
    await page.keyboard.press("Enter");
    await retryRequest;
    await expect(retryButton).toHaveAttribute("aria-busy", "true");
    await expect(retryButton).toBeFocused();
    await expect(tests.locator('[aria-busy="true"]')).toHaveCount(0);

    releaseRetry();

    await expect(rowOf(testsTable(page), "SharePoint and OneDrive external sharing restricted")).toBeVisible();
    await expect(banners(page)).toHaveCount(0);
    expect(attempts).toBe(2);
    await expectAccessible(page);
  } finally {
    releaseInitial();
    releaseRetry();
  }
});

test("keeps loaded Microsoft 365 rows with load time and Retry in the page banner when a catalog refresh fails", async ({ page }) => {
  const initialEntry = catalogEntry({
    ruleId: "microsoft-entra-id-m365-sharepoint-external-sharing",
    title: "SharePoint and OneDrive external sharing restricted",
    state: "run",
    scopes: [{
      targetId: tenant,
      targetName: tenant,
      result: "failed",
      coverage: "complete",
      coverageReasons: [],
      checkedAt: "2026-12-03T06:00:00Z",
      lastCompleteRunAt: "2026-12-03T06:00:00Z",
      checkId: "check-m365-sharepoint-old",
      ruleVersion: "microsoft-entra-id-m365-sharepoint-external-sharing@1",
      runReason: null,
      versionKnown: true,
    }],
  });
  const freshEntry = catalogEntry({
    ruleId: "microsoft-entra-id-m365-sharepoint-external-sharing",
    title: "SharePoint and OneDrive external sharing restricted",
    state: "run",
    scopes: [{
      targetId: tenant,
      targetName: tenant,
      result: "passed",
      coverage: "complete",
      coverageReasons: [],
      checkedAt: "2026-12-05T06:00:00Z",
      lastCompleteRunAt: "2026-12-05T06:00:00Z",
      checkId: "check-m365-sharepoint-fresh",
      ruleVersion: "microsoft-entra-id-m365-sharepoint-external-sharing@1",
      runReason: null,
      versionKnown: true,
    }],
  });

  let catalogMode: "initial" | "fail" | "fresh" = "initial";
  let releaseRetry!: () => void;
  const holdRetry = new Promise<void>((resolve) => {
    releaseRetry = resolve;
  });
  const cleanConnection = withEvidence({ registrationDetails: "read" });

  try {
    const { serve } = await openConnection(page, cleanConnection, {
      catalog: async (route) => {
        if (catalogMode === "fail") {
          await route.fulfill({ status: 500, json: { error: "internal_error" } }).catch(() => undefined);
          return;
        }
        if (catalogMode === "fresh") {
          await holdRetry;
          await route.fulfill({ json: { access: operator, entries: [freshEntry], unknown: [] } }).catch(() => undefined);
          return;
        }
        await route.fulfill({ json: { access: operator, entries: [initialEntry], unknown: [] } }).catch(() => undefined);
      },
    });

    const table = testsTable(page);
    const initialRow = rowOf(table, "SharePoint and OneDrive external sharing restricted");
    await expect(initialRow).toContainText("Failed");
    await expect(initialRow.getByRole("link", { name: "Open check" }))
      .toHaveAttribute("href", /\/evidence\?.*check=check-m365-sharepoint-old/);

    // Simulate a refreshed connection whose catalog reload fails with 500.
    catalogMode = "fail";
    serve({
      ...cleanConnection,
      result: { ...cleanConnection.result!, checkedAt: "2026-12-05T06:00:00Z" },
    });
    await page.route("**/api/connectors/entra/runs", (route) =>
      route.fulfill({ status: 202, json: { access: operator, runId: "9" } }));
    await pageHeader(page).getByRole("button", { name: "Run again" }).click();

    const tests = section(page, "Tests");
    await expect(banners(page)).toHaveCount(1);
    const statusBanner = page.getByRole("main").getByRole("status").filter({ has: page.locator("time") });
    await expect(statusBanner).toHaveCount(1);
    await expect(pageBanners(page).first().locator("time")).toHaveCount(1);
    await expect(rowOf(table, "Administrator MFA")).toBeVisible();
    await expect(table.getByRole("row")).toHaveCount(3);
    await expect(initialRow).toContainText("Failed");
    await expect(initialRow.getByRole("link", { name: "Open check" }))
      .toHaveAttribute("href", /\/evidence\?.*check=check-m365-sharepoint-old/);
    await expect(tests.getByRole("button", { name: "Retry", exact: true })).toHaveCount(0);

    const retryButton = pageBanners(page).first().getByRole("button", { name: "Retry", exact: true });
    await expect(retryButton).toBeVisible();
    catalogMode = "fresh";
    await retryButton.focus();
    await expect(retryButton).toBeFocused();
    const retryRequest = page.waitForRequest(catalogPath);
    await page.keyboard.press("Enter");
    await retryRequest;
    await expect(retryButton).toHaveAttribute("aria-busy", "true");
    await expect(retryButton).toBeFocused();
    await expect(table.getByRole("row")).toHaveCount(3);

    releaseRetry();

    const freshRow = rowOf(table, "SharePoint and OneDrive external sharing restricted");
    await expect(freshRow).toContainText("Passed");
    await expect(freshRow.getByRole("link", { name: "Open check" }))
      .toHaveAttribute("href", /\/evidence\?.*check=check-m365-sharepoint-fresh/);
    await expect(banners(page)).toHaveCount(0);
    await expectAccessible(page);
  } finally {
    releaseRetry();
  }
});

test("withdraws the connection screen when a refresh gets 500 on the connection and a scope failure on the test catalog", async ({ page }) => {
  const sharepointEntry = catalogEntry({
    ruleId: "microsoft-entra-id-m365-sharepoint-external-sharing",
    title: "SharePoint and OneDrive external sharing restricted",
    state: "never_run",
  });

  // Case 1: 500 on connection + 404 scope failure on test catalog (not handled by QueryCache 401/403 listener,
  // so only useEntraConnection's rejectScope withdraws the screen and clears cached data).
  let failConnection = false;
  let catalogStatus: 200 | 404 | 401 = 200;
  let markConnectionFailed!: () => void;
  let connectionFailed = new Promise<void>((resolve) => {
    markConnectionFailed = resolve;
  });

  await mockSession(page, operator);
  await page.route(connectionPath, (route) => {
    if (failConnection) {
      markConnectionFailed();
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    return route.fulfill({ json: configured });
  });
  await page.route(catalogPath, async (route) => {
    if (catalogStatus !== 200) {
      await connectionFailed;
      await new Promise((resolve) => setTimeout(resolve, 50));
      return route.fulfill({ status: catalogStatus, json: { error: catalogStatus === 404 ? "not_found" : "unauthorized" } });
    }
    return route.fulfill({ json: { access: operator, entries: [sharepointEntry], unknown: [] } });
  });
  await page.route("**/api/connectors/entra/runs", (route) =>
    route.fulfill({ status: 202, json: { access: operator, runId: "10" } }));

  await page.goto("/entra");
  await expect(rowOf(testsTable(page), "SharePoint and OneDrive external sharing restricted")).toBeVisible();

  failConnection = true;
  catalogStatus = 404;
  await pageHeader(page).getByRole("button", { name: "Run again" }).click();

  await expect(testsTable(page)).toHaveCount(0);
  await expect(accountsTable(page)).toHaveCount(0);
  await expect(permissionList(page)).toHaveCount(0);
  await expect(page.getByRole("main")).toContainText("View unavailable");

  // Case 2: 500 on connection + 401 on test catalog sends the session back to sign-in.
  failConnection = false;
  catalogStatus = 200;
  connectionFailed = new Promise<void>((resolve) => {
    markConnectionFailed = resolve;
  });
  await page.goto("/entra");
  await expect(rowOf(testsTable(page), "SharePoint and OneDrive external sharing restricted")).toBeVisible();

  failConnection = true;
  catalogStatus = 401;
  await pageHeader(page).getByRole("button", { name: "Run again" }).click();

  await expect(page.getByRole("heading", { name: /Sign in/i, level: 1 })).toBeVisible();
  await expect(testsTable(page)).toHaveCount(0);
});

test("withdraws the connection screen when the test catalog returns 403 or 401", async ({ page }) => {
  await openConnection(page, configured, {
    catalog: (route) => route.fulfill({ status: 403, json: { error: "forbidden" } }),
  });
  await expect(testsTable(page)).toHaveCount(0);
  await expect(accountsTable(page)).toHaveCount(0);
  await expect(permissionList(page)).toHaveCount(0);
  await expect(roleRefusal(page)).toBeVisible();
  await expect(banners(page)).toHaveCount(0);

  await page.unrouteAll({ behavior: "ignoreErrors" });
  await mockSession(page, operator);
  await page.route(connectionPath, (route) => route.fulfill({ json: configured }));
  await page.route(catalogPath, (route) => route.fulfill({ status: 401, json: { error: "unauthorized" } }));
  await page.goto("/entra");
  await expect(page.getByRole("heading", { name: /Sign in/i, level: 1 })).toBeVisible();
  await expect(testsTable(page)).toHaveCount(0);
});

test("refreshes the test catalog and updates Microsoft 365 rows when a polled run finishes", async ({ page }) => {
  const interval = 15_000; // REVALIDATE_INTERVAL_MS
  await page.clock.install();
  const cleanRunning: Connection = {
    ...running,
    result: { ...running.result!, evidence: { ...evidence, registrationDetails: "read" } },
  };
  const cleanFinished = withEvidence({ registrationDetails: "read" });
  const neverRunEntry = catalogEntry({
    ruleId: "microsoft-entra-id-m365-sharepoint-external-sharing",
    title: "SharePoint and OneDrive external sharing restricted",
    state: "never_run",
    scopes: [],
  });
  const passedEntry = catalogEntry({
    ruleId: "microsoft-entra-id-m365-sharepoint-external-sharing",
    title: "SharePoint and OneDrive external sharing restricted",
    state: "run",
    scopes: [{
      targetId: tenant,
      targetName: tenant,
      result: "passed",
      coverage: "complete",
      coverageReasons: [],
      checkedAt: "2026-12-05T06:05:00Z",
      lastCompleteRunAt: "2026-12-05T06:05:00Z",
      checkId: "check-m365-sharepoint-polled",
      ruleVersion: "microsoft-entra-id-m365-sharepoint-external-sharing@1",
      runReason: null,
      versionKnown: true,
    }],
  });

  let catalogReads = 0;
  let currentEntry = neverRunEntry;
  const { reads, serve } = await openConnection(page, cleanRunning, {
    catalog: (route) => {
      catalogReads += 1;
      return route.fulfill({ json: { access: operator, entries: [currentEntry], unknown: [] } });
    },
  });

  const sharepoint = rowOf(testsTable(page), "SharePoint and OneDrive external sharing restricted");
  await expect(sharepoint).toContainText("Not run");
  expect(catalogReads).toBe(1);

  serve(cleanFinished);
  currentEntry = passedEntry;
  const readsBeforePoll = reads();
  const catalogBeforePoll = catalogReads;
  await page.clock.runFor(interval);

  await expect.poll(() => reads()).toBeGreaterThan(readsBeforePoll);
  await expect.poll(() => catalogReads).toBeGreaterThan(catalogBeforePoll);
  await expect(sharepoint).toContainText("Passed");
  await expect(sharepoint.getByRole("link", { name: "Open check" }))
    .toHaveAttribute("href", /\/evidence\?.*check=check-m365-sharepoint-polled/);
});

test("withdraws the screen and purges cached data when the test catalog returns a mismatched access scope", async ({ page }) => {
  const sharepointEntry = catalogEntry({
    ruleId: "microsoft-entra-id-m365-sharepoint-external-sharing",
    title: "SharePoint and OneDrive external sharing restricted",
    state: "run",
    scopes: [{
      targetId: tenant,
      targetName: tenant,
      result: "passed",
      coverage: "complete",
      coverageReasons: [],
      checkedAt: readAt,
      lastCompleteRunAt: readAt,
      checkId: "check-m365-sharepoint-scoped",
      ruleVersion: "microsoft-entra-id-m365-sharepoint-external-sharing@1",
      runReason: null,
      versionKnown: true,
    }],
  });

  let catalogAccess: WorkspaceAccess = operator;
  await openConnection(page, withEvidence({ registrationDetails: "read" }), {
    catalog: (route) => route.fulfill({ json: { access: catalogAccess, entries: [sharepointEntry], unknown: [] } }),
  });

  await expect(rowOf(testsTable(page), "SharePoint and OneDrive external sharing restricted")).toContainText("Passed");
  await expect(accountsTable(page)).toBeVisible();
  await expect(permissionList(page)).toBeVisible();

  catalogAccess = { workspaceId: "other-workspace", memberId: operator.memberId, role: "operator" };
  await page.route("**/api/connectors/entra/runs", (route) =>
    route.fulfill({ status: 202, json: { access: operator, runId: "11" } }));
  await pageHeader(page).getByRole("button", { name: "Run again" }).click();

  await expect(testsTable(page)).toHaveCount(0);
  await expect(accountsTable(page)).toHaveCount(0);
  await expect(permissionList(page)).toHaveCount(0);
  await expect(banners(page)).toHaveCount(0);
  await expect(page.getByRole("main")).toContainText("View unavailable");
});

test("purges prior-scope Microsoft 365 rows immediately when the workspace session changes in-app", async ({ page }) => {
  const otherOperator: WorkspaceAccess = {
    workspaceId: "other-workspace",
    memberId: "other-operator",
    role: "operator",
  };
  const otherTenant = "ffffffff-1111-2222-3333-444444444444";
  const op1Connection = withEvidence({ registrationDetails: "read" });
  const op2Connection: Connection = {
    ...op1Connection,
    access: otherOperator,
    tenantId: otherTenant,
  };
  const op1Entry = catalogEntry({
    ruleId: "microsoft-entra-id-m365-sharepoint-external-sharing",
    title: "SharePoint and OneDrive external sharing restricted",
    state: "run",
    scopes: [{
      targetId: tenant,
      targetName: tenant,
      result: "failed",
      coverage: "complete",
      coverageReasons: [],
      checkedAt: readAt,
      lastCompleteRunAt: readAt,
      checkId: "check-m365-op1",
      ruleVersion: "microsoft-entra-id-m365-sharepoint-external-sharing@1",
      runReason: null,
      versionKnown: true,
    }],
  });
  const op2Entry = catalogEntry({
    ruleId: "microsoft-entra-id-m365-secure-score-controls",
    title: "Microsoft 365 Secure Score controls implemented",
    state: "run",
    scopes: [{
      targetId: otherTenant,
      targetName: otherTenant,
      result: "passed",
      coverage: "complete",
      coverageReasons: [],
      checkedAt: "2026-12-05T06:00:00Z",
      lastCompleteRunAt: "2026-12-05T06:00:00Z",
      checkId: "check-m365-op2",
      ruleVersion: "microsoft-entra-id-m365-secure-score-controls@1",
      runReason: null,
      versionKnown: true,
    }],
  });

  let active: WorkspaceAccess = operator;
  let markOp2CatalogRequested!: () => void;
  const op2CatalogRequested = new Promise<void>((resolve) => {
    markOp2CatalogRequested = resolve;
  });
  let releaseOp2Catalog!: () => void;
  const holdOp2Catalog = new Promise<void>((resolve) => {
    releaseOp2Catalog = resolve;
  });

  await page.route("**/api/session", (route) => route.fulfill({ json: active }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
  await page.route(connectionPath, (route) =>
    route.fulfill({ json: active.workspaceId === operator.workspaceId ? op1Connection : op2Connection }));
  await page.route(catalogPath, async (route) => {
    if (active.workspaceId === operator.workspaceId) {
      await route.fulfill({ json: { access: operator, entries: [op1Entry], unknown: [] } }).catch(() => undefined);
      return;
    }
    markOp2CatalogRequested();
    await holdOp2Catalog;
    await route.fulfill({ json: { access: otherOperator, entries: [op2Entry], unknown: [] } }).catch(() => undefined);
  });

  try {
    await page.goto("/entra");
    const table = testsTable(page);
    const op1Row = rowOf(table, op1Entry.title);
    await expect(op1Row).toContainText("Failed");
    await expect(op1Row.getByRole("link", { name: "Open check" }))
      .toHaveAttribute("href", /\/evidence\?.*check=check-m365-op1/);

    active = otherOperator;
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await op2CatalogRequested;

    const tests = section(page, "Tests");
    await expect(tests.locator('[aria-busy="true"]')).toBeVisible();
    await expect(table.getByRole("row")).toHaveCount(2);
    await expect(rowOf(table, op1Entry.title)).toHaveCount(0);
    await expect(page.locator('a[href*="check-m365-op1"]')).toHaveCount(0);

    releaseOp2Catalog();

    const op2Row = rowOf(table, op2Entry.title);
    await expect(op2Row).toContainText("Passed");
    await expect(op2Row.getByRole("link", { name: "Open check" }))
      .toHaveAttribute("href", /\/evidence\?.*check=check-m365-op2/);
    await expect(rowOf(table, op1Entry.title)).toHaveCount(0);
    await expect(page.locator('a[href*="check-m365-op1"]')).toHaveCount(0);
  } finally {
    releaseOp2Catalog();
  }
});
