import { expect, test, type Locator, type Page } from "@playwright/test";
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

const connectionPath = "**/api/connectors/entra";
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
  kind: "service_principal",
  roles: [{ role: "Application Administrator", held: "active", scope: "tenant" }],
};

const guest: Holder = {
  objectId: "22222222-bbbb-4bbb-8bbb-000000000001",
  displayName: "Jordan Ellis",
  kind: "guest",
  roles: [{ role: "Security Reader", held: "active", scope: "tenant" }],
};

const otherHolders: Holder[] = [
  guest,
  {
    objectId: "22222222-bbbb-4bbb-8bbb-000000000002",
    displayName: "Northwind Provisioning",
    kind: "service_principal",
    roles: [{ role: "User Administrator", held: "active", scope: "tenant" }],
  },
  {
    objectId: "22222222-bbbb-4bbb-8bbb-000000000003",
    displayName: "Chloe Martin",
    kind: "not_selected",
    roles: [{ role: "Reports Reader", held: "group", scope: "tenant" }],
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

/** The fill of a button, which tells a primary action from a secondary one without reading its label. */
const fillOf = (button: Locator) => button.evaluate((element) => getComputedStyle(element).backgroundColor);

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
  await page.getByRole("button", { name: "Open navigation", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });
  await expect(drawer).toBeVisible();
  return drawer;
}

async function openConnection(page: Page, connection: Connection) {
  await mockSession(page, operator);
  let reads = 0;
  let current = connection;
  await page.route(connectionPath, (route) => {
    reads += 1;
    return route.fulfill({ json: current });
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

const accountsTable = (page: Page) => page.getByRole("table", { name: "Selected accounts" });
const holdersTable = (page: Page) => page.getByRole("table", { name: "Other role holders" });
const rowOf = (table: Locator, name: string) => table.getByRole("row").filter({ hasText: name });
/** Every Astryx banner on the page, whatever its status; the target class is stable across versions. */
const banners = (page: Page) => page.getByRole("main").locator(".astryx-banner-message");
const permissionList = (page: Page) => page.getByRole("list", { name: "Microsoft Entra ID permissions" });
const permissionRow = (page: Page, permission: string) =>
  permissionList(page).getByRole("listitem").filter({ hasText: permission });
const attentionMark = '[data-status-form="attention"]';
const isNarrowScreen = (page: Page) => (page.viewportSize()?.width ?? 1440) < 640;
const section = (page: Page, name: string) => page.getByRole("region", { name, exact: true });
const scheduleRegion = (page: Page) => section(page, "Schedule");
/** The facts of a region: one horizontal MetadataList is one `dl`, and each fact has one `dt`. */
async function factLabels(region: Locator) {
  await expect(region.locator("dl")).toHaveCount(1);
  return (await region.locator("dl dt").allInnerTexts()).map((label) => label.trim());
}
const scheduleMenuItem = (page: Page, name: string) => page.getByRole("menuitem", { name, exact: true });
/** Opens the Schedule region's menu, the one place its schedule actions are. */
async function openScheduleMenu(page: Page) {
  await scheduleRegion(page).getByRole("button", { name: "Schedule actions", exact: true }).click();
  await expect(scheduleMenuItem(page, "Disable schedule")).toBeVisible();
}
const centreY = (box: { y: number; height: number }) => box.y + box.height / 2;
async function boxOf(locator: Locator) {
  const box = await locator.boundingBox();
  expect(box).not.toBeNull();
  return box!;
}

test("an unconfigured connection says it is not set up and lists the permissions it would need", { tag: "@matrix" }, async ({ page }) => {
  await openConnection(page, notConfigured);
  await expectNotSetUp(page.getByRole("group", { name: "Microsoft Entra ID connection" }), { isOperator: true });
  const list = page.getByRole("list", { name: "Microsoft Entra ID permissions" });
  await expect(list.getByRole("listitem")).toHaveCount(6);
  await expect(list).toContainText("AuditLog.Read.All");
  await expect(page.getByRole("button", { name: /Run|Verify/ })).toHaveCount(0);
  await expectAccessible(page);
});

test("shows each selected account by name with its roles, capability and enforcement kept apart", { tag: "@matrix" }, async ({ page }) => {
  const { reads } = await openConnection(page, configured);
  const table = accountsTable(page);
  await expect(table.getByRole("row")).toHaveCount(6);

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
  const result = page.getByRole("region", { name: "Administrator MFA" });
  await expect(result).toContainText("Failed");
  await expect(result).toContainText("Partly covered");
  await expect(result).toContainText("A permission is missing");
  await expect(result).toContainText("Outside the provider licence");
  await expect(result.locator("time").first()).toHaveAttribute("datetime", readAt);
  await expect(result).toContainText(/MFA capable\s*2 of 4 accounts/);
  await expect(result).toContainText(/MFA enforced\s*4 of 4 accounts/);
  // Registration details can be a day and a half old, and the screen says how old.
  await expect(result).toContainText("up to 36 hours");
  // No digest, no raw date, no percentage in the body; the check opens from its link.
  const text = await result.innerText();
  expect(text).not.toContain("check-microsoft-entra-id-admin-mfa-1");
  expect(text).not.toMatch(/\d{4}-\d{2}-\d{2}T|%/);
  await expect(result.getByRole("link", { name: "Open check" })).toHaveAttribute("href", /\/evidence\?.*check=/);
  // The link is an action of the heading row, not one of the facts.
  await expect(result.locator("dl").getByRole("link")).toHaveCount(0);
});

test("a read the tenant refused is marked on its own permission, with one banner, and is not a failure", { tag: "@matrix" }, async ({ page }) => {
  const { serve } = await openConnection(page, configured);
  const result = page.getByRole("region", { name: "Administrator MFA" });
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
    await expect(result.getByRole("alert")).toHaveCount(0);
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

test("a run that read nothing from Microsoft Graph shows one banner and marks no single read", { tag: "@matrix" }, async ({ page }) => {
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

test("a certificate whose key is not RSA is its own reason, not an unreadable credential file", { tag: "@matrix" }, async ({ page }) => {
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
  const result = section(page, "Administrator MFA");
  // Nothing was read: the latest run is not assessed, as the result is, never partly covered.
  await expect(accountsTable(page)).toBeVisible();
  const notAssessed = await statusOf(result, "Coverage");
  expect(await statusOf(scheduleRegion(page), "Latest run")).toBe(notAssessed);
  // A partial run reads as the partial result does.
  serve(configured);
  await page.reload();
  await expect(accountsTable(page)).toBeVisible();
  expect(await statusOf(scheduleRegion(page), "Latest run")).toBe(await statusOf(result, "Coverage"));
  // A run that stored no check assessed nothing, whatever an earlier result says.
  serve({ ...configured, lastRun: { ...configured.lastRun!, complete: true, coverage: null } });
  await page.reload();
  await expect(accountsTable(page)).toBeVisible();
  expect(await statusOf(scheduleRegion(page), "Latest run")).toBe(notAssessed);
});

test("a role scoped to part of the directory is named as scoped on the account's row", { tag: "@matrix" }, async ({ page }) => {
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

test("a disconnected connector keeps the page to its one banner, and its refused reads stay marked", { tag: "@matrix" }, async ({ page }) => {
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

test("shows the connection facts and the schedule beside the result", async ({ page }) => {
  await openConnection(page, configured);
  const connection = section(page, "Connection");
  await expect(connection.locator('[data-status-form="attention"]').first()).toContainText("Needs attention");
  await expect(connection).toContainText("Client secret file");
  await expect(connection).toContainText("5 accounts");
  await expect(connection.getByRole("button", { name: "Copy tenant ID" })).toBeVisible();
  await expect(connection.getByRole("button", { name: "Copy application client ID" })).toBeVisible();
  // The latest run belongs to the schedule: its time and its coverage line sit with the schedule's own facts.
  const schedule = scheduleRegion(page);
  await expect(schedule).toContainText("Every 24 hours");
  await expect(schedule.locator("time").first()).toHaveAttribute("datetime", readAt);
  await expect(schedule.locator('[data-status-form="attention"]')).toHaveCount(1);
  await expect(connection.locator("time")).toHaveCount(0);
});

test("every region's facts are one horizontal list of at most five", { tag: "@matrix" }, async ({ page }) => {
  await openConnection(page, configured);
  expect(await factLabels(section(page, "Connection"))).toEqual([
    "Connection", "Tenant", "Application", "Signs in with", "Accounts selected",
  ]);
  expect(await factLabels(scheduleRegion(page))).toEqual(["Schedule", "Latest run", "Next run"]);
  expect(await factLabels(section(page, "Administrator MFA"))).toEqual([
    "Result", "Coverage", "MFA capable", "MFA enforced", "Checked",
  ]);
  const counts = await page.getByRole("main").locator("dl").evaluateAll((lists) =>
    lists.map((list) => list.querySelectorAll("dt").length));
  expect(counts).toHaveLength(3);
  for (const count of counts) expect(count).toBeLessThanOrEqual(5);
  // The list is horizontal: each label is stacked over its value, and no fact is a side-by-side pair.
  for (const list of await page.getByRole("main").locator("dl").all()) {
    const label = await boxOf(list.locator("dt").first());
    const value = await boxOf(list.locator("dd").first());
    expect(value.y).toBeGreaterThanOrEqual(label.y + label.height - 1);
  }
});

test("has no primary action and runs again from the result region", { tag: "@matrix" }, async ({ page }) => {
  const { reads, serve } = await openConnection(page, configured);
  let started = 0;
  await page.route("**/api/connectors/entra/runs", (route) => {
    started += 1;
    expect(route.request().method()).toBe("POST");
    serve(running);
    return route.fulfill({ status: 202, json: { access: operator, runId: "7" } });
  });
  // The schedule changes go through its menu, and the region's own actions are secondary: the same fill, and there
  // is no Verify connection.
  const run = page.getByRole("button", { name: "Run again" });
  const labelled = await page.getByRole("main").getByRole("button").evaluateAll((buttons) =>
    buttons.map((button) => button.getAttribute("aria-label") ?? button.textContent?.trim() ?? ""));
  expect(labelled.filter((label) => !label.startsWith("Copy "))).toEqual(["Schedule actions", "Run again"]);
  expect(await fillOf(page.getByRole("link", { name: "Open check" }))).toBe(await fillOf(run));
  await run.click();
  await expect(page.getByLabel("Notifications").getByText("Run started.")).toBeVisible();
  expect(started).toBe(1);
  await expect(scheduleRegion(page)).toContainText("Running since");
  await expect(page.getByRole("button", { name: "Run again" })).toBeDisabled();
  expect(reads()).toBe(2);
});

test("a first run starts from Run now and records the result", async ({ page }) => {
  const { serve } = await openConnection(page, { ...configured, health: "configured", lastRun: null, result: null });
  await expect(page.getByRole("heading", { name: "No result yet" })).toBeVisible();
  await expect(scheduleRegion(page)).toContainText("No run yet");
  await expect(accountsTable(page)).toHaveCount(0);
  let started = 0;
  await page.route("**/api/connectors/entra/runs", (route) => {
    started += 1;
    serve({ ...configured, result: null, lastRun: { ...running.lastRun!, startedAt: "2026-12-05T06:00:00Z" } });
    return route.fulfill({ status: 202, json: { access: operator, runId: "1" } });
  });
  await page.getByRole("button", { name: "Run now" }).click();
  await expect(page.getByLabel("Notifications").getByText("Run started.")).toBeVisible();
  expect(started).toBe(1);
  await expect(page.getByRole("heading", { name: "The first run is in progress" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Run again" })).toBeDisabled();
});

test("a run already in progress says so, and the connection is read again", async ({ page }) => {
  const { reads, serve } = await openConnection(page, configured);
  let attempts = 0;
  await page.route("**/api/connectors/entra/runs", (route) => {
    attempts += 1;
    serve(running);
    return route.fulfill({ status: 409, json: { error: "entra_run_in_progress" } });
  });
  await page.getByRole("button", { name: "Run again" }).click();
  await expect(page.getByLabel("Notifications").getByText("A run is already in progress.")).toBeVisible();
  expect(attempts).toBe(1);
  await expect(scheduleRegion(page)).toContainText("Running since");
  await expect(page.getByRole("button", { name: "Run again" })).toBeDisabled();
  expect(reads()).toBe(2);
});

test("a run that is under way when the screen opens keeps the earlier result and cannot be started again", async ({ page }) => {
  await openConnection(page, running);
  await expect(scheduleRegion(page)).toContainText("Running since");
  await expect(page.getByRole("button", { name: "Run again" })).toBeDisabled();
  await expect(rowOf(accountsTable(page), "Priya Shah")).toBeVisible();
});

test("a disconnected connector says the schedule stopped and cannot run", { tag: "@matrix" }, async ({ page }) => {
  await openConnection(page, { ...configured, schedule: null, disconnected: true, nextRunAt: null });
  await expect(page.getByText("Microsoft Entra ID is disconnected")).toBeVisible();
  await expect(page.getByRole("link", { name: "Open Connectors" })).toHaveAttribute("href", "/connectors");
  await expect(page.getByRole("button", { name: "Run again" })).toBeDisabled();
  await expect(page.getByRole("button", { name: "Enable schedule" })).toBeDisabled();
  await expect(page.getByRole("region", { name: "Schedule" })).toContainText("Stopped");
  await expectAccessible(page);
});

test("an operator enables the schedule from a day's interval, edits it and disables it, all through a menu and a dialog", { tag: "@matrix" }, async ({ page }) => {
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
  const schedule = scheduleRegion(page);
  await expect(schedule).toContainText("Not set up");
  // Turned off, the one next step is a visible secondary button, and there is no menu to open.
  await expect(schedule.getByRole("button", { name: "Schedule actions" })).toHaveCount(0);
  const enable = schedule.getByRole("button", { name: "Enable schedule" });
  expect(await fillOf(enable)).toBe(await fillOf(page.getByRole("button", { name: "Run again" })));
  await enable.click();
  const dialog = page.getByRole("dialog", { name: "Enable schedule" });
  await expect(dialog.getByLabel("Interval (hours)")).toHaveValue("24");
  // The dialog holds the interval and nothing else.
  await expect(dialog.getByRole("textbox")).toHaveCount(1);
  expect((await boxOf(dialog)).width).toBeLessThanOrEqual(page.viewportSize()?.width ?? 1440);
  await expectAccessible(page);
  await dialog.getByRole("button", { name: "Enable schedule" }).click();
  await expect(dialog).toBeHidden();
  await expect(schedule).toContainText("Every 24 hours");

  // Turned on, Edit schedule and Disable schedule are the two items of one menu, and no visible button.
  await expect(schedule.getByRole("button", { name: /^(Edit|Disable|Enable) schedule$/ })).toHaveCount(0);
  await openScheduleMenu(page);
  await expect(page.getByRole("menuitem")).toHaveCount(2);
  await scheduleMenuItem(page, "Edit schedule").click();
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
  await expect(schedule).toContainText("Every 12 hours");

  await openScheduleMenu(page);
  await scheduleMenuItem(page, "Disable schedule").click();
  await expect(schedule).toContainText("Off");
  await expect(schedule.getByRole("button", { name: "Enable schedule" })).toBeVisible();
  await expect(schedule.getByRole("button", { name: "Schedule actions" })).toHaveCount(0);
  expect(saved).toEqual([
    { enabled: true, intervalHours: 24 },
    { enabled: true, intervalHours: 12 },
    { enabled: false, intervalHours: 12 },
  ]);
  // The saved connection comes back with each change; nothing is read again.
  expect(reads()).toBe(1);
});

test("shows whether each account is registered for MFA beside whether it is capable, with the methods registered", { tag: "@matrix" }, async ({ page }) => {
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

test("from 640 px every column of the accounts table, Outcome last, fits inside the table", { tag: "@matrix" }, async ({ page }) => {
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
  const schedule = scheduleRegion(page);
  await openScheduleMenu(page);
  await scheduleMenuItem(page, "Disable schedule").click();
  await expectOneToastOnly(page);
  expect(attempts).toBe(1);
  // No form is open to show it, the schedule is still on, and the menu item is usable again.
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(schedule).toContainText("Every 24 hours");
  await dismissToasts(page);
  await openScheduleMenu(page);
  await expect(scheduleMenuItem(page, "Disable schedule")).toBeEnabled();
});

test("a schedule that is on cannot be edited while the connector is disconnected, but can still be turned off", async ({ page }) => {
  await openConnection(page, { ...configured, disconnected: true, nextRunAt: null });
  const saved: unknown[] = [];
  await page.route("**/api/connectors/entra/schedule", (route) => {
    const body = route.request().postDataJSON() as { enabled: boolean; intervalHours: number };
    saved.push(body);
    return route.fulfill({ json: { ...configured, disconnected: true, schedule: body, nextRunAt: null } });
  });
  await openScheduleMenu(page);
  await expect(scheduleMenuItem(page, "Edit schedule")).toBeDisabled();
  await expect(scheduleMenuItem(page, "Disable schedule")).toBeEnabled();
  await scheduleMenuItem(page, "Disable schedule").click();
  await expect(scheduleRegion(page)).toContainText("Off");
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

test("fits a 360 px screen with long names and no horizontal scroll", { tag: "@matrix" }, async ({ page }) => {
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

test("the heading-row actions end the row, and take the full width under the heading on a narrow screen", { tag: "@matrix" }, async ({ page }) => {
  const { serve } = await openConnection(page, configured);
  const narrow = isNarrowScreen(page);
  const result = section(page, "Administrator MFA");
  const resultHeading = await boxOf(result.getByRole("heading", { name: "Administrator MFA", level: 2 }));
  const resultArea = await boxOf(result);
  const link = await boxOf(result.getByRole("link", { name: "Open check" }));
  const run = await boxOf(result.getByRole("button", { name: "Run again" }));
  const scheduleHeading = await boxOf(scheduleRegion(page).getByRole("heading", { name: "Schedule", level: 2 }));
  const menu = await boxOf(scheduleRegion(page).getByRole("button", { name: "Schedule actions" }));
  if (narrow) {
    for (const action of [link, run]) {
      expect(action.y).toBeGreaterThanOrEqual(resultHeading.y + resultHeading.height);
      expect(action.width).toBeGreaterThanOrEqual(resultArea.width - 1);
    }
    // The menu is an icon button: it keeps the end of its heading row.
    expect(Math.abs(centreY(menu) - centreY(scheduleHeading))).toBeLessThan(menu.height);
    expect(menu.x).toBeGreaterThanOrEqual(scheduleHeading.x + scheduleHeading.width);
  } else {
    for (const action of [link, run]) {
      expect(Math.abs(centreY(action) - centreY(resultHeading))).toBeLessThan(action.height);
      expect(action.x).toBeGreaterThanOrEqual(resultHeading.x + resultHeading.width);
    }
    expect(link.x + link.width).toBeLessThanOrEqual(run.x);
    expect(Math.abs(centreY(menu) - centreY(scheduleHeading))).toBeLessThan(menu.height);
  }
  // A schedule that is off offers Enable schedule in the same place, by the same rule.
  serve({ ...configured, schedule: null, nextRunAt: null });
  await page.reload();
  const schedule = scheduleRegion(page);
  const scheduleOffHeading = await boxOf(schedule.getByRole("heading", { name: "Schedule", level: 2 }));
  const enable = await boxOf(schedule.getByRole("button", { name: "Enable schedule" }));
  if (narrow) {
    expect(enable.y).toBeGreaterThanOrEqual(scheduleOffHeading.y + scheduleOffHeading.height);
    expect(enable.width).toBeGreaterThanOrEqual((await boxOf(schedule)).width - 1);
  } else {
    expect(Math.abs(centreY(enable) - centreY(scheduleOffHeading))).toBeLessThan(enable.height);
    expect(enable.x).toBeGreaterThanOrEqual(scheduleOffHeading.x + scheduleOffHeading.width);
  }
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()?.width ?? 1440);
});

test("is reached from Connectors for an operator, and is not offered to a reviewer", { tag: "@matrix" }, async ({ page }) => {
  await openConnection(page, configured);
  const operatorNavigation = await openNavigation(page);
  await expect(operatorNavigation.getByRole("link", { name: "Microsoft Entra ID", exact: true })).toHaveCount(0);
  await page.route(/\/api\/connectors\/inventory$/, (route) => route.fulfill({ json: { access: operator, connectors: [] } }));
  for (const path of [/\/api\/connectors\/google-cloud$/, /\/api\/connectors\/slack$/, /\/api\/email-domains$/]) {
    await page.route(path, (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  }
  await page.goto("/connectors");
  await expect(page.getByRole("table", { name: "Connectors" }).getByRole("link", { name: "Microsoft Entra ID", exact: true }))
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
