import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type { OktaAccountResult, OktaConnection, OktaRun } from "../src/okta-connection/transport";
import { scanAccessibility } from "./support/accessibility";
import { expectNotSetUp } from "./support/notSetUp";
import { notifications } from "./support/toast";

type Connector = components["schemas"]["ConnectorInventoryItem"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" } satisfies WorkspaceAccess;
const participant = { workspaceId: "northwind", memberId: "jonas-weber", role: "participant" } satisfies WorkspaceAccess;
const path = "**/api/connectors/okta";
const finishedAt = "2026-12-05T09:00:00Z";

const PRIYA = "00upriya0shah0000001";
const MARCUS = "00umarcus0lee0000002";
const AIKO = "00uaiko0tanaka000003";
const SAM = "00usam0carter0000004";
const LENA = "00ulena0novak0000005";

function account(overrides: Partial<OktaAccountResult> & Pick<OktaAccountResult, "userId" | "login">): OktaAccountResult {
  return {
    status: "ACTIVE",
    standing: "evaluated",
    roles: [],
    factorTypes: [],
    enrollment: null,
    smsOrVoiceOnly: false,
    enforcement: null,
    appliedRuleId: null,
    appliedRuleName: null,
    outcome: null,
    exclusion: null,
    ...overrides,
  };
}

const accounts: OktaAccountResult[] = [
  account({
    userId: PRIYA, login: "priya.shah@northwind.example",
    roles: [{ roleType: "SUPER_ADMIN", label: "Super Administrator", groupId: null }], factorTypes: ["push"],
    enrollment: "enrolled", enforcement: "enforced", appliedRuleId: "ruladmins", appliedRuleName: "Administrators", outcome: "passed",
  }),
  account({
    userId: MARCUS, login: "marcus.lee@northwind.example",
    roles: [{ roleType: "ORG_ADMIN", label: "Organization Administrator", groupId: null }], factorTypes: ["token:software:totp"],
    enrollment: "enrolled", enforcement: "not_enforced", appliedRuleId: "rulcontractors", appliedRuleName: "Contractors", outcome: "failed",
  }),
  account({
    userId: AIKO, login: "aiko.tanaka@northwind.example",
    roles: [{ roleType: "APP_ADMIN", label: "Application Administrator", groupId: null }],
    enrollment: "not_enrolled", enforcement: "enforced", appliedRuleId: "ruladmins", appliedRuleName: "Administrators", outcome: "failed",
  }),
  account({
    userId: SAM, login: "sam.carter@northwind.example", status: "DEPROVISIONED", standing: "deactivated",
    roles: [{ roleType: "HELP_DESK_ADMIN", label: "Help Desk Administrator", groupId: null }],
  }),
  account({
    userId: LENA, login: "lena.novak@northwind.example", standing: "outside_roster",
    roles: [{ roleType: "USER_ADMIN", label: "Group Administrator", groupId: "00gsupportadmins0003" }],
  }),
];

function run(overrides: Partial<OktaRun> = {}, missingScopes: string[] = []): OktaRun {
  return {
    trigger: "manual",
    startedAt: "2026-12-05T08:59:30Z",
    finishedAt,
    outcome: "failed",
    failure: null,
    checkId: "check-okta-admin-mfa",
    receipt: {
      ruleVersion: "okta.admin-mfa@1",
      inputs: { org: "northwind.okta.com", missingScopes },
      assessment: {
        outcome: "failed",
        coverage: "partial",
        coverageReasons: ["unconfirmed_roster"],
        enrollment: { satisfied: 2, total: 3 },
        enforcement: { satisfied: 2, total: 3 },
        accounts,
        differences: [{ userId: LENA, kind: "unexpected" }],
      },
    },
    ...overrides,
  } as OktaRun;
}

const scopes = [
  ["okta.users.read", "Each administrator's status, enrolled factors, authenticator enrollments and groups."],
  ["okta.roles.read", "Who holds an admin role, and the roles each user and group holds."],
  ["okta.groups.read", "Every group and its members, to find roles held through a group."],
  ["okta.policies.read", "The Okta Admin Console authentication policy and its rules."],
] as const;

function connection(overrides: Partial<OktaConnection> = {}, missing: string[] = []): OktaConnection {
  return {
    access: operator,
    configured: true,
    org: "northwind.okta.com",
    health: "verified",
    disconnected: false,
    schedule: { enabled: true, intervalHours: 24 },
    nextRunAt: "2026-12-06T09:00:00Z",
    running: false,
    scopes: scopes.map(([scope, purpose]) => ({ scope, purpose, granted: !missing.includes(scope) })),
    latestRun: run({}, missing),
    roster: [PRIYA, MARCUS, AIKO, SAM].map((userId) => ({
      userId, decision: "expected", reason: null, expiresOn: null,
      decidedBy: { id: "priya-shah", displayName: "Priya Shah", active: true }, decidedAt: "2026-12-04T10:00:00Z",
    })),
    ...overrides,
  } as OktaConnection;
}

async function mockSession(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
}

async function expectAccessible(page: Page) {
  const results = await scanAccessibility(page, (axe) =>
    axe.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"]));
  expect(results.violations.map(({ id, nodes }) => ({ id, targets: nodes.map(({ target }) => target) }))).toEqual([]);
}

async function expectNoHorizontalOverflow(page: Page) {
  const { content, viewport } = await page.evaluate(() => ({
    content: document.documentElement.scrollWidth,
    viewport: document.documentElement.clientWidth,
  }));
  expect(content).toBeLessThanOrEqual(viewport);
}

function row(page: Page, login: string) {
  return page.getByRole("table", { name: "Okta administrators" }).getByRole("row").filter({ hasText: login });
}

test("shows enrollment and enforcement apart for each administrator, by login and never by Okta ID", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  let reads = 0;
  await page.route(path, (route) => {
    reads += 1;
    return route.fulfill({ json: connection() });
  });
  await page.goto("/okta");
  const header = page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) });
  await expect(header.getByRole("heading", { name: "Okta", level: 1 })).toBeVisible();
  await expect(header).toContainText("Connected");

  const facts = page.getByRole("region", { name: "Connection" });
  await expect(facts).toContainText("northwind.okta.com");
  await expect(facts).toContainText("Every 24 hours");
  await expect(facts.locator(`time[datetime='${finishedAt}']`)).toHaveCount(1);
  await expect(facts).not.toContainText("Connected");

  const testsRegion = page.getByRole("region", { name: "Tests" });
  await expect(testsRegion.getByRole("link", { name: "Administrator multi-factor authentication" }))
    .toHaveAttribute("href", "/tests?rule=okta.admin-mfa");
  await expect(testsRegion).toContainText("Failed");
  await expect(testsRegion.getByRole("link", { name: "Open check" })).toHaveAttribute("href", /check-okta-admin-mfa/);

  const admins = page.getByRole("region", { name: "Administrators" });
  await expect(admins).toContainText("2 of 3 enrolled");
  await expect(admins).toContainText("2 of 3 enforced");

  await expect(row(page, "priya.shah@northwind.example")).toContainText("Enrolled");
  await expect(row(page, "priya.shah@northwind.example")).toContainText("Two factors required");
  await expect(row(page, "marcus.lee@northwind.example")).toContainText("One factor allowed");
  await expect(row(page, "marcus.lee@northwind.example")).toContainText("Rule: Contractors");
  await expect(row(page, "aiko.tanaka@northwind.example")).toContainText("Not enrolled");
  await expect(row(page, "aiko.tanaka@northwind.example")).toContainText("Two factors required");
  await expect(row(page, "sam.carter@northwind.example")).toContainText("Deactivated");
  await expect(row(page, "lena.novak@northwind.example")).toContainText("Group administrator through a group");
  await expect(row(page, "lena.novak@northwind.example")).toContainText("Not in the roster");
  await expect(page.getByRole("status").filter({ hasText: "1 administrator differs from the roster" })).toBeVisible();

  for (const id of [PRIYA, MARCUS, AIKO, SAM, LENA, "00gsupportadmins0003"]) {
    await expect(page.getByText(id)).toHaveCount(0);
  }
  expect(reads).toBe(1);
  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);
});

test("a run missing one scope names it, and the access list shows which one", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection({}, ["okta.policies.read"]) }));
  await page.goto("/okta");
  await expect(page.getByRole("status").filter({ hasText: "Okta did not grant okta.policies.read" })).toBeVisible();
  const list = page.getByRole("list", { name: "Okta access" });
  await expect(list.getByRole("listitem")).toHaveCount(4);
  await expect(list.getByRole("listitem").filter({ hasText: "okta.policies.read" })).toContainText("Missing");
  await expect(list.getByRole("listitem").filter({ hasText: "okta.users.read" })).toContainText("Granted");
  await expectNoHorizontalOverflow(page);
});

test("a refused key is named without the API's code, and nothing is shown as read", async ({ page }) => {
  await mockSession(page, operator);
  // As the API answers a refused key: each confirmed roster account is listed as not read, and no
  // scope was checked.
  const refused = run({ outcome: "insufficient_evidence", failure: "key_refused" });
  refused.receipt.assessment = {
    ...refused.receipt.assessment,
    outcome: "insufficient_evidence",
    coverage: "unknown",
    coverageReasons: ["missing_permission"],
    enrollment: { satisfied: 0, total: 0 },
    enforcement: { satisfied: 0, total: 0 },
    accounts: [PRIYA, MARCUS, AIKO, SAM].map((userId) => account({ userId, login: null, status: null, standing: "unread" })),
    differences: [],
  };
  await page.route(path, (route) => route.fulfill({
    json: { ...connection({ health: "revoked", latestRun: refused }), scopes: scopes.map(([scope, purpose]) => ({ scope, purpose, granted: null })) },
  }));
  await page.goto("/okta");
  await expect(page.getByRole("alert").filter({ hasText: "Okta refused the service app's key" })).toBeVisible();
  await expect(page.getByRole("region", { name: "Tests" })).toContainText("Insufficient evidence");
  const rows = page.getByRole("table", { name: "Okta administrators" }).getByRole("row").filter({ hasText: "Account not read" });
  await expect(rows).toHaveCount(4);
  await expect(rows.filter({ hasText: "Not read" })).toHaveCount(4);
  // The run never reached Okta, so it cannot say an account holds no admin role.
  await expect(page.getByText("No admin role")).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Administrators" }).getByText("Enrolled", { exact: true })).toHaveCount(0);
  const list = page.getByRole("list", { name: "Okta access" });
  await expect(list.getByRole("listitem").filter({ hasText: "Not checked yet" })).toHaveCount(4);
  await expect(list.getByText("Granted", { exact: true })).toHaveCount(0);
  await expect(page.getByText("key_refused")).toHaveCount(0);
  for (const id of [PRIYA, MARCUS, AIKO, SAM]) {
    await expect(page.getByText(id)).toHaveCount(0);
  }
});

test("an account listed without being evaluated fills every column, and the page shows one notice", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection({}, ["okta.policies.read"]) }));
  await page.goto("/okta");
  // Below 640 px a row is one cell that lists only what applies to the account.
  const wide = (page.viewportSize()?.width ?? 1440) >= 640;
  for (const login of ["sam.carter@northwind.example", "lena.novak@northwind.example"]) {
    const cells = row(page, login).getByRole("cell");
    await expect(cells).toHaveCount(wide ? 5 : 1);
    if (wide) {
      for (const column of [1, 2, 3]) {
        await expect(cells.nth(column)).toHaveText(/\S/);
      }
    }
  }
  await expect(row(page, "sam.carter@northwind.example").getByRole("cell").first()).toContainText("Deactivated");
  // A missing scope and an open roster difference: one notice, the scope's.
  await expect(page.getByRole("status").filter({ hasText: "Okta did not grant okta.policies.read" })).toBeVisible();
  await expect(page.getByText("1 administrator differs from the roster")).toHaveCount(0);
});

test("an account whose only factor is SMS or a voice call is enrolled and says so, and Duo is named", async ({ page }) => {
  await mockSession(page, operator);
  const phone = account({
    userId: AIKO, login: "aiko.tanaka@northwind.example",
    roles: [{ roleType: "APP_ADMIN", label: "Application Administrator", groupId: null }], factorTypes: ["sms", "call"],
    enrollment: "enrolled", smsOrVoiceOnly: true, enforcement: "enforced", appliedRuleId: "ruladmins", appliedRuleName: "Administrators", outcome: "passed",
  });
  const duo = account({
    userId: MARCUS, login: "marcus.lee@northwind.example",
    roles: [{ roleType: "ORG_ADMIN", label: "Organization Administrator", groupId: null }], factorTypes: ["web", "sms"],
    enrollment: "enrolled", enforcement: "enforced", appliedRuleId: "ruladmins", appliedRuleName: "Administrators", outcome: "passed",
  });
  const passed = run({ outcome: "passed" });
  passed.receipt.assessment = { ...passed.receipt.assessment, outcome: "passed", accounts: [phone, duo], differences: [] };
  await page.route(path, (route) => route.fulfill({ json: connection({ latestRun: passed }) }));
  await page.goto("/okta");
  await expect(row(page, "aiko.tanaka@northwind.example")).toContainText("Enrolled");
  await expect(row(page, "aiko.tanaka@northwind.example")).toContainText("SMS or voice only");
  await expect(row(page, "aiko.tanaka@northwind.example")).toContainText("Passed");
  // A stronger factor beside SMS: the factors are named, with Duo as Duo and not as "web".
  await expect(row(page, "marcus.lee@northwind.example")).toContainText("Duo, SMS");
  await expect(row(page, "marcus.lee@northwind.example")).not.toContainText("SMS or voice only");
  await expect(row(page, "marcus.lee@northwind.example")).not.toContainText("web");
});

test("an administrator Okta enrolled through authenticators its factor list does not show is never called password only", async ({ page }) => {
  await mockSession(page, operator);
  // Identity Engine: an active phone beside a security key enrolls an account whose factor list is empty, or lists only email.
  const strong = account({
    userId: MARCUS, login: "marcus.lee@northwind.example",
    roles: [{ roleType: "ORG_ADMIN", label: "Organization Administrator", groupId: null }], factorTypes: [],
    enrollment: "enrolled", enforcement: "enforced", appliedRuleId: "ruladmins", appliedRuleName: "Administrators", outcome: "passed",
  });
  const withEmail = account({
    userId: LENA, login: "lena.novak@northwind.example",
    roles: [{ roleType: "USER_ADMIN", label: "Group Administrator", groupId: null }], factorTypes: ["email"],
    enrollment: "enrolled", enforcement: "enforced", appliedRuleId: "ruladmins", appliedRuleName: "Administrators", outcome: "passed",
  });
  const passwordOnly = account({
    userId: AIKO, login: "aiko.tanaka@northwind.example",
    roles: [{ roleType: "APP_ADMIN", label: "Application Administrator", groupId: null }],
    enrollment: "not_enrolled", enforcement: "enforced", appliedRuleId: "ruladmins", appliedRuleName: "Administrators", outcome: "failed",
  });
  const decided = run();
  decided.receipt.assessment = { ...decided.receipt.assessment, accounts: [strong, withEmail, passwordOnly], differences: [] };
  await page.route(path, (route) => route.fulfill({ json: connection({ latestRun: decided }) }));
  await page.goto("/okta");
  for (const login of ["marcus.lee@northwind.example", "lena.novak@northwind.example"]) {
    await expect(row(page, login)).toContainText("Enrolled");
    await expect(row(page, login)).toContainText("authenticator");
    await expect(row(page, login)).not.toContainText("Password only");
  }
  // Email is not what enrolled the account, so the cell does not offer it as the reason.
  await expect(row(page, "lena.novak@northwind.example")).not.toContainText("Email");
  // Only an account that is not enrolled is password only.
  await expect(row(page, "aiko.tanaka@northwind.example")).toContainText("Not enrolled");
  await expect(row(page, "aiko.tanaka@northwind.example")).toContainText("Password only");
});

test("every column of the administrators table, its actions menu included, is within reach", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection() }));
  await page.goto("/okta");
  const table = page.getByRole("table", { name: "Okta administrators" });
  await expect(table).toBeVisible();
  await table.scrollIntoViewIfNeeded();
  for (const header of await table.getByRole("columnheader").all()) {
    await expect(header).toBeInViewport({ ratio: 1 });
  }
  await expect(page.getByRole("button", { name: "Roster actions for priya.shah@northwind.example" })).toBeInViewport({ ratio: 1 });
});

test("an administrator's cell says each fact once, and the roster decision shows only when it differs from the run", async ({ page }) => {
  await mockSession(page, operator);
  const lenaExclusion = { userId: LENA, reason: "Covers support until the new hire starts", expiresOn: "2026-12-31" };
  const excluded = run();
  excluded.receipt.assessment = {
    ...excluded.receipt.assessment,
    differences: [],
    accounts: accounts.map((entry) => entry.userId === LENA ? { ...entry, standing: "excluded", exclusion: lenaExclusion } : entry),
  };
  await page.route(path, (route) => route.fulfill({
    json: connection({
      latestRun: excluded,
      roster: [...connection().roster, {
        userId: LENA, decision: "excluded", reason: lenaExclusion.reason, expiresOn: lenaExclusion.expiresOn,
        decidedBy: { id: "priya-shah", displayName: "Priya Shah", active: true }, decidedAt: "2026-12-04T10:00:00Z",
      }],
    }),
  }));
  await page.goto("/okta");
  // The exclusion's day and the word Excluded are said once, not again as a roster decision.
  const lena = await row(page, "lena.novak@northwind.example").getByRole("cell").first().innerText();
  expect(lena.match(/31 Dec 2026/g)).toHaveLength(1);
  expect(lena.match(/Excluded/g)).toHaveLength(1);
  // The run and the decision agree for every other row, so no row repeats "In the roster".
  await expect(page.getByRole("table", { name: "Okta administrators" }).getByText("In the roster")).toHaveCount(0);
});

test("the connection facts are one row at desktop widths", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection() }));
  await page.goto("/okta");
  const region = page.getByRole("region", { name: "Connection" });
  await expect(region).toContainText("northwind.okta.com");
  const labels = ["Org", "Schedule", "Latest run", "Next run"];
  const tops: number[] = [];
  for (const label of labels) {
    const box = await region.getByText(label, { exact: true }).last().boundingBox();
    tops.push(Math.round(box?.y ?? -1));
  }
  expect(tops.every((top) => top >= 0)).toBe(true);
  // From 1024 px up the four facts share one row; below it they may wrap.
  if ((page.viewportSize()?.width ?? 0) >= 1024) expect(new Set(tops).size).toBe(1);
});

test("Run again is a secondary action: a connected connection has no primary", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection() }));
  await page.goto("/okta");
  await expect(page.getByRole("button", { name: "Run again" })).toHaveAttribute("data-variant", "secondary");
});

test("no schedule runs until an operator enables it; once on, Edit and Disable schedule are in the menu", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  const posts: unknown[] = [];
  let current = connection({ schedule: null, nextRunAt: null });
  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route(`${path}/schedule`, (route) => {
    const body = route.request().postDataJSON() as { intervalHours: number; enabled: boolean };
    posts.push(body);
    current = {
      ...current,
      schedule: { enabled: body.enabled, intervalHours: body.intervalHours },
      nextRunAt: body.enabled ? "2026-12-05T21:00:00Z" : null,
    };
    return route.fulfill({ json: current });
  });
  await page.goto("/okta");
  const facts = page.getByRole("region", { name: "Connection" });
  await expect(facts).toContainText("Off");
  await expect(facts).toContainText("Not scheduled");
  const menu = page.getByRole("button", { name: "Okta connection actions" });
  await expect(menu).toBeVisible();
  await menu.click();
  await expect(page.getByRole("menuitem", { name: "Edit schedule" })).toHaveCount(0);
  await expect(page.getByRole("menuitem", { name: "Disable schedule" })).toHaveCount(0);
  await page.keyboard.press("Escape");

  const enable = page.getByRole("button", { name: "Enable schedule" });
  await expect(enable).toHaveAttribute("data-variant", "secondary");
  await enable.click();
  const dialog = page.getByRole("dialog", { name: "Enable schedule" });
  const interval = dialog.getByLabel("Interval (hours)");
  await expect(interval).toHaveValue("24");
  await interval.fill("169");
  await expect(dialog.getByRole("button", { name: "Enable schedule" })).toBeDisabled();
  await interval.fill("12");
  await dialog.getByRole("button", { name: "Enable schedule" }).click();
  await expect(dialog).toBeHidden();
  await expect(notifications(page).getByText("Schedule saved")).toBeVisible();
  expect(posts).toEqual([{ workspaceId: operator.workspaceId, memberId: operator.memberId, intervalHours: 12, enabled: true }]);
  await expect(facts).toContainText("Every 12 hours");
  await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
  // The menu sits beside Run again in the header at the same height.
  const runHeight = (await page.getByRole("button", { name: "Run again" }).boundingBox())?.height;
  expect((await menu.boundingBox())?.height).toBe(runHeight);

  await menu.click();
  await page.getByRole("menuitem", { name: "Edit schedule" }).click();
  const edit = page.getByRole("dialog", { name: "Edit schedule" });
  await expect(edit.getByLabel("Interval (hours)")).toHaveValue("12");
  await edit.getByRole("button", { name: "Cancel" }).click();
  await expect(edit).toBeHidden();

  await menu.click();
  await page.getByRole("menuitem", { name: "Disable schedule" }).click();
  await expect(notifications(page).getByText("Schedule turned off")).toBeVisible();
  expect(posts).toHaveLength(2);
  expect(posts[1]).toEqual({ workspaceId: operator.workspaceId, memberId: operator.memberId, intervalHours: 12, enabled: false });
  await expect(facts).toContainText("Off");
  await expect(facts).toContainText("Not scheduled");
  await expect(page.getByRole("button", { name: "Enable schedule" })).toBeVisible();
  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);
});

test("the header menu links to Setup check and Connectors, and Disconnect confirms before stopping runs", async ({ page }) => {
  await mockSession(page, operator);
  let current = connection();
  let disconnected = 0;
  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route("**/api/connectors/inventory/okta/disconnect", (route) => {
    disconnected += 1;
    current = connection({ disconnected: true, nextRunAt: null });
    return route.fulfill({
      json: {
        access: operator,
        connector: {
          provider: "okta",
          collection: "disconnected",
          health: "disconnected",
          healthReason: null,
          resources: ["northwind.okta.com"],
          secretReference: { source: "file", reference: "/run/secrets/okta_service_app_key" },
          previousSecretReference: null,
          rotatedAt: null,
          disconnected: { at: "2026-12-05T10:00:00Z", by: { id: "priya-shah", displayName: "Priya Shah", active: true } },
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
  await page.goto("/okta");

  const menu = page.getByRole("button", { name: "Okta connection actions" });
  await menu.click();
  await expect(page.getByRole("menuitem", { name: "Open Setup check" })).toHaveAttribute("href", "/setup-check");
  await expect(page.getByRole("menuitem", { name: "Manage connectors" })).toHaveAttribute("href", "/connectors");
  await page.getByRole("menuitem", { name: "Disconnect" }).click();

  const confirm = page.getByRole("alertdialog", { name: "Disconnect Okta?" });
  await expect(confirm).toBeVisible();
  await confirm.getByRole("button", { name: "Disconnect" }).click();
  await expect(confirm).toBeHidden();
  expect(disconnected).toBe(1);
  await expect(page.getByRole("main").getByText("Okta is disconnected", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Run again" })).toBeDisabled();

  await menu.click();
  await expect(page.getByRole("menuitem", { name: "Reconnect" })).toBeVisible();
});

test("a disconnected connection cannot turn its schedule on", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection({ disconnected: true, schedule: null, nextRunAt: null }) }));
  await page.goto("/okta");
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Stopped");
  await expect(page.getByRole("button", { name: "Enable schedule" })).toBeDisabled();
});

test("the disconnected notice names Connectors in its sentence and keeps its text width", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection({ disconnected: true, nextRunAt: null }) }));
  await page.goto("/okta");
  const notice = page.getByRole("status").filter({ hasText: "Okta is disconnected" });
  await expect(notice.getByRole("link", { name: "Connectors" })).toHaveAttribute("href", /connectors/);
  await expect(notice).not.toContainText("Connections");
  // The link sits in the sentence, so the text is not squeezed beside it, even at 360 px.
  const width = (await notice.boundingBox())?.width ?? 0;
  const text = await notice.getByText("Scheduled runs are stopped", { exact: false })
    .evaluate((element) => element.closest("div")?.getBoundingClientRect().width ?? 0);
  expect(text).toBeGreaterThan(width * 0.6);
  // A link in running text keeps its line: the touch-target size does not stretch it at 360 px.
  const link = await notice.getByRole("link", { name: "Connectors" }).evaluate((element) => ({
    height: element.getBoundingClientRect().height, line: parseFloat(getComputedStyle(element).lineHeight),
  }));
  expect(link.height).toBeLessThanOrEqual(link.line);
});

test("a refresh that fails keeps the last result on screen with a warning and Retry", async ({ page }) => {
  await mockSession(page, operator);
  let failing = false;
  let reads = 0;
  await page.route(path, (route) => {
    reads += 1;
    return failing ? route.fulfill({ status: 400, json: { error: "bad_request" } }) : route.fulfill({ json: connection() });
  });
  await page.goto("/okta");
  await expect(row(page, "priya.shah@northwind.example")).toBeVisible();
  failing = true;
  // Coming back to the tab reads the connection again.
  await page.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));
  const notice = page.getByRole("status").filter({ hasText: "Okta data could not be refreshed" });
  await expect(notice).toContainText("Showing results loaded at");
  await expect(row(page, "priya.shah@northwind.example")).toBeVisible();
  failing = false;
  const before = reads;
  await notice.getByRole("button", { name: "Retry" }).click();
  await expect(notice).toBeHidden();
  expect(reads).toBeGreaterThan(before);
});

test("Run again after the session ended goes back to sign-in", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection() }));
  await page.route(`${path}/runs`, (route) => route.fulfill({ status: 401, json: { error: "unauthorized" } }));
  await page.goto("/okta");
  await page.getByRole("button", { name: "Run again" }).click();
  await expect(page.getByRole("heading", { level: 1, name: /^Sign in/ })).toBeVisible();
  await expect(page.getByRole("region", { name: "Tests" })).toHaveCount(0);
});

test("a disconnected Okta connection says so, shows no next run and cannot run", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection({ disconnected: true, nextRunAt: null }) }));
  await page.goto("/okta");
  await expect(page.getByRole("status").filter({ hasText: "Okta is disconnected" })).toBeVisible();
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Stopped");
  await expect(page.getByRole("button", { name: "Run again" })).toBeDisabled();
  await expectAccessible(page);
});

test("a participant who opens the Okta address sees View unavailable and the way back", async ({ page }) => {
  await mockSession(page, participant);
  let reads = 0;
  await page.route(`${path}**`, (route) => {
    reads += 1;
    return route.fulfill({ status: 403, json: { error: "forbidden" } });
  });
  await page.goto("/?view=okta");
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Go to My work" })).toBeVisible();
  expect(reads).toBe(0);
});

const controlOwner = {
  ...operator, memberId: "omar-haddad", presets: ["control_owner"],
  capabilities: [{ capability: "contribution", reach: "own_controls" }],
} satisfies WorkspaceAccess;
const complianceManager = {
  ...operator, memberId: "mia-chen", presets: ["compliance_manager"],
  capabilities: [
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
  ],
} satisfies WorkspaceAccess;

for (const member of [controlOwner, complianceManager]) {
  test(`a member without workspace administration (${member.presets.join(", ")}) has no Okta view and reads nothing`, { tag: "@matrix" }, async ({ page }) => {
    await mockSession(page, member);
    let reads = 0;
    await page.route(`${path}**`, (route) => {
      reads += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });
    await page.goto("/okta");
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);
    const narrow = (page.viewportSize()?.width ?? 1440) < 1024;
    if (narrow) await page.getByRole("button", { name: "Open navigation", exact: true }).click();
    const navigation = narrow
      ? page.getByRole("dialog", { name: "Navigation", exact: true })
      : page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    await expect(navigation.getByRole("link", { name: "My work" })).toBeVisible();
    await expect(navigation.getByRole("link", { name: "Okta", exact: true })).toHaveCount(0);
    expect(reads).toBe(0);
  });
}

test("an account whose result the screen cannot read is a load failure, not a broken page", async ({ page }) => {
  await mockSession(page, operator);
  const broken = run();
  broken.receipt.assessment.accounts = [{ ...accounts[0]!, exclusion: { reason: 3 } } as unknown as OktaAccountResult];
  await page.route(path, (route) => route.fulfill({ json: connection({ latestRun: broken }) }));
  await page.goto("/okta");
  // A payload the screen cannot read is retried like any failed read before the failure shows.
  await expect(page.getByRole("alert").filter({ hasText: "Could not load the Okta connection" })).toBeVisible({ timeout: 20_000 });
});

test("an exclusion is saved with its reason and last day, and can be changed from the excluded account", async ({ page }) => {
  await mockSession(page, operator);
  const posts: Record<string, unknown>[] = [];
  let current = connection();
  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route(`${path}/roster/*`, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    posts.push(body);
    current = {
      ...current,
      roster: [...current.roster.filter((entry) => entry.userId !== LENA), {
        userId: LENA, decision: "excluded", reason: body.reason as string, expiresOn: body.expiresOn as string,
        decidedBy: { id: "priya-shah", displayName: "Priya Shah", active: true }, decidedAt: "2026-12-05T09:05:00Z",
      }],
    } as OktaConnection;
    return route.fulfill({ json: current });
  });
  await page.goto("/okta");
  const lena = row(page, "lena.novak@northwind.example");
  await lena.getByRole("button", { name: "Roster actions for lena.novak@northwind.example" }).click();
  await page.getByRole("menuitem", { name: "Exclude" }).click();
  const drawer = page.getByRole("dialog", { name: "Exclude administrator" });
  await drawer.getByLabel("Excluded until (UTC)").fill("2020-01-31");
  await expect(drawer.getByLabel("Excluded until (UTC)")).toHaveAttribute("aria-invalid", "true");
  await drawer.getByLabel("Reason").fill("Covers support until the new hire starts");
  await drawer.getByLabel("Excluded until (UTC)").fill("2999-01-31");
  await drawer.getByRole("button", { name: "Exclude" }).click();
  await expect(notifications(page).getByText("Excluded")).toBeVisible();
  await expect(drawer).toBeHidden();
  expect(posts).toEqual([{
    workspaceId: operator.workspaceId, memberId: operator.memberId, change: "excluded",
    reason: "Covers support until the new hire starts", expiresOn: "2999-01-31",
  }]);
  await expect(lena).toContainText("Excluded until");

  await lena.getByRole("button", { name: "Roster actions for lena.novak@northwind.example" }).click();
  await page.getByRole("menuitem", { name: "Change exclusion" }).click();
  const change = page.getByRole("dialog", { name: "Change exclusion" });
  await expect(change.getByLabel("Reason")).toHaveValue("Covers support until the new hire starts");
  await change.getByLabel("Reason").fill("Covers support until the second new hire starts");
  await change.getByRole("button", { name: "Save exclusion" }).click();
  await expect(change).toBeHidden();
  expect(posts).toHaveLength(2);
  expect(posts[1]).toEqual({
    workspaceId: operator.workspaceId, memberId: operator.memberId, change: "excluded",
    reason: "Covers support until the second new hire starts", expiresOn: "2999-01-31",
  });
});

test("the roster takes an administrator in, and an exclusion needs a reason and an expiry", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  const posts: { url: string; body: Record<string, unknown> }[] = [];
  let current = connection();
  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route(`${path}/roster/*`, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    posts.push({ url: route.request().url(), body });
    current = {
      ...current,
      roster: [...current.roster.filter((entry) => entry.userId !== LENA), {
        userId: LENA, decision: body.change as "expected" | "excluded", reason: (body.reason as string) ?? null,
        expiresOn: (body.expiresOn as string) ?? null,
        decidedBy: { id: "priya-shah", displayName: "Priya Shah", active: true }, decidedAt: "2026-12-05T09:05:00Z",
      }],
    } as OktaConnection;
    return route.fulfill({ json: current });
  });
  await page.goto("/okta");

  const lena = row(page, "lena.novak@northwind.example");
  await expect(lena).toContainText("Not in the roster");
  await expect(lena).not.toContainText("Not decided");
  await lena.getByRole("button", { name: "Roster actions for lena.novak@northwind.example" }).click();
  await page.getByRole("menuitem", { name: "Exclude" }).click();
  const drawer = page.getByRole("dialog", { name: "Exclude administrator" });
  await expect(drawer).toContainText("lena.novak@northwind.example");
  await expect(drawer).toContainText("Give a reason for the exclusion.");
  await expect(drawer.getByRole("button", { name: "Exclude" })).toBeDisabled();
  await drawer.getByLabel("Reason").fill("Break-glass account kept by the support lead");
  await expect(drawer).toContainText("Choose the last day the exclusion covers.");
  await drawer.getByRole("button", { name: "Cancel" }).click();
  await page.getByRole("alertdialog").getByRole("button", { name: "Discard changes" }).click();
  await expect(drawer).toBeHidden();
  expect(posts).toEqual([]);

  await lena.getByRole("button", { name: "Roster actions for lena.novak@northwind.example" }).click();
  await page.getByRole("menuitem", { name: "Add to roster" }).click();
  await expect(notifications(page).getByText("Added to the roster")).toBeVisible();
  await expect(lena).toContainText("In the roster");
  expect(posts).toHaveLength(1);
  expect(posts[0]!.url).toMatch(new RegExp(`/api/connectors/okta/roster/${LENA}$`));
  expect(posts[0]!.body).toEqual({ workspaceId: operator.workspaceId, memberId: operator.memberId, change: "expected" });
  await expectNoHorizontalOverflow(page);
});

test("Run now starts a run and shows it in progress", async ({ page }) => {
  await mockSession(page, operator);
  const posts: unknown[] = [];
  let current = connection({ latestRun: null, roster: [] });
  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route(`${path}/runs`, (route) => {
    posts.push(route.request().postDataJSON());
    current = { ...current, running: true };
    return route.fulfill({ status: 202, json: current });
  });
  await page.goto("/okta");
  const testsRegion = page.getByRole("region", { name: "Tests" });
  await expect(testsRegion).toContainText("Not run");
  await expect(page.getByRole("button", { name: "Run again" })).toHaveCount(0);
  await page.getByRole("button", { name: "Run now" }).click();
  await expect(testsRegion.getByText("Run in progress").first()).toBeVisible();
  await expect(page.getByRole("button", { name: "Run now" })).toBeDisabled();
  expect(posts).toEqual([{ workspaceId: operator.workspaceId, memberId: operator.memberId }]);
});

test("Run again while another run holds the org says so without the API's code", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection() }));
  await page.route(`${path}/runs`, (route) => route.fulfill({ status: 409, json: { error: "okta_run_in_progress" } }));
  await page.goto("/okta");
  await page.getByRole("button", { name: "Run again" }).click();
  await expect(notifications(page).getByText("A run is already in progress")).toBeVisible();
  await expect(page.getByText("okta_run_in_progress")).toHaveCount(0);
});

test("an operator whose server has no Okta org sees Not set up and no actions", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({
    json: connection({ configured: false, org: null, health: "not_configured", schedule: null, nextRunAt: null, latestRun: null, roster: [] }),
  }));
  await page.goto("/okta");
  const group = page.getByRole("group", { name: "Okta" });
  await expectNotSetUp(group, { isOperator: true });
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
  await expect(group.getByRole("heading")).toHaveCount(0);
  await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
  await expectAccessible(page);
});

test("reviewers have no Okta view and read nothing", async ({ page }) => {
  await mockSession(page, reviewer);
  let reads = 0;
  await page.route(`${path}**`, (route) => {
    reads += 1;
    return route.fulfill({ status: 403, json: { error: "forbidden" } });
  });
  await page.goto("/okta");
  await expect(page.getByRole("link", { name: "Okta", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);
  expect(reads).toBe(0);
});

test("the Connectors screen lists Okta, links to its page and shows its key file as the secret reference", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  const okta: Connector = {
    provider: "okta",
    collection: "connected",
    health: "healthy",
    healthReason: null,
    resources: ["northwind.okta.com"],
    secretReference: { source: "file", reference: "/run/secrets/okta_service_app_key" },
    previousSecretReference: null,
    rotatedAt: null,
    disconnected: null,
    lastAttemptAt: finishedAt,
    lastCompleteRunAt: finishedAt,
    lastRunCoverage: "complete",
    nextRunAt: "2026-12-06T09:00:00Z",
    collectedResource: null,
    secretProblem: null,
    actions: { validate: false, changeScope: false, rotateSecret: false },
  };
  await page.route(/\/api\/connectors\/inventory$/, (route) => route.fulfill({ json: { access: operator, connectors: [okta] } }));
  await page.goto("/connectors");
  const okRow = page.getByRole("table", { name: "Connectors" }).getByRole("row").filter({ hasText: "Okta" });
  await expect(okRow.getByRole("link", { name: "Okta", exact: true })).toHaveAttribute("href", "/okta");
  // The secret reference has its own column from 640 px; below that the row keeps its name, status and last run.
  if ((page.viewportSize()?.width ?? 1440) >= 640) await expect(okRow).toContainText("okta_service_app_key");
  await expectNoHorizontalOverflow(page);
});
