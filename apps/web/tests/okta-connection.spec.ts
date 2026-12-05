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
    intervalHours: 24,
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

test("shows enrollment and enforcement apart for each administrator, by login and never by Okta ID", async ({ page }) => {
  await mockSession(page, operator);
  let reads = 0;
  await page.route(path, (route) => {
    reads += 1;
    return route.fulfill({ json: connection() });
  });
  await page.goto("/okta");
  await expect(page.getByRole("heading", { name: "Okta", level: 1 })).toBeVisible();
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("northwind.okta.com");
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Every 24 hours");

  const result = page.getByRole("region", { name: "Administrator multi-factor authentication" });
  await expect(result).toContainText("Failed");
  await expect(result).toContainText("2 of 3 enrolled");
  await expect(result).toContainText("2 of 3 enforced");
  await expect(result.getByRole("link", { name: "Open check" })).toHaveAttribute("href", /check-okta-admin-mfa/);

  await expect(row(page, "priya.shah@northwind.example")).toContainText("Enrolled");
  await expect(row(page, "priya.shah@northwind.example")).toContainText("Two factors required");
  await expect(row(page, "marcus.lee@northwind.example")).toContainText("One factor allowed");
  await expect(row(page, "marcus.lee@northwind.example")).toContainText("Rule: Contractors");
  await expect(row(page, "aiko.tanaka@northwind.example")).toContainText("Not enrolled");
  await expect(row(page, "aiko.tanaka@northwind.example")).toContainText("Two factors required");
  await expect(row(page, "sam.carter@northwind.example")).toContainText("Deactivated");
  await expect(row(page, "lena.novak@northwind.example")).toContainText("Group administrator through a group");
  await expect(row(page, "lena.novak@northwind.example")).toContainText("Not in the roster");
  await expect(result.getByRole("status")).toContainText("1 administrator differs from the roster");

  for (const id of [PRIYA, MARCUS, AIKO, SAM, LENA, "00gsupportadmins0003"]) {
    await expect(page.getByText(id)).toHaveCount(0);
  }
  expect(reads).toBe(1);
  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);
});

test("a run missing one scope names it, and the scope list shows which one", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection({}, ["okta.policies.read"]) }));
  await page.goto("/okta");
  await expect(page.getByRole("status").filter({ hasText: "Okta did not grant okta.policies.read" })).toBeVisible();
  const list = page.getByRole("list", { name: "Okta scopes" });
  await expect(list.getByRole("listitem")).toHaveCount(4);
  await expect(list.getByRole("listitem").filter({ hasText: "okta.policies.read" })).toContainText("Missing");
  await expect(list.getByRole("listitem").filter({ hasText: "okta.users.read" })).toContainText("Granted");
  await expectNoHorizontalOverflow(page);
});

test("a refused key is named without the API's code, and nothing is shown as read", async ({ page }) => {
  await mockSession(page, operator);
  const refused = run({ outcome: "insufficient_evidence", failure: "key_refused" });
  refused.receipt.assessment.accounts = [];
  refused.receipt.assessment.differences = [];
  await page.route(path, (route) => route.fulfill({ json: connection({ health: "revoked", latestRun: refused }) }));
  await page.goto("/okta");
  await expect(page.getByRole("alert").filter({ hasText: "Okta refused the service app's key" })).toBeVisible();
  await expect(page.getByRole("region", { name: "Administrator multi-factor authentication" })).toContainText("Insufficient evidence");
  await expect(page.getByRole("table", { name: "Okta administrators" })).toHaveCount(0);
  await expect(page.getByText("key_refused")).toHaveCount(0);
});

test("the roster takes an administrator in, and an exclusion needs a reason and an expiry", async ({ page }) => {
  await mockSession(page, operator);
  const posts: { url: string; body: Record<string, unknown> }[] = [];
  let current = connection();
  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route(`${path}/roster/*`, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    posts.push({ url: route.request().url(), body });
    current = {
      ...current,
      roster: [...current.roster.filter((entry) => !route.request().url().endsWith(LENA)), {
        userId: LENA, decision: body.change as "expected" | "excluded", reason: (body.reason as string) ?? null,
        expiresOn: (body.expiresOn as string) ?? null,
        decidedBy: { id: "priya-shah", displayName: "Priya Shah", active: true }, decidedAt: "2026-12-05T09:05:00Z",
      }],
    } as OktaConnection;
    return route.fulfill({ json: current });
  });
  await page.goto("/okta");

  const lena = row(page, "lena.novak@northwind.example");
  await expect(lena).toContainText("Not decided");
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
  const result = page.getByRole("region", { name: "Administrator multi-factor authentication" });
  await expect(result).toContainText("No run yet");
  await page.getByRole("button", { name: "Run now" }).click();
  await expect(result).toContainText("Run in progress");
  await expect(page.getByRole("button", { name: "Run now" })).toBeDisabled();
  expect(posts).toEqual([{ workspaceId: operator.workspaceId, memberId: operator.memberId }]);
});

test("Run now while another run holds the org says so without the API's code", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection() }));
  await page.route(`${path}/runs`, (route) => route.fulfill({ status: 409, json: { error: "okta_run_in_progress" } }));
  await page.goto("/okta");
  await page.getByRole("button", { name: "Run now" }).click();
  await expect(notifications(page).getByText("A run is already in progress")).toBeVisible();
  await expect(page.getByText("okta_run_in_progress")).toHaveCount(0);
});

test("an operator whose server has no Okta org sees Not set up and no actions", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({
    json: connection({ configured: false, org: null, health: "not_configured", intervalHours: null, nextRunAt: null, latestRun: null, roster: [] }),
  }));
  await page.goto("/okta");
  await expectNotSetUp(page.getByRole("group", { name: "Okta" }), { isOperator: true });
  await expect(page.getByRole("button", { name: "Run now" })).toHaveCount(0);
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
  await expect(page.getByRole("button", { name: "Run now" })).toHaveCount(0);
  expect(reads).toBe(0);
});

test("the Connectors screen lists the Okta org with its key file as the secret reference", async ({ page }) => {
  await mockSession(page, operator);
  const okta: Connector = {
    provider: "okta",
    collection: "connected",
    health: "healthy",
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
  await expect(okRow).toContainText("northwind.okta.com");
  await expect(okRow).toContainText("Administrator roster on the Okta screen");
  await expect(okRow).toContainText("/run/secrets/okta_service_app_key");
  await expectNoHorizontalOverflow(page);
});
