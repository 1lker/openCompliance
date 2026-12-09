import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { AwsConnection, AwsTest, AwsVerification } from "../src/aws-connection/transport";
import { scanAccessibility } from "./support/accessibility";
import { connector, disconnected } from "./support/connectorInventory";
import { expectNotSetUp } from "./support/notSetUp";
import { notifications } from "./support/toast";

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const complianceManager = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
  presets: ["compliance_manager"],
  capabilities: [
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
    { capability: "test_settings", reach: "workspace" },
  ],
} satisfies WorkspaceAccess;
const controlOwner = {
  workspaceId: "northwind",
  memberId: "omar-haddad",
  role: "operator",
  presets: ["control_owner"],
  capabilities: [{ capability: "contribution", reach: "own_controls" }],
} satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" } satisfies WorkspaceAccess;
const path = "**/api/connectors/aws";
const finishedAt = "2026-12-04T09:00:00Z";
const nextRun = "2026-12-05T09:00:00Z";

function awsTest(ruleId: string, title: string, outcome: string | null, unreadRegions: string[] = []): AwsTest {
  return {
    ruleId,
    title,
    statement: `${title} in every selected Region.`,
    latest: outcome === null ? null : {
      ruleId,
      checkId: `check-${ruleId}`,
      outcome,
      coverage: unreadRegions.length === 0 ? "complete" : "partial",
      coverageReasons: unreadRegions.length === 0 ? [] : ["missing_permission"],
      unreadRegions,
    },
  };
}

function connection(overrides: Partial<AwsConnection> = {}): AwsConnection {
  return {
    access: operator,
    configured: true,
    accountId: "111122223333",
    roleName: "OpenComplianceReadOnly",
    regions: ["eu-west-1", "us-east-1"],
    health: "verified",
    disconnected: false,
    running: false,
    schedule: null,
    latestRun: {
      trigger: "manual",
      startedAt: "2026-12-04T08:59:30Z",
      finishedAt,
      complete: false,
      regions: ["eu-west-1", "us-east-1"],
      unreadRegions: ["us-east-1"],
      failure: null,
    },
    tests: [
      awsTest("aws-cloudtrail-all-regions", "CloudTrail records every Region", "insufficient_evidence", ["us-east-1"]),
      awsTest("aws-root-mfa", "The root user has MFA", "passed"),
      awsTest("aws-iam-password-policy", "The IAM password policy is strong enough", "failed"),
      awsTest("aws-guardduty-enabled", "GuardDuty is on in every Region", null),
    ],
    ...overrides,
  } as AwsConnection;
}

function pageHeader(page: Page) {
  return page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) });
}

function fact(page: Page, label: string) {
  return page.locator("dt", { hasText: new RegExp(`^${label}$`) }).locator("xpath=following-sibling::dd[1]");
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

test("shows AWS with health in the header, facts strip, Tests table, Access section and unread Regions", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page, operator);
  let reads = 0;
  await page.route(path, (route) => {
    reads += 1;
    return route.fulfill({ json: connection() });
  });
  await page.goto("/aws");
  const header = pageHeader(page);
  await expect(header.getByRole("heading", { name: "AWS", exact: true, level: 1 })).toBeVisible();
  await expect(header.getByText("Connected", { exact: true })).toBeVisible();
  await expect(header.getByRole("button", { name: "Run again", exact: true })).toBeVisible();

  await expect(fact(page, "Account")).toHaveText("111122223333");
  await expect(fact(page, "Schedule")).toHaveText("Off");
  await expect(fact(page, "Regions")).toHaveText("eu-west-1, us-east-1");
  await expect(page.getByRole("region", { name: "Access", exact: true })).toContainText("OpenComplianceReadOnly");

  const tests = page.getByRole("table", { name: "AWS tests" });
  await expect(tests.getByRole("row")).toHaveCount(5);
  const row = (title: string) => tests.getByRole("row").filter({ hasText: title });
  await expect(row("The root user has MFA").getByRole("link", { name: "The root user has MFA" }))
    .toHaveAttribute("href", /\/tests\?rule=aws-root-mfa/);
  await expect(row("The root user has MFA")).toContainText("Passed");
  await expect(row("The IAM password policy is strong enough")).toContainText("Failed");
  await expect(row("CloudTrail records every Region")).toContainText("Insufficient evidence");
  await expect(row("CloudTrail records every Region")).toContainText("Not read: us-east-1");
  await expect(row("GuardDuty is on in every Region").getByRole("link", { name: "Open check" })).toHaveCount(0);
  await expect(row("The root user has MFA").getByRole("link", { name: "Open check" }))
    .toHaveAttribute("href", /check-aws-root-mfa/);
  await expect(page.getByRole("status").filter({ hasText: "Not read in the last run: us-east-1" })).toBeVisible();
  expect(reads).toBe(1);
  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);
});

test("Run now starts a first run, shows it in progress and switches to Run again when results arrive", async ({ page }) => {
  // The interval every connector screen revalidates at (REVALIDATE_INTERVAL_MS).
  const interval = 15_000;
  await page.clock.install();
  await mockSession(page, operator);
  const posts: unknown[] = [];
  let current = connection({ latestRun: null, tests: [awsTest("aws-root-mfa", "The root user has MFA", null)] });
  let reads = 0;
  await page.route(path, (route) => {
    reads += 1;
    return route.fulfill({ json: current });
  });
  await page.route(`${path}/runs`, (route) => {
    posts.push(route.request().postDataJSON());
    current = { ...current, running: true };
    return route.fulfill({ status: 202, json: current });
  });
  await page.goto("/aws");
  const row = page.getByRole("table", { name: "AWS tests" }).getByRole("row").nth(1);
  await expect(row).toContainText("Not run");
  await pageHeader(page).getByRole("button", { name: "Run now", exact: true }).click();
  const tests = page.getByRole("region", { name: "Tests" });
  await expect(tests).toContainText("Run in progress");
  await expect(tests).toContainText("A run is in progress. Results update here when it ends.");
  await expect(pageHeader(page).getByRole("button", { name: "Run now", exact: true })).toBeDisabled();
  expect(posts).toEqual([{ workspaceId: operator.workspaceId, memberId: operator.memberId }]);

  current = connection({ tests: [awsTest("aws-root-mfa", "The root user has MFA", "passed")] });
  const before = reads;
  await page.clock.runFor(interval - 1_000);
  expect(reads).toBe(before);
  await page.clock.runFor(1_000);
  await expect.poll(() => reads).toBe(before + 1);
  await expect(row).toContainText("Passed");
  await expect(tests).not.toContainText("Run in progress");
  await expect(pageHeader(page).getByRole("button", { name: "Run again", exact: true })).toBeEnabled();
  await expectNoHorizontalOverflow(page);
});

test("Run again while another run holds the account says so and reads the connection again", async ({ page }) => {
  await mockSession(page, operator);
  let reads = 0;
  await page.route(path, (route) => {
    reads += 1;
    return route.fulfill({ json: connection() });
  });
  await page.route(`${path}/runs`, (route) =>
    route.fulfill({ status: 409, json: { error: "aws_run_in_progress" } }));
  await page.goto("/aws");
  await expect(page.getByRole("table", { name: "AWS tests" })).toBeVisible();
  await pageHeader(page).getByRole("button", { name: "Run again", exact: true }).click();
  await expect(notifications(page).getByText("A run is already in progress")).toBeVisible();
  await expect.poll(() => reads).toBe(2);
  await expect(page.getByText("aws_run_in_progress")).toHaveCount(0);
});

test("Run again answered 401 goes to the sign-in instead of a failed run", async ({ page }) => {
  let signedIn = true;
  await page.route("**/api/session", (route) => signedIn
    ? route.fulfill({ json: operator })
    : route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
  await page.route(path, (route) => route.fulfill({ json: connection() }));
  await page.route(`${path}/runs`, (route) => {
    signedIn = false;
    return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.goto("/aws");
  await pageHeader(page).getByRole("button", { name: "Run again", exact: true }).click();
  await expect(page.getByRole("heading", { level: 1, name: /^Sign in/ })).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Workspace navigation", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Run again" })).toHaveCount(0);
  expect(new URL(page.url()).pathname).toBe("/aws");
});

test("verify names the permissions the role is missing and lists verified permissions in Access", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection() }));
  const verification: AwsVerification = {
    access: operator,
    accountId: "111122223333",
    regions: ["eu-west-1", "us-east-1"],
    permissions: [
      { action: "iam:GetAccountSummary", granted: true },
      { action: "guardduty:ListDetectors", granted: false },
    ],
    missing: ["guardduty:ListDetectors"],
    notChecked: [],
    health: "degraded",
  } as AwsVerification;
  await page.route(`${path}/verify`, (route) => route.fulfill({ json: verification }));
  await page.goto("/aws");
  await page.getByRole("region", { name: "Access", exact: true }).getByRole("button", { name: "Verify connection" }).click();
  const warning = page.getByRole("status").filter({ hasText: "1 permission is missing" });
  await expect(warning).toContainText("guardduty:ListDetectors");
  const permissions = page.getByRole("list", { name: "AWS permissions", exact: true });
  await expect(permissions.getByRole("listitem")).toHaveCount(2);
  await expect(permissions).toContainText("iam:GetAccountSummary");
});

test("a role that cannot be assumed is named, without the API's error code", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection() }));
  await page.route(`${path}/verify`, (route) =>
    route.fulfill({ status: 502, json: { error: "aws_assume_role_failed" } }));
  await page.goto("/aws");
  await page.getByRole("button", { name: "Verify connection" }).click();
  const alert = page.getByRole("alert").filter({ hasText: "The role could not be assumed" });
  await expect(alert).toBeVisible();
  await expect(page.getByText("aws_assume_role_failed")).toHaveCount(0);
});

test("verify names a role in another account, without the API's error code", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection() }));
  await page.route(`${path}/verify`, (route) =>
    route.fulfill({ status: 409, json: { error: "aws_account_mismatch" } }));
  await page.goto("/aws");
  await page.getByRole("button", { name: "Verify connection" }).click();
  const alert = page.getByRole("alert").filter({ hasText: "The role belongs to another AWS account" });
  await expect(alert).toBeVisible();
  await expect(alert).toContainText("OPEN_COMPLIANCE_AWS_ACCOUNT_ID");
  await expect(page.getByRole("alert").filter({ hasText: "The role could not be assumed" })).toHaveCount(0);
  await expect(page.getByText("aws_account_mismatch")).toHaveCount(0);
  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);
});

test("enables and turns off the schedule through the header actions and menu", async ({ page }) => {
  await mockSession(page, operator);
  let schedule: AwsConnection["schedule"] = null;
  const updates: Array<{ intervalHours: number; enabled: boolean }> = [];
  await page.route(path, (route) => route.fulfill({ json: connection({ schedule }) }));
  await page.route(`${path}/schedule`, (route) => {
    const update = route.request().postDataJSON();
    expect(update.workspaceId).toBe(operator.workspaceId);
    expect(update.memberId).toBe(operator.memberId);
    updates.push({ intervalHours: update.intervalHours, enabled: update.enabled });
    schedule = { intervalHours: update.intervalHours, enabled: update.enabled, nextRunAt: update.enabled ? nextRun : null };
    return route.fulfill({ json: connection({ schedule }) });
  });
  await page.goto("/aws");
  const header = pageHeader(page);
  await expect(fact(page, "Schedule")).toHaveText("Off");
  await expect(fact(page, "Next run")).toHaveText("Not scheduled");
  await header.getByRole("button", { name: "Enable schedule", exact: true }).click();
  const enable = page.getByRole("dialog", { name: "Enable schedule" });
  await expect(enable.getByLabel("Interval (hours)")).toHaveValue("24");
  await enable.getByLabel("Interval (hours)").fill("169");
  await expect(enable.getByRole("button", { name: "Enable schedule" })).toBeDisabled();
  await enable.getByLabel("Interval (hours)").fill("12");
  await enable.getByRole("button", { name: "Enable schedule" }).click();
  await expect(enable).toBeHidden();
  await expect(header.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
  await expect(fact(page, "Schedule")).toHaveText("Every 12 hours");
  await expect(fact(page, "Next run").locator(`time[datetime="${nextRun}"]`)).toBeVisible();

  await header.getByRole("button", { name: "AWS connection actions" }).click();
  await expect(page.getByRole("menuitem", { name: "Open Setup check" })).toHaveAttribute("href", "/setup-check");
  await expect(page.getByRole("menuitem", { name: "Manage connectors" })).toHaveAttribute("href", "/connectors");
  await page.getByRole("menuitem", { name: "Disable schedule" }).click();
  await expect(fact(page, "Schedule")).toHaveText("Off");
  await expect(header.getByRole("button", { name: "Enable schedule", exact: true })).toBeVisible();
  expect(updates).toEqual([{ intervalHours: 12, enabled: true }, { intervalHours: 12, enabled: false }]);
});

test("disconnects AWS from the header menu only after confirming", async ({ page }) => {
  await mockSession(page, operator);
  let disconnects = 0;
  let current = connection();
  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route("**/api/connectors/inventory/aws/disconnect", (route) => {
    disconnects += 1;
    current = connection({ disconnected: true });
    return route.fulfill({ json: { access: operator, connector: disconnected("aws") } });
  });
  await page.goto("/aws");
  const header = pageHeader(page);
  await header.getByRole("button", { name: "AWS connection actions" }).click();
  await page.getByRole("menuitem", { name: "Disconnect" }).click();
  const dialog = page.getByRole("alertdialog", { name: "Disconnect AWS?" });
  await dialog.getByRole("button", { name: "Cancel" }).click();
  expect(disconnects).toBe(0);

  await header.getByRole("button", { name: "AWS connection actions" }).click();
  await page.getByRole("menuitem", { name: "Disconnect" }).click();
  await page.getByRole("alertdialog", { name: "Disconnect AWS?" }).getByRole("button", { name: "Disconnect" }).click();
  await expect.poll(() => disconnects).toBe(1);
  await expect(page.getByRole("main").getByRole("status").filter({ hasText: "AWS is disconnected" })).toBeVisible();
  await expect(header.getByRole("button", { name: "Run again" })).toBeDisabled();
});

test("loads the disconnected state from the server across reloads and can reconnect from the menu", async ({ page }) => {
  await mockSession(page, operator);
  let isDisconnected = true;
  let reconnects = 0;
  await page.route(path, (route) => route.fulfill({
    json: connection({
      disconnected: isDisconnected,
      schedule: { intervalHours: 24, enabled: true, nextRunAt: isDisconnected ? null : nextRun },
    }),
  }));
  await page.route("**/api/connectors/inventory/aws/reconnect", (route) => {
    reconnects += 1;
    isDisconnected = false;
    return route.fulfill({ json: { access: operator, connector: connector("aws") } });
  });

  await page.goto("/aws");
  const header = pageHeader(page);
  await expect(header.getByText("Not connected", { exact: true })).toBeVisible();
  await expect(header.getByText("Connected", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("main").getByRole("status").filter({ hasText: "AWS is disconnected" })).toBeVisible();
  await expect(fact(page, "Next run")).toHaveText("Stopped");
  await expect(header.getByRole("button", { name: "Run again" })).toBeDisabled();
  await expect(page.getByRole("region", { name: "Access", exact: true }).getByRole("button", { name: "Verify connection" })).toBeDisabled();

  await header.getByRole("button", { name: "AWS connection actions" }).click();
  await expect(page.getByRole("menuitem", { name: "Disconnect" })).toHaveCount(0);
  await page.getByRole("menuitem", { name: "Reconnect" }).click();
  await expect.poll(() => reconnects).toBe(1);
  await expect(header.getByText("Connected", { exact: true })).toBeVisible();
  await expect(page.getByRole("main").getByRole("status").filter({ hasText: "AWS is disconnected" })).toHaveCount(0);
  await expect(fact(page, "Next run").locator(`time[datetime="${nextRun}"]`)).toBeVisible();
  await expect(header.getByRole("button", { name: "Run again" })).toBeEnabled();
  await expect(page.getByRole("region", { name: "Access", exact: true }).getByRole("button", { name: "Verify connection" })).toBeEnabled();
});

test("an operator whose server has no AWS account sees Not set up without repeating the page title", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({
    json: connection({ configured: false, accountId: null, roleName: null, regions: [], health: "not_configured", latestRun: null }),
  }));
  await page.goto("/aws");
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
  const group = page.getByRole("group", { name: "AWS", exact: true });
  await expectNotSetUp(group, { isOperator: true });
  await expect(group.getByRole("heading")).toHaveCount(0);
  await expect(page.getByRole("button", { name: /Run (now|again)/ })).toHaveCount(0);
  await expectAccessible(page);
});

test("reviewers have no AWS view and read nothing", async ({ page }) => {
  await mockSession(page, reviewer);
  let reads = 0;
  await page.route(`${path}**`, (route) => {
    reads += 1;
    return route.fulfill({ status: 403, json: { error: "forbidden" } });
  });
  await page.goto("/aws");
  await expect(page.getByRole("link", { name: "AWS", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /Run (now|again)/ })).toHaveCount(0);
  expect(reads).toBe(0);
});

test("shows the optional ISM-1660 scoped IAM policy on both unconfigured and configured AWS pages", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page, operator);
  let current = connection({
    configured: false,
    accountId: null,
    roleName: null,
    regions: [],
    health: "not_configured",
    latestRun: null,
  });
  await page.route(path, (route) => route.fulfill({ json: current }));

  await page.goto("/aws");
  const policyRegion = page.getByRole("region", { name: /ISM-1660/i });
  await expect(policyRegion).toBeVisible();
  await expect(policyRegion).toContainText("OpenComplianceAppControlLoggingReadOnly");
  await expect(policyRegion).toContainText("ssm:GetParameter");
  await expect(policyRegion).toContainText("logs:FilterLogEvents");
  await expect(policyRegion).toContainText("arn:aws:ssm:<region>:<account-id>:parameter/<parameter-name>");
  await expect(policyRegion).toContainText("arn:aws:logs:<region>:<account-id>:log-group:<log-group-name>:*");
  await expect(policyRegion.getByRole("link").filter({ hasText: /Settings/i }))
    .toHaveAttribute("href", "/tests?rule=aws-cloudwatch-app-control-event-logging&tab=settings");
  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);

  current = connection({ roleName: "CustomAuditReadOnly", latestRun: null });
  await page.goto("/aws");
  await expect(policyRegion).toBeVisible();
  await expect(policyRegion).toContainText("OpenComplianceAppControlLoggingReadOnly");
  await expect(policyRegion).toContainText("CustomAuditReadOnly");
  await expect(policyRegion).toContainText("ssm:GetParameter");
  await expect(policyRegion).toContainText("logs:FilterLogEvents");
  await expect(policyRegion.getByRole("link").filter({ hasText: /Settings/i }))
    .toHaveAttribute("href", "/tests?rule=aws-cloudwatch-app-control-event-logging&tab=settings");
  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);
});

test("verify shows notChecked opt-in permissions as Not checked yet alongside verified permissions without a missing warning", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({
    json: connection({
      latestRun: {
        trigger: "manual",
        startedAt: "2026-12-04T08:59:30Z",
        finishedAt,
        complete: true,
        regions: ["eu-west-1", "us-east-1"],
        unreadRegions: [],
        failure: null,
      },
    }),
  }));
  let reply: AwsVerification = {
    access: operator,
    accountId: "111122223333",
    regions: ["eu-west-1", "us-east-1"],
    permissions: [
      { action: "iam:GetAccountSummary", granted: true },
      { action: "backup:ListBackupVaults", granted: true },
    ],
    missing: [],
    notChecked: [
      { action: "ssm:GetParameter", reason: "Checked once cw_app_control_parameter is configured." },
      { action: "logs:FilterLogEvents", reason: "Checked once cw_app_control_parameter and log group are configured." },
    ],
    health: "verified",
  } as AwsVerification;
  await page.route(`${path}/verify`, (route) => route.fulfill({ json: reply }));

  await page.goto("/aws");
  const accessRegion = page.getByRole("region", { name: "Access", exact: true });
  await accessRegion.getByRole("button", { name: "Verify connection" }).click();

  const verifiedList = page.getByRole("list", { name: "AWS permissions", exact: true });
  await expect(verifiedList.getByRole("listitem")).toHaveCount(2);
  await expect(verifiedList).toContainText("iam:GetAccountSummary");
  await expect(verifiedList).toContainText("backup:ListBackupVaults");

  const optInList = page.getByRole("list", { name: "Opt-in AWS permissions", exact: true });
  await expect(optInList.getByRole("listitem")).toHaveCount(2);
  const ssmItem = optInList.getByRole("listitem").filter({ hasText: "ssm:GetParameter" });
  await expect(ssmItem).toContainText("Checked once cw_app_control_parameter is configured.");
  await expect(ssmItem).toContainText("Not checked yet");
  const logsItem = optInList.getByRole("listitem").filter({ hasText: "logs:FilterLogEvents" });
  await expect(logsItem).toContainText("Checked once cw_app_control_parameter and log group are configured.");
  await expect(logsItem).toContainText("Not checked yet");

  await expect(page.getByRole("status").filter({ hasText: /missing/i })).toHaveCount(0);
  await expect(fact(page, "Verified Regions")).toContainText("eu-west-1, us-east-1");
  await expect(fact(page, "Opt-in permissions")).toContainText(/2\b.*not checked/i);
  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);

  // When both missing and notChecked permissions are returned, both lists and the opt-in fact stay visible.
  reply = {
    ...reply,
    permissions: [
      { action: "iam:GetAccountSummary", granted: true },
      { action: "guardduty:ListDetectors", granted: false },
    ],
    missing: ["guardduty:ListDetectors"],
    notChecked: [
      { action: "ssm:GetParameter", reason: "Checked once cw_app_control_parameter is configured." },
    ],
    health: "degraded",
  } as AwsVerification;
  await accessRegion.getByRole("button", { name: "Verify connection" }).click();
  await expect(page.getByRole("status").filter({ hasText: /1 permission is missing/i })).toBeVisible();
  await expect(verifiedList.getByRole("listitem")).toHaveCount(2);
  await expect(optInList.getByRole("listitem")).toHaveCount(1);
  await expect(fact(page, "Opt-in permissions")).toContainText(/1\b.*not checked/i);
});

test("verify refuses missing, null, or malformed notChecked entries and shows a verification error", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection({ latestRun: null }) }));
  const base = {
    access: operator,
    accountId: "111122223333",
    regions: ["eu-west-1"],
    permissions: [{ action: "iam:GetAccountSummary", granted: true }],
    missing: [],
    health: "verified",
  };
  const validPayload: Record<string, unknown> = {
    ...base,
    notChecked: [{ action: "ssm:GetParameter", reason: "Opt-in parameter unset." }],
  };
  const malformedPayloads: Record<string, unknown>[] = [
    base,
    { ...base, notChecked: null },
    { ...base, notChecked: "none" },
    { ...base, notChecked: [null] },
    { ...base, notChecked: ["ssm:GetParameter"] },
    { ...base, notChecked: [{ action: "", reason: "Opt-in parameter unset." }] },
    { ...base, notChecked: [{ action: "   ", reason: "x" }] },
    { ...base, notChecked: [{ action: "ssm:GetParameter" }] },
    { ...base, notChecked: [{ action: 123, reason: "Opt-in parameter unset." }] },
    { ...base, notChecked: [{ action: "ssm:GetParameter", reason: 123 }] },
    { ...base, notChecked: [{ action: "ssm:GetParameter", reason: "   " }] },
  ];

  let nextPayload: Record<string, unknown> = validPayload;
  await page.route(`${path}/verify`, (route) => route.fulfill({ json: nextPayload }));
  await page.goto("/aws");
  const verifyButton = page.getByRole("region", { name: "Access", exact: true }).getByRole("button", { name: "Verify connection" });
  const waitForVerify = () => page.waitForResponse((response) =>
    response.url().includes("/api/connectors/aws/verify") && response.request().method() === "POST");

  // Start from a valid verify reply so we confirm malformed replies clear prior results.
  await Promise.all([waitForVerify(), verifyButton.click()]);
  await expect(page.getByRole("list", { name: "AWS permissions", exact: true }).getByRole("listitem")).toHaveCount(1);
  await expect(page.getByRole("list", { name: "Opt-in AWS permissions", exact: true }).getByRole("listitem")).toHaveCount(1);

  for (const payload of malformedPayloads) {
    nextPayload = payload;
    await Promise.all([waitForVerify(), verifyButton.click()]);
    await expect(page.getByRole("alert").filter({ hasText: /\S/ }), JSON.stringify(payload.notChecked)).toBeVisible();
    await expect(page.getByRole("list", { name: "AWS permissions", exact: true })).toHaveCount(0);
    await expect(page.getByRole("list", { name: "Opt-in AWS permissions", exact: true })).toHaveCount(0);
  }
});

for (const [label, access, expectUnavailableHeading] of [
  ["compliance manager", complianceManager, true],
  ["control owner", controlOwner, true],
  ["reviewer", reviewer, false],
] as const) {
  test(`a ${label} makes zero AWS connector requests and sees no AWS actions or setup policy`, async ({ page }) => {
    await mockSession(page, access);
    let reads = 0;
    await page.route(`${path}**`, (route) => {
      reads += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });
    await page.goto("/aws");
    if (expectUnavailableHeading) {
      await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    }
    await expect(page.getByRole("link", { name: "AWS", exact: true })).toHaveCount(0);
    await expect(page.getByRole("button", { name: /Run (now|again)|Verify connection/ })).toHaveCount(0);
    await expect(page.getByText("OpenComplianceAppControlLoggingReadOnly")).toHaveCount(0);
    expect(reads).toBe(0);
  });
}

test("renders AWS IAM Identity Center tests with their outcomes and links to each check and Settings tab", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({
    json: connection({
      tests: [
        awsTest(
          "aws-identity-center-privileged-access-approved",
          "AWS IAM Identity Center privileged access approved",
          "passed",
        ),
        awsTest(
          "aws-identity-center-leavers-deactivated",
          "AWS IAM Identity Center accounts disabled or removed for leavers",
          "failed",
        ),
        awsTest(
          "aws-identity-center-session-duration",
          "AWS IAM Identity Center permission set session duration",
          "insufficient_evidence",
          ["us-east-1"],
        ),
      ],
    }),
  }));

  await page.goto("/aws");
  const tests = page.getByRole("table", { name: "AWS tests" });
  await expect(tests.getByRole("row")).toHaveCount(4);
  const row = (title: string) => tests.getByRole("row").filter({ hasText: title });

  const privilegedRow = row("AWS IAM Identity Center privileged access approved");
  await expect(privilegedRow.getByRole("link", { name: "AWS IAM Identity Center privileged access approved" }))
    .toHaveAttribute("href", /\/tests\?rule=aws-identity-center-privileged-access-approved/);
  await expect(privilegedRow).toContainText("Passed");
  await expect(privilegedRow.getByRole("link", { name: "Open check" }))
    .toHaveAttribute("href", /check-aws-identity-center-privileged-access-approved/);

  const leaversRow = row("AWS IAM Identity Center accounts disabled or removed for leavers");
  await expect(leaversRow.getByRole("link", { name: "AWS IAM Identity Center accounts disabled or removed for leavers" }))
    .toHaveAttribute("href", /\/tests\?rule=aws-identity-center-leavers-deactivated/);
  await expect(leaversRow).toContainText("Failed");
  await expect(leaversRow.getByRole("link", { name: "Open check" }))
    .toHaveAttribute("href", /check-aws-identity-center-leavers-deactivated/);

  const sessionRow = row("AWS IAM Identity Center permission set session duration");
  await expect(sessionRow.getByRole("link", { name: "AWS IAM Identity Center permission set session duration" }))
    .toHaveAttribute("href", /\/tests\?rule=aws-identity-center-session-duration/);
  await expect(sessionRow).toContainText("Insufficient evidence");
  await expect(sessionRow).toContainText("Not read: us-east-1");
  await expect(sessionRow.getByRole("link", { name: "Open check" }))
    .toHaveAttribute("href", /check-aws-identity-center-session-duration/);

  const identityCenterRegion = page.getByRole("region", { name: "AWS IAM Identity Center", exact: true });
  await expect(identityCenterRegion).toBeVisible();
  const settingsLinks = identityCenterRegion
    .getByRole("list", { name: "AWS IAM Identity Center test settings", exact: true })
    .getByRole("link");
  await expect(settingsLinks).toHaveCount(3);
  await expect(settingsLinks.nth(0))
    .toHaveAttribute("href", "/tests?rule=aws-identity-center-privileged-access-approved&tab=settings");
  await expect(settingsLinks.nth(1))
    .toHaveAttribute("href", "/tests?rule=aws-identity-center-leavers-deactivated&tab=settings");
  await expect(settingsLinks.nth(2))
    .toHaveAttribute("href", "/tests?rule=aws-identity-center-session-duration&tab=settings");
  await expect(identityCenterRegion.getByRole("link", { name: "Okta", exact: true })).toHaveAttribute("href", "/okta");
  await expect(identityCenterRegion.getByRole("link", { name: "Microsoft Entra ID", exact: true }))
    .toHaveAttribute("href", "/entra");
  await expect(identityCenterRegion.getByRole("link", { name: "Google Workspace", exact: true }))
    .toHaveAttribute("href", "/google-workspace");
});

test("verify surfaces missing AWS IAM Identity Center permissions in the warning banner and permissions list", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection({ latestRun: null }) }));
  const verification: AwsVerification = {
    access: operator,
    accountId: "111122223333",
    regions: ["eu-west-1", "us-east-1"],
    permissions: [
      { action: "sso:ListInstances", granted: false },
      { action: "sso:ListPermissionSets", granted: true },
      { action: "identitystore:ListUsers", granted: false },
    ],
    missing: ["sso:ListInstances", "identitystore:ListUsers"],
    notChecked: [],
    health: "degraded",
  } as AwsVerification;
  await page.route(`${path}/verify`, (route) => route.fulfill({ json: verification }));

  await page.goto("/aws");
  await page.getByRole("region", { name: "Access", exact: true }).getByRole("button", { name: "Verify connection" }).click();

  const warning = page.getByRole("status").filter({ hasText: "2 permissions are missing" });
  await expect(warning).toContainText("sso:ListInstances");
  await expect(warning).toContainText("identitystore:ListUsers");

  const permissions = page.getByRole("list", { name: "AWS permissions", exact: true });
  await expect(permissions.getByRole("listitem")).toHaveCount(3);
  await expect(permissions.getByRole("listitem").filter({ hasText: "sso:ListInstances" })).toContainText("Missing");
  await expect(permissions.getByRole("listitem").filter({ hasText: "sso:ListPermissionSets" })).toContainText("Granted");
  await expect(permissions.getByRole("listitem").filter({ hasText: "identitystore:ListUsers" })).toContainText("Missing");
});

test("shows AWS IAM Identity Center settings links on both unconfigured and configured AWS pages", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page, operator);
  let current = connection({
    configured: false,
    accountId: null,
    roleName: null,
    regions: [],
    health: "not_configured",
    latestRun: null,
  });
  await page.route(path, (route) => route.fulfill({ json: current }));

  const expectedSettingsHrefs = [
    "/tests?rule=aws-identity-center-privileged-access-approved&tab=settings",
    "/tests?rule=aws-identity-center-leavers-deactivated&tab=settings",
    "/tests?rule=aws-identity-center-session-duration&tab=settings",
  ] as const;

  const expectSettingsLinks = async () => {
    const region = page.getByRole("region", { name: "AWS IAM Identity Center", exact: true });
    await expect(region).toBeVisible();
    const links = region
      .getByRole("list", { name: "AWS IAM Identity Center test settings", exact: true })
      .getByRole("link");
    await expect(links).toHaveCount(expectedSettingsHrefs.length);
    for (const [index, href] of expectedSettingsHrefs.entries()) {
      await expect(links.nth(index)).toHaveAttribute("href", href);
    }
    return links;
  };

  await page.goto("/aws");
  const unconfiguredLinks = await expectSettingsLinks();
  await unconfiguredLinks.first().focus();
  await expect(unconfiguredLinks.first()).toBeFocused();
  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);

  current = connection({ latestRun: null });
  await page.goto("/aws");
  await expect(page.getByRole("table", { name: "AWS tests" })).toBeVisible();
  await expectSettingsLinks();
  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);
});
