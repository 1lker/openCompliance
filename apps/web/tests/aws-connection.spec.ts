import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { AwsConnection, AwsTest, AwsVerification } from "../src/aws-connection/transport";
import { scanAccessibility } from "./support/accessibility";
import { expectNotSetUp } from "./support/notSetUp";
import { notifications } from "./support/toast";

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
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

test("shows the account, each test's latest result and the Regions a run could not read", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  let reads = 0;
  await page.route(path, (route) => {
    reads += 1;
    return route.fulfill({ json: connection() });
  });
  await page.goto("/aws");
  await expect(page.getByRole("heading", { name: "AWS account", level: 1 })).toBeVisible();
  const connectionRegion = page.getByRole("region", { name: "Connection" });
  await expect(connectionRegion).toContainText("111122223333");
  await expect(connectionRegion).toContainText("OpenComplianceReadOnly");
  await expect(connectionRegion).toContainText("eu-west-1, us-east-1");

  const tests = page.getByRole("list", { name: "AWS tests" });
  await expect(tests.getByRole("listitem")).toHaveCount(4);
  const row = (title: string) => tests.getByRole("listitem").filter({ hasText: title });
  await expect(row("The root user has MFA")).toContainText("Passed");
  await expect(row("The IAM password policy is strong enough")).toContainText("Failed");
  await expect(row("CloudTrail records every Region")).toContainText("Insufficient evidence");
  await expect(row("CloudTrail records every Region")).toContainText("Not read: us-east-1");
  await expect(row("GuardDuty is on in every Region").getByRole("link", { name: "Open check" })).toHaveCount(0);
  await expect(row("The root user has MFA").getByRole("link", { name: "Open check" }))
    .toHaveAttribute("href", /check-aws-root-mfa/);
  await expect(page.getByRole("region", { name: "Tests" })).toContainText("Not read in the last run: us-east-1");
  expect(reads).toBe(1);
  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);
});

test("Run now starts a run, shows it in progress and shows its results when it ends", { tag: "@matrix" }, async ({ page }) => {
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
  const row = page.getByRole("list", { name: "AWS tests" }).getByRole("listitem");
  await expect(row).toContainText("Not run");
  await page.getByRole("button", { name: "Run now" }).click();
  const tests = page.getByRole("region", { name: "Tests" });
  await expect(tests).toContainText("Run in progress");
  await expect(tests).toContainText("A run is in progress. Results update here when it ends.");
  await expect(page.getByRole("button", { name: "Run now" })).toBeDisabled();
  expect(posts).toEqual([{ workspaceId: operator.workspaceId, memberId: operator.memberId }]);

  current = connection({ tests: [awsTest("aws-root-mfa", "The root user has MFA", "passed")] });
  const before = reads;
  await page.clock.runFor(interval - 1_000);
  expect(reads).toBe(before);
  await page.clock.runFor(1_000);
  await expect.poll(() => reads).toBe(before + 1);
  await expect(row).toContainText("Passed");
  await expect(tests).not.toContainText("Run in progress");
  await expect(page.getByRole("button", { name: "Run now" })).toBeEnabled();
  await expectNoHorizontalOverflow(page);
});

test("Run now while another run holds the account says so and reads the connection again", async ({ page }) => {
  await mockSession(page, operator);
  let reads = 0;
  await page.route(path, (route) => {
    reads += 1;
    return route.fulfill({ json: connection() });
  });
  await page.route(`${path}/runs`, (route) =>
    route.fulfill({ status: 409, json: { error: "aws_run_in_progress" } }));
  await page.goto("/aws");
  await expect(page.getByRole("list", { name: "AWS tests" })).toBeVisible();
  await page.getByRole("button", { name: "Run now" }).click();
  await expect(notifications(page).getByText("A run is already in progress")).toBeVisible();
  await expect.poll(() => reads).toBe(2);
  await expect(page.getByText("aws_run_in_progress")).toHaveCount(0);
});

test("Run now answered 401 goes to the sign-in instead of a failed run", async ({ page }) => {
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
  await page.getByRole("button", { name: "Run now" }).click();
  await expect(page.getByRole("heading", { level: 1, name: /^Sign in/ })).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Workspace navigation", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Run now" })).toHaveCount(0);
  expect(new URL(page.url()).pathname).toBe("/aws");
});

test("verify names the permissions the role is missing", async ({ page }) => {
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
    health: "degraded",
  } as AwsVerification;
  await page.route(`${path}/verify`, (route) => route.fulfill({ json: verification }));
  await page.goto("/aws");
  await page.getByRole("button", { name: "Verify connection" }).click();
  const warning = page.getByRole("status").filter({ hasText: "1 permission is missing" });
  await expect(warning).toContainText("guardduty:ListDetectors");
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

test("verify names a role in another account, without the API's error code", { tag: "@matrix" }, async ({ page }) => {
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

test("enables and turns off the schedule", async ({ page }) => {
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
  const region = page.getByRole("region", { name: "Schedule" });
  await expect(region).toContainText("Not scheduled");
  await region.getByRole("button", { name: "Enable schedule" }).click();
  const enable = page.getByRole("dialog", { name: "Enable schedule" });
  await expect(enable.getByLabel("Interval (hours)")).toHaveValue("24");
  await enable.getByLabel("Interval (hours)").fill("169");
  await expect(enable.getByRole("button", { name: "Enable schedule" })).toBeDisabled();
  await enable.getByLabel("Interval (hours)").fill("12");
  await enable.getByRole("button", { name: "Enable schedule" }).click();
  await expect(enable).toBeHidden();
  await expect(region).toContainText("Every 12 hours.");
  await expect(region.locator(`time[datetime="${nextRun}"]`)).toBeVisible();
  await region.getByRole("button", { name: "Turn off" }).click();
  await expect(region).toContainText("Not scheduled");
  expect(updates).toEqual([{ intervalHours: 12, enabled: true }, { intervalHours: 12, enabled: false }]);
});

test("an operator whose server has no AWS account sees Not set up and no actions", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({
    json: connection({ configured: false, accountId: null, roleName: null, regions: [], health: "not_configured", latestRun: null }),
  }));
  await page.goto("/aws");
  await expectNotSetUp(page.getByRole("group", { name: "AWS account" }), { isOperator: true });
  await expect(page.getByRole("button", { name: "Run now" })).toHaveCount(0);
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
  await expect(page.getByRole("link", { name: "AWS account", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Run now" })).toHaveCount(0);
  expect(reads).toBe(0);
});
