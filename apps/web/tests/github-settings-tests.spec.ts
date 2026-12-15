import { expect, test, type Page } from "@playwright/test";
import { expectChangedAsksFirst, expectUntouchedClosesAtOnce } from "./support/discard";
import { routeRepositories, reportOf, scope, selected, settingsTestsPath, routeOperatorSession } from "./support/githubRepositories";
import { expectNotSetUp } from "./support/notSetUp";
import { dismissToasts, expectOneToastOnly, notifications } from "./support/toast";

test.beforeEach(async ({ page }) => {
  await routeOperatorSession(page);
});

const connectionPath = "**/api/connectors/github";
const runPath = `${settingsTestsPath}/run`;
const manifestPath = "**/api/connectors/github/app-manifest";
const conversionPath = `${manifestPath}/conversions`;
const configured = { ...scope, configured: true };
const notConfigured = { ...scope, configured: false };

const repositoryRules = [
  ["github.production-branch-protected", "Default branch protected"],
  ["github.required-approving-reviews", "Approving review required"],
  ["github.stale-approvals-dismissed", "New commits need new approval"],
  ["github.force-push-and-deletion-blocked", "Force push and deletion blocked"],
  ["github.required-status-checks", "Status checks required"],
  ["github.code-owner-review-required", "Code owner review required"],
  ["github.dependabot-alerts-enabled", "Dependabot alerts on"],
  ["github.secret-scanning-enabled", "Secret scanning and push protection on"],
] as const;

type Outcome = "passed" | "failed" | "insufficient_evidence";

function result(ruleId: string, title: string, outcome: Outcome, missing: string[] = [], reasons?: string[]) {
  return {
    ruleId,
    title,
    outcome,
    coverage: outcome === "insufficient_evidence" ? "unknown" : "complete",
    coverageReasons: reasons ?? (missing.length > 0 ? ["missing_permission"] : []),
    missingPermissions: missing,
    checkId: `github-settings-${ruleId.slice(7)}`,
    checkedAt: "2026-12-04T09:00:00Z",
  };
}

/** Billing passes everything; Dispatch has no Administration (read) for five tests and fails one. */
function report({ accepted }: { accepted: boolean }) {
  const billing = repositoryRules.map(([id, title]) => result(id, title, "passed"));
  const dispatch = repositoryRules.map(([id, title], index) => {
    if (id === "github.code-owner-review-required") return result(id, title, "failed");
    if (!accepted && index >= 1 && index <= 4) return result(id, title, "insufficient_evidence", ["administration"]);
    return result(id, title, "passed");
  });
  return {
    ...scope,
    installationId: "2",
    repositories: [
      { targetId: "101", name: "northwind/billing", tests: billing },
      { targetId: "102", name: "northwind/dispatch", tests: dispatch },
    ],
    organization: {
      targetId: "9001",
      name: "northwind",
      tests: [result("github.org-2fa-required", "Organization requires two-factor authentication", "passed")],
    },
    missingPermissions: accepted ? [] : [{
      permission: "administration",
      tests: repositoryRules.slice(1, 5).map(([, title]) => title),
    }],
    lastRunAt: "2026-12-04T09:00:00Z",
  };
}

async function openConfigured(page: Page, serve: () => object) {
  await routeRepositories(page, () => reportOf([selected("101", "northwind/billing"), selected("102", "northwind/dispatch")]));
  let reads = 0;
  await page.route(settingsTestsPath, (route) => {
    reads += 1;
    return route.fulfill({ json: serve() });
  });
  await page.route(connectionPath, (route) => route.fulfill({ json: configured }));
  await page.goto("/?view=github");
  return () => reads;
}

const testsRegion = (page: Page) => page.getByRole("region", { name: "Repository settings tests" });
const organizationRegion = (page: Page) => page.getByRole("region", { name: "Organization tests" });

test("shows each repository's results, names the permission to accept and lists the tests in a side panel", async ({ page }) => {
  const reads = await openConfigured(page, () => report({ accepted: false }));
  const region = testsRegion(page);
  await expect(region.getByRole("row")).toHaveCount(3);
  const dispatch = region.getByRole("row").filter({ hasText: "northwind/dispatch" });
  await expect(dispatch.locator('[data-status-form="badge"]')).toHaveCount(2);

  await expect(region.getByRole("link", { name: "Setup guide" }))
    .toHaveAttribute("href", "https://github.com/1lker/openCompliance/blob/main/docs/connector-setup.md#install-the-app-and-set-the-connection");
  await expect(region.getByText(/^Administration \(read\) for /)).toBeVisible();
  await expect(region.getByRole("link", { name: "Open GitHub" }))
    .toHaveAttribute("href", "https://github.com/organizations/northwind/settings/installations/2");

  await expect(organizationRegion(page).getByText("Organization requires two-factor authentication")).toBeVisible();
  await expect(organizationRegion(page).locator('[data-status-form="done"]')).toHaveCount(1);

  await dispatch.getByRole("button", { name: "View tests for northwind/dispatch" }).click();
  const panel = page.getByRole("dialog", { name: "northwind/dispatch" });
  await expect(panel.getByText("Status checks required")).toBeVisible();
  await expect(panel.getByRole("link", { name: /^Open the .* check$/ })).toHaveCount(repositoryRules.length);
  await expect(panel.getByText("Accept Administration (read) for the GitHub App.")).toHaveCount(4);
  await expect(panel.locator('[data-status-form="badge"]')).toHaveCount(5);
  expect(new URL(page.url()).searchParams.get("tests")).toBe("102");
  // Opening the panel is a navigation: the session is checked again and the screen reads its tests again.
  expect(reads()).toBe(2);
});

test("opening a repository's tests holds the screen while the session is checked again", async ({ page }) => {
  let held: Promise<void> | undefined;
  let release = () => {};
  await page.route("**/api/session", async (route) => {
    await held;
    return route.fulfill({ json: { ...scope, role: "operator" } });
  });
  await openConfigured(page, () => report({ accepted: true }));
  const dispatch = testsRegion(page).getByRole("row").filter({ hasText: "northwind/dispatch" });
  await expect(dispatch).toBeVisible();

  held = new Promise<void>((resolve) => { release = resolve; });
  try {
    await dispatch.getByRole("button", { name: "View tests for northwind/dispatch" }).click();
    await expect(page.getByRole("status").filter({ hasText: "Loading GitHub connection" })).toBeAttached();
    await expect(testsRegion(page)).toHaveCount(0);
  } finally {
    release();
  }
  await expect(page.getByRole("dialog", { name: "northwind/dispatch" })).toBeVisible();
});

test("keeps the last results when disconnected and runs every test now for the operator", async ({ page }) => {
  let accepted = false;
  let disconnected = true;
  const writes: unknown[] = [];
  await openConfigured(page, () => report({ accepted }));
  await page.route(runPath, (route) => {
    if (disconnected) {
      return route.fulfill({ status: 409, json: { error: "connector_disconnected" } });
    }
    writes.push(route.request().postDataJSON());
    accepted = true;
    return route.fulfill({ json: report({ accepted }) });
  });
  const region = testsRegion(page);
  await expect(region.getByRole("link", { name: "Open GitHub" })).toBeVisible();

  await region.getByRole("button", { name: "Run tests" }).click();
  await expect(notifications(page).getByText("GitHub is disconnected. Reconnect it on Connectors to run the tests.")).toBeVisible();
  await expect(region.getByRole("row")).toHaveCount(3);
  await dismissToasts(page);

  disconnected = false;
  await region.getByRole("button", { name: "Run tests" }).click();
  await expect(region.getByRole("link", { name: "Open GitHub" })).toHaveCount(0);
  expect(writes).toEqual([{ workspaceId: "example", memberId: "operator" }]);
  await expectOneToastOnly(page);
  const dispatch = region.getByRole("row").filter({ hasText: "northwind/dispatch" });
  await expect(dispatch.locator('[data-status-form="badge"]')).toHaveCount(1);
});

test("creates the GitHub App from the shipped manifest, shows its key once, and closes without asking once downloaded", async ({ page }) => {
  await page.route(connectionPath, (route) => route.fulfill({ json: notConfigured }));
  await page.route(manifestPath, (route) => route.fulfill({
    json: {
      manifest: {
        name: "Open Compliance",
        url: "https://compliance.example.com",
        public: false,
        redirect_url: "https://compliance.example.com/github",
        default_events: [],
        default_permissions: {
          metadata: "read", pull_requests: "read", administration: "read", contents: "read", security_events: "read",
          organization_administration: "read", members: "read",
        },
        // The browser drops any webhook the server's manifest carries: GitHub refuses a loopback or private
        // webhook address even when the hook is inactive.
        hook_attributes: { url: "http://127.0.0.1:3000/api/github/webhook", active: false },
      },
    },
  }));
  let posted: { url: string; manifest: Record<string, unknown> } | undefined;
  await page.route("https://github.com/**", (route) => {
    const body = new URLSearchParams(route.request().postData() ?? "");
    posted = { url: route.request().url(), manifest: JSON.parse(body.get("manifest") ?? "{}") as Record<string, unknown> };
    return route.fulfill({ contentType: "text/html", body: "<title>GitHub</title>" });
  });
  await page.goto("/?view=github");
  const origin = new URL(page.url()).origin;
  expect(origin).toMatch(/^http:\/\/(127\.0\.0\.1|localhost):\d+$/);
  await expectNotSetUp(page.getByRole("group", { name: "GitHub" }), { isOperator: true });
  await expect(page.getByRole("heading", { name: "GitHub", exact: true })).toHaveCount(1);

  await page.getByRole("button", { name: "Create GitHub App" }).click();
  const drawer = page.getByRole("dialog", { name: "Create GitHub App" });
  await drawer.getByLabel(/^Organization/).fill("north wind");
  await expect(drawer.getByRole("button", { name: "Continue to GitHub" })).toBeDisabled();
  await drawer.getByLabel(/^Organization/).fill("northwind");
  await drawer.getByRole("button", { name: "Continue to GitHub" }).click();
  await expect.poll(() => posted?.url).toMatch(/^https:\/\/github\.com\/organizations\/northwind\/settings\/apps\/new\?state=/);
  expect(posted?.manifest.default_permissions).toEqual({
    metadata: "read", pull_requests: "read", administration: "read", contents: "read", security_events: "read",
    organization_administration: "read", members: "read",
  });
  expect(posted?.manifest.url).toBe(origin);
  expect(posted?.manifest.redirect_url).toBe(`${origin}/github`);
  expect(posted?.manifest.default_events).toEqual([]);
  expect(posted?.manifest).not.toHaveProperty("hook_attributes");
  const state = new URL(posted?.url ?? "").searchParams.get("state");

  // GitHub returns with the code and the state this browser sent.
  const conversions: unknown[] = [];
  await page.route(conversionPath, (route) => {
    conversions.push(route.request().postDataJSON());
    return route.fulfill({
      json: {
        appId: "31337", slug: "open-compliance-northwind", name: "Open Compliance Northwind",
        htmlUrl: "https://github.com/apps/open-compliance-northwind", owner: "northwind",
        privateKey: "-----BEGIN RSA PRIVATE KEY-----\nsynthetic\n-----END RSA PRIVATE KEY-----\n",
      },
    });
  });
  await page.goto(`/github?code=a1b2c3&state=${state}`);
  const created = page.getByRole("dialog", { name: "GitHub App created" });
  await expect(created.getByText("OPEN_COMPLIANCE_GITHUB_APP_ID=31337")).toBeVisible();
  await expect(created.getByRole("button", { name: "Download key" })).toBeVisible();
  await expect(created.getByRole("link", { name: "Install the App" }))
    .toHaveAttribute("href", "https://github.com/apps/open-compliance-northwind/installations/new");
  expect(conversions).toEqual([{ workspaceId: "example", memberId: "operator", code: "a1b2c3" }]);
  expect(new URL(page.url()).searchParams.get("code")).toBeNull();
  // The key is downloaded or copied, never shown; the workspace value is there to copy.
  await expect(created.getByText(/BEGIN RSA PRIVATE KEY|-----/)).toHaveCount(0);
  await expect(created.getByRole("button", { name: "Copy key" })).toBeVisible();
  await expect(created.getByRole("button", { name: "Copy workspace ID" })).toBeVisible();

  // Closing before the key is saved asks first; Cancel keeps the panel and the key.
  await created.getByRole("button", { name: /close/i }).first().click();
  const question = page.getByRole("alertdialog");
  await expect(question).toBeVisible();
  await question.getByRole("button", { name: "Cancel" }).click();
  await expect(question).toHaveCount(0);
  await expect(created).toBeVisible();
  await created.getByRole("button", { name: /close/i }).first().click();
  await page.getByRole("alertdialog").getByRole("button", { name: "Close without key" }).click();
  await expect(created).toHaveCount(0);

  // Downloading the private key marks it saved so closing the panel does not ask again.
  await page.evaluate(() => sessionStorage.setItem("open-compliance.github-app-manifest-state", "started-here"));
  await page.goto("/github?code=a1b2c3&state=started-here");
  const download = page.waitForEvent("download");
  await created.getByRole("button", { name: "Download key" }).click();
  expect((await download).suggestedFilename()).toBe("open-compliance-northwind.private-key.pem");
  await created.getByRole("button", { name: /close/i }).first().click();
  await expect(created).toHaveCount(0);
  await expect(page.getByRole("alertdialog")).toHaveCount(0);
});

test("orders self-hosted App permission updates before acceptance and explains refused reads without a named permission", async ({ page }) => {
  const mixed = report({ accepted: true });
  const dispatch = mixed.repositories[1]!;
  dispatch.tests = dispatch.tests.map((item) => {
    if (item.ruleId === "github.required-status-checks") {
      return result(item.ruleId, item.title, "insufficient_evidence", [], ["missing_permission"]);
    }
    if (item.ruleId === "github.dependabot-alerts-enabled") {
      return result(item.ruleId, item.title, "insufficient_evidence", [], ["source_unavailable"]);
    }
    return item;
  });
  dispatch.tests.push(
    { ...result("github.dependabot-critical-within-sla", "Critical Dependabot alerts fixed in time", "insufficient_evidence", [], []), coverage: "complete" },
    { ...result("github.dependabot-high-within-sla", "High Dependabot alerts fixed in time", "insufficient_evidence", [], []), coverage: "complete" },
    { ...result("github.dependabot-medium-low-within-sla", "Medium and low Dependabot alerts fixed in time", "insufficient_evidence", [], []), coverage: "complete" },
    { ...result("github.code-scanning-critical-high-within-sla", "Critical and high code scanning alerts fixed in time", "insufficient_evidence", [], []), coverage: "complete" },
    { ...result("github.secret-alerts-resolved", "Secret scanning alerts resolved in time", "insufficient_evidence", [], []), coverage: "unknown" },
  );
  const missingMembers = {
    ...mixed,
    organization: {
      targetId: "9001",
      name: "northwind",
      tests: [
        result("github.org-2fa-required", "Organization requires two-factor authentication", "passed"),
        result("github.members-2fa-enabled", "Members use two-factor authentication", "insufficient_evidence", ["members"]),
      ],
    },
    missingPermissions: [{
      permission: "members",
      tests: ["Members use two-factor authentication"],
    }],
  };
  await openConfigured(page, () => missingMembers);
  const region = testsRegion(page);
  const guideLink = region.getByRole("link", { name: "Setup guide" });
  await expect(guideLink).toHaveAttribute(
    "href",
    "https://github.com/1lker/openCompliance/blob/main/docs/connector-setup.md#install-the-app-and-set-the-connection",
  );
  await expect(region.getByRole("link", { name: "Open GitHub" }))
    .toHaveAttribute("href", "https://github.com/organizations/northwind/settings/installations/2");
  await expect(region.getByText(/Members \(read\)/)).toBeVisible();

  // Updating a self-hosted App's own permissions must come before an organization owner accepts the request.
  const bannerText = await guideLink.locator("xpath=ancestor::*[.//*[contains(., 'Members (read)')]][1]").innerText();
  const updateStep = bannerText.search(/update.*permissions/i);
  const acceptStep = bannerText.search(/organization owner[\s\S]*accept/i);
  expect(updateStep).toBeGreaterThanOrEqual(0);
  expect(acceptStep).toBeGreaterThan(updateStep);

  await region.getByRole("button", { name: "View tests for northwind/dispatch" }).click();
  const panel = page.getByRole("dialog", { name: "northwind/dispatch" });
  await expect(panel.getByText("GitHub refused the read.")).toHaveCount(1);
  await expect(panel.getByText("GitHub could not be read, or did not show this setting.")).toHaveCount(1);
  await expect(panel.getByText("Dependabot alerts are off.")).toHaveCount(3);
  await expect(panel.getByText("Code scanning is off.")).toHaveCount(1);
  await expect(panel.getByText("Secret scanning is off.")).toHaveCount(0);
  await expect(panel.getByText(/^Accept .* for the GitHub App\.$/)).toHaveCount(0);
});

test("refuses a return that this browser did not start", async ({ page }) => {
  await page.route(connectionPath, (route) => route.fulfill({ json: notConfigured }));
  let conversions = 0;
  await page.route(conversionPath, (route) => {
    conversions += 1;
    return route.fulfill({ status: 500, json: {} });
  });
  await page.goto("/?view=github&code=a1b2c3&state=forged");
  await expect(page.getByRole("alert")).toContainText("different browser session");
  expect(conversions).toBe(0);
});

test("closing the Create GitHub App drawer asks before discarding what was typed, and a discarded form opens clean", async ({ page }) => {
  await page.route(connectionPath, (route) => route.fulfill({ json: notConfigured }));
  await page.goto("/?view=github");
  const open = async () => {
    await page.getByRole("button", { name: "Create GitHub App" }).click();
    const drawer = page.getByRole("dialog", { name: "Create GitHub App", exact: true });
    await expect(drawer).toBeVisible();
    return drawer;
  };
  await expectUntouchedClosesAtOnce(page, open);
  await expectChangedAsksFirst(page, open,
    (drawer) => drawer.getByLabel(/^Organization/).fill("northwind"),
    (drawer) => expect(drawer.getByLabel(/^Organization/)).toHaveValue("northwind"));
  const drawer = await open();
  await expect(drawer.getByLabel(/^Organization/)).toHaveValue("");
});
