import { expect, test } from "@playwright/test";
import { scope, routeOperatorSession } from "./support/githubRepositories";
import { expectPressNamesMissingField } from "./support/submitReason";

test.beforeEach(async ({ page }) => {
  await routeOperatorSession(page);
});

const connectionPath = "**/api/connectors/github";
const manifestPath = "**/api/connectors/github/app-manifest";
const conversionPath = `${manifestPath}/conversions`;
const notConfigured = { ...scope, configured: false };

test("creates the GitHub App from the shipped manifest, shows its key once, and closes without asking once stored", async ({ page }) => {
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
  const setup = page.getByRole("group", { name: "GitHub" });
  await expect(page.getByText("Not connected", { exact: true })).toBeVisible();
  await expect(setup.getByRole("link", { name: "Open setup guide" })).toHaveAttribute("href", /\/docs\/connectors\/github-app-setup\//);
  await expect(setup.getByRole("link", { name: "Open Workspace settings" })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "GitHub", exact: true })).toHaveCount(1);

  await page.getByRole("button", { name: "Create GitHub App" }).click();
  const drawer = page.getByRole("dialog", { name: "Create GitHub App" });
  await drawer.getByLabel(/^Organization/).fill("north wind");
  await expectPressNamesMissingField(drawer, drawer.getByRole("button", { name: "Continue to GitHub" }));
  expect(posted).toBeUndefined();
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
  await page.waitForURL(/^https:\/\/github\.com\//);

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
  await expect(created.getByRole("button", { name: "Save to the connection" })).toBeVisible();
  await expect(created.getByRole("button", { name: "Download key" })).toBeVisible();
  await expect(created.getByRole("link", { name: "Install the App" }))
    .toHaveAttribute("href", "https://github.com/apps/open-compliance-northwind/installations/new");
  expect(conversions).toEqual([{ workspaceId: "example", memberId: "operator", code: "a1b2c3" }]);
  expect(new URL(page.url()).searchParams.get("code")).toBeNull();
  // The key is downloaded or copied, never shown; the workspace value is there to copy.
  await expect(created.getByText(/BEGIN RSA PRIVATE KEY|-----/)).toHaveCount(0);
  await expect(created.getByRole("button", { name: "Copy key" })).toBeVisible();
  // The server settings stay folded, for a server that sets GitHub itself.
  await created.getByRole("button", { name: "Set it up on the server instead" }).click();
  await expect(created.getByText("OPEN_COMPLIANCE_GITHUB_APP_ID=31337")).toBeVisible();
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

  // A click on download is no proof that the file arrived: closing asks until the person says they stored the key.
  await page.evaluate(() => sessionStorage.setItem("open-compliance.github-app-manifest-state", "started-here"));
  await page.goto("/github?code=a1b2c3&state=started-here");
  const download = page.waitForEvent("download");
  await created.getByRole("button", { name: "Download key" }).click();
  expect((await download).suggestedFilename()).toBe("open-compliance-northwind.private-key.pem");
  await created.getByRole("button", { name: /close/i }).first().click();
  await question.getByRole("button", { name: "Cancel" }).click();
  // Leaving for GitHub ends the panel too, so it asks the same.
  await created.getByRole("link", { name: "Install the App" }).click();
  await expect(question.getByRole("button", { name: "Continue without key" })).toBeVisible();
  await question.getByRole("button", { name: "Cancel" }).click();
  await created.getByRole("checkbox", { name: "I stored this private key" }).check();
  await created.getByRole("button", { name: /close/i }).first().click();
  await expect(created).toHaveCount(0);
  await expect(page.getByRole("alertdialog")).toHaveCount(0);
});
