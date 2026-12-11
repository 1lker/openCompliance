import { execFileSync } from "node:child_process";
import { expect, test, type Page } from "@playwright/test";

const project = process.env.OPEN_COMPLIANCE_EXAMPLE_TEST_PROJECT;
const origin = process.env.OPEN_COMPLIANCE_BASE_URL;
const repoRoot = new URL("../../../", import.meta.url);
const workspace = "approval-example";
const repository = "example/approval-demo";
const checkTitle = "Synthetic change approval #101";
const signInTitle = "Sign in to Open Compliance";

test.use({ trace: "off", screenshot: "off", video: "off" });
test.skip(!project || !origin, "Run the isolated Docker approval example to exercise this spec.");

function issueCode(member: string): string {
  const address = origin ? new URL(origin) : undefined;
  if (!project || !address || !/^open-compliance-example-test-[a-z0-9][a-z0-9-]*$/.test(project)
    || address.origin !== origin || !["127.0.0.1", "localhost", "[::1]"].includes(address.hostname)) {
    throw new Error("An isolated loopback approval example project is required");
  }

  let code: string;
  try {
    code = execFileSync("docker", [
      "compose", "-p", project, "-f", "compose.yaml", "-f", "compose.approval-example.yaml",
      "exec", "-T", "app", "open-compliance-api", "issue-access", workspace, member, "operator",
    ], { cwd: repoRoot, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
  } catch {
    throw new Error("Could not issue a disposable workspace access code");
  }
  if (!/^[0-9a-f]{64}$/.test(code)) throw new Error("Expected one disposable workspace access code");
  return code;
}

async function expectNoHorizontalOverflow(page: Page) {
  const dimensions = await page.evaluate(() => ({
    content: document.documentElement.scrollWidth,
    viewport: document.documentElement.clientWidth,
  }));
  expect(dimensions.content).toBeLessThanOrEqual(dimensions.viewport);
}

test("keeps evidence private until sign-in and opens the real workspace sidebar", { tag: "@matrix" }, async ({ page, baseURL, browserName }, info) => {
  if (baseURL !== origin) throw new Error("The browser must point at the isolated example origin");
  await page.goto("/");
  const signIn = page.getByRole("heading", { name: signInTitle, exact: true });
  const sidebar = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  const navigationToggle = page.getByRole("button", { name: "Open navigation", exact: true });
  const checks = page.getByRole("table", { name: "Checks", exact: true });
  const accessCode = page.getByLabel("Access code");
  const heading = (name: string) => page.getByRole("heading", { name, exact: true, level: 1 });

  await expect(signIn).toBeVisible();
  await expect(sidebar).toHaveCount(0);
  await expect(navigationToggle).toHaveCount(0);
  await expect(checks).toHaveCount(0);
  await expect(page.getByText(repository, { exact: true })).toHaveCount(0);
  expect((await page.request.get("/api/check-summaries")).status()).toBe(401);
  await expectNoHorizontalOverflow(page);

  await expect(accessCode).toBeVisible();
  const nextFocus = browserName === "webkit" && process.platform === "darwin" ? "Alt+Tab" : "Tab";
  for (let step = 0; step < 3; step += 1) {
    if (await accessCode.evaluate((input) => input === document.activeElement)) break;
    await page.keyboard.press(nextFocus);
  }
  await expect(accessCode).toBeFocused();
  if (new URL(page.url()).origin !== origin) throw new Error("Unexpected sign-in origin");
  try {
    await accessCode.fill(issueCode(`entry-${info.project.name}-${info.repeatEachIndex}-${info.retry}`));
  } catch {
    throw new Error("Could not enter the disposable workspace access code");
  }
  await page.keyboard.press("Enter");

  await expect(heading("Home")).toBeVisible();
  await expect(signIn).toHaveCount(0);
  const results = page.getByRole("region", { name: "Coverage", exact: true }).getByLabel("Check results");
  await expect(results.getByRole("term")).toHaveCount(0);
  await expect(results.getByRole("link", { name: "Failed: 1 of 3 checks", exact: true })).toBeVisible();
  await expect(results.getByRole("link", { name: "Insufficient evidence: 1 of 3 checks", exact: true })).toBeVisible();
  await expect(results.getByRole("link", { name: "Passed: 1 of 3 checks", exact: true })).toBeVisible();
  await expectNoHorizontalOverflow(page);

  const navigation = async () => {
    if ((page.viewportSize()?.width ?? 1440) < 1024) {
      await expect(navigationToggle).toBeVisible();
      await navigationToggle.click();
      const drawer = page.getByRole("dialog");
      await expect(drawer).toBeVisible();
      await expectNoHorizontalOverflow(page);
      return drawer;
    }
    await expect(sidebar).toBeVisible();
    return sidebar;
  };
  const overviewNavigation = await navigation();
  for (const name of ["Home", "Evidence", "Audits", "Connectors"]) {
    await expect(overviewNavigation.getByRole("link", { name, exact: true })).toBeVisible();
  }
  for (const name of ["GitHub connection", "Google Workspace", "Roadmap"]) {
    await expect(overviewNavigation.getByRole("link", { name, exact: true })).toHaveCount(0);
  }
  await expect(overviewNavigation.getByText(workspace, { exact: true })).toBeVisible();
  await expect(overviewNavigation.getByText("Administrator, Compliance manager", { exact: true })).toBeVisible();
  await expect(overviewNavigation.getByRole("link", { name: "Home", exact: true }))
    .toHaveAttribute("aria-current", "page");
  await overviewNavigation.getByRole("link", { name: "Evidence", exact: true }).click();
  await expect(heading("Evidence")).toBeVisible();
  await expect(checks.getByRole("link")).toHaveCount(3);
  await checks.getByRole("link", { name: `${checkTitle} ${repository}`, exact: true }).click();
  const detail = page.getByRole("article", { name: checkTitle, exact: true });
  await expect(detail.getByText("Passed", { exact: true })).toBeVisible();
  await expect(detail.getByText("Bundled synthetic evidence", { exact: true }).first()).toBeVisible();
  await expectNoHorizontalOverflow(page);

  await (await navigation()).getByRole("link", { name: "Audits", exact: true }).click();
  await expect(heading("Audits")).toBeVisible();
  await expectNoHorizontalOverflow(page);
  await (await navigation()).getByRole("link", { name: "Home", exact: true }).click();
  await expect(heading("Home")).toBeVisible();

  await (await navigation()).getByRole("button", { name: /Administrator, Compliance manager/ }).click();
  await page.getByRole("menuitem", { name: "Sign out", exact: true }).click();
  await expect(signIn).toBeVisible();
  await expect(sidebar).toHaveCount(0);
  await expect(navigationToggle).toHaveCount(0);
  await expect(page.getByText(repository, { exact: true })).toHaveCount(0);
  expect((await page.request.get("/api/check-summaries")).status()).toBe(401);
  await expectNoHorizontalOverflow(page);
});
