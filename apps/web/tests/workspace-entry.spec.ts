import { execFileSync } from "node:child_process";
import { expect, test } from "@playwright/test";
import { followRailLink, navigationToggle, railLink, readRailPages } from "./support/workspaceNavigation";

const project = process.env.OPEN_COMPLIANCE_EXAMPLE_TEST_PROJECT;
const origin = process.env.OPEN_COMPLIANCE_BASE_URL;
const repoRoot = new URL("../../../", import.meta.url);
const workspace = "approval-example";
const repository = "1lker/opencompliance";
const checkTitle = "Change approval #720";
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
      "compose", "-p", project, "-f", "compose.yaml", "-f", "deploy/compose/approval-example.yaml",
      "exec", "-T", "app", "open-compliance-api", "issue-access", workspace, member, "operator",
    ], { cwd: repoRoot, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
  } catch {
    throw new Error("Could not issue a disposable workspace access code");
  }
  if (!/^[0-9a-f]{64}$/.test(code)) throw new Error("Expected one disposable workspace access code");
  return code;
}

test("keeps evidence private until sign-in and opens the real workspace sidebar", { tag: "@narrow" }, async ({ page, baseURL }, info) => {
  if (baseURL !== origin) throw new Error("The browser must point at the isolated example origin");
  await page.goto("/");
  const signIn = page.getByRole("heading", { name: signInTitle, exact: true });
  const sidebar = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  const menuToggle = navigationToggle(page);
  const checks = page.getByRole("list", { name: "Checks", exact: true });
  const accessCode = page.getByLabel(/^Sign-in link or code/i);
  const heading = (name: string) => page.getByRole("heading", { name, exact: true, level: 1 });

  await expect(signIn).toBeVisible();
  await expect(sidebar).toHaveCount(0);
  await expect(menuToggle).toHaveCount(0);
  await expect(checks).toHaveCount(0);
  await expect(page.getByText(repository, { exact: true })).toHaveCount(0);
  expect((await page.request.get("/api/check-summaries")).status()).toBe(401);

  await expect(accessCode).toBeVisible();
  const nextFocus = "Tab";
  // The example roster's role buttons come before the field, so the field is a few Tab presses in.
  for (let step = 0; step < 20; step += 1) {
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
  // Home's summary band counts the checks: the failed ones are the figure, the other results are on its line.
  const checksTile = page.getByRole("region", { name: "Summary", exact: true }).getByRole("link", { name: /^Failed checks\s*[1-9]\d*\s*of \d+/ });
  await expect(checksTile).toBeVisible();
  await expect(checksTile).toContainText(/Insufficient evidence \d+ · Passed \d+/);

  const navigation = async () => {
    if ((page.viewportSize()?.width ?? 1440) < 1024) {
      await expect(menuToggle).toBeVisible();
      await menuToggle.click();
      const drawer = page.getByRole("dialog");
      await expect(drawer).toBeVisible();
      return drawer;
    }
    await expect(sidebar).toBeVisible();
    return sidebar;
  };
  const overviewNavigation = await navigation();
  // The panel shows one section's pages at a time, so each page is read through its section.
  const pages = await readRailPages(overviewNavigation);
  for (const name of ["Home", "Evidence", "Audits", "Connectors"]) expect(pages, name).toContain(name);
  for (const name of ["GitHub connection", "Google Workspace", "Roadmap"]) expect(pages, name).not.toContain(name);
  // The account row names the member's roles and the workspace (from 1024 px in its accessible name and tooltip).
  await expect(overviewNavigation.getByRole("button", { name: /Administrator, Compliance manager/ }))
    .toHaveAccessibleName(/Example workspace/);
  await expect(await railLink(overviewNavigation, "Home")).toHaveAttribute("aria-current", "page");
  await followRailLink(overviewNavigation, "Evidence");
  await expect(heading("Evidence")).toBeVisible();
  // The example workspace holds other connectors' checks too; three are its GitHub change approvals.
  await expect(checks.getByRole("link", { name: /^Change approval #/ })).toHaveCount(3);
  await checks.getByRole("link", { name: `${checkTitle} ${repository}`, exact: true }).click();
  await page.getByText("Open full record", { exact: true }).click();
  const detail = page.getByRole("article", { name: checkTitle, exact: true });
  await expect(detail.getByText("Passed", { exact: true })).toBeVisible();
  await expect(detail.getByText("Bundled example snapshot", { exact: true }).first()).toBeVisible();

  await followRailLink(await navigation(), "Audits");
  await expect(heading("Audits")).toBeVisible();
  await followRailLink(await navigation(), "Home");
  await expect(heading("Home")).toBeVisible();

  await (await navigation()).getByRole("button", { name: /Administrator, Compliance manager/ }).click();
  await page.getByRole("menuitem", { name: "Sign out", exact: true }).click();
  await expect(signIn).toBeVisible();
  await expect(sidebar).toHaveCount(0);
  await expect(menuToggle).toHaveCount(0);
  await expect(page.getByText(repository, { exact: true })).toHaveCount(0);
  expect((await page.request.get("/api/check-summaries")).status()).toBe(401);
});
