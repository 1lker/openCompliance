import { execFileSync } from "node:child_process";
import { readFile } from "node:fs/promises";
import { expect, test } from "@playwright/test";

const project = process.env.OPEN_COMPLIANCE_EXAMPLE_TEST_PROJECT;
const origin = process.env.OPEN_COMPLIANCE_BASE_URL;
const repoRoot = new URL("../../../", import.meta.url);
const workspace = "approval-example";
const repository = "example/approval-demo";
const headSha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const olderSha = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const syntheticSource = "Bundled synthetic evidence";

test.use({ trace: "off", screenshot: "off", video: "off" });
test.skip(!project || !origin, "Run the isolated Docker approval example to exercise this spec.");

function operatorCode(member: string): string {
  const host = origin ? new URL(origin).hostname : undefined;
  if (!project || !/^open-compliance-example-test-[a-z0-9][a-z0-9-]*$/.test(project)
    || !host || !["127.0.0.1", "localhost", "[::1]"].includes(host)) {
    throw new Error("An isolated loopback approval example project is required");
  }

  const issued = execFileSync("docker", [
    "compose", "-p", project, "-f", "compose.yaml", "-f", "deploy/compose/approval-example.yaml",
    "exec", "-T", "app", "open-compliance-api", "issue-access", workspace, member, "operator",
  ], { cwd: repoRoot, encoding: "utf8" }).trim();
  if (!/^[0-9a-f]{64}$/.test(issued)) throw new Error("Expected exactly one operator code on stdout");
  return issued;
}

test("reads the bundled synthetic approval outcomes and exact evidence", async ({ page }, info) => {
  await page.goto("/?view=evidence");
  await expect(page.getByRole("heading", { name: "Sign in to view evidence" })).toBeVisible();
  await expect(page.getByRole("list", { name: "Checks", exact: true })).toHaveCount(0);
  await expect(page.getByText(repository, { exact: true })).toHaveCount(0);
  expect((await page.request.get("/api/check-summaries")).status()).toBe(401);

  const code = page.getByLabel("Sign-in link or code");
  await code.fill(operatorCode(`browser-${info.project.name}-${info.repeatEachIndex}-${info.retry}`));
  await code.press("Enter");
  const identityNav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  await expect(identityNav.getByText("Administrator, Compliance manager", { exact: true })).toBeVisible();

  const table = page.getByRole("list", { name: "Checks", exact: true });
  const scenarios = [
    { number: 101, outcome: "Passed", reviewedSha: headSha, dismissals: "complete" },
    { number: 102, outcome: "Failed", reviewedSha: olderSha, dismissals: "complete" },
    { number: 103, outcome: "Insufficient evidence", reviewedSha: headSha, dismissals: "incomplete" },
  ];

  await expect(table.getByRole("link")).toHaveCount(scenarios.length);
  for (const { number, outcome, reviewedSha, dismissals } of scenarios) {
    const title = `Synthetic change approval #${number}`;
    const row = table.getByRole("listitem").filter({
      has: page.getByRole("link", { name: `${title} ${repository}`, exact: true }),
    });
    await expect(row.getByText(outcome, { exact: true })).toBeVisible();
    await row.getByRole("link").click();

    const detail = page.getByRole("article", { name: title, exact: true });
    await expect(detail.getByText(outcome, { exact: true })).toBeVisible();
    await expect(detail.getByText(repository, { exact: true })).toBeVisible();
    const observations = detail.getByRole("region", { name: "Observations", exact: true });
    const observation = (label: string) => observations.getByRole("listitem").filter({
      has: page.getByText(label, { exact: true }),
    });
    await expect(observation("Pull request merged")).toContainText(
      `The example records the merge of pull request #${number}. Final head commit ${headSha}.`,
    );
    await expect(observation("Pull request review")).toContainText(`Reviewed commit ${reviewedSha}.`);
    await expect(observation("GitHub source coverage")).toContainText(
      `Submitted review coverage is complete. Dismissal history coverage is ${dismissals}.`,
    );
    await expect(observations.getByText(syntheticSource, { exact: true })).toHaveCount(
      await observations.getByRole("listitem").count(),
    );
  }

  await page.getByRole("button", { name: "More check actions", exact: true }).click();
  const pendingDownload = page.waitForEvent("download");
  await page.getByRole("menuitem", { name: "Download verification bundle", exact: true }).click();
  const download = await pendingDownload;
  expect(download.suggestedFilename()).toBe("evidence-bundle.tar");
  const archive = await readFile(await download.path());
  expect(archive.subarray(0, 13).toString()).toBe("manifest.json");
  expect(archive.subarray(257, 262).toString()).toBe("ustar");
});

test("enters every example role from the browser and records each switch", async ({ page }) => {
  const navigation = () => page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  const switchFromAccountArea = async (role: string) => {
    await navigation().getByRole("button", { name: /Example workspace/ }).click();
    await page.getByRole("menuitem", { name: "Switch role", exact: true }).click();
    // A roster item is named by the person, with the role after it ("Lena Fischer Tester").
    await page.getByRole("menuitemradio", { name: new RegExp(`${role}$`) }).click();
  };
  // A switch lands on the role's start screen, My work; the role's own list holds its example record.
  const openRoleList = async (label: string, path: RegExp) => {
    await expect(page).toHaveURL(/\/my-work$/);
    await expect(page.getByRole("heading", { name: "My work", exact: true, level: 1 })).toBeVisible();
    await navigation().getByRole("link", { name: label, exact: true }).click();
    await expect(page).toHaveURL(path);
  };

  await page.goto("/");
  await page.getByRole("region", { name: "Example workspace" })
    .getByRole("button", { name: /\bReviewer\b/ }).click();
  await openRoleList("Audits", /\/audits\/engagements$/);
  await expect(page.getByText("Example change approval review (synthetic)").first()).toBeVisible();

  await switchFromAccountArea("Tester");
  await openRoleList("Audits", /\/audits\/findings$/);
  await expect(page.getByText("Example penetration test finding (synthetic)").first()).toBeVisible();

  await switchFromAccountArea("Participant");
  await openRoleList("Assigned policies", /\/assigned-policies$/);
  await expect(page.getByText("Example change approval policy (synthetic)").first()).toBeVisible();

  await switchFromAccountArea("Operator");
  await expect(page).toHaveURL(/\/$/);
  await expect(page.getByRole("heading", { name: "No checks yet" })).toHaveCount(0);

  await page.goto("/?view=activity");
  await expect(page.getByText("Example role switched").first()).toBeVisible();
});
