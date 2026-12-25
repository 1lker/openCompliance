import { execFileSync } from "node:child_process";
import { readFile } from "node:fs/promises";
import { expect, test } from "@playwright/test";
import { truncateMiddle } from "../src/ui/truncate";
import { followRailLink } from "./support/workspaceNavigation";

const project = process.env.OPEN_COMPLIANCE_EXAMPLE_TEST_PROJECT;
const origin = process.env.OPEN_COMPLIANCE_BASE_URL;
const repoRoot = new URL("../../../", import.meta.url);
const workspace = "approval-example";
const repository = "1lker/opencompliance";
const exampleSource = "Bundled example snapshot";
/** The example's GitHub change approvals. The unfiltered first page holds only the newest failed checks of every source. */
const changeApprovals = `/evidence?${new URLSearchParams({ q: "Change approval #" })}`;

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

test("reads the bundled approval outcomes and exact evidence", async ({ page }, info) => {
  await page.goto(changeApprovals);
  await expect(page.getByRole("heading", { name: "Sign in to view evidence" })).toBeVisible();
  await expect(page.getByRole("region", { name: "Checks", exact: true })).toHaveCount(0);
  await expect(page.getByText(repository, { exact: true })).toHaveCount(0);
  expect((await page.request.get("/api/check-summaries")).status()).toBe(401);

  const code = page.getByLabel(/^Sign-in link or code/i);
  await code.fill(operatorCode(`browser-${info.project.name}-${info.repeatEachIndex}-${info.retry}`));
  await code.press("Enter");
  const identityNav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  await expect(identityNav.getByRole("button", { name: /Administrator, Compliance manager/ })).toBeVisible();

  const table = page.getByRole("region", { name: "Checks", exact: true });
  // Three real pull requests of the Open Compliance repository, bundled as snapshots.
  const scenarios = [
    {
      number: 720, outcome: "Passed", dismissals: "complete",
      headSha: "f62443e64f9ff71c9b8b073855d895982c400e2b",
      reviewedSha: "f62443e64f9ff71c9b8b073855d895982c400e2b",
    },
    {
      number: 712, outcome: "Failed", dismissals: "complete",
      headSha: "26af4e2107ede43d74bc8f9f18dbcfcd2e5b4097", reviewedSha: null,
    },
    {
      number: 532, outcome: "Insufficient evidence", dismissals: "incomplete",
      headSha: "cbc482857f8d4727f43f92447d4e6e4765c280bb",
      reviewedSha: "cbc482857f8d4727f43f92447d4e6e4765c280bb",
    },
  ];

  await expect(table.getByRole("link", { name: /^Change approval #/ })).toHaveCount(scenarios.length);
  for (const [index, { number, outcome, headSha, reviewedSha, dismissals }] of scenarios.entries()) {
    const title = `Change approval #${number}`;
    // The group's heading names the result of its rows.
    const row = table.getByRole("table", { name: outcome, exact: true }).getByRole("row").filter({
      has: page.getByRole("link", { name: `${title} ${repository}`, exact: true }),
    });
    await expect(row).toBeVisible();
    // A row opens the check in the list's peek; its full record is one step further.
    await row.getByRole("link").click();
    await page.getByText("Open full record", { exact: true }).click();

    await expect(page.getByRole("heading", { name: title, exact: true, level: 1 })).toBeVisible();
    await expect(page.getByText(outcome, { exact: true })).toBeVisible();
    await expect(page.getByText(repository, { exact: true })).toBeVisible();
    const observations = page.getByRole("region", { name: "Observations", exact: true });
    const observation = (label: string) => observations.getByRole("listitem").filter({
      has: page.getByText(label, { exact: true }),
    });
    await expect(observation("Pull request merged")).toContainText(
      `The bundled snapshot records the merge of pull request #${number}. Final head commit ${truncateMiddle(headSha)}`,
    );
    await expect(observation("Pull request merged").getByRole("button", { name: "Copy commit", exact: true })).toBeVisible();
    if (reviewedSha) {
      await expect(observation("Pull request review").last()).toContainText(`Reviewed commit ${truncateMiddle(reviewedSha)}`);
    } else {
      await expect(observation("Pull request review")).toHaveCount(0);
    }
    await expect(observation("GitHub source coverage")).toContainText(
      `Submitted review coverage is complete. Dismissal history coverage is ${dismissals}.`,
    );
    await expect(observations.getByText(exampleSource, { exact: true })).toHaveCount(
      await observations.getByRole("listitem").count(),
    );
    // Back to the list for the next check; the last check's record stays open for the download below.
    if (index < scenarios.length - 1) await page.goto(changeApprovals);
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
    // The account row, not the workspace switcher above it ("Open Compliance Example workspace").
    await navigation().getByRole("button", { name: /^(?!Open Compliance Example workspace$).+Example workspace$/ }).click();
    await page.getByRole("menuitem", { name: "Switch role", exact: true }).click();
    // A roster item is named by the person, with the role after it ("Penetration tester Tester").
    await page.getByRole("menuitemradio", { name: new RegExp(`${role}$`) }).click();
  };
  // A switch lands on the role's start screen, My work; the role's own list holds its example record.
  const openRoleList = async (label: string, path: RegExp) => {
    await expect(page).toHaveURL(/\/my-work$/);
    await expect(page.getByRole("heading", { name: "My work", exact: true, level: 1 })).toBeVisible();
    await followRailLink(navigation(), label);
    await expect(page).toHaveURL(path);
  };

  await page.goto("/");
  await page.getByRole("region", { name: "Example workspace" })
    .getByRole("button", { name: /\bReviewer\b/ }).click();
  await openRoleList("Audits", /\/audits\/engagements$/);
  await expect(page.getByText("SOC 2 change approval review, December 2026").first()).toBeVisible();

  await switchFromAccountArea("Tester");
  await openRoleList("Audits", /\/audits\/findings$/);
  await expect(page.getByText("Example finding: plain HTTP served without HTTPS redirect").first()).toBeVisible();

  await switchFromAccountArea("Participant");
  await openRoleList("Assigned policies", /\/assigned-policies$/);
  await expect(page.getByText("Code review and change management policy").first()).toBeVisible();

  await switchFromAccountArea("Operator");
  await expect(page).toHaveURL(/\/$/);
  await expect(page.getByRole("heading", { name: "No checks yet" })).toHaveCount(0);

  // The Activity log leaves example role switches out unless their kind is asked for.
  await page.goto("/settings/activity?kind=example_role_switched");
  await expect(page.getByRole("list", { name: /^Activity events/ }).getByText("Example role switched").first()).toBeVisible();
});
