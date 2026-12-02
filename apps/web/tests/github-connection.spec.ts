import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

const connectionPath = "**/api/connectors/github";
const capturePath = `${connectionPath}/capture`;

test("records one scoped pull request and opens its exact evidence", async ({ page }) => {
  await page.route(connectionPath, (route) => route.fulfill({
    json: { workspaceId: "example", configured: true, repository: "example/dispatch" },
  }));
  await page.route(capturePath, async (route) => {
    expect(route.request().method()).toBe("POST");
    expect(route.request().postDataJSON()).toEqual({ workspaceId: "example", pullRequest: 42 });
    await route.fulfill({ json: { checkId: "github-approval-example", outcome: "passed" } });
  });
  await page.route("**/api/checks", (route) => route.fulfill({ json: { checks: [], access: null } }));

  await page.goto("/?view=github");
  const number = page.getByLabel("Pull request number");
  const submit = page.getByRole("button", { name: "Record pull request" });
  await expect(page.getByText("example/dispatch")).toBeVisible();
  for (const invalid of ["0", "1.5", "4294967296"]) {
    await number.fill(invalid);
    await expect(submit).toBeDisabled();
  }
  await number.fill("42");
  await expect(submit).toBeEnabled();
  const accessibility = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze();
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);
  await number.press("Enter");
  await expect(page).toHaveURL(/\?view=evidence&check=github-approval-example$/);
});

test("clears the capture form when workspace permissions change", async ({ page }) => {
  await page.route(connectionPath, (route) => route.fulfill({
    json: { workspaceId: "example", configured: true, repository: "example/dispatch" },
  }));
  await page.route(capturePath, (route) => route.fulfill({ status: 403 }));

  await page.goto("/?view=github");
  await page.getByLabel("Pull request number").fill("42");
  await page.getByRole("button", { name: "Record pull request" }).click();
  await expect(page.getByRole("heading", { name: "GitHub access unavailable" })).toBeVisible();
  await expect(page.getByText("example/dispatch")).toHaveCount(0);
  await expect(page.getByLabel("Pull request number")).toHaveCount(0);
});
