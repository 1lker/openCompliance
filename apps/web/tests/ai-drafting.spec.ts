import { expect, test } from "@playwright/test";
import { mockOperatorWorkspace, operator } from "./support/headerViews";

test("an administrator enables drafting and tests only the saved model", { tag: "@matrix" }, async ({ page }) => {
  await mockOperatorWorkspace(page);
  let saved = false;
  await page.route("**/api/ai-drafting/settings", async (route) => {
    if (route.request().method() === "PUT") {
      expect(route.request().postDataJSON()).toEqual({
        workspaceId: operator.workspaceId, memberId: operator.memberId, enabled: true,
        baseUrl: "http://localhost:11434/v1", model: "sample", version: 0,
      });
      saved = true;
    }
    await route.fulfill({ json: {
      access: operator, enabled: saved, hasKey: false, version: saved ? 1 : 0,
      baseUrl: saved ? "http://localhost:11434/v1" : "", model: saved ? "sample" : "",
    } });
  });
  await page.route("**/api/ai-drafting/test", (route) =>
    route.fulfill({ json: { access: operator, text: "OK", sources: [] } }));
  await page.goto("/settings/workspace");
  const configure = page.getByRole("button", { name: "Configure drafting" });
  const connect = page.getByRole("button", { name: "Test connection", exact: true });
  await configure.click();
  await expect(connect).toHaveCount(0);
  await expect(page.getByLabel("Enable AI drafting")).not.toBeChecked();
  await page.getByLabel("Enable AI drafting").check();
  await page.getByLabel("OpenAI-compatible base URL").fill("http://localhost:11434/v1");
  await page.getByLabel("Model name").fill("sample");
  await page.getByRole("button", { name: "Save changes" }).click();
  await connect.click();
  await expect(page.getByRole("region", { name: "Notifications" }).getByText("Model connected", { exact: true })).toBeVisible();
  await configure.click();
  await expect(page.getByLabel("Model name")).toHaveValue("sample");
  await page.getByLabel("Model name").fill("edited");
  await expect(page.getByRole("button", { name: "Test connection", includeHidden: true })).toBeDisabled();
  await page.getByLabel("Model name").fill("sample");
  await page.keyboard.press("Escape");
  await expect(configure).toBeFocused();
});

test("a failed drafting read can be retried without losing workspace settings", async ({ page }) => {
  await mockOperatorWorkspace(page);
  let failed = true;
  await page.route("**/api/ai-drafting/settings", (route) => failed
    ? route.fulfill({ status: 500, json: { error: "unavailable" } }) : route.fallback());
  await page.goto("/settings/workspace");
  await expect(page.getByRole("alert").filter({ hasText: "Could not load drafting settings" })).toBeVisible();
  failed = false;
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(page.getByRole("button", { name: "Configure drafting" })).toBeVisible();
});


test("removing the saved key requires confirmation and preserves the endpoint", async ({ page }) => {
  await mockOperatorWorkspace(page);
  const config = { enabled: false, baseUrl: "https://model.example.org/v1", model: "sample", version: 1 };
  let removed = false;
  await page.route("**/api/ai-drafting/settings", (route) => {
    if (route.request().method() === "PUT") {
      expect(route.request().postDataJSON()).toEqual({
        ...config, workspaceId: operator.workspaceId, memberId: operator.memberId, apiKey: "",
      });
      removed = true;
    }
    return route.fulfill({ json: { access: operator, ...config, hasKey: !removed, version: removed ? 2 : 1 } });
  });
  await page.goto("/settings/workspace");
  const actions = page.getByRole("button", { name: "Drafting actions" });
  await actions.click();
  await page.getByText("Remove saved key", { exact: true }).click();
  await expect(page.getByRole("heading", { name: "Remove saved key?" })).toBeVisible();
  expect(removed).toBe(false);
  await page.getByRole("button", { name: "Remove key", exact: true }).click();
  await expect(actions).toHaveCount(0);
  expect(removed).toBe(true);
});
