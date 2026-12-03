import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

test("explains how to get access when a protected view is denied", async ({ page }) => {
  await page.route("**/api/session", (route) => route.fulfill({ status: 403, json: { error: "forbidden" } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.goto("/?view=evidence");
  await expect(page.getByRole("heading", { name: "Evidence access unavailable" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Back to overview", exact: true })).toHaveAttribute("href", "/");
  const accessibility = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze();
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);
});
