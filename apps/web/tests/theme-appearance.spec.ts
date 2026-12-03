import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

async function expectAccessible(page: Page) {
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"])
    .analyze();
  const violations = results.violations.map(({ id, nodes }) => ({
    id,
    nodes: nodes.map(({ target, failureSummary }) => ({ target, failureSummary })),
  }));
  expect(violations).toEqual([]);
}

test("applies Neutral canvas surfaces and WCAG 2.2 AA contrast on sign-in across light, dark, and live system modes", async ({ page }) => {
  await page.route("**/api/session", (route) => route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
  await page.route("**/api/overview", (route) => route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));

  await page.emulateMedia({ colorScheme: "light" });
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Sign in to Open Compliance", exact: true })).toBeVisible();
  await expect(page.getByLabel("Access code")).toBeVisible();

  // Default Light + Monochrome
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await expect(page.locator("html")).toHaveCSS("color-scheme", "light");
  await expect(page.locator("body")).toHaveCSS("background-color", "rgb(255, 255, 255)");
  await expectAccessible(page);

  // Switch to Dark mode while OS prefers light
  await page.getByRole("button", { name: "Appearance", exact: true }).click();
  await page.getByRole("menuitemradio", { name: "Dark", exact: true }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await expect(page.locator("html")).toHaveCSS("color-scheme", "dark");
  await expect(page.locator("body")).toHaveCSS("background-color", "rgb(38, 38, 38)");
  await expectAccessible(page);

  // Switch to System mode and verify live prefers-color-scheme updates without reload
  await page.getByRole("button", { name: "Appearance", exact: true }).click();
  await page.getByRole("menuitemradio", { name: "System", exact: true }).click();
  await expect(page.locator("html")).not.toHaveAttribute("data-theme");
  await expect(page.locator("body")).toHaveCSS("background-color", "rgb(255, 255, 255)");
  await expectAccessible(page);

  await page.emulateMedia({ colorScheme: "dark" });
  await expect(page.locator("body")).toHaveCSS("background-color", "rgb(38, 38, 38)");
  await expectAccessible(page);

  // Reload persists System mode under dark OS preference
  await page.reload();
  await expect(page.getByRole("heading", { name: "Sign in to Open Compliance", exact: true })).toBeVisible();
  await expect(page.locator("html")).not.toHaveAttribute("data-theme");
  await expect(page.locator("body")).toHaveCSS("background-color", "rgb(38, 38, 38)");
  await expectAccessible(page);
});

test("restores legacy appearance key and stays functional when localStorage throws", async ({ page }) => {
  await page.route("**/api/session", (route) => route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
  await page.route("**/api/overview", (route) => route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));

  await page.addInitScript(() => {
    window.localStorage.removeItem("open-compliance.appearance");
    window.localStorage.setItem(
      "portable-compliance.appearance",
      JSON.stringify({ mode: "dark", accent: "teal" }),
    );
  });

  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Sign in to Open Compliance", exact: true })).toBeVisible();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await expect(page.locator("body")).toHaveCSS("background-color", "rgb(38, 38, 38)");

  await page.getByRole("button", { name: "Appearance", exact: true }).click();
  await expect(page.getByRole("menuitemradio", { name: "Dark", exact: true })).toHaveAttribute("aria-checked", "true");
  await expect(page.getByRole("menuitemradio", { name: "Teal", exact: true })).toHaveAttribute("aria-checked", "true");
  await page.keyboard.press("Escape");

  // Simulate storage quota/security failure during in-session toggle
  await page.evaluate(() => {
    Storage.prototype.setItem = () => {
      throw new DOMException("QuotaExceededError", "QuotaExceededError");
    };
  });
  await page.getByRole("button", { name: "Appearance", exact: true }).click();
  await page.getByRole("menuitemradio", { name: "Light", exact: true }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await expect(page.locator("body")).toHaveCSS("background-color", "rgb(255, 255, 255)");
});
