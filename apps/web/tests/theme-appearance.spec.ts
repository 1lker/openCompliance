import { expect, test, type Page } from "@playwright/test";

async function mockSignIn(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
  await page.route("**/api/overview", (route) => route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

test("switches and persists light, dark, and system appearance modes on sign-in", async ({ page }) => {
  await mockSignIn(page);

  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Sign in to Open Compliance", exact: true })).toBeVisible();
  await expect(page.getByLabel("Sign-in link or code")).toBeVisible();

  // A first visit follows the device until the reader picks a mode.
  await expect(page.locator("html")).not.toHaveAttribute("data-theme");

  await page.getByRole("button", { name: "Appearance", exact: true }).click();
  await page.getByRole("menuitemradio", { name: "Light", exact: true }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");

  await page.getByRole("button", { name: "Appearance", exact: true }).click();
  await page.getByRole("menuitemradio", { name: "Dark", exact: true }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  expect(
    await page.evaluate(() => JSON.parse(window.localStorage.getItem("open-compliance.appearance") ?? "null")),
  ).toEqual({ mode: "dark", accent: "monochrome" });

  await page.getByRole("button", { name: "Appearance", exact: true }).click();
  await page.getByRole("menuitemradio", { name: "System", exact: true }).click();
  await expect(page.locator("html")).not.toHaveAttribute("data-theme");
  expect(
    await page.evaluate(() => JSON.parse(window.localStorage.getItem("open-compliance.appearance") ?? "null")),
  ).toEqual({ mode: "system", accent: "monochrome" });

  await page.reload();
  await expect(page.getByRole("heading", { name: "Sign in to Open Compliance", exact: true })).toBeVisible();
  await expect(page.locator("html")).not.toHaveAttribute("data-theme");
  await page.getByRole("button", { name: "Appearance", exact: true }).click();
  await expect(page.getByRole("menuitemradio", { name: "System", exact: true })).toHaveAttribute("aria-checked", "true");
});

test("restores legacy appearance key, ignores malformed fields, syncs storage events, and survives storage errors", async ({ page }) => {
  await mockSignIn(page);

  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Sign in to Open Compliance", exact: true })).toBeVisible();

  await page.evaluate(() => {
    window.localStorage.removeItem("open-compliance.appearance");
    window.localStorage.setItem(
      "portable-compliance.appearance",
      JSON.stringify({ mode: "dark", accent: "unsupported-accent" }),
    );
  });
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.getByRole("button", { name: "Appearance", exact: true }).click();
  await expect(page.getByRole("menuitemradio", { name: "Dark", exact: true })).toHaveAttribute("aria-checked", "true");
  await expect(page.getByRole("menuitemradio", { name: "Monochrome", exact: true })).toHaveAttribute("aria-checked", "true");
  await page.keyboard.press("Escape");

  await page.evaluate(() => {
    const next = JSON.stringify({ mode: "light", accent: "amber" });
    window.localStorage.setItem("open-compliance.appearance", next);
    window.dispatchEvent(new StorageEvent("storage", { key: "open-compliance.appearance", newValue: next }));
  });
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await expect(page.locator("html")).toHaveAttribute("data-astryx-theme", "open-compliance-amber");

  await page.evaluate(() => {
    Storage.prototype.setItem = () => {
      throw new DOMException("QuotaExceededError", "QuotaExceededError");
    };
  });
  await page.getByRole("button", { name: "Appearance", exact: true }).click();
  await page.getByRole("menuitemradio", { name: "Dark", exact: true }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
});
