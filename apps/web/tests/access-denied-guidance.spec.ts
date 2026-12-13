import { expect, test } from "@playwright/test";

// Folded protected-view 403 guidance and public demo 404 vs private 403 guidance into one test.
test("explains how to get access when a protected view is denied", async ({ page }) => {
  await page.route("**/api/session", (route) => route.fulfill({ status: 403, json: { error: "forbidden" } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.goto("/?view=evidence");
  await expect(page.getByRole("heading", { name: "Evidence access unavailable" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Back to overview", exact: true })).toHaveAttribute("href", "/");

  // Folded: gives the public demo its own guidance, because it has no sign-in.
  await page.unrouteAll({ behavior: "wait" });
  let sessionStatus = 403;
  await page.route("**/api/session", (route) => route.fulfill({ status: sessionStatus, json: { error: "denied" } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.goto("/?view=controls");
  const banner = page.getByRole("alert").filter({ has: page.getByRole("heading", { name: "Workspace access unavailable" }) });
  await expect(banner).toBeVisible();
  const privateGuidance = await banner.textContent();

  sessionStatus = 404;
  await page.reload();
  await expect(banner).toBeVisible();
  expect(await banner.textContent()).not.toBe(privateGuidance);
});
