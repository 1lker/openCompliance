import { expect, test, type Page } from "@playwright/test";

const TOKEN = "763100.ab12";

async function mockLink(page: Page, answer: "valid" | "invalid") {
  const posts: string[] = [];
  let off = false;
  await page.route("**/api/session", (route) => route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
  await page.route(/\/api\/notifications\/unsubscribe\?/, (route) => {
    if (answer === "invalid") return route.fulfill({ status: 404, json: { error: "not_found" } });
    if (route.request().method() === "POST") {
      posts.push(new URL(route.request().url()).searchParams.get("token") ?? "");
      off = true;
    }
    return route.fulfill({ json: { category: "failed_checks", off } });
  });
  return posts;
}

test("an email's link says what it turns off and changes nothing until confirmed", { tag: "@narrow" }, async ({ page }) => {
  const posts = await mockLink(page, "valid");
  await page.goto(`/unsubscribe?token=${TOKEN}`);
  await expect(page.getByRole("heading", { name: "Turn off emails", exact: true })).toBeVisible();
  await expect(page.getByText("Stop emails for “Failed checks”?")).toBeVisible();
  expect(posts).toEqual([]);

  await page.getByRole("button", { name: "Turn off these emails" }).click();
  await expect(page.getByRole("status").filter({ hasText: "You no longer get emails for “Failed checks”." })).toBeVisible();
  expect(posts).toEqual([TOKEN]);
  await expect(page.getByRole("link", { name: "notification settings" })).toHaveAttribute("href", "/settings/notifications");
});

test("a link that no longer works says so and points to the settings", { tag: "@narrow" }, async ({ page }) => {
  await mockLink(page, "invalid");
  await page.goto(`/unsubscribe?token=${TOKEN}`);
  await expect(page.getByText(/This link no longer works/)).toBeVisible();
  await expect(page.getByRole("button", { name: "Turn off these emails" })).toHaveCount(0);
});
