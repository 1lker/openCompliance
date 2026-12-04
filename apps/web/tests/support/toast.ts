import { expect, type Page } from "@playwright/test";

// The one toast viewport that LayerProvider mounts in App.tsx. Every action reports its outcome
// here through useActionToast, never as text in the page body.
export function notifications(page: Page) {
  return page.getByRole("region", { name: "Notifications" });
}

// An action confirms with exactly one toast, and the page body does not repeat what the toast says.
export async function expectOneToastOnly(page: Page) {
  const region = notifications(page);
  await expect(region.getByRole("button", { name: "Dismiss notification" })).toHaveCount(1);
  const message = (await region.innerText()).trim();
  expect(message).not.toBe("");
  await expect(page.getByRole("main").getByText(message, { exact: true })).toHaveCount(0);
}
