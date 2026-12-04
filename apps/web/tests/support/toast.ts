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
  // The card's dismiss button is on screen before its text is, so read the text until it is there.
  let message = "";
  await expect.poll(async () => (message = (await region.innerText()).trim())).not.toBe("");
  await expect(page.getByRole("main").getByText(message, { exact: true })).toHaveCount(0);
}

// Closes every toast on screen, as a person does when one covers what they reach for next.
export async function dismissToasts(page: Page) {
  const dismiss = notifications(page).getByRole("button", { name: "Dismiss notification" });
  for (const button of (await dismiss.all()).reverse()) await button.click();
  await expect(dismiss).toHaveCount(0);
}

// A form drawer closes the toasts on screen as it opens, so none sits over its pinned footer (DESIGN.md 4.5).
// The wait is well under the 5 s Astryx keeps a confirmation, so a toast that only timed out does not pass.
const CLEARED_BY_FORM_MS = 2_000;

export async function expectToastsClearedByForm(page: Page) {
  await expect(notifications(page).getByRole("button", { name: "Dismiss notification" })).toHaveCount(0, { timeout: CLEARED_BY_FORM_MS });
}
