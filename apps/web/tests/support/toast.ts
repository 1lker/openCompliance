import { expect, type Page } from "@playwright/test";

// The one toast viewport that LayerProvider mounts in App.tsx. Every action reports its outcome
// here through useActionToast, never as text in the page body.
export function notifications(page: Page) {
  return page.getByRole("region", { name: "Notifications", exact: true });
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

// Closes every toast on screen, as a person does when one covers what they reach for next. It closes the toasts
// that are up now, so wait for the toast an action raises before calling it: one that arrives later stays until
// it hides on its own and fails the count below.
export async function dismissToasts(page: Page) {
  const dismiss = notifications(page).getByRole("button", { name: "Dismiss notification" });
  for (const button of (await dismiss.all()).reverse()) await button.click();
  await expect(dismiss).toHaveCount(0);
}

// A form drawer or a handled toast action closes confirmation toasts immediately rather than waiting
// for Astryx's 5 s auto-hide. The timeout stays well below 5 s so a toast that only timed out fails.
export const PROMPT_TOAST_DISMISS_MS = 2_000;

export async function expectToastsClearedByForm(page: Page) {
  await expect(notifications(page).getByRole("button", { name: "Dismiss notification" })).toHaveCount(0, { timeout: PROMPT_TOAST_DISMISS_MS });
}
