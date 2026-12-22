import { expect, type Locator } from "@playwright/test";

// A form that opens with no answer picked explains what is missing. These checks pin that behaviour, not the
// sentence: the wording belongs to the product and can change without the behaviour changing.

/** A drawer or dialog footer: the submit is disabled and a status message is visible beside it. */
export async function expectBlockedWithReason(overlay: Locator, submit: Locator) {
  await expect(submit).toBeDisabled();
  await expect(overlay.getByRole("status").filter({ hasText: /\S/ }).first()).toBeVisible();
}
