import { expect, type Locator } from "@playwright/test";

// The main button of a form stays on while something is missing. These checks pin that behaviour, not the sentence:
// the wording belongs to the product and can change without the behaviour changing.

/** The messages under the fields of a drawer or dialog. */
export function fieldErrors(overlay: Locator) {
  return overlay.locator('.astryx-field-status[data-type="error"]').filter({ hasText: /\S/ });
}

/** Pressing the submit names what is missing under its field and leaves the form open. */
export async function expectPressNamesMissingField(overlay: Locator, submit: Locator) {
  await expect(submit).toBeEnabled();
  await submit.click();
  await expect(fieldErrors(overlay).first()).toBeVisible();
  await expect(overlay).toBeVisible();
}
