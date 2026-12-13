import { expect, type Locator } from "@playwright/test";

// A form that opens with no answer picked explains what is missing. These checks pin that behaviour, not the
// sentence: the wording belongs to the product and can change without the behaviour changing.

/** A drawer or dialog footer: the submit is disabled and a status message is visible beside it. */
export async function expectBlockedWithReason(overlay: Locator, submit: Locator) {
  await expect(submit).toBeDisabled();
  await expect(overlay.getByRole("status").filter({ hasText: /\S/ }).first()).toBeVisible();
}

/** An inline form: the submit is disabled and its reason is attached to it as its accessible description. */
export async function expectBlockedWithDescribedReason(submit: Locator) {
  await expect(submit).toBeDisabled();
  await expect(submit).toHaveAccessibleDescription(/\S/);
}

/** A radio group the person has not answered, once they tried to submit: marked invalid and explained. */
export async function expectGroupUnanswered(group: Locator) {
  await expect(group).toHaveAttribute("aria-invalid", "true");
  await expect(group).toHaveAccessibleDescription(/\S/);
}
