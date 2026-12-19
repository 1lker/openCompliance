import { expect, type Locator, type Page } from "@playwright/test";

/**
 * The field that takes a sign-in link or code. A server that also offers a password opens its sign-in page on the
 * password form, and the link form is one press away; a server that offers none shows the field at once.
 */
export async function signInCodeField(page: Page): Promise<Locator> {
  const field = page.getByLabel(/^Sign-in link or code/i);
  const useLink = page.getByRole("button", { name: "Use a sign-in link", exact: true });
  await expect(field.or(useLink).first()).toBeVisible();
  if (!(await field.isVisible())) await useLink.click();
  await expect(field).toBeVisible();
  return field;
}
