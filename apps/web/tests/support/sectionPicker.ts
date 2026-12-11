import { expect, type Page } from "@playwright/test";

export function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export async function chooseSectionPicker(page: Page, pickerLabel: string, optionLabel: string): Promise<void> {
  const trigger = page
    .getByRole("combobox", { name: new RegExp(`^${escapeRegExp(pickerLabel)}`) })
    .or(page.getByRole("button", { name: new RegExp(`^${escapeRegExp(pickerLabel)}`) }))
    .first();
  await expect(trigger).toBeVisible();
  const tagName = await trigger.evaluate((el) => el.tagName);
  if (tagName === "SELECT") {
    await trigger.selectOption({ label: optionLabel });
    return;
  }
  await trigger.click();
  const option = page.getByRole("option", { name: optionLabel, exact: true });
  await expect(option).toBeVisible();
  await option.click();
}
