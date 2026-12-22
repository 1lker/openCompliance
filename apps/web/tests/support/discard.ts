import { type Page } from "@playwright/test";

export function discardDialog(page: Page) {
  return page.getByRole("alertdialog", { name: "Discard changes?" });
}
