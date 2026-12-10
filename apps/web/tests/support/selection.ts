import type { Locator } from "@playwright/test";

/** Selects all text inside an element and returns what copying the selection would put on the clipboard. */
export async function selectElementText(locator: Locator): Promise<string> {
  return locator.evaluate((element) => {
    const selection = window.getSelection();
    if (!selection) return "";
    const range = document.createRange();
    range.selectNodeContents(element);
    selection.removeAllRanges();
    selection.addRange(range);
    const text = selection.toString();
    selection.removeAllRanges();
    return text;
  });
}
