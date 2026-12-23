import { expect, type Locator, type Page } from "@playwright/test";
export { checkCandidate, reportCandidate, routeEvidenceCandidates } from "./evidenceCandidates";

/**
 * Sets the `Type` multi-selector inside the unified evidence picker to exactly `labels` (pass `[]` to clear).
 */
export async function chooseEvidenceTypes(page: Page, labels: readonly string[], scope: Page | Locator = page) {
  const wanted = new Set(labels);
  const trigger = scope.getByRole("combobox", { name: "Type", exact: true });
  await trigger.click();
  const options = page.getByRole("option");
  await expect(options.first()).toBeVisible();
  const current = await options.evaluateAll((nodes) => nodes.map((node) => ({
    name: (node.textContent ?? "").trim(),
    selected: node.getAttribute("aria-selected") === "true",
  })));
  const toDeselect = current.filter(({ name, selected }) => selected && !wanted.has(name)).map(({ name }) => name);
  const toSelect = current.filter(({ name, selected }) => !selected && wanted.has(name)).map(({ name }) => name);
  for (const name of [...toDeselect, ...toSelect]) {
    await page.getByRole("option", { name, exact: true }).click();
  }
  if (await options.first().isVisible().catch(() => false)) {
    await page.keyboard.press("Escape");
  }
}

/** Moves the create drawer from its scope step to its evidence step and waits for the picker. */
export async function continueToEvidence(scope: Page | Locator) {
  await scope.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(scope.getByRole("heading", { name: "Evidence", exact: true })).toBeVisible();
}

/**
 * The selection tray shows its chosen items as one line of tokens, or only its count when they do not fit one line
 * (DESIGN.md pattern 9). This opens the count so the items can be read; it does nothing when the line shows them.
 */
export async function showTrayItems(scope: Page | Locator) {
  // The tray folds as soon as something is chosen that does not fit its line, so look once an item is in it.
  await expect(trayCount(scope)).not.toHaveText(/^0 of /);
  const count = scope.getByLabel("Selected items", { exact: true }).getByRole("button", { name: /^\d+ of \d+ selected$/ });
  if ((await count.count()) > 0 && (await count.getAttribute("aria-expanded")) === "false") await count.click();
}

/**
 * The tray's count line, "3 of 300 selected": the one live region that says it. When the line is folded the count is a
 * button, which carries an empty status of its own that this leaves out.
 */
export function trayCount(scope: Page | Locator): Locator {
  return scope.getByLabel("Selected items", { exact: true }).getByRole("status").filter({ hasText: /\d+ of \d+ selected$/ });
}
