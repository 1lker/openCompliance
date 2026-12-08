import { expect, type Page } from "@playwright/test";

/**
 * What a screen may never print for a record: a digest or ID in full, a time with seconds, a
 * calendar date in ISO form. A fingerprint reads `sha256:4be1a0…c09a`, a time `3 Dec 2026, 20:17 UTC`.
 * A commit hash in a recorded observation is 40 hex characters; only a longer run is a digest. A
 * review is named by its reviewer's login, or in words, never by an account number.
 */
const FORBIDDEN: ReadonlyArray<{ name: string; pattern: RegExp }> = [
  { name: "a digest with more than 16 visible characters", pattern: /sha256:\S{17,}/i },
  { name: "a hex run longer than a commit hash", pattern: /[0-9a-f]{41,}/i },
  { name: "a time with seconds", pattern: /\b\d{1,2}:\d{2}:\d{2}\b/ },
  { name: "a date in ISO form", pattern: /\b\d{4}-\d{2}-\d{2}\b/ },
  { name: "a GitHub reviewer named by account number", pattern: /\bby actor #\d+/ },
];

/** Every line of `text` that breaks one of the rules, prefixed with where it was found. */
export function recordsInWordsViolations(text: string, where: string): string[] {
  return text.split("\n").flatMap((line) =>
    FORBIDDEN.filter(({ pattern }) => pattern.test(line)).map(({ name }) => `${where}: ${name}: ${line.trim()}`));
}

/** The rendered text of the page, once nothing is loading. */
export async function violationsOnPage(page: Page, where: string): Promise<string[]> {
  await expect(page.getByRole("heading", { level: 1 }).first()).toBeVisible();
  await expect(page.getByRole("status").filter({ hasText: /^(?:Loading (?!the starter set)|Running the setup check)/ })).toHaveCount(0);
  await expect(page.locator('[aria-busy="true"]').filter({ visible: true })).toHaveCount(0);
  return recordsInWordsViolations(await page.locator("body").innerText(), where);
}
