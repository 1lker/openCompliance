import { expect, type Page, type Request } from "@playwright/test";

const PENDING_STATUS = /^(?:Loading (?!the starter set)|Running the setup check)/;
const TRACKED_RESOURCES = new Set(["fetch", "xhr", "script"]);
const inFlightRequests = new WeakMap<Page, Set<Request>>();

/** Tracks in-flight fetch/xhr/script reads on `page` so live-backend settle helpers wait for silent queries such as `HomeCounts`. */
export function trackInFlightReads(page: Page) {
  if (inFlightRequests.has(page)) return;
  const pending = new Set<Request>();
  inFlightRequests.set(page, pending);
  page.on("request", (request) => {
    if (TRACKED_RESOURCES.has(request.resourceType())) pending.add(request);
  });
  const finish = (request: Request) => {
    pending.delete(request);
  };
  page.on("requestfinished", finish);
  page.on("requestfailed", finish);
}

/** Waits for visible headings, loading statuses, skeletons, spinners, and any tracked in-flight reads to settle. */
export async function waitForLivePageSettled(page: Page) {
  const pending = inFlightRequests.get(page);
  await expect.poll(async () => {
    if (pending && pending.size > 0) return "network";
    if ((await page.getByRole("heading", { level: 1 }).filter({ visible: true }).count()) === 0) return "heading";
    if ((await page.getByRole("status").filter({ hasText: PENDING_STATUS }).count()) > 0) return "status";
    if ((await page.locator('[aria-busy="true"]').filter({ visible: true }).count()) > 0) return "busy";
    if ((await page.getByRole("progressbar").filter({ visible: true }).count()) > 0) return "spinner";
    // Let React commit resolved responses and start any follow-up reads or spinners.
    await page.evaluate(() => new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
    if (pending && pending.size > 0) return "network-after-frame";
    if ((await page.getByRole("status").filter({ hasText: PENDING_STATUS }).count()) > 0) return "status-after-frame";
    if ((await page.locator('[aria-busy="true"]').filter({ visible: true }).count()) > 0) return "busy-after-frame";
    if ((await page.getByRole("progressbar").filter({ visible: true }).count()) > 0) return "spinner-after-frame";
    return "settled";
  }).toBe("settled");
}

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
  await waitForLivePageSettled(page);
  return recordsInWordsViolations(await page.locator("body").innerText(), where);
}
