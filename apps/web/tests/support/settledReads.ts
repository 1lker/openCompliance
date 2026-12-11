import type { Page } from "@playwright/test";

/** Waits long enough for a read the screen starts on its own after a render, so a test can then count the reads. */
export async function settleReads(page: Page) {
  await page.evaluate(() => new Promise<void>((resolve) => {
    setTimeout(() => {
      requestAnimationFrame(() => requestAnimationFrame(() => resolve()));
    }, 200);
  }));
}
