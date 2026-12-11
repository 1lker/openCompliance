import type { Page, Request } from "@playwright/test";

const BARRIER = "/settle-reads";
/** A screen that never stops reading must not hang the test: its count of the reads then fails. */
const MAX_ROUNDS = 10;

/**
 * Waits until the screen starts no more reads on its own, so that a test can then count them. There is no fixed delay:
 * each round lets React commit and run its effects (two frames), lets TanStack Query pass on what it batched (a timer
 * turn), and then sends a request of its own. Requests reach their mocks in the order they were sent, so once that one is
 * answered every read started before it has been counted. A read can lead to another, so rounds go on until one starts
 * none, and there are always two.
 */
export async function settleReads(page: Page) {
  let reads = 0;
  const countRead = (request: Request) => {
    if (new URL(request.url()).pathname.startsWith("/api/")) reads += 1;
  };
  await page.route(`**${BARRIER}`, (route) => route.fulfill({ status: 204 }));
  page.on("request", countRead);
  let readsBefore = 0;
  for (let round = 1; round <= MAX_ROUNDS && (round <= 2 || reads > readsBefore); round += 1) {
    readsBefore = reads;
    await page.evaluate(async (barrier) => {
      await new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve())));
      await new Promise<void>((resolve) => setTimeout(resolve, 0));
      await fetch(barrier);
    }, BARRIER);
  }
  page.off("request", countRead);
  await page.unroute(`**${BARRIER}`);
}
