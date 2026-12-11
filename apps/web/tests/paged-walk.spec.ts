import { expect, test } from "@playwright/test";
import { REGISTER_PAGE_SIZE } from "../src/shared/limits";
import { PAGE_WALK_BATCH_PAGES, walkPages } from "../src/shared/pagedWalk";

test("walkPages shares one overall timeout across pages, stops on short pages and page bounds, and aborts immediately", async () => {
  // 1. One shared AbortSignal / timeout across every page in the walk (not a fresh timeout per page).
  const seenSignals: AbortSignal[] = [];
  const complete = await walkPages({
    maxPages: 3,
    fullPageSize: REGISTER_PAGE_SIZE,
    timeoutMs: 1_000,
    visitPage: async (cursor, walkSignal) => {
      seenSignals.push(walkSignal);
      return cursor === null
        ? { kind: "next", nextCursor: "100", itemCount: REGISTER_PAGE_SIZE }
        : { kind: "next", nextCursor: null, itemCount: 5 };
    },
  });
  expect(complete).toEqual({ kind: "complete", pagesRead: 2 });
  expect(seenSignals).toHaveLength(2);
  expect(seenSignals[0]).toBe(seenSignals[1]);

  // Cumulative latency across two pages exceeds the single walk timeout even though each page alone is shorter.
  const delayWithSignal = (ms: number, signal: AbortSignal) => new Promise<void>((resolve, reject) => {
    if (signal.aborted) {
      reject(signal.reason);
      return;
    }
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(signal.reason);
    };
    signal.addEventListener("abort", onAbort, { once: true });
  });

  let timedOutSignal: AbortSignal | undefined;
  let timeoutPages = 0;
  await expect(
    walkPages({
      maxPages: 5,
      timeoutMs: 120,
      visitPage: async (cursor, walkSignal) => {
        timedOutSignal = walkSignal;
        timeoutPages += 1;
        await delayWithSignal(80, walkSignal);
        return { kind: "next", nextCursor: cursor === null ? "p2" : "p3" };
      },
    }),
  ).rejects.toThrow();
  expect(timedOutSignal?.aborted).toBe(true);
  expect((timedOutSignal?.reason as { name?: string } | undefined)?.name).toBe("TimeoutError");
  expect(timeoutPages).toBeLessThanOrEqual(2);

  // 2. Short page (< fullPageSize) carrying a cursor stops after 1 page without requesting page 2.
  let shortPageVisits = 0;
  const shortResult = await walkPages({
    maxPages: 5,
    fullPageSize: REGISTER_PAGE_SIZE,
    visitPage: async () => {
      shortPageVisits += 1;
      return { kind: "next", nextCursor: "99", itemCount: 3 };
    },
  });
  expect(shortResult).toEqual({ kind: "short_page", nextCursor: "99", pagesRead: 1 });
  expect(shortPageVisits).toBe(1);

  // 3. Reaching maxPages stops at the bound and returns the last cursor.
  let boundedVisits = 0;
  const boundedResult = await walkPages({
    maxPages: PAGE_WALK_BATCH_PAGES,
    fullPageSize: REGISTER_PAGE_SIZE,
    visitPage: async () => {
      boundedVisits += 1;
      return { kind: "next", nextCursor: `c-${boundedVisits}`, itemCount: REGISTER_PAGE_SIZE };
    },
  });
  expect(boundedResult).toEqual({
    kind: "bound_reached",
    nextCursor: `c-${PAGE_WALK_BATCH_PAGES}`,
    pagesRead: PAGE_WALK_BATCH_PAGES,
  });
  expect(boundedVisits).toBe(PAGE_WALK_BATCH_PAGES);

  // 4. Aborting mid-walk stops immediately before the next page is visited.
  const controller = new AbortController();
  let abortVisits = 0;
  await expect(
    walkPages({
      maxPages: 5,
      signal: controller.signal,
      visitPage: async () => {
        abortVisits += 1;
        controller.abort(new DOMException("Cancelled", "AbortError"));
        return { kind: "next", nextCursor: "next-page" };
      },
    }),
  ).rejects.toThrow(/Cancelled/);
  expect(abortVisits).toBe(1);
});
