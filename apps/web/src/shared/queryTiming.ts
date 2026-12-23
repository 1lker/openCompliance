/**
 * How long a read counts as fresh, and how often an open screen reads again. A query that needs another value
 * names its own constant next to the query and says why.
 */
export const STALE_TIME = {
  /** Parts of one screen that appear one after another share one answer: fresh for a second, less than it takes to change something and come back. */
  sameScreen: 1_000,
  /** Data that changes while someone works (search results, sign-in state, starter lists): fresh for 30 seconds. */
  short: 30_000,
  /** Lists and records that change now and then: fresh for a minute. */
  standard: 60_000,
  /** Data fixed for the life of the page (release, brand, a sealed answer): never read again on its own. */
  never: Infinity,
} as const;

/** How often an open screen reads a running job, a pending state or the session again. */
export const REVALIDATE_INTERVAL_MS = 15_000;
