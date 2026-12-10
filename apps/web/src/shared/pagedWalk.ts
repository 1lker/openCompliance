import { REQUEST_TIMEOUT_MS, withRequestTimeout } from "./timeouts";

/**
 * Default upper bound on sequential pages walked in one client-side scan batch.
 * Shared by GitHub remediation history scans and Activity record-choice walks.
 */
export const PAGE_WALK_BATCH_PAGES = 5;

export type PageWalkStep<TStop> =
  | { kind: "stop"; value: TStop }
  | { kind: "next"; nextCursor: string | null; itemCount?: number };

export type PageWalkResult<TStop> =
  | { kind: "stopped"; value: TStop; pagesRead: number }
  | { kind: "complete"; pagesRead: number }
  | { kind: "short_page"; nextCursor: string; pagesRead: number }
  | { kind: "bound_reached"; nextCursor: string | null; pagesRead: number };

export type PageWalkOptions<TStop> = {
  /** Starting cursor, or `null` / `undefined` for the first page. */
  startCursor?: string | null;
  /** Maximum pages to fetch in this walk (defaults to `PAGE_WALK_BATCH_PAGES`). */
  maxPages?: number;
  /**
   * Optional full-page item count (e.g. `REGISTER_PAGE_SIZE`). When set, a page with
   * `itemCount < fullPageSize` stops the walk immediately even if it carries a cursor,
   * returning `{ kind: "short_page", nextCursor, pagesRead }`.
   */
  fullPageSize?: number;
  /**
   * Overall time limit across the whole walk in milliseconds (defaults to `REQUEST_TIMEOUT_MS`),
   * ignored when `runWithTimeout` is supplied by the caller.
   */
  timeoutMs?: number;
  /** Caller cancellation signal; aborting stops the walk immediately. */
  signal?: AbortSignal;
  /**
   * Optional custom timeout wrapper for callers that need a domain-specific timeout error
   * or runtime timeout override (e.g. `RemediationTimeoutError`).
   */
  runWithTimeout?: <T>(
    signal: AbortSignal | undefined,
    operation: (walkSignal: AbortSignal) => Promise<T>,
  ) => Promise<T>;
  /** Fetches and processes one page using the shared walk-level `AbortSignal`. */
  visitPage: (cursor: string | null, walkSignal: AbortSignal) => Promise<PageWalkStep<TStop>>;
};

/**
 * Walks cursor-paged endpoints sequentially under one overall time limit, one page-count
 * bound (`maxPages`), optional short-page stopping (`fullPageSize`), and immediate abort
 * propagation on caller cancellation or timeout.
 */
export async function walkPages<TStop = never>(
  options: PageWalkOptions<TStop>,
): Promise<PageWalkResult<TStop>> {
  const maxPages = options.maxPages ?? PAGE_WALK_BATCH_PAGES;
  const runWalk = async (walkSignal: AbortSignal): Promise<PageWalkResult<TStop>> => {
    walkSignal.throwIfAborted();
    let cursor = options.startCursor ?? null;
    for (let step = 0; step < maxPages; step += 1) {
      walkSignal.throwIfAborted();
      const outcome = await options.visitPage(cursor, walkSignal);
      walkSignal.throwIfAborted();
      const pagesRead = step + 1;
      if (outcome.kind === "stop") {
        return { kind: "stopped", value: outcome.value, pagesRead };
      }
      const nextCursor = outcome.nextCursor;
      if (nextCursor === null) {
        return { kind: "complete", pagesRead };
      }
      if (
        options.fullPageSize !== undefined
        && outcome.itemCount !== undefined
        && outcome.itemCount < options.fullPageSize
      ) {
        return { kind: "short_page", nextCursor, pagesRead };
      }
      cursor = nextCursor;
    }
    return { kind: "bound_reached", nextCursor: cursor, pagesRead: maxPages };
  };

  if (options.runWithTimeout) {
    return options.runWithTimeout(options.signal, runWalk);
  }
  options.signal?.throwIfAborted();
  const walkSignal = withRequestTimeout(options.signal, options.timeoutMs ?? REQUEST_TIMEOUT_MS);
  return runWalk(walkSignal);
}
