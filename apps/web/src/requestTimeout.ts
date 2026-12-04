/** Longest a read from the API may take before the client gives up on it. */
export const REQUEST_TIMEOUT_MS = 10_000;

/** Aborts when the owner aborts or when the shared request timeout passes, whichever comes first. */
export function withRequestTimeout(signal: AbortSignal): AbortSignal {
  return AbortSignal.any([signal, AbortSignal.timeout(REQUEST_TIMEOUT_MS)]);
}
