/** Longest a session or authentication probe read may take before the client gives up on it. */
export const SESSION_TIMEOUT_MS = 5_000;
/** Longest a remediation lookup read may take before the client gives up on it. */
export const REMEDIATION_LOOKUP_TIMEOUT_MS = 8_000;
/** Longest a standard read or write to the API may take before the client gives up on it. */
export const REQUEST_TIMEOUT_MS = 10_000;
/** Longest a package download or Prowler scan record read may take before the client gives up on it. */
export const EXTENDED_REQUEST_TIMEOUT_MS = 15_000;
/** Longest a Google Directory export download may take before the client gives up on it. */
export const EXPORT_TIMEOUT_MS = 20_000;
/** Longest a connector verification or settings test run may take before the client gives up on it. */
export const VERIFICATION_TIMEOUT_MS = 35_000;
/** Matches Astryx `@astryxdesign/core/src/Typeahead/BaseTypeahead.tsx:640` debounce interval for server-backed search inputs. */
export const SEARCH_DEBOUNCE_MS = 150;

/**
 * Returns an `AbortSignal` that aborts when `timeoutMs` elapses (default `REQUEST_TIMEOUT_MS`)
 * or when the caller's `signal` aborts, whichever comes first.
 */
export function withRequestTimeout(signal?: AbortSignal, timeoutMs = REQUEST_TIMEOUT_MS): AbortSignal {
  const timeout = AbortSignal.timeout(timeoutMs);
  return signal ? AbortSignal.any([signal, timeout]) : timeout;
}
