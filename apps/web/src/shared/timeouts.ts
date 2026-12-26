/** Longest a session or authentication probe read may take before the client gives up on it. */
export const SESSION_TIMEOUT_MS = 5_000;
/** Longest a remediation lookup read may take before the client gives up on it. */
export const REMEDIATION_LOOKUP_TIMEOUT_MS = 8_000;
/** Longest a standard read or write to the API may take before the client gives up on it. */
export const REQUEST_TIMEOUT_MS = 10_000;
/**
 * Longest a write that also emails somebody may take: the server gives the mail server 10 seconds, and the answer can
 * hold a link that is shown only once.
 */
export const EMAILED_WRITE_TIMEOUT_MS = 20_000;
/** Longest a package download or Prowler scan record read may take before the client gives up on it. */
export const EXTENDED_REQUEST_TIMEOUT_MS = 15_000;
/** Longest creating an audit engagement, adding evidence to it, or previewing or downloading its package may take: each can read 300 records. */
export const ENGAGEMENT_RECORDS_TIMEOUT_MS = 60_000;
/** Longest an export download (Google Directory, trends) may take before the client gives up on it. */
export const EXPORT_TIMEOUT_MS = 20_000;
/**
 * Longest a large download (a register, the policies in force) or a document written on request may take: the server
 * writes few at a time and lets a request wait up to 30 seconds for its turn.
 */
export const LARGE_DOWNLOAD_TIMEOUT_MS = 60_000;
/**
 * Longest reading an uploaded file's bytes for its in-app preview may take: a file can be as large as the upload limit,
 * so it gets longer than an export.
 */
export const FILE_PREVIEW_TIMEOUT_MS = 60_000;
/** Longest a connector verification or settings test run may take before the client gives up on it. */
export const VERIFICATION_TIMEOUT_MS = 35_000;
/** Allow for source lookup and transport around the provider's 180-second deadline. */
export const DRAFTING_TIMEOUT_MS = 210_000;

/**
 * Returns an `AbortSignal` that aborts when `timeoutMs` elapses (default `REQUEST_TIMEOUT_MS`)
 * or when the caller's `signal` aborts, whichever comes first.
 */
export function withRequestTimeout(signal?: AbortSignal, timeoutMs = REQUEST_TIMEOUT_MS): AbortSignal {
  const timeout = AbortSignal.timeout(timeoutMs);
  return signal ? AbortSignal.any([signal, timeout]) : timeout;
}
