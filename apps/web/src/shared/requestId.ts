import { ID_MAX } from "./limits";

/** Generates 32 lowercase hex characters from cryptographically secure random bytes. */
function randomHexToken(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/**
 * Generates a client request ID accepted by the API's `valid_id` grammar (`[a-z0-9_-]{1,64}`).
 * Without a prefix, returns 32 lowercase hex characters. With a prefix, returns `<safePrefix>-<token>`,
 * capped at `ID_MAX` (64) characters.
 */
export function createRequestId(prefix?: string): string {
  const token = randomHexToken();
  if (prefix === undefined) return token;
  const safePrefix = prefix.toLowerCase().replace(/[^a-z0-9_-]/g, "-").slice(0, 16) || "req";
  return `${safePrefix}-${token}`.slice(0, ID_MAX);
}
