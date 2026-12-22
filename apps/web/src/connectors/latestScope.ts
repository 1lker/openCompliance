import type { TestCatalogEntry, TestScopeState } from "../test-catalog/transport";

/** A timestamp in milliseconds, or before every other one when it cannot be read. */
export function timestampMs(value: string): number {
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? Number.NEGATIVE_INFINITY : parsed;
}

/**
 * The newest result a test recorded for the account a connector reads. With `exact`, another account's result is
 * never shown; without it, the newest result of any account stands in when this one has none.
 */
export function latestScope(
  entry: TestCatalogEntry | undefined,
  targetId: string | null = null,
  exact = false,
): TestScopeState | undefined {
  if (!entry) return undefined;
  const matching = targetId ? entry.scopes.filter((scope) => scope.targetId === targetId) : entry.scopes;
  const scopes = matching.length > 0 || (exact && targetId) ? matching : entry.scopes;
  return [...scopes].sort((a, b) => timestampMs(a.checkedAt) - timestampMs(b.checkedAt)).at(-1);
}
