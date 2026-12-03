/** Search values as they appear in the URL: one string, or several when a key repeats. */
export type UrlSearch = Record<string, string | string[]>;

/**
 * Reads the URL search with plain `URLSearchParams` semantics. Values stay strings
 * (no JSON coercion) and repeated keys are kept, so screens that reject ambiguous
 * links still see every value.
 */
export function parseUrlSearch(searchStr: string): UrlSearch {
  const entries = new Map<string, string | string[]>();
  for (const [key, value] of new URLSearchParams(searchStr)) {
    const current = entries.get(key);
    entries.set(key, current === undefined ? value : [...(Array.isArray(current) ? current : [current]), value]);
  }
  return Object.fromEntries(entries);
}

/** Writes a search object back with the same plain `URLSearchParams` encoding. */
export function stringifyUrlSearch(search: Record<string, unknown>): string {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(search)) {
    for (const entry of Array.isArray(value) ? value : [value]) {
      if (typeof entry === "string" || typeof entry === "number" || typeof entry === "boolean") {
        params.append(key, String(entry));
      }
    }
  }
  const query = params.toString();
  return query ? `?${query}` : "";
}

/**
 * Builds a route's `validateSearch`: keeps only the parameters the view reads, each
 * as an optional string. Screens apply their own stricter checks to the values.
 */
export function searchParams<const Key extends string>(...keys: Key[]) {
  return (search: Record<string, unknown>): Partial<Record<Key, string>> => {
    const result: Partial<Record<Key, string>> = {};
    for (const key of keys) {
      const value = search[key];
      const first = Array.isArray(value) ? value[0] : value;
      if (typeof first === "string") result[key] = first;
    }
    return result;
  };
}
