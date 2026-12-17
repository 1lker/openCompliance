/** One search value as it appears in the URL: a string, or several when the key repeats. */
export type UrlSearchValue = string | string[];

/** Search values as they appear in the URL. */
export type UrlSearch = Record<string, UrlSearchValue>;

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
 * Builds a route's `validateSearch`: types the parameters the view reads. A repeated
 * parameter keeps every value, because the router writes the validated search back to
 * the URL on first load and an ambiguous link must stay ambiguous for the screen to
 * reject it. Screens apply their own stricter checks to the values.
 */
export function searchParams<const Key extends string>(...keys: Key[]) {
  return (search: Record<string, unknown>): Partial<Record<Key | "embed", UrlSearchValue>> => {
    const result: Partial<Record<Key | "embed", UrlSearchValue>> = {};
    if (search.embed === "1") result.embed = "1";
    for (const key of keys) {
      const value = search[key];
      if (typeof value === "string") result[key] = value;
      else if (Array.isArray(value) && value.every((entry) => typeof entry === "string")) result[key] = value;
    }
    return result;
  };
}
