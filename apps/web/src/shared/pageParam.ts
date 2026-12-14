/** The page a list's `page` search parameter names, from 1; a missing or malformed value is the first page. */
export function parsePageParam(raw: string | null): number {
  if (!raw || !/^[1-9][0-9]{0,6}$/.test(raw)) return 1;
  return Number(raw);
}
