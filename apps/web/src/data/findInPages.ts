/** Reads a cursor-paged list from its start until the record that `isWanted` names, for a list without a single read. */
export async function findInPages<T>(
  readPage: (before: string | null) => Promise<{ items: readonly T[]; nextBefore: string | null }>,
  isWanted: (item: T) => boolean,
): Promise<T | undefined> {
  let before: string | null = null;
  do {
    const page: { items: readonly T[]; nextBefore: string | null } = await readPage(before);
    const found = page.items.find(isWanted);
    if (found) return found;
    before = page.nextBefore;
  } while (before !== null);
  return undefined;
}
