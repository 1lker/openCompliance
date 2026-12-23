/** An entry of a public list as the operator saw it: its place and what it said. */
export type ListedItem<T> = { item: T; at: number };

/** Where the entry stands in the list as saved now, or -1 when someone changed or removed it. */
export function placeOf<T>(list: readonly T[], { item, at }: ListedItem<T>): number {
  const text = JSON.stringify(item);
  return JSON.stringify(list[at]) === text ? at : list.findIndex((other) => JSON.stringify(other) === text);
}

/** The list with the entry replaced, or removed when there is nothing to put in its place. */
export function withItem<T>(list: readonly T[], listed: ListedItem<T>, next: T | undefined): T[] | undefined {
  const place = placeOf(list, listed);
  if (place < 0) return undefined;
  return next === undefined ? list.filter((_, index) => index !== place) : list.map((other, index) => (index === place ? next : other));
}

/** The list with the entry one place up or down; undefined when the entry or that place is gone. */
export function withItemMoved<T>(list: readonly T[], listed: ListedItem<T>, by: -1 | 1): T[] | undefined {
  const place = placeOf(list, listed);
  if (place < 0 || place + by < 0 || place + by >= list.length) return undefined;
  const next = list.filter((_, index) => index !== place);
  next.splice(place + by, 0, list[place]!);
  return next;
}
