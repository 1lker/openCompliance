import { applyListChanges } from "../shared/savedChanges";
import type { Item } from "./editor";

/** Fields where the later of two edits would replace the earlier one. */
const TEXT_FIELDS = ["identifier", "title", "description"] as const;
export type TextField = (typeof TEXT_FIELDS)[number];

/** The outline as the form holds it. `parents` and `origins` run parallel to `items`. */
export type Outline = {
  items: Item[];
  /** Position of each entry's parent in `items`. */
  parents: (number | null)[];
  /** Position of each entry in the outline the form opened with; `null` for an entry added since. */
  origins: (number | null)[];
};

export type OutlineConflict =
  | { kind: "field"; field: TextField; entry: Item; saved: Item; yours: Item }
  | { kind: "parent"; entry: Item; saved: Item | null; yours: Item | null }
  | { kind: "removedByYou" | "removedByThem"; entry: Item };

export type MergedOutline = {
  outline: Outline;
  /** Where each entry of the form's outline went; `null` when it is gone. */
  positions: (number | null)[];
  conflicts: OutlineConflict[];
  added: Item[];
  changed: Item[];
  removed: Item[];
};

type Node = { key: string; item: Item; parent: string | null };

/** The parent positions of an outline as it is saved, where a child names its parent's ID. */
export function parentPositions(items: readonly Item[]): (number | null)[] {
  const positions = new Map(items.map((item, i) => [item.identifier, i]));
  return items.map((item) => item.parent === null ? null : positions.get(item.parent) ?? null);
}

/**
 * Which opened entry each saved entry was: the one with its ID and title, or else with its title, or else with its ID.
 * The title comes before the ID because adding or removing an entry in the middle renumbers the ones after it. What
 * several entries share matches none.
 */
function openedEntries(opened: readonly Item[], saved: readonly Item[]): (number | null)[] {
  const matches: (number | null)[] = saved.map(() => null);
  for (const fields of [["identifier", "title"], ["title"], ["identifier"]] as const) {
    const free = opened.map((_, i) => i).filter((i) => !matches.includes(i));
    const open = saved.map((_, i) => i).filter((i) => matches[i] === null);
    for (const i of open) {
      const theirs = saved[i]!;
      const isSame = (item: Item) => item.section === theirs.section && fields.every((field) => item[field] === theirs[field]);
      const from = free.filter((position) => isSame(opened[position]!));
      if (fields.every((field) => theirs[field].trim()) && from.length === 1
        && open.filter((position) => isSame(saved[position]!)).length === 1) matches[i] = from[0]!;
    }
  }
  return matches;
}

/** The entry both people added under the same ID: for each entry of the form, its position in the saved outline. */
function sameAdditions(saved: readonly Item[], matches: readonly (number | null)[], form: Outline): (number | null)[] {
  const isNew = (item: Item, i: number) => form.origins[i] === null && item.identifier.trim() !== "";
  return form.items.map((yours, i) => {
    if (!isNew(yours, i)) return null;
    const isSame = (item: Item) => item.section === yours.section && item.identifier === yours.identifier;
    const theirs = saved.flatMap((item, position) => matches[position] === null && isSame(item) ? [position] : []);
    return theirs.length === 1 && form.items.filter((item, position) => isNew(item, position) && isSame(item)).length === 1
      ? theirs[0]! : null;
  });
}

function sameList(left: readonly string[], right: readonly string[]) {
  return left.length === right.length && left.every((value) => right.includes(value));
}

/**
 * Brings the outline in the form up to date with the one a colleague saved meanwhile. Entries and fields only one of
 * the two changed take that change. A field both changed keeps this person's text, an entry this person removed stays
 * removed and one they edited stays, and `conflicts` names each of these.
 */
export function mergeOutline(opened: readonly Item[], saved: readonly Item[], form: Outline): MergedOutline {
  const openedParents = parentPositions(opened);
  const savedParents = parentPositions(saved);
  const matches = openedEntries(opened, saved);
  const openedKey = (position: number | null) => position === null ? null : `opened-${position}`;
  const savedKey = (position: number | null) => position === null ? null : openedKey(matches[position]!) ?? `saved-${position}`;
  const additions = sameAdditions(saved, matches, form);
  const formKey = (position: number | null) => position === null ? null
    : openedKey(form.origins[position]!) ?? savedKey(additions[position]!) ?? `form-${position}`;
  /** The opened parent, or the entry above it when it was removed: removing a section moves its children up by itself. */
  const parentLeft = (origin: number, isLeft: (position: number) => boolean) => {
    let parent = openedParents[origin]!;
    for (let step = 0; parent !== null && !isLeft(parent) && step < opened.length; step += 1) parent = openedParents[parent]!;
    return openedKey(parent);
  };

  const conflicts: OutlineConflict[] = [];
  const added: Item[] = [];
  const changed: Item[] = [];
  const nodes: Node[] = [];
  /** The parent of each entry left out, for its remaining children to move up to. */
  const leftOut = new Map<string, string | null>();

  const itemOf = new Map<string, Item>();
  opened.forEach((item, i) => itemOf.set(openedKey(i)!, item));
  form.items.forEach((item, i) => itemOf.set(formKey(i)!, item));
  saved.forEach((item, i) => itemOf.set(savedKey(i)!, item));
  const named = (key: string | null) => key === null ? null : itemOf.get(key) ?? null;

  saved.forEach((theirs, position) => {
    const key = savedKey(position)!;
    const parent = savedKey(savedParents[position]!);
    const origin = matches[position]!;
    const formPosition = origin === null ? additions.indexOf(position) : form.origins.indexOf(origin);
    if (origin === null && formPosition === -1) {
      added.push(theirs);
      nodes.push({ key, item: theirs, parent });
      return;
    }
    // An entry both added was empty before.
    const before: Item = origin === null ? { ...theirs, title: "", description: null, controlIds: [] } : opened[origin]!;
    const isMovedByThem = parent !== (origin === null ? null : parentLeft(origin, (i) => matches.includes(i)));
    if (formPosition === -1) {
      leftOut.set(key, parent);
      if (isMovedByThem || TEXT_FIELDS.some((field) => theirs[field] !== before[field]) || !sameList(theirs.controlIds, before.controlIds)) {
        conflicts.push({ kind: "removedByYou", entry: theirs });
      }
      return;
    }
    const yours = form.items[formPosition]!;
    const yourParent = formKey(form.parents[formPosition]!);
    const isMovedByYou = yourParent !== (origin === null ? null : parentLeft(origin, (i) => form.origins.includes(i)));
    const item: Item = { ...theirs, controlIds: applyListChanges(before.controlIds, yours.controlIds, theirs.controlIds) };
    const own: OutlineConflict[] = [];
    for (const field of TEXT_FIELDS) {
      if (yours[field] === before[field] || yours[field] === theirs[field]) continue;
      Object.assign(item, { [field]: yours[field] });
      if (theirs[field] !== before[field]) own.push({ kind: "field", field, entry: theirs, saved: theirs, yours });
    }
    if (isMovedByYou && isMovedByThem && parent !== yourParent) {
      own.push({ kind: "parent", entry: theirs, saved: named(parent), yours: named(yourParent) });
    }
    conflicts.push(...own);
    const isUpdated = TEXT_FIELDS.some((field) => item[field] !== yours[field]) || !sameList(item.controlIds, yours.controlIds)
      || (isMovedByThem && !isMovedByYou);
    if (isUpdated && own.length === 0) changed.push(item);
    nodes.push({ key, item, parent: isMovedByYou ? yourParent : parent });
  });

  const removed: Item[] = [];
  const savedOrigins = new Set(matches);
  opened.forEach((before, origin) => {
    if (savedOrigins.has(origin)) return;
    const key = openedKey(origin)!;
    const formPosition = form.origins.indexOf(origin);
    const yours = form.items[formPosition];
    const isEdited = yours !== undefined && (TEXT_FIELDS.some((field) => yours[field] !== before[field])
      || !sameList(yours.controlIds, before.controlIds)
      || formKey(form.parents[formPosition]!) !== parentLeft(origin, (i) => form.origins.includes(i)));
    if (isEdited) {
      conflicts.push({ kind: "removedByThem", entry: yours });
      nodes.push({ key, item: yours, parent: formKey(form.parents[formPosition]!) });
      return;
    }
    leftOut.set(key, openedKey(openedParents[origin]!));
    if (yours) removed.push(before);
  });
  form.items.forEach((item, position) => {
    if (form.origins[position] === null && additions[position] === null) nodes.push({ key: formKey(position)!, item, parent: formKey(form.parents[position]!) });
  });

  const positionOf = new Map(nodes.map((node, i) => [node.key, i]));
  const parents = nodes.map((node) => {
    let parent = node.parent;
    // Each step leaves one entry behind, so a chain ends after as many steps as there are entries left out.
    for (let step = 0; parent !== null && !positionOf.has(parent) && step <= leftOut.size; step += 1) parent = leftOut.get(parent) ?? null;
    const position = parent === null ? undefined : positionOf.get(parent);
    return position === undefined || parent === node.key ? null : position;
  });
  const savedPosition = new Map(saved.map((_, i) => [savedKey(i)!, i]));
  return {
    outline: { items: nodes.map((node) => node.item), parents, origins: nodes.map((node) => savedPosition.get(node.key) ?? null) },
    positions: form.items.map((_, i) => positionOf.get(formKey(i)!) ?? null),
    conflicts, added, changed, removed,
  };
}
