import type { ReactNode } from "react";

/** One field a form shows, and how its value reads in the notice of a refused save. */
export type SavedField<T> = {
  key: keyof T;
  label: string;
  /**
   * The field's value in `values`: the record as saved now, or what the person entered. `null` when the form holds
   * only an ID it cannot name, such as a person just picked; the notice then points to the field.
   */
  show: (values: T) => ReactNode;
  /** Show the value uncut: for a text that is kept nowhere else once the person saves over it. */
  isWhole?: boolean;
};

/** A field that changed in the record while the form was open. */
export type SavedChange = {
  label: string;
  /** The value that is saved now. */
  saved: ReactNode;
  /** What the person entered in the same field, which the form keeps. Absent when they did not touch the field. */
  yours?: ReactNode;
  isWhole?: boolean;
};

/** Form values are plain data (text, numbers, dates as text, lists of them), so equal JSON means equal values. */
function sameValue(left: unknown, right: unknown): boolean {
  return JSON.stringify(left) === JSON.stringify(right);
}

/** Whether any of the form's fields differs between the record as the form opened it and as it is saved now. */
export function hasSavedChanges<T>(opened: T, saved: T, keys: readonly (keyof T)[]): boolean {
  return keys.some((key) => !sameValue(opened[key], saved[key]));
}

/**
 * Brings a form up to date with a record that changed under it. A field the person did not touch takes the saved
 * value, a field they changed keeps what they entered, and `changes` names every field that changed in the record.
 */
export function mergeSavedChanges<T extends object>(
  opened: T,
  saved: T,
  draft: T,
  fields: readonly SavedField<T>[],
  settle?: (merged: T, saved: T, draft: T, opened: T) => T,
): { draft: T; changes: SavedChange[] } {
  let merged = { ...saved };
  for (const key of Object.keys(draft) as (keyof T)[]) {
    if (!sameValue(draft[key], opened[key])) merged[key] = draft[key];
  }
  if (settle) merged = settle(merged, saved, draft, opened);
  const changes = fields
    .filter(({ key }) => !sameValue(opened[key], saved[key]))
    .map(({ key, label, show, isWhole }): SavedChange => ({
      label,
      isWhole,
      saved: show(saved),
      ...(sameValue(merged[key], saved[key]) ? {} : { yours: show(merged) }),
    }));
  return { draft: merged, changes };
}

/**
 * One heading or bullet mark at the start of a line, and spacing: an editor may write these in another way, such as the
 * numbered section title "1. Purpose" as the heading "# 1. Purpose". A number stays, because it can be a date or an amount.
 */
const LINE_FORMATTING = /^\s*(?:#{1,6}|[-*+])\s+|\s+/g;

/** A bare address that the editor wrote back as a link to itself: "[https://a.b](https://a.b)". */
const LINK_TO_ITSELF = /\[([^\]]+)\]\(\1\)/g;

/** A sign the editor escaped, such as "\_"; a backslash before a letter ("C:\temp") is text. */
const ESCAPED_SIGN = /\\([!-/:-@[-`{-~])/g;

function lineWords(line: string): string {
  return line.replace(ESCAPED_SIGN, "$1").replace(LINK_TO_ITSELF, "$1").replace(LINE_FORMATTING, " ").trim();
}

/** The lines of `text` that `other` has not, or has fewer times. */
function linesMissingFrom(text: string, other: string): string {
  const left = new Map<string, number>();
  for (const line of other.split("\n").map(lineWords)) left.set(line, (left.get(line) ?? 0) + 1);
  return text.split("\n").filter((line) => {
    const words = lineWords(line);
    const count = left.get(words) ?? 0;
    left.set(words, count - 1);
    return words !== "" && count <= 0;
  }).join("\n");
}

/** The lines of a long text that someone else added and removed; a changed line is in both. */
export function changedLines(opened: string, saved: string): { added: string; removed: string } {
  return { added: linesMissingFrom(saved, opened), removed: linesMissingFrom(opened, saved) };
}

/**
 * The saved list with only this person's additions and removals: what someone else added or removed since `opened`
 * stays added or removed. When nobody changed the list, this is what the person wanted.
 */
export function applyListChanges(opened: readonly string[], wanted: readonly string[], saved: readonly string[]): string[] {
  const before = new Set(opened);
  const after = new Set(wanted);
  const kept = saved.filter((item) => after.has(item) || !before.has(item));
  return [...kept, ...wanted.filter((item) => !before.has(item) && !kept.includes(item))];
}

/** The record changed in a field the form shows, so nothing was saved. Carries the record as it is saved now. */
export class RecordChangedError<T = unknown> extends Error {
  constructor(readonly saved: T) {
    super("The record changed since the form opened");
    this.name = "RecordChangedError";
  }
}

/** Whether the server refused a save because the record changed; some features have an error class of their own. */
function isRevisionChanged(failure: unknown): boolean {
  return failure instanceof Error && "code" in failure && failure.code === "revision_changed";
}

/** How often a save is sent when each refusal turns out to be about something the form does not show. */
const SAVE_ATTEMPTS = 3;

/**
 * Saves a form over the record it was opened on. When the server says that the record changed since, it is read
 * again: a change to a field of this form stops the save with `RecordChangedError`, and a change to anything else (a
 * new status, a timeline entry) is no reason to bother the person, so the save goes out once more on what was read.
 */
export async function saveOverRead<T, R>({ opened, save, reload, changesForm, isRefused = isRevisionChanged }: {
  opened: T;
  save: (read: T) => Promise<R>;
  reload: () => Promise<T>;
  changesForm: (saved: T) => boolean;
  /** For a feature whose server names this refusal in another way than `revision_changed`. */
  isRefused?: (failure: unknown) => boolean;
}): Promise<R> {
  let read = opened;
  for (let attempt = 1; ; attempt += 1) {
    try {
      return await save(read);
    } catch (failure: unknown) {
      if (!isRefused(failure) || attempt === SAVE_ATTEMPTS) throw failure;
      const saved = await reload();
      if (changesForm(saved)) throw new RecordChangedError(saved);
      read = saved;
    }
  }
}
