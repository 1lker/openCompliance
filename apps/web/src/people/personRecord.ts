import type { PersonRecord } from "../ui/Person";

/** Whether `value` is the person object a response sends for member `memberId`. */
export function isPersonOf(value: unknown, memberId: string | null): value is PersonRecord {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const { id, displayName, active } = value as Record<string, unknown>;
  return id === memberId && typeof displayName === "string" && (active === undefined || typeof active === "boolean");
}

/** The person a response names next to `memberId`; null when it sent none, undefined when it is not that member. */
export function personOf(value: unknown, memberId: string | null): PersonRecord | null | undefined {
  if (value === undefined || value === null) return null;
  if (!isPersonOf(value, memberId)) return undefined;
  return value.active === undefined
    ? { id: value.id, displayName: value.displayName }
    : { id: value.id, displayName: value.displayName, active: value.active };
}

/** A record type whose person objects (`K`) may be missing, as on a server that sends only member IDs. */
export type OptionalPeople<T, K extends keyof T> = Omit<T, K> & Partial<Pick<T, K>>;

/**
 * Decodes the person objects a record sends next to its member IDs, given as
 * `{ owner: "ownerMemberId" }`. People the record does not send are left out; undefined when one
 * names a different member than its ID field.
 */
export function peopleOf<K extends string>(
  value: Record<string, unknown>,
  fields: Record<K, string>,
): Partial<Record<K, PersonRecord>> | undefined {
  const people: Partial<Record<K, PersonRecord>> = {};
  for (const key of Object.keys(fields) as K[]) {
    const memberId = value[fields[key]];
    const person = personOf(value[key], typeof memberId === "string" ? memberId : null);
    if (person === undefined) return undefined;
    if (person) people[key] = person;
  }
  return people;
}
