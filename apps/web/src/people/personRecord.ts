import { isRecord } from "../shared/decoders";
import type { PersonRecord } from "../ui/Person";
import { personName } from "../ui/personName";

/** Whether `value` is a person object, for a response that sends no member ID beside it. */
export function isPersonRecord(value: unknown): value is PersonRecord {
  return isRecord(value) && typeof value.id === "string" && isPersonOf(value, value.id);
}

/** Whether `value` is the person object a response sends for member `memberId`. */
export function isPersonOf(value: unknown, memberId: string | null): value is PersonRecord {
  if (!isRecord(value)) return false;
  const { id, displayName, active, canOpen } = value;
  return id === memberId && typeof displayName === "string"
    && (active === undefined || typeof active === "boolean") && (canOpen === undefined || typeof canOpen === "boolean");
}

/**
 * The person a response sends next to a member ID that may be absent: null when there is no member
 * and no person, undefined when the person is not that member.
 */
export function optionalPersonOf(person: unknown, memberId: string | null | undefined): PersonRecord | null | undefined {
  if (memberId == null) return person == null ? null : undefined;
  return isPersonOf(person, memberId) ? person : undefined;
}

/** The person a response names next to `memberId`; null when it sent none, undefined when it is not that member. */
export function personOf(value: unknown, memberId: string | null): PersonRecord | null | undefined {
  if (value === undefined || value === null) return null;
  if (!isPersonOf(value, memberId)) return undefined;
  return {
    id: value.id,
    displayName: value.displayName,
    ...(value.active !== undefined ? { active: value.active } : {}),
    ...(value.canOpen !== undefined ? { canOpen: value.canOpen } : {}),
  };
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

/** A member a list returns by ID with a display name that may be missing or empty. */
export type NamedMember = { memberId: string; displayName?: string | null };

/** Whether the member has a display name; without one their ID is what tells them apart. */
export function hasDisplayName(member: NamedMember): boolean {
  return Boolean(member.displayName?.trim());
}

/** The name a member is shown by: the display name, or "Name not set". Never the ID. */
export function memberLabel(member: NamedMember): string {
  return personName({ id: member.memberId, displayName: member.displayName ?? "" });
}

/** A member inside a sentence: by name, with the ID after "Name not set" so two nameless members can be told apart. */
export function memberInSentence(member: NamedMember): string {
  return hasDisplayName(member) ? memberLabel(member) : `${memberLabel(member)} (${member.memberId})`;
}

/** Secondary contact email to show beside a member's name: omitted when absent or already shown as their display name. */
export function distinctContactEmail(
  displayName: string | null | undefined,
  contactEmail: string | null | undefined,
): string | undefined {
  const email = contactEmail?.trim();
  if (!email) return undefined;
  const name = displayName?.trim();
  if (name && name.toLowerCase() === email.toLowerCase()) return undefined;
  return email;
}

/** Secondary text of a member option in a picker: the ID of a member with no display name, then `note` when distinct from the name. */
export function memberOptionDescription(member: NamedMember, note?: string | null): string | undefined {
  return [hasDisplayName(member) ? null : member.memberId, distinctContactEmail(member.displayName, note)]
    .filter(Boolean)
    .join(" · ") || undefined;
}
