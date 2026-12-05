import type { PersonRecord } from "./Person";

export const UNNAMED_PERSON_LABEL = "Name not set";

/**
 * The name a person is shown by inside a sentence: the display name, or "Name not set". Apart from
 * `Person`, so that transport code can use it without loading the component's stylesheet.
 */
export function personName(person: PersonRecord): string {
  return person.displayName.trim() || UNNAMED_PERSON_LABEL;
}
