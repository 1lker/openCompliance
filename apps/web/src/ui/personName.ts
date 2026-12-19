import type { PersonRecord } from "./Person";
import { translate as commonText } from "../i18n/common";

export const unnamedPersonLabel = (): string => commonText("person.unnamed");

/**
 * The name a person is shown by inside a sentence: the display name, or "Name not set". Apart from
 * `Person`, so that transport code can use it without loading the component's stylesheet.
 */
export function personName(person: PersonRecord): string {
  return person.displayName.trim() || unnamedPersonLabel();
}
