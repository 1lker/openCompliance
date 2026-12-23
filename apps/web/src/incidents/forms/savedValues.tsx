import { translate } from "../../i18n/incidents-actions-registers";
import { DateText } from "../../ui/DateText";
import { parseUtcDateTime, type UtcDateTimeDraft } from "../../ui/DateTimeField";
import { Person, type PersonRecord } from "../../ui/Person";
import type { LinkedOption } from "./LinkedRecordsField";

/** A date and time field's value, for the notice of a refused save. */
export function dateValue(draft: UtcDateTimeDraft) {
  const parsed = parseUtcDateTime(draft, "", false);
  return parsed.kind === "valid" ? <DateText value={parsed.iso} withTime /> : translate("notSet");
}

/** The titles of the records a field links, for the notice of a refused save. */
export function linkedValue(items: readonly LinkedOption[]) {
  return items.map((item) => item.label).join(", ") || translate("none");
}

/** The person a field names, or null when the form holds only the ID of someone just picked. */
export function personValue(memberId: string, saved: PersonRecord) {
  return memberId === saved.id ? <Person person={saved} inline /> : null;
}
