import { Avatar } from "@astryxdesign/core/Avatar";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import "./icons";
import "./ui.css";

/** A person as the API returns them: always with a display name. */
export type PersonRecord = { id: string; displayName: string; active: boolean };

export const NO_OWNER_LABEL = "No owner";
export const UNNAMED_PERSON_LABEL = "Name not set";
export const INACTIVE_PERSON_LABEL = "Left the workspace";

/** The name a person is shown by inside a sentence: the display name, or "Name not set". */
export function personName(person: PersonRecord): string {
  return person.displayName.trim() || UNNAMED_PERSON_LABEL;
}

/**
 * A person is always a name. The ID is secondary text, shown only where people
 * can share a name (`showId`), and it never becomes the label. `null` is an
 * empty owner slot and says so; `emptyLabel` names the role ("No reviewer").
 */
export function Person({
  person,
  secondary,
  showId = false,
  emptyLabel = NO_OWNER_LABEL,
}: {
  person: PersonRecord | null;
  secondary?: string;
  showId?: boolean;
  emptyLabel?: string;
}) {
  if (!person) {
    return (
      <HStack gap={1.5} vAlign="center" className="oc-person">
        <Icon icon="oc:noOwner" size="sm" color="warning" />
        <Text type="body" color="secondary">{emptyLabel}</Text>
      </HStack>
    );
  }
  const displayName = person.displayName.trim();
  const name = personName(person);
  const supporting = [secondary, person.active ? null : INACTIVE_PERSON_LABEL, showId ? person.id : null]
    .filter((part): part is string => Boolean(part))
    .join(" · ");
  return (
    <HStack gap={2} vAlign="center" className="oc-person">
      <Avatar name={displayName || undefined} size="xsm" tooltip={false} aria-hidden />
      <VStack gap={0} className="oc-person-text">
        <Text type="body">{name}</Text>
        {supporting && <Text type="supporting" color="secondary">{supporting}</Text>}
      </VStack>
    </HStack>
  );
}
