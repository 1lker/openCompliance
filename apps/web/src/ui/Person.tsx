import { Avatar } from "@astryxdesign/core/Avatar";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { Fragment, type ReactNode } from "react";
import "./icons";
import "./ui.css";
import { InlineFacts } from "./layout/InlineFacts";
import { UNNAMED_PERSON_LABEL, personName } from "./personName";

export { UNNAMED_PERSON_LABEL, personName };

/**
 * A person as the API returns them: always with a display name. `active` (still a member of the
 * workspace) is sent to operators only; other roles never learn whether someone left.
 */
export type PersonRecord = { id: string; displayName: string; active?: boolean };

export const NO_OWNER_LABEL = "No owner";
/** A member ID with no person in the response: a gap to close on the server, never shown as the ID. */
export const UNKNOWN_MEMBER_LABEL = "Unknown member";
export const INACTIVE_PERSON_LABEL = "Left the workspace";
export const FORMER_OPERATOR_LABEL = "No longer an operator";

/**
 * Why a named person can no longer act here: they left the workspace, or (when the record says
 * whether they may still own or be assigned work) they are a member but no longer an operator.
 */
export function personStatus(person: PersonRecord | null | undefined, operator?: boolean): string | null {
  if (person?.active === false) return INACTIVE_PERSON_LABEL;
  if (operator === false) return FORMER_OPERATOR_LABEL;
  return null;
}

/**
 * A person is always a name. The ID is secondary text, shown where people can
 * share a name (`showId`) or have none, and it never becomes the label. `null`
 * is an empty owner slot and says so; `emptyLabel` names the role ("No
 * reviewer"). `operator` is whether the record lets them still own or be
 * assigned work. `inline` puts the supporting text after the name on the
 * same line ("Marco Alvarez · Owner"), where it stands under the name by default.
 */
export function Person({
  person,
  secondary,
  showId = false,
  operator,
  emptyLabel = NO_OWNER_LABEL,
  inline = false,
  size = "body",
}: {
  person: PersonRecord | null;
  secondary?: ReactNode;
  showId?: boolean;
  operator?: boolean;
  emptyLabel?: string;
  inline?: boolean;
  size?: "body" | "supporting";
}) {
  if (!person) {
    return (
      <HStack gap={1.5} vAlign="center" className="oc-person">
        <Icon icon="oc:noOwner" size="sm" color="warning" />
        <Text type={size} color="secondary">{emptyLabel}</Text>
      </HStack>
    );
  }
  const displayName = person.displayName.trim();
  const name = personName(person);
  const supporting = [secondary, personStatus(person, operator), showId || !displayName ? person.id : null]
    .filter(Boolean);
  if (inline) {
    return (
      <HStack gap={2} vAlign={size === "supporting" ? "center" : "start"} className="oc-person">
        <Avatar name={displayName || undefined} size="xsm" tooltip={false} aria-hidden />
        {supporting.length > 0 ? (
          <Text type={size} className="oc-person-text oc-facts-line oc-person-inline">
            <span className="oc-fact">{name}</span>
            {supporting.map((part, index) => (
              <Fragment key={index}>
                {" "}
                <Text type="supporting" color="secondary" className="oc-fact">
                  {part}
                </Text>
              </Fragment>
            ))}
          </Text>
        ) : (
          <Text type={size} className="oc-person-text">{name}</Text>
        )}
      </HStack>
    );
  }
  return (
    <HStack gap={2} vAlign="center" className="oc-person">
      <Avatar name={displayName || undefined} size="xsm" tooltip={false} aria-hidden />
      <VStack gap={0} className="oc-person-text">
        <Text type={size}>{name}</Text>
        {supporting.length > 0 && <InlineFacts items={supporting} />}
      </VStack>
    </HStack>
  );
}
