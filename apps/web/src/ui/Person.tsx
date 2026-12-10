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

/** Supporting facts shown beside or under a person's name: one node or separate facts joined by decorative CSS. */
export type PersonSecondary = ReactNode | readonly (ReactNode | false | null | undefined)[];

function isPresentFact(
  part: ReactNode | false | null | undefined,
): part is Exclude<ReactNode, boolean | null | undefined> {
  return part !== null && part !== undefined && typeof part !== "boolean" && part !== "";
}

function personSupporting(
  secondary: PersonSecondary | undefined,
  ...extra: (ReactNode | false | null | undefined)[]
): ReactNode[] {
  const fromSecondary: readonly (ReactNode | false | null | undefined)[] = Array.isArray(secondary)
    ? secondary
    : [secondary];
  return [...fromSecondary, ...extra].filter(isPresentFact);
}

function InlinePersonText({
  name,
  supporting,
  size,
}: {
  name: string;
  supporting: readonly ReactNode[];
  size: "body" | "supporting";
}) {
  if (supporting.length === 0) {
    return <Text type={size} className="oc-person-text">{name}</Text>;
  }
  return (
    <Text type={size} className="oc-person-text oc-facts-line oc-person-inline">
      {name}
      {supporting.map((part, index) => (
        <Fragment key={index}>
          {" "}
          <Text type="supporting" color="secondary" className="oc-fact">
            {part}
          </Text>
        </Fragment>
      ))}
    </Text>
  );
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
  secondary?: PersonSecondary;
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
  const supporting = personSupporting(
    secondary,
    personStatus(person, operator),
    showId || !displayName ? person.id : null,
  );
  if (inline) {
    return (
      <HStack gap={2} vAlign={size === "supporting" ? "center" : "start"} className="oc-person">
        <Avatar name={displayName || undefined} size="xsm" tooltip={false} aria-hidden />
        <InlinePersonText name={name} supporting={supporting} size={size} />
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

/**
 * A member this client has no name for: the record carries only the member ID. The ID is never
 * the label, and "Name not set" would claim the name is missing when it may well be set.
 */
export function UnknownPerson({
  secondary,
  operator,
  inline = false,
  size = "body",
}: {
  secondary?: PersonSecondary;
  operator?: boolean;
  inline?: boolean;
  size?: "body" | "supporting";
}) {
  const supporting = personSupporting(secondary, operator === false ? FORMER_OPERATOR_LABEL : null);
  if (inline) {
    return <InlinePersonText name={UNKNOWN_MEMBER_LABEL} supporting={supporting} size={size} />;
  }
  return (
    <VStack gap={0} className="oc-person-text">
      <Text type={size}>{UNKNOWN_MEMBER_LABEL}</Text>
      {supporting.length > 0 && <InlineFacts items={supporting} />}
    </VStack>
  );
}
