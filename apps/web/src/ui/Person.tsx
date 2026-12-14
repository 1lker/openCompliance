import { Avatar } from "@astryxdesign/core/Avatar";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { Fragment, type ReactNode } from "react";
import "./icons";
import "./ui.css";
import { BreakAtSeparators } from "./BreakAtSeparators";
import { InlineFacts } from "./layout/InlineFacts";
import { StatusMark } from "./status/StatusMark";
import { UNNAMED_PERSON_LABEL, personName } from "./personName";
import { PERSON_WHOLE_CLASS, useInWideRegister } from "./wholeUnits";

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
 * A person as one plain fact on a meta line: "Lena Fischer (tester, you, left the workspace)". `notes` say how the person
 * relates to the record; the status `Person` shows (`personStatus`) follows them, so a register still says who left.
 */
export function personFact(person: PersonRecord, notes: readonly string[] = [], operator?: boolean): string {
  const status = personStatus(person, operator);
  const all = status ? [...notes, status.toLowerCase()] : notes;
  return all.length > 0 ? `${personName(person)} (${all.join(", ")})` : personName(person);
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

/** A sign-in name or email address used as a name: no spaces and one "@". */
const ADDRESS_NAME = /^[^\s@]+@[^\s@]+$/;

/** A name that is an address breaks only at its separators; a person's name stays whole while a stackable register shows columns. */
export function PersonNameText({ name }: { name: string }) {
  const inWideRegister = useInWideRegister();
  if (ADDRESS_NAME.test(name)) return <BreakAtSeparators value={name} />;
  return inWideRegister ? <span className={PERSON_WHOLE_CLASS}>{name}</span> : name;
}

function InlinePersonText({
  name,
  markers,
  secondary,
  size,
}: {
  name: string;
  markers: readonly ReactNode[];
  secondary: readonly ReactNode[];
  size: "body" | "supporting";
}) {
  const inWideRegister = useInWideRegister();
  const hasMarkers = markers.length > 0;
  const hasSecondary = secondary.length > 0;
  if (!hasMarkers && !hasSecondary) {
    if (inWideRegister && !ADDRESS_NAME.test(name)) {
      return (
        <Text type={size} maxLines={1} wordBreak="break-word" className="oc-person-text oc-person-name">
          {name}
        </Text>
      );
    }
    return <Text type={size} className="oc-person-text"><PersonNameText name={name} /></Text>;
  }
  const secondaryNodes = secondary.map((part, index) => (
    <Fragment key={`s-${index}`}>
      {" "}
      <Text type="supporting" color="secondary" className="oc-fact">
        {part}
      </Text>
    </Fragment>
  ));
  if (!hasMarkers) {
    return (
      <Text type={size} className="oc-person-text oc-facts-line oc-person-inline">
        <PersonNameText name={name} />
        {secondaryNodes}
      </Text>
    );
  }
  const nameNode = (
    <Text
      type={size}
      maxLines={1}
      wordBreak="break-word"
      className="oc-person-name"
    >
      {name}
    </Text>
  );
  const markerNodes = markers.map((part, index) => (
    <Fragment key={`m-${index}`}>
      {" "}
      <Text type="supporting" color="secondary" textWrap="nowrap" className="oc-fact">
        {part}
      </Text>
    </Fragment>
  ));
  if (!hasSecondary) {
    return (
      <Text type={size} className="oc-person-text oc-facts-line oc-person-inline oc-person-lead">
        {nameNode}
        {markerNodes}
      </Text>
    );
  }
  return (
    <Text type={size} className="oc-person-text oc-facts-line oc-person-inline">
      <span className="oc-person-lead">
        {nameNode}
        {markerNodes}
      </span>
      {secondaryNodes}
    </Text>
  );
}

const PLAIN_EMPTY_PERSON_LABELS = new Set<string>([
  "Not set",
  "Not available",
  UNKNOWN_MEMBER_LABEL,
  "Former member",
]);

/**
 * A person is always a name. The ID is secondary text, shown where people can
 * share a name (`showId`) or have none, and it never becomes the label. `null`
 * is an empty owner slot and says so; `emptyLabel` names the role ("No
 * reviewer"). `operator` is whether the record lets them still own or be
 * assigned work. `inline` puts `markers` (short person-owned markers such as
 * "You" or a relationship label) on the same line as the name (truncating a
 * long name with an ellipsis instead of wrapping the marker) and puts
 * `secondary` metadata beside the name where it wraps cleanly under it when
 * space is tight; when `inline` is false, supporting text stands under the name.
 */
export function Person({
  person,
  markers,
  secondary,
  showId = false,
  operator,
  emptyLabel = NO_OWNER_LABEL,
  inline = false,
  size = "body",
}: {
  person: PersonRecord | null;
  markers?: PersonSecondary;
  secondary?: PersonSecondary;
  showId?: boolean;
  operator?: boolean;
  emptyLabel?: string;
  inline?: boolean;
  size?: "body" | "supporting";
}) {
  if (!person) {
    if (PLAIN_EMPTY_PERSON_LABELS.has(emptyLabel)) {
      return (
        <HStack vAlign="center" className="oc-person">
          <Text type={size} color="secondary">{emptyLabel}</Text>
        </HStack>
      );
    }
    return (
      <HStack vAlign="center" className="oc-person">
        <StatusMark form="attention" label={emptyLabel} size={size} />
      </HStack>
    );
  }
  const displayName = person.displayName.trim();
  const name = personName(person);
  const markerFacts = personSupporting(markers);
  const wrappingFacts = personSupporting(
    secondary,
    personStatus(person, operator),
    showId || !displayName ? person.id : null,
  );
  if (inline) {
    return (
      <HStack gap={2} vAlign={size === "supporting" ? "center" : "start"} className="oc-person">
        <Avatar name={displayName || undefined} size="xsm" tooltip={false} aria-hidden />
        <InlinePersonText name={name} markers={markerFacts} secondary={wrappingFacts} size={size} />
      </HStack>
    );
  }
  const supporting = [...markerFacts, ...wrappingFacts];
  return (
    <HStack gap={2} vAlign="center" className="oc-person">
      <Avatar name={displayName || undefined} size="xsm" tooltip={false} aria-hidden />
      <VStack gap={0} className="oc-person-text">
        <Text type={size}><PersonNameText name={name} /></Text>
        {supporting.length > 0 && (
          <>
            {/* The space keeps the name apart from the facts in the row's text, as a control named by it is read and checked. */}
            {" "}
            <InlineFacts items={supporting} />
          </>
        )}
      </VStack>
    </HStack>
  );
}

/**
 * A member this client has no name for: the record carries only the member ID. The ID is never
 * the label, and "Name not set" would claim the name is missing when it may well be set.
 */
export function UnknownPerson({
  markers,
  secondary,
  operator,
  inline = false,
  size = "body",
}: {
  markers?: PersonSecondary;
  secondary?: PersonSecondary;
  operator?: boolean;
  inline?: boolean;
  size?: "body" | "supporting";
}) {
  const markerFacts = personSupporting(markers);
  const wrappingFacts = personSupporting(secondary, operator === false ? FORMER_OPERATOR_LABEL : null);
  if (inline) {
    return (
      <InlinePersonText
        name={UNKNOWN_MEMBER_LABEL}
        markers={markerFacts}
        secondary={wrappingFacts}
        size={size}
      />
    );
  }
  const supporting = [...markerFacts, ...wrappingFacts];
  return (
    <VStack gap={0} className="oc-person-text">
      <Text type={size}><PersonNameText name={UNKNOWN_MEMBER_LABEL} /></Text>
      {supporting.length > 0 && <InlineFacts items={supporting} />}
    </VStack>
  );
}
