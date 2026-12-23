import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { Fragment, type ReactNode } from "react";
import "./icons";
import "./ui.css";
import { BreakAtSeparators } from "./BreakAtSeparators";
import { InlineFacts } from "./layout/InlineFacts";
import { PersonAvatar } from "./PersonAvatar";
import { StatusMark } from "./status/StatusMark";
import { unnamedPersonLabel, personName } from "./personName";
import { PERSON_WHOLE_CLASS, useInWideRegister } from "./wholeUnits";
import { translate as commonText } from "../i18n/common";

export { unnamedPersonLabel, personName };

/**
 * A person as the API returns them: always with a display name. `active` (still a member of the
 * workspace) is sent to operators only; other roles never learn whether someone left. `canOpen`, sent to
 * operators for the owner of a vendor, a vulnerability or an incident, is whether they may open that record.
 */
export type PersonRecord = { id: string; displayName: string; active?: boolean; canOpen?: boolean };

export const noOwnerLabel = (): string => commonText("person.noOwner");
/** A member ID with no person in the response: a gap to close on the server, never shown as the ID. */
export const unknownMemberLabel = (): string => commonText("status.unknownMember");
export const inactivePersonLabel = (): string => commonText("person.left");
const cannotOpenLabel = (): string => commonText("person.cannotOpen");
export const formerOperatorLabel = (): string => commonText("person.formerOperator");

/**
 * Why a named person can no longer act here: they left the workspace, or (when the record says
 * whether they may still own or be assigned work) they are a member but no longer an operator, or
 * they are one who cannot open the record.
 */
export function personStatus(person: PersonRecord | null | undefined, operator?: boolean): string | null {
  if (person?.active === false) return inactivePersonLabel();
  if (operator === false) return formerOperatorLabel();
  if (person?.canOpen === false) return cannotOpenLabel();
  return null;
}

/** Whether the only thing to say about a person is that they cannot open the record they own. */
export function isShutOutOwner(person: PersonRecord | null | undefined): boolean {
  return personStatus(person) === cannotOpenLabel();
}

/** Under an owner field that still holds the record's owner: "Nora Ellis can't open this record.", when that is so. */
export function shutOutOwnerNote(owner: PersonRecord | undefined, chosenId: string): string | undefined {
  return owner && owner.id === chosenId && isShutOutOwner(owner)
    ? commonText("person.cannotOpenNamed", { name: personName(owner) })
    : undefined;
}

/** What an owner field says when the server refuses the person chosen in it. */
export const ownerRefusedLabel = (): string => commonText("person.ownerRefused");

/**
 * A person as one plain fact on a meta line: "Lena Fischer (tester, you, left the workspace)". `notes` say how the person
 * relates to the record; the status `Person` shows (`personStatus`) follows them, so a register still says who left.
 */
export function personFact(person: PersonRecord, notes: readonly string[] = [], operator?: boolean): string {
  const status = personStatus(person, operator);
  // Only the first letter: a German noun keeps its capital inside the sentence.
  const all = status ? [...notes, status.charAt(0).toLowerCase() + status.slice(1)] : notes;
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
  nameContent,
  markers,
  secondary,
  size,
}: {
  name: string;
  nameContent?: ReactNode;
  markers: readonly ReactNode[];
  secondary: readonly ReactNode[];
  size: "body" | "supporting";
}) {
  const inWideRegister = useInWideRegister();
  const hasMarkers = markers.length > 0;
  const hasSecondary = secondary.length > 0;
  if (!hasMarkers && !hasSecondary) {
    if (nameContent !== undefined) return <Text type={size} className="oc-person-text">{nameContent}</Text>;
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
        {nameContent ?? <PersonNameText name={name} />}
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
      {nameContent ?? name}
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

const PLAIN_EMPTY_PERSON_KEYS = ["status.notSet", "status.unknown", "status.unknownMember", "status.formerMember"] as const;

/** Words that fill an empty person slot, in English and in the language shown. */
function isPlainEmptyPersonLabel(label: string): boolean {
  return PLAIN_EMPTY_PERSON_KEYS.some((key) => label === commonText(key) || label === commonText(key, { lng: "en" }));
}

/**
 * A person is always a name. The ID is secondary text, shown where people can
 * share a name (`showId`) or have none, and it never becomes the label. `null`
 * is an empty owner slot and says so; `emptyLabel` names the role ("No
 * reviewer"). `operator` is whether the record lets them still own or be
 * assigned work. `inline` puts `markers` (short person-owned markers such as
 * "You" or a relationship label) on the same line as the name (truncating a
 * long name with an ellipsis instead of wrapping the marker) and puts
 * `secondary` metadata beside the name where it wraps cleanly under it when
 * space is tight; when `inline` is false, `markers` still follow the name on
 * its line and `secondary` stands under it. `nameContent` draws the name as
 * something else of the same text, such as a link to the person's record, and
 * `lines` are further lines under the supporting line, for a row whose subject
 * is the person. The initials sit on the name's first line however many lines
 * follow.
 */
export function Person({
  person,
  markers,
  secondary,
  showId = false,
  hideAvatar = false,
  operator,
  emptyLabel = noOwnerLabel(),
  inline = false,
  size = "body",
  nameContent,
  lines,
}: {
  person: PersonRecord | null;
  markers?: PersonSecondary;
  secondary?: PersonSecondary;
  showId?: boolean;
  hideAvatar?: boolean;
  operator?: boolean;
  emptyLabel?: string;
  inline?: boolean;
  size?: "body" | "supporting";
  nameContent?: ReactNode;
  lines?: ReactNode;
}) {
  if (!person) {
    if (isPlainEmptyPersonLabel(emptyLabel)) {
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
  const avatar = !hideAvatar && <PersonAvatar name={displayName || undefined} />;
  if (inline) {
    return (
      <HStack gap={2} vAlign={size === "supporting" ? "center" : "start"} className="oc-person">
        {avatar}
        <InlinePersonText
          name={name}
          nameContent={nameContent}
          markers={markerFacts}
          secondary={wrappingFacts}
          size={size}
        />
      </HStack>
    );
  }
  const below = wrappingFacts.length > 0 || Boolean(lines);
  return (
    <HStack gap={2} vAlign={below ? "start" : "center"} className="oc-person">
      {below ? <span className="oc-person-avatar" data-person-size={size}>{avatar}</span> : avatar}
      {/* A person who is the row's subject reads as an item, its lines one step apart like `ItemLines`. */}
      <VStack gap={lines ? 1 : 0} className="oc-person-text">
        {markerFacts.length > 0
          ? <InlinePersonText name={name} nameContent={nameContent} markers={markerFacts} secondary={[]} size={size} />
          : <Text type={size}>{nameContent ?? <PersonNameText name={name} />}</Text>}
        {wrappingFacts.length > 0 && (
          <>
            {/* The space keeps the name apart from the facts in the row's text, as a control named by it is read and checked. */}
            {" "}
            <InlineFacts items={wrappingFacts} />
          </>
        )}
        {lines}
      </VStack>
    </HStack>
  );
}

/**
 * A person as one fact of a row's muted meta line: the name, with how they relate to the record and whether they left
 * (`personFact`). A record nobody owns says `No owner` (or `emptyLabel`) in the Attention form, its warning mark beside
 * the words in ink, so it does not read like the facts around it. Only an `open` record asks someone to act: a record
 * that is finished (collected, retired, closed) says it in plain text, like the facts around it.
 */
export function PersonFact({
  person,
  notes,
  operator,
  emptyLabel = noOwnerLabel(),
  open = true,
}: {
  person: PersonRecord | null | undefined;
  notes?: readonly string[];
  operator?: boolean;
  emptyLabel?: string;
  open?: boolean;
}) {
  if (!person) {
    return open ? <StatusMark form="attention" label={emptyLabel} size="supporting" appearance="plain" /> : emptyLabel;
  }
  return personFact(person, notes, operator);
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
  const wrappingFacts = personSupporting(secondary, operator === false ? formerOperatorLabel() : null);
  if (inline) {
    return (
      <InlinePersonText
        name={unknownMemberLabel()}
        markers={markerFacts}
        secondary={wrappingFacts}
        size={size}
      />
    );
  }
  return (
    <VStack gap={0} className="oc-person-text">
      {markerFacts.length > 0
        ? <InlinePersonText name={unknownMemberLabel()} markers={markerFacts} secondary={[]} size={size} />
        : <Text type={size}><PersonNameText name={unknownMemberLabel()} /></Text>}
      {wrappingFacts.length > 0 && <InlineFacts items={wrappingFacts} />}
    </VStack>
  );
}
