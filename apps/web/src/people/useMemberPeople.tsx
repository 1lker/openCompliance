import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { useExampleRoster } from "../example-roles/useExampleRoster";
import { ItemLines } from "../ui/layout";
import { FORMER_OPERATOR_LABEL, Person, type PersonRecord, UNKNOWN_MEMBER_LABEL } from "../ui/Person";

/** Supporting text that marks the signed-in member in a record. */
export const SIGNED_IN_PERSON_LABEL = "You";

/**
 * A member this client has no name for: the record carries only the member ID. The ID is never
 * the label, and "Name not set" would claim the name is missing when it may well be set.
 */
function UnnamedMember({ secondary, inline = false, size = "body" }: {
  secondary?: string; inline?: boolean; size?: "body" | "supporting";
}) {
  const textType = size === "supporting" ? "supporting" : undefined;
  if (inline) {
    return (
      <Text type={textType}>
        {UNKNOWN_MEMBER_LABEL}
        {secondary && <Text type="supporting" color="secondary">{" · "}{secondary}</Text>}
      </Text>
    );
  }
  return (
    <ItemLines
      lead={<Text type={textType}>{UNKNOWN_MEMBER_LABEL}</Text>}
      supporting={secondary}
    />
  );
}

/**
 * A person the record names: by name when the server sent one, else "Unknown member". `operator`
 * is whether the record lets them still own or be assigned work. `inline` puts the supporting text
 * after the name on its line, for a relationship label such as the role a decider held.
 */
export function MemberPerson({ person, operator, secondary, inline = false, size = "body" }: {
  person: PersonRecord | null | undefined;
  operator?: boolean;
  secondary?: string;
  inline?: boolean;
  size?: "body" | "supporting";
}) {
  if (person) return <Person person={person} secondary={secondary} operator={operator} inline={inline} size={size} />;
  const status = operator === false ? [secondary, FORMER_OPERATOR_LABEL].filter(Boolean).join(" · ") : secondary;
  return <UnnamedMember secondary={status} inline={inline} size={size} />;
}

/** The signed-in member and their workspace. */
export type MemberViewer = { workspaceId: string; memberId: string };

/**
 * Shows the people a record names, marking the signed-in member as "You". `relationship` names how
 * the record relates to them ("Owner"); with it, the supporting text follows the name on its line
 * instead of standing under it. A person the API
 * returned by name is shown as is. A record that still carries only a member ID is looked up in
 * the shared example roster (read once for the page) when the viewer is in the example workspace;
 * a member the roster does not know is "Unknown member".
 */
export function useMemberPeople(
  viewer: MemberViewer,
): (member: PersonRecord | string, relationship?: string) => ReactNode {
  const { state } = useExampleRoster(true);
  return (member, relationship) => {
    const memberId = typeof member === "string" ? member : member.id;
    const secondary = [relationship, memberId === viewer.memberId ? SIGNED_IN_PERSON_LABEL : undefined]
      .filter(Boolean).join(" · ") || undefined;
    const inline = relationship !== undefined;
    if (typeof member !== "string") return <Person person={member} secondary={secondary} inline={inline} />;
    const listed = state.kind === "ready" && state.roster.workspaceId === viewer.workspaceId
      ? state.roster.members.find((candidate) => candidate.memberId === memberId)
      : undefined;
    if (!listed) return <UnnamedMember secondary={secondary} inline={inline} />;
    return (
      <Person
        person={{ id: memberId, displayName: listed.displayName, active: true }}
        secondary={secondary}
        inline={inline}
      />
    );
  };
}
