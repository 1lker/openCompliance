import type { ReactNode } from "react";
import { useExampleRoster } from "../example-roles/useExampleRoster";
import { Person, type PersonRecord, type PersonSecondary, UnknownPerson } from "../ui/Person";

/** Supporting text that marks the signed-in member in a record. */
export const SIGNED_IN_PERSON_LABEL = "You";

/**
 * A person the record names: by name when the server sent one, else "Unknown member". `operator`
 * is whether the record lets them still own or be assigned work. `inline` puts the supporting text
 * after the name on its line, for a relationship label such as the role a decider held.
 */
export function MemberPerson({ person, operator, secondary, inline = false, size = "body" }: {
  person: PersonRecord | null | undefined;
  operator?: boolean;
  secondary?: PersonSecondary;
  inline?: boolean;
  size?: "body" | "supporting";
}) {
  if (person) return <Person person={person} secondary={secondary} operator={operator} inline={inline} size={size} />;
  return <UnknownPerson secondary={secondary} operator={operator} inline={inline} size={size} />;
}

/** The signed-in member and their workspace. */
export type MemberViewer = { workspaceId: string; memberId: string };

/**
 * Shows the people a record names, marking the signed-in member as "You" on the same line as their
 * name wherever the member sits (table cells, fact lists and peeks). `relationship` names how the
 * record relates to them ("Owner") as a separate supporting fact. A person the API returned by name
 * is shown as is. A record that still carries only a member ID is looked up in the shared example
 * roster (read once for the page) when the viewer is in the example workspace; a member the roster
 * does not know is "Unknown member".
 */
export function useMemberPeople(
  viewer: MemberViewer,
): (member: PersonRecord | string, relationship?: string) => ReactNode {
  const { state } = useExampleRoster(true);
  return (member, relationship) => {
    const memberId = typeof member === "string" ? member : member.id;
    const secondary: PersonSecondary = [
      relationship,
      memberId === viewer.memberId ? SIGNED_IN_PERSON_LABEL : undefined,
    ];
    if (typeof member !== "string") return <Person person={member} secondary={secondary} inline />;
    const listed = state.kind === "ready" && state.roster.workspaceId === viewer.workspaceId
      ? state.roster.members.find((candidate) => candidate.memberId === memberId)
      : undefined;
    if (!listed) return <UnknownPerson secondary={secondary} inline />;
    return (
      <Person
        person={{ id: memberId, displayName: listed.displayName, active: true }}
        secondary={secondary}
        inline
      />
    );
  };
}
