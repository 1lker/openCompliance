import type { ReactNode } from "react";
import { useExampleRoster } from "../example-roles/useExampleRoster";
import { Person, type PersonRecord, type PersonSecondary, UnknownPerson } from "../ui/Person";
import { translate as commonText } from "../i18n/common";

/** Supporting text that marks the signed-in member in a record. */
export const signedInPersonLabel = (): string => commonText("person.you");

/**
 * A person the record names: by name when the server sent one, else "Unknown member". `operator`
 * is whether the record lets them still own or be assigned work. `inline` keeps `markers` (short
 * person-owned markers such as "You" or a relationship label) on the name's line while wrapping
 * `secondary` metadata cleanly under it when space is tight.
 */
export function MemberPerson({ person, operator, markers, secondary, inline = false, hideAvatar = false, size = "body" }: {
  person: PersonRecord | null | undefined;
  operator?: boolean;
  markers?: PersonSecondary;
  secondary?: PersonSecondary;
  inline?: boolean;
  /** Where the initials stand elsewhere, such as beside a comment. */
  hideAvatar?: boolean;
  size?: "body" | "supporting";
}) {
  if (person) {
    return (
      <Person
        person={person}
        markers={markers}
        secondary={secondary}
        operator={operator}
        inline={inline}
        hideAvatar={hideAvatar}
        size={size}
      />
    );
  }
  return (
    <UnknownPerson
      markers={markers}
      secondary={secondary}
      operator={operator}
      inline={inline}
      size={size}
    />
  );
}

/** The signed-in member and their workspace. */
export type MemberViewer = { workspaceId: string; memberId: string };

/**
 * Shows the people a record names, marking the signed-in member as "You" on the same line as their
 * name wherever the member sits (table cells, fact lists and peeks). `relationship` names how the
 * record relates to them ("Owner") as a separate short marker on the name's line. A person the API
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
    const markers: PersonSecondary = [
      relationship,
      memberId === viewer.memberId ? signedInPersonLabel() : undefined,
    ];
    if (typeof member !== "string") return <Person person={member} markers={markers} inline />;
    const listed = state.kind === "ready" && state.roster.workspaceId === viewer.workspaceId
      ? state.roster.members.find((candidate) => candidate.memberId === memberId)
      : undefined;
    if (!listed) return <UnknownPerson markers={markers} inline />;
    return (
      <Person
        person={{ id: memberId, displayName: listed.displayName, active: true }}
        markers={markers}
        inline
      />
    );
  };
}
