import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";
import { useExampleRoster } from "../example-roles/useExampleRoster";
import { Identifier } from "../ui/Identifier";
import { FORMER_OPERATOR_LABEL, Person, type PersonRecord } from "../ui/Person";

/** Supporting text that marks the signed-in member in a record. */
export const SIGNED_IN_PERSON_LABEL = "You";

/**
 * A member this client has no name for: the record carries only the member ID, so the ID is the
 * label. Saying "Name not set" here would claim the name is missing when it may well be set.
 */
function UnnamedMember({ memberId, secondary }: { memberId: string; secondary?: string }) {
  return (
    <VStack gap={0}>
      <Identifier value={memberId} label="member ID" />
      {secondary && <Text type="supporting" color="secondary">{secondary}</Text>}
    </VStack>
  );
}

/**
 * A person the record names: by name when the server sent one, else by member ID. `operator` is
 * whether the record lets them still own or be assigned work.
 */
export function MemberPerson({ person, memberId, operator, secondary }: {
  person: PersonRecord | null | undefined; memberId: string; operator?: boolean; secondary?: string;
}) {
  if (person) return <Person person={person} secondary={secondary} operator={operator} />;
  const status = operator === false ? [secondary, FORMER_OPERATOR_LABEL].filter(Boolean).join(" · ") : secondary;
  return <UnnamedMember memberId={memberId} secondary={status} />;
}

/** The signed-in member and their workspace. */
export type MemberViewer = { workspaceId: string; memberId: string };

/**
 * Shows the people a record names, marking the signed-in member as "You". A person the API
 * returned by name is shown as is. A record that still carries only a member ID is looked up in
 * the shared example roster (read once for the page) when the viewer is in the example workspace;
 * a member the roster does not know is shown by member ID.
 */
export function useMemberPeople(viewer: MemberViewer): (member: PersonRecord | string) => ReactNode {
  const { state } = useExampleRoster(true);
  return (member) => {
    const memberId = typeof member === "string" ? member : member.id;
    const secondary = memberId === viewer.memberId ? SIGNED_IN_PERSON_LABEL : undefined;
    if (typeof member !== "string") return <Person person={member} secondary={secondary} />;
    const listed = state.kind === "ready" && state.roster.workspaceId === viewer.workspaceId
      ? state.roster.members.find((candidate) => candidate.memberId === memberId)
      : undefined;
    if (!listed) return <UnnamedMember memberId={memberId} secondary={secondary} />;
    return <Person person={{ id: memberId, displayName: listed.displayName, active: true }} secondary={secondary} />;
  };
}
