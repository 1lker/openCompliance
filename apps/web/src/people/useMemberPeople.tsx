import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";
import { useExampleRoster } from "../example-roles/useExampleRoster";
import { Identifier } from "../ui/Identifier";
import { Person } from "../ui/Person";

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
 * Shows the members a record points at. Only staff screens use it, and they read the shared
 * example roster once for the page. A member the roster knows is a `Person` with the roster's
 * display name; "Name not set" appears only when the roster lists the member with an empty name.
 * Every other member has no name here and is shown by member ID.
 */
export function useMemberPeople(currentMemberId: string): (memberId: string) => ReactNode {
  const { state } = useExampleRoster(true);
  return (memberId) => {
    const secondary = memberId === currentMemberId ? SIGNED_IN_PERSON_LABEL : undefined;
    const member = state.kind === "ready"
      ? state.roster.members.find((candidate) => candidate.memberId === memberId)
      : undefined;
    if (!member) return <UnnamedMember memberId={memberId} secondary={secondary} />;
    return (
      <Person
        person={{ id: memberId, displayName: member.displayName, active: true }}
        secondary={secondary}
        showId={member.displayName.trim() === ""}
      />
    );
  };
}
