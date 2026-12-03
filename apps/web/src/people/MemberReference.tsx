import { Text } from "@astryxdesign/core/Text";
import { useExampleRoster } from "../example-roles/useExampleRoster";

/**
 * Names a member in a record. The signed-in member reads "You". Another member reads by display
 * name where the API provides one (the example roster today) and otherwise as plain text.
 */
export default function MemberReference({ memberId, currentMemberId }: { memberId: string; currentMemberId: string }) {
  const { state } = useExampleRoster(false);
  const displayName = state.kind === "ready"
    ? state.roster.members.find((member) => member.memberId === memberId)?.displayName
    : undefined;
  return <Text><bdi>{memberId === currentMemberId ? "You" : displayName ?? memberId}</bdi></Text>;
}
