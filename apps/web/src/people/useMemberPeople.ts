import { useExampleRoster } from "../example-roles/useExampleRoster";
import type { PersonRecord } from "../ui/Person";

/** Supporting text that marks the signed-in member in a record. */
export const SIGNED_IN_PERSON_LABEL = "You";

/** What `Person` needs to show a member of a record. */
export type MemberPerson = { person: PersonRecord; secondary?: string; showId: boolean };

/**
 * Names the members a record points at. Only staff screens use it, and they read the shared
 * example roster once for the page. The roster supplies display names where it knows the
 * member; every other member has no name here, so `Person` says so and shows the member ID
 * as supporting text.
 */
export function useMemberPeople(currentMemberId: string): (memberId: string) => MemberPerson {
  const { state } = useExampleRoster(true);
  return (memberId) => {
    const displayName = state.kind === "ready"
      ? state.roster.members.find((member) => member.memberId === memberId)?.displayName ?? ""
      : "";
    return {
      person: { id: memberId, displayName, active: true },
      secondary: memberId === currentMemberId ? SIGNED_IN_PERSON_LABEL : undefined,
      showId: displayName === "",
    };
  };
}
