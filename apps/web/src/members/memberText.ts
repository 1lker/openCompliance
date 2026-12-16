import { translate } from "../i18n/workspaceAdmin";
import { hasDisplayName, type NamedMember } from "../people/personRecord";

/** Use the same unnamed-member fallback for directory rows and owners in sentences. */
export function memberLabel(member: Pick<NamedMember, "displayName">) {
  return member.displayName?.trim() || translate("members.unnamed");
}

export function memberInSentence(member: NamedMember) {
  return hasDisplayName(member)
    ? memberLabel(member)
    : translate("members.unnamedWithId", { id: member.memberId });
}
