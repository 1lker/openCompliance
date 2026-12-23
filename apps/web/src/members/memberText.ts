import { i18n } from "../i18n";
import { formatInlineCount, translate } from "../i18n/workspaceAdmin";
import { hasDisplayName, type NamedMember } from "../people/personRecord";
import type { OtherOwnedWork } from "./transport";

/** Use the same unnamed-member fallback for directory rows and owners in sentences. */
export function memberLabel(member: Pick<NamedMember, "displayName">) {
  return member.displayName?.trim() || translate("members.unnamed");
}

export function memberInSentence(member: NamedMember) {
  return hasDisplayName(member)
    ? memberLabel(member)
    : translate("members.unnamedWithId", { id: member.memberId });
}

/** What a leaving member still owns that the handover does not move, or nothing when they own nothing else. */
export function otherWorkSentence(work: readonly OtherOwnedWork[]) {
  if (!work.length) return "";
  return translate("members.handover.otherWork", {
    list: new Intl.ListFormat(i18n.language, { type: "conjunction" }).format(work.map(({ kind, total }) => (
      translate(`members.handover.otherItems.${kind}`, { count: total, value: formatInlineCount(total) })
    ))),
  });
}
