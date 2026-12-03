import { Banner } from "@astryxdesign/core/Banner";
import { DateText } from "../ui/DateText";
import type { AccessEnded } from "./accessEnded";

const REASON_TEXT: Record<AccessEnded["reason"], string> = {
  ended: "Your access to this audit ended",
  completed: "This audit was completed and your access ended",
  revoked: "This audit was closed and your access ended",
  removed: "You were removed from this audit's team and your access ended",
};

/**
 * Why a reviewer cannot sign in any more, and who can give them access again. The engagement is named only
 * when the reviewer could open it; otherwise the sentence stays neutral.
 */
export function AccessEndedBanner({ accessEnded }: { accessEnded: AccessEnded | null }) {
  if (!accessEnded) {
    return (
      <Banner
        status="warning"
        role="alert"
        title="Your audit access has ended"
        description="The operator who invited you can extend it or invite you to another audit."
      />
    );
  }
  const ask = accessEnded.invitedByDisplayName
    ? `Ask ${accessEnded.invitedByDisplayName} to extend it.`
    : "Ask the operator who invited you to extend it.";
  return (
    <Banner
      status="warning"
      role="alert"
      title={accessEnded.engagementTitle
        ? `Your access to ${accessEnded.engagementTitle} has ended`
        : "Your audit access has ended"}
      description={<>{REASON_TEXT[accessEnded.reason]} on <DateText value={accessEnded.endedOn} />. {ask}</>}
    />
  );
}
