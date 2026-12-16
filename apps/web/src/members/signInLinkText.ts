import { translate } from "../i18n/workspaceAdmin";
import type { MemberRow, SignInMethod } from "./transport";

/** A member who has never signed in signs in first through their invitation link. */
function invited(member: MemberRow): boolean {
  return member.lastSignedInAt === null;
}

/**
 * A member's state: invited until their first sign-in, with an expired invitation asking an operator for a new
 * link, then active until the membership ends. The example roster signs in by switching role, so it is active.
 */
export function memberState(member: MemberRow): "invited" | "invitation_expired" | "active" | "ended" {
  if (member.role === null) return "ended";
  if (member.exampleRoster || !invited(member)) return "active";
  return member.codeExpiresAt ? "invited" : "invitation_expired";
}

/** The sign-in method shown on the member record and in both table layouts. */
export function signInSummary(member: MemberRow, method: SignInMethod): string {
  if (member.role === null) return translate("members.notAvailable");
  if (member.exampleRoster) return translate("members.exampleRoster");
  if (method === "oidc") {
    if (member.identityLinked) return translate("members.linked");
    return member.codeExpiresAt ? translate("members.sent") : translate("members.notLinked");
  }
  return invited(member) && member.codeExpiresAt ? translate("members.invitationLink") : translate("members.signInLink");
}

/** Words before the expiry of a pending link. */
export function unusedLinkLabel(member: MemberRow): string {
  return invited(member) ? translate("members.invitationExpires") : translate("members.unusedUntil");
}

/** The menu item that issues a new link and shows it once; for an invited member it resends the invitation. */
export function newLinkLabel(member: MemberRow): string {
  return invited(member) ? translate("members.resendInvitation") : translate("members.newLink");
}

/** Whether ending this membership withdraws an invitation nobody has used yet. */
export function isPendingInvitation(member: MemberRow): boolean {
  const state = memberState(member);
  return state === "invited" || state === "invitation_expired";
}

/** The menu item that ends a membership: an unused invitation is revoked, a member who signed in is deactivated. */
export function endMembershipLabel(member: MemberRow): string {
  return isPendingInvitation(member) ? translate("members.revokeInvitation") : translate("members.deactivate");
}
