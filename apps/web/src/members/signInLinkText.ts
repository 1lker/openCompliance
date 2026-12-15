import type { MemberRow } from "./transport";

/** A member who has never signed in signs in first through their invitation link. */
function invited(member: MemberRow): boolean {
  return member.lastSignedInAt === null;
}

/** How a member of an access-code workspace signs in. */
export function signInLinkSummary(member: MemberRow): string {
  return invited(member) && member.codeExpiresAt ? "Invited" : "Sign-in link";
}

/** Words before the expiry of a pending link. */
export function unusedLinkLabel(member: MemberRow): string {
  return invited(member) ? "Invitation expires" : "Unused link until";
}

/** The menu item that issues a new link and shows it once. */
export function newLinkLabel(member: MemberRow): string {
  return invited(member) ? "New invitation link" : "New sign-in link";
}
