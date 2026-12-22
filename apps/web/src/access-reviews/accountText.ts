import { translate } from "../i18n/accessReviews";
import type { AccessReviewAccount, AccessReviewDetail } from "./transport";

/**
 * How the review names an account: a workspace member by their name (never their member ID), an account from
 * a pasted list by its login, with the name the list gave it.
 */
export function accountLabel(review: AccessReviewDetail["review"], account: AccessReviewAccount): string {
  if (review.source === "workspace_members") return account.displayName ?? translate("unnamed");
  return account.displayName ? translate("namedAccount", { name: account.displayName, account: account.account }) : account.account;
}

// Workspace snapshots store preset labels followed by an optional, free-form custom role.
export function memberRole(role: string): string {
  const marker = ", custom: ";
  const index = role.indexOf(marker);
  const presets = index < 0 ? role : role.slice(0, index);
  const roles = presets.split(", ").map((name) => translate(`roles.${name}`, { defaultValue: name })).join(", ");
  return index < 0 ? roles : translate("customRole", { roles, name: role.slice(index + marker.length) });
}
