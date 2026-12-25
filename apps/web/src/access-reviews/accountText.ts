import type { ConnectorProvider } from "../connectors/transport";
import { providerDisplay } from "../connectors/providerDisplay";
import { i18n } from "../i18n";
import { translate } from "../i18n/accessReviews";
import { personFact } from "../ui/Person";
import { truncateMiddle } from "../ui/truncate";
import { systemLabel } from "./systems";
import type { AccessReviewAccount, AccessReviewDetail } from "./transport";

/**
 * The group or domain an account of Google Cloud or Azure stands for, whose members the system does not name: what it
 * is, and its email, domain name or, with `isId`, the ID that is all the system says about it.
 */
export function unnamedMembers({ provider, account }: { provider?: string | null; account: string }): { kind: string; name: string; isId: boolean } | null {
  if (provider !== "google_cloud" && provider !== "azure") return null;
  const [, kind, name] = /^(group|domain|principalSet):(.+)$/.exec(account) ?? [];
  if (!kind || !name) return null;
  return { kind: translate(kind === "domain" ? "domain" : "group"), name, isId: provider === "azure" || kind === "principalSet" };
}

/**
 * How the review names an account: a workspace member by their name (never their member ID), an account from
 * a pasted list by its login, with the name the list gave it.
 */
export function accountLabel(review: AccessReviewDetail["review"], account: AccessReviewAccount): string {
  if (review.source === "workspace_members") return account.displayName ?? translate("unnamed");
  const group = unnamedMembers(account);
  if (group) return translate("namedAccount", { name: group.kind, account: group.isId ? truncateMiddle(group.name) : group.name });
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

/**
 * Who decides on an account the reader may not decide: its reviewer, or a program manager when that reviewer left or
 * the account is theirs too.
 */
export function ownDecider({ reviewer, systemReviewers }: AccessReviewDetail["review"], account: AccessReviewAccount, memberId: string): string {
  const decides = systemReviewers.find(({ provider }) => provider === account.provider)?.reviewer ?? reviewer;
  const owners = [memberId, account.serviceAccount?.createdBy.id, account.serviceAccount?.responsible.id];
  return owners.includes(decides.id) || decides.active === false ? translate("ownDecidedByManager") : translate("ownDecidedBy", { person: personFact(decides) });
}

/** A system by its own name, without the note on what is read from it that `systemLabel` adds. */
export function systemName(provider: string): string {
  return Object.hasOwn(providerDisplay, provider) ? providerDisplay[provider as ConnectorProvider].label : systemLabel(provider);
}

/** Names as the reader's language lists them ("GitHub, Slack, and AWS"). */
/** `Ada, Can or Deniz`. */
export function orText(items: string[]): string {
  return new Intl.ListFormat(i18n.language, { type: "disjunction" }).format(items);
}

export function listText(items: string[]): string {
  return new Intl.ListFormat(i18n.language, { type: "conjunction" }).format(items);
}
