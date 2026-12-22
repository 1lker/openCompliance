import { translate } from "../i18n/accessReviews";
import { formatCount } from "../ui/format";
import type { AccessReviewAccount } from "./transport";

/** Days without use after which an account is worth a look before it is kept. */
const UNUSED_AFTER_DAYS = 90;
const MS_PER_DAY = 86_400_000;

/**
 * A role or group whose name says that it reaches everything. No connector reports how much a role can do, so the
 * name is all there is to go by, and the screen says so beside the group.
 */
const HIGH_ACCESS = /(^|[^a-z])(super ?admin|admin|owner|root)/i;

/** The attention an undecided account needs, first to last. */
export type Attention = "first" | "high" | "unknown" | "plain" | "listed";

export type AccountRisk = {
  attention: Attention;
  /** What stands out, as facts the system reported. */
  flags: string[];
  /** What the system did not report. Never read as good news. */
  missing: string[];
};

/** What the review's own data says about an account, as of the day its list was taken. */
export function accountRisk(account: AccessReviewAccount, asOf: string): AccountRisk {
  const idleDays = account.lastActivity
    ? Math.floor((Date.parse(asOf) - Date.parse(account.lastActivity)) / MS_PER_DAY)
    : null;
  const flags = [
    account.mfa === false && translate("noMfa"),
    idleDays !== null && idleDays > UNUSED_AFTER_DAYS
      && translate("unusedDays", { count: idleDays, formattedCount: formatCount(idleDays) }),
    account.provider && !account.isMember && translate("notLinked"),
  ].filter((flag): flag is string => Boolean(flag));
  const held = [account.role, ...(account.groups ?? [])].filter((name): name is string => Boolean(name));
  // Only a connected system is asked for these; a pasted list or the workspace's own members never had them.
  const missing = account.provider ? [
    account.mfa == null && translate("unknownMfa"),
    !account.lastActivity && translate("unknownActivity"),
    held.length === 0 && translate("unknownRole"),
  ].filter((fact): fact is string => Boolean(fact)) : [];
  const attention: Attention = flags.length > 0 ? "first"
    : held.some((name) => HIGH_ACCESS.test(name)) ? "high"
    : missing.length > 0 ? "unknown"
    : account.provider ? "plain" : "listed";
  return { attention, flags, missing };
}
