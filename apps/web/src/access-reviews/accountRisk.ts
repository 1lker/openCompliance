import { translate } from "../i18n/accessReviews";
import { formatCount } from "../ui/format";
import { roleReach } from "./roleReach";
import type { AccessReview, AccessReviewAccount } from "./transport";

/** Days without a sign-in after which an account is worth a look before it is kept. */
const UNUSED_AFTER_DAYS = 90;
const MS_PER_DAY = 86_400_000;

/**
 * AWS reports only when a user last signed in to the console with a password. A user who works with access keys every
 * day has none, so an old or missing date there says nothing about use and is never a flag.
 */
const CONSOLE_SIGN_IN_ONLY = "aws";

/** The attention an account needs, first to last; `listed` is an account no connected system reported on. */
export type Attention = "first" | "high" | "unknown" | "plain" | "listed";

export type AccountRisk = {
  attention: Attention;
  /** What stands out, as facts the system reported. */
  flags: string[];
  /** Whether the system's own roles say that the account can change everything or who has access. */
  isHighAccess: boolean;
  /** What the system did not report. Never read as good news. */
  missing: string[];
};

/** The label of an account's last use, by what its system calls that. */
export function lastActivityLabel(account: AccessReviewAccount): string {
  return translate(account.provider === CONSOLE_SIGN_IN_ONLY ? "lastConsoleSignIn" : "lastActive");
}

/** What the review's own data says about an account, as of the day its list was taken. */
export function accountRisk(account: AccessReviewAccount, { asOf, source }: Pick<AccessReview, "asOf" | "source">): AccountRisk {
  const isConsoleOnly = account.provider === CONSOLE_SIGN_IN_ONLY;
  const idleDays = account.lastActivity && !isConsoleOnly
    ? Math.floor((Date.parse(asOf) - Date.parse(account.lastActivity)) / MS_PER_DAY)
    : null;
  const flags = [
    account.mfa === false && translate("noMfa"),
    idleDays !== null && idleDays > UNUSED_AFTER_DAYS
      && translate("unusedDays", { count: idleDays, formattedCount: formatCount(idleDays) }),
  ].filter((flag): flag is string => Boolean(flag));
  const reach = roleReach(account, source);
  // Only a connected system is asked for these; a pasted list or the workspace's own members never had them.
  const missing = account.provider ? [
    account.mfa == null && translate("unknownMfa"),
    !account.lastActivity && translate(isConsoleOnly ? "unknownConsoleSignIn" : "unknownActivity"),
    !account.role && !account.groups?.length ? translate("unknownRole") : reach === "unknown" && translate("unknownReach"),
  ].filter((fact): fact is string => Boolean(fact)) : [];
  const attention: Attention = flags.length > 0 ? "first"
    : reach === "high" ? "high"
    : missing.length > 0 ? "unknown"
    : account.provider ? "plain" : "listed";
  return { attention, flags, isHighAccess: reach === "high", missing };
}
