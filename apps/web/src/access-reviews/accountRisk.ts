import { translate } from "../i18n/accessReviews";
import { formatCount, formatDate } from "../ui/format";
import { listText, systemName } from "./accountText";
import { roleReach } from "./roleReach";
import type { AccessReview, AccessReviewAccount } from "./transport";

/** Days without a sign-in after which an account is worth a look before it is kept. */
const UNUSED_AFTER_DAYS = 90;
const MS_PER_DAY = 86_400_000;

/**
 * AWS reports only when a user last signed in to the console with a password. A user may still work with access keys
 * every day, so an old date is worth a look but is worded as what it is, and a missing one is never a flag.
 */
const CONSOLE_SIGN_IN_ONLY = "aws";

/** A fact a connected system can leave out. */
type Unknown = "mfa" | "activity" | "role" | "reach";

/** The attention an account needs, first to last; `listed` is an account no connected system reported on. */
export type Attention = "first" | "high" | "unknown" | "plain" | "listed";

export type AccountRisk = {
  attention: Attention;
  /** What stands out, as facts the system or the people records reported. */
  flags: string[];
  /** The flag of a person who left or is leaving. */
  departure?: string;
  /** Whether the system's own roles say that the account can change everything or who has access. */
  isHighAccess: boolean;
  /** Whether one of the flags is that nobody signed in for long, which says more than the date. */
  isIdle: boolean;
  /** What the system did not report. Never read as good news. */
  missing: { key: Unknown; text: string }[];
};

/** The label of an account's last use, by what its system calls that. */
export function lastActivityLabel(account: AccessReviewAccount): string {
  return translate(account.provider === CONSOLE_SIGN_IN_ONLY ? "lastConsoleSignIn" : "lastActive");
}

const DEPARTURE_WITH_DAY = {
  left: "personLeftOn", last_day_passed: "personLastDayWas", leaving: "personLeavesOn",
} as const satisfies Record<NonNullable<AccessReviewAccount["departure"]>["state"], string>;

/** That the account's person left or is leaving, with the day when the reader may know it. */
export function departureText({ departure }: Pick<AccessReviewAccount, "departure">): string | undefined {
  if (!departure) return undefined;
  if (!departure.lastDay) return translate("personLeft");
  return translate(DEPARTURE_WITH_DAY[departure.state], { date: formatDate(departure.lastDay) });
}

/** What the review's own data says about an account, as of the day its list was taken. */
export function accountRisk(account: AccessReviewAccount, { asOf, source }: Pick<AccessReview, "asOf" | "source">): AccountRisk {
  const isConsoleOnly = account.provider === CONSOLE_SIGN_IN_ONLY;
  const idleDays = account.lastActivity
    ? Math.floor((Date.parse(asOf) - Date.parse(account.lastActivity)) / MS_PER_DAY)
    : null;
  const isIdle = idleDays !== null && idleDays > UNUSED_AFTER_DAYS;
  const departure = departureText(account);
  const flags = [
    departure,
    account.mfa === false && translate("noMfa"),
    isIdle && translate(isConsoleOnly ? "unusedConsoleDays" : "unusedDays", { count: idleDays, formattedCount: formatCount(idleDays) }),
  ].filter((flag): flag is string => Boolean(flag));
  const reach = roleReach(account, source);
  // Only a connected system is asked for these; a pasted list or the workspace's own members never had them.
  const missing: AccountRisk["missing"] = [];
  if (account.provider) {
    if (account.mfa == null) missing.push({ key: "mfa", text: translate("unknownMfa") });
    if (!account.lastActivity) missing.push({ key: "activity", text: translate(isConsoleOnly ? "unknownConsoleSignIn" : "unknownActivity") });
    if (!account.role && !account.groups?.length) missing.push({ key: "role", text: translate("unknownRole") });
    else if (reach === "unknown") missing.push({ key: "reach", text: translate("unknownReach") });
  }
  const attention: Attention = flags.length > 0 ? "first"
    : reach === "high" ? "high"
    : missing.length > 0 ? "unknown"
    : account.provider ? "plain" : "listed";
  return { attention, flags, departure, isHighAccess: reach === "high", isIdle, missing };
}

/** What each connected system left out for every one of its accounts here: said once for a group, not on each row. */
export type SystemGaps = ReadonlyMap<string, ReadonlySet<Unknown>>;

export function systemGaps(accounts: readonly AccessReviewAccount[], review: Pick<AccessReview, "asOf" | "source">): SystemGaps {
  const gaps = new Map<string, Set<Unknown>>();
  for (const account of accounts) {
    if (!account.provider) continue;
    // No console sign-in is a fact about the one user (it may never have had a password), not something AWS leaves out.
    const missing = new Set(accountRisk(account, review).missing
      .map(({ key }) => key)
      .filter((key) => key !== "activity" || account.provider !== CONSOLE_SIGN_IN_ONLY));
    const known = gaps.get(account.provider);
    gaps.set(account.provider, known ? new Set([...known].filter((key) => missing.has(key))) : missing);
  }
  return gaps;
}

const GAP_NOTES: Readonly<Record<Unknown, string>> = { mfa: "gapMfa", activity: "gapActivity", role: "gapRole", reach: "gapReach" };

/**
 * The gaps of the systems a group's accounts come from, a sentence for each fact ("GitHub did not report ...").
 * No system reports how far a role reaches: a known name says it for some roles, and the systems of the others are named here.
 */
export function gapNote(accounts: readonly AccessReviewAccount[], gaps: SystemGaps, review: Pick<AccessReview, "asOf" | "source">): string | undefined {
  const unknownReach = new Set(accounts
    .filter((account) => accountRisk(account, review).missing.some(({ key }) => key === "reach"))
    .map(({ provider }) => provider));
  const systems = [...new Set(accounts.flatMap(({ provider }) => provider ?? []))];
  const notes = (Object.keys(GAP_NOTES) as Unknown[]).flatMap((key) => {
    const silent = systems.filter((system) => (key === "reach" ? unknownReach.has(system) : gaps.get(system)?.has(key)));
    return silent.length > 0 ? [translate(GAP_NOTES[key], { count: silent.length, systems: listText(silent.map(systemName)) })] : [];
  });
  return notes.join(" ") || undefined;
}
