import { inlineCount, translate } from "../i18n/people";
import { formatDate } from "../ui/format";
import type { SystemAccount } from "./accountsTransport";
import type { PersonAccount, PersonRecord, PersonTask } from "./transport";

/**
 * One account of a person: as its system lists it now, as the newest access review of that system lists it, or both.
 * The app's own account also says when the membership behind it was closed, which a review from before does not know.
 */
export type KnownAccount = { key: string; listed?: SystemAccount; reviewed?: PersonAccount; closed?: "closed_with_departure" | "closed_since" };

/** Every account known of a person, each once. What waits for a removal comes first, then high access, what no longer stands last. */
export function knownAccounts({ accounts, systemAccounts, directoryPerson: { appMembership } }: PersonRecord): KnownAccount[] {
  const closed = appMembership === "closed_with_departure" || appMembership === "closed_since" ? appMembership : undefined;
  const reviewed = new Map(accounts.flatMap((account) => account.systemAccountId ? [[account.systemAccountId, account] as const] : []));
  const known: KnownAccount[] = [
    ...systemAccounts.map((listed) => ({ key: listed.id, listed, reviewed: reviewed.get(listed.id) })),
    ...accounts.flatMap((account, index) => account.systemAccountId ? [] : [{
      key: `${account.reviewId}:${index}`, reviewed: account, closed: account.source === "workspace_members" ? closed : undefined,
    }]),
  ];
  const rank = (account: KnownAccount) => awaitsRemoval(account) ? 0 : !isOpenAccount(account) ? 3 : account.listed?.reach === "high" ? 1 : 2;
  return known.sort((a, b) => rank(a) - rank(b));
}

/** Whether the account may still stand: its system lists it as open or does not say that access ended, or only an access review knows it and lists it, and the app membership behind it was not closed since. */
export function isOpenAccount({ listed, reviewed, closed }: KnownAccount): boolean {
  if (closed) return false;
  return listed ? listed.state === "open" || listed.state === "unlisted" : reviewed?.state !== "removed";
}

/** Whether somebody recorded the removal of an account its system still listed as open at its last read. */
export function isRemovedButListed({ listed, reviewed }: KnownAccount): boolean {
  return listed?.state === "open" && reviewed?.state === "removed";
}

/** Whether an access review decided to remove the account and nobody recorded that it was. */
export function awaitsRemoval({ reviewed }: KnownAccount): boolean {
  return reviewed?.state === "removal_open";
}

/** How many accounts of someone who left may still stand, beside those whose removal is already decided. */
export function accountsToCheck(record: PersonRecord): number {
  return record.person.active ? 0 : knownAccounts(record).filter((account) => isOpenAccount(account) && !awaitsRemoval(account)).length;
}

/** How many accounts an access review decided to remove, with nobody having recorded the removal. */
export function removalsToRecord(record: PersonRecord): number {
  return knownAccounts(record).filter(awaitsRemoval).length;
}

/**
 * What the connected systems and the access reviews say about the person's accounts, or why they say nothing. Only what a
 * system lists as open counts as open; what only an access review knows is said to come from there.
 */
function accessText(record: PersonRecord): string {
  const { person, reviewedSystems, systemSources, sharedEmail } = record;
  const standing = knownAccounts(record).filter(isOpenAccount);
  const removed = standing.filter(isRemovedButListed).length;
  const reviewedOnly = standing.filter(({ listed }) => !listed).length;
  const unlisted = standing.filter(({ listed }) => listed?.state === "unlisted").length;
  const open = standing.length - removed - unlisted - reviewedOnly;
  const said: string[] = [];
  if (open > 0) said.push(translate(person.active ? "personRecord.openHeld" : "personRecord.stillOpen", { count: open, value: inlineCount(open) }));
  if (removed > 0) said.push(translate("personRecord.removedStillListed", { count: removed, value: inlineCount(removed) }));
  if (unlisted > 0) said.push(translate("personRecord.unlisted", { count: unlisted, value: inlineCount(unlisted) }));
  if (reviewedOnly > 0) {
    const key = said.length > 0 ? "personRecord.reviewedOnly" : person.active ? "personRecord.accessHeld" : "personRecord.accessAfterLeaving";
    said.push(translate(key, { count: reviewedOnly, value: inlineCount(reviewedOnly) }));
  }
  const isRead = systemSources.some(({ readAt }) => readAt);
  if (said.length === 0 && (isRead || reviewedSystems > 0)) {
    // Without an email of their own an account may be listed and not be recognized as theirs.
    said.push(translate(!person.email ? "personRecord.accountsNoEmail"
      : sharedEmail ? "personRecord.accountsSharedEmail"
        : !isRead ? "personRecord.accessNone"
          : systemSources.some(({ readAt, failed }) => failed || !readAt) ? "personRecord.noneOpenUnread"
            : systemSources.some(({ membersUnnamed }) => membersUnnamed) ? "personRecord.noneOpenGroup" : "personRecord.noneOpen"));
  }
  if (reviewedSystems === 0) said.push(translate("personRecord.accessNotReviewed"));
  return said.join(" ");
}

const isLeft = (task: PersonTask) => task.state !== "done";

/**
 * What a person still owes and which access they hold, from their record alone. Someone who left or is excluded owes
 * nothing and is told apart from someone who finished; accounts that no system and no access review lists yet are said to be unknown.
 */
export function personSentence(record: PersonRecord): { lead: string; rest: string } {
  const { person } = record;
  const rest = accessText(record);
  if (!person.active) {
    return { lead: person.leftOn ? translate("personRecord.leftOn", { date: formatDate(person.leftOn) }) : translate("personRecord.left"), rest };
  }
  if (person.excludedReason) return { lead: translate("personRecord.excluded"), rest };
  const tasks = [...record.policies, ...record.trainings];
  if (tasks.length === 0) return { lead: translate("personRecord.nothingAsked"), rest };
  const overdue = tasks.filter((task) => task.state === "overdue").length;
  if (overdue > 0) return { lead: translate("personRecord.overdue", { count: overdue, value: inlineCount(overdue) }), rest };
  const open = tasks.filter(isLeft);
  if (open.length === 0) return { lead: translate("personRecord.allDone"), rest };
  const next = open.flatMap((task) => task.dueOn ?? []).sort()[0];
  return {
    lead: next
      ? translate("personRecord.openUntil", { count: open.length, value: inlineCount(open.length), date: formatDate(next) })
      : translate("personRecord.open", { count: open.length, value: inlineCount(open.length) }),
    rest,
  };
}
