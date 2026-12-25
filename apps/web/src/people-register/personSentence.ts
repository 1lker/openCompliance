import { inlineCount, translate } from "../i18n/people";
import { formatDate } from "../ui/format";
import type { SystemAccount } from "./accountsTransport";
import type { PersonAccount, PersonRecord, PersonTask } from "./transport";

/** One account of a person: as its system lists it now, as the newest access review of that system lists it, or both. */
export type KnownAccount = { key: string; listed?: SystemAccount; reviewed?: PersonAccount };

/** Every account known of a person, each once. What waits for a removal comes first, what no longer stands last. */
export function knownAccounts({ accounts, systemAccounts }: PersonRecord): KnownAccount[] {
  const reviewed = new Map(accounts.flatMap((account) => account.systemAccountId ? [[account.systemAccountId, account] as const] : []));
  const known: KnownAccount[] = [
    ...systemAccounts.map((listed) => ({ key: listed.id, listed, reviewed: reviewed.get(listed.id) })),
    ...accounts.flatMap((account, index) => account.systemAccountId ? [] : [{ key: `${account.reviewId}:${index}`, reviewed: account }]),
  ];
  const rank = (account: KnownAccount) => awaitsRemoval(account) ? 0 : isOpenAccount(account) ? 1 : 2;
  return known.sort((a, b) => rank(a) - rank(b));
}

/** Whether the account still stands: its system says so now, else the newest access review does. */
export function isOpenAccount({ listed, reviewed }: KnownAccount): boolean {
  return listed ? listed.state === "open" : reviewed?.state !== "removed";
}

/** Whether an access review decided to remove the account and nobody recorded that it was. */
export function awaitsRemoval({ reviewed }: KnownAccount): boolean {
  return reviewed?.state === "removal_open";
}

/** What the connected systems and the access reviews say about the person's accounts, or why they say nothing. */
function accessText(record: PersonRecord): string {
  const { person, reviewedSystems, systemSources, sharedEmail } = record;
  const isRead = systemSources.some(({ readAt }) => readAt);
  if (!isRead && reviewedSystems === 0) return translate("personRecord.accessNotReviewed");
  const count = knownAccounts(record).filter(isOpenAccount).length;
  // Without an email of their own an account may be listed and not be recognized as theirs.
  if (count === 0 && !person.email) return translate("personRecord.accountsNoEmail");
  if (count === 0 && sharedEmail) return translate("personRecord.accountsSharedEmail");
  if (!isRead) {
    if (count === 0) return translate("personRecord.accessNone");
    return translate(person.active ? "personRecord.accessHeld" : "personRecord.accessAfterLeaving", { count, value: inlineCount(count) });
  }
  if (count === 0) {
    return translate(systemSources.some(({ readAt, failed }) => failed || !readAt) ? "personRecord.noneOpenUnread" : "personRecord.noneOpen");
  }
  return translate(person.active ? "personRecord.openHeld" : "personRecord.stillOpen", { count, value: inlineCount(count) });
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
