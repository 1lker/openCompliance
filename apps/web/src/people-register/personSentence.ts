import { inlineCount, translate } from "../i18n/people";
import { formatDate } from "../ui/format";
import type { PersonAccount, PersonRecord, PersonTask } from "./transport";

/** Whether the newest access review still lists the account as standing. */
export function isHeld(account: PersonAccount): boolean {
  return account.state !== "removed";
}

/** What the access reviews say about the person's accounts, or why they say nothing. */
function accessText({ person, accounts, reviewedSystems, sharedEmail }: PersonRecord): string {
  if (reviewedSystems === 0) return translate("personRecord.accessNotReviewed");
  const count = accounts.filter(isHeld).length;
  // Without an email of their own an account may stand in a review and not be recognized as theirs.
  if (count === 0 && !person.email) return translate("personRecord.accountsNoEmail");
  if (count === 0 && sharedEmail) return translate("personRecord.accountsSharedEmail");
  if (count === 0) return translate("personRecord.accessNone");
  return translate(person.active ? "personRecord.accessHeld" : "personRecord.accessAfterLeaving", { count, value: inlineCount(count) });
}

const isLeft = (task: PersonTask) => task.state !== "done";

/**
 * What a person still owes and which access they hold, from their record alone. Someone who left or is excluded owes
 * nothing and is told apart from someone who finished; accounts no access review has covered are said to be unknown.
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
