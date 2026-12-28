import { i18n } from "../i18n";
import { translate } from "../i18n/accessReviews";
import { formatCount, formatDate } from "../ui/format";
import { personFact, personName } from "../ui/Person";
import { listText, orText, systemName } from "./accountText";
import type { AccessReviewDetail } from "./transport";

/** The most people a sentence names; more are counted. */
const NAMED_PEOPLE = 3;
/** The most accounts a sentence names; more are counted. */
const NAMED_ACCOUNTS = 3;

const counted = (key: string, count: number, values?: Record<string, string>) =>
  translate(key, { count, formattedCount: formatCount(count), ...values });

/** The program managers who could have signed instead of somebody who took part, but lost the role meanwhile. */
export function formerManagersText({ formerManagers }: AccessReviewDetail): string | null {
  if (formerManagers.length === 0) return null;
  return translate("formerManagers", {
    people: listText(formerManagers.map(({ person, endedAt }) =>
      translate("formerManager", { person: personFact(person), date: formatDate(endedAt) }))),
  });
}

/** Whose sign-off the review waits for, once its accounts are finished. */
export function nextSignersText({ nextSigners }: AccessReviewDetail): string | null {
  if (nextSigners.length === 0) return null;
  const more = nextSigners.length - NAMED_PEOPLE;
  const people = nextSigners.slice(0, NAMED_PEOPLE).map((person) => personName(person));
  return translate("nextSigners", {
    people: orText(more > 0 ? [...people, counted("moreSigners", more)] : people),
  });
}

/** Why nobody can sign yet: the accounts that somebody else has to decide too, and who decided them. */
export function otherDecisionText({ accounts }: AccessReviewDetail): string {
  const again = accounts.filter((account) => account.decideAgain);
  const people = listText([...new Map(again.flatMap(({ decidedBy }) => (decidedBy ? [[decidedBy.id, personFact(decidedBy)] as const] : []))).values()]);
  // One of the accounts is enough when one person decided every account.
  if (again.length === 0 || again.some((account) => account.isMember || account.serviceAccount || account.decision === "revoke")) return translate("soleDecider");
  return again.length > NAMED_ACCOUNTS ? counted("decideAgainMany", again.length, { people })
    : translate("decideAgain", { people, accounts: listText(again.map((account) => account.displayName ?? account.account)) });
}

/**
 * What a signed-off review came to, in one or two sentences drawn from the accounts the reader may see: who decided,
 * how many accounts, where, and what happened to their access. It counts only those accounts, says when they are not
 * the whole list, and says so when the record does not name who decided. `note` names a signer who also took part, because
 * a reader takes the sign-off for independent otherwise.
 */
export function reviewSentence(detail: AccessReviewDetail): { lead: string; rest?: string; note?: string } {
  const { review, accounts, allAccounts } = detail;
  const part = allAccounts ? null : translate("sentencePart");
  if (accounts.length === 0) return { lead: translate("sentenceNoAccounts") };
  const systems = [...new Set(accounts.flatMap((row) => row.provider ?? []))].map(systemName);
  const deciders = new Map(accounts.flatMap((row) => (row.decidedBy ? [[row.decidedBy.id, personFact(row.decidedBy)] as const] : [])));
  const isDeciderKnown = accounts.every((row) => row.decidedBy);
  const people = deciders.size > NAMED_PEOPLE ? counted("sentencePeople", deciders.size) : listText([...deciders.values()]);
  const lead = !isDeciderKnown ? counted("sentenceNoDecider", accounts.length)
    : systems.length > 0 ? counted("sentenceReviewedIn", accounts.length, { people, systems: listText(systems) })
    : counted("sentenceReviewed", accounts.length, { people });
  const removed = accounts.filter((row) => row.state === "removed").length;
  const changed = accounts.filter((row) => row.state === "changed" && row.changedOn).length;
  const kept = accounts.filter((row) => row.state === "kept").length;
  const text = kept === accounts.length ? counted("sentenceAllKept", kept) : translate("sentenceOutcome", {
    parts: listText([
      removed > 0 && counted("sentenceRemoved", removed),
      changed > 0 && counted("sentenceChanged", changed),
      kept > 0 && counted("sentenceKept", kept),
    ].filter((text): text is string => Boolean(text))),
  });
  // Some languages open a part with a small word ("bei 2 wurde…"), which starts the sentence when it comes first.
  const outcome = text.slice(0, 1).toLocaleUpperCase(i18n.language) + text.slice(1);
  const note = [signerPart(), formerManagersText(detail)].filter(Boolean).join(" ");
  return { lead, rest: [outcome, part].filter(Boolean).join(" "), ...(note && { note }) };

  function signerPart(): string | null {
    const signer = review.signedOffBy;
    if (!review.signerTookPart || !signer) return null;
    const decided = accounts.filter((row) => row.decidedBy?.id === signer.id).length;
    return allAccounts && decided > 0 ? counted("sentenceSignerDecided", decided, { person: personFact(signer) })
      : translate("sentenceSignerTookPart", { person: personFact(signer) });
  }
}
