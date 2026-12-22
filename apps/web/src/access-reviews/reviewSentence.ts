import type { ConnectorProvider } from "../connectors/transport";
import { providerDisplay } from "../connectors/providerDisplay";
import { i18n } from "../i18n";
import { translate } from "../i18n/accessReviews";
import { formatCount } from "../ui/format";
import { personFact } from "../ui/Person";
import { systemLabel } from "./systems";
import type { AccessReviewDetail } from "./transport";

/** The most people a sentence names; more are counted. */
const NAMED_PEOPLE = 3;

/** A system by its own name, without the note on what is read from it that `systemLabel` adds. */
export function systemName(provider: string): string {
  return Object.hasOwn(providerDisplay, provider) ? providerDisplay[provider as ConnectorProvider].label : systemLabel(provider);
}

function joined(items: string[]): string {
  return new Intl.ListFormat(i18n.language, { type: "conjunction" }).format(items);
}

const counted = (key: string, count: number, values?: Record<string, string>) =>
  translate(key, { count, formattedCount: formatCount(count), ...values });

/**
 * What a signed-off review came to, in one or two sentences drawn from the accounts the reader may see: who decided,
 * how many accounts, where, and what happened to their access. It counts only those accounts, says when they are not
 * the whole list, and says so when the record does not name who decided.
 */
export function reviewSentence({ accounts, allAccounts }: AccessReviewDetail): { lead: string; rest?: string } {
  const part = allAccounts ? null : translate("sentencePart");
  if (accounts.length === 0) return { lead: translate("sentenceNoAccounts") };
  const systems = [...new Set(accounts.flatMap((row) => row.provider ?? []))].map(systemName);
  const deciders = new Map(accounts.flatMap((row) => (row.decidedBy ? [[row.decidedBy.id, personFact(row.decidedBy)] as const] : [])));
  const isDeciderKnown = accounts.every((row) => row.decidedBy);
  const people = deciders.size > NAMED_PEOPLE ? counted("sentencePeople", deciders.size) : joined([...deciders.values()]);
  const lead = !isDeciderKnown ? counted("sentenceNoDecider", accounts.length)
    : systems.length > 0 ? counted("sentenceReviewedIn", accounts.length, { people, systems: joined(systems) })
    : counted("sentenceReviewed", accounts.length, { people });
  const removed = accounts.filter((row) => row.state === "removed").length;
  const changed = accounts.filter((row) => row.state === "changed" && row.changedOn).length;
  const kept = accounts.filter((row) => row.state === "kept").length;
  const text = kept === accounts.length ? counted("sentenceAllKept", kept) : translate("sentenceOutcome", {
    parts: joined([
      removed > 0 && counted("sentenceRemoved", removed),
      changed > 0 && counted("sentenceChanged", changed),
      kept > 0 && counted("sentenceKept", kept),
    ].filter((text): text is string => Boolean(text))),
  });
  // Some languages open a part with a small word ("bei 2 wurde…"), which starts the sentence when it comes first.
  const outcome = text.slice(0, 1).toLocaleUpperCase(i18n.language) + text.slice(1);
  return { lead, rest: part ? `${outcome} ${part}` : outcome };
}
