import { i18n } from "../i18n";
import { evidenceText } from "../evidence/messages";
import { formatCount, formatDate } from "../ui/format";
import { isStored } from "./DocumentPeek";
import type { DocumentUse, EvidenceDocument } from "./transport";

/** The most controls the sentence names; more are counted. */
const NAMED_CONTROLS = 2;

/** Whether the document is evidence where it is used, also when it covers only its own date and no longer today. */
export function isEvidence(use: DocumentUse): boolean {
  return use.state === "current" || use.state === "due_soon" || use.state === "stale" || use.state === "other_evidence";
}

/** The controls of these uses by name, each once, as the reader's language lists them. */
function namesText(uses: readonly DocumentUse[]): string {
  const names = new Map(uses.map((use) => [use.controlId, use.controlTitle]));
  return new Intl.ListFormat(i18n.language, { type: "conjunction" }).format(names.values());
}

const earliest = (uses: readonly DocumentUse[]) => uses.flatMap((use) => use.dueOn ?? []).sort()[0];

/**
 * What a document proves, for which controls and until when, from its uses alone. A document no control uses says so,
 * one that waits for review or no longer counts is never called evidence, and a use without an end date is never given
 * one.
 */
export function documentSentence(document: EvidenceDocument, uses: readonly DocumentUse[]): { lead: string; rest?: string } {
  const counting = uses.filter(isEvidence);
  const lost = isStored(document.currentVersion) ? undefined : evidenceText("evidence.record.fileDeleted");
  if (counting.length === 0) {
    const waiting = uses.filter((use) => use.state === "awaiting_review");
    return {
      lead: uses.length === 0 ? evidenceText("evidence.record.unused")
        : waiting.length > 0 ? evidenceText("evidence.record.awaitingNamed", { controls: namesText(waiting) })
        : evidenceText("evidence.record.noneToday"),
      rest: lost,
    };
  }
  const controls = new Set(counting.map((use) => use.controlId));
  const lead = controls.size > NAMED_CONTROLS
    ? evidenceText("evidence.record.forCount", { count: controls.size, formattedCount: formatCount(controls.size) })
    : evidenceText("evidence.record.forNamed", { controls: namesText(counting) });
  const stale = counting.filter((use) => use.state === "stale");
  const late = earliest(stale);
  const next = earliest(counting);
  const until = late ? evidenceText("evidence.record.overdueSince", { date: formatDate(late) })
    : stale.length > 0 ? evidenceText("evidence.record.overdue")
    : next ? evidenceText("evidence.record.dueOn", { date: formatDate(next) })
    : counting.every((use) => use.state === "other_evidence") ? evidenceText("evidence.record.otherToday")
    : evidenceText("evidence.record.noEnd");
  return { lead, rest: lost ? `${until} ${lost}` : until };
}
