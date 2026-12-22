import { i18n } from "../i18n";
import { evidenceText } from "../evidence/messages";
import { formatCount, formatDate } from "../ui/format";
import { isStored } from "./DocumentPeek";
import type { DocumentUse, EvidenceDocument } from "./transport";

/** The most controls the sentence names; more are counted. */
const NAMED_CONTROLS = 2;

/** Whether the document still counts as evidence where it is used, late evidence included. */
export function countsNow(use: DocumentUse): boolean {
  return use.state === "current" || use.state === "due_soon" || use.state === "stale";
}

const earliest = (uses: readonly DocumentUse[]) => uses.flatMap((use) => use.dueOn ?? []).sort()[0];

/**
 * What a document proves, for which controls and until when, from its uses alone. A document no control uses says so,
 * one that stopped counting is never called evidence, and a use without an end date is never given one.
 */
export function documentSentence(document: EvidenceDocument, uses: readonly DocumentUse[]): { lead: string; rest?: string } {
  const counting = uses.filter(countsNow);
  const lost = isStored(document.currentVersion) ? undefined : evidenceText("evidence.record.fileDeleted");
  if (counting.length === 0) {
    return { lead: evidenceText(uses.length === 0 ? "evidence.record.unused" : "evidence.record.noLongerUsed"), rest: lost };
  }
  const controls = new Map(counting.map((use) => [use.controlId, use.controlTitle]));
  const lead = controls.size > NAMED_CONTROLS
    ? evidenceText("evidence.record.forCount", { count: controls.size, formattedCount: formatCount(controls.size) })
    : evidenceText("evidence.record.forNamed", {
      controls: new Intl.ListFormat(i18n.language, { type: "conjunction" }).format(controls.values()),
    });
  const late = earliest(counting.filter((use) => use.state === "stale"));
  const next = earliest(counting);
  const until = late ? evidenceText("evidence.record.overdueSince", { date: formatDate(late) })
    : next ? evidenceText("evidence.record.dueOn", { date: formatDate(next) })
    : counting.some((use) => use.controlInterval) ? evidenceText("evidence.record.dueBySchedule")
    : evidenceText("evidence.record.noEnd");
  return { lead, rest: lost ? `${until} ${lost}` : until };
}
