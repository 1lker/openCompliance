import { formatInlineCount, translate } from "../i18n/policiesRisksChecks";
import type { PdfDoubt } from "./pdfText";

const DOUBT_LABELS: Record<PdfDoubt["kind"], string> = {
  get letters() { return translate("policies.lettersMayBeWrong"); },
  get struck() { return translate("policies.textMayBeStruck"); },
  get order() { return translate("policies.orderMayBeWrong"); },
  get hidden() { return translate("policies.holdsHiddenText"); },
};

/** What may be wrong with text read from a PDF. */
export function doubtLabel(kind: PdfDoubt["kind"]): string {
  return DOUBT_LABELS[kind];
}

/** `2, 4–6` for the pages 2, 4, 5 and 6. */
export function pageRanges(pages: number[]): string {
  const ranges: [number, number][] = [];
  for (const page of pages) {
    const last = ranges.at(-1);
    if (last?.[1] === page - 1) last[1] = page;
    else ranges.push([page, page]);
  }
  return ranges.map(([from, to]) => (from === to ? formatInlineCount(from) : `${formatInlineCount(from)}–${formatInlineCount(to)}`)).join(", ");
}
