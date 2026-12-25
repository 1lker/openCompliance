import { formatInlineDate } from "../i18n/policiesRisksChecks";
import { formatInlineCount, translate } from "./labels";
import { dispositionLabels, lacksDetails, type Vendor, type VendorDetail, type VendorFinding } from "./transport";

/** The calm half says what waits; more than two reads as a list, which the page below already is. */
const WAITING_MAX = 2;

/** What a vendor's record page says first: the last decision about it, then what still waits. */
export type VendorOpening = {
  strong: string;
  calm: string[];
};

/** The findings of the loaded reviews by where they stand. One nobody has taken yet is open. */
export function countFindings(findings: readonly VendorFinding[]) {
  const counts = { overdue: 0, open: 0, closed: 0 };
  for (const { remediation } of findings) {
    if (remediation?.status === "verified") counts.closed += 1;
    else if (remediation?.overdue) counts.overdue += 1;
    else counts.open += 1;
  }
  return counts;
}

function lacksAgreement(vendor: Vendor): boolean {
  return (vendor.dataShared === "personal" || vendor.dataShared === "special_category")
    && !vendor.dpaReference && !vendor.dpaUrl && !vendor.dpaExemptionReason;
}

/** What waits on a vendor still in use, most urgent first. */
function waiting({ vendor, reviews }: Pick<VendorDetail, "vendor" | "reviews">): string[] {
  const { overdue, open } = countFindings(reviews.flatMap((review) => review.findings));
  const sentences: string[] = [];
  if (vendor.reviewState === "overdue" && vendor.nextReviewOn) {
    sentences.push(translate("opening.reviewOverdue", { date: formatInlineDate(vendor.nextReviewOn) }));
  }
  if (overdue > 0) {
    sentences.push(translate("opening.findingsOverdue", { count: overdue, value: formatInlineCount(overdue) }));
  }
  if (vendor.certificateState === "expired" && vendor.certificateExpiresOn) {
    sentences.push(translate("opening.certificateExpired", { date: formatInlineDate(vendor.certificateExpiresOn) }));
  }
  if (lacksAgreement(vendor)) sentences.push(translate("opening.noAgreement"));
  // One count is enough: with something overdue, the bar under the sentence shows the rest.
  if (open > 0 && overdue === 0) {
    sentences.push(translate("opening.findingsOpen", { count: open, value: formatInlineCount(open) }));
  }
  if (vendor.reviewState === "due_soon" && vendor.nextReviewOn) {
    sentences.push(translate("opening.reviewDueSoon", { date: formatInlineDate(vendor.nextReviewOn) }));
  }
  return sentences;
}

/** The last review as a sentence. A review older than the loaded ones has a date and no decision to name. */
function reviewSentence({ vendor, reviews }: Pick<VendorDetail, "vendor" | "reviews">): string {
  const latest = reviews[0];
  if (latest) {
    const date = formatInlineDate(latest.reviewedOn);
    switch (latest.decision) {
      case "continue":
        return translate("opening.reviewedContinue", { date });
      case "continue_with_conditions":
        return translate("opening.reviewedConditions", { date });
      case "end_relationship":
        return translate("opening.reviewedEnd", { date });
    }
  }
  if (vendor.lastReviewedOn) return translate("opening.reviewed", { date: formatInlineDate(vendor.lastReviewedOn) });
  return translate(vendor.approvedOn ? "opening.approvedUnreviewed" : "opening.notReviewed");
}

export function vendorOpening(detail: Pick<VendorDetail, "vendor" | "reviews">): VendorOpening {
  const { vendor } = detail;
  if (vendor.status === "ended") {
    return {
      strong: vendor.endedOn
        ? translate("opening.ended", { date: formatInlineDate(vendor.endedOn) })
        : translate("opening.endedUndated"),
      calm: [vendor.dataDisposition
        ? `${dispositionLabels[vendor.dataDisposition]}.`
        : translate("opening.dataUnknown")],
    };
  }
  const calm = waiting(detail).slice(0, WAITING_MAX);
  if (lacksDetails(vendor)) {
    return { strong: translate("opening.noDetails"), calm: [translate("opening.detailsWhy"), ...calm].slice(0, WAITING_MAX) };
  }
  if (!vendor.tier) {
    return { strong: translate("opening.noTier"), calm: [translate("opening.tierWhy"), ...calm].slice(0, WAITING_MAX) };
  }
  return { strong: reviewSentence(detail), calm };
}
