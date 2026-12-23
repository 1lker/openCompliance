import { i18n } from "../i18n";
import { formatInlineCount, formatInlineDate, translate } from "../i18n/policiesRisksChecks";
import { cellLevel } from "./RiskMatrix";
import { isReviewedByAcceptance, riskReviewTiming } from "./RiskReviewDate";
import { isSelfApprovedAcceptance } from "./riskStatus";
import { riskLevels, riskScoresOf, type Risk, type RiskLevel } from "./transport";

/** The calm half says what waits; more than two reads as a list, which the page below already is. */
const WAITING_MAX = 2;

/** What a risk's record page says first: the result, then what still waits. */
export type RiskOpening = {
  strong: string;
  calm: string[];
};

const inSentence = (level: RiskLevel) => riskLevels[level].toLocaleLowerCase(i18n.language);

/** The rating as one sentence; a residual rating is what the planned treatment should leave, not what is proven. */
function ratingSentence(risk: Risk): RiskOpening {
  const { likelihood, impact, residualLikelihood, residualImpact } = riskScoresOf(risk);
  if (!likelihood || !impact) {
    const missing = likelihood ? "risks.opening.impactMissing" : "risks.opening.likelihoodMissing";
    return { strong: translate("risks.opening.unrated"), calm: likelihood || impact ? [translate(missing)] : [] };
  }
  const before = cellLevel(likelihood, impact);
  if (!residualLikelihood || !residualImpact) {
    return {
      strong: translate("risks.opening.rated", { level: inSentence(before) }),
      calm: [translate("risks.opening.noResidual")],
    };
  }
  const after = cellLevel(residualLikelihood, residualImpact);
  return {
    strong: before === after
      ? translate("risks.opening.same", { level: inSentence(before) })
      : translate("risks.opening.beforeAfter", { before: inSentence(before), after: inSentence(after) }),
    calm: [],
  };
}

/** Where the acceptance of a risk treated by Accept stands, or null when nothing about it waits. */
function acceptanceSentence(risk: Risk): string | null {
  if (risk.treatment?.strategy !== "accept") return null;
  if (isSelfApprovedAcceptance(risk.acceptance)) {
    return risk.acceptance?.state === "review_due"
      ? translate("risks.opening.selfApprovedReviewDue")
      : translate("risks.opening.selfApproved");
  }
  switch (risk.acceptance?.state) {
    case "approved":
      return null;
    case "pending":
      return translate("risks.opening.acceptancePending");
    case "review_due":
      return translate("risks.opening.acceptanceReviewDue");
    case "rejected":
      return translate("risks.opening.acceptanceRejected");
    case "lapsed":
      return translate("risks.opening.acceptanceLapsed");
    case "withdrawn":
    case "superseded":
    case undefined:
      return risk.ownerAcceptance
        ? translate("risks.opening.ownerAcceptedOnly")
        : translate("risks.opening.acceptanceMissing");
  }
}

/** What still waits on the treatment, most urgent first. Counts an older server leaves out are not read as zero. */
function waiting(risk: Risk): string[] {
  const items = risk.treatmentItemCounts;
  const sentences: string[] = [];
  if (items && items.overdue > 0) {
    sentences.push(translate("risks.opening.itemsOverdue", { count: items.overdue, value: formatInlineCount(items.overdue) }));
  }
  const acceptance = acceptanceSentence(risk);
  if (acceptance) sentences.push(acceptance);
  // An acceptance past its review date already says so above.
  const timing = isReviewedByAcceptance(risk) ? "none" : riskReviewTiming(risk);
  if (timing === "due_today") sentences.push(translate("risks.opening.reviewToday"));
  if (timing === "overdue") {
    sentences.push(translate("risks.opening.reviewOverdue", { date: formatInlineDate(risk.review?.dueOn ?? "") }));
  }
  const unfinished = items ? items.open + items.inProgress : 0;
  if (items && unfinished > 0 && items.overdue === 0) {
    sentences.push(translate("risks.opening.itemsOpen", {
      count: items.total, value: formatInlineCount(unfinished), total: formatInlineCount(items.total),
    }));
  }
  if (!risk.treatment) sentences.push(translate("risks.opening.noTreatment"));
  else if (risk.treatment.strategy !== "accept" && risk.treatmentControlCount === 0 && items?.total === 0) {
    sentences.push(translate("risks.opening.nothingTreats"));
  }
  return sentences;
}

export function riskOpening(risk: Risk): RiskOpening {
  if (risk.closure) {
    return {
      strong: translate("risks.opening.closed", { date: formatInlineDate(risk.closure.closedAt) }),
      calm: [risk.closure.reason],
    };
  }
  if (risk.draft) {
    return { strong: translate("risks.opening.draft"), calm: [translate("risks.opening.draftNext")] };
  }
  const { strong, calm } = ratingSentence(risk);
  return { strong, calm: [...calm, ...waiting(risk)].slice(0, WAITING_MAX) };
}
