import { useTranslation } from "react-i18next";
import { formatInlineCount, translate } from "../i18n/privacy";
import { OutcomePanel } from "../ui/layout/OutcomePanel";
import { SegmentedBar, type BarSegment } from "../ui/SegmentedBar";
import { isHighRisk, ratingBand } from "./labels";
import type { Assessment, SafeguardStatus, ThreatRating } from "./transport";

const counted = (key: string, count: number, total?: number) => translate(`hipaa.opening.${key}`, {
  count, value: formatInlineCount(count), ...(total === undefined ? {} : { total: formatInlineCount(total) }),
});

/** How far the safeguards of the version on screen are: what has no answer first, then what the answers leave to do. */
export function SafeguardsOutcome({ assessment }: { assessment: Assessment }) {
  const { t } = useTranslation("privacy");
  const { safeguardsAnswered: answered, safeguardsTotal: total } = assessment.version;
  const unanswered = total - answered;
  const having = (status: SafeguardStatus) => assessment.safeguards.filter((answer) => answer.status === status).length;
  const partial = having("partial");
  const missing = having("not_implemented");
  const gaps = partial + missing > 0 ? counted("gaps", partial + missing) : undefined;
  const segments: BarSegment[] = [
    { label: t("hipaa.status.implemented"), count: having("implemented"), variant: "success" },
    { label: t("hipaa.status.partial"), count: partial, variant: "info" },
    { label: t("hipaa.status.not_implemented"), count: missing, variant: "warning" },
    { label: t("hipaa.status.not_applicable"), count: having("not_applicable"), variant: "neutral" },
    { label: t("hipaa.notAnswered"), count: unanswered, variant: "open" },
  ];
  return (
    <OutcomePanel
      isSlim
      lead={unanswered > 0 ? counted("safeguardsOpen", unanswered, total) : gaps ?? t("hipaa.opening.safeguardsDone")}
      rest={unanswered > 0 ? gaps : gaps && t("hipaa.opening.safeguardsDone")}
    >
      <SegmentedBar isLead tone="solid" total={total} segments={segments} />
    </OutcomePanel>
  );
}

/** What the threats of the version on screen came to: the high risks first, then what is not rated. */
export function ThreatsOutcome({ assessment }: { assessment: Assessment }) {
  const { t } = useTranslation("privacy");
  const { threatsRated: rated, threatsTotal: total } = assessment.version;
  const unrated = total - rated;
  const high = assessment.threats.filter(isHighRisk).length;
  const band = ({ applicable, likelihood, impact }: ThreatRating) =>
    applicable && likelihood !== null && impact !== null ? ratingBand(likelihood, impact) : null;
  const inBand = (wanted: ReturnType<typeof band>) => assessment.threats.filter((rating) => band(rating) === wanted).length;
  const progress = unrated > 0 ? counted("threatsOpen", unrated, total) : t("hipaa.opening.threatsDone");
  const segments: BarSegment[] = [
    { label: t("hipaa.level.high"), count: high, variant: "error" },
    { label: t("hipaa.level.medium"), count: inBand("medium"), variant: "warning" },
    { label: t("hipaa.level.low"), count: inBand("low"), variant: "success" },
    { label: t("hipaa.doesNotApply"), count: inBand(null), variant: "neutral" },
    { label: t("hipaa.notRated"), count: unrated, variant: "open" },
  ];
  return (
    <OutcomePanel
      isSlim
      lead={high > 0 ? counted("highRisks", high) : progress}
      rest={high > 0 ? progress : rated > 0 ? t("hipaa.opening.noHighRisks") : undefined}
    >
      <SegmentedBar isLead tone="solid" total={total} segments={segments} />
    </OutcomePanel>
  );
}
