import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { formatInlineCount, translate } from "../i18n/controlsFrameworks";
import { frameworkLevelName } from "./frameworkLevel";
import { Actions, ContentStack } from "../ui/layout";
import { OutcomeAttention, OutcomeDetails, OutcomePanel } from "../ui/layout/OutcomePanel";
import { SegmentedBar, type BarSegment } from "../ui/SegmentedBar";
import type { ReadinessFigure } from "./transport";

/** The parts a framework's requirements stand in; amber is kept for what is not met. */
function readinessSegments(figure: ReadinessFigure): readonly BarSegment[] {
  return [
    { label: translate("met"), count: figure.met - figure.dueSoon, variant: "success" },
    { label: translate("metDueSoon"), count: figure.dueSoon, variant: "info" },
    { label: translate("notMet"), count: figure.notMet, variant: "warning" },
  ];
}

/**
 * How a framework stands, first on its page and the same on every framework: a sentence with its own counts, the bar
 * that shows them, a way to the requirements that are not met, and the rule the count follows. It counts requirements
 * and never says that the workspace complies.
 */
export function FrameworkOutcome({ figure, notMetHref, isNotMetOpen = false, isPastPeriod = false, noFigure, isKeptAlone = false, levelAction }: {
  figure: ReadinessFigure;
  notMetHref: string;
  /** The list the link opens is the one shown below. */
  isNotMetOpen?: boolean;
  /** The figure is read as of the last day of a closed audit period, so the sentence is in the past tense. */
  isPastPeriod?: boolean;
  /** Why that past day has no figure to show. */
  noFigure?: string;
  /** The figure stands as it was kept, but what was missing then can no longer be listed. */
  isKeptAlone?: boolean;
  /** Chooses the level the figure counts, on a framework that has levels. */
  levelAction?: ReactNode;
}) {
  const { t } = useTranslation("controls-frameworks");
  if (noFigure) return <OutcomePanel isSlim lead={noFigure} />;
  const excludedTotal = formatInlineCount(figure.notApplicable);
  const excluded = figure.notApplicable > 0
    ? t("frameworkExcludedSentence", { count: figure.notApplicable, total: excludedTotal })
    : undefined;
  const outside = figure.level
    ? t("frameworkLevel.outsideSentence", {
      count: figure.outsideLevel ?? 0, total: formatInlineCount(figure.outsideLevel ?? 0), level: frameworkLevelName(figure.level),
    })
    : undefined;
  if (figure.applicable === 0) {
    return (
      <OutcomePanel
        isSlim
        lead={t("noRequirementApplies")}
        rest={[figure.notApplicable > 0 && t("excludedCount", { total: excludedTotal }), outside].filter(Boolean).join(" ") || undefined}
      >
        {levelAction && <OutcomeDetails>{levelAction}</OutcomeDetails>}
      </OutcomePanel>
    );
  }
  const counts = { count: figure.applicable, met: formatInlineCount(figure.met), total: formatInlineCount(figure.applicable) };
  return (
    <OutcomePanel
      lead={isPastPeriod ? t("frameworkMetSentencePast", counts) : t("frameworkMetSentence", counts)}
      rest={[excluded, outside].filter(Boolean).join(" ") || undefined}
    >
      <SegmentedBar isLead tone="solid" total={figure.applicable} segments={readinessSegments(figure).filter((segment) => segment.count > 0)} />
      <OutcomeAttention items={figure.notMet > 0 && !isKeptAlone ? [{
        key: "notMet",
        label: t("frameworkNotMetLink", { count: figure.notMet }),
        target: { href: notMetHref, isCurrent: isNotMetOpen },
      }] : []} />
      <OutcomeDetails>
        <ContentStack>
          <Text type="supporting" color="secondary">{t("metWhenMappedControlsHaveCurrentEvidencePassing")}</Text>
          {isKeptAlone && <Text color="secondary">{t("figureKeptAlone")}</Text>}
          {levelAction && <Actions>{levelAction}</Actions>}
        </ContentStack>
      </OutcomeDetails>
    </OutcomePanel>
  );
}
