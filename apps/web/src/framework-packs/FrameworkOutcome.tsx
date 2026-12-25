import { Text } from "@astryxdesign/core/Text";
import { useTranslation } from "react-i18next";
import { formatInlineCount, translate } from "../i18n/controlsFrameworks";
import { OutcomeAttention, OutcomeDetails, OutcomePanel } from "../ui/layout/OutcomePanel";
import { SegmentedBar, type BarSegment } from "../ui/SegmentedBar";
import type { ReadinessFigure } from "./transport";

/** The parts a framework's requirements stand in, in the same order and fills wherever a framework's bar is drawn. */
export function readinessSegments(figure?: ReadinessFigure | null): readonly BarSegment[] {
  if (!figure) return [];
  return [
    { label: translate("met"), count: figure.met - figure.dueSoon, variant: "success" },
    { label: translate("dueSoon"), count: figure.dueSoon, variant: "info" },
    { label: translate("notMet"), count: figure.notMet, variant: "warning" },
  ];
}

/**
 * How a framework stands, first on its page and the same on every framework: a sentence with its own counts, the bar
 * that shows them, a way to the requirements that are not met, and the rule the count follows. It counts requirements
 * and never says that the workspace complies.
 */
export function FrameworkOutcome({ figure, notMetHref }: { figure: ReadinessFigure; notMetHref: string }) {
  const { t } = useTranslation("controls-frameworks");
  if (figure.applicable === 0) return <OutcomePanel isSlim lead={t("noRequirementApplies")} />;
  return (
    <OutcomePanel
      lead={t("frameworkMetSentence", { count: figure.applicable, met: formatInlineCount(figure.met), total: formatInlineCount(figure.applicable) })}
      rest={figure.notApplicable > 0 ? t("frameworkExcludedSentence", { count: figure.notApplicable, total: formatInlineCount(figure.notApplicable) }) : undefined}
    >
      <SegmentedBar isLead tone="solid" total={figure.applicable} segments={readinessSegments(figure).filter((segment) => segment.count > 0)} />
      <OutcomeAttention items={figure.notMet > 0 ? [{
        key: "notMet",
        label: t("frameworkNotMetLink", { count: figure.notMet, total: formatInlineCount(figure.notMet) }),
        target: { href: notMetHref },
      }] : []} />
      <OutcomeDetails>
        <Text type="supporting" color="secondary">{t("metWhenMappedControlsHaveCurrentEvidencePassing")}</Text>
      </OutcomeDetails>
    </OutcomePanel>
  );
}
