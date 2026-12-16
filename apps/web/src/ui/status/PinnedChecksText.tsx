import { useTranslation } from "react-i18next";
import { formatCount } from "../../ui/format";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { CheckResultBadge } from "./CheckResultBadge";
import { LifecycleText } from "./LifecycleText";
import { StatusMark } from "./StatusMark";

/**
 * The checks pinned to a control, by their worst outcome: a badge with how many failed or lacked evidence, then how
 * many passed but rely on a custom rule that is not reported, or a finished outcome with how many passed. A control
 * with no pinned check shows nothing.
 */
export function PinnedChecksText({ passed, failed, insufficientEvidence, notReported }: {
  passed: number;
  failed: number;
  insufficientEvidence: number;
  /** Passed, but the custom rule behind them has no result within its cadence; they do not count as passed. */
  notReported: number;
}) {
  const { t } = useTranslation("controls-frameworks");
  const pinned = passed + failed + insufficientEvidence + notReported;
  if (pinned === 0) return null;
  const of = (count: number) => t("pinnedCount", { count: pinned, value: formatCount(pinned), shown: formatCount(count) });
  if (failed > 0 || insufficientEvidence > 0) {
    return (
      <HStack as="span" gap={1.5} vAlign="center">
        <CheckResultBadge result={failed > 0 ? "failed" : "insufficient_evidence"} />
        <Text type="supporting" color="secondary" hasTabularNumbers>{of(failed > 0 ? failed : insufficientEvidence)}</Text>
      </HStack>
    );
  }
  if (notReported > 0) return <LifecycleText kind="custom_rule" state="not_reported" detail={of(notReported)} />;
  return <StatusMark form="done" label={t("checksPassed")} detail={t("label1Of2Text", { value: passed, second: pinned })} />;
}
