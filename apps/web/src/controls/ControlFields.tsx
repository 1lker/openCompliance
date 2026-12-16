import { useTranslation } from "react-i18next";
import { translate } from "../i18n/controlsFrameworks";
import { formatCount } from "../ui/format";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { DateText } from "../ui/DateText";
import { InlineFacts, TightStack } from "../ui/layout";
import { DueText } from "../ui/status/DueText";
import { StatusMark, type StatusTextSize } from "../ui/status/StatusMark";
import { ControlHealthMark } from "./ControlHealthMark";
import type { Control } from "./transport";

export { ControlHealthMark };

export function applicabilityLabel(control: Control) {
  return control.applicability === "applicable" ? translate("applicable") : translate("excluded");
}

export function formatReviewInterval(months: number | null | undefined): string | null {
  if (months == null) return null;
  if (months % 12 === 0) return translate("yearlyInterval", { count: months / 12, value: formatCount(months / 12) });
  return translate("monthlyInterval", { count: months, value: formatCount(months) });
}

/**
 * The next review date a control carries: the day its schedule gives, null when its latest review
 * left the date empty, or the control's stored review date when the server sends no schedule.
 */
export function nextReviewDate(control: Control): string | null {
  return control.reviewDueOn === undefined ? control.nextReviewOn : control.reviewDueOn;
}

/**
 * The next review a control reads. Its overdue or due-soon state comes from the server's clock
 * (`control.reviewState`) and is never recomputed in the browser. In compact register cells an
 * overdue date carries the warning mark and primary tone on one line without separate prefix words.
 */
export function NextReview({
  control,
  compact = false,
  size = "body",
  showInterval = false,
  stacked = true,
}: {
  control: Control;
  compact?: boolean;
  size?: StatusTextSize;
  showInterval?: boolean;
  /** Puts the interval under the date; otherwise both share one line. */
  stacked?: boolean;
}) {
  const { t } = useTranslation("controls-frameworks");
  const date = nextReviewDate(control);
  const state = control.reviewState === "overdue"
    ? "overdue"
    : control.reviewState === "due_soon"
      ? "due_soon"
      : "none";
  if (compact && date && state === "overdue") {
    return (
      <StatusMark
        form="attention"
        label={(
          <>
            <VisuallyHidden>{t("overdue")} </VisuallyHidden>
            <DateText value={date} />
          </>
        )}
        size={size}
      />
    );
  }
  const due = <DueText date={date} state={state} noDateText={t("noReviewDate")} size={size} />;
  const interval = showInterval ? formatReviewInterval(control.reviewIntervalMonths) : null;
  if (!interval) return due;
  if (!stacked) {
    return <InlineFacts tone="body" items={[due, interval]} />;
  }
  return (
    <TightStack>
      {due}
      <Text type="supporting" color="secondary">{interval}</Text>
    </TightStack>
  );
}

/**
 * Shared server-computed control health shown identically in register, peek, and record header.
 * Register cells pass `compact` to show the short state without its date or count.
 */
export function ControlEvidenceState({
  control,
  compact = false,
  stacked = false,
  size,
}: {
  control: Control;
  compact?: boolean;
  stacked?: boolean;
  size?: StatusTextSize;
}) {
  return <ControlHealthMark control={control} compact={compact} stacked={stacked && !compact} size={size} />;
}
