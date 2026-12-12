import { Text } from "@astryxdesign/core/Text";
import { InlineRow, TightStack } from "../ui/layout";
import { DueText } from "../ui/status/DueText";
import { ControlHealthMark } from "./ControlHealthMark";
import type { Control } from "./transport";

export { ControlHealthMark };

export function applicabilityLabel(control: Control) {
  return control.applicability === "applicable" ? "Applicable" : "Excluded";
}

export function formatReviewInterval(months: number | null | undefined): string | null {
  if (months == null) return null;
  if (months % 12 === 0) return months === 12 ? "Every year" : `Every ${months / 12} years`;
  return months === 1 ? "Every month" : `Every ${months} months`;
}

/**
 * The next review a control reads: the day its schedule gives, none when its latest review left the date empty,
 * and the date the control stores where the server sends no schedule. Its overdue or due-soon state comes from
 * the server's clock (`control.reviewState`) and is never recomputed in the browser.
 */
export function NextReview({ control, showInterval = false, stacked = true }: {
  control: Control;
  showInterval?: boolean;
  /** Puts the interval under the date; otherwise both share one line. */
  stacked?: boolean;
}) {
  const date = control.reviewDueOn === undefined ? control.nextReviewOn : control.reviewDueOn;
  const state = control.reviewState === "overdue"
    ? "overdue"
    : control.reviewState === "due_soon"
      ? "due_soon"
      : "none";
  const interval = showInterval ? formatReviewInterval(control.reviewIntervalMonths) : null;
  if (!interval) {
    return <DueText date={date} state={state} noDateText="No review date" />;
  }
  if (!stacked) {
    return (
      <InlineRow>
        <DueText date={date} state={state} noDateText="No review date" />
        <Text type="supporting" color="secondary">{interval}</Text>
      </InlineRow>
    );
  }
  return (
    <TightStack>
      <DueText date={date} state={state} noDateText="No review date" />
      <Text type="supporting" color="secondary">{interval}</Text>
    </TightStack>
  );
}

/** Shared server-computed control health shown identically in register, peek, and record header. */
export function ControlEvidenceState({ control, stacked = false }: { control: Control; stacked?: boolean }) {
  return <ControlHealthMark control={control} stacked={stacked} />;
}
