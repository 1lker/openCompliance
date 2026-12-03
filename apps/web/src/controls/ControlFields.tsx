import { Code } from "@astryxdesign/core/Code";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../ui/DateText";
import type { Control } from "./transport";

const CADENCE_LABELS: Record<NonNullable<Control["evidenceCadence"]>, string> = {
  continuous_automated: "Continuous automated check",
  periodic_manual: "Periodic manual evidence",
  event_driven: "Recorded when the event happens",
  one_time_design: "One-time design evidence",
};

export const INTERVAL_LABELS: Record<NonNullable<Control["evidenceInterval"]>, string> = {
  monthly: "Every month",
  quarterly: "Every quarter",
  half_yearly: "Every half year",
  yearly: "Every year",
};

/** "Periodic manual evidence · Every quarter · 10 days' grace", or "No collection schedule". */
export function evidenceScheduleLabel(control: Control) {
  if (!control.evidenceCadence) return "No collection schedule";
  const parts = [CADENCE_LABELS[control.evidenceCadence]];
  if (control.evidenceInterval) parts.push(INTERVAL_LABELS[control.evidenceInterval]);
  if (control.evidenceGraceDays) {
    parts.push(`${control.evidenceGraceDays} ${control.evidenceGraceDays === 1 ? "day" : "days"} of grace`);
  }
  return parts.join(" · ");
}

export function applicabilityLabel(control: Control) {
  return control.applicability === "applicable" ? "Applicable" : "Excluded";
}

export function ControlOwner({ control }: { control: Control }) {
  return <span><Code>{control.ownerMemberId}</Code>{!control.ownerActive && " (inactive)"}</span>;
}

export function ControlFields({ control }: { control: Control }) {
  return (
    <MetadataList label={{ position: "top" }}>
      <MetadataListItem label="Objective"><Text as="span" style={{ whiteSpace: "pre-wrap" }}>{control.objective}</Text></MetadataListItem>
      <MetadataListItem label="Scope"><Text as="span" style={{ whiteSpace: "pre-wrap" }}>{control.scope}</Text></MetadataListItem>
      <MetadataListItem label="Owner"><ControlOwner control={control} /></MetadataListItem>
      <MetadataListItem label="Applicability">{applicabilityLabel(control)}</MetadataListItem>
      {control.applicabilityRationale && (
        <MetadataListItem label="Applicability rationale">
          <Text as="span" style={{ whiteSpace: "pre-wrap" }}>{control.applicabilityRationale}</Text>
        </MetadataListItem>
      )}
      <MetadataListItem label="Next review"><DateText value={control.nextReviewOn} /></MetadataListItem>
      <MetadataListItem label="Evidence collection">{evidenceScheduleLabel(control)}</MetadataListItem>
    </MetadataList>
  );
}
