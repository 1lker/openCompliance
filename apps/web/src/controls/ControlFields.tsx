import { VStack } from "@astryxdesign/core/VStack";
import { Identifier } from "../ui/Identifier";
import { INACTIVE_PERSON_LABEL, Person } from "../ui/Person";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../ui/DateText";
import { categoryLabel } from "./evidenceCategory";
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

/** "Periodic manual evidence · Every quarter · 10 days' grace", or "No evidence schedule". */
export function evidenceScheduleLabel(control: Control) {
  if (!control.evidenceCadence) return "No evidence schedule";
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
  // Older releases send only the member ID, so there is no name to show.
  if (control.owner) return <Person person={control.owner} />;
  return (
    <VStack gap={0}>
      <Identifier value={control.ownerMemberId} label="member ID" />
      {!control.ownerActive && <Text type="supporting" color="secondary">{INACTIVE_PERSON_LABEL}</Text>}
    </VStack>
  );
}

export function ControlFields({ control }: { control: Control }) {
  return (
    <MetadataList label={{ position: "top" }}>
      <MetadataListItem label="Objective"><Text as="span" style={{ whiteSpace: "pre-wrap" }}>{control.objective}</Text></MetadataListItem>
      <MetadataListItem label="Scope"><Text as="span" style={{ whiteSpace: "pre-wrap" }}>{control.scope}</Text></MetadataListItem>
      <MetadataListItem label="Owner"><ControlOwner control={control} /></MetadataListItem>
      <MetadataListItem label="Evidence category">
        <Text as="span" color={control.evidenceCategory ? undefined : "secondary"}>{categoryLabel(control.evidenceCategory)}</Text>
      </MetadataListItem>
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
