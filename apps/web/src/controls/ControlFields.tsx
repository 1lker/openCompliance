import { VStack } from "@astryxdesign/core/VStack";
import { Identifier } from "../ui/Identifier";
import { INACTIVE_PERSON_LABEL, Person } from "../ui/Person";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../ui/DateText";
import { evidenceLabel } from "./evidenceType";
import type { Control } from "./transport";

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
      <MetadataListItem label="Applicability">{applicabilityLabel(control)}</MetadataListItem>
      {control.applicabilityRationale && (
        <MetadataListItem label="Applicability rationale">
          <Text as="span" style={{ whiteSpace: "pre-wrap" }}>{control.applicabilityRationale}</Text>
        </MetadataListItem>
      )}
      <MetadataListItem label="Next review"><DateText value={control.nextReviewOn} /></MetadataListItem>
      <MetadataListItem label="Evidence type">{evidenceLabel(control)}</MetadataListItem>
    </MetadataList>
  );
}
