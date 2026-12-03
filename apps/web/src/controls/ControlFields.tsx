import { Code } from "@astryxdesign/core/Code";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../ui/DateText";
import { categoryLabel } from "./evidenceCategory";
import type { Control } from "./transport";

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
    </MetadataList>
  );
}
