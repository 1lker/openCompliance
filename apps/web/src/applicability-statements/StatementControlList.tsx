import { Code } from "@astryxdesign/core/Code";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { applicabilityLabels, implementationLabels, type StatementEntry } from "./transport";

const plainText = { whiteSpace: "pre-wrap", overflowWrap: "anywhere" } as const;

export default function StatementControlList({ entries, total }: { entries: readonly StatementEntry[]; total: number }) {
  return (
    <>
      <Text as="p" type="supporting">Showing {entries.length} of {total} controls</Text>
      <List aria-label="Statement controls" hasDividers>
        {entries.map((entry) => (
          <ListItem key={entry.controlId} label={<Text weight="semibold">{entry.controlTitle}</Text>} description={(
            <VStack gap={2}>
              <Text type="supporting">Control <Code>{entry.controlId}</Code> · Control revision {entry.controlRevision}</Text>
              <MetadataList label={{ position: "top" }}>
                <MetadataListItem label="Scope"><Text style={plainText}>{entry.controlScope}</Text></MetadataListItem>
                <MetadataListItem label="Source applicability">{applicabilityLabels[entry.applicability]}</MetadataListItem>
                {entry.controlApplicabilityRationale && (
                  <MetadataListItem label="Control rationale"><Text style={plainText}>{entry.controlApplicabilityRationale}</Text></MetadataListItem>
                )}
                {entry.rationale && (
                  <MetadataListItem label="Statement rationale"><Text style={plainText}>{entry.rationale}</Text></MetadataListItem>
                )}
                <MetadataListItem label="Implementation status">
                  {entry.implementationStatus ? implementationLabels[entry.implementationStatus] : "Not recorded"}
                </MetadataListItem>
              </MetadataList>
            </VStack>
          )} />
        ))}
      </List>
    </>
  );
}
