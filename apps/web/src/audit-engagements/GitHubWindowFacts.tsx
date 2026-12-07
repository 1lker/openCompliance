import { Collapsible } from "@astryxdesign/core/Collapsible";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { CheckTimestamp } from "../WorkspaceOverview";
import type { CollectionWindow } from "./githubWindowTransport";

export default function GitHubWindowFacts({ window, sampled }: { window: CollectionWindow; sampled?: number }) {
  const populationText = sampled !== undefined
    ? `${sampled} of ${window.populationCount} sampled`
    : String(window.populationCount);

  return (
    <VStack gap={3}>
      <MetadataList columns="multi" orientation="vertical" label={{ position: "top" }}>
        <MetadataListItem label="Window start">
          <CheckTimestamp value={window.windowFrom} />
        </MetadataListItem>
        <MetadataListItem label="Window end (exclusive)">
          <CheckTimestamp value={window.windowUntil} />
        </MetadataListItem>
        <MetadataListItem label="Source coverage">Complete</MetadataListItem>
        <MetadataListItem label="Population">
          <Text hasTabularNumbers>{populationText}</Text>
        </MetadataListItem>
        <MetadataListItem label="Recorded">
          <CheckTimestamp value={window.recordedAt} />
        </MetadataListItem>
      </MetadataList>
      <Collapsible defaultIsOpen={false} trigger={<Text as="span" type="supporting">Collection identifiers</Text>}>
        <MetadataList columns="multi" orientation="vertical" label={{ position: "top" }}>
          <MetadataListItem label="Collection run">
            <Text className="oc-machine-text">{window.collectionRunId}</Text>
          </MetadataListItem>
          <MetadataListItem label="GitHub App installation">
            <Text className="oc-machine-text">{window.installationId}</Text>
          </MetadataListItem>
          <MetadataListItem label="Repository ID">
            <Text className="oc-machine-text">{window.repositoryId}</Text>
          </MetadataListItem>
        </MetadataList>
      </Collapsible>
    </VStack>
  );
}
