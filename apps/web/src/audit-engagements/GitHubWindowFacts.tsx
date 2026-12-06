import { Collapsible } from "@astryxdesign/core/Collapsible";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { CheckTimestamp } from "../WorkspaceOverview";
import { useIsNarrow } from "../my-work/useIsNarrow";
import type { CollectionWindow } from "./githubWindowTransport";

export default function GitHubWindowFacts({ window, sampled }: { window: CollectionWindow; sampled?: number }) {
  const narrow = useIsNarrow();
  const orientation = narrow ? "vertical" : "horizontal";
  const populationText = sampled !== undefined
    ? `${sampled} of ${window.populationCount} sampled`
    : String(window.populationCount);

  return (
    <VStack gap={2}>
      <MetadataList label={{ position: "top" }} orientation={orientation}>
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
        <MetadataList label={{ position: "top" }} orientation={orientation}>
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
