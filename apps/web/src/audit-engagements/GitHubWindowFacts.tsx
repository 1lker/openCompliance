import { Collapsible } from "@astryxdesign/core/Collapsible";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { ContentStack, Facts, MachineText } from "../ui/layout";
import { CheckTimestamp } from "../WorkspaceOverview";
import type { CollectionWindow } from "./githubWindowTransport";

export default function GitHubWindowFacts({ window, sampled }: { window: CollectionWindow; sampled?: number }) {
  const populationText = sampled !== undefined
    ? `${sampled} of ${window.populationCount} sampled`
    : String(window.populationCount);

  return (
    <ContentStack>
      <Facts placement="page">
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
      </Facts>
      <Collapsible defaultIsOpen={false} trigger={<Text as="span" type="supporting">Collection identifiers</Text>}>
        <Facts placement="page">
          <MetadataListItem label="Collection run">
            <MachineText>{window.collectionRunId}</MachineText>
          </MetadataListItem>
          <MetadataListItem label="GitHub App installation">
            <MachineText>{window.installationId}</MachineText>
          </MetadataListItem>
          <MetadataListItem label="Repository ID">
            <MachineText>{window.repositoryId}</MachineText>
          </MetadataListItem>
        </Facts>
      </Collapsible>
    </ContentStack>
  );
}
