import { inlineCount } from "../i18n/auditEngagements";
import { useTranslation } from "react-i18next";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { ContentStack, Facts, MachineText } from "../ui/layout";
import { CheckTimestamp } from "../WorkspaceOverview";
import type { CollectionWindow } from "./githubWindowTransport";

export default function GitHubWindowFacts({ window, sampled }: { window: CollectionWindow; sampled?: number }) {
  const { t: auditT } = useTranslation("audit-engagements");
  const populationText = sampled !== undefined
    ? auditT("sampledOfPopulationCountSampled", { sampled: inlineCount(sampled), populationCount: inlineCount(window.populationCount) })
    : String(window.populationCount);

  return (
    <ContentStack>
      <Facts placement="page">
        <MetadataListItem label={auditT("windowStart")}>
          <CheckTimestamp value={window.windowFrom} />
        </MetadataListItem>
        <MetadataListItem label={auditT("windowEndExclusive")}>
          <CheckTimestamp value={window.windowUntil} />
        </MetadataListItem>
        <MetadataListItem label={auditT("sourceCoverage")}>{auditT("complete")}</MetadataListItem>
        <MetadataListItem label={auditT("population")}>
          <Text hasTabularNumbers>{populationText}</Text>
        </MetadataListItem>
        <MetadataListItem label={auditT("recorded")}>
          <CheckTimestamp value={window.recordedAt} />
        </MetadataListItem>
      </Facts>
      <Collapsible defaultIsOpen={false} trigger={<Text as="span" type="supporting">{auditT("collectionIdentifiers")}</Text>}>
        <Facts placement="page">
          <MetadataListItem label={auditT("collectionRun")}>
            <MachineText>{window.collectionRunId}</MachineText>
          </MetadataListItem>
          <MetadataListItem label={auditT("githubAppInstallation")}>
            <MachineText>{window.installationId}</MachineText>
          </MetadataListItem>
          <MetadataListItem label={auditT("repositoryID")}>
            <MachineText>{window.repositoryId}</MachineText>
          </MetadataListItem>
        </Facts>
      </Collapsible>
    </ContentStack>
  );
}
