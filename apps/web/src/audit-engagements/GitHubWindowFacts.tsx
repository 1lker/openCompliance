import { Code } from "@astryxdesign/core/Code";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { CheckTimestamp } from "../WorkspaceOverview";
import type { CollectionWindow } from "./githubWindowTransport";

export default function GitHubWindowFacts({ window, sampled }: { window: CollectionWindow; sampled?: number }) {
  return (
    <MetadataList label={{ position: "top" }}>
      <MetadataListItem label="Collection run"><Code>{window.collectionRunId}</Code></MetadataListItem>
      <MetadataListItem label="GitHub App installation"><Code>{window.installationId}</Code></MetadataListItem>
      <MetadataListItem label="Repository ID"><Code>{window.repositoryId}</Code></MetadataListItem>
      <MetadataListItem label="Window start (UTC)"><CheckTimestamp value={window.windowFrom} /></MetadataListItem>
      <MetadataListItem label="Window end (UTC, exclusive)"><CheckTimestamp value={window.windowUntil} /></MetadataListItem>
      <MetadataListItem label="Recorded"><CheckTimestamp value={window.recordedAt} /></MetadataListItem>
      <MetadataListItem label="Source coverage">Complete</MetadataListItem>
      <MetadataListItem label="Population">{window.populationCount}</MetadataListItem>
      {sampled !== undefined && <MetadataListItem label="Samples">{sampled}</MetadataListItem>}
    </MetadataList>
  );
}
