import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useRef } from "react";
import { MemberPerson } from "../people/useMemberPeople";
import { personInSentence } from "../program-scope/ScopeRecords";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { Identifier } from "../ui/Identifier";
import { Actions, Facts, Rows, TightStack } from "../ui/layout";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { ThroughApiToken } from "./ThroughApiToken";
import { classificationLabels, downloadHref, formatBytes, type DocumentDetail } from "./transport";
import type { DetailState } from "./useEvidenceDocuments";

function DocumentPeekBody({
  detail,
  stale,
  loadedAt,
  isStorageSetUp,
  isRetrying,
  isLoadingMoreVersions,
  onRetry,
  onLoadMoreVersions,
}: {
  detail: DocumentDetail;
  stale: boolean;
  loadedAt: string;
  isStorageSetUp: boolean;
  isRetrying: boolean;
  isLoadingMoreVersions: boolean;
  onRetry: () => void;
  onLoadMoreVersions: () => void;
}) {
  const { document } = detail;
  return (
    <>
      {stale && (
        <Banner
          status="warning"
          role="status"
          collapsible={false}
          title={<Heading level={3}>Document could not be refreshed</Heading>}
          description={<>Showing results loaded at <DateText value={loadedAt} withTime />.</>}
          endContent={<Button label="Retry" variant="secondary" isLoading={isRetrying} onClick={onRetry} />}
        />
      )}
      <PeekBlock>
        <Facts placement="peek">
          <MetadataListItem label="Owner">
            <MemberPerson person={document.owner} />
          </MetadataListItem>
          <MetadataListItem label="Classification">
            <Text>{classificationLabels[document.classification]}</Text>
          </MetadataListItem>
          <MetadataListItem label="Versions">
            <Text hasTabularNumbers>{document.versionCount === 1 ? "1 version" : `${document.versionCount} versions`}</Text>
          </MetadataListItem>
          <MetadataListItem label="Last uploaded">
            <Text><DateText value={document.currentVersion.uploadedAt} withTime /></Text>
          </MetadataListItem>
        </Facts>
      </PeekBlock>
      <PeekBlock title="Versions">
        <Rows aria-label="Versions">
          {detail.versions.map((version) => (
            <ListItem
              key={version.version}
              align="first-line"
              label={<Text weight="semibold">Version {version.version}</Text>}
              description={(
                <TightStack>
                  <Text type="supporting" color="secondary">
                    <bdi>{version.fileName}</bdi> · {formatBytes(version.sizeBytes)}
                  </Text>
                  <Text type="supporting" color="secondary">
                    Uploaded by <bdi>{personInSentence(version.uploadedBy ?? version.uploadedByMemberId)}</bdi>
                    <ThroughApiToken name={version.uploadedThrough} /> · <DateText value={version.uploadedAt} withTime />
                  </Text>
                </TightStack>
              )}
              endContent={isStorageSetUp ? (
                <Link
                  href={downloadHref(document.id, version.version)}
                  download
                  aria-label={`Download version ${version.version}`}
                  onClick={(event) => event.stopPropagation()}
                >
                  Download
                </Link>
              ) : (
                <Text type="supporting" color="secondary">Not available</Text>
              )}
            />
          ))}
        </Rows>
        {detail.nextBefore !== null && (
          <Actions stretchBelow="narrow">
            <Button label="Show more" variant="secondary" isLoading={isLoadingMoreVersions} onClick={onLoadMoreVersions} />
          </Actions>
        )}
      </PeekBlock>
      <PeekBlock title="Details">
        <Facts placement="peek">
          {detail.versions.map((version) => (
            <MetadataListItem key={version.version} label={`Version ${version.version} fingerprint`}>
              <Identifier value={version.digest} label={`version ${version.version} fingerprint`} />
            </MetadataListItem>
          ))}
        </Facts>
      </PeekBlock>
    </>
  );
}

/**
 * Light-record peek for one evidence document (DESIGN.md 1.2 & 1.3): facts in one MetadataList,
 * three-layer version rows without ID chips, and version fingerprints in Details so the fingerprint
 * and its copy control fit cleanly even at 360 px.
 */
export function DocumentPeek({
  detail,
  isOpen,
  focusKey,
  isStorageSetUp,
  isRetrying,
  isLoadingMoreVersions,
  onClose,
  onPrevious,
  onNext,
  hasNavigation,
  onRetry,
  onLoadMoreVersions,
  onNewVersion,
}: {
  detail: DetailState;
  isOpen: boolean;
  focusKey?: string | null;
  /** False while private storage is not set up: no version can be added or downloaded. */
  isStorageSetUp: boolean;
  isRetrying: boolean;
  isLoadingMoreVersions: boolean;
  onClose: () => void;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation?: boolean;
  onRetry: () => void;
  onLoadMoreVersions: () => void;
  onNewVersion: (documentId: string, title: string) => void;
}) {
  const lastTitle = useRef("Document");
  if (detail.kind === "ready") lastTitle.current = detail.value.document.title;
  useRecordTitle(detail.kind === "ready" ? detail.value.document.title : undefined);

  const title = detail.kind === "ready" ? detail.value.document.title : isOpen ? "Document" : lastTitle.current;
  const subtitle = detail.kind === "ready" ? "Document" : undefined;
  const footer = detail.kind === "ready" && isStorageSetUp ? (
    <Button
      label="Upload new version"
      variant="primary"
      onClick={() => onNewVersion(detail.value.document.id, detail.value.document.title)}
    />
  ) : undefined;

  return (
    <PeekPanel
      title={title}
      subtitle={subtitle}
      isOpen={isOpen}
      focusKey={focusKey}
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      footer={footer}
    >
      {detail.kind === "loading" && <PeekSkeleton label="Loading document" />}
      {detail.kind === "error" && (
        <Banner
          status="error"
          role="alert"
          title={<Heading level={3}>Could not load this document</Heading>}
          description="Try again."
          endContent={<Button label="Retry" variant="secondary" onClick={onRetry} />}
        />
      )}
      {detail.kind === "ready" && (
        <DocumentPeekBody
          detail={detail.value}
          stale={detail.stale}
          loadedAt={detail.loadedAt}
          isStorageSetUp={isStorageSetUp}
          isRetrying={isRetrying}
          isLoadingMoreVersions={isLoadingMoreVersions}
          onRetry={onRetry}
          onLoadMoreVersions={onLoadMoreVersions}
        />
      )}
    </PeekPanel>
  );
}
