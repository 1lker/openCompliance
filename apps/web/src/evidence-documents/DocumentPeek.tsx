import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useMediaQuery } from "@astryxdesign/core/hooks";
import { useRef } from "react";
import { MemberPerson } from "../people/useMemberPeople";
import { personInSentence } from "../program-scope/ScopeRecords";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { Identifier } from "../ui/Identifier";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { Region } from "../ui/Region";
import { ThroughApiToken } from "./ThroughApiToken";
import { classificationLabels, downloadHref, formatBytes, type DocumentDetail } from "./transport";
import type { DetailState } from "./useEvidenceDocuments";

/** Below 640 px a peek's in-body actions stretch to fill the panel (DESIGN.md 4.8). */
const NARROW_QUERY = "(width < 40rem)";

function PeekSkeleton() {
  return (
    <VStack gap={4} role="status" aria-busy="true" aria-label="Loading document">
      <VStack gap={2}>
        {[0, 1, 2, 3].map((item) => <Skeleton key={item} width="100%" height="var(--spacing-5)" />)}
      </VStack>
      <Divider />
      <VStack gap={2}>
        {[0, 1].map((row) => <Skeleton key={row} width="100%" height="var(--spacing-10)" />)}
      </VStack>
    </VStack>
  );
}

function DocumentPeekBody({
  detail,
  stale,
  loadedAt,
  isStorageSetUp,
  isRetrying,
  isLoadingMoreVersions,
  narrow,
  onRetry,
  onLoadMoreVersions,
}: {
  detail: DocumentDetail;
  stale: boolean;
  loadedAt: string;
  isStorageSetUp: boolean;
  isRetrying: boolean;
  isLoadingMoreVersions: boolean;
  narrow: boolean;
  onRetry: () => void;
  onLoadMoreVersions: () => void;
}) {
  const { document } = detail;
  return (
    <VStack gap={5}>
      {stale && (
        <Banner
          status="warning"
          role="status"
          collapsible={false}
          title={<Heading level={3}>Document could not be refreshed</Heading>}
          description={(
            <span className="oc-whole-times">
              Showing results loaded at <DateText value={loadedAt} withTime />.
            </span>
          )}
          endContent={<Button label="Retry" variant="secondary" isLoading={isRetrying} onClick={onRetry} />}
        />
      )}
      <MetadataList>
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
          <Text className="oc-whole-times"><DateText value={document.currentVersion.uploadedAt} withTime /></Text>
        </MetadataListItem>
      </MetadataList>
      <Divider />
      <Region title="Versions" level={3}>
        <VStack gap={3}>
          <List hasDividers edge="flush" aria-label="Versions">
            {detail.versions.map((version) => (
              <ListItem
                key={version.version}
                align="first-line"
                label={<Text weight="semibold">Version {version.version}</Text>}
                description={(
                  <VStack gap={0.5}>
                    <Text type="supporting" color="secondary">
                      <bdi>{version.fileName}</bdi> · {formatBytes(version.sizeBytes)}
                    </Text>
                    <Text type="supporting" color="secondary">
                      Uploaded by <bdi>{personInSentence(version.uploadedBy ?? version.uploadedByMemberId)}</bdi>
                      <ThroughApiToken name={version.uploadedThrough} /> · <DateText value={version.uploadedAt} withTime />
                    </Text>
                  </VStack>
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
          </List>
          {detail.nextBefore !== null && (
            narrow ? (
              <Button label="Show more" variant="secondary" width="100%" isLoading={isLoadingMoreVersions} onClick={onLoadMoreVersions} />
            ) : (
              <HStack>
                <Button label="Show more" variant="secondary" isLoading={isLoadingMoreVersions} onClick={onLoadMoreVersions} />
              </HStack>
            )
          )}
        </VStack>
      </Region>
      <Divider />
      <Region title="Details" level={3}>
        <MetadataList label={{ position: "top" }}>
          {detail.versions.map((version) => (
            <MetadataListItem key={version.version} label={`Version ${version.version} fingerprint`}>
              <Identifier value={version.digest} label={`version ${version.version} fingerprint`} />
            </MetadataListItem>
          ))}
        </MetadataList>
      </Region>
    </VStack>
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
  isStorageSetUp,
  isRetrying,
  isLoadingMoreVersions,
  onClose,
  onRetry,
  onLoadMoreVersions,
  onNewVersion,
}: {
  detail: DetailState;
  isOpen: boolean;
  /** False while private storage is not set up: no version can be added or downloaded. */
  isStorageSetUp: boolean;
  isRetrying: boolean;
  isLoadingMoreVersions: boolean;
  onClose: () => void;
  onRetry: () => void;
  onLoadMoreVersions: () => void;
  onNewVersion: (documentId: string, title: string) => void;
}) {
  const narrow = useMediaQuery(NARROW_QUERY);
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
    <InfoDrawer title={title} subtitle={subtitle} isOpen={isOpen} onClose={onClose} footer={footer}>
      {detail.kind === "loading" && <PeekSkeleton />}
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
          narrow={narrow}
          onRetry={onRetry}
          onLoadMoreVersions={onLoadMoreVersions}
        />
      )}
    </InfoDrawer>
  );
}
