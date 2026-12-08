import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { PlaceLegalHoldDrawer } from "../evidence-retention/PlaceLegalHoldDrawer";
import { useRecordRetentionStatus } from "../evidence-retention/queries";
import type { RetentionBlocker } from "../evidence-retention/types";
import { MemberPerson } from "../people/useMemberPeople";
import { personInSentence } from "../program-scope/ScopeRecords";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { Identifier } from "../ui/Identifier";
import { Actions, ContentStack, Facts, InlineRow, Rows, TightStack } from "../ui/layout";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import { meets, reachesSection } from "../workspace-session/capabilities";
import { CreateDocumentRedactionDrawer } from "./CreateDocumentRedactionDrawer";
import { ThroughApiToken } from "./ThroughApiToken";
import {
  classificationLabels,
  documentRedactionKeys,
  downloadHref,
  formatBytes,
  readDocumentVersionRedactions,
  redactionDownloadHref,
  type DocumentDetail,
  type DocumentLimits,
  type DocumentVersion,
} from "./transport";
import type { DetailState } from "./useEvidenceDocuments";

function formatHolders(blockers: readonly RetentionBlocker[]): string {
  return blockers
    .map((blocker) => (blocker.reason ? `${blocker.label} (${blocker.reason})` : blocker.label))
    .join(", ");
}

function DocumentVersionRow({
  access,
  documentId,
  version,
  isStorageSetUp,
  canReadRetention,
  canPlaceLegalHold,
  canCreateRedaction,
  onPlaceHold,
  onCreateRedaction,
}: {
  access?: WorkspaceAccess;
  documentId: string;
  version: DocumentVersion;
  isStorageSetUp: boolean;
  canReadRetention: boolean;
  canPlaceLegalHold: boolean;
  canCreateRedaction: boolean;
  onPlaceHold: (recordId: string) => void;
  onCreateRedaction: (version: DocumentVersion) => void;
}) {
  const recordId = `${documentId}:v${version.version}`;
  const retentionStatus = useRecordRetentionStatus(
    canReadRetention && access ? access : null,
    "uploaded_documents",
    canReadRetention ? recordId : null,
  );
  const tombstonedAt = retentionStatus.data?.tombstonedAt ?? version.tombstonedAt ?? null;
  const retentionDueAt = retentionStatus.data?.retentionDueAt ?? version.retentionDueAt ?? null;
  const blockers = retentionStatus.data?.blockers ?? [];
  const hasLegalHold = blockers.some((blocker) => blocker.kind === "legal_hold");
  const isTombstoned = tombstonedAt !== null;

  const menuItems = [
    ...(canCreateRedaction && isStorageSetUp && !isTombstoned
      ? [{ label: "Create redacted copy", onClick: () => onCreateRedaction(version) }]
      : []),
    ...(canPlaceLegalHold && !isTombstoned
      ? [{ label: "Place legal hold", onClick: () => onPlaceHold(recordId) }]
      : []),
  ];

  return (
    <ListItem
      align="first-line"
      label={(
        <InlineRow>
          <Text weight="semibold">Version {version.version}</Text>
          {isTombstoned && <LifecycleText kind="retention" state="tombstoned" />}
          {!isTombstoned && hasLegalHold && <LifecycleText kind="retention" state="active_hold" />}
        </InlineRow>
      )}
      description={(
        <TightStack>
          <Text type="supporting" color="secondary">
            <bdi>{version.fileName}</bdi> · {formatBytes(version.sizeBytes)}
          </Text>
          <Text type="supporting" color="secondary">
            Uploaded by <bdi>{personInSentence(version.uploadedBy ?? version.uploadedByMemberId)}</bdi>
            <ThroughApiToken name={version.uploadedThrough} /> · <DateText value={version.uploadedAt} withTime />
          </Text>
          <InlineRow>
            <Text type="supporting" color="secondary">Retention due</Text>
            {retentionDueAt ? (
              <Text type="supporting" color="secondary">
                <DateText value={retentionDueAt} withTime />
              </Text>
            ) : (
              <LifecycleText kind="retention" state="not_set" />
            )}
          </InlineRow>
          {blockers.length > 0 && (
            <Text type="supporting" color="secondary">
              Held by {formatHolders(blockers)}
            </Text>
          )}
        </TightStack>
      )}
      endContent={(
        <InlineRow>
          {isTombstoned ? (
            <Text type="supporting" color="secondary">Deleted under retention</Text>
          ) : isStorageSetUp ? (
            <Link
              href={downloadHref(documentId, version.version)}
              download
              aria-label={`Download version ${version.version}`}
              onClick={(event) => event.stopPropagation()}
            >
              Download
            </Link>
          ) : (
            <Text type="supporting" color="secondary">Not available</Text>
          )}
          {menuItems.length > 0 && (
            <MoreMenu
              label={`More actions for version ${version.version}`}
              alignment="end"
              items={menuItems}
            />
          )}
        </InlineRow>
      )}
    />
  );
}

function DocumentVersionRedactions({
  access,
  documentId,
  version,
  isStorageSetUp,
}: {
  access: WorkspaceAccess;
  documentId: string;
  version: DocumentVersion;
  isStorageSetUp: boolean;
}) {
  const query = useQuery({
    queryKey: documentRedactionKeys.version(access, documentId, version.version),
    queryFn: ({ signal }) => readDocumentVersionRedactions(documentId, version.version, signal),
    retry: false,
  });

  const redactions = query.data?.redactions ?? [];
  if (redactions.length === 0) return null;

  return (
    <Rows aria-label={`Redacted derivatives for version ${version.version}`}>
      {redactions.map((redaction) => (
        <ListItem
          key={redaction.id}
          align="first-line"
          label={(
            <InlineRow>
              <Text weight="semibold">
                Version {version.version}
                {redaction.redactedFileName ? ` · ${redaction.redactedFileName}` : ""}
              </Text>
              <LifecycleText kind="retention" state="redacted" />
            </InlineRow>
          )}
          description={(
            <TightStack>
              <InlineRow>
                <Text type="supporting" color="secondary">Redacted digest</Text>
                <Identifier value={redaction.redactedDigest} label="redacted digest" />
              </InlineRow>
              <InlineRow>
                <Text type="supporting" color="secondary">Original digest</Text>
                <Identifier value={redaction.originalDigest} label="original digest" />
              </InlineRow>
              <Text type="supporting" color="secondary">
                Redacted fields: {redaction.redactedFields.join(", ")}
              </Text>
              <Text color="secondary">
                Reason: {redaction.reason}
              </Text>
            </TightStack>
          )}
          endContent={isStorageSetUp ? (
            <Link
              href={redactionDownloadHref(documentId, version.version, redaction.id)}
              download
              aria-label={`Download redacted copy of version ${version.version}`}
              onClick={(event) => event.stopPropagation()}
            >
              Download
            </Link>
          ) : undefined}
        />
      ))}
    </Rows>
  );
}

function DocumentPeekBody({
  access,
  detail,
  stale,
  loadedAt,
  isStorageSetUp,
  isRetrying,
  isLoadingMoreVersions,
  onRetry,
  onLoadMoreVersions,
  onPlaceHold,
  onCreateRedaction,
}: {
  access?: WorkspaceAccess;
  detail: DocumentDetail;
  stale: boolean;
  loadedAt: string;
  isStorageSetUp: boolean;
  isRetrying: boolean;
  isLoadingMoreVersions: boolean;
  onRetry: () => void;
  onLoadMoreVersions: () => void;
  onPlaceHold: (recordId: string) => void;
  onCreateRedaction: (version: DocumentVersion) => void;
}) {
  const { document } = detail;
  const notDemo = access !== undefined && access.workspaceId !== "demo";
  const canReadRetention = notDemo && reachesSection(access, "recordRetentionStatus");
  const canPlaceLegalHold = notDemo && reachesSection(access, "manageLegalHolds");
  const canReadRedactions = notDemo && meets(access, "contribution:own_controls");
  const canCreateRedaction = notDemo && meets(access, "program_management:workspace");
  const latestRedactionTarget = detail.versions.find((version) => !version.tombstonedAt) ?? null;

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
            <DocumentVersionRow
              key={version.version}
              access={access}
              documentId={document.id}
              version={version}
              isStorageSetUp={isStorageSetUp}
              canReadRetention={canReadRetention}
              canPlaceLegalHold={canPlaceLegalHold}
              canCreateRedaction={canCreateRedaction}
              onPlaceHold={onPlaceHold}
              onCreateRedaction={onCreateRedaction}
            />
          ))}
        </Rows>
        {detail.nextBefore !== null && (
          <Actions stretchBelow="narrow">
            <Button label="Show more" variant="secondary" isLoading={isLoadingMoreVersions} onClick={onLoadMoreVersions} />
          </Actions>
        )}
      </PeekBlock>
      {access && canReadRedactions && (
        <PeekBlock
          title="Redacted derivatives"
          actions={canCreateRedaction && isStorageSetUp && latestRedactionTarget ? (
            <Button
              label="Create redacted copy"
              variant="secondary"
              onClick={() => onCreateRedaction(latestRedactionTarget)}
            />
          ) : undefined}
        >
          <ContentStack>
            {detail.versions.map((version) => (
              <DocumentVersionRedactions
                key={version.version}
                access={access}
                documentId={document.id}
                version={version}
                isStorageSetUp={isStorageSetUp}
              />
            ))}
            <Text color="secondary">
              Redacted copies carry their own SHA-256 digest and reference the unchanged original digest.
            </Text>
          </ContentStack>
        </PeekBlock>
      )}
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
 * three-layer version rows without ID chips, redacted derivative links, and version fingerprints
 * in Details so the fingerprint and its copy control fit cleanly even at 360 px.
 */
export function DocumentPeek({
  access,
  limits = null,
  detail,
  isOpen,
  isStorageSetUp,
  isRetrying,
  isLoadingMoreVersions,
  onClose,
  onRetry,
  onLoadMoreVersions,
  onNewVersion,
  onAccessChange,
}: {
  access?: WorkspaceAccess;
  limits?: DocumentLimits | null;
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
  onAccessChange?: (error?: ApiError) => void;
}) {
  const lastTitle = useRef("Document");
  const [redactingVersion, setRedactingVersion] = useState<DocumentVersion | null>(null);
  const [holdingRecordId, setHoldingRecordId] = useState<string | null>(null);

  if (detail.kind === "ready") lastTitle.current = detail.value.document.title;
  useRecordTitle(detail.kind === "ready" ? detail.value.document.title : undefined);

  const readyDetail = detail.kind === "ready" ? detail.value : null;
  const readyDocumentId = readyDetail?.document.id ?? null;

  useEffect(() => {
    if (!isOpen) {
      setRedactingVersion(null);
      setHoldingRecordId(null);
    }
  }, [isOpen]);

  useEffect(() => {
    setRedactingVersion(null);
    setHoldingRecordId(null);
  }, [readyDocumentId]);

  const title = readyDetail ? readyDetail.document.title : isOpen ? "Document" : lastTitle.current;
  const subtitle = readyDetail ? "Document" : undefined;
  const footer = readyDetail && isStorageSetUp ? (
    <Button
      label="Upload new version"
      variant="primary"
      onClick={() => onNewVersion(readyDetail.document.id, readyDetail.document.title)}
    />
  ) : undefined;

  const peekVisible = isOpen && redactingVersion === null && holdingRecordId === null;

  return (
    <>
      <InfoDrawer title={title} subtitle={subtitle} isOpen={peekVisible} onClose={onClose} footer={footer}>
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
            access={access}
            detail={detail.value}
            stale={detail.stale}
            loadedAt={detail.loadedAt}
            isStorageSetUp={isStorageSetUp}
            isRetrying={isRetrying}
            isLoadingMoreVersions={isLoadingMoreVersions}
            onRetry={onRetry}
            onLoadMoreVersions={onLoadMoreVersions}
            onPlaceHold={(recordId) => setHoldingRecordId(recordId)}
            onCreateRedaction={(version) => setRedactingVersion(version)}
          />
        )}
      </InfoDrawer>
      {access && readyDetail && (
        <CreateDocumentRedactionDrawer
          isOpen={isOpen && redactingVersion !== null}
          access={access}
          documentId={readyDetail.document.id}
          documentTitle={readyDetail.document.title}
          version={redactingVersion}
          limits={limits}
          onClose={() => setRedactingVersion(null)}
          onCreated={() => setRedactingVersion(null)}
          onAccessChange={onAccessChange}
        />
      )}
      {access && isOpen && holdingRecordId !== null && (
        <PlaceLegalHoldDrawer
          open={isOpen && holdingRecordId !== null}
          onClose={() => setHoldingRecordId(null)}
          access={access}
          defaultEvidenceClass="uploaded_documents"
          defaultRecordId={holdingRecordId}
          onPlaced={() => setHoldingRecordId(null)}
        />
      )}
    </>
  );
}
