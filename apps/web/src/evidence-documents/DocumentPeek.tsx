import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useInfiniteQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState, type RefObject } from "react";
import type { WorkspaceAccess } from "../api";
import { PlaceLegalHoldDrawer } from "../evidence-retention/PlaceLegalHoldDrawer";
import { useRecordRetentionStatus } from "../evidence-retention/queries";
import { RetentionScopeError } from "../evidence-retention/transport";
import { formatHolders } from "../evidence-retention/types";
import { MemberPerson } from "../people/useMemberPeople";
import { personInSentence } from "../program-scope/ScopeRecords";
import type { ApiError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { Identifier } from "../ui/Identifier";
import { Actions, ContentStack, Facts, InlineRow, Rows, TightStack } from "../ui/layout";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { PeekSkeleton, RegionSkeleton } from "../ui/states/PageSkeleton";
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

function DocumentVersionRow({
  access,
  documentId,
  version,
  isStorageSetUp,
  canReadRetention,
}: {
  access?: WorkspaceAccess;
  documentId: string;
  version: DocumentVersion;
  isStorageSetUp: boolean;
  canReadRetention: boolean;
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
      endContent={isTombstoned ? (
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
    />
  );
}

function DocumentVersionRedactions({
  access,
  documentId,
  version,
  isStorageSetUp,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  documentId: string;
  version: DocumentVersion;
  isStorageSetUp: boolean;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const query = useInfiniteQuery({
    queryKey: documentRedactionKeys.version(access, documentId, version.version),
    queryFn: ({ pageParam, signal }) =>
      readDocumentVersionRedactions(access, documentId, version.version, signal, pageParam),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextBefore,
  });

  useEffect(() => {
    if (query.error instanceof RetentionScopeError) {
      onAccessChange?.();
    }
  }, [query.error, onAccessChange]);

  const redactions = query.data?.pages.flatMap((page) => page.redactions) ?? [];

  if (query.isPending) {
    return <RegionSkeleton label={`Loading redacted derivatives for version ${version.version}`} rows={2} />;
  }

  if (query.isError && redactions.length === 0) {
    return (
      <Banner
        status="error"
        role="alert"
        collapsible={false}
        title={`Could not load redacted derivatives for version ${version.version}`}
        description="Try loading redacted derivatives again."
        endContent={<Button label="Retry" variant="secondary" onClick={() => void query.refetch()} />}
      />
    );
  }

  if (redactions.length === 0) return null;

  return (
    <ContentStack>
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
      {query.isFetchNextPageError && (
        <Banner
          status="error"
          role="alert"
          collapsible={false}
          title={`Could not load more redacted derivatives for version ${version.version}`}
          description="Try loading older redacted derivatives again."
          endContent={<Button label="Retry" variant="secondary" onClick={() => void query.fetchNextPage()} />}
        />
      )}
      {query.hasNextPage && (
        <Actions stretchBelow="narrow">
          <Button
            label={`Load more for version ${version.version}`}
            variant="secondary"
            isLoading={query.isFetchingNextPage}
            onClick={() => void query.fetchNextPage()}
          />
        </Actions>
      )}
    </ContentStack>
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
  createRedactionButtonRef,
  placeHoldButtonRef,
  onAccessChange,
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
  createRedactionButtonRef: RefObject<HTMLButtonElement | null>;
  placeHoldButtonRef: RefObject<HTMLButtonElement | null>;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const { document } = detail;
  const notDemo = access !== undefined && access.workspaceId !== "demo";
  const canReadRetention = notDemo && reachesSection(access, "recordRetentionStatus");
  const canPlaceLegalHold = notDemo && reachesSection(access, "manageLegalHolds");
  const canReadRedactions = notDemo && meets(access, "contribution:own_controls");
  const canCreateRedaction = notDemo && meets(access, "program_management:workspace");
  const nonTombstonedVersions = detail.versions.filter((version) => !version.tombstonedAt);
  const defaultTargetVersion = nonTombstonedVersions[0] ?? null;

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
          actions={canCreateRedaction && isStorageSetUp && defaultTargetVersion ? (
            <Button
              ref={createRedactionButtonRef}
              label="Create redacted copy"
              variant="secondary"
              onClick={(event) => {
                event.currentTarget.focus();
                onCreateRedaction(defaultTargetVersion);
              }}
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
                onAccessChange={onAccessChange}
              />
            ))}
            <Text color="secondary">
              Redacted copies carry their own SHA-256 digest and reference the unchanged original digest.
            </Text>
          </ContentStack>
        </PeekBlock>
      )}
      <PeekBlock
        title="Details"
        actions={canPlaceLegalHold && defaultTargetVersion ? (
          <Button
            ref={placeHoldButtonRef}
            label="Place legal hold"
            variant="secondary"
            onClick={(event) => {
              event.currentTarget.focus();
              onPlaceHold(`${document.id}:v${defaultTargetVersion.version}`);
            }}
          />
        ) : undefined}
      >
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
  onAccessChange,
}: {
  access?: WorkspaceAccess;
  limits?: DocumentLimits | null;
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
  onAccessChange?: (error?: ApiError) => void;
}) {
  const lastTitle = useRef("Document");
  const lastChildActionRef = useRef<"redaction" | "hold" | null>(null);
  const createRedactionButtonRef = useRef<HTMLButtonElement | null>(null);
  const placeHoldButtonRef = useRef<HTMLButtonElement | null>(null);
  const hadChildOpenRef = useRef(false);
  const [redactingVersion, setRedactingVersion] = useState<DocumentVersion | null>(null);
  const [holdingRecordId, setHoldingRecordId] = useState<string | null>(null);

  if (detail.kind === "ready") lastTitle.current = detail.value.document.title;
  useRecordTitle(detail.kind === "ready" ? detail.value.document.title : undefined);

  const readyDetail = detail.kind === "ready" ? detail.value : null;
  const readyDocumentId = readyDetail?.document.id ?? null;
  const nonTombstonedVersions = readyDetail
    ? readyDetail.versions.filter((version) => !version.tombstonedAt)
    : [];
  const holdVersionOptions = readyDetail
    ? nonTombstonedVersions.map((version) => ({
        value: `${readyDetail.document.id}:v${version.version}`,
        label: `Version ${version.version} (${readyDetail.document.id}:v${version.version}) — ${version.fileName}`,
      }))
    : undefined;
  const hasChildOpen = redactingVersion !== null || holdingRecordId !== null;

  useEffect(() => {
    if (!isOpen) {
      setRedactingVersion(null);
      setHoldingRecordId(null);
      lastChildActionRef.current = null;
    }
  }, [isOpen]);

  useEffect(() => {
    setRedactingVersion(null);
    setHoldingRecordId(null);
    lastChildActionRef.current = null;
  }, [readyDocumentId]);

  useEffect(() => {
    const returnedFromChild = hadChildOpenRef.current && !hasChildOpen && isOpen;
    hadChildOpenRef.current = hasChildOpen;
    if (!returnedFromChild) return;
    const action = lastChildActionRef.current;
    lastChildActionRef.current = null;
    const frame = requestAnimationFrame(() => {
      if (document.querySelector('dialog[aria-modal="true"][open]')) return;
      const target = action === "redaction"
        ? createRedactionButtonRef.current
        : action === "hold"
          ? placeHoldButtonRef.current
          : null;
      if (target?.isConnected) {
        target.focus({ preventScroll: true });
      }
    });
    return () => cancelAnimationFrame(frame);
  }, [hasChildOpen, isOpen]);

  const title = readyDetail ? readyDetail.document.title : isOpen ? "Document" : lastTitle.current;
  const subtitle = readyDetail ? "Document" : undefined;
  const footer = readyDetail && isStorageSetUp ? (
    <Button
      label="Upload new version"
      variant="primary"
      onClick={(event) => {
        event.currentTarget.focus();
        onNewVersion(readyDetail.document.id, readyDetail.document.title);
      }}
    />
  ) : undefined;

  const peekVisible = isOpen && !hasChildOpen;

  return (
    <>
      <PeekPanel
        title={title}
        subtitle={subtitle}
        isOpen={peekVisible}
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
            access={access}
            detail={detail.value}
            stale={detail.stale}
            loadedAt={detail.loadedAt}
            isStorageSetUp={isStorageSetUp}
            isRetrying={isRetrying}
            isLoadingMoreVersions={isLoadingMoreVersions}
            onRetry={onRetry}
            onLoadMoreVersions={onLoadMoreVersions}
            onPlaceHold={(recordId) => {
              lastChildActionRef.current = "hold";
              setHoldingRecordId(recordId);
            }}
            onCreateRedaction={(version) => {
              lastChildActionRef.current = "redaction";
              setRedactingVersion(version);
            }}
            createRedactionButtonRef={createRedactionButtonRef}
            placeHoldButtonRef={placeHoldButtonRef}
            onAccessChange={onAccessChange}
          />
        )}
      </PeekPanel>
      {access && readyDetail && (
        <CreateDocumentRedactionDrawer
          isOpen={isOpen && redactingVersion !== null}
          access={access}
          documentId={readyDetail.document.id}
          documentTitle={readyDetail.document.title}
          version={redactingVersion}
          versions={nonTombstonedVersions}
          limits={limits}
          onClose={() => setRedactingVersion(null)}
          onCreated={() => setRedactingVersion(null)}
          onAccessChange={onAccessChange}
        />
      )}
      {access && readyDetail && (
        <PlaceLegalHoldDrawer
          open={isOpen && holdingRecordId !== null}
          onClose={() => setHoldingRecordId(null)}
          access={access}
          defaultEvidenceClass="uploaded_documents"
          defaultRecordId={holdingRecordId ?? undefined}
          recordOptions={holdVersionOptions}
          onPlaced={() => setHoldingRecordId(null)}
          onAccessChange={onAccessChange}
        />
      )}
    </>
  );
}
