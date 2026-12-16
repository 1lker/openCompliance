import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { useInfiniteQuery } from "@tanstack/react-query";
import { Fragment, useEffect, useRef, useState, type RefObject } from "react";
import type { WorkspaceAccess } from "../api";
import { useInfinitePageNumber } from "../data/useInfinitePageNumber";
import { PlaceLegalHoldDrawer } from "../evidence-retention/PlaceLegalHoldDrawer";
import { useRecordRetentionStatus } from "../evidence-retention/queries";
import { KEPT_INDEFINITELY } from "../evidence-retention/types";
import { RetentionScopeError } from "../evidence-retention/transport";
import { MemberPerson } from "../people/useMemberPeople";
import { personInSentence } from "../program-scope/ScopeRecords";
import type { ApiError } from "../shared/apiError";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { Identifier } from "../ui/Identifier";
import { Actions, ContentStack, Facts, InlineFacts, ListRow, PageFailure, RecordPages, Rows, TruncatedMachineValue } from "../ui/layout";
import { focusAfterClosingModals } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { PeekSkeleton, RegionSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import { meets, reachesSection } from "../workspace-session/capabilities";
import { canPinDocumentToControl } from "./controlPinning";
import { CreateDocumentRedactionDrawer } from "./CreateDocumentRedactionDrawer";
import { retentionHolderHref } from "./holderLinks";
import { PinToControlDrawer } from "./PinToControlDrawer";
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
  onAccessChange,
}: {
  access?: WorkspaceAccess;
  documentId: string;
  version: DocumentVersion;
  isStorageSetUp: boolean;
  canReadRetention: boolean;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const recordId = `${documentId}:v${version.version}`;
  const retentionStatus = useRecordRetentionStatus(
    canReadRetention && access ? access : null,
    "uploaded_documents",
    canReadRetention ? recordId : null,
    onAccessChange,
  );
  const tombstonedAt = retentionStatus.data?.tombstonedAt ?? version.tombstonedAt ?? null;
  const retentionDueAt = retentionStatus.data?.retentionDueAt ?? version.retentionDueAt ?? null;
  const blockers = retentionStatus.data?.blockers ?? [];
  const hasLegalHold = blockers.some((blocker) => blocker.kind === "legal_hold");
  const isTombstoned = tombstonedAt !== null || version.fileName === "[deleted]";
  const showRetentionLine = !isTombstoned && (
    retentionDueAt !== null || blockers.length > 0 || (canReadRetention && retentionStatus.isSuccess)
  );
  const holderSummary = blockers.length > 0
    ? (
      <Fragment key="holders">
        {t("evidence.heldBy")}{" "}
        {blockers.map((blocker, index) => {
          const href = retentionHolderHref(blocker, access);
          return (
            <Fragment key={`${blocker.kind}:${blocker.id}`}>
              {index > 0 ? ", " : null}
              {href ? <Link href={href} type="inherit">{blocker.label}</Link> : blocker.label}
              {blocker.reason ? ` — ${blocker.reason}` : ""}
            </Fragment>
          );
        })}
      </Fragment>
    )
    : false;
  const canDownload = !isTombstoned && isStorageSetUp;

  return (
    <ListRow
      title={t("evidence.version", { version: version.version })}
      status={isTombstoned
        ? <LifecycleText kind="retention" state="tombstoned" />
        : hasLegalHold
          ? <LifecycleText kind="retention" state="active_hold" />
          : undefined}
      body={(
        <>
          <InlineFacts
            items={[
              !isTombstoned && <bdi key="file">{version.fileName}</bdi>,
              !isTombstoned && formatBytes(version.sizeBytes),
              <Fragment key="uploader">
                {t("evidence.uploadedBy")} <bdi>{personInSentence(version.uploadedBy ?? version.uploadedByMemberId)}</bdi>
                <ThroughApiToken name={version.uploadedThrough} />
              </Fragment>,
              <DateText key="uploadedAt" value={version.uploadedAt} withTime />,
              isTombstoned && t("evidence.deletedUnderRetention"),
              !isTombstoned && !isStorageSetUp && t("evidence.downloadNotAvailable"),
            ]}
          />
          {showRetentionLine && (
            <InlineFacts
              items={[
                retentionDueAt
                  ? <Fragment key="due">{t("evidence.retentionDue")} <DateText value={retentionDueAt} withTime /></Fragment>
                  : KEPT_INDEFINITELY,
                holderSummary,
              ]}
            />
          )}
        </>
      )}
      menu={canDownload ? (
        <Link
          href={downloadHref(documentId, version.version)}
          download
          aria-label={t("evidence.downloadVersion", { version: version.version })}
          onClick={(event) => event.stopPropagation()}
        >
          {t("evidence.download")}
        </Link>
      ) : undefined}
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
  const { t } = useTranslation("evidence-connectors");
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

  const pages = useInfinitePageNumber(query);
  const redactions = pages.shown?.redactions ?? [];

  if (query.isPending) {
    return <RegionSkeleton label={t("evidence.loadingRedactedCopiesOfVersion", { version: version.version })} rows={2} />;
  }

  if (query.isError && redactions.length === 0) {
    return (
      <PageFailure
        kind="load"
        title={t("evidence.couldNotLoadRedactedCopiesOfVersion", { version: version.version })}
        description={t("evidence.tryLoadingRedactedCopiesAgain")}
        onRetry={() => void query.refetch()}
      />
    );
  }

  if (redactions.length === 0) return null;

  return (
    <ContentStack>
      <Rows aria-label={t("evidence.redactedCopiesOfVersion", { version: version.version })}>
        {redactions.map((redaction) => (
          <ListRow
            key={redaction.id}
            title={t("evidence.version", { version: version.version })}
            body={(
              <>
                <InlineFacts
                  items={[
                    redaction.redactedFileName ? <bdi key="name">{redaction.redactedFileName}</bdi> : false,
                    <TruncatedMachineValue key="redacted" value={redaction.redactedDigest} as="span" />,
                    t("evidence.redactedFields", { value: redaction.redactedFields.join(", ") }),
                    <DateText key="created" value={redaction.createdAt} withTime />,
                  ]}
                />
                <Text color="secondary">{t("evidence.reasonLabel")} {redaction.reason}</Text>
              </>
            )}
            menu={isStorageSetUp ? (
              <Link
                href={redactionDownloadHref(documentId, version.version, redaction.id)}
                download
                aria-label={t("evidence.downloadRedactedCopyOfVersion", { version: version.version })}
                onClick={(event) => event.stopPropagation()}
              >
                {t("evidence.download")}
              </Link>
            ) : undefined}
          />
        ))}
      </Rows>
      <RecordPages label={t("evidence.redactedCopyPagesOfVersion", { version: version.version })} page={pages.page} hasMore={pages.hasMore}
        pageSize={REGISTER_PAGE_SIZE} itemCount={redactions.length}
        isDisabled={query.isFetching} onChange={pages.goTo}
        failure={pages.pageFailed
          ? { title: t("evidence.couldNotLoadThisPageOfRedacted", { version: version.version }), onRetry: pages.retry, isRetrying: query.isFetching }
          : undefined} />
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
  onCreateRedaction,
  createRedactionButtonRef,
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
  onCreateRedaction: (version: DocumentVersion) => void;
  createRedactionButtonRef: RefObject<HTMLButtonElement | null>;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const { document } = detail;
  const notDemo = access !== undefined && access.workspaceId !== "demo";
  const canReadRetention = notDemo && reachesSection(access, "recordRetentionStatus");
  const canReadRedactions = notDemo && meets(access, "contribution:own_controls");
  const canCreateRedaction = notDemo && meets(access, "program_management:workspace");
  const nonTombstonedVersions = detail.versions.filter((version) => !version.tombstonedAt && version.fileName !== "[deleted]");
  const defaultTargetVersion = nonTombstonedVersions[0] ?? null;

  return (
    <>
      {stale && (
        <PageFailure
          kind="refresh"
          headingLevel={3}
          title={t("evidence.documentCouldNotBeRefreshed")}
          loadedAt={loadedAt || undefined}
          isRetrying={isRetrying}
          onRetry={onRetry}
        />
      )}
      <PeekBlock>
        <Facts placement="peek">
          <MetadataListItem label={t("evidence.owner")}>
            <MemberPerson person={document.owner} />
          </MetadataListItem>
          <MetadataListItem label={t("evidence.classification")}>
            <Text>{classificationLabels[document.classification]}</Text>
          </MetadataListItem>
          <MetadataListItem label={t("evidence.lastUploaded")}>
            <Text><DateText value={document.currentVersion.uploadedAt} withTime /></Text>
          </MetadataListItem>
        </Facts>
      </PeekBlock>
      <PeekBlock title={t("evidence.versions")}>
        <Rows aria-label={t("evidence.versions")}>
          {detail.versions.map((version) => (
            <DocumentVersionRow
              key={version.version}
              access={access}
              documentId={document.id}
              version={version}
              isStorageSetUp={isStorageSetUp}
              canReadRetention={canReadRetention}
              onAccessChange={onAccessChange}
            />
          ))}
        </Rows>
        {detail.nextBefore !== null && (
          <Actions stretchBelow="narrow">
            <Button label={t("evidence.showMore")} variant="secondary" isLoading={isLoadingMoreVersions} onClick={onLoadMoreVersions} />
          </Actions>
        )}
      </PeekBlock>
      {access && canReadRedactions && (
        <PeekBlock
          title={t("evidence.redactedCopies")}
          actions={canCreateRedaction && isStorageSetUp && defaultTargetVersion ? (
            <Button
              ref={createRedactionButtonRef}
              label={t("evidence.createRedactedCopy")}
              variant="secondary"
              onClick={(event) => {
                event.currentTarget.focus();
                onCreateRedaction(defaultTargetVersion);
              }}
            />
          ) : undefined}
        >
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
        </PeekBlock>
      )}
      <PeekBlock title={t("evidence.details")}>
        <Facts placement="peek">
          {detail.versions.map((version) => (
            <MetadataListItem key={version.version} label={t("evidence.versionFingerprint", { version: version.version })}>
              <Identifier value={version.digest} label={t("evidence.versionFingerprintLabel", { version: version.version })} />
            </MetadataListItem>
          ))}
        </Facts>
      </PeekBlock>
    </>
  );
}

/**
 * Light-record peek for one evidence document (DESIGN.md 1.2 & 1.3): facts in one MetadataList,
 * three-layer version rows without ID chips, redacted copy links, and version fingerprints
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
  updateDocumentTitle = true,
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
  /** Sets the browser tab title to the open document. Pass `false` when peeking over another record page. */
  updateDocumentTitle?: boolean;
  onClose: () => void;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation?: boolean;
  onRetry: () => void;
  onLoadMoreVersions: () => void;
  onNewVersion?: (documentId: string, title: string) => void;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const lastTitle = useRef(t("evidence.document"));
  const lastChildActionRef = useRef<"redaction" | "hold" | "pin" | null>(null);
  const createRedactionButtonRef = useRef<HTMLButtonElement | null>(null);
  const placeHoldButtonRef = useRef<HTMLButtonElement | null>(null);
  const pinToControlButtonRef = useRef<HTMLButtonElement | null>(null);
  const hadChildOpenRef = useRef(false);
  const [redactingVersion, setRedactingVersion] = useState<DocumentVersion | null>(null);
  const [holdingRecordId, setHoldingRecordId] = useState<string | null>(null);
  const [pinningToControl, setPinningToControl] = useState(false);

  if (detail.kind === "ready") lastTitle.current = detail.value.document.title;
  useRecordTitle(updateDocumentTitle && detail.kind === "ready" ? detail.value.document.title : undefined);

  const readyDetail = detail.kind === "ready" ? detail.value : null;
  const readyDocumentId = readyDetail?.document.id ?? null;
  const notDemo = access !== undefined && access.workspaceId !== "demo";
  const canPlaceLegalHold = notDemo && reachesSection(access, "manageLegalHolds");
  const canPinToControl = canPinDocumentToControl(access);
  const nonTombstonedVersions = readyDetail
    ? readyDetail.versions.filter((version) => !version.tombstonedAt && version.fileName !== "[deleted]")
    : [];
  const defaultHoldTarget = nonTombstonedVersions[0] ?? null;
  const holdVersionOptions = readyDetail
    ? nonTombstonedVersions.map((version) => ({
        value: `${readyDetail.document.id}:v${version.version}`,
        label: t("evidence.versionV", { version: version.version, id: readyDetail.document.id, versionOther: version.version, fileName: version.fileName }),
      }))
    : undefined;
  const hasChildOpen = redactingVersion !== null || holdingRecordId !== null || pinningToControl;

  useEffect(() => {
    if (!isOpen) {
      setRedactingVersion(null);
      setHoldingRecordId(null);
      setPinningToControl(false);
      lastChildActionRef.current = null;
    }
  }, [isOpen]);

  useEffect(() => {
    setRedactingVersion(null);
    setHoldingRecordId(null);
    setPinningToControl(false);
    lastChildActionRef.current = null;
  }, [readyDocumentId]);

  useEffect(() => {
    const returnedFromChild = hadChildOpenRef.current && !hasChildOpen && isOpen;
    hadChildOpenRef.current = hasChildOpen;
    if (!returnedFromChild) return;
    const action = lastChildActionRef.current;
    lastChildActionRef.current = null;
    return focusAfterClosingModals(() => (
      action === "redaction"
        ? createRedactionButtonRef.current
        : action === "hold"
          ? placeHoldButtonRef.current
          : action === "pin"
            ? pinToControlButtonRef.current
            : null
    ));
  }, [hasChildOpen, isOpen]);

  const title = readyDetail ? readyDetail.document.title : isOpen ? t("evidence.document") : lastTitle.current;
  const peekVisible = isOpen && !hasChildOpen;
  const headerEndContent = readyDetail && peekVisible && canPlaceLegalHold && defaultHoldTarget ? (
    <MoreMenu
      ref={placeHoldButtonRef}
      label={t("evidence.moreDocumentActions")}
      alignment="end"
      items={[
        {
          label: t("evidence.placeLegalHold"),
          onClick: () => {
            lastChildActionRef.current = "hold";
            setHoldingRecordId(`${readyDetail.document.id}:v${defaultHoldTarget.version}`);
          },
        },
      ]}
    />
  ) : undefined;
  const showPinAction = canPinToControl && defaultHoldTarget !== null;
  const showUploadAction = isStorageSetUp && Boolean(onNewVersion);
  const footer = readyDetail && (showPinAction || showUploadAction) ? (
    <Actions>
      {showPinAction && (
        <Button
          ref={pinToControlButtonRef}
          label={t("evidence.pinToControl")}
          variant="secondary"
          onClick={(event) => {
            event.currentTarget.focus();
            lastChildActionRef.current = "pin";
            setPinningToControl(true);
          }}
        />
      )}
      {showUploadAction && onNewVersion && (
        <Button
          label={t("evidence.uploadNewVersion")}
          variant="primary"
          onClick={(event) => {
            event.currentTarget.focus();
            onNewVersion(readyDetail.document.id, readyDetail.document.title);
          }}
        />
      )}
    </Actions>
  ) : undefined;

  return (
    <>
      <PeekPanel
        title={title}
        isOpen={peekVisible}
        focusKey={focusKey}
        onClose={onClose}
        onPrevious={onPrevious}
        onNext={onNext}
        hasNavigation={hasNavigation}
        headerEndContent={headerEndContent}
        footer={footer}
      >
        {detail.kind === "loading" && <PeekSkeleton label={t("evidence.loadingDocument")} />}
        {detail.kind === "denied" && (
          <PageFailure
            kind="denied"
            headingLevel={3}
            title={t("evidence.documentUnavailable")}
            description={t("evidence.yourRoleInThisWorkspaceDoesNot")}
          />
        )}
        {detail.kind === "missing" && (
          <EmptyState
            isCompact
            headingLevel={3}
            title={t("evidence.documentNotFound")}
            description={t("evidence.thisDocumentMayHaveBeenRemovedOr")}
          />
        )}
        {detail.kind === "error" && (
          <PageFailure
            kind="load"
            headingLevel={3}
            title={t("evidence.couldNotLoadThisDocument")}
            description={t("evidence.tryAgain")}
            onRetry={onRetry}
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
            onCreateRedaction={(version) => {
              lastChildActionRef.current = "redaction";
              setRedactingVersion(version);
            }}
            createRedactionButtonRef={createRedactionButtonRef}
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
      {access && readyDetail && canPinToControl && (
        <PinToControlDrawer
          isOpen={isOpen && pinningToControl}
          access={access}
          documentId={readyDetail.document.id}
          documentTitle={readyDetail.document.title}
          versions={nonTombstonedVersions}
          defaultVersion={defaultHoldTarget}
          hasMoreVersions={readyDetail.nextBefore !== null}
          isLoadingMoreVersions={isLoadingMoreVersions}
          onLoadMoreVersions={onLoadMoreVersions}
          onClose={() => setPinningToControl(false)}
          onPinned={() => setPinningToControl(false)}
          onAccessChange={onAccessChange}
        />
      )}
    </>
  );
}
