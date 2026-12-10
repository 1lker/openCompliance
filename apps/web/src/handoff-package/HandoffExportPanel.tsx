import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useMemo } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { buildHandoffRecordTitles, restrictedExportClassLabel } from "../audit-engagements/helpers";
import type { AuditEngagementDetail, MissingRedaction, RestrictedExportClass } from "../audit-engagements/types";
import { formatBytes } from "../evidence-documents/transport";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Fingerprint } from "../ui/Fingerprint";
import { Identifier } from "../ui/Identifier";
import { Actions, Facts, InlineRow, PageFailure, Rows, TightStack } from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import { truncateMiddle } from "../ui/truncate";
import {
  formatWithheldDetail,
  summarizeHandoffContents,
  useHandoffPreviewDetail,
} from "./handoffPreview";
import type { EngagementStateAtExport, HandoffExport } from "./transport";
import { useHandoffExports } from "./useHandoffExports";

const TITLE = "Export handoff package";

function formatMissingRedaction(
  item: MissingRedaction,
  recordTitles?: ReadonlyMap<string, string>,
): string {
  const title = recordTitles?.get(`${item.targetKind}:${item.recordId}`);
  if (title) return title;
  const shortId = truncateMiddle(item.recordId);
  if (item.targetKind === "document_version") return `Document ${shortId}`;
  if (item.targetKind === "check_receipt") return `Check ${shortId}`;
  return `${item.targetKind} ${shortId}`;
}

function ExportRow({ item }: { item: HandoffExport }) {
  return (
    <ListItem
      label={(
        <InlineRow>
          <Person person={item.exportedBy} />
          <Text color="secondary"><DateText value={item.exportedAt} withTime /></Text>
        </InlineRow>
      )}
      description={(
        <TightStack>
          <LifecycleText kind="engagement_at_export" state={item.engagementState as EngagementStateAtExport} />
          <InlineRow>
            <Text type="supporting">Manifest digest</Text>
            <Identifier value={item.packageDigest} label="manifest digest" />
            <Text type="supporting">· {formatBytes(item.packageSize)}</Text>
          </InlineRow>
        </TightStack>
      )}
    />
  );
}

/**
 * The engagement's handoff package: what it holds, the key that signs it, the export action and
 * every package exported so far.
 */
export function HandoffExportPanel({
  access,
  engagementId,
  detail,
  restrictedExportClasses,
  recordTitles,
  isOpen,
  onClose,
  onMissing,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  engagementId: string;
  detail?: AuditEngagementDetail;
  restrictedExportClasses?: readonly RestrictedExportClass[];
  recordTitles?: ReadonlyMap<string, string>;
  isOpen: boolean;
  onClose: () => void;
  onMissing: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const toast = useActionToast();
  const {
    history, loadedAt, status, busy, error, missingRedactions, loadingMore, retrying, retry, loadMore, exportPackage,
  } = useHandoffExports({
    access,
    engagementId,
    isOpen,
    onExported: () => toast.done("Package exported"),
    onMissing,
    onAuthFailure,
  });
  const previewState = useHandoffPreviewDetail({
    access,
    engagementId,
    isOpen,
    propDetail: detail,
    onMissing,
    onAuthFailure,
  });
  const effectiveDetail = previewState.detail;
  const preview = useMemo(
    () => (effectiveDetail ? summarizeHandoffContents(effectiveDetail) : null),
    [effectiveDetail],
  );
  const withheldDetail = preview ? formatWithheldDetail(preview.withheldBreakdown) : null;

  const notSetUp = history?.signingConfigured === false;
  const restricted = restrictedExportClasses ?? effectiveDetail?.engagement.restrictedExportClasses ?? [];
  const effectiveTitles = useMemo(
    () => recordTitles ?? (effectiveDetail
      ? buildHandoffRecordTitles(effectiveDetail.selections, effectiveDetail.documentVersions ?? [])
      : undefined),
    [effectiveDetail, recordTitles],
  );

  return (
    <InfoDrawer
      title={TITLE}
      subtitle="Signed archive for offline verification."
      isOpen={isOpen}
      onClose={onClose}
      isBusy={busy}
      footer={notSetUp ? undefined : (
        <Button
          label="Export package"
          variant="primary"
          isLoading={busy}
          isDisabled={busy || !history || !effectiveDetail}
          onClick={() => void exportPackage()}
        />
      )}
    >
      {error && (
        <Banner
          status="error"
          role="alert"
          title={error}
          description={missingRedactions.length > 0
            ? `Prepare redacted derivatives for these records before exporting: ${missingRedactions.map((item) => formatMissingRedaction(item, effectiveTitles)).join(", ")}.`
            : undefined}
          collapsible={false}
        />
      )}
      {notSetUp && (
        <NotSetUp
          capability="Audit handoff signing"
          consequence="No package can be exported until signing is set up."
          access={access}
          headingLevel={3}
          inSetupCheck={false}
          onSetupCheckAdvice="The administrator of the server that runs Open Compliance gives the server a readable encryption secret file and restarts it."
        />
      )}
      <PeekBlock title="What the package holds">
        {previewState.isLoading && (
          <RegionSkeleton label="Loading package contents" rows={3} />
        )}
        {previewState.isError && (
          <PageFailure
            kind="load"
            title="Package contents could not be loaded"
            isRetrying={previewState.isRetrying}
            onRetry={previewState.retry}
          />
        )}
        {preview && (
          <>
            {preview.items.length > 0 ? (
              <Rows kind="log" aria-label="Package contents">
                {preview.items.map((item) => (
                  <ListItem
                    key={item.key}
                    label={item.label}
                    endContent={(
                      <Text type="supporting" color="secondary" hasTabularNumbers>
                        {item.count}
                      </Text>
                    )}
                  />
                ))}
              </Rows>
            ) : preview.withheldCount > 0 ? (
              <Text color="secondary">No active records will be included.</Text>
            ) : (
              <Text color="secondary">No records selected.</Text>
            )}
            <Facts placement="peek" aria-label="Redacted and withheld records">
              <MetadataListItem label="Redacted">
                <Text hasTabularNumbers>{preview.redactedCount}</Text>
              </MetadataListItem>
              <MetadataListItem label="Withheld">
                <Text hasTabularNumbers>
                  {preview.withheldCount}
                  {withheldDetail ? ` (${withheldDetail})` : ""}
                </Text>
              </MetadataListItem>
            </Facts>
            {preview.withheldBreakdown.awaitingRedaction > 0 && (
              <Text color="secondary">
                Prepare redacted copies for records awaiting redaction before exporting.
              </Text>
            )}
            <Text color="secondary">
              It records what the audit team was shown. It contains no certification decision and no audit opinion.
            </Text>
          </>
        )}
      </PeekBlock>
      {restricted.length > 0 && (
        <PeekBlock title="Restricted export">
          <Text>{restricted.map(restrictedExportClassLabel).join(", ")}</Text>
          <Text color="secondary">Redacted derivatives only.</Text>
        </PeekBlock>
      )}
      {!notSetUp && (
        <PeekBlock title="Signing key">
          {status === "loading" && !history && <RegionSkeleton label="Loading signing key" rows={1} />}
          {history?.signingFingerprint && (
            <>
              <TightStack>
                <Text type="supporting">Fingerprint</Text>
                <Fingerprint value={history.signingFingerprint} label="signing key fingerprint" />
              </TightStack>
              <Text color="secondary">
                Share this fingerprint separately for offline verification.
              </Text>
            </>
          )}
          {history && !history.signingFingerprint && (
            <Text color="secondary">The first export creates this workspace's signing key.</Text>
          )}
        </PeekBlock>
      )}
      {!(notSetUp && history && history.exports.length === 0 && status !== "error") && (
        <PeekBlock title="Past exports">
          {status === "loading" && !history && <RegionSkeleton label="Loading past exports" rows={2} />}
          {status === "error" && history && (
            <PageFailure
              kind="refresh"
              title="Past exports could not be refreshed"
              loadedAt={loadedAt ?? undefined}
              isRetrying={retrying || loadingMore}
              onRetry={() => void retry()}
            />
          )}
          {status === "error" && !history && (
            <PageFailure
              kind="load"
              title="Past exports could not be loaded"
              isRetrying={retrying}
              onRetry={() => void retry()}
            />
          )}
          {history && history.exports.length === 0 && (
            <EmptyState
              isCompact
              title="No package exported yet"
              description="Exports appear here with their digest and size."
            />
          )}
          {history && history.exports.length > 0 && (
            <Rows aria-label="Past exports">
              {history.exports.map((item) => <ExportRow key={item.id} item={item} />)}
            </Rows>
          )}
          {history?.nextAfter && (
            <Actions>
              <Button
                label="Show older exports"
                variant="ghost"
                isLoading={loadingMore}
                isDisabled={retrying}
                onClick={() => void loadMore()}
              />
            </Actions>
          )}
        </PeekBlock>
      )}
    </InfoDrawer>
  );
}
