import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useEffect, useMemo } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { restrictedExportClassLabel } from "../audit-engagements/helpers";
import { OPINION_NOTICE } from "../audit-engagements/opinionNotice";
import type { MissingRedaction, RestrictedExportClass } from "../audit-engagements/types";
import { formatBytes } from "../evidence-documents/transport";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Fingerprint } from "../ui/Fingerprint";
import { Identifier } from "../ui/Identifier";
import { Actions, EmptyState, InlineRow, PageFailure, Rows, TightStack } from "../ui/layout";
import { ServerCapabilityNotSetUp } from "../server-setup/ServerCapabilityNotSetUp";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import { truncateMiddle } from "../ui/truncate";
import type {
  EngagementStateAtExport,
  HandoffExport,
  HandoffPreviewOmitted,
  HandoffPreviewSections,
} from "./transport";
import { useHandoffExports } from "./useHandoffExports";
import { useHandoffPreview } from "./useHandoffPreview";

const TITLE = "Export handoff package";

const PREVIEW_SECTION_LABELS: readonly { key: keyof HandoffPreviewSections; label: string }[] = [
  { key: "checks", label: "Checks" },
  { key: "reports", label: "External reports" },
  { key: "documentVersions", label: "Document versions" },
  { key: "controls", label: "Controls" },
  { key: "manualEvidence", label: "Manual evidence" },
  { key: "prowlerEvidence", label: "Prowler evidence" },
  { key: "policies", label: "Policy versions" },
  { key: "policyRosters", label: "Policy rosters" },
  { key: "risks", label: "Risks" },
  { key: "riskSnapshots", label: "Risk snapshots" },
  { key: "iso27001Soa", label: "ISO 27001 Statement of Applicability" },
  { key: "applicabilityStatement", label: "Applicability statement" },
  { key: "githubWindowSample", label: "GitHub collection window" },
  { key: "githubRepositories", label: "GitHub repositories" },
  { key: "populations", label: "Populations" },
  { key: "populationSamples", label: "Sampled rows" },
  { key: "requests", label: "Audit requests" },
  { key: "internalAudits", label: "Internal audits" },
  { key: "managementReviews", label: "Management reviews" },
  { key: "nonconformities", label: "Corrective actions" },
  { key: "scopeEntries", label: "Program scope" },
  { key: "feedback", label: "Dispositions and follow-ups" },
  { key: "auditTeam", label: "Audit team" },
];

function formatOmittedDetail(omitted: HandoffPreviewOmitted): string | null {
  const parts: string[] = [];
  if (omitted.withdrawn > 0) parts.push(`${omitted.withdrawn} withdrawn`);
  if (omitted.tombstoned > 0) parts.push(`${omitted.tombstoned} removed without a redacted copy`);
  return parts.length > 0 ? parts.join(", ") : null;
}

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
  restrictedExportClasses,
  recordTitles,
  isOpen,
  onSigningConfiguredChange,
  onClose,
  onMissing,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  engagementId: string;
  restrictedExportClasses?: readonly RestrictedExportClass[];
  recordTitles?: ReadonlyMap<string, string>;
  isOpen: boolean;
  onSigningConfiguredChange?: (configured: boolean) => void;
  onClose: () => void;
  onMissing: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const toast = useActionToast();
  const {
    preview,
    previewStatus,
    previewRetrying,
    retryPreview,
    refreshPreview,
  } = useHandoffPreview({
    access,
    engagementId,
    isOpen,
    onMissing,
    onAuthFailure,
  });
  const handleExported = useCallback(() => {
    toast.done("Package exported");
    void refreshPreview();
  }, [refreshPreview, toast]);
  const {
    history, loadedAt, status, busy, error, missingRedactions, loadingMore, retrying, retry, loadMore, exportPackage,
  } = useHandoffExports({
    access,
    engagementId,
    isOpen,
    onExported: handleExported,
    onMissing,
    onAuthFailure,
  });

  const sectionItems = useMemo(() => {
    if (!preview) return [];
    return PREVIEW_SECTION_LABELS
      .map(({ key, label }) => ({ key, label, count: preview.sections[key] }))
      .filter((item) => item.count > 0);
  }, [preview]);

  const omittedTotal = preview ? preview.omitted.withdrawn + preview.omitted.tombstoned : 0;
  const omittedDetail = preview ? formatOmittedDetail(preview.omitted) : null;
  const blockingCount = preview ? preview.blocking.awaitingRedaction : 0;

  const notSetUp = history?.signingConfigured === false;
  const restricted = preview ? preview.restrictedExportClasses : (restrictedExportClasses ?? []);

  useEffect(() => {
    if (history !== undefined) {
      onSigningConfiguredChange?.(history.signingConfigured);
    }
  }, [history, onSigningConfiguredChange]);

  return (
    <InfoDrawer
      title={TITLE}
      subtitle="Signed archive for offline verification."
      isOpen={isOpen}
      onClose={onClose}
      isBusy={busy}
      footer={notSetUp ? undefined : (
        <>
          {blockingCount > 0 && (
            <Text type="supporting" color="secondary" role="status">
              {blockingCount === 1
                ? "Prepare a redacted copy to export."
                : "Prepare redacted copies to export."}
            </Text>
          )}
          <Button
            label="Export package"
            variant="primary"
            isLoading={busy}
            isDisabled={busy || !history || !preview || blockingCount > 0}
            onClick={() => void exportPackage()}
          />
        </>
      )}
    >
      {error && (
        <Banner
          status="error"
          role="alert"
          title={error}
          description={missingRedactions.length > 0
            ? `Prepare redacted copies of these records before exporting: ${missingRedactions.map((item) => formatMissingRedaction(item, recordTitles)).join(", ")}.`
            : undefined}
          collapsible={false}
        />
      )}
      {notSetUp && (
        <ServerCapabilityNotSetUp
          capability="handoff-signing"
          consequence="No package can be exported until signing is set up."
          access={access}
          headingLevel={3}
        />
      )}
      <PeekBlock title="What the package holds">
        <Text color="secondary">{OPINION_NOTICE}</Text>
        {previewStatus === "loading" && !preview && (
          <RegionSkeleton label="Loading package contents" rows={3} />
        )}
        {previewStatus === "too_large" && (
          <Banner
            status="error"
            role="alert"
            collapsible={false}
            title="This handoff exceeds the maximum export size"
          />
        )}
        {previewStatus === "error" && !preview && (
          <PageFailure
            kind="load"
            title="Package contents could not be loaded"
            isRetrying={previewRetrying}
            onRetry={() => void retryPreview()}
          />
        )}
        {preview && (
          <>
            {sectionItems.length > 0 ? (
              <Rows kind="log" aria-label="Package contents">
                {sectionItems.map((item) => (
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
            ) : omittedTotal > 0 || blockingCount > 0 ? (
              <Text color="secondary">No active records will be included.</Text>
            ) : (
              <Text color="secondary">No records selected.</Text>
            )}
            {sectionItems.length > 0 && <Divider />}
            <Rows kind="log" aria-label="Redacted and left-out records">
              <ListItem
                label="Redacted"
                endContent={(
                  <Text type="supporting" color="secondary" hasTabularNumbers>
                    {preview.redacted}
                  </Text>
                )}
              />
              <ListItem
                label="Left out"
                description={omittedDetail ?? undefined}
                endContent={(
                  <Text type="supporting" color="secondary" hasTabularNumbers>
                    {omittedTotal}
                  </Text>
                )}
              />
            </Rows>
            {blockingCount > 0 && (
              <Banner
                status="warning"
                collapsible={false}
                title="Blocking export"
                description={blockingCount === 1
                  ? "1 record awaits a redacted copy."
                  : `${blockingCount} records await redacted copies.`}
              />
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
          <Text color="secondary">Redacted copies only.</Text>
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
              variant="first-use"
              placement="region"
              hint="Exports appear here with their digest and size."
            >
              No package exported yet
            </EmptyState>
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
