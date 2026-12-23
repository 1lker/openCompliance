import { translate as auditLabel } from "../i18n/auditEngagements";
import { withRegisterLocale } from "../i18n/RegisterLocale";
import { formatCount, translate } from "../i18n/incidents-actions-registers";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useEffect } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { restrictedExportClassLabel } from "../audit-engagements/helpers";
import type { MissingRedaction, RestrictedExportClass } from "../audit-engagements/types";
import { formatBytes } from "../evidence-documents/transport";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { SigningFingerprints } from "./SigningFingerprints";
import { Identifier } from "../ui/Identifier";
import { Actions, EmptyState, InlineRow, PageFailure, Rows, TightStack } from "../ui/layout";
import { ServerCapabilityNotSetUp } from "../server-setup/ServerCapabilityNotSetUp";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { RegisterLifecycle } from "../i18n/RegisterLifecycle";
import { truncateMiddle } from "../ui/truncate";
import type {
  EngagementStateAtExport,
  HandoffExport,
  HandoffPreviewOmitted,
  HandoffPreviewSections,
} from "./transport";
import { useHandoffExports } from "./useHandoffExports";
import { useHandoffPreview } from "./useHandoffPreview";


const PREVIEW_SECTION_LABELS: readonly { key: keyof HandoffPreviewSections; label: string }[] = [
  { key: "checks", get label() { return translate("checks"); } },
  { key: "reports", get label() { return translate("externalReports"); } },
  { key: "documentVersions", get label() { return translate("documentVersions"); } },
  { key: "controls", get label() { return translate("controls"); } },
  { key: "manualEvidence", get label() { return translate("manualEvidence"); } },
  { key: "prowlerEvidence", get label() { return translate("prowlerEvidence"); } },
  { key: "policies", get label() { return translate("policyVersions"); } },
  { key: "policyRosters", get label() { return translate("policyRosters"); } },
  { key: "risks", get label() { return translate("risks"); } },
  { key: "vendors", get label() { return translate("packageRecords.vendors"); } },
  { key: "incidents", get label() { return translate("packageRecords.incidents"); } },
  { key: "changes", get label() { return translate("packageRecords.changes"); } },
  { key: "vulnerabilities", get label() { return translate("packageRecords.vulnerabilities"); } },
  { key: "riskSnapshots", get label() { return translate("riskSnapshots"); } },
  { key: "iso27001Soa", get label() { return translate("iso27001StatementOfApplicability"); } },
  { key: "applicabilityStatement", get label() { return translate("applicabilityStatement"); } },
  { key: "githubWindowSample", get label() { return translate("githubCollectionWindow"); } },
  { key: "githubRepositories", get label() { return translate("githubRepositories"); } },
  { key: "populations", get label() { return translate("populations"); } },
  { key: "populationSamples", get label() { return translate("sampledRows"); } },
  { key: "requests", get label() { return translate("auditRequests"); } },
  { key: "governanceRecords", get label() { return auditLabel("registerRecords"); } },
  { key: "internalAudits", get label() { return translate("internalAudits"); } },
  { key: "managementReviews", get label() { return translate("managementReviews"); } },
  { key: "nonconformities", get label() { return translate("correctiveActions"); } },
  { key: "scopeEntries", get label() { return translate("programScope"); } },
  { key: "feedback", get label() { return translate("dispositionsAndFollowUps"); } },
  { key: "auditTeam", get label() { return translate("auditTeam"); } },
];

function formatOmittedDetail(omitted: HandoffPreviewOmitted): string | null {
  const parts: string[] = [];
  if (omitted.withdrawn > 0) parts.push(translate("withdrawn", { withdrawn: omitted.withdrawn }));
  if (omitted.tombstoned > 0) parts.push(translate("removedWithoutARedactedCopy", { tombstoned: omitted.tombstoned }));
  return parts.length > 0 ? parts.join(", ") : null;
}

function formatMissingRedaction(
  item: MissingRedaction,
  recordTitles?: ReadonlyMap<string, string>,
): string {
  const title = recordTitles?.get(`${item.targetKind}:${item.recordId}`);
  if (title) return title;
  const shortId = truncateMiddle(item.recordId);
  if (item.targetKind === "document_version") return translate("document", { shortId });
  if (item.targetKind === "check_receipt") return translate("check", { shortId });
  return `${item.targetKind} ${shortId}`;
}

function ExportRow({ item }: { item: HandoffExport }) {
  const { t } = useTranslation("incidents-actions-registers");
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
          <RegisterLifecycle kind="engagement_at_export" state={item.engagementState as EngagementStateAtExport} />
          <InlineRow>
            <Text type="supporting">{t("manifestDigest")}</Text>
            <Identifier value={item.packageDigest} label={t("manifestDigestLabel")} />
            <Text type="supporting">· {formatBytes(item.packageSize)}</Text>
          </InlineRow>
          <SigningFingerprints ed={item.keyFingerprint} ml={item.mlDsaFingerprint} isCompact />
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
  const { t } = useTranslation("incidents-actions-registers");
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
    toast.done(t("packageExported"));
    void refreshPreview();
  }, [refreshPreview, toast, t]);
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

  const sectionItems = (() => {
    if (!preview) return [];
    return PREVIEW_SECTION_LABELS
      .map(({ key, label }) => ({ key, label, count: preview.sections[key] }))
      .filter((item) => item.count > 0);
  })();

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

  return withRegisterLocale(
    <InfoDrawer
      title={t("exportHandoffPackage")}
      isOpen={isOpen}
      onClose={onClose}
      isBusy={busy}
      footer={notSetUp ? undefined : (
        <>
          {blockingCount > 0 && (
            <Text type="supporting" color="secondary" role="status">
              {t("prepareCopies", { count: blockingCount })}
            </Text>
          )}
          <Button
            label={t("exportPackage")}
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
            ? t("prepareRedactedCopiesOfTheseRecordsBefore", { value: missingRedactions.map((item) => formatMissingRedaction(item, recordTitles)).join(", ") })
            : undefined}
          collapsible={false}
        />
      )}
      {notSetUp && (
        <ServerCapabilityNotSetUp
          capability="handoff-signing"
          consequence={t("noPackageCanBeExportedUntilSigning")}
          access={access}
          headingLevel={3}
        />
      )}
      <PeekBlock title={t("whatThePackageHolds")}>
        <Text color="secondary">{translate("opinionNotice")}</Text>
        {previewStatus === "loading" && !preview && (
          <RegionSkeleton label={t("loadingPackageContents")} rows={3} />
        )}
        {previewStatus === "too_large" && (
          <Banner
            status="error"
            role="alert"
            collapsible={false}
            title={t("thisHandoffExceedsTheMaximumExportSize")}
            description={t("handoffTooLargeNext")}
          />
        )}
        {previewStatus === "error" && !preview && (
          <PageFailure
            kind="load"
            title={t("packageContentsCouldNotBeLoaded")}
            isRetrying={previewRetrying}
            onRetry={() => void retryPreview()}
          />
        )}
        {preview && (
          <>
            {sectionItems.length > 0 ? (
              <Rows kind="log" aria-label={t("packageContents")}>
                {sectionItems.map((item) => (
                  <ListItem
                    key={item.key}
                    label={item.label}
                    endContent={(
                      <Text type="supporting" color="secondary" hasTabularNumbers>
                        {formatCount(item.count)}
                      </Text>
                    )}
                  />
                ))}
              </Rows>
            ) : omittedTotal > 0 || blockingCount > 0 || preview.notIncluded.length > 0 ? (
              <Text color="secondary">{t("noActiveRecordsWillBeIncluded")}</Text>
            ) : (
              <Text color="secondary">{t("noRecordsSelected")}</Text>
            )}
            {sectionItems.length > 0 && <Divider />}
            <Rows kind="log" aria-label={t("redactedAndLeftOutRecords")}>
              <ListItem
                label={t("redacted")}
                endContent={(
                  <Text type="supporting" color="secondary" hasTabularNumbers>
                    {formatCount(preview.redacted)}
                  </Text>
                )}
              />
              <ListItem
                label={t("leftOut")}
                description={omittedDetail ?? undefined}
                endContent={(
                  <Text type="supporting" color="secondary" hasTabularNumbers>
                    {formatCount(omittedTotal)}
                  </Text>
                )}
              />
            </Rows>
            {blockingCount > 0 && (
              <Banner
                status="warning"
                collapsible={false}
                title={t("blockingExport")}
                description={t("awaitCopies", { count: blockingCount, blockingCount: formatCount(blockingCount) })}
              />
            )}
            <Text color="secondary">
              {t("itRecordsWhatTheAuditTeamWas")}</Text>
          </>
        )}
      </PeekBlock>
      {preview && preview.notIncluded.length > 0 && (
        <PeekBlock title={t("selectedNotInPackage")}>
          <Text color="secondary">{t("selectedNotInPackageHelp")}</Text>
          <Rows kind="log" aria-label={t("selectedNotInPackage")}>
            {preview.notIncluded.map(({ kind, count }) => (
              <ListItem
                key={kind}
                label={t(`notInPackage.${kind}`)}
                endContent={(
                  <Text type="supporting" color="secondary" hasTabularNumbers>
                    {formatCount(count)}
                  </Text>
                )}
              />
            ))}
          </Rows>
        </PeekBlock>
      )}
      {restricted.length > 0 && (
        <PeekBlock title={t("restrictedExport")}>
          <Text>{restricted.map(restrictedExportClassLabel).join(", ")}</Text>
          <Text color="secondary">{t("redactedCopiesOnly")}</Text>
        </PeekBlock>
      )}
      {!notSetUp && (
        <PeekBlock title={t("signingKey")}>
          {status === "loading" && !history && <RegionSkeleton label={t("loadingSigningKey")} rows={1} />}
          {history?.signingFingerprint && (
            <>
              <SigningFingerprints ed={history.signingFingerprint} ml={history.mlDsaFingerprint} active />
              <Text color="secondary">
                {t("shareThisFingerprintSeparatelyForOfflineVerification")}</Text>
            </>
          )}
          {history && !history.signingFingerprint && (
            <Text color="secondary">{t("theFirstExportCreatesThisWorkspaceS")}</Text>
          )}
        </PeekBlock>
      )}
      {!(notSetUp && history && history.exports.length === 0 && status !== "error") && (
        <PeekBlock title={t("pastExports")}>
          {status === "loading" && !history && <RegionSkeleton label={t("loadingPastExports")} rows={2} />}
          {status === "error" && history && (
            <PageFailure
              kind="refresh"
              title={t("pastExportsCouldNotBeRefreshed")}
              loadedAt={loadedAt ?? undefined}
              isRetrying={retrying || loadingMore}
              onRetry={() => void retry()}
            />
          )}
          {status === "error" && !history && (
            <PageFailure
              kind="load"
              title={t("pastExportsCouldNotBeLoaded")}
              isRetrying={retrying}
              onRetry={() => void retry()}
            />
          )}
          {history && history.exports.length === 0 && (
            <EmptyState
              variant="first-use"
              placement="region"
              hint={t("exportsAppearHereWithTheirDigestAnd")}
            >
              {t("noPackageExportedYet")}</EmptyState>
          )}
          {history && history.exports.length > 0 && (
            <Rows aria-label={t("pastExports")}>
              {history.exports.map((item) => <ExportRow key={item.id} item={item} />)}
            </Rows>
          )}
          {history?.nextAfter && (
            <Actions>
              <Button
                label={t("showOlderExports")}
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
