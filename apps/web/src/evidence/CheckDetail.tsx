import { BackLink } from "../ui/layout/BackLink";
import { evidenceText } from "./messages";
import { useTranslation } from "react-i18next";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { Heading } from "@astryxdesign/core/Heading";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useRef, useState, type Ref } from "react";
import {
  ApiError,
  downloadConnectorRecord,
  downloadVerificationBundle,
  exportCheck,
  type Check,
  type CheckSummary,
  type WorkspaceAccess,
} from "../api";
import AuditorReview, { type ConfirmedReview404, type ReviewNotFoundScope } from "../AuditorReview";
import { FollowUpDraft } from "../check-drafts/FollowUpDraft";
import ExceptionGovernance from "../check-exceptions/ExceptionGovernance";
import { FindingSentence } from "./FailingFinding";
import { failingFinding, restatesTest } from "./checkFinding";
import { controlRecordHref } from "../controls/links";
import ConnectorRemediation from "../connector-remediation/ConnectorRemediation";
import { useInfinitePageNumber } from "../data/useInfinitePageNumber";
import { retentionHolderHref } from "../evidence-documents/holderLinks";
import { captureExpandedMenuTrigger, restoreTriggerFocus } from "../shared/formFocus";
import { PlaceLegalHoldDrawer } from "../evidence-retention/PlaceLegalHoldDrawer";
import type { RedactionRecord } from "../evidence-retention/redactionCodec";
import { EvidenceRemediationWorkflow } from "../remediation";
import { sessionScopeKey } from "../shared/access";
import { apiErrorCode, isAuthError } from "../shared/apiError";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { formatCount, formatDateTime, formatTime, parseInstant, displayTimeZone } from "../ui/format";
import { formatDate, i18n } from "../i18n";
import { Identifier } from "../ui/Identifier";
import { truncateMiddle } from "../ui/truncate";
import {
  Actions, ContentStack, DetailPane, DividerRows, Facts, InlineFacts, ListRow, MachineText, Notice, PageFailure,
  PaneHeader, PaneColumns, RecordPages, Region, Rows, TimelineEntry,
} from "../ui/layout";
import { InfoDialog } from "../ui/overlay/Dialogs";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { lacksViewCapability, reachesSection } from "../workspace-session/capabilities";
import { providerDisplay } from "../connectors/providerDisplay";
import { viewForPath } from "../routes/paths";
import { reasonText, rosterAction } from "../test-catalog/display";
import { ActionLink } from "../ui/layout/ActionLink";
import { CheckSourceFacts, OutOfScopeResult } from "./CheckSourceFacts";
import { CreateCheckRedactionDrawer } from "./CreateCheckRedactionDrawer";
import { rememberReturnFocus } from "./returnFocus";
import { ObservationDetailText } from "./ObservationDetailText";
import { observationIdentifierItems } from "./observationIdentifiers";
import { downloadCheckRedactionFile, formatRedactedFieldList } from "./redactionTransport";
import type { CheckDetailData } from "./useCheckDetailData";
import { ViewCheckRedactionDrawer } from "./ViewCheckRedactionDrawer";
import { EmptyState } from "../ui/states";
import { saveBlob } from "../shared/download";

type ExportAction = "export" | "bundle" | "record";

function redactionTime(value: string) {
  const date = parseInstant(value);
  if (!date || i18n.language === "en") return formatDateTime(value);
  const day = formatDate(date, { day: "numeric", month: "short", year: "numeric", timeZone: displayTimeZone(value, true) });
  return evidenceText("evidence.redactionTime", { day, time: formatTime(value) });
}

const EXPORT_ERRORS: Record<ExportAction, string> = {
  get export() { return evidenceText("evidence.couldNotDownloadThisEvidence"); },
  get bundle() { return evidenceText("evidence.couldNotDownloadThisVerificationBundle"); },
  get record() { return evidenceText("evidence.couldNotDownloadThisConnectorRecord"); },
};

const EXPORT_FILES: Record<ExportAction, string> = {
  export: "evidence.json",
  bundle: "evidence-bundle.tar",
  record: "connector-check.json",
};

const EXPORT_DONE: Record<ExportAction, string> = {
  get export() { return evidenceText("evidence.evidenceDownloaded"); },
  get bundle() { return evidenceText("evidence.verificationBundleDownloaded"); },
  get record() { return evidenceText("evidence.connectorRecordDownloaded"); },
};

/** The controls whose revisions were explicitly linked to this evidence revision; nothing is drawn when there are none. */
function LinkedControlsRegion({ query }: { query: CheckDetailData["linkedControls"] }) {
  const { t } = useTranslation("evidence-connectors");
  const pages = useInfinitePageNumber(query);
  const links = pages.shown?.links ?? [];
  if (query.isPending) return null;
  if (query.isError && links.length === 0) {
    return (
      <Region title={t("evidence.linkedControls")} level={3} headingId="check-linked-controls-heading">
        <PageFailure
          kind="load"
          title={t("evidence.couldNotLoadLinkedControls")}
          description={t("evidence.tryLoadingLinkedControlsAgain")}
          onRetry={() => void query.refetch()}
        />
      </Region>
    );
  }
  if (links.length === 0) return null;
  return (
    <Region title={t("evidence.linkedControls")} level={3} headingId="check-linked-controls-heading">
      <ContentStack>
        <Rows aria-label={t("evidence.controlsLinkedToThisEvidenceRevision")}>
          {links.map((link) => (
            <ListRow
              key={link.id}
              title={link.controlTitle}
              href={controlRecordHref(link.controlId, { revision: link.controlRevision })}
              meta={<InlineFacts items={[t("evidence.revision", { controlRevision: link.controlRevision })]} />}
            />
          ))}
        </Rows>
        <RecordPages label={t("evidence.linkedControlPages")} page={pages.page} hasMore={pages.hasMore} isDisabled={query.isFetching}
          pageSize={REGISTER_PAGE_SIZE} itemCount={links.length}
          onChange={pages.goTo}
          failure={pages.pageFailed
            ? { title: t("evidence.couldNotLoadThisPageOfLinkedControls"), onRetry: pages.retry, isRetrying: query.isFetching }
            : undefined} />
      </ContentStack>
    </Region>
  );
}

function CheckRedactionsRegion({
  query,
  canCreate,
  downloadingId,
  onOpenCreate,
  onView,
  onDownload,
}: {
  query: CheckDetailData["redactions"];
  canCreate: boolean;
  downloadingId: string | null;
  onOpenCreate: () => void;
  onView: (redaction: RedactionRecord) => void;
  onDownload: (redaction: RedactionRecord) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const pages = useInfinitePageNumber(query);
  const redactions = pages.shown?.redactions ?? [];

  return (
    <Region
      title={t("evidence.redactedCopies")}
      level={3}
      headingId="check-redactions-heading"
      actions={canCreate ? (
        <Button
          label={t("evidence.createRedactedCopy")}
          variant="secondary"
          onClick={(event) => {
            event.currentTarget.focus();
            onOpenCreate();
          }}
        />
      ) : undefined}
    >
      {query.isPending ? (
        <RegionSkeleton label={t("evidence.loadingRedactedCopies")} rows={2} />
      ) : query.isError && redactions.length === 0 ? (
        <PageFailure
          kind="load"
          title={t("evidence.couldNotLoadRedactedCopies")}
          description={t("evidence.tryLoadingRedactedCopiesAgain")}
          onRetry={() => void query.refetch()}
        />
      ) : redactions.length > 0 ? (
        <ContentStack>
          <Rows aria-label={t("evidence.checkRedactedCopies")}>
            {redactions.map((redaction) => {
              const titleText = redaction.reason.trim();
              const hiddenLabel = t("evidence.hidden", { value: formatRedactedFieldList(redaction.redactedFields) });
              const metaTitle = [
                titleText ? redactionTime(redaction.createdAt) : null,
                hiddenLabel,
                redaction.redactedDigest,
              ].filter(Boolean).join(", ");
              return (
                <ListRow
                  key={redaction.id}
                  title={titleText ? (
                    <Text weight="semibold">{titleText}</Text>
                  ) : (
                    <Text weight="semibold" hasTabularNumbers>
                      <DateText value={redaction.createdAt} withTime />
                    </Text>
                  )}
                  onActivate={() => onView(redaction)}
                  activateHint={t("evidence.viewRedactedCopy", { id: redaction.id })}
                  meta={(
                    <InlineFacts
                      items={[
                        titleText ? <DateText key="at" value={redaction.createdAt} withTime /> : null,
                        hiddenLabel,
                      ]}
                    />
                  )}
                  body={(
                    <MachineText type="supporting" color="secondary" title={redaction.redactedDigest}>
                      {truncateMiddle(redaction.redactedDigest)}
                    </MachineText>
                  )}
                  metaTitle={metaTitle}
                  menu={(
                    <MoreMenu
                      label={t("evidence.actionsForRedactedCopy", { id: redaction.id })}
                      alignment="end"
                      isDisabled={downloadingId !== null}
                      items={[
                        { id: "view", label: t("evidence.viewRedactedCopyLabel"), onClick: () => onView(redaction) },
                        { id: "download", label: t("evidence.download"), onClick: () => onDownload(redaction) },
                      ]}
                    />
                  )}
                />
              );
            })}
          </Rows>
          <RecordPages label={t("evidence.redactedCopyPages")} page={pages.page} hasMore={pages.hasMore} isDisabled={query.isFetching}
            pageSize={REGISTER_PAGE_SIZE} itemCount={redactions.length}
            onChange={pages.goTo}
            failure={pages.pageFailed
              ? { title: t("evidence.couldNotLoadThisPageOfRedactedcopies"), onRetry: pages.retry, isRetrying: query.isFetching }
              : undefined} />
        </ContentStack>
      ) : (
        <EmptyState variant="first-use">{t("evidence.noRedactedCopiesForThisRevisionYet")}</EmptyState>
      )}
    </Region>
  );
}

export function CheckDetail({
  check,
  checks,
  checksHref,
  retentionDueAt,
  access,
  followUpId,
  confirmedReview404,
  detailData,
  headingRef,
  showBack = true,
  onEvidenceSynced,
  onReviewNotFound,
  onAccessChange,
}: {
  check: Check;
  checks: readonly CheckSummary[];
  checksHref: string;
  retentionDueAt?: string | null;
  access?: WorkspaceAccess;
  followUpId?: string | null;
  confirmedReview404?: ConfirmedReview404;
  detailData: CheckDetailData;
  headingRef: Ref<HTMLHeadingElement>;
  /** Shows the "Checks" way back above the title; the split hides it while the list is on screen beside the check. */
  showBack?: boolean;
  onEvidenceSynced?: (evidence: Check) => void;
  onReviewNotFound?: (checkId: string, scope: ReviewNotFoundScope) => void;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const {
    notDemo,
    canPlaceLegalHold,
    canReadRedactions,
    canCreateRedactions,
    showFollowUpDraft,
    showConnectorRemediation,
    showGithubRemediation,
    showAuditorReview,
    recordStatus,
    review,
    resetDraftsRef,
    revisionDigest,
    redactions,
    linkedControls,
    draft,
    connectorRemediation,
    githubRemediation,
  } = detailData;
  const toast = useActionToast();
  const [placingHold, setPlacingHold] = useState(false);
  const [creatingRedaction, setCreatingRedaction] = useState(false);
  const [viewingRedaction, setViewingRedaction] = useState<RedactionRecord | null>(null);
  const [downloadingRedactionId, setDownloadingRedactionId] = useState<string | null>(null);
  const [exporting, setExporting] = useState<ExportAction>();
  const [recordDigest, setRecordDigest] = useState<string | null>(null);
  const holdMenuRef = useRef<HTMLButtonElement | null>(null);
  const holdTriggerRef = useRef<HTMLElement | null>(null);
  const exportController = useRef<AbortController | null>(null);
  const redactionDownloadController = useRef<AbortController | null>(null);

  useEffect(() => {
    setPlacingHold(false);
    setCreatingRedaction(false);
    setViewingRedaction(null);
    setDownloadingRedactionId(null);
    setExporting(undefined);
    setRecordDigest(null);
    holdTriggerRef.current = null;
    exportController.current?.abort();
    exportController.current = null;
    redactionDownloadController.current?.abort();
    redactionDownloadController.current = null;
  }, [check.id]);

  useEffect(() => () => {
    exportController.current?.abort();
    redactionDownloadController.current?.abort();
  }, []);

  function openPlaceHold() {
    holdTriggerRef.current = holdMenuRef.current ?? captureExpandedMenuTrigger();
    setPlacingHold(true);
  }

  function closePlaceHold() {
    setPlacingHold(false);
    const trigger = holdTriggerRef.current;
    holdTriggerRef.current = null;
    restoreTriggerFocus(trigger);
  }

  async function downloadEvidence(action: ExportAction) {
    if (!access || exportController.current) return;
    const controller = new AbortController();
    exportController.current = controller;
    setExporting(action);
    try {
      let blob: Blob;
      let digest: string | null = null;
      if (action === "record") {
        ({ blob, digest } = await downloadConnectorRecord(check.id, access.workspaceId, controller.signal));
      } else {
        const fetchArtifact = action === "bundle" ? downloadVerificationBundle : exportCheck;
        blob = await fetchArtifact(check.id, access.workspaceId, controller.signal);
      }
      if (controller.signal.aborted) return;
      saveBlob(blob, EXPORT_FILES[action]);
      // The record's SHA-256 is what the offline verifier takes, so it stays on screen until it is copied.
      if (digest) setRecordDigest(digest);
      else toast.done(EXPORT_DONE[action]);
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && failure.status === 401) {
        onAccessChange?.(failure);
      } else if (action === "record" && failure instanceof ApiError && failure.status === 404) {
        toast.failed(evidenceText("evidence.thisCheckHasNoConnectorRecord"));
      } else if (action === "record" && failure instanceof ApiError && failure.status === 422) {
        toast.failed(evidenceText("evidence.thisConnectorRecordCannotBeReplayed"));
      } else {
        toast.failed(EXPORT_ERRORS[action]);
      }
    } finally {
      if (exportController.current === controller) exportController.current = null;
      if (!controller.signal.aborted) setExporting(undefined);
    }
  }

  async function downloadRedaction(redaction: RedactionRecord) {
    if (!revisionDigest || downloadingRedactionId !== null) return;
    redactionDownloadController.current?.abort();
    const controller = new AbortController();
    redactionDownloadController.current = controller;
    setDownloadingRedactionId(redaction.id);
    try {
      await downloadCheckRedactionFile(check.id, revisionDigest, redaction.id, controller.signal);
      if (!controller.signal.aborted) {
        toast.done(evidenceText("evidence.redactedCopyDownloaded"));
      }
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (isAuthError(failure)) {
        onAccessChange?.(failure);
      } else if (apiErrorCode(failure) === "evidence_tombstoned") {
        toast.failed(evidenceText("evidence.thisRedactedCopyWasDeletedUnderRetention"));
      } else {
        toast.failed(evidenceText("evidence.couldNotDownloadThisRedactedCopy"));
      }
    } finally {
      if (redactionDownloadController.current === controller) redactionDownloadController.current = null;
      if (!controller.signal.aborted) setDownloadingRedactionId(null);
    }
  }

  const effectiveRetentionDueAt =
    recordStatus.data?.retentionDueAt
    ?? retentionDueAt
    ?? checks.find((item) => item.id === check.id)?.retentionDueAt
    ?? null;
  const blockers = recordStatus.data?.blockers ?? [];
  const hasLegalHold = blockers.some((blocker) => blocker.kind === "legal_hold");

  const canExport = Boolean(
    access
    && access.role !== "tester"
    && (access.role !== "operator" || reachesSection(access, "exportCheck")),
  );
  // Only a check a connector recorded through the connector contract has a record to replay.
  const canDownloadRecord = Boolean(
    access
    && check.source
    && (access.role !== "operator" || reachesSection(access, "connectorRecord")),
  );
  const checkMenuItems = [
    ...(canExport && check.bundleAvailable === true ? [{
      label: t("evidence.downloadVerificationBundle"),
      isDisabled: exporting !== undefined,
      onClick: () => void downloadEvidence("bundle"),
    }] : []),
    ...(canDownloadRecord ? [{
      label: t("evidence.downloadConnectorRecord"),
      isDisabled: exporting !== undefined,
      onClick: () => void downloadEvidence("record"),
    }] : []),
    ...(access && canPlaceLegalHold ? [{
      label: t("evidence.placeLegalHold"),
      onClick: openPlaceHold,
    }] : []),
  ];

  const needsAttention = check.status === "failed" || check.status === "insufficient_evidence";
  // Why the check could not decide, in the words the test and connector pages use, and where it is fixed.
  const sourceGap = check.status === "insufficient_evidence" && check.source && check.source.coverageReasons.length > 0
    ? reasonText(check.source.coverageReasons, check.source.unsetSettings, check.source.overlappingSettings)
    : null;
  // What failed, in one line: a summary that states the finding, or the observations that did not pass, named rather
  // than quoted so the banner does not repeat the observations below it.
  const finding = check.status === "failed" ? failingFinding(check) : undefined;
  const failedHeadline = finding
    ? finding.observations.length > 0
      ? t("evidence.observationsDidNotPass", {
        count: finding.observations.length,
        observations: new Intl.ListFormat(i18n.language, { type: "conjunction" }).format(finding.observations),
      })
      : finding.text
    : undefined;
  const headline = sourceGap ?? failedHeadline ?? check.description;
  const explanation = sourceGap || (finding && finding.observations.length > 0 && !restatesTest(check))
    ? check.description
    : undefined;
  const noticeText = check.finding ? [headline, explanation].filter(Boolean).join(" ") : explanation;
  const outOfScope = check.outOfScope;
  const sourceSetup = check.source ? providerDisplay[check.source.provider].setup : null;
  const sourceView = sourceSetup?.href ? viewForPath(sourceSetup.href) : undefined;
  const roster = sourceGap && check.source?.coverageReasons.includes("no_people_roster")
    ? rosterAction(access ?? undefined) : undefined;
  const fixesSource = Boolean(
    sourceGap && access && access.role === "operator" && sourceView && !lacksViewCapability(access, sourceView)
    && check.source?.coverageReasons.some((reason) =>
      reason !== "setting_not_set" && reason !== "overlapping_settings" && reason !== "no_people_roster"),
  );
  const showPromotedException = Boolean(
    access
    && notDemo
    && check.status === "failed"
    && showAuditorReview
    && review.state.kind === "ready"
    && onAccessChange,
  );
  const hideUnconfiguredDraft = showFollowUpDraft
    && draft.load.kind === "ready"
    && !draft.load.state.draft
    && draft.load.state.drafting === "not_configured"
    && draft.load.state.earlier.length === 0;
  const hideEmptyOperatorReview = Boolean(
    access?.role === "operator"
    && review.state.kind === "ready"
    && review.state.review.disposition === "pending_review"
    && review.state.review.dispositionHistory.length === 0
    && review.state.review.followUps.length === 0
    && (review.state.review.engagementReviews?.length ?? 0) === 0,
  );

  return (
    <>
      <DetailPane id="check-detail" aria-labelledby="selected-check">
        <PaneHeader
          wayfinding={showBack ? (
            <Breadcrumbs label={t("evidence.checkNavigation")}>
              <BreadcrumbItem isCurrent={false}>
                <BackLink isFlush label={t("evidence.checks")} href={checksHref} onClick={(event) => {
                  if (isPlainLinkClick(event)) rememberReturnFocus(check.id);
                }} />
              </BreadcrumbItem>
            </Breadcrumbs>
          ) : undefined}
          title={(
            <Heading level={2} id="selected-check" tabIndex={-1} ref={headingRef}>
              {check.title}
            </Heading>
          )}
          status={(
            <>
              <CheckResultBadge result={check.status} />
              {hasLegalHold && <LifecycleText kind="retention" state="active_hold" />}
            </>
          )}
          actions={canExport || checkMenuItems.length > 0 ? (
            <Actions align="end">
              {canExport && (
                <Button
                  label={t("evidence.downloadEvidence")}
                  variant="secondary"
                  isLoading={exporting === "export"}
                  isDisabled={exporting !== undefined}
                  onClick={() => void downloadEvidence("export")}
                />
              )}
              {checkMenuItems.length > 0 && (
                <MoreMenu
                  ref={holdMenuRef}
                  label={t("evidence.moreCheckActions")}
                  alignment="end"
                  isDisabled={exporting !== undefined}
                  items={checkMenuItems}
                />
              )}
            </Actions>
          ) : undefined}
        >
          {!needsAttention && <WrittenText as="p" color="secondary">{check.description}</WrittenText>}
          {!needsAttention && outOfScope && <Text as="p"><OutOfScopeResult since={outOfScope.since} source={check.source} /></Text>}
        </PaneHeader>

        {needsAttention && (
          <Notice
            status={check.status === "failed" ? "error" : "warning"}
            title={check.finding ? <FindingSentence check={check} /> : headline}
            description={outOfScope
              ? <>{noticeText && <>{noticeText} </>}<OutOfScopeResult since={outOfScope.since} source={check.source} /></>
              : noticeText}
            action={roster || (fixesSource && sourceSetup?.href) ? (
              <Actions isFlush>
                {roster && <ActionLink tone="accent" {...roster} />}
                {fixesSource && sourceSetup?.href && <ActionLink href={sourceSetup.href} label={sourceSetup.label} />}
              </Actions>
            ) : undefined}
            announcement="none"
          />
        )}

        <PaneColumns facts={(
          <Facts placement="page">
          <CheckSourceFacts check={check} access={access} omitHealth={fixesSource} omitGaps={sourceGap !== null} />
          <MetadataListItem label={t("evidence.checked")}><DateText value={check.checkedAt} withTime /></MetadataListItem>
          {notDemo && effectiveRetentionDueAt && (
            <MetadataListItem label={t("evidence.retentionDue")}>
              <DateText value={effectiveRetentionDueAt} withTime />
            </MetadataListItem>
          )}
          </Facts>
        )}
        >

        {showConnectorRemediation && access && onAccessChange && (
          <ConnectorRemediation
            key={`connector-remediation:${access.workspaceId}:${access.memberId}:${check.id}`}
            check={check}
            access={access}
            controller={connectorRemediation}
            onAccessChange={onAccessChange}
          />
        )}

        {showGithubRemediation && access && onAccessChange && (
          <EvidenceRemediationWorkflow
            key={`github-remediation:${JSON.stringify([...sessionScopeKey(access), check.id])}`}
            check={check}
            checks={checks}
            access={access}
            controller={githubRemediation}
            onAccessChange={onAccessChange}
          />
        )}

        {/* The rule is the test's own wording, also on the test page: it folds so the observations come first. */}
        <Collapsible
          defaultIsOpen={false}
          trigger={<Text as="span" type="label" weight="semibold" id="rule-heading">{t("evidence.rule")}</Text>}
        >
          <Text as="p">{check.rule}</Text>
        </Collapsible>

        <Region
          title={t("evidence.observations")}
          level={3}
          headingId="observation-heading"
          meta={check.observations.length > 1 ? formatCount(check.observations.length) : undefined}
        >
          {check.observations.length ? (
            <DividerRows as="ol" aria-labelledby="observation-heading">
              {check.observations.map((observation) => (
                <TimelineEntry
                  key={observation.id}
                  title={observation.label}
                  meta={[
                    <DateText key="recorded" value={observation.recordedAt} withTime />,
                    <bdi key="source">{observation.source}</bdi>,
                  ]}
                >
                  <ObservationDetailText detail={observation.detail} />
                </TimelineEntry>
              ))}
            </DividerRows>
          ) : (
            <Text as="p" color="secondary">{t("evidence.noObservationsWereRecordedForThisCheck")}</Text>
          )}
        </Region>

        {showPromotedException && access && onAccessChange && review.state.kind === "ready" && (
          <ExceptionGovernance
            key={`exception:${JSON.stringify([...sessionScopeKey(access), check.id, review.state.review.evidenceRevisionDigest])}`}
            access={access}
            checkId={check.id}
            checkTitle={check.title}
            digest={review.state.review.evidenceRevisionDigest}
            factsPlacement="peek"
            revalidateSession={review.revalidateSession}
            onCheckUnavailable={onAccessChange}
            onSaveRefused={onAccessChange}
            reloadEvidence={() => review.reloadReview(false)}
          />
        )}

        {access && revisionDigest !== undefined && <LinkedControlsRegion query={linkedControls} />}

        <Collapsible
          defaultIsOpen={false}
          trigger={<Text as="span" type="label" weight="semibold" id="check-details-heading">{t("evidence.details")}</Text>}
        >
          <Facts placement="peek">
            <MetadataListItem label={t("evidence.check")}><Identifier value={check.id} label={t("evidence.checkLower")} /></MetadataListItem>
            {observationIdentifierItems(check.observations)}
            {revisionDigest !== undefined && (
              <MetadataListItem label={t("evidence.revisionFingerprint")}>
                <Identifier value={revisionDigest} label={t("evidence.revisionFingerprintLabel")} />
              </MetadataListItem>
            )}
          </Facts>
        </Collapsible>

        {blockers.length > 0 && (
          <Region title={t("evidence.activeHolders")} level={3} headingId="check-holders-heading">
            <Rows aria-label={t("evidence.activeHolders")}>
              {blockers.map((blocker) => (
                <ListRow
                  key={`${blocker.kind}:${blocker.id}`}
                  title={blocker.label}
                  href={retentionHolderHref(blocker, access) ?? undefined}
                  meta={blocker.reason ? <InlineFacts items={[blocker.reason]} /> : undefined}
                />
              ))}
            </Rows>
          </Region>
        )}

        {access && canReadRedactions && revisionDigest !== undefined && (
          <CheckRedactionsRegion
            query={redactions}
            canCreate={canCreateRedactions}
            downloadingId={downloadingRedactionId}
            onOpenCreate={() => setCreatingRedaction(true)}
            onView={setViewingRedaction}
            onDownload={(item) => void downloadRedaction(item)}
          />
        )}

        {showFollowUpDraft && !hideUnconfiguredDraft && access && onAccessChange && (
          <FollowUpDraft
            key={`follow-up:${access.workspaceId}:${access.memberId}:${check.id}`}
            access={access}
            checkId={check.id}
            evidenceRevisionDigest={revisionDigest}
            controller={draft}
            onAccessChange={onAccessChange}
          />
        )}

        {showAuditorReview && !hideEmptyOperatorReview && access && onAccessChange && onEvidenceSynced && onReviewNotFound && (
          <AuditorReview
            key={`auditor-review:${JSON.stringify([...sessionScopeKey(access), check.id])}`}
            checkId={check.id}
            access={access}
            followUpId={followUpId}
            confirmed404={confirmedReview404}
            controller={review}
            resetDraftsRef={resetDraftsRef}
            omitCurrentException={showPromotedException}
            onEvidenceSynced={onEvidenceSynced}
            onReviewNotFound={onReviewNotFound}
            onAccessChange={onAccessChange}
          />
        )}
        </PaneColumns>
      </DetailPane>

      <InfoDialog
        isOpen={recordDigest !== null}
        title={t("evidence.connectorRecordDownloaded")}
        subtitle={<bdi>{check.title}</bdi>}
        onClose={() => setRecordDigest(null)}
      >
        <Text as="p" color="secondary">
          {t("evidence.replayTheRecordOfflineWithThisCommand")}
        </Text>
        <Identifier
          isWhole
          label={t("evidence.verifyCommand")}
          value={`open-compliance-api verify-connector-check ${EXPORT_FILES.record} ${recordDigest ?? ""}`}
        />
        <Facts placement="peek">
          <MetadataListItem label={t("evidence.file")}>{EXPORT_FILES.record}</MetadataListItem>
          <MetadataListItem label={t("evidence.sha256")}>
            <Identifier value={recordDigest ?? ""} label={t("evidence.sha256")} />
          </MetadataListItem>
        </Facts>
      </InfoDialog>

      {access && canPlaceLegalHold && (
        <PlaceLegalHoldDrawer
          open={placingHold}
          onClose={closePlaceHold}
          access={access}
          defaultEvidenceClass="connector_receipts"
          defaultRecordId={check.id}
          onPlaced={closePlaceHold}
          onAccessChange={onAccessChange}
        />
      )}

      {access && canReadRedactions && canCreateRedactions && revisionDigest !== undefined && (
        <CreateCheckRedactionDrawer
          isOpen={creatingRedaction}
          access={access}
          checkId={check.id}
          checkTitle={check.title}
          revisionDigest={revisionDigest}
          onClose={() => setCreatingRedaction(false)}
          onCreated={() => setCreatingRedaction(false)}
          onAccessChange={onAccessChange}
        />
      )}

      {access && canReadRedactions && revisionDigest !== undefined && (
        <ViewCheckRedactionDrawer
          access={access}
          checkId={check.id}
          checkTitle={check.title}
          revisionDigest={revisionDigest}
          redaction={viewingRedaction}
          onClose={() => setViewingRedaction(null)}
          onAccessChange={onAccessChange}
        />
      )}
    </>
  );
}
