import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useRef, useState, type Ref } from "react";
import {
  ApiError,
  downloadVerificationBundle,
  exportCheck,
  type Check,
  type CheckSummary,
  type WorkspaceAccess,
} from "../api";
import AuditorReview, { type ConfirmedReview404, type ReviewNotFoundScope } from "../AuditorReview";
import { FollowUpDraft } from "../check-drafts/FollowUpDraft";
import ExceptionGovernance from "../check-exceptions/ExceptionGovernance";
import ConnectorRemediation from "../connector-remediation/ConnectorRemediation";
import { retentionHolderHref } from "../evidence-documents/holderLinks";
import { captureExpandedMenuTrigger, restoreTriggerFocus } from "../evidence-retention/formFocus";
import { PlaceLegalHoldDrawer } from "../evidence-retention/PlaceLegalHoldDrawer";
import type { RedactionRecord } from "../evidence-retention/redactionCodec";
import { EvidenceRemediationWorkflow } from "../remediation";
import { sessionScopeKey } from "../shared/access";
import { apiErrorCode, isAuthError } from "../shared/apiError";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { Actions, ContentStack, Facts, InlineFacts, InlineRow, PageFailure, Region, Rows, TightStack } from "../ui/layout";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { reachesSection } from "../workspace-session/capabilities";
import { CheckSourceFacts } from "./CheckSourceFacts";
import { CreateCheckRedactionDrawer } from "./CreateCheckRedactionDrawer";
import { observationDetail } from "./observationDetail";
import { observationIdentifierItems } from "./observationIdentifiers";
import { downloadCheckRedactionFile, formatRedactedFieldList } from "./redactionTransport";
import type { CheckDetailData } from "./useCheckDetailData";
import { ViewCheckRedactionDrawer } from "./ViewCheckRedactionDrawer";

type ExportAction = "export" | "bundle";

const EXPORT_ERRORS: Record<ExportAction, string> = {
  export: "Could not download this evidence.",
  bundle: "Could not download this verification bundle.",
};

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
  const narrow = useIsNarrow();
  const redactions = query.data?.pages.flatMap((page) => page.redactions) ?? [];

  return (
    <>
      <Divider />
      <Region
        title="Redacted copies"
        level={3}
        headingId="check-redactions-heading"
        actions={canCreate ? (
          <Button
            label="Create redacted copy"
            variant="secondary"
            onClick={(event) => {
              event.currentTarget.focus();
              onOpenCreate();
            }}
          />
        ) : undefined}
      >
        {query.isPending ? (
          <RegionSkeleton label="Loading redacted copies" rows={2} />
        ) : query.isError && redactions.length === 0 ? (
          <PageFailure
            kind="load"
            title="Could not load redacted copies"
            description="Try loading redacted copies again."
            onRetry={() => void query.refetch()}
          />
        ) : redactions.length > 0 ? (
          <ContentStack>
            <Rows aria-label="Check redacted copies">
              {redactions.map((redaction) => (
                <ListItem
                  key={redaction.id}
                  align="first-line"
                  label={(
                    <Text weight="semibold" hasTabularNumbers>
                      <DateText value={redaction.createdAt} withTime />
                    </Text>
                  )}
                  description={(
                    <TightStack as="span">
                      <InlineFacts
                        items={[
                          <Text key="fields" type="supporting" color="secondary">
                            Hidden: {formatRedactedFieldList(redaction.redactedFields)}
                          </Text>,
                          <Identifier key="fingerprint" value={redaction.redactedDigest} label="redacted copy fingerprint" />,
                        ]}
                      />
                      <Text color="secondary">{redaction.reason}</Text>
                    </TightStack>
                  )}
                  endContent={narrow ? (
                    <MoreMenu
                      label={`Actions for redacted copy ${redaction.id}`}
                      alignment="end"
                      isDisabled={downloadingId !== null}
                      items={[
                        { id: "view", label: "View", onClick: () => onView(redaction) },
                        { id: "download", label: "Download", onClick: () => onDownload(redaction) },
                      ]}
                    />
                  ) : (
                    <Actions>
                      <Button
                        label="View"
                        aria-label={`View redacted copy ${redaction.id}`}
                        variant="ghost"
                        onClick={() => onView(redaction)}
                      />
                      <Button
                        label="Download"
                        aria-label={`Download redacted copy ${redaction.id}`}
                        variant="ghost"
                        isLoading={downloadingId === redaction.id}
                        isDisabled={downloadingId !== null}
                        onClick={() => onDownload(redaction)}
                      />
                    </Actions>
                  )}
                />
              ))}
            </Rows>
            {query.isFetchNextPageError && (
              <PageFailure
                kind="load"
                title="Could not load more redacted copies"
                description="Try loading older redacted copies again."
                onRetry={() => void query.fetchNextPage()}
              />
            )}
            {query.hasNextPage && (
              <Actions stretchBelow="narrow">
                <Button
                  label="Load more redacted copies"
                  variant="secondary"
                  isLoading={query.isFetchingNextPage}
                  onClick={() => void query.fetchNextPage()}
                />
              </Actions>
            )}
          </ContentStack>
        ) : (
          <Text color="secondary">
            No redacted copies created for this revision yet. Redacted copies hide selected fields while keeping the original evidence unchanged.
          </Text>
        )}
      </Region>
    </>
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
  onBack,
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
  onBack: () => void;
  onEvidenceSynced?: (evidence: Check) => void;
  onReviewNotFound?: (checkId: string, scope: ReviewNotFoundScope) => void;
  onAccessChange?: (error?: ApiError) => void;
}) {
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
      const bundle = action === "bundle";
      const fetchArtifact = bundle ? downloadVerificationBundle : exportCheck;
      const blob = await fetchArtifact(check.id, access.workspaceId, controller.signal);
      if (controller.signal.aborted) return;
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = bundle ? "evidence-bundle.tar" : "evidence.json";
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1_000);
      toast.done(bundle ? "Verification bundle downloaded" : "Evidence downloaded");
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && failure.status === 401) {
        onAccessChange?.(failure);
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
        toast.done("Redacted copy downloaded");
      }
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (isAuthError(failure)) {
        onAccessChange?.(failure);
      } else if (apiErrorCode(failure) === "evidence_tombstoned") {
        toast.failed("This redacted copy was deleted under retention.");
      } else {
        toast.failed("Could not download this redacted copy.");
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
  const checkMenuItems = [
    ...(canExport && check.bundleAvailable === true ? [{
      label: "Download verification bundle",
      isDisabled: exporting !== undefined,
      onClick: () => void downloadEvidence("bundle"),
    }] : []),
    ...(access && canPlaceLegalHold ? [{
      label: "Place legal hold",
      onClick: openPlaceHold,
    }] : []),
  ];

  const needsAttention = check.status === "failed" || check.status === "insufficient_evidence";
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
      <ContentStack as="article" id="check-detail" aria-labelledby="selected-check">
        <TightStack as="header">
          <Breadcrumbs label="Check navigation">
            <BreadcrumbItem
              href={checksHref}
              onClick={(event) => {
                if (!isPlainLinkClick(event)) return;
                event.preventDefault();
                onBack();
              }}
            >
              Checks
            </BreadcrumbItem>
          </Breadcrumbs>
          {canExport || checkMenuItems.length > 0 ? (
            <InlineRow justify="between" vAlign="start">
              <Heading level={2} id="selected-check" tabIndex={-1} ref={headingRef}>
                {check.title}
              </Heading>
              <Actions align="end" stretchBelow="narrow">
                {canExport && (
                  <Button
                    label="Download evidence"
                    variant="secondary"
                    isLoading={exporting === "export"}
                    isDisabled={exporting !== undefined}
                    onClick={() => void downloadEvidence("export")}
                  />
                )}
                {checkMenuItems.length > 0 && (
                  <MoreMenu
                    ref={holdMenuRef}
                    label="More check actions"
                    alignment="end"
                    isDisabled={exporting !== undefined}
                    items={checkMenuItems}
                  />
                )}
              </Actions>
            </InlineRow>
          ) : (
            <Heading level={2} id="selected-check" tabIndex={-1} ref={headingRef}>
              {check.title}
            </Heading>
          )}
          <InlineRow>
            <CheckResultBadge result={check.status} />
            {hasLegalHold && <LifecycleText kind="retention" state="active_hold" />}
          </InlineRow>
          <WrittenText as="p" color={needsAttention ? "primary" : "secondary"}>
            {check.description}
          </WrittenText>
        </TightStack>

        <Facts placement="peek">
          <CheckSourceFacts check={check} access={access} />
          <MetadataListItem label="Checked"><DateText value={check.checkedAt} withTime /></MetadataListItem>
          {notDemo && (
            <MetadataListItem label="Retention due">
              {effectiveRetentionDueAt ? (
                <DateText value={effectiveRetentionDueAt} withTime />
              ) : (
                <LifecycleText kind="retention" state="not_set" />
              )}
            </MetadataListItem>
          )}
          {blockers.length > 0 && (
            <MetadataListItem label="Active holders">
              <TightStack>
                {blockers.map((blocker) => {
                  const href = retentionHolderHref(blocker, access);
                  return (
                    <Text key={`${blocker.kind}:${blocker.id}`}>
                      {href ? <Link href={href} hasUnderline>{blocker.label}</Link> : blocker.label}
                      {blocker.reason ? ` — ${blocker.reason}` : ""}
                    </Text>
                  );
                })}
              </TightStack>
            </MetadataListItem>
          )}
        </Facts>

        {showConnectorRemediation && access && onAccessChange && (
          <ConnectorRemediation
            key={`${access.workspaceId}:${access.memberId}:${check.id}`}
            check={check}
            access={access}
            controller={connectorRemediation}
            onAccessChange={onAccessChange}
          />
        )}

        {showGithubRemediation && access && onAccessChange && (
          <EvidenceRemediationWorkflow
            key={JSON.stringify([...sessionScopeKey(access), check.id])}
            check={check}
            checks={checks}
            access={access}
            controller={githubRemediation}
            onAccessChange={onAccessChange}
          />
        )}

        {showPromotedException && access && onAccessChange && review.state.kind === "ready" && (
          <>
            <Divider />
            <ExceptionGovernance
              key={JSON.stringify([...sessionScopeKey(access), check.id, review.state.review.evidenceRevisionDigest])}
              access={access}
              checkId={check.id}
              checkTitle={check.title}
              digest={review.state.review.evidenceRevisionDigest}
              factsPlacement="peek"
              revalidateSession={review.revalidateSession}
              onCheckUnavailable={onAccessChange}
              reloadEvidence={() => review.reloadReview(false)}
            />
          </>
        )}

        <Divider />

        <Region title="Rule" level={3} headingId="rule-heading">
          <Text as="p">{check.rule}</Text>
        </Region>

        <Region title="Observations" level={3} headingId="observation-heading">
          {check.observations.length ? (
            <Rows listStyle="decimal">
              {check.observations.map((observation) => (
                <ListItem
                  key={observation.id}
                  label={<Text type="label" weight="semibold">{observation.label}</Text>}
                  description={(
                    <TightStack as="span">
                      <InlineFacts
                        items={[
                          <bdi key="source">{observation.source}</bdi>,
                          <DateText key="recorded" value={observation.recordedAt} withTime />,
                        ]}
                      />
                      <WrittenText>
                        {observationDetail(observation.detail)}
                      </WrittenText>
                    </TightStack>
                  )}
                />
              ))}
            </Rows>
          ) : (
            <Text as="p" color="secondary">No observations were recorded for this check.</Text>
          )}
        </Region>

        <Collapsible
          defaultIsOpen={false}
          trigger={<Text as="span" type="label" weight="semibold" id="check-details-heading">Details</Text>}
        >
          <Facts placement="peek">
            <MetadataListItem label="Check"><Identifier value={check.id} label="check" /></MetadataListItem>
            {observationIdentifierItems(check.observations)}
            {revisionDigest !== undefined && (
              <MetadataListItem label="Revision fingerprint">
                <Identifier value={revisionDigest} label="revision fingerprint" />
              </MetadataListItem>
            )}
          </Facts>
        </Collapsible>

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
          <>
            <Divider />
            <FollowUpDraft
              key={`${access.workspaceId}:${access.memberId}:${check.id}`}
              access={access}
              checkId={check.id}
              evidenceRevisionDigest={revisionDigest}
              controller={draft}
              onAccessChange={onAccessChange}
            />
          </>
        )}

        {showAuditorReview && !hideEmptyOperatorReview && access && onAccessChange && onEvidenceSynced && onReviewNotFound && (
          <>
            <Divider />
            <AuditorReview
              key={JSON.stringify([...sessionScopeKey(access), check.id])}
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
          </>
        )}
      </ContentStack>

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
