import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { RetryButton } from "../privacy/PrivacyFeedback";
import type { WorkspaceAccess } from "../api";
import { myWorkKeys } from "../my-work/queries";
import { ApiError } from "../shared/apiError";
import { isProgramRecordId } from "../program-scope/transport";
import RemediationTaskDrawer from "../remediation/RemediationTaskDrawer";
import { useRecordTitle } from "../ui/documentTitle";
import { useActionToast } from "../ui/feedback";
import { ContentStack, Facts, Page, PageFailure, PageHeaderMenu } from "../ui/layout";
import { usePageHostContext } from "../ui/layout/PageHostContext";
import { WayfindingBreadcrumbs } from "../ui/layout/WayfindingBreadcrumbs";
import { stopUnlessDeferred } from "../ui/overlay/formAuthGuard";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { OwnerField } from "../ui/people/OwnerField";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { meets } from "../workspace-session/capabilities";
import { dsrKeys, getDataSubjectRequest } from "./api";
import {
  AnonymiseRequestDialog,
  ExtendDeadlineDialog,
  PauseClockDialog,
  RecordOutcomeDialog,
  ResumeClockDialog,
  VerifyIdentityDialog,
} from "./DsrActionDialogs";
import { DsrDetailDeadlineSection, hasDeadlineRecord } from "./DsrDetailDeadlineSection";
import { DsrDetailEngagementsSection } from "./DsrDetailEngagementsSection";
import { DsrDetailOutcomeSection } from "./DsrDetailOutcomeSection";
import { DsrDetailRequesterSection } from "./DsrDetailRequesterSection";
import { DsrDetailRetentionSection } from "./DsrDetailRetentionSection";
import { DsrDetailWorkflowSection } from "./DsrDetailWorkflowSection";
import { DsrFormDrawer } from "./DsrFormDrawer";
import { DsrDeadlineText, DsrQueueStateText, DsrVerificationText } from "./DsrStatus";
import {
  AcceptRequestDialog,
  CloseSystemTaskDialog,
  ReassignSystemTaskOwnerDialog,
} from "./DsrTaskDialogs";
import {
  formatDate,
  DSR_PRIMARY_ACTION_LABELS,
  dsrFullTitle,
  dsrPrimaryAction,
  formatRightTypes,
  hasIdentifyingValues,
  isDsrClosed,
  openSystemTaskCount,
} from "./format";
import { useDsrOwnerSave } from "./ownerSave";
import { RequestOutcome } from "./RequestOutcome";
import type {
  DataSubjectRequestDetail,
  DataSubjectRequestDetailResponse,
  DsrAffectedSystem,
} from "./types";
import { RecordNotFound } from "../ui/states";

type ActiveDialog =
  | "identity"
  | "pause"
  | "resume"
  | "extend"
  | "accept"
  | "response"
  | "anonymise"
  | null;

function canPauseForVerification(request: DataSubjectRequestDetail): boolean {
  return (
    !request.clockPaused
    && request.identityVerificationStatus !== "verified"
    && request.identityVerificationStatus !== "not_needed"
  );
}

export type DataSubjectRequestDetailPageProps = {
  access: WorkspaceAccess;
  requestId: string;
  backHref: string;
  onBack: () => void;
  onAccessChange: (error?: ApiError) => void;
  onChanged?: (detail: DataSubjectRequestDetail) => void;
};

/**
 * Full record page for a single data subject request (Astryx `detail-page` with `table-page`
 * unframed facts strip inside a 960 px mixed-content column; DESIGN.md Pattern 1).
 */
export function DataSubjectRequestDetailPage({
  access,
  requestId,
  backHref,
  onBack,
  onAccessChange,
  onChanged,
}: DataSubjectRequestDetailPageProps) {
  const { t } = useTranslation("privacy");
  const validId = isProgramRecordId(requestId);
  const host = usePageHostContext();
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const ownerSave = useDsrOwnerSave(access);
  const headingRef = useRef<HTMLHeadingElement>(null);
  const [dialog, setDialog] = useState<ActiveDialog>(null);
  const [editing, setEditing] = useState(false);
  const [openTaskId, setOpenTaskId] = useState<string | null>(null);
  const [reassignSystem, setReassignSystem] = useState<DsrAffectedSystem | null>(null);
  const [closeSystem, setCloseSystem] = useState<DsrAffectedSystem | null>(null);

  const onTaskAccessError = useCallback((failure: unknown) => {
    onAccessChange(failure instanceof ApiError ? failure : undefined);
    stopUnlessDeferred(() => setOpenTaskId(null));
  }, [onAccessChange]);

  const query = useQuery({
    queryKey: dsrKeys.detail(access, requestId),
    queryFn: ({ signal }) => getDataSubjectRequest(requestId, signal),
    enabled: validId,
  });

  const detailResponse = query.data;
  const request = detailResponse?.request;
  const loadedId = request?.id;
  useRecordTitle(request?.requesterRef);

  useEffect(() => {
    if (loadedId) headingRef.current?.focus();
  }, [loadedId]);

  const crumbs = (current: string) => (
    <Breadcrumbs label={t("dsr.navigation")}>
      <BreadcrumbItem
        href={backHref}
        onClick={(event) => {
          if (!isPlainLinkClick(event)) return;
          event.preventDefault();
          onBack();
        }}
      >
        {t("dsr.requests")}
      </BreadcrumbItem>
      <BreadcrumbItem isCurrent>{current}</BreadcrumbItem>
    </Breadcrumbs>
  );

  const isMissing = !validId
    || (query.error instanceof ApiError && (query.error.status === 404 || query.error.status === 400));

  if (isMissing) {
    return (
      <Page type="record" title={t("dsr.requestTitle")} breadcrumbs={crumbs(t("dsr.notFound"))}>
        <RecordNotFound
          title={t("dsr.requestNotFound")}
          description={t("actions.recordNotFoundHint")}
          back={{ href: backHref, label: t("dsr.backToRequests") }}
        />
      </Page>
    );
  }

  if (!detailResponse || !request) {
    if (query.isError) {
      return (
        <Page type="record" title={t("dsr.requestTitle")} breadcrumbs={crumbs(t("dsr.loadError"))}>
          <PageFailure
            kind="load"
            title={t("dsr.loadFailed")}
            action={<RetryButton onClick={() => void query.refetch()} />}
          />
        </Page>
      );
    }
    return (
      <Page type="record" hideHeader>
        <ContentStack aria-busy={query.isLoading || undefined}>
          <WayfindingBreadcrumbs
            areaBreadcrumbs={host?.areaBreadcrumbs}
            screenBreadcrumbs={crumbs(t("dsr.loading"))}
          />
          <PageSkeleton kind="record" label={t("dsr.loadingRequest")} hasSummary hasOutcome />
        </ContentStack>
      </Page>
    );
  }

  const { canManage, canReadRequesterDetails, settings } = detailResponse;
  const closed = isDsrClosed(request);
  const hasOpenTasks = openSystemTaskCount(request) > 0;
  // The panel's steps give the deadline of an open request and the state of its identity check. Once the request is closed
  // they no longer say what the deadline was, or that the identity was never verified, so those stay beside the content.
  const identity = request.identityVerificationStatus;
  const hasUnverifiedIdentity = closed && identity !== "verified" && identity !== "not_needed";
  const primary = dsrPrimaryAction(request, canManage);
  const canReadAllTasks = meets(access, "contribution:workspace");
  const canReadAssignedTasks = meets(access, "contribution:assigned_work");
  const nextOpenTask = canManage && !closed && hasOpenTasks
    ? (request.affectedSystems.find((system) => {
      const task = system.remediationTask;
      if (!task || task.status === "verified") return false;
      return canReadAllTasks || (canReadAssignedTasks && task.owner?.id === access.memberId);
    })?.remediationTask ?? null)
    : null;
  const canAnonymizeStoredDetails =
    !request.anonymisedAt && (!canReadRequesterDetails || hasIdentifyingValues(request.requesterDetails));

  function handleSaved(updated: DataSubjectRequestDetail, message: string) {
    setDialog(null);
    setEditing(false);
    setReassignSystem(null);
    queryClient.setQueryData<DataSubjectRequestDetailResponse>(
      dsrKeys.detail(access, requestId),
      (current) => (current ? { ...current, request: updated } : undefined),
    );
    void queryClient.invalidateQueries({ queryKey: dsrKeys.lists(access) });
    void queryClient.invalidateQueries({ queryKey: myWorkKeys.queue(access) });
    toast.done(message);
    onChanged?.(updated);
  }

  function handleTaskMutated(message: string) {
    setOpenTaskId(null);
    setCloseSystem(null);
    void queryClient.invalidateQueries({ queryKey: dsrKeys.detail(access, requestId) });
    void queryClient.invalidateQueries({ queryKey: dsrKeys.lists(access) });
    void queryClient.invalidateQueries({ queryKey: myWorkKeys.queue(access) });
    toast.done(message);
  }

  const menuItems = canManage
    ? !closed
      ? [
        { label: t("dsr.edit"), onClick: () => setEditing(true) },
        ...(primary !== "identity"
          ? [{ label: t("dsr.updateIdentity"), onClick: () => setDialog("identity") }]
          : []),
        ...(canPauseForVerification(request)
          ? [{ label: t("dsr.pauseForIdentity"), onClick: () => setDialog("pause") }]
          : []),
        ...(!request.extensionApplied
          ? [{ label: t("dsr.extend"), onClick: () => setDialog("extend") }]
          : []),
        ...(primary !== "response" && !request.clockPaused && !hasOpenTasks
          ? [{ label: t("dsr.recordResponse"), onClick: () => setDialog("response") }]
          : []),
      ]
      : canAnonymizeStoredDetails
        ? [{ label: t("dsr.anonymizeDetails"), variant: "destructive" as const, onClick: () => setDialog("anonymise") }]
        : []
    : [];

  const description = request.summary.trim()
    || t("dsr.requestReceived", { date: formatDate(request.receivedOn) });

  const overlays = (
    <>
      <DsrFormDrawer
        access={access}
        request={request}
        canReadRequesterDetails={canReadRequesterDetails}
        isOpen={editing}
        onClose={() => setEditing(false)}
        onSaved={handleSaved}
        onAccessChange={onAccessChange}
      />

      <VerifyIdentityDialog
        access={access}
        request={request}
        isOpen={dialog === "identity"}
        onClose={() => setDialog(null)}
        onSaved={handleSaved}
        onAccessChange={onAccessChange}
      />

      <PauseClockDialog
        access={access}
        request={request}
        isOpen={dialog === "pause"}
        onClose={() => setDialog(null)}
        onSaved={handleSaved}
        onAccessChange={onAccessChange}
      />

      <ResumeClockDialog
        access={access}
        request={request}
        isOpen={dialog === "resume"}
        onClose={() => setDialog(null)}
        onSaved={handleSaved}
        onAccessChange={onAccessChange}
      />

      <ExtendDeadlineDialog
        access={access}
        request={request}
        isOpen={dialog === "extend"}
        onClose={() => setDialog(null)}
        onSaved={handleSaved}
        onAccessChange={onAccessChange}
      />

      <RecordOutcomeDialog
        access={access}
        request={request}
        isOpen={dialog === "response"}
        onClose={() => setDialog(null)}
        onSaved={handleSaved}
        onAccessChange={onAccessChange}
      />

      <AnonymiseRequestDialog
        access={access}
        request={request}
        isOpen={dialog === "anonymise"}
        onClose={() => setDialog(null)}
        onSaved={handleSaved}
        onAccessChange={onAccessChange}
      />

      <AcceptRequestDialog
        access={access}
        request={request}
        isOpen={dialog === "accept"}
        onClose={() => setDialog(null)}
        onSaved={handleSaved}
        onAccessChange={onAccessChange}
      />

      <ReassignSystemTaskOwnerDialog
        access={access}
        request={request}
        system={reassignSystem}
        onClose={() => setReassignSystem(null)}
        onSaved={handleSaved}
        onAccessChange={onAccessChange}
      />

      <CloseSystemTaskDialog
        access={access}
        request={request}
        system={closeSystem}
        onClose={() => setCloseSystem(null)}
        onClosed={handleTaskMutated}
        onAccessChange={onAccessChange}
      />

      <OverlayPresence value={openTaskId}>
        {(activeTaskId) => (
          <RemediationTaskDrawer
            access={access}
            taskId={activeTaskId}
            currentDsrId={request.id}
            onClose={() => setOpenTaskId(null)}
            onFixed={handleTaskMutated}
            onAccessError={onTaskAccessError}
          />
        )}
      </OverlayPresence>
    </>
  );

  return (
    <Page
      type="record"
      breadcrumbs={crumbs(request.requesterRef)}
      title={dsrFullTitle(request)}
      summary={description}
      headingRef={headingRef}
      status={<DsrQueueStateText state={request.queueState} clockPaused={request.clockPaused} />}
      primaryAction={primary ? (
        <Button
          label={DSR_PRIMARY_ACTION_LABELS[primary]}
          variant="primary"
          onClick={() => setDialog(primary)}
        />
      ) : nextOpenTask ? (
        <Button
          label={nextOpenTask.status === "fixed" ? t("dsr.reviewSystemFix") : t("dsr.openSystemTask")}
          variant="primary"
          onClick={() => setOpenTaskId(nextOpenTask.id)}
        />
      ) : undefined}
      secondaryActions={menuItems.length > 0 ? (
        <PageHeaderMenu
          label={t("dsr.moreActions", { ref: request.requesterRef })}
          items={menuItems}
        />
      ) : undefined}
      notice={query.isError ? (
        <PageFailure
          kind="refresh"
          headingLevel={2}
          title={t("dsr.refreshFailed")}
          description={t("dsr.lastRecord")}
          action={<RetryButton onClick={() => void query.refetch()} />}
        />
      ) : undefined}
      facts={(
        <Facts placement="page" aria-label={t("dsr.summaryFacts")}>
          <MetadataListItem label={t("dsr.requestType")}>
            <Text>{formatRightTypes(request.requestTypes)}</Text>
          </MetadataListItem>
          {closed && (
            <MetadataListItem label={t("dsr.statutoryDeadline")}>
              <DsrDeadlineText request={request} />
            </MetadataListItem>
          )}
          {hasUnverifiedIdentity && (
            <MetadataListItem label={t("dsr.identityVerification")}>
              <DsrVerificationText status={identity} closed />
            </MetadataListItem>
          )}
          <MetadataListItem label={t("dsr.owner")}>
            <OwnerField
              access={access}
              owner={request.owner}
              canChange={canManage && !closed}
              onSave={(memberId) => ownerSave.save(request.id, memberId, onChanged)}
              onReload={() => ownerSave.reload(request.id)}
              onAuthFailure={onAccessChange}
            />
          </MetadataListItem>
        </Facts>
      )}
      plainFacts
      leadFacts={[t("dsr.owner"), t("dsr.statutoryDeadline")]}
      overlays={overlays}
    >
      <RequestOutcome request={request} />

      {hasDeadlineRecord(request) && <DsrDetailDeadlineSection request={request} />}

      <DsrDetailRequesterSection
        request={request}
        canReadRequesterDetails={canReadRequesterDetails}
        canManage={canManage}
        onEditRequest={canManage && !closed ? () => setEditing(true) : undefined}
      />

      <DsrDetailWorkflowSection
        access={access}
        request={request}
        canManage={canManage}
        onEditRequest={canManage && !closed ? () => setEditing(true) : undefined}
        onOpenTask={(taskId) => setOpenTaskId(taskId)}
        onReassignSystemTask={(system) => setReassignSystem(system)}
        onCloseSystemTask={(system) => setCloseSystem(system)}
        onSaved={handleSaved}
        onAccessChange={onAccessChange}
      />

      {/* While it is open, the panel above says what the answer waits for, and its button or the menu records it. */}
      {request.outcome && <DsrDetailOutcomeSection request={request} outcome={request.outcome} />}

      <DsrDetailEngagementsSection
        access={access}
        request={request}
        canManage={canManage}
        onSaved={handleSaved}
        onAccessChange={onAccessChange}
      />

      <DsrDetailRetentionSection
        key={request.id}
        access={access}
        request={request}
        canReadRequesterDetails={canReadRequesterDetails}
        settings={settings}
        onAccessChange={onAccessChange}
      />
    </Page>
  );
}
