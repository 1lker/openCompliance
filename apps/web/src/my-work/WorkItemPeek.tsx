import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/workspaceAdmin";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { lazy, Suspense, useMemo, useState } from "react";
import type { WorkspaceAccess } from "../api";
import ControlPeekById from "../controls/ControlPeekById";
import { EvidenceRequestStatus, ReviewFacts } from "../controls/EvidenceRequestFacts";
import { awaitsSubmission, readEvidenceRequest } from "../controls/evidenceRequestTransport";
import { AssignFindingRemediationDrawer } from "../external-findings/AssignFindingRemediationDrawer";
import RequestSubmissionDrawer from "../controls/RequestSubmissionDrawer";
import { ControlScopeError } from "../controls/transport";
import CheckPeek from "../evidence/CheckPeek";
import { checkSubjectText } from "../evidence/CheckSourceFacts";
import { MemberPerson } from "../people/useMemberPeople";
import { ComputerStatementDrawer } from "../people-register/ComputerStatementDrawer";
import MyTrainingPeek from "../people-register/MyTrainingPeek";
import RemediationTaskDrawer from "../remediation/RemediationTaskDrawer";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { isProgramRecordId } from "../program-scope/transport";
import { evidenceRequestHref } from "../overdue-evidence/transport";
import { Person } from "../ui/Person";
import { DueText } from "../ui/status/DueText";
import { sessionScopeKey } from "../shared/access";
import { isAuthError, isNotFoundError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts, PageFailure } from "../ui/layout";
import { OriginScope } from "../ui/layout/OriginScope";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import { isRoleRestricted } from "../workspace-session/selectors";
import { OwnActionDrawer } from "./OwnActionDrawer";
import type { AdHocTask } from "./adHocTasks";
import { AdHocTaskDrawer } from "./AdHocTaskDrawer";
import { AdHocTaskForm } from "./AdHocTaskForm";
import { opensOwnAction, workItemKey as workItemPeekKey, workRowHref, type WorkItem } from "./transport";
import {
  isPeekableWorkItem,
  workKindLabel,
  rowTitle,
  opensFindingAssignment,
  opensTaskInPlace,
  type OpenMode,
  type QueueRow,
} from "./WorkTable";

/** Loads with the first request that opens, so My work itself does not carry the comment editor. */
const RecordComments = lazy(() => import("../comments/RecordComments"));

export { isPeekableWorkItem, workKindLabel, opensTaskInPlace, workItemPeekKey, type OpenMode, type QueueRow };

/** Updates only the `?peek=` parameter on a canonical view search string. */
export function workPeekSearch(currentSearch: string, nextPeek: string | null): string {
  const params = new URLSearchParams(currentSearch);
  if (nextPeek) params.set("peek", nextPeek);
  else params.delete("peek");
  const query = params.toString();
  return query ? `?${query}` : "";
}

/** The request and control a notice's `evidence_request:<request ID>:<control ID>` names; a queue row's key has no control. */
function linkedEvidenceRequest(peekKey: string | null): { id: string; parentId: string } | null {
  const [kind, id, parentId] = peekKey?.split(":") ?? [];
  return kind === "evidence_request" && id && parentId && isProgramRecordId(id) && isProgramRecordId(parentId)
    ? { id, parentId }
    : null;
}

function EvidenceRequestPeek({
  access,
  item,
  requestId,
  controlId,
  openHref,
  originLabel,
  focusKey,
  onPrevious,
  onNext,
  hasNavigation,
  onClose,
  onUpload,
}: {
  access: WorkspaceAccess;
  /** The queue row; absent when a notice opened a request the queue does not show. */
  item?: QueueRow;
  requestId: string;
  controlId: string;
  openHref: string;
  originLabel?: string;
  focusKey?: string | null;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation?: boolean;
  onClose: () => void;
  onUpload?: () => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const { t: controlText } = useTranslation("controls-frameworks");
  const query = useQuery({
    queryKey: ["evidence-request-peek", ...sessionScopeKey(access), controlId, requestId],
    queryFn: ({ signal }) => readEvidenceRequest(access, controlId, requestId, withRequestTimeout(signal)),
    retry: false,
  });

  const unavailable = query.isError
    && (query.error instanceof ControlScopeError || isNotFoundError(query.error) || isAuthError(query.error));
  const failed = query.isError && !unavailable;
  const request = !unavailable ? query.data : undefined;
  const loadFailed = failed && !request;
  const refreshFailed = failed && Boolean(request);
  const loading = query.isPending && !request;
  const canOpen = !isRoleRestricted(access, "controls");
  const isOwnRequest = item
    ? item.primaryAction === "upload_evidence" && (item.owner == null || item.owner.id === access.memberId)
    : request?.assigneeMemberId === access.memberId;
  const canUpload = Boolean(onUpload)
    && isOwnRequest
    && Boolean(request && awaitsSubmission(request));

  const subtitle = request
    ? t("myWork.peek.requestRevision", {
      title: (item?.title ?? request.controlTitle) === request.controlTitle ? t("myWork.kind.evidence_request") : request.controlTitle,
      revision: formatInlineCount(request.controlRevision),
    })
    : t("myWork.kind.evidence_request");

  const footer = Boolean(request) && (canOpen || canUpload) ? (
    <>
      {canOpen && (
        <OriginScope origin={originLabel}>
          <Button
            label={t("myWork.peek.full")}
            variant="secondary"
            href={openHref}
          />
        </OriginScope>
      )}
      {canUpload && (
        <Button
          label={t("myWork.step.upload_evidence")}
          variant="primary"
          onClick={onUpload}
        />
      )}
    </>
  ) : undefined;

  return (
    <PeekPanel
      title={item?.title ?? request?.controlTitle ?? t("myWork.kind.evidence_request")}
      subtitle={item || request ? subtitle : undefined}
      isOpen
      wholeTimes
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      focusKey={focusKey}
      footer={footer}
    >
      {loading ? (
        <PeekSkeleton label={t("myWork.peek.loading")} />
      ) : loadFailed ? (
        <PageFailure
          kind="load"
          title={t("myWork.peek.failed")}
          isRetrying={query.isRefetching}
          onRetry={() => void query.refetch()}
        />
      ) : unavailable || !request ? (
        <PageFailure
          kind="denied"
          title={t("myWork.peek.unavailable")}
          description={t("myWork.peek.closed")}
        />
      ) : (
        <>
          <ContentStack>
            {refreshFailed && (
              <PageFailure
                kind="refresh"
                title={t("myWork.peek.refresh")}
                description={query.dataUpdatedAt > 0 ? undefined : t("myWork.peek.lastLoaded")}
                loadedAt={query.dataUpdatedAt > 0 ? query.dataUpdatedAt : undefined}
                isRetrying={query.isRefetching}
                onRetry={() => void query.refetch()}
              />
            )}
            <Facts placement="peek">
              <MetadataListItem label={request.status === "submitted" ? t("myWork.status") : t("myWork.date.due")}>
                <EvidenceRequestStatus request={request} />
              </MetadataListItem>
              {request.period && (
                <MetadataListItem label={t("myWork.peek.period")}>
                  <Text>
                    <DateText value={request.period.start} /> – <DateText value={request.period.end} />
                  </Text>
                </MetadataListItem>
              )}
              {request.assignee && (
                <MetadataListItem label={t("myWork.peek.assignee")}>
                  <MemberPerson person={request.assignee} operator={request.assigneeActive} />
                </MetadataListItem>
              )}
            </Facts>
          </ContentStack>

          <PeekBlock title={t("myWork.peek.prompt")}>
            <WrittenText>{request.prompt}</WrittenText>
          </PeekBlock>

          {request.review && (
            <PeekBlock title={controlText("internalReview")}>
              <ReviewFacts review={request.review} />
            </PeekBlock>
          )}

          <Suspense fallback={null}>
            <RecordComments key={`comments:${request.id}`} access={access} kind="evidence_request" recordId={request.id} />
          </Suspense>
        </>
      )}
    </PeekPanel>
  );
}

export type WorkItemPeekProps = {
  access: WorkspaceAccess;
  rows: readonly QueueRow[];
  /** Open items the list does not show (a preview of the queue). A `?peek=` link to one opens it; stepping stays within `rows`. */
  unlistedRows?: readonly QueueRow[];
  ready?: boolean;
  peekKey: string | null;
  actionItem?: WorkItem;
  originLabel: string;
  onStepPeek: (nextKey: string) => void;
  onClosePeek: () => void;
  onStartAction?: (item: WorkItem) => void;
  onCloseAction: () => void;
  onAccessError: (failure: unknown) => void;
  /** Called after an in-place submission or remediation action succeeds so the queue refreshes. */
  onMutated: (message: string, submitted: boolean) => void;
};

/**
 * Shared record peek and in-place action overlay for Home's Needs attention queue and My work.
 * Opens controls, checks, evidence requests, and remediation tasks over the list with `J`/`K`
 * stepping and portal-safe cross-area origin tagging.
 */
export default function WorkItemPeek({
  access,
  rows,
  unlistedRows,
  ready = true,
  peekKey,
  actionItem,
  originLabel,
  onStepPeek,
  onClosePeek,
  onStartAction,
  onCloseAction,
  onAccessError,
  onMutated,
}: WorkItemPeekProps) {
  const { t } = useTranslation("workspace-admin");
  const inMyWork = useWorkspaceRoute().view === "my-work";
  const [editingTask, setEditingTask] = useState<AdHocTask | null>(null);
  const steppableRows = useMemo(
    () => rows.filter((row) => isPeekableWorkItem(row, access, inMyWork)),
    [rows, access, inMyWork],
  );

  const peekRemediationTaskId = !actionItem && peekKey?.startsWith("remediation_task:")
    ? peekKey.slice("remediation_task:".length).trim() || null
    : null;
  const remediationTaskId = actionItem?.kind === "remediation_task"
    ? actionItem.id
    : peekRemediationTaskId;
  const remediationOpenedViaPeek = actionItem?.kind !== "remediation_task" && peekRemediationTaskId !== null;
  const linkedRequest = useMemo(() => (inMyWork ? linkedEvidenceRequest(peekKey) : null), [inMyWork, peekKey]);
  const [isAnsweringLinked, setAnsweringLinked] = useState(false);
  const linkedAnswer = isAnsweringLinked && !actionItem ? linkedRequest : null;
  const evidenceRequest = useMemo(
    () => (actionItem?.kind === "evidence_request" && actionItem.parentId
      ? { id: actionItem.id, parentId: actionItem.parentId }
      : linkedAnswer),
    [actionItem, linkedAnswer],
  );

  const ownAction = actionItem?.parentId && opensOwnAction(actionItem, access)
    ? { item: actionItem, parentId: actionItem.parentId, isOverdue: rows.some((row) => row.kind === actionItem.kind && row.id === actionItem.id && row.group === "overdue") }
    : null;
  const findingAssignment = actionItem && opensFindingAssignment(actionItem, access) ? actionItem : null;

  // Transient form-drawer actions (`Upload evidence`, `RemediationTaskDrawer`) replace any open peek (DESIGN.md §1.6).
  const activePeek = useMemo(() => {
    if (actionItem || linkedAnswer || peekRemediationTaskId || !peekKey || !ready) return null;
    const rowKey = linkedRequest ? workItemPeekKey({ kind: "evidence_request", id: linkedRequest.id }) : peekKey;
    const peekItem = rows.find((row) => workItemPeekKey(row) === rowKey)
      ?? unlistedRows?.find((row) => workItemPeekKey(row) === rowKey);
    // A notice's request may have left the queue, or be further down than the queue has loaded.
    if (!peekItem && linkedRequest) return { kind: "request" as const, ...linkedRequest };
    // Completed tasks have left the queue. The task endpoint still checks the
    // workspace and the member's access before opening the record.
    if (inMyWork && !peekItem && peekKey.startsWith("ad_hoc_task:")) {
      const taskId = peekKey.slice("ad_hoc_task:".length);
      if (isProgramRecordId(taskId)) return { kind: "task" as const, taskId };
    }
    if (!peekItem || !isPeekableWorkItem(peekItem, access, inMyWork)) {
      return { kind: "unavailable" as const, hasItem: Boolean(peekItem) };
    }
    const focusKey = workItemPeekKey(peekItem);
    const stepIndex = steppableRows.findIndex((row) => row.rowKey === peekItem.rowKey);
    const previousItem = stepIndex > 0 ? steppableRows[stepIndex - 1] : undefined;
    const nextItem = stepIndex >= 0 && stepIndex < steppableRows.length - 1 ? steppableRows[stepIndex + 1] : undefined;
    const hasNavigation = stepIndex >= 0 && steppableRows.length > 1;
    const openHref = workRowHref(peekItem, peekItem.group, access);
    return {
      kind: "item" as const,
      peekItem,
      focusKey,
      previousKey: previousItem ? workItemPeekKey(previousItem) : undefined,
      nextKey: nextItem ? workItemPeekKey(nextItem) : undefined,
      hasNavigation,
      openHref,
    };
  }, [access, actionItem, inMyWork, linkedAnswer, linkedRequest, peekKey, peekRemediationTaskId, ready, rows, steppableRows, unlistedRows]);

  return (
    <>
      <OverlayPresence value={remediationTaskId}>
        {(taskId) => (
          <RemediationTaskDrawer
            access={access}
            taskId={taskId}
            originLabel={originLabel}
            onClose={remediationOpenedViaPeek ? onClosePeek : onCloseAction}
            onAccessError={onAccessError}
            onFixed={(message) => {
              if (remediationOpenedViaPeek) onClosePeek();
              else onCloseAction();
              onMutated(message, false);
            }}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={ownAction}>
        {(action) => (
          <OwnActionDrawer
            key={workItemPeekKey(action.item)}
            access={access}
            item={action.item}
            parentId={action.parentId}
            isOverdue={action.isOverdue}
            onClose={onCloseAction}
            onCompleted={(message) => {
              onCloseAction();
              onMutated(message, false);
            }}
            onAccessError={onAccessError}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={findingAssignment}>
        {(finding) => (
          <AssignFindingRemediationDrawer
            access={access}
            findingId={finding.id}
            findingTitle={finding.title}
            remediationOwner={finding.owner ?? null}
            isConfirmed
            task={null}
            onClose={onCloseAction}
            onAssigned={(_saved, ownerChanged) => {
              onCloseAction();
              onMutated(ownerChanged ? t("audit-review:ownerChanged") : t("myWork.peek.assigned"), false);
            }}
            onAccessChange={onAccessError}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={evidenceRequest}>
        {(activeItem) => (
          <RequestSubmissionDrawer
            access={access}
            controlId={activeItem.parentId}
            requestId={activeItem.id}
            onClose={linkedAnswer ? () => setAnsweringLinked(false) : onCloseAction}
            onAccessError={onAccessError}
            onSubmitted={(message) => {
              if (linkedAnswer) {
                setAnsweringLinked(false);
                onClosePeek();
              } else onCloseAction();
              onMutated(message, true);
            }}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={activePeek}>
        {(active) => {
          if (active.kind === "unavailable") {
            return (
              <PeekPanel title={t("myWork.peek.itemUnavailable")} isOpen onClose={onClosePeek}>
                <PageFailure
                  kind="denied"
                  title={active.hasItem ? t("myWork.peek.direct") : t("myWork.peek.gone")}
                  description={active.hasItem
                    ? t("myWork.peek.directHint")
                    : t("myWork.peek.refreshHint")}
                />
              </PeekPanel>
            );
          }

          if (active.kind === "request") {
            return (
              <EvidenceRequestPeek
                key={active.id}
                access={access}
                requestId={active.id}
                controlId={active.parentId}
                openHref={evidenceRequestHref(active.parentId, active.id)}
                originLabel={originLabel}
                focusKey={active.id}
                onClose={onClosePeek}
                onUpload={() => setAnsweringLinked(true)}
              />
            );
          }

          if (active.kind === "task" || active.peekItem.kind === "ad_hoc_task") {
            const taskId = active.kind === "task" ? active.taskId : active.peekItem.id;
            return (
              <AdHocTaskDrawer
                key={taskId}
                access={access}
                taskId={taskId}
                originLabel={originLabel}
                onClose={onClosePeek}
                onEdit={(task) => {
                  onClosePeek();
                  setEditingTask(task);
                }}
                onChanged={(message) => {
                  onClosePeek();
                  onMutated(message, false);
                }}
                onAccessError={onAccessError}
              />
            );
          }

          const { peekItem, focusKey, previousKey, nextKey, hasNavigation, openHref } = active;
          const onPrevious = previousKey ? () => onStepPeek(previousKey) : undefined;
          const onNext = nextKey ? () => onStepPeek(nextKey) : undefined;

          if (peekItem.kind === "data_subject_request" || peekItem.kind === "management_review") {
            const request = peekItem.kind === "data_subject_request";
            const scheduled = !request && peekItem.id === "cadence";
            const state = peekItem.group === "overdue" ? "overdue"
              : peekItem.group === "dueToday" ? "due_today" : "none";
            return (
              <PeekPanel
                title={rowTitle(peekItem)}
                subtitle={workKindLabel(peekItem.kind)}
                size="default"
                isOpen
                focusKey={focusKey}
                onPrevious={onPrevious}
                onNext={onNext}
                hasNavigation={hasNavigation}
                onClose={onClosePeek}
                footer={(
                  <OriginScope origin={originLabel}>
                    <Button label={t("myWork.peek.full")} variant="secondary" href={openHref} />
                  </OriginScope>
                )}
              >
                <Facts placement="peek">
                  <MetadataListItem label={request || scheduled ? t("myWork.peek.deadline") : t("myWork.peek.meeting")}>
                    <DueText state={state} date={peekItem.dueOn} />
                  </MetadataListItem>
                  {request && (
                    <MetadataListItem label={t("myWork.owner")}>
                      <Person
                        person={peekItem.owner ?? null}
                        operator={peekItem.ownerActive ?? undefined}
                        emptyLabel={t("myWork.scope.no_owner")}
                        nameContent={peekItem.owner && !peekItem.owner.displayName.trim() ? t("members.unnamed") : undefined}
                      />
                    </MetadataListItem>
                  )}
                  {peekItem.revision !== null && (
                    <MetadataListItem label={t("myWork.peek.revision")}>{formatInlineCount(peekItem.revision)}</MetadataListItem>
                  )}
                </Facts>
                <PeekBlock title={t("myWork.peek.next")}>
                  <WrittenText>{peekItem.detail || (request ? t("myWork.peek.review")
                    : scheduled ? t("myWork.peek.schedule") : t("myWork.peek.complete"))}</WrittenText>
                </PeekBlock>
              </PeekPanel>
            );
          }

          if (
            peekItem.kind === "control_review"
            || peekItem.kind === "control_owner"
            || peekItem.kind === "setup_evidence"
          ) {
            const controlId = peekItem.kind === "setup_evidence" ? peekItem.parentId : peekItem.id;
            if (controlId) {
              return (
                <ControlPeekById
                  access={access}
                  controlId={controlId}
                  tab={peekItem.kind === "setup_evidence" ? "evidence" : undefined}
                  revision={peekItem.revision ?? undefined}
                  originLabel={originLabel}
                  focusKey={focusKey}
                  onPrevious={onPrevious}
                  onNext={onNext}
                  hasNavigation={hasNavigation}
                  onClose={onClosePeek}
                />
              );
            }
          }

          if (
            (peekItem.kind === "failed_check"
              || peekItem.kind === "insufficient_evidence"
              || peekItem.kind === "exception_decision"
              || peekItem.kind === "expired_exception"
              || peekItem.kind === "review_follow_up")
            && peekItem.checkId
          ) {
            return (
              <CheckPeek
                access={access}
                checkId={peekItem.checkId}
                openHref={openHref}
                fallbackTitle={peekItem.title}
                fallbackSubtitle={peekItem.detail
                  ? checkSubjectText({ repository: peekItem.detail, selfReported: peekItem.selfReported })
                  : undefined}
                originLabel={originLabel}
                focusKey={focusKey}
                onPrevious={onPrevious}
                onNext={onNext}
                hasNavigation={hasNavigation}
                onAccessError={onAccessError}
                onAssigned={(message) => {
                  onClosePeek();
                  onMutated(message, true);
                }}
                onClose={onClosePeek}
              />
            );
          }

          if (peekItem.kind === "evidence_request" && peekItem.parentId) {
            return (
              <EvidenceRequestPeek
                key={focusKey}
                access={access}
                item={peekItem}
                requestId={peekItem.id}
                controlId={peekItem.parentId}
                openHref={openHref}
                originLabel={originLabel}
                focusKey={focusKey}
                onPrevious={onPrevious}
                onNext={onNext}
                hasNavigation={hasNavigation}
                onClose={onClosePeek}
                onUpload={onStartAction && (() => onStartAction(peekItem))}
              />
            );
          }

          if (peekItem.kind === "device_statement") {
            return (
              <ComputerStatementDrawer
                key={focusKey}
                access={access}
                onClose={onClosePeek}
                onAccessError={onAccessError}
                onSaved={(message) => {
                  onClosePeek();
                  onMutated(message, false);
                }}
              />
            );
          }

          if (peekItem.kind === "training") {
            return (
              <MyTrainingPeek
                key={focusKey}
                access={access}
                trainingId={peekItem.id}
                fallbackTitle={peekItem.title}
                focusKey={focusKey}
                onPrevious={onPrevious}
                onNext={onNext}
                hasNavigation={hasNavigation}
                onClose={onClosePeek}
                onAccessError={onAccessError}
                onCompleted={(message) => {
                  onClosePeek();
                  onMutated(message, false);
                }}
              />
            );
          }

          return (
            <PeekPanel title={t("myWork.peek.itemUnavailable")} isOpen onClose={onClosePeek}>
              <PageFailure
                kind="denied"
                title={t("myWork.peek.direct")}
                description={t("myWork.peek.directHint")}
              />
            </PeekPanel>
          );
        }}
      </OverlayPresence>
      <OverlayPresence value={editingTask}>
        {(task) => (
          <AdHocTaskForm
            access={access}
            task={task}
            today={null}
            onClose={() => setEditingTask(null)}
            onSaved={(_saved, message) => {
              setEditingTask(null);
              onMutated(message, false);
            }}
            onAccessError={onAccessError}
          />
        )}
      </OverlayPresence>
    </>
  );
}
