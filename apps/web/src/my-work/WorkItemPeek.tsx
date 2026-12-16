import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import type { WorkspaceAccess } from "../api";
import ControlPeekById from "../controls/ControlPeekById";
import { EvidenceRequestStatus } from "../controls/EvidenceRequestFacts";
import { awaitsSubmission, readEvidenceRequest } from "../controls/evidenceRequestTransport";
import { AssignFindingRemediationDrawer } from "../external-findings/AssignFindingRemediationDrawer";
import RequestSubmissionDrawer from "../controls/RequestSubmissionDrawer";
import { ControlScopeError } from "../controls/transport";
import CheckPeek from "../evidence/CheckPeek";
import { checkSubjectText } from "../evidence/CheckSourceFacts";
import { MemberPerson } from "../people/useMemberPeople";
import MyTrainingPeek from "../people-register/MyTrainingPeek";
import RemediationTaskDrawer from "../remediation/RemediationTaskDrawer";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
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
import type { AdHocTask } from "./adHocTasks";
import { AdHocTaskDrawer } from "./AdHocTaskDrawer";
import { AdHocTaskForm } from "./AdHocTaskForm";
import { workItemKey as workItemPeekKey, workRowHref, type WorkItem } from "./transport";
import {
  isPeekableWorkItem,
  kindLabels,
  opensFindingAssignment,
  opensTaskInPlace,
  Why,
  type OpenItem,
  type OpenMode,
  type QueueRow,
} from "./WorkTable";

export { isPeekableWorkItem, kindLabels, opensTaskInPlace, Why, workItemPeekKey, type OpenItem, type OpenMode, type QueueRow };

/** Updates only the `?peek=` parameter on a canonical view search string. */
export function workPeekSearch(currentSearch: string, nextPeek: string | null): string {
  const params = new URLSearchParams(currentSearch);
  if (nextPeek) params.set("peek", nextPeek);
  else params.delete("peek");
  const query = params.toString();
  return query ? `?${query}` : "";
}

function EvidenceRequestPeek({
  access,
  item,
  controlId,
  openHref,
  originLabel,
  focusKey,
  onPrevious,
  onNext,
  hasNavigation,
  onClose,
  onStartAction,
}: {
  access: WorkspaceAccess;
  item: QueueRow;
  controlId: string;
  openHref: string;
  originLabel?: string;
  focusKey?: string | null;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation?: boolean;
  onClose: () => void;
  onStartAction?: (item: WorkItem) => void;
}) {
  const query = useQuery({
    queryKey: ["evidence-request-peek", ...sessionScopeKey(access), controlId, item.id],
    queryFn: ({ signal }) => readEvidenceRequest(access, controlId, item.id, withRequestTimeout(signal)),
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
  const isOwnRequest = item.owner === undefined || item.owner === null || item.owner.id === access.memberId;
  const canUpload = Boolean(onStartAction)
    && item.primaryAction === "upload_evidence"
    && isOwnRequest
    && Boolean(request && awaitsSubmission(request));

  const subtitle = request
    ? (request.controlTitle === item.title
      ? `Evidence request · Revision ${request.controlRevision}`
      : `${request.controlTitle} · Revision ${request.controlRevision}`)
    : kindLabels.evidence_request;

  const footer = Boolean(request) && (canOpen || canUpload) ? (
    <>
      {canOpen && (
        <OriginScope origin={originLabel}>
          <Button
            label="Open full record"
            variant="secondary"
            href={openHref}
          />
        </OriginScope>
      )}
      {canUpload && (
        <Button
          label="Upload evidence"
          variant="primary"
          onClick={() => onStartAction?.(item)}
        />
      )}
    </>
  ) : undefined;

  return (
    <PeekPanel
      title={item.title}
      subtitle={subtitle}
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
        <PeekSkeleton label="Loading evidence request" />
      ) : loadFailed ? (
        <PageFailure
          kind="load"
          title="Could not load the evidence request."
          isRetrying={query.isRefetching}
          onRetry={() => void query.refetch()}
        />
      ) : unavailable || !request ? (
        <PageFailure
          kind="denied"
          title="This evidence request is no longer available."
          description="It may have been closed or removed from this workspace."
        />
      ) : (
        <>
          <ContentStack>
            {refreshFailed && (
              <PageFailure
                kind="refresh"
                title="Could not refresh the evidence request."
                description={query.dataUpdatedAt > 0 ? undefined : "Showing the last loaded evidence request."}
                loadedAt={query.dataUpdatedAt > 0 ? query.dataUpdatedAt : undefined}
                isRetrying={query.isRefetching}
                onRetry={() => void query.refetch()}
              />
            )}
            <Facts placement="peek">
              <MetadataListItem label={request.status === "submitted" ? "Status" : "Due"}>
                <EvidenceRequestStatus request={request} />
              </MetadataListItem>
              {request.period && (
                <MetadataListItem label="Period">
                  <Text>
                    <DateText value={request.period.start} /> – <DateText value={request.period.end} />
                  </Text>
                </MetadataListItem>
              )}
              {request.assignee && (
                <MetadataListItem label="Assignee">
                  <MemberPerson person={request.assignee} operator={request.assigneeActive} />
                </MetadataListItem>
              )}
            </Facts>
          </ContentStack>

          <PeekBlock title="Prompt">
            <WrittenText>{request.prompt}</WrittenText>
          </PeekBlock>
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
  const evidenceRequest = useMemo(
    () => (actionItem?.kind === "evidence_request" && actionItem.parentId
      ? { id: actionItem.id, parentId: actionItem.parentId }
      : null),
    [actionItem],
  );

  const findingAssignment = actionItem && opensFindingAssignment(actionItem, access) ? actionItem : null;

  // Transient form-drawer actions (`Upload evidence`, `RemediationTaskDrawer`) replace any open peek (DESIGN.md §1.6).
  const activePeek = useMemo(() => {
    if (actionItem || peekRemediationTaskId || !peekKey || !ready) return null;
    const peekItem = rows.find((row) => workItemPeekKey(row) === peekKey)
      ?? unlistedRows?.find((row) => workItemPeekKey(row) === peekKey);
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
  }, [access, actionItem, inMyWork, peekKey, peekRemediationTaskId, ready, rows, steppableRows, unlistedRows]);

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
            onAssigned={() => {
              onCloseAction();
              onMutated("Remediation assigned.", false);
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
            onClose={onCloseAction}
            onAccessError={onAccessError}
            onSubmitted={(message) => {
              onCloseAction();
              onMutated(message, true);
            }}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={activePeek}>
        {(active) => {
          if (active.kind === "unavailable") {
            return (
              <PeekPanel title="Item unavailable" isOpen onClose={onClosePeek}>
                <PageFailure
                  kind="denied"
                  title={active.hasItem ? "Open this item directly from your queue." : "This item is no longer in your queue."}
                  description={active.hasItem
                    ? "This work item opens on its full record instead of a side peek."
                    : "Refresh the queue to see the latest open items."}
                />
              </PeekPanel>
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
                title={peekItem.title}
                subtitle={kindLabels[peekItem.kind]}
                size="default"
                isOpen
                focusKey={focusKey}
                onPrevious={onPrevious}
                onNext={onNext}
                hasNavigation={hasNavigation}
                onClose={onClosePeek}
                footer={(
                  <OriginScope origin={originLabel}>
                    <Button label="Open full record" variant="secondary" href={openHref} />
                  </OriginScope>
                )}
              >
                <Facts placement="peek">
                  <MetadataListItem label={request || scheduled ? "Deadline" : "Meeting date"}>
                    <DueText state={state} date={peekItem.dueOn} />
                  </MetadataListItem>
                  {request && (
                    <MetadataListItem label="Owner">
                      <Person person={peekItem.owner ?? null} operator={peekItem.ownerActive ?? undefined} />
                    </MetadataListItem>
                  )}
                  {peekItem.revision !== null && (
                    <MetadataListItem label="Revision">{peekItem.revision}</MetadataListItem>
                  )}
                </Facts>
                <PeekBlock title="Next step">
                  <WrittenText>{peekItem.detail || (request ? "Review the request and record the response."
                    : scheduled ? "Schedule the next management review." : "Complete the draft review and record decisions.")}</WrittenText>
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
                controlId={peekItem.parentId}
                openHref={openHref}
                originLabel={originLabel}
                focusKey={focusKey}
                onPrevious={onPrevious}
                onNext={onNext}
                hasNavigation={hasNavigation}
                onClose={onClosePeek}
                onStartAction={onStartAction}
              />
            );
          }

          if (peekItem.kind === "ad_hoc_task") {
            return (
              <AdHocTaskDrawer
                key={focusKey}
                access={access}
                taskId={peekItem.id}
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
            <PeekPanel title="Item unavailable" isOpen onClose={onClosePeek}>
              <PageFailure
                kind="denied"
                title="Open this item directly from your queue."
                description="This work item opens on its full record instead of a side peek."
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
