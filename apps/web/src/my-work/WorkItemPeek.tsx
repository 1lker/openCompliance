import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useMemo } from "react";
import { ApiError, isConnectorProvider, type WorkspaceAccess } from "../api";
import ControlPeek from "../controls/ControlPeek";
import { EvidenceRequestStatus } from "../controls/EvidenceRequestFacts";
import { awaitsSubmission, readEvidenceRequest } from "../controls/evidenceRequestTransport";
import RequestSubmissionDrawer from "../controls/RequestSubmissionDrawer";
import { ControlScopeError, listControlRevisions } from "../controls/transport";
import { controlRegisterKeys, type PeekedControlState } from "../controls/useControlRegister";
import CheckPeek from "../evidence/CheckPeek";
import { checkSubjectText } from "../evidence/CheckSourceFacts";
import { MemberPerson } from "../people/useMemberPeople";
import { isProgramRecordId } from "../program-scope/transport";
import RemediationTaskDrawer from "../remediation/RemediationTaskDrawer";
import { sessionScopeKey } from "../shared/access";
import { isAuthError, isNotFoundError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts, PageFailure } from "../ui/layout";
import { OriginScope } from "../ui/layout/OriginScope";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { Person } from "../ui/Person";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import { isRoleRestricted } from "../workspace-session/selectors";
import { workItemKey as workItemPeekKey, workRowHref, type WorkItem } from "./transport";
import {
  hasReason,
  isPeekableWorkItem,
  kindLabels,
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

function ControlWorkItemPeek({
  access,
  controlId,
  revision,
  originLabel,
  focusKey,
  onPrevious,
  onNext,
  hasNavigation,
  onClose,
}: {
  access: WorkspaceAccess;
  controlId: string;
  revision?: number;
  originLabel?: string;
  focusKey?: string | null;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation?: boolean;
  onClose: () => void;
}) {
  const validId = isProgramRecordId(controlId);
  const query = useQuery({
    queryKey: controlRegisterKeys.peek(access, controlId),
    enabled: validId,
    queryFn: ({ signal }) => listControlRevisions(access, controlId, null, withRequestTimeout(signal)),
    retry: false,
  });

  const unavailable = query.isError && (
    query.error instanceof ControlScopeError
    || isNotFoundError(query.error)
    || isAuthError(query.error)
    || (query.error instanceof ApiError && query.error.status === 400)
  );
  const latest = !unavailable ? query.data?.revisions[0] : undefined;
  const loadedControl = latest && latest.id === controlId ? latest : undefined;

  let peekState: Exclude<PeekedControlState, { kind: "closed" }>;
  if (!validId) {
    peekState = { kind: "unavailable" };
  } else if (query.isPending && !loadedControl) {
    peekState = { kind: "loading" };
  } else if (unavailable) {
    peekState = { kind: "unavailable" };
  } else if (loadedControl) {
    peekState = {
      kind: "ready",
      control: loadedControl,
      refreshFailure: query.isError
        ? {
          loadedAt: query.dataUpdatedAt > 0 ? query.dataUpdatedAt : undefined,
          onRetry: () => void query.refetch(),
          isRetrying: query.isRefetching,
        }
        : undefined,
    };
  } else if (query.isError) {
    peekState = { kind: "error", onRetry: () => void query.refetch() };
  } else {
    peekState = { kind: "unavailable" };
  }

  return (
    <ControlPeek
      access={access}
      peek={peekState}
      revision={revision}
      originLabel={originLabel}
      focusKey={focusKey}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      onClose={onClose}
    />
  );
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
            label="Open"
            variant={canUpload ? "secondary" : "primary"}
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

function WorkItemSummaryPeek({
  item,
  asOf,
  openHref,
  originLabel,
  focusKey,
  onPrevious,
  onNext,
  hasNavigation,
  onClose,
}: {
  item: QueueRow;
  asOf: string;
  openHref: string;
  originLabel?: string;
  focusKey?: string | null;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation?: boolean;
  onClose: () => void;
}) {
  const mark = item.kind === "connector_attention" && isConnectorProvider(item.id)
    ? { kind: "connector" as const, id: item.id }
    : undefined;
  const hasOwnerFact = item.owner !== undefined && (item.owner !== null || item.ownerActive === false);
  const showStatusFact = !hasOwnerFact || item.group !== "noDate" || hasReason(item, true);

  return (
    <PeekPanel
      title={item.title}
      subtitle={kindLabels[item.kind]}
      mark={mark}
      isOpen
      wholeTimes
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      focusKey={focusKey}
      footer={(
        <OriginScope origin={originLabel}>
          <Button label="Open" variant="primary" href={openHref} />
        </OriginScope>
      )}
    >
      <ContentStack>
        <Facts placement="peek">
          {hasOwnerFact && (
            <MetadataListItem label="Owner">
              <Person person={item.owner ?? null} operator={item.ownerActive ?? undefined} />
            </MetadataListItem>
          )}
          {showStatusFact && (
            <MetadataListItem label="Status">
              <Why item={item} asOf={asOf} showOwner={hasOwnerFact} />
            </MetadataListItem>
          )}
          {item.dueOn && (
            <MetadataListItem label="Due">
              <DateText value={item.dueOn} />
            </MetadataListItem>
          )}
          {item.waitingSince && (
            <MetadataListItem label="Waiting since">
              <DateText value={item.waitingSince} />
            </MetadataListItem>
          )}
        </Facts>
      </ContentStack>

      {item.detail && (
        <PeekBlock title="Details">
          <WrittenText>
            {checkSubjectText({ repository: item.detail, selfReported: item.selfReported })}
          </WrittenText>
        </PeekBlock>
      )}
    </PeekPanel>
  );
}

export type WorkItemPeekProps = {
  access: WorkspaceAccess;
  rows: readonly QueueRow[];
  asOf: string;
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
 * Opens controls, checks, evidence requests, remediation tasks, and summary items over the list
 * with `J`/`K` stepping and portal-safe cross-area origin tagging.
 */
export default function WorkItemPeek({
  access,
  rows,
  asOf,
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
  const steppableRows = useMemo(
    () => rows.filter((row) => isPeekableWorkItem(row, access)),
    [rows, access],
  );

  const remediationTask = actionItem?.kind === "remediation_task" ? actionItem : null;
  const evidenceRequest = useMemo(
    () => (actionItem?.kind === "evidence_request" && actionItem.parentId
      ? { id: actionItem.id, parentId: actionItem.parentId }
      : null),
    [actionItem],
  );

  // Transient form-drawer actions (`Upload evidence`, `RemediationTaskDrawer`) replace any open peek (DESIGN.md §1.6).
  const activePeek = useMemo(() => {
    if (actionItem || !peekKey || !ready) return null;
    const peekItem = rows.find((row) => workItemPeekKey(row) === peekKey);
    if (!peekItem || !isPeekableWorkItem(peekItem, access)) {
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
  }, [access, actionItem, peekKey, ready, rows, steppableRows]);

  return (
    <>
      <OverlayPresence value={remediationTask}>
        {(activeItem) => (
          <RemediationTaskDrawer
            access={access}
            taskId={activeItem.id}
            originLabel={originLabel}
            onClose={onCloseAction}
            onAccessError={onAccessError}
            onFixed={(message) => {
              onCloseAction();
              onMutated(message, false);
            }}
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

          if (
            peekItem.kind === "control_review"
            || peekItem.kind === "control_owner"
            || peekItem.kind === "setup_evidence"
          ) {
            const controlId = peekItem.kind === "setup_evidence" ? peekItem.parentId : peekItem.id;
            if (controlId) {
              return (
                <ControlWorkItemPeek
                  access={access}
                  controlId={controlId}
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

          return (
            <WorkItemSummaryPeek
              item={peekItem}
              asOf={asOf}
              openHref={openHref}
              originLabel={originLabel}
              focusKey={focusKey}
              onPrevious={onPrevious}
              onNext={onNext}
              hasNavigation={hasNavigation}
              onClose={onClosePeek}
            />
          );
        }}
      </OverlayPresence>
    </>
  );
}
