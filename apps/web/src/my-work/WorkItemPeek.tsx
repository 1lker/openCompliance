import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useMemo, useState } from "react";
import { ApiError, isConnectorProvider, type WorkspaceAccess } from "../api";
import ControlPeek from "../controls/ControlPeek";
import { EvidenceRequestStatus } from "../controls/EvidenceRequestFacts";
import { awaitsSubmission, readEvidenceRequest } from "../controls/evidenceRequestTransport";
import RequestSubmissionDrawer from "../controls/RequestSubmissionDrawer";
import { ControlScopeError, listControlRevisions } from "../controls/transport";
import type { PeekedControlState } from "../controls/useControlRegister";
import CheckPeek from "../evidence/CheckPeek";
import { checkSubjectText } from "../evidence/CheckSourceFacts";
import { MemberPerson } from "../people/useMemberPeople";
import { isProgramRecordId } from "../program-scope/transport";
import RemediationTaskDrawer from "../remediation/RemediationTaskDrawer";
import { sessionScopeKey } from "../shared/access";
import { isAuthError, isNotFoundError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts } from "../ui/layout";
import { OriginScope } from "../ui/layout/OriginScope";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { Person } from "../ui/Person";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import { isRoleRestricted } from "../workspace-session/selectors";
import { workRowHref, type WorkItem } from "./transport";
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

export { isPeekableWorkItem, kindLabels, opensTaskInPlace, Why, type OpenItem, type OpenMode, type QueueRow };

/** Stable URL `?peek=` identifier for one work-list item (`<kind>:<id>`). */
export function workItemPeekKey(item: Pick<WorkItem, "kind" | "id">): string {
  return `${item.kind}:${item.id}`;
}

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
  onAccessError,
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
  onAccessError: (failure: unknown) => void;
}) {
  const validId = isProgramRecordId(controlId);
  const query = useQuery({
    queryKey: ["control-peek", ...sessionScopeKey(access), controlId],
    enabled: validId,
    queryFn: ({ signal }) => listControlRevisions(access, controlId, null, withRequestTimeout(signal)),
    retry: false,
  });

  useEffect(() => {
    if (isAuthError(query.error)) {
      onAccessError(query.error);
    }
  }, [query.error, onAccessError]);

  let peekState: Exclude<PeekedControlState, { kind: "closed" }>;
  if (!validId) {
    peekState = { kind: "unavailable" };
  } else if (query.isPending) {
    peekState = { kind: "loading" };
  } else if (query.isError) {
    const unavailable = query.error instanceof ControlScopeError
      || isNotFoundError(query.error)
      || isAuthError(query.error)
      || (query.error instanceof ApiError && query.error.status === 400);
    peekState = unavailable
      ? { kind: "unavailable" }
      : { kind: "error", onRetry: () => void query.refetch() };
  } else {
    const latest = query.data.revisions[0];
    peekState = latest && latest.id === controlId
      ? { kind: "ready", control: latest }
      : { kind: "unavailable" };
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
  onAccessError,
  onMutated,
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
  onAccessError: (failure: unknown) => void;
  onMutated: (message: string, submitted: boolean) => void;
}) {
  const [submitting, setSubmitting] = useState(false);

  const query = useQuery({
    queryKey: ["evidence-request-peek", ...sessionScopeKey(access), controlId, item.id],
    enabled: !submitting,
    queryFn: ({ signal }) => readEvidenceRequest(access, controlId, item.id, withRequestTimeout(signal)),
    retry: false,
  });

  useEffect(() => {
    if (isAuthError(query.error)) {
      onAccessError(query.error);
    }
  }, [query.error, onAccessError]);

  if (submitting) {
    return (
      <RequestSubmissionDrawer
        access={access}
        controlId={controlId}
        requestId={item.id}
        onClose={() => setSubmitting(false)}
        onAccessError={onAccessError}
        onSubmitted={(message) => {
          setSubmitting(false);
          onClose();
          onMutated(message, true);
        }}
      />
    );
  }

  const request = query.data;
  const unavailable = query.isError
    && (query.error instanceof ControlScopeError || isNotFoundError(query.error) || isAuthError(query.error));
  const failed = query.isError && !unavailable;
  const loading = query.isPending && !request;
  const canOpen = !isRoleRestricted(access, "controls");
  const isOwnRequest = item.owner === undefined || item.owner === null || item.owner.id === access.memberId;
  const canUpload = item.primaryAction === "upload_evidence" && isOwnRequest && Boolean(request && awaitsSubmission(request));

  const subtitle = request
    ? (request.controlTitle === item.title
      ? `Evidence request · Revision ${request.controlRevision}`
      : `${request.controlTitle} · Revision ${request.controlRevision}`)
    : kindLabels.evidence_request;

  const footer = !loading && (canOpen || canUpload) ? (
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
          onClick={() => setSubmitting(true)}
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
      ) : failed ? (
        <Banner
          status="error"
          role="alert"
          title="Could not load the evidence request."
          endContent={<Button label="Retry" variant="secondary" onClick={() => void query.refetch()} />}
        />
      ) : unavailable || !request ? (
        <Banner status="warning" role="alert" title="This evidence request is no longer available." />
      ) : (
        <>
          <ContentStack>
            <Facts placement="peek">
              <MetadataListItem label="Control">{request.controlTitle}</MetadataListItem>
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
          <MetadataListItem label="Type">{kindLabels[item.kind]}</MetadataListItem>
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
                <Banner
                  status="warning"
                  role="alert"
                  title={active.hasItem ? "Open this item directly from your queue." : "This item is no longer in your queue."}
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
                  onAccessError={onAccessError}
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
                onAccessError={onAccessError}
                onMutated={onMutated}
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
