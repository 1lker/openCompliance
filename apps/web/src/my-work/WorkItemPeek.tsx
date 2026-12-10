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
import { ContentStack, Facts, InlineRow } from "../ui/layout";
import { OriginScope } from "../ui/layout/OriginScope";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { Person } from "../ui/Person";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { DueText } from "../ui/status/DueText";
import { WrittenText } from "../ui/WrittenText";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { isRoleRestricted } from "../workspace-session/selectors";
import {
  isGroupedRow,
  workRowHref,
  type WorkGroupKey,
  type WorkItem,
  type WorkKind,
} from "./transport";

export const kindLabels: Record<WorkKind, string> = {
  control_review: "Control review",
  evidence_request: "Evidence request",
  remediation_task: "Remediation",
  exception_decision: "Exception decision",
  expired_exception: "Expired exception",
  policy_acknowledgement: "Policy acknowledgement",
  finding: "External finding",
  engagement: "Audit engagement",
  vendor_review: "Vendor review",
  vendor_certificate: "Vendor certificate",
  failed_check: "Check",
  insufficient_evidence: "Check",
  policy_approval: "Policy approval",
  control_owner: "Control",
  risk_owner: "Risk",
  connector_attention: "Connection",
  risk_acceptance_decision: "Risk acceptance",
  risk_acceptance_review: "Risk acceptance review",
  risk_owner_acceptance: "Residual risk acceptance",
  management_review: "Management review",
  internal_audit: "Internal audit",
  corrective_action: "Corrective action",
  review_follow_up: "Auditor follow-up",
  setup_evidence: "Required evidence",
  setup_policy: "Required policy",
  setup_step: "Setup step",
  processing_activity: "Processing activity",
  data_subject_request: "Data subject request",
  vulnerability: "Vulnerability",
  change_record: "Change record",
  security_incident: "Security incident",
  incident_follow_up: "Incident follow-up",
};

/** One row of a queue, with the group the server placed it in. */
export type QueueRow = WorkItem & { rowKey: string; group: WorkGroupKey };

/** How a queue row opens: read-only record peek over the list, or direct transient form drawer. */
export type OpenMode = "peek" | "action";

/** Opens a queue row in place — either in a read-only peek (`"peek"`) or its direct form drawer (`"action"`). */
export type OpenItem = (item: WorkItem, mode?: OpenMode) => void;

/** Stable URL `?peek=` identifier for one work-list item (`<kind>:<id>`). */
export function workItemPeekKey(item: Pick<WorkItem, "kind" | "id">): string {
  return `${item.kind}:${item.id}`;
}

/** The view a remediation task's record opens in: its check's, its DSR's, its control's (a control review names a revision), its vendor's or a finding's. */
function taskRecordView(item: WorkItem): "evidence" | "controls" | "vendors" | "findings" | "data-subject-requests" {
  if (item.checkId) return "evidence";
  if (!item.parentId) return "findings";
  if (item.parentId.startsWith("dsr:")) return "data-subject-requests";
  return item.revision !== null ? "controls" : "vendors";
}

/**
 * The member's own task on a check, external finding, or vendor finding, or a recorded fix on one
 * that waits for their verification, is done in a drawer over the queue: it shows the check or
 * links to the finding or vendor, takes the assignee's fix (or replacement), and takes program
 * management's verification or send-back. A task without an owner opens its record view, where it
 * is reassigned. Any other task (such as a control review, which carries a non-null revision) opens
 * its record, unless the member cannot open it.
 */
export function opensTaskInPlace(item: WorkItem, access: WorkspaceAccess): boolean {
  if (item.kind !== "remediation_task" || isGroupedRow(item)) return false;
  const opensForFixFlow = Boolean(item.checkId) || !item.parentId || item.revision === null;
  if (opensForFixFlow && (item.primaryAction === "open_check" || item.primaryAction === "verify_fix")) return true;
  return lacksViewCapability(access, taskRecordView(item));
}

/**
 * True when a work-list row represents one record that opens in a read-only side peek (`?peek=`)
 * over the list. Grouped rows, setup steps, and remediation tasks handled directly in the
 * transient `RemediationTaskDrawer` form are excluded from URL-backed peeks.
 */
export function isPeekableWorkItem(item: WorkItem, access: WorkspaceAccess): boolean {
  return !isGroupedRow(item) && item.kind !== "setup_step" && !opensTaskInPlace(item, access);
}

/** Updates only the `?peek=` parameter on a canonical view search string. */
export function workPeekSearch(currentSearch: string, nextPeek: string | null): string {
  const params = new URLSearchParams(currentSearch);
  if (nextPeek) params.set("peek", nextPeek);
  else params.delete("peek");
  const query = params.toString();
  return query ? `?${query}` : "";
}

/** A check's result with the day it was checked: "Failed · checked 3 Dec 2026". */
function CheckWhy({ item }: { item: WorkItem }) {
  return (
    <InlineRow>
      <CheckResultBadge result={item.kind === "failed_check" ? "failed" : "insufficient_evidence"} />
      <Text color="secondary">checked <DateText value={item.waitingSince ?? ""} /></Text>
    </InlineRow>
  );
}

/** Why a row needs the member: its result, health or owner, else its governing date in the group the server chose. */
export function Why({ item, asOf }: { item: QueueRow; asOf: string }) {
  switch (item.kind) {
    case "failed_check":
    case "insufficient_evidence":
      return <CheckWhy item={item} />;
    case "connector_attention":
      return <ConnectorHealthText state="degraded" reason={<>since <DateText value={item.waitingSince ?? ""} /></>} />;
    case "control_owner":
    case "risk_owner":
      return <Person person={null} />;
    default:
      break;
  }
  // A record whose owner can no longer act is waiting for an owner, whatever its date.
  if (item.primaryAction === "assign_owner") return <Person person={null} />;
  switch (item.group) {
    case "overdue":
      return <DueText date={item.dueOn} state="overdue" asOf={asOf} />;
    case "dueSoon":
      return <DueText date={item.dueOn} state="due_soon" />;
    case "upcoming":
      return <DueText date={item.dueOn} state="none" prefix="Due" />;
    case "waiting":
      return <DueText date={item.waitingSince} state="waiting" />;
    case "noDate":
      return <DueText date={null} state="none" />;
  }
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
  const canUpload = item.primaryAction === "upload_evidence" && Boolean(request && awaitsSubmission(request));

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
          <MetadataListItem label="Status">
            <Why item={item} asOf={asOf} />
          </MetadataListItem>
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

  // Transient form-drawer actions (`Upload evidence`, `RemediationTaskDrawer`) replace any open peek (DESIGN.md §1.6).
  if (actionItem) {
    if (actionItem.kind === "remediation_task") {
      return (
        <RemediationTaskDrawer
          access={access}
          taskId={actionItem.id}
          originLabel={originLabel}
          onClose={onCloseAction}
          onAccessError={onAccessError}
          onFixed={(message) => {
            onCloseAction();
            onMutated(message, false);
          }}
        />
      );
    }
    if (actionItem.kind === "evidence_request" && actionItem.parentId) {
      return (
        <RequestSubmissionDrawer
          access={access}
          controlId={actionItem.parentId}
          requestId={actionItem.id}
          onClose={onCloseAction}
          onAccessError={onAccessError}
          onSubmitted={(message) => {
            onCloseAction();
            onMutated(message, true);
          }}
        />
      );
    }
    return null;
  }

  if (!peekKey || !ready) return null;

  const peekItem = rows.find((row) => workItemPeekKey(row) === peekKey);
  if (!peekItem || !isPeekableWorkItem(peekItem, access)) {
    return (
      <PeekPanel title="Item unavailable" isOpen onClose={onClosePeek}>
        <Banner
          status="warning"
          role="alert"
          title={peekItem ? "Open this item directly from your queue." : "This item is no longer in your queue."}
        />
      </PeekPanel>
    );
  }

  const focusKey = workItemPeekKey(peekItem);
  const stepIndex = steppableRows.findIndex((row) => row.rowKey === peekItem.rowKey);
  const previousItem = stepIndex > 0 ? steppableRows[stepIndex - 1] : undefined;
  const nextItem = stepIndex >= 0 && stepIndex < steppableRows.length - 1 ? steppableRows[stepIndex + 1] : undefined;
  const hasNavigation = stepIndex >= 0 && steppableRows.length > 1;
  const onPrevious = previousItem ? () => onStepPeek(workItemPeekKey(previousItem)) : undefined;
  const onNext = nextItem ? () => onStepPeek(workItemPeekKey(nextItem)) : undefined;
  const openHref = workRowHref(peekItem, peekItem.group, access);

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
}
