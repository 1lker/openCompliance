import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { ApiError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts, ItemLines, PageFailure } from "../ui/layout";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { OwnerField } from "../ui/people/OwnerField";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import { dsrKeys, getDataSubjectRequest } from "./api";
import {
  DsrArt19Text,
  DsrDeadlineText,
  DsrOutcomeText,
  DsrQueueStateText,
  DsrVerificationText,
} from "./DsrStatus";
import {
  DSR_PRIMARY_ACTION_LABELS,
  deadlineModifierNote,
  dsrFullTitle,
  dsrPrimaryAction,
  formatRightTypes,
  intakeChannelLabel,
  isDsrClosed,
  processingRoleLabel,
  type DsrPrimaryActionKind,
} from "./format";
import { useDsrOwnerSave } from "./ownerSave";
import type { DataSubjectRequestDetail, DataSubjectRequestSummary, DsrWorkflowSteps } from "./types";

function countCompletedSteps(steps: DsrWorkflowSteps): number {
  return [
    steps.intakeDone,
    steps.verificationDone,
    steps.assessmentDone,
    steps.executionDone,
    steps.deliveryDone,
  ].filter(Boolean).length;
}

/**
 * DESIGN.md §1.3 / Astryx `incident-console` side inspector: non-modal side peek over the register
 * built on shared `PeekPanel` (`hasScrim={false}`, header `Previous`/`Next` icon buttons with
 * `K`/`J` shortcuts, start-aligned `MetadataList` facts, and full-record link in the footer).
 */
export function DsrPeekDrawer({
  access,
  requestId,
  summary,
  detailHref,
  hasNavigation,
  onPrevious,
  onNext,
  onClose,
  onPrimaryAction,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  requestId: string;
  summary: DataSubjectRequestSummary | null;
  detailHref: string;
  hasNavigation?: boolean;
  onPrevious?: () => void;
  onNext?: () => void;
  onClose: () => void;
  onPrimaryAction?: (action: DsrPrimaryActionKind, detail: DataSubjectRequestDetail) => void;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const ownerSave = useDsrOwnerSave(access);
  const detailQuery = useQuery({
    queryKey: dsrKeys.detail(access, requestId),
    queryFn: ({ signal }) => getDataSubjectRequest(requestId, signal),
  });

  const failure = detailQuery.error;
  const detail = detailQuery.data?.request ?? null;
  const record = detail ?? summary;
  const notFound = failure instanceof ApiError && (failure.status === 404 || failure.status === 400);
  const title = record ? dsrFullTitle(record) : "Data subject request";
  const subtitle = "Data subject request";
  const primaryAction = detail && detailQuery.data?.canManage ? dsrPrimaryAction(detail, true) : null;

  const footer = !notFound ? (
    <>
      <Button label="Open full record" variant="secondary" href={detailHref} />
      {primaryAction && detail && onPrimaryAction && (
        <Button
          label={DSR_PRIMARY_ACTION_LABELS[primaryAction]}
          variant="primary"
          onClick={() => onPrimaryAction(primaryAction, detail)}
        />
      )}
    </>
  ) : undefined;

  return (
    <PeekPanel
      title={title}
      subtitle={subtitle}
      isOpen
      focusKey={requestId}
      onClose={onClose}
      hasNavigation={hasNavigation}
      onPrevious={onPrevious}
      onNext={onNext}
      footer={footer}
    >
      {notFound ? (
        <EmptyState
          headingLevel={2}
          isCompact
          title="Request not found"
          description={
            access.role === "reviewer"
              ? "It may not exist, or it may not be shared with your engagement."
              : "It may not exist in this workspace."
          }
        />
      ) : !record && detailQuery.isPending ? (
        <PeekSkeleton label="Loading request preview" />
      ) : !record ? (
        <PageFailure
          kind="load"
          headingLevel={2}
          title="Could not load request"
          description="Try loading this data subject request again."
          onRetry={() => void detailQuery.refetch()}
        />
      ) : (
        <>
          <ContentStack>
            <DsrQueueStateText state={record.queueState} clockPaused={record.clockPaused} />

            {detailQuery.isError && !notFound && (
              <PageFailure
                kind="refresh"
                headingLevel={2}
                title="Could not load full details"
                description="Showing the summary from the register."
                onRetry={() => void detailQuery.refetch()}
              />
            )}

            <Facts placement="peek">
              <MetadataListItem label="Rights requested">
                <Text>{formatRightTypes(record.requestTypes, true)}</Text>
              </MetadataListItem>
              <MetadataListItem label="Statutory deadline">
                <ItemLines>
                  <DsrDeadlineText request={record} />
                  {deadlineModifierNote(record) && (
                    <Text type="supporting" color="secondary">{deadlineModifierNote(record)}</Text>
                  )}
                </ItemLines>
              </MetadataListItem>
              <MetadataListItem label="Received">
                <Text>
                  <DateText value={record.receivedOn} /> · {intakeChannelLabel(record.intakeChannel)} ·{" "}
                  {processingRoleLabel(record.processingRole)}
                </Text>
              </MetadataListItem>
              <MetadataListItem label="Identity verification">
                <DsrVerificationText status={record.identityVerificationStatus} />
              </MetadataListItem>
              <MetadataListItem label="Owner">
                <OwnerField
                  access={access}
                  owner={record.owner}
                  canChange={Boolean(detailQuery.data?.canManage) && !isDsrClosed(record)}
                  onSave={(memberId) => ownerSave.save(record.id, memberId)}
                  onReload={() => ownerSave.reload(record.id)}
                  onAuthFailure={onAccessChange}
                />
              </MetadataListItem>
              {isDsrClosed(record) && record.outcome ? (
                <MetadataListItem label="Outcome">
                  <DsrOutcomeText outcome={record.outcome} answeredLate={record.answeredLate} />
                </MetadataListItem>
              ) : record.art19Applicable ? (
                <MetadataListItem label="Art. 19 recipient notice">
                  <DsrArt19Text status={record.art19NoticeStatus} />
                </MetadataListItem>
              ) : null}
            </Facts>
          </ContentStack>

          <PeekBlock title="Summary">
            <WrittenText>{record.summary}</WrittenText>
          </PeekBlock>

          {detail && (
            <PeekBlock title="Progress and privacy scope">
              <Text hasTabularNumbers>
                {`${countCompletedSteps(detail.steps)} of 5 workflow steps completed · ${detail.affectedSystems.length === 1 ? "1 affected system" : `${detail.affectedSystems.length} affected systems`}`}
              </Text>
              {detail.anonymisedAt ? (
                <Text color="secondary">
                  Identifying requester details have been anonymized; the deadline audit trail is retained.
                </Text>
              ) : !detailQuery.data?.canReadRequesterDetails ? (
                <Text color="secondary">
                  Identifying requester details are restricted to members with privacy access.
                </Text>
              ) : null}
            </PeekBlock>
          )}
        </>
      )}
    </PeekPanel>
  );
}
